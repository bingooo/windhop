package com.windhop.android

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import android.util.Log
import androidx.core.app.ServiceCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Single-process pure-Rust Android `VpnService`.
 *
 * - Establishes an IPv4-only TUN interface and transfers the detached raw fd directly into
 *   `WindhopCore.startWithTunFd` (`windhop-tun` `smoltcp` stack) — zero `hev-socks5-tunnel`,
 *   zero loopback SOCKS5 hop, and zero `System.exit(0)` process-kill hacks.
 * - Updates the status-bar notification every 2s ONLY while the screen is interactive (zero wakeups
 *   when the screen is off).
 */
class WindhopVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tickerJob: Job? = null
    private var routeRebuildJob: Job? = null
    @Volatile
    private var isScreenOn = true
    @Volatile
    private var running = false
    @Volatile
    private var activePhysicalNetHandle: Long? = null
    @Volatile
    private var knownTailscaleSubnets: List<String> = emptyList()
    @Volatile
    private var activeTailscaleCidrs: Set<String> = emptySet()
    private var networkCallbackRegistered = false

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            if (!running) return
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
            val caps = cm.getNetworkCapabilities(network)
            if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true) return

            val newHandle = network.networkHandle
            val prev = activePhysicalNetHandle
            activePhysicalNetHandle = newHandle
            if (prev != null && prev != newHandle) {
                Log.i(TAG, "Physical network changed ($prev -> $newHandle); refreshing proxy transport")
                WindhopCore.onNetworkChanged()
                WindhopTailscale.onNetworkChanged()
                scheduleTailscaleRouteRecheck()
            }
        }

        override fun onLost(network: Network) {
            if (!running) return
            val lostHandle = network.networkHandle
            if (activePhysicalNetHandle == lostHandle) {
                Log.i(TAG, "Active physical network lost ($lostHandle); invalidating stale proxy session")
                activePhysicalNetHandle = null
                WindhopCore.onNetworkChanged()
                WindhopTailscale.onNetworkChanged()
                scheduleTailscaleRouteRecheck()
            }
        }
    }

    /**
     * Re-evaluates Tailscale remote subnet overlap with the new physical LAN after Wi-Fi <-> 5G
     * transitions. Only rebuilds the TUN if the effective non-overlapping CIDR set actually changed
     * (e.g., leaving home `192.168.17.0/24` Wi-Fi onto 5G so home LAN becomes reachable via Tailscale).
     */
    private fun scheduleTailscaleRouteRecheck() {
        val known = knownTailscaleSubnets
        if (known.isEmpty() || !running) return
        routeRebuildJob?.cancel()
        routeRebuildJob = serviceScope.launch {
            delay(900)
            if (!running) return@launch
            val expected = LinkedHashSet<String>().apply {
                add("100.64.0.0/10")
                addAll(WindhopTailscale.filterNonOverlappingSubnets(known))
            }
            if (expected != activeTailscaleCidrs) {
                Log.i(TAG, "Physical LAN changed; updating Tailscale TUN routes $activeTailscaleCidrs -> $expected")
                stopCoreOnly()
                startCoreAndTun()
            }
        }
    }

    private val screenReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                Intent.ACTION_SCREEN_ON -> {
                    isScreenOn = true
                    if (running) startNotificationTicker()
                }
                Intent.ACTION_SCREEN_OFF -> {
                    isScreenOn = false
                    tickerJob?.cancel()
                    tickerJob = null
                }
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        WindhopController.init(this)
        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
        isScreenOn = pm?.isInteractive ?: true

        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_SCREEN_OFF)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(screenReceiver, filter, RECEIVER_NOT_EXPORTED)
        } else {
            registerReceiver(screenReceiver, filter)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                stopVpn()
                return START_NOT_STICKY
            }
            ACTION_CYCLE_MODE -> {
                val cur = WindhopController.store.current().settings.routeMode
                val next = if (cur == "rule") "global" else "rule"
                WindhopController.setRouteMode(next)
                return START_STICKY
            }
            ACTION_REFRESH_NOTIFICATION -> {
                if (running) {
                    startNotificationTicker()
                }
                return START_STICKY
            }
            ACTION_RECONNECT -> {
                startForegroundSafe()
                serviceScope.launch {
                    stopCoreOnly()
                    startCoreAndTun()
                }
                return START_STICKY
            }
            else -> {
                startForegroundSafe()
                if (!running) {
                    serviceScope.launch {
                        startCoreAndTun()
                    }
                }
                return START_STICKY
            }
        }
    }

    override fun onRevoke() {
        super.onRevoke()
        stopVpn()
    }

    override fun onDestroy() {
        try {
            unregisterReceiver(screenReceiver)
        } catch (_: Exception) {
        }
        tickerJob?.cancel()
        unregisterNetworkCallback()
        stopCoreOnly()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun startForegroundSafe() {
        val notification = VpnNotificationManager.build(this)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                VpnNotificationManager.NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(VpnNotificationManager.NOTIFICATION_ID, notification)
        }
    }

    private fun startCoreAndTun() {
        val store = WindhopController.store
        val cfg = store.current()
        val settings = cfg.settings

        WindhopController.onServiceStateChanged(connected = false, connecting = true)

        // Optionally start embedded userspace Tailscale (`tsnet`) first to obtain its local
        // loopback SOCKS5 address while connecting asynchronously in the background.
        var tailscaleSocks5: String? = null
        var tailscaleToken: String? = null
        val tailscaleCidrs = mutableListOf<String>()
        var combinedSubnets: List<String> = emptyList()
        if (settings.tailscaleEnabled && WindhopTailscale.isAvailable(this)) {
            val canStartTs = settings.tailscaleAuthKey.isNotBlank() ||
                WindhopTailscale.hasSavedState(this)
            if (canStartTs) {
                val tsRes = WindhopTailscale.start(
                    vpnService = this,
                    controlUrl = settings.tailscaleControlUrl,
                    authKey = settings.tailscaleAuthKey,
                    hostname = settings.tailscaleHostname
                )
                tsRes.onSuccess { started ->
                    tailscaleSocks5 = started.socksAddr
                    tailscaleToken = started.sessionToken
                    tailscaleCidrs.add("100.64.0.0/10")
                    val manualSubnets = settings.tailscaleSubnets
                        .lineSequence()
                        .map { it.trim() }
                        .filter { it.isNotEmpty() && !it.startsWith("#") }
                        .toList()
                    val discoveredSubnets = WindhopTailscale.awaitDiscoveredSubnets(this)
                    combinedSubnets = LinkedHashSet<String>().apply {
                        addAll(manualSubnets)
                        addAll(discoveredSubnets)
                    }.toList()
                    tailscaleCidrs.addAll(WindhopTailscale.filterNonOverlappingSubnets(combinedSubnets))
                    Log.i(TAG, "Embedded Tailscale started on ${started.socksAddr} with routes=$tailscaleCidrs (discovered=$discoveredSubnets)")
                }.onFailure { err ->
                    Log.w(TAG, "Embedded Tailscale failed to start: ${err.message}")
                }
            } else {
                Log.w(TAG, "Tailscale enabled but no auth key or saved state present; skipping")
            }
        }
        knownTailscaleSubnets = combinedSubnets
        activeTailscaleCidrs = tailscaleCidrs.toSet()

        val configJson = store.buildEngineConfigJson(cfg, tailscaleSocks5, tailscaleToken, tailscaleCidrs)
        if (configJson == null) {
            Log.w(TAG, "No valid active node configured; aborting VPN start")
            WindhopTailscale.stop()
            WindhopController.onServiceStateChanged(connected = false, error = "请先添加并选择有效节点")
            stopVpn()
            return
        }

        val builder = Builder()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }
        builder.setBlocking(false)
        builder.setMtu(TUN_MTU)
        builder.addAddress("198.18.0.1", 32)
        builder.addDnsServer("1.0.0.1")

        resources.getStringArray(R.array.bypass_private_route).forEach { cidr ->
            val parts = cidr.split('/', limit = 2)
            builder.addRoute(parts[0], parts[1].toInt())
        }

        // Route Tailscale CGNAT (100.64.0.0/10) and non-overlapping remote subnets into TUN;
        // local physical LAN subnets remain bypassed so local LAN stays directly accessible.
        tailscaleCidrs.forEach { cidr ->
            addCidrRoute(builder, cidr)
        }

        cfg.settings.proxyDomains.lineSequence().forEach { line ->
            addCidrRoute(builder, line)
        }

        val selfPkg = applicationContext.packageName
        val selectedApps = cfg.settings.selectedApps
        if (cfg.settings.appProxyMode == "proxy") {
            for (pkg in selectedApps) {
                if (pkg == selfPkg) continue
                try {
                    builder.addAllowedApplication(pkg)
                } catch (_: PackageManager.NameNotFoundException) {
                }
            }
        } else {
            for (pkg in selectedApps) {
                try {
                    builder.addDisallowedApplication(pkg)
                } catch (_: PackageManager.NameNotFoundException) {
                }
            }
            try {
                // Exclude Windhop's own UID so Rust QUIC/TLS & direct sockets never loop back into TUN
                builder.addDisallowedApplication(selfPkg)
            } catch (_: PackageManager.NameNotFoundException) {
            }
        }

        builder.setSession("Windhop")
        val tunPfd = try {
            builder.establish()
        } catch (e: Exception) {
            Log.e(TAG, "VpnService.Builder.establish() failed: ${e.message}", e)
            null
        }

        if (tunPfd == null) {
            WindhopController.onServiceStateChanged(connected = false, error = "VPN 权限未授予或建立隧道失败")
            stopVpn()
            return
        }

        // Transfer ownership of raw TUN fd directly into Rust `windhop-tun` (`OwnedFd`)
        val rawFd = tunPfd.detachFd()
        try {
            val ver = WindhopCore.version()
            Log.i(TAG, "Starting pure-Rust Windhop core v$ver with direct TUN fd=$rawFd...")
            WindhopCore.startWithTunFd(configJson, rawFd, TUN_MTU)
            running = true
            registerNetworkCallback()
            WindhopController.onServiceStateChanged(connected = true, connecting = false)
            VpnNotificationManager.refreshNow(this)
            if (isScreenOn) {
                startNotificationTicker()
            }
            Log.i(TAG, "Windhop pure-Rust VPN running cleanly")
        } catch (e: Exception) {
            Log.e(TAG, "WindhopCore.startWithTunFd failed: ${e.message}", e)
            running = false
            WindhopController.onServiceStateChanged(
                connected = false,
                connecting = false,
                error = e.message ?: "启动失败"
            )
            stopVpn()
        }
    }

    private fun startNotificationTicker() {
        tickerJob?.cancel()
        tickerJob = null
        if (!running) return
        val showSpeed = WindhopController.store.current().settings.showSpeedInNotification
        if (!showSpeed || !isScreenOn) {
            // Static notification only — ZERO periodic background wakeups!
            VpnNotificationManager.refreshNow(this)
            return
        }
        tickerJob = serviceScope.launch {
            while (isActive && running && isScreenOn &&
                WindhopController.store.current().settings.showSpeedInNotification
            ) {
                val telemetry = WindhopController.pollTelemetryOnce()
                VpnNotificationManager.refreshNow(this@WindhopVpnService, telemetry)
                delay(2000)
            }
        }
    }

    private fun registerNetworkCallback() {
        if (networkCallbackRegistered) return
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
            val currentNet = cm.activeNetwork
            val currentCaps = currentNet?.let { cm.getNetworkCapabilities(it) }
            activePhysicalNetHandle = if (currentCaps != null &&
                !currentCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            ) {
                currentNet.networkHandle
            } else {
                null
            }
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            cm.registerNetworkCallback(request, networkCallback)
            networkCallbackRegistered = true
        } catch (e: Exception) {
            Log.w(TAG, "Failed to register network callback: ${e.message}")
        }
    }

    private fun unregisterNetworkCallback() {
        if (!networkCallbackRegistered) return
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            cm?.unregisterNetworkCallback(networkCallback)
        } catch (_: Exception) {
        }
        networkCallbackRegistered = false
        activePhysicalNetHandle = null
    }

    private fun stopCoreOnly() {
        running = false
        routeRebuildJob?.cancel()
        routeRebuildJob = null
        knownTailscaleSubnets = emptyList()
        activeTailscaleCidrs = emptySet()
        unregisterNetworkCallback()
        tickerJob?.cancel()
        tickerJob = null
        WindhopTailscale.stop()
        try {
            WindhopCore.stop()
        } catch (e: Exception) {
            Log.e(TAG, "WindhopCore.stop error: ${e.message}")
        }
    }

    private fun stopVpn() {
        stopCoreOnly()
        WindhopController.onServiceStateChanged(connected = false, connecting = false)
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun addCidrRoute(builder: Builder, cidrStr: String) {
        val trimmed = cidrStr.trim()
        if (trimmed.isEmpty() || trimmed.startsWith("#")) return
        try {
            if (trimmed.contains("/")) {
                val parts = trimmed.split('/', limit = 2)
                val ipParts = parts[0].split(".").map { it.toInt() }
                if (ipParts.size == 4) {
                    val prefixLen = parts[1].toInt()
                    val mask = if (prefixLen == 0) 0 else (-1 shl (32 - prefixLen))
                    val ipInt = (ipParts[0] shl 24) or (ipParts[1] shl 16) or (ipParts[2] shl 8) or ipParts[3]
                    val netInt = ipInt and mask
                    val netIp = "${(netInt ushr 24) and 0xFF}.${(netInt ushr 16) and 0xFF}.${(netInt ushr 8) and 0xFF}.${netInt and 0xFF}"
                    builder.addRoute(netIp, prefixLen)
                }
            } else if (trimmed.matches(Regex("^[0-9.]+$"))) {
                builder.addRoute(trimmed, 32)
            }
        } catch (_: Exception) {
        }
    }

    companion object {
        private const val TAG = "WindhopVpnService"
        private const val TUN_MTU = 8500

        const val ACTION_CONNECT = "com.windhop.android.CONNECT"
        const val ACTION_DISCONNECT = "com.windhop.android.DISCONNECT"
        const val ACTION_RECONNECT = "com.windhop.android.RECONNECT"
        const val ACTION_CYCLE_MODE = "com.windhop.android.CYCLE_MODE"
        const val ACTION_REFRESH_NOTIFICATION = "com.windhop.android.REFRESH_NOTIFICATION"
    }
}
