package com.windhop.android

import android.content.Context
import android.net.ConnectivityManager
import android.net.LocalServerSocket
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Process as AndroidProcess
import android.system.Os
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.NetworkInterface
import java.net.URL
import java.security.SecureRandom
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

data class TailscaleStartResult(
    val socksAddr: String,
    val sessionToken: String
)

data class TailscaleStatus(
    val running: Boolean = false,
    val connected: Boolean = false,
    val backendState: String = "",
    val selfIp: String = "",
    val socksAddr: String = "",
    val peerCount: Int = 0,
    val subnetRoutes: List<String> = emptyList(),
    val lastError: String = ""
)

/**
 * Manages the embedded standalone Go `tsnet` helper process (`nativeLibraryDir/libwindhop_tsnet.so`).
 *
 * Running `tsnet` as an isolated child process (instead of `c-shared` dlopen inside ART) avoids
 * Go-vs-ART signal/TLS conflicts on Android 14–17 arm64, guarantees 100% memory reclamation on stop,
 * and inherits [WindhopVpnService]'s UID so all Tailscale control/DERP/WireGuard sockets bypass
 * Android's VPN TUN automatically with zero routing loops.
 */
object WindhopTailscale {
    private const val TAG = "WindhopTailscale"
    private const val BINARY_NAME = "libwindhop_tsnet.so"

    private val lock = Any()
    @Volatile
    private var process: Process? = null
    @Volatile
    private var ctlAddr: String? = null
    @Volatile
    private var sessionToken: String? = null
    @Volatile
    private var protectServer: LocalServerSocket? = null
    @Volatile
    private var lastStartError: String = ""

    private fun generateSessionToken(): String {
        val bytes = ByteArray(24)
        SecureRandom().nextBytes(bytes)
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            sb.append(String.format("%02x", b.toInt() and 0xFF))
        }
        return sb.toString()
    }

    private fun binaryFile(context: Context): File =
        File(context.applicationInfo.nativeLibraryDir, BINARY_NAME)

    fun isAvailable(context: Context): Boolean = binaryFile(context).exists()

    fun stateDir(context: Context): File = File(context.filesDir, "tsnet")

    fun hasSavedState(context: Context): Boolean {
        val dir = stateDir(context)
        return dir.isDirectory && (dir.listFiles()?.isNotEmpty() == true)
    }

    fun clearSavedState(context: Context) {
        stop()
        stateDir(context).deleteRecursively()
    }

    fun defaultHostname(): String {
        val model = (Build.MODEL ?: "android")
            .lowercase()
            .replace(Regex("[^a-z0-9-]+"), "-")
            .trim('-')
            .take(24)
        return if (model.isNotEmpty()) "windhop-$model" else "windhop-android"
    }

    /**
     * Spawns the standalone `tsnet` helper process and returns its local loopback SOCKS5 address
     * (`127.0.0.1:<port>`).
     */
    fun start(
        vpnService: VpnService,
        controlUrl: String,
        authKey: String,
        hostname: String
    ): Result<TailscaleStartResult> {
        val context: Context = vpnService
        val bin = binaryFile(context)
        if (!bin.exists()) {
            return Result.failure(IllegalStateException("当前安装包未内置 Tailscale 模块"))
        }
        stop()

        val dir = stateDir(context).apply { mkdirs() }
        val host = hostname.trim().ifEmpty { defaultHostname() }
        val ifacesJson = collectPhysicalInterfacesJson()
        val dnsServers = collectPhysicalDnsServers(context)
        val protectSockName = startProtectServer(vpnService)
        val token = generateSessionToken()

        val cmd = listOf(
            bin.absolutePath,
            "-android-ifaces",
            "-control-url", controlUrl.trim(),
            "-hostname", host,
            "-state-dir", dir.absolutePath
        )

        return try {
            val pb = ProcessBuilder(cmd).apply {
                directory(context.filesDir)
                redirectErrorStream(true)
                environment()["WINDHOP_TS_AUTH_KEY"] = authKey.trim()
                environment()["WINDHOP_TS_IFACES"] = ifacesJson
                environment()["WINDHOP_TS_DNS"] = dnsServers
                environment()["WINDHOP_TS_TOKEN"] = token
                if (protectSockName != null) {
                    environment()["WINDHOP_TS_PROTECT_SOCK"] = protectSockName
                }
                environment()["SSL_CERT_DIR"] = "/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts"
                environment()["HOME"] = context.filesDir.absolutePath
                environment()["TMPDIR"] = context.cacheDir.absolutePath
            }
            val proc = pb.start()
            val readyLatch = CountDownLatch(1)
            val socksRef = AtomicReference<String?>(null)
            val ctlRef = AtomicReference<String?>(null)
            val errRef = AtomicReference<String?>(null)

            Thread({
                try {
                    BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
                        var line: String?
                        while (reader.readLine().also { line = it } != null) {
                            val l = line ?: continue
                            if (l.startsWith("READY ")) {
                                try {
                                    val obj = JSONObject(l.removePrefix("READY ").trim())
                                    socksRef.set(obj.optString("socks_addr", "").ifBlank { null })
                                    ctlRef.set(obj.optString("ctl_addr", "").ifBlank { null })
                                } catch (e: Exception) {
                                    errRef.set("解析 Tailscale 启动结果失败: ${e.message}")
                                } finally {
                                    readyLatch.countDown()
                                }
                            } else if (l.startsWith("ERR ")) {
                                val msg = l.removePrefix("ERR ").trim()
                                errRef.set(msg)
                                Log.e(TAG, "tsnet error: $msg")
                                readyLatch.countDown()
                            } else {
                                Log.i(TAG, l)
                            }
                        }
                    }
                } catch (_: Exception) {
                } finally {
                    readyLatch.countDown()
                }
            }, "windhop-tsnet-log").apply {
                isDaemon = true
                start()
            }

            val signaled = readyLatch.await(8, TimeUnit.SECONDS)
            val socks = socksRef.get()
            val ctl = ctlRef.get()
            val errMsg = errRef.get()

            if (!signaled || socks.isNullOrEmpty() || ctl.isNullOrEmpty()) {
                proc.destroyForcibly()
                val msg = errMsg ?: "Tailscale 启动超时"
                lastStartError = msg
                Result.failure(IllegalStateException(msg))
            } else {
                synchronized(lock) {
                    process = proc
                    ctlAddr = ctl
                    sessionToken = token
                    lastStartError = ""
                }
                Result.success(TailscaleStartResult(socksAddr = socks, sessionToken = token))
            }
        } catch (e: Exception) {
            lastStartError = e.message ?: "启动失败"
            Log.e(TAG, "Failed to spawn tsnet helper: ${e.message}", e)
            Result.failure(e)
        }
    }

    fun stop() {
        val oldProc: Process?
        val oldCtl: String?
        val oldToken: String?
        val oldProtect: LocalServerSocket?
        synchronized(lock) {
            oldProc = process
            oldCtl = ctlAddr
            oldToken = sessionToken
            oldProtect = protectServer
            process = null
            ctlAddr = null
            sessionToken = null
            protectServer = null
        }
        if (oldCtl != null) {
            postCtl(oldCtl, oldToken, "/stop", "")
        }
        try {
            oldProtect?.close()
        } catch (_: Exception) {
        }
        if (oldProc != null) {
            try {
                oldProc.destroy()
                if (!oldProc.waitFor(500, TimeUnit.MILLISECONDS)) {
                    oldProc.destroyForcibly()
                }
            } catch (_: Exception) {
                try {
                    oldProc.destroyForcibly()
                } catch (_: Exception) {
                }
            }
        }
    }

    fun status(): TailscaleStatus {
        val ctl = ctlAddr
        val token = sessionToken
        val proc = process
        if (ctl == null || proc == null || !proc.isAlive) {
            return TailscaleStatus(lastError = lastStartError)
        }
        return try {
            val conn = (URL("http://$ctl/status").openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 1000
                readTimeout = 1500
                if (!token.isNullOrEmpty()) {
                    setRequestProperty("X-Windhop-Token", token)
                }
            }
            val raw = conn.inputStream.bufferedReader().use { it.readText() }
            conn.disconnect()
            val obj = JSONObject(raw)
            val routes = mutableListOf<String>()
            val arr = obj.optJSONArray("subnet_routes")
            if (arr != null) {
                for (i in 0 until arr.length()) {
                    val r = arr.optString(i, "")
                    if (r.isNotBlank()) routes.add(r)
                }
            }
            TailscaleStatus(
                running = obj.optBoolean("running", false),
                connected = obj.optBoolean("connected", false),
                backendState = obj.optString("backend_state", ""),
                selfIp = obj.optString("self_ip", ""),
                socksAddr = obj.optString("socks_addr", ""),
                peerCount = obj.optInt("peer_count", 0),
                subnetRoutes = routes,
                lastError = obj.optString("last_error", "")
            )
        } catch (_: Exception) {
            TailscaleStatus(running = proc.isAlive, lastError = lastStartError)
        }
    }

    /**
     * Polls `/status` briefly (up to [timeoutMs]) so Headscale/Tailscale control plane has a chance
     * to deliver advertised subnet routes before the Android VPN TUN routes are built.
     * Also caches discovered routes on disk so subsequent connects work immediately even on slow links.
     */
    fun awaitDiscoveredSubnets(context: Context, timeoutMs: Long = 3500L): List<String> {
        val deadline = System.currentTimeMillis() + timeoutMs
        var lastRoutes: List<String> = emptyList()
        while (System.currentTimeMillis() < deadline) {
            val st = status()
            if (st.subnetRoutes.isNotEmpty()) {
                lastRoutes = st.subnetRoutes
                saveCachedSubnets(context, lastRoutes)
                return lastRoutes
            }
            if (st.connected && st.backendState == "Running") {
                // Connected; wait one short tick in case peer netmap routes are still settling.
                try {
                    Thread.sleep(250)
                } catch (_: InterruptedException) {
                    break
                }
                val st2 = status()
                if (st2.subnetRoutes.isNotEmpty()) {
                    saveCachedSubnets(context, st2.subnetRoutes)
                    return st2.subnetRoutes
                }
                return loadCachedSubnets(context)
            }
            try {
                Thread.sleep(200)
            } catch (_: InterruptedException) {
                break
            }
        }
        return lastRoutes.ifEmpty { loadCachedSubnets(context) }
    }

    private fun cachedSubnetsFile(context: Context): File =
        File(stateDir(context), "cached_subnets.txt")

    private fun saveCachedSubnets(context: Context, routes: List<String>) {
        try {
            val dir = stateDir(context)
            if (!dir.exists()) dir.mkdirs()
            cachedSubnetsFile(context).writeText(routes.joinToString("\n"))
        } catch (_: Exception) {
        }
    }

    private fun loadCachedSubnets(context: Context): List<String> {
        return try {
            val f = cachedSubnetsFile(context)
            if (!f.isFile) emptyList()
            else f.readLines().map { it.trim() }.filter { it.isNotEmpty() }
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun onNetworkChanged() {
        val ctl = ctlAddr ?: return
        val token = sessionToken
        val ifacesJson = collectPhysicalInterfacesJson()
        Thread({
            postCtl(ctl, token, "/interfaces", ifacesJson)
            postCtl(ctl, token, "/network-changed", "")
        }, "windhop-tsnet-net").apply {
            isDaemon = true
            start()
        }
    }

    private fun startProtectServer(vpnService: VpnService): String? {
        val name = "windhop-tsnet-protect-${AndroidProcess.myPid()}-${System.nanoTime()}"
        return try {
            val server = LocalServerSocket(name)
            synchronized(lock) {
                protectServer = server
            }
            val cm = vpnService.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            val myUid = AndroidProcess.myUid()
            Thread({
                while (true) {
                    val client = try {
                        server.accept()
                    } catch (_: Exception) {
                        break
                    }
                    try {
                        client.soTimeout = 2000
                        val peerUid = client.peerCredentials.uid
                        val input = client.inputStream
                        val reqByte = input.read()
                        val fds = client.ancillaryFileDescriptors
                        var ok = false
                        if (peerUid == myUid && reqByte >= 0 && fds != null && fds.isNotEmpty()) {
                            val physicalNet = findActivePhysicalNetwork(cm)
                            ok = true
                            for (fd in fds) {
                                try {
                                    ParcelFileDescriptor.dup(fd).use { pfd ->
                                        val protected = vpnService.protect(pfd.fd)
                                        if (physicalNet != null) {
                                            try {
                                                physicalNet.bindSocket(pfd.fileDescriptor)
                                            } catch (_: Exception) {
                                            }
                                        }
                                        if (!protected) {
                                            ok = false
                                        }
                                    }
                                } catch (e: Exception) {
                                    Log.w(TAG, "protect fd failed: ${e.message}")
                                    ok = false
                                } finally {
                                    try {
                                        Os.close(fd)
                                    } catch (_: Exception) {
                                    }
                                }
                            }
                        } else if (fds != null) {
                            for (fd in fds) {
                                try {
                                    Os.close(fd)
                                } catch (_: Exception) {
                                }
                            }
                        }
                        client.outputStream.write(if (ok) 0 else 1)
                        client.outputStream.flush()
                    } catch (_: Exception) {
                    } finally {
                        try {
                            client.close()
                        } catch (_: Exception) {
                        }
                    }
                }
            }, "windhop-tsnet-protect").apply {
                isDaemon = true
                start()
            }
            name
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start protect socket server: ${e.message}", e)
            null
        }
    }

    private fun findActivePhysicalNetwork(cm: ConnectivityManager?): Network? {
        if (cm == null) return null
        var fallback: Network? = null
        try {
            @Suppress("DEPRECATION")
            for (net in cm.allNetworks) {
                val caps = cm.getNetworkCapabilities(net) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
                    return net
                }
                if (fallback == null) fallback = net
            }
        } catch (_: Exception) {
        }
        return fallback
    }

    private fun postCtl(ctl: String, token: String?, path: String, body: String) {
        try {
            val conn = (URL("http://$ctl$path").openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 1000
                readTimeout = 1500
                doOutput = true
                if (!token.isNullOrEmpty()) {
                    setRequestProperty("X-Windhop-Token", token)
                }
            }
            conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            conn.responseCode
            conn.disconnect()
        } catch (_: Exception) {
        }
    }

    private fun collectPhysicalDnsServers(context: Context): String {
        val out = LinkedHashSet<String>()
        try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return ""
            @Suppress("DEPRECATION")
            for (net in cm.allNetworks) {
                val caps = cm.getNetworkCapabilities(net) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                val lp = cm.getLinkProperties(net) ?: continue
                for (dns in lp.dnsServers) {
                    if (dns is Inet4Address) {
                        val ip = dns.hostAddress
                        if (!ip.isNullOrBlank() && ip != "127.0.0.1") {
                            out.add(ip)
                        }
                    }
                }
            }
        } catch (_: Exception) {
        }
        return out.joinToString(",")
    }

    /**
     * Collects non-VPN physical interfaces from Java's [NetworkInterface] API so Go's `netmon`
     * never needs restricted Android 11+ `NETLINK_ROUTE` sockets.
     */
    fun collectPhysicalInterfacesJson(): String {
        val arr = JSONArray()
        try {
            val ifaces = NetworkInterface.getNetworkInterfaces() ?: return "[]"
            while (ifaces.hasMoreElements()) {
                val nif = ifaces.nextElement()
                val name = nif.name ?: continue
                if (name.startsWith("tun") || name.startsWith("utun") || name.startsWith("dummy")) {
                    continue
                }
                val addrsJson = JSONArray()
                for (ia in nif.interfaceAddresses) {
                    val addr = ia.address ?: continue
                    val host = addr.hostAddress?.substringBefore('%') ?: continue
                    val prefix = ia.networkPrefixLength.toInt()
                    if (prefix in 1..128) {
                        addrsJson.put("$host/$prefix")
                    }
                }
                if (addrsJson.length() == 0) continue
                arr.put(JSONObject().apply {
                    put("index", nif.index)
                    put("mtu", nif.mtu.coerceAtLeast(1280))
                    put("name", name)
                    put("up", nif.isUp)
                    put("addrs", addrsJson)
                })
            }
        } catch (e: Exception) {
            Log.w(TAG, "Failed to enumerate NetworkInterfaces: ${e.message}")
        }
        return arr.toString()
    }

    /**
     * Filters remote Tailscale subnet CIDRs so any CIDR overlapping the phone's currently active
     * physical LAN subnets (e.g. local Wi-Fi `192.168.17.0/24`) is automatically excluded.
     * This guarantees local LAN remains directly reachable while remote Tailscale subnets
     * (e.g. `192.168.101.0/24`) route cleanly through Tailscale.
     */
    fun filterNonOverlappingSubnets(rawSubnets: List<String>): List<String> {
        val localSubnets = collectLocalPhysicalIpv4Subnets()
        val result = mutableListOf<String>()
        for (raw in rawSubnets) {
            val parsed = parseIpv4Cidr(raw) ?: continue
            val overlapsLocal = localSubnets.any { local -> ipv4CidrsOverlap(parsed, local) }
            if (overlapsLocal) {
                Log.i(TAG, "Skipping Tailscale subnet $raw because it overlaps active local LAN")
                continue
            }
            result.add("${ipv4ToString(parsed.first)}/${parsed.second}")
        }
        return result
    }

    private fun collectLocalPhysicalIpv4Subnets(): List<Pair<Int, Int>> {
        val out = mutableListOf<Pair<Int, Int>>()
        try {
            val ifaces = NetworkInterface.getNetworkInterfaces() ?: return out
            while (ifaces.hasMoreElements()) {
                val nif = ifaces.nextElement()
                val name = nif.name ?: continue
                if (!nif.isUp || nif.isLoopback || name.startsWith("tun") || name.startsWith("utun")) {
                    continue
                }
                for (ia in nif.interfaceAddresses) {
                    val addr = ia.address as? Inet4Address ?: continue
                    val prefix = ia.networkPrefixLength.toInt()
                    if (prefix !in 1..32) continue
                    val b = addr.address
                    val ipInt = ((b[0].toInt() and 0xFF) shl 24) or
                        ((b[1].toInt() and 0xFF) shl 16) or
                        ((b[2].toInt() and 0xFF) shl 8) or
                        (b[3].toInt() and 0xFF)
                    val mask = if (prefix == 32) -1 else (-1 shl (32 - prefix))
                    out.add(Pair(ipInt and mask, prefix))
                }
            }
        } catch (_: Exception) {
        }
        return out
    }

    private fun parseIpv4Cidr(raw: String): Pair<Int, Int>? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.startsWith("#")) return null
        val parts = trimmed.split('/', limit = 2)
        val ipParts = parts[0].trim().split('.')
        if (ipParts.size != 4) return null
        val octets = ipParts.map { it.toIntOrNull() ?: return null }
        if (octets.any { it !in 0..255 }) return null
        val prefix = if (parts.size == 2) parts[1].trim().toIntOrNull() ?: return null else 32
        if (prefix !in 1..32) return null
        val ipInt = (octets[0] shl 24) or (octets[1] shl 16) or (octets[2] shl 8) or octets[3]
        val mask = if (prefix == 32) -1 else (-1 shl (32 - prefix))
        return Pair(ipInt and mask, prefix)
    }

    private fun ipv4CidrsOverlap(a: Pair<Int, Int>, b: Pair<Int, Int>): Boolean {
        val minPrefix = minOf(a.second, b.second)
        val mask = if (minPrefix == 32) -1 else (-1 shl (32 - minPrefix))
        return (a.first and mask) == (b.first and mask)
    }

    private fun ipv4ToString(ipInt: Int): String =
        "${(ipInt ushr 24) and 0xFF}.${(ipInt ushr 16) and 0xFF}.${(ipInt ushr 8) and 0xFF}.${ipInt and 0xFF}"
}
