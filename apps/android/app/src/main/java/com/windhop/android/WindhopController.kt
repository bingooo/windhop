package com.windhop.android

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.service.quicksettings.TileService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.util.Locale

data class LiveTelemetry(
    val channel: String = "QUIC",
    val activeCc: String? = null,
    val rttMs: Long? = null,
    val downBps: Long = 0L,
    val upBps: Long = 0L,
    val totalBytes: Long = 0L,
    val directConns: Long = 0L,
    val proxyConns: Long = 0L,
    val rejectedConns: Long = 0L,
    val dnsCache: Long = 0L,
    val ruleDomains: Long = 0L,
    val rejectDomains: Long = 0L,
    val cnCidrs: Long = 0L,
    val rulesUpdatedAtMs: Long = 0L,
    val rulesVersion: String? = null
)

data class VpnUiState(
    val connected: Boolean = false,
    val connecting: Boolean = false,
    val config: WindhopConfig = WindhopConfig(),
    val telemetry: LiveTelemetry = LiveTelemetry(),
    val lastError: String? = null
)

/**
 * Single-process reactive controller shared by the UI tabs, [WindhopVpnService],
 * [VpnNotificationManager], and [WindhopTileService].
 */
object WindhopController {
    private lateinit var appContext: Context
    lateinit var store: ConfigStore
        private set

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val _state = MutableStateFlow(VpnUiState())
    val state: StateFlow<VpnUiState> = _state.asStateFlow()

    fun init(context: Context) {
        if (::appContext.isInitialized) return
        appContext = context.applicationContext
        store = ConfigStore(appContext)
        _state.value = VpnUiState(
            connected = WindhopCore.isRunning(),
            config = store.current()
        )
    }

    fun refreshConfigFromStore() {
        val cfg = store.current()
        _state.value = _state.value.copy(config = cfg)
        requestTileUpdate()
    }

    fun onServiceStateChanged(connected: Boolean, connecting: Boolean = false, error: String? = null) {
        _state.value = _state.value.copy(
            connected = connected,
            connecting = connecting,
            config = store.current(),
            telemetry = if (connected) _state.value.telemetry else LiveTelemetry(),
            lastError = error
        )
        requestTileUpdate()
    }

    fun pollTelemetryOnce(): LiveTelemetry {
        if (!WindhopCore.isRunning()) {
            val empty = LiveTelemetry()
            if (_state.value.connected) {
                onServiceStateChanged(connected = false)
            }
            return empty
        }
        val json: JSONObject = WindhopCore.statsJson()
        val rulesObj = json.optJSONObject("rules")
        val ruleDomains = if (rulesObj != null) {
            rulesObj.optLong("cn_domains", 0L) + rulesObj.optLong("proxy_domains", 0L)
        } else 0L
        val rejectDomains = rulesObj?.optLong("reject_domains", 0L) ?: 0L
        val cnCidrs = rulesObj?.optLong("cn_cidrs", 0L) ?: 0L
        val rulesUpdatedAtMs = rulesObj?.optLong("updated_at_ms", 0L) ?: 0L
        val rulesVersion = rulesObj?.optString("version", "")?.ifBlank { null }
        val t = LiveTelemetry(
            channel = json.optString("channel", "quic").uppercase(Locale.US),
            activeCc = if (json.isNull("active_cc")) null else json.optString("active_cc", "").ifBlank { null },
            rttMs = if (json.isNull("rtt_ms")) null else json.optLong("rtt_ms"),
            downBps = json.optLong("down_bps", 0L),
            upBps = json.optLong("up_bps", 0L),
            totalBytes = json.optLong("rx_total_bytes", 0L) + json.optLong("tx_total_bytes", 0L),
            directConns = json.optLong("direct_conns", 0L),
            proxyConns = json.optLong("proxy_conns", 0L),
            rejectedConns = json.optLong("rejected_conns", 0L),
            dnsCache = json.optLong("dns_cache_entries", 0L),
            ruleDomains = ruleDomains,
            rejectDomains = rejectDomains,
            cnCidrs = cnCidrs,
            rulesUpdatedAtMs = rulesUpdatedAtMs,
            rulesVersion = rulesVersion
        )
        _state.value = _state.value.copy(
            connected = true,
            connecting = false,
            telemetry = t
        )
        return t
    }

    /**
     * Selects a node and hot-switches it in Rust without dropping the VPN tunnel when running!
     */
    fun selectNode(nodeId: String, onError: ((String) -> Unit)? = null) {
        val nextCfg = store.selectNode(nodeId)
        _state.value = _state.value.copy(config = nextCfg)
        requestTileUpdate()

        val node = nextCfg.activeNode() ?: return
        if (_state.value.connected && WindhopCore.isRunning()) {
            scope.launch {
                try {
                    WindhopCore.switchNode(node.server, node.psk, node.sni)
                    VpnNotificationManager.refreshNow(appContext)
                } catch (e: Exception) {
                    onError?.invoke(e.message ?: "切换节点失败")
                }
            }
        }
    }

    /**
     * Upserts a node; if it's currently active while VPN is running, hot-applies changes immediately!
     */
    fun saveNode(node: NodeProfile, activate: Boolean) {
        val prevActive = store.current().settings.activeNodeId
        val nextCfg = store.upsertNode(node, activate = activate)
        _state.value = _state.value.copy(config = nextCfg)
        requestTileUpdate()

        val isNowActive = nextCfg.settings.activeNodeId == node.id
        if (_state.value.connected && WindhopCore.isRunning() && (isNowActive || prevActive == node.id)) {
            scope.launch {
                try {
                    WindhopCore.switchNode(node.server, node.psk, node.sni)
                    VpnNotificationManager.refreshNow(appContext)
                } catch (_: Exception) {
                }
            }
        }
    }

    fun deleteNode(nodeId: String) {
        val wasActive = store.current().settings.activeNodeId == nodeId
        val nextCfg = store.deleteNode(nodeId)
        _state.value = _state.value.copy(config = nextCfg)
        requestTileUpdate()

        if (_state.value.connected && wasActive) {
            val replacement = nextCfg.activeNode()
            if (replacement != null && replacement.isValid) {
                selectNode(replacement.id)
            } else {
                stopVpn(appContext)
            }
        }
    }

    fun setRouteMode(mode: String) {
        val nextCfg = store.updateSettings { it.copy(routeMode = mode) }
        _state.value = _state.value.copy(config = nextCfg)
        if (_state.value.connected && WindhopCore.isRunning()) {
            scope.launch {
                try {
                    WindhopCore.setRouteMode(mode)
                    VpnNotificationManager.refreshNow(appContext)
                } catch (_: Exception) {
                }
            }
        }
    }

    fun setAdblock(enable: Boolean) {
        val nextCfg = store.updateSettings { it.copy(enableAdblock = enable) }
        _state.value = _state.value.copy(config = nextCfg)
        if (_state.value.connected && WindhopCore.isRunning()) {
            scope.launch {
                try {
                    WindhopCore.setAdblock(enable)
                    pollTelemetryOnce()
                    if (enable) {
                        // Refresh rule counts once the background ~209k reject-list download finishes
                        kotlinx.coroutines.delay(3500)
                        pollTelemetryOnce()
                        kotlinx.coroutines.delay(5000)
                        pollTelemetryOnce()
                    }
                } catch (_: Exception) {
                }
            }
        }
    }

    fun updateSettings(
        restartVpnIfConnected: Boolean = false,
        transform: (AppSettings) -> AppSettings
    ) {
        val nextCfg = store.updateSettings(transform)
        _state.value = _state.value.copy(config = nextCfg)
        if (restartVpnIfConnected && _state.value.connected) {
            restartVpn(appContext)
        } else if (_state.value.connected) {
            val intent = Intent(appContext, WindhopVpnService::class.java).apply {
                action = WindhopVpnService.ACTION_REFRESH_NOTIFICATION
            }
            appContext.startService(intent)
        }
    }

    fun startVpn(context: Context) {
        val intent = Intent(context, WindhopVpnService::class.java).apply {
            action = WindhopVpnService.ACTION_CONNECT
        }
        context.startForegroundService(intent)
    }

    fun stopVpn(context: Context) {
        val intent = Intent(context, WindhopVpnService::class.java).apply {
            action = WindhopVpnService.ACTION_DISCONNECT
        }
        context.startService(intent)
    }

    fun restartVpn(context: Context) {
        val intent = Intent(context, WindhopVpnService::class.java).apply {
            action = WindhopVpnService.ACTION_RECONNECT
        }
        context.startForegroundService(intent)
    }

    fun requestTileUpdate() {
        try {
            TileService.requestListeningState(
                appContext,
                ComponentName(appContext, WindhopTileService::class.java)
            )
        } catch (_: Exception) {
        }
    }

    fun formatBytes(bytes: Long): String {
        if (bytes < 1024L) return "$bytes B"
        val units = arrayOf("KB", "MB", "GB", "TB")
        var v = bytes / 1024.0
        var idx = 0
        while (v >= 1024.0 && idx < units.lastIndex) {
            v /= 1024.0
            idx++
        }
        return String.format(Locale.US, "%.1f %s", v, units[idx])
    }

    fun routeModeLabel(mode: String): String = when (mode) {
        "global" -> "全局"
        "direct" -> "直连"
        else -> "分流"
    }
}
