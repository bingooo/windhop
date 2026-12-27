package com.windhop.android

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.UUID

data class NodeProfile(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val server: String, // unified `host:port`
    val psk: String,
    val sni: String = ""
) {
    val isValid: Boolean
        get() = server.isNotBlank() && psk.isNotBlank() && server.contains(":")
}

data class AppSettings(
    val activeNodeId: String = "",
    val routeMode: String = "rule",         // rule | global | direct
    val transport: String = "auto",         // auto | quic | tcp
    val congestion: String = "auto",        // auto | brutal | bbr
    val maxRxMbps: Int = 60,
    val maxTxMbps: Int = 30,
    val enableAdblock: Boolean = false,
    val appProxyMode: String = "bypass",    // bypass | proxy
    val selectedApps: Set<String> = emptySet(),
    val showSystemApps: Boolean = false,
    val directDomains: String = "",
    val proxyDomains: String = "",
    val showSpeedInNotification: Boolean = false,
    val autoStartOnBoot: Boolean = false,
    val tailscaleEnabled: Boolean = false,
    val tailscaleControlUrl: String = "",
    val tailscaleAuthKey: String = "",
    val tailscaleHostname: String = "",
    val tailscaleSubnets: String = ""
)

data class WindhopConfig(
    val nodes: List<NodeProfile> = emptyList(),
    val settings: AppSettings = AppSettings()
) {
    fun activeNode(): NodeProfile? {
        if (nodes.isEmpty()) return null
        return nodes.find { it.id == settings.activeNodeId } ?: nodes.first()
    }
}

/**
 * Single clean JSON configuration store (`filesDir/windhop_config.json`).
 */
class ConfigStore(private val context: Context) {
    private val configFile = File(context.filesDir, "windhop_config.json")
    private val lock = Any()
    @Volatile
    private var cached: WindhopConfig = load()

    fun current(): WindhopConfig = cached

    fun update(transform: (WindhopConfig) -> WindhopConfig): WindhopConfig {
        synchronized(lock) {
            val next = transform(cached)
            cached = next
            persist(next)
            return next
        }
    }

    fun upsertNode(node: NodeProfile, activate: Boolean = false): WindhopConfig {
        return update { cfg ->
            val list = cfg.nodes.toMutableList()
            val idx = list.indexOfFirst { it.id == node.id }
            if (idx >= 0) {
                list[idx] = node
            } else {
                list.add(node)
            }
            val nextActive = if (activate || cfg.settings.activeNodeId.isBlank()) {
                node.id
            } else {
                cfg.settings.activeNodeId
            }
            cfg.copy(
                nodes = list,
                settings = cfg.settings.copy(activeNodeId = nextActive)
            )
        }
    }

    fun deleteNode(nodeId: String): WindhopConfig {
        return update { cfg ->
            val list = cfg.nodes.filterNot { it.id == nodeId }
            val nextActive = if (cfg.settings.activeNodeId == nodeId) {
                list.firstOrNull()?.id ?: ""
            } else {
                cfg.settings.activeNodeId
            }
            cfg.copy(
                nodes = list,
                settings = cfg.settings.copy(activeNodeId = nextActive)
            )
        }
    }

    fun selectNode(nodeId: String): WindhopConfig {
        return update { cfg ->
            cfg.copy(settings = cfg.settings.copy(activeNodeId = nodeId))
        }
    }

    fun updateSettings(transform: (AppSettings) -> AppSettings): WindhopConfig {
        return update { cfg -> cfg.copy(settings = transform(cfg.settings)) }
    }

    /**
     * Builds the listener-free `EngineConfig` JSON consumed by `WindhopCore.startWithTunFd`.
     */
    fun buildEngineConfigJson(
        cfg: WindhopConfig = cached,
        tailscaleSocks5: String? = null,
        tailscaleToken: String? = null,
        tailscaleCidrs: List<String> = emptyList()
    ): String? {
        val node = cfg.activeNode() ?: return null
        if (!node.isValid) return null
        val s = cfg.settings

        val directDomains = JSONArray()
        val directCidrs = JSONArray()
        s.directDomains.lineSequence().map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .forEach { item ->
                if (isIpOrCidr(item)) directCidrs.put(normalizeCidr(item)) else directDomains.put(item)
            }

        val proxyDomains = JSONArray()
        val proxyCidrs = JSONArray()
        s.proxyDomains.lineSequence().map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .forEach { item ->
                if (isIpOrCidr(item)) proxyCidrs.put(normalizeCidr(item)) else proxyDomains.put(item)
            }

        val rulesDir = File(context.filesDir, "rules").apply { mkdirs() }
        val routing = JSONObject().apply {
            put("mode", s.routeMode)
            put("builtin_cn", true)
            put("sniffing", true)
            put("enable_adblock", s.enableAdblock)
            put("rules_dir", rulesDir.absolutePath)
            put("auto_update_rules", true)
            put("direct_domains", directDomains)
            put("proxy_domains", proxyDomains)
            put("direct_cidrs", directCidrs)
            put("proxy_cidrs", proxyCidrs)
            if (!tailscaleSocks5.isNullOrBlank() && tailscaleCidrs.isNotEmpty()) {
                put("tailscale_socks5", tailscaleSocks5)
                if (!tailscaleToken.isNullOrBlank()) {
                    put("tailscale_token", tailscaleToken)
                }
                put("tailscale_cidrs", JSONArray(tailscaleCidrs))
            }
        }

        val dns = JSONObject().apply {
            // Keep Android VPN IPv4-only so direct domestic connections never stall on broken-IPv6 Wi-Fi
            put("filter_aaaa", true)
        }

        return JSONObject().apply {
            put("server", node.server.trim())
            if (node.sni.isNotBlank()) put("sni", node.sni.trim())
            put("psk", node.psk.trim())
            put("transport", s.transport)
            put("congestion", s.congestion)
            put("max_rx_mbps", s.maxRxMbps.coerceAtLeast(1))
            put("max_tx_mbps", s.maxTxMbps.coerceAtLeast(1))
            put("log_level", "info")
            put("routing", routing)
            put("dns", dns)
        }.toString()
    }

    private fun load(): WindhopConfig {
        if (configFile.exists()) {
            try {
                return parseJson(configFile.readText())
            } catch (_: Exception) {
            }
        }
        return WindhopConfig()
    }

    private fun persist(cfg: WindhopConfig) {
        val root = JSONObject().apply {
            val nodesArr = JSONArray()
            cfg.nodes.forEach { n ->
                nodesArr.put(JSONObject().apply {
                    put("id", n.id)
                    put("name", n.name)
                    put("server", n.server)
                    put("psk", n.psk)
                    put("sni", n.sni)
                })
            }
            put("nodes", nodesArr)
            put("settings", JSONObject().apply {
                val s = cfg.settings
                put("activeNodeId", s.activeNodeId)
                put("routeMode", s.routeMode)
                put("transport", s.transport)
                put("congestion", s.congestion)
                put("maxRxMbps", s.maxRxMbps)
                put("maxTxMbps", s.maxTxMbps)
                put("enableAdblock", s.enableAdblock)
                put("appProxyMode", s.appProxyMode)
                put("selectedApps", JSONArray(s.selectedApps.toList()))
                put("showSystemApps", s.showSystemApps)
                put("directDomains", s.directDomains)
                put("proxyDomains", s.proxyDomains)
                put("showSpeedInNotification", s.showSpeedInNotification)
                put("autoStartOnBoot", s.autoStartOnBoot)
                put("tailscaleEnabled", s.tailscaleEnabled)
                put("tailscaleControlUrl", s.tailscaleControlUrl)
                put("tailscaleAuthKey", s.tailscaleAuthKey)
                put("tailscaleHostname", s.tailscaleHostname)
                put("tailscaleSubnets", s.tailscaleSubnets)
            })
        }
        val tmp = File(context.filesDir, "windhop_config.json.tmp")
        tmp.writeText(root.toString(2))
        if (!tmp.renameTo(configFile)) {
            tmp.copyTo(configFile, overwrite = true)
            tmp.delete()
        }
    }

    private fun parseJson(raw: String): WindhopConfig {
        val root = JSONObject(raw)
        val nodes = mutableListOf<NodeProfile>()
        val arr = root.optJSONArray("nodes") ?: JSONArray()
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            nodes.add(
                NodeProfile(
                    id = o.optString("id", UUID.randomUUID().toString()),
                    name = o.optString("name", "节点 ${i + 1}"),
                    server = o.optString("server", ""),
                    psk = o.optString("psk", ""),
                    sni = o.optString("sni", "")
                )
            )
        }
        val s = root.optJSONObject("settings") ?: JSONObject()
        val apps = mutableSetOf<String>()
        val appsArr = s.optJSONArray("selectedApps") ?: JSONArray()
        for (i in 0 until appsArr.length()) {
            apps.add(appsArr.getString(i))
        }
        val settings = AppSettings(
            activeNodeId = s.optString("activeNodeId", nodes.firstOrNull()?.id ?: ""),
            routeMode = s.optString("routeMode", "rule"),
            transport = s.optString("transport", "auto"),
            congestion = s.optString("congestion", "auto"),
            maxRxMbps = s.optInt("maxRxMbps", 60),
            maxTxMbps = s.optInt("maxTxMbps", 30),
            enableAdblock = s.optBoolean("enableAdblock", false),
            appProxyMode = s.optString("appProxyMode", "bypass"),
            selectedApps = apps,
            showSystemApps = s.optBoolean("showSystemApps", false),
            directDomains = s.optString("directDomains", ""),
            proxyDomains = s.optString("proxyDomains", ""),
            showSpeedInNotification = s.optBoolean("showSpeedInNotification", false),
            autoStartOnBoot = s.optBoolean("autoStartOnBoot", false),
            tailscaleEnabled = s.optBoolean("tailscaleEnabled", false),
            tailscaleControlUrl = s.optString("tailscaleControlUrl", ""),
            tailscaleAuthKey = s.optString("tailscaleAuthKey", ""),
            tailscaleHostname = s.optString("tailscaleHostname", ""),
            tailscaleSubnets = s.optString("tailscaleSubnets", "")
        )
        return WindhopConfig(nodes = nodes, settings = settings)
    }

    private fun isIpOrCidr(s: String): Boolean {
        val base = s.substringBefore("/")
        return base.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$"))
    }

    private fun normalizeCidr(s: String): String {
        return if (s.contains("/")) s else "$s/32"
    }
}
