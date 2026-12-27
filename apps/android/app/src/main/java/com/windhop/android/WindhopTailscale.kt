package com.windhop.android

import android.content.Context
import android.os.Build
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.Inet4Address
import java.net.NetworkInterface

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
 * JNI bridge to the embedded Go `tsnet` shared library (`libwindhop_tsnet.so`).
 *
 * Runs a userspace WireGuard/Tailscale node inside the same process as [WindhopVpnService]
 * (whose UID is excluded via `addDisallowedApplication`, guaranteeing zero VPN routing loops)
 * and exposes a local loopback SOCKS5 endpoint consumed by Rust `windhop-engine`.
 */
object WindhopTailscale {
    private const val TAG = "WindhopTailscale"

    @Volatile
    private var loaded = false

    init {
        try {
            System.loadLibrary("windhop_tsnet")
            loaded = true
        } catch (e: UnsatisfiedLinkError) {
            Log.w(TAG, "libwindhop_tsnet.so not packaged in this build: ${e.message}")
            loaded = false
        }
    }

    fun isAvailable(): Boolean = loaded

    @JvmStatic
    private external fun nativeStart(
        controlUrl: String,
        authKey: String,
        hostname: String,
        stateDir: String
    ): String

    @JvmStatic
    private external fun nativeStop()

    @JvmStatic
    private external fun nativeStatusJson(): String

    @JvmStatic
    private external fun nativeUpdateInterfaces(ifacesJson: String)

    @JvmStatic
    private external fun nativeOnNetworkChanged()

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
     * Starts embedded `tsnet` and returns its local loopback SOCKS5 address (`127.0.0.1:<port>`).
     */
    fun start(
        context: Context,
        controlUrl: String,
        authKey: String,
        hostname: String
    ): Result<String> {
        if (!loaded) {
            return Result.failure(IllegalStateException("当前安装包未内置 Tailscale 模块"))
        }
        updateInterfaces()
        val dir = stateDir(context).apply { mkdirs() }
        val host = hostname.trim().ifEmpty { defaultHostname() }
        val raw = nativeStart(controlUrl.trim(), authKey.trim(), host, dir.absolutePath)
        return try {
            val obj = JSONObject(raw)
            if (obj.optBoolean("ok", false)) {
                val addr = obj.optString("socks_addr", "")
                if (addr.isNotEmpty()) {
                    Result.success(addr)
                } else {
                    Result.failure(IllegalStateException("Tailscale 未返回本地代理地址"))
                }
            } else {
                Result.failure(IllegalStateException(obj.optString("error", "Tailscale 启动失败")))
            }
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    fun stop() {
        if (!loaded) return
        try {
            nativeStop()
        } catch (e: Exception) {
            Log.w(TAG, "nativeStop error: ${e.message}")
        }
    }

    fun status(): TailscaleStatus {
        if (!loaded) return TailscaleStatus()
        return try {
            val obj = JSONObject(nativeStatusJson())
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
            TailscaleStatus()
        }
    }

    fun updateInterfaces() {
        if (!loaded) return
        try {
            nativeUpdateInterfaces(collectPhysicalInterfacesJson())
        } catch (e: Exception) {
            Log.w(TAG, "updateInterfaces error: ${e.message}")
        }
    }

    fun onNetworkChanged() {
        if (!loaded) return
        updateInterfaces()
        try {
            nativeOnNetworkChanged()
        } catch (e: Exception) {
            Log.w(TAG, "onNetworkChanged error: ${e.message}")
        }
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
