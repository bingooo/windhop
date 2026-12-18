package com.windhop.android

import org.json.JSONArray
import org.json.JSONObject

/**
 * Direct JNI bridge to the single pure-Rust library (`libwindhop_ffi.so`).
 *
 * Zero `hev-socks5-tunnel`, zero local loopback SOCKS5/HTTP/API ports:
 * `VpnService` hands its raw TUN fd directly to Rust `smoltcp` (`windhop-tun`),
 * which feeds packets straight into `windhop-engine` in memory.
 */
object WindhopCore {
    init {
        System.loadLibrary("windhop_ffi")
    }

    @JvmStatic
    private external fun nativeStartWithTunFd(configJson: String, tunFd: Int, mtu: Int): String

    @JvmStatic
    private external fun nativeStop()

    @JvmStatic
    private external fun nativeIsRunning(): Boolean

    @JvmStatic
    private external fun nativeSwitchNode(server: String, psk: String, sni: String): String

    @JvmStatic
    private external fun nativeSetRouteMode(mode: String): String

    @JvmStatic
    private external fun nativeSetAdblock(enable: Boolean): String

    @JvmStatic
    private external fun nativeStatsJson(): String

    @JvmStatic
    private external fun nativeLogsJson(limit: Int): String

    @JvmStatic
    private external fun nativeClearLogs()

    @JvmStatic
    private external fun nativeUpdateRules(): String

    @JvmStatic
    private external fun nativeProbeLatencyMs(url: String): Long

    @JvmStatic
    private external fun nativeHttpGet(url: String): String

    @JvmStatic
    private external fun nativeDownloadFile(url: String, destPath: String): String

    @JvmStatic
    private external fun nativeVersion(): String

    @JvmStatic
    private external fun nativeOnNetworkChanged()

    /**
     * Starts the Rust core and transfers ownership of [tunFd] to `windhop-tun`.
     * Throws [IllegalStateException] if startup fails (Rust automatically closes [tunFd]).
     */
    fun startWithTunFd(configJson: String, tunFd: Int, mtu: Int = 1500) {
        val err = nativeStartWithTunFd(configJson, tunFd, mtu)
        if (err.isNotEmpty()) {
            throw IllegalStateException(err)
        }
    }

    fun stop() = nativeStop()

    fun isRunning(): Boolean = nativeIsRunning()

    fun switchNode(server: String, psk: String, sni: String = "") {
        val err = nativeSwitchNode(server, psk, sni)
        if (err.isNotEmpty()) {
            throw IllegalStateException(err)
        }
    }

    fun setRouteMode(mode: String) {
        val err = nativeSetRouteMode(mode)
        if (err.isNotEmpty()) {
            throw IllegalStateException(err)
        }
    }

    fun setAdblock(enable: Boolean) {
        val err = nativeSetAdblock(enable)
        if (err.isNotEmpty()) {
            throw IllegalStateException(err)
        }
    }

    fun statsJson(): JSONObject {
        return try {
            JSONObject(nativeStatsJson())
        } catch (_: Exception) {
            JSONObject().put("running", false)
        }
    }

    fun logsJson(limit: Int = 200): JSONArray {
        return try {
            JSONArray(nativeLogsJson(limit))
        } catch (_: Exception) {
            JSONArray()
        }
    }

    fun clearLogs() = nativeClearLogs()

    fun updateRules(): JSONObject {
        return JSONObject(nativeUpdateRules())
    }

    fun probeLatencyMs(url: String = "https://www.google.com/generate_204"): Long {
        return nativeProbeLatencyMs(url)
    }

    fun httpGet(url: String): String {
        val res = JSONObject(nativeHttpGet(url))
        if (!res.optBoolean("ok", false)) {
            throw IllegalStateException(res.optString("error", "HTTP GET failed"))
        }
        return res.optString("body", "")
    }

    fun downloadFile(url: String, destPath: String) {
        val err = nativeDownloadFile(url, destPath)
        if (err.isNotEmpty()) {
            throw IllegalStateException(err)
        }
    }

    fun version(): String = nativeVersion()

    fun onNetworkChanged() = nativeOnNetworkChanged()
}
