package com.windhop.android

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.Settings
import androidx.core.content.FileProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File

data class UpdateInfo(
    val tagName: String,
    val versionName: String,
    val versionCode: Int,
    val releaseNotes: String,
    val downloadUrl: String,
    val assetName: String,
    val assetSize: Long,
    val isNewer: Boolean
)

/**
 * In-app GitHub Release updater powered directly by Rust `WindhopCore.httpGet` / `downloadFile`.
 *
 * Works with ZERO local SOCKS5/HTTP proxy ports — automatically tunnels through the active
 * Windhop QUIC/TLS transport when connected (or falls back to direct when disconnected).
 */
class AppUpdater(private val context: Context) {

    companion object {
        private const val GITHUB_LATEST_RELEASE_URL =
            "https://api.github.com/repos/bingooo/windhop/releases/latest"
    }

    fun canRequestPackageInstalls(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.packageManager.canRequestPackageInstalls()
        } else {
            true
        }
    }

    suspend fun checkForUpdate(): UpdateInfo? = withContext(Dispatchers.IO) {
        val jsonStr = WindhopCore.httpGet(GITHUB_LATEST_RELEASE_URL)
        val releaseObj = JSONObject(jsonStr)

        val tagName = releaseObj.optString("tag_name", "").trim()
        val body = releaseObj.optString("body", "").trim()
        val assetsArray = releaseObj.optJSONArray("assets") ?: return@withContext null

        val supportedAbis = Build.SUPPORTED_ABIS ?: emptyArray()
        var selectedAsset: JSONObject? = null

        for (abi in supportedAbis) {
            for (i in 0 until assetsArray.length()) {
                val asset = assetsArray.getJSONObject(i)
                val name = asset.optString("name", "")
                if (name.endsWith(".apk", ignoreCase = true) && name.contains(abi, ignoreCase = true)) {
                    selectedAsset = asset
                    break
                }
            }
            if (selectedAsset != null) break
        }

        if (selectedAsset == null) {
            for (i in 0 until assetsArray.length()) {
                val asset = assetsArray.getJSONObject(i)
                val name = asset.optString("name", "")
                if (name.endsWith(".apk", ignoreCase = true)) {
                    selectedAsset = asset
                    break
                }
            }
        }
        val chosen = selectedAsset ?: return@withContext null

        val assetName = chosen.optString("name", "")
        val downloadUrl = chosen.optString("browser_download_url", "")
        val assetSize = chosen.optLong("size", 0L)

        val legacyVersionRegex = Regex("Windhop_v([0-9.]+)_(\\d+)_.*\\.apk", RegexOption.IGNORE_CASE)
        val match = legacyVersionRegex.find(assetName)
        val remoteVersionName: String
        val remoteVersionCode: Int
        if (match != null) {
            remoteVersionName = match.groupValues[1]
            remoteVersionCode = match.groupValues[2].toIntOrNull() ?: 0
        } else {
            remoteVersionName = tagName.removePrefix("v").removePrefix("V")
            remoteVersionCode = 0
        }

        val isNewer = if (remoteVersionCode > 0 && BuildConfig.VERSION_CODE > 0) {
            remoteVersionCode > BuildConfig.VERSION_CODE
        } else {
            isSemverGreater(remoteVersionName, BuildConfig.VERSION_NAME)
        }

        UpdateInfo(
            tagName = tagName,
            versionName = remoteVersionName,
            versionCode = remoteVersionCode,
            releaseNotes = body,
            downloadUrl = downloadUrl,
            assetName = assetName,
            assetSize = assetSize,
            isNewer = isNewer
        )
    }

    suspend fun downloadApk(updateInfo: UpdateInfo): File = withContext(Dispatchers.IO) {
        val downloadDir =
            context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS) ?: context.filesDir
        val destFile = File(downloadDir, updateInfo.assetName)
        WindhopCore.downloadFile(updateInfo.downloadUrl, destFile.absolutePath)
        destFile
    }

    fun installApk(apkFile: File) {
        if (!apkFile.exists()) return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            if (!context.packageManager.canRequestPackageInstalls()) {
                val intent = Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES).apply {
                    data = Uri.parse("package:${context.packageName}")
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                context.startActivity(intent)
                return
            }
        }
        val apkUri = FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            apkFile
        )
        val installIntent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(apkUri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(installIntent)
    }

    private fun isSemverGreater(v1: String, v2: String): Boolean {
        val parts1 = v1.split(".").mapNotNull { it.toIntOrNull() }
        val parts2 = v2.split(".").mapNotNull { it.toIntOrNull() }
        val maxLen = maxOf(parts1.size, parts2.size)
        for (i in 0 until maxLen) {
            val n1 = parts1.getOrElse(i) { 0 }
            val n2 = parts2.getOrElse(i) { 0 }
            if (n1 > n2) return true
            if (n1 < n2) return false
        }
        return false
    }
}
