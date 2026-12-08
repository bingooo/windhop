package com.windhop.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat

/**
 * Builds and updates the live status-bar foreground notification showing:
 * - Active node name in title (`Windhop · <Node>`)
 * - Real-time speeds / channel / RTT / routing mode in subtitle (paused while screen is off)
 * - Quick actions right from the shade: `断开` and `智能 / 全局` mode toggle
 */
object VpnNotificationManager {
    const val CHANNEL_ID = "windhop_vpn_status"
    const val NOTIFICATION_ID = 1001

    fun ensureChannel(context: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val existing = nm.getNotificationChannel(CHANNEL_ID)
            if (existing == null) {
                val channel = NotificationChannel(
                    CHANNEL_ID,
                    context.getString(R.string.notification_channel_name),
                    NotificationManager.IMPORTANCE_LOW
                ).apply {
                    description = context.getString(R.string.notification_channel_desc)
                    setShowBadge(false)
                    enableLights(false)
                    enableVibration(false)
                }
                nm.createNotificationChannel(channel)
            }
        }
    }

    fun build(context: Context, telemetry: LiveTelemetry? = null): Notification {
        ensureChannel(context)
        val uiState = WindhopController.state.value
        val node = uiState.config.activeNode()
        val settings = uiState.config.settings
        val t = telemetry ?: uiState.telemetry

        val title = if (node != null) {
            "Windhop · ${node.name}"
        } else {
            context.getString(R.string.service_running)
        }

        val modeLabel = WindhopController.routeModeLabel(settings.routeMode)
        val contentText = if (settings.showSpeedInNotification && uiState.connected) {
            val down = WindhopController.formatBytes(t.downBps) + "/s"
            val up = WindhopController.formatBytes(t.upBps) + "/s"
            val rttPart = if (t.rttMs != null) " · ${t.channel} ${t.rttMs}ms" else " · ${t.channel}"
            "↓ $down  ↑ $up$rttPart · $modeLabel"
        } else {
            val host = node?.server ?: ""
            if (host.isNotEmpty()) "$host · $modeLabel" else modeLabel
        }

        val openIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
        }
        val openPi = PendingIntent.getActivity(
            context, 0, openIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val disconnectIntent = Intent(context, WindhopVpnService::class.java).apply {
            action = WindhopVpnService.ACTION_DISCONNECT
        }
        val disconnectPi = PendingIntent.getService(
            context, 1, disconnectIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val nextMode = if (settings.routeMode == "rule") "global" else "rule"
        val nextModeLabel = if (nextMode == "global") "切全局" else "切智能"
        val modeIntent = Intent(context, WindhopVpnService::class.java).apply {
            action = WindhopVpnService.ACTION_CYCLE_MODE
        }
        val modePi = PendingIntent.getService(
            context, 2, modeIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        return NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_status_windhop)
            .setContentTitle(title)
            .setContentText(contentText)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setContentIntent(openPi)
            .addAction(0, nextModeLabel, modePi)
            .addAction(0, context.getString(R.string.service_disconnect), disconnectPi)
            .build()
    }

    fun refreshNow(context: Context, telemetry: LiveTelemetry? = null) {
        if (!WindhopController.state.value.connected) return
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIFICATION_ID, build(context, telemetry))
    }
}
