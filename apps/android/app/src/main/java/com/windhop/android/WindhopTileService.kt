package com.windhop.android

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

/**
 * Android Quick Settings Tile (dropdown status-bar control panel) for 1-tap connect/disconnect.
 */
class WindhopTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        WindhopController.init(this)
        syncTileState()
    }

    override fun onClick() {
        super.onClick()
        WindhopController.init(this)
        val uiState = WindhopController.state.value
        if (uiState.connected) {
            WindhopController.stopVpn(this)
            syncTileState(forceInactive = true)
            return
        }

        val activeNode = uiState.config.activeNode()
        if (activeNode == null || !activeNode.isValid) {
            openMainActivity()
            return
        }

        // If Android VPN consent hasn't been granted yet, open MainActivity to request it
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            openMainActivity(autoConnect = true)
            return
        }

        WindhopController.startVpn(this)
        syncTileState(forceActive = true)
    }

    private fun openMainActivity(autoConnect: Boolean = false) {
        val intent = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            if (autoConnect) putExtra(MainActivity.EXTRA_AUTO_CONNECT, true)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pi = PendingIntent.getActivity(
                this, 100, intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            startActivityAndCollapse(pi)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }

    private fun syncTileState(forceActive: Boolean = false, forceInactive: Boolean = false) {
        val tile = qsTile ?: return
        val uiState = WindhopController.state.value
        val node = uiState.config.activeNode()
        val isActive = when {
            forceActive -> true
            forceInactive -> false
            else -> uiState.connected
        }

        tile.state = when {
            node == null -> Tile.STATE_UNAVAILABLE
            isActive -> Tile.STATE_ACTIVE
            else -> Tile.STATE_INACTIVE
        }
        tile.label = getString(R.string.app_name)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when {
                node == null -> getString(R.string.tile_unconfigured)
                isActive -> node.name
                else -> getString(R.string.status_disconnected)
            }
        }
        tile.updateTile()
    }
}
