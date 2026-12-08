package com.windhop.android

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        WindhopController.init(context)
        val cfg = WindhopController.store.current()
        if (!cfg.settings.autoStartOnBoot) return
        if (cfg.activeNode()?.isValid != true) return
        if (VpnService.prepare(context) == null) {
            WindhopController.startVpn(context)
        }
    }
}
