package com.windhop.android

import android.os.Build
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.navigation.fragment.findNavController
import com.google.android.material.bottomsheet.BottomSheetDialog
import com.google.android.material.button.MaterialButton
import com.google.android.material.button.MaterialButtonToggleGroup
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.materialswitch.MaterialSwitch
import com.google.android.material.textfield.TextInputEditText
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.Locale

class SettingsFragment : Fragment() {

    private var suppressCallbacks = false
    private var updatingRules = false
    private var checkingUpdate = false
    private var pendingInstallApk: File? = null
    private lateinit var updater: AppUpdater

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View = inflater.inflate(R.layout.fragment_settings, container, false)

    override fun onResume() {
        super.onResume()
        pendingInstallApk?.let { file ->
            if (::updater.isInitialized && updater.canRequestPackageInstalls() && file.exists()) {
                val apk = file
                pendingInstallApk = null
                updater.installApk(apk)
            }
        }
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        updater = AppUpdater(requireContext())

        val tvAppRouting = view.findViewById<TextView>(R.id.tv_app_routing_summary)
        val tvAdblockSummary = view.findViewById<TextView>(R.id.tv_adblock_summary)
        val swAdblock = view.findViewById<MaterialSwitch>(R.id.sw_adblock)
        val tvDomains = view.findViewById<TextView>(R.id.tv_domains_summary)
        val tvRulesSummary = view.findViewById<TextView>(R.id.tv_rules_summary)
        val pbRules = view.findViewById<ProgressBar>(R.id.pb_update_rules)
        val tvTailscaleSummary = view.findViewById<TextView>(R.id.tv_tailscale_summary)
        val tvTransportSummary = view.findViewById<TextView>(R.id.tv_transport_summary)
        val swNotifSpeed = view.findViewById<MaterialSwitch>(R.id.sw_notif_speed)
        val swBootStart = view.findViewById<MaterialSwitch>(R.id.sw_boot_start)
        val tvUpdateSummary = view.findViewById<TextView>(R.id.tv_update_summary)
        val pbUpdate = view.findViewById<ProgressBar>(R.id.pb_update)

        tvUpdateSummary.text =
            getString(R.string.current_version, BuildConfig.VERSION_NAME, BuildConfig.VERSION_CODE)

        view.findViewById<View>(R.id.row_app_routing).setOnClickListener {
            findNavController().navigate(R.id.action_settings_to_applist)
        }

        // Use OnClickListener (never OnCheckedChangeListener) so Fragment view-state
        // restoration when navigating back to Settings NEVER fires spurious toasts or writes!
        swAdblock.setOnClickListener {
            val isChecked = swAdblock.isChecked
            val st = WindhopController.state.value
            WindhopController.setAdblock(isChecked)
            if (isChecked && st.connected && st.telemetry.rejectDomains < 10_000) {
                Toast.makeText(requireContext(), "广告拦截已开启，正在后台同步完整规则库", Toast.LENGTH_SHORT).show()
            }
        }

        view.findViewById<View>(R.id.row_custom_domains).setOnClickListener {
            showCustomDomainsDialog()
        }

        view.findViewById<View>(R.id.row_update_rules).setOnClickListener {
            if (updatingRules) return@setOnClickListener
            if (!WindhopController.state.value.connected) {
                Toast.makeText(requireContext(), R.string.service_stopped, Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            updatingRules = true
            pbRules.visibility = View.VISIBLE
            viewLifecycleOwner.lifecycleScope.launch {
                val res = withContext(Dispatchers.IO) { WindhopCore.updateRules() }
                updatingRules = false
                if (!isAdded) return@launch
                pbRules.visibility = View.GONE
                if (res.optBoolean("ok", false)) {
                    val bytes = res.optJSONObject("report")?.optLong("total_bytes", 0L) ?: 0L
                    Toast.makeText(
                        requireContext(),
                        "规则更新成功 (${WindhopController.formatBytes(bytes)})",
                        Toast.LENGTH_SHORT
                    ).show()
                    withContext(Dispatchers.IO) { WindhopController.pollTelemetryOnce() }
                } else {
                    Toast.makeText(
                        requireContext(),
                        "更新失败: ${res.optString("error", "未知错误")}",
                        Toast.LENGTH_LONG
                    ).show()
                }
            }
        }

        view.findViewById<View>(R.id.row_tailscale_settings).setOnClickListener {
            showTailscaleDialog()
        }

        view.findViewById<View>(R.id.row_transport_settings).setOnClickListener {
            showTransportSheet()
        }

        swNotifSpeed.setOnClickListener {
            val isChecked = swNotifSpeed.isChecked
            WindhopController.updateSettings(restartVpnIfConnected = false) {
                it.copy(showSpeedInNotification = isChecked)
            }
        }

        swBootStart.setOnClickListener {
            val isChecked = swBootStart.isChecked
            WindhopController.updateSettings(restartVpnIfConnected = false) {
                it.copy(autoStartOnBoot = isChecked)
            }
        }

        view.findViewById<View>(R.id.row_check_update).setOnClickListener {
            performUpdateCheck(tvUpdateSummary, pbUpdate)
        }

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                WindhopController.state.collect { st ->
                    val s = st.config.settings
                    suppressCallbacks = true

                    val appCount = s.selectedApps.size
                    tvAppRouting.text = if (s.appProxyMode == "proxy") {
                        getString(R.string.proxied_app_list, appCount.toString())
                    } else {
                        getString(R.string.skipped_app_list, appCount.toString())
                    }

                    if (swAdblock.isChecked != s.enableAdblock) swAdblock.isChecked = s.enableAdblock
                    tvAdblockSummary.text = formatAdblockSummary(s.enableAdblock, st.connected, st.telemetry)

                    val directCnt = countRuleLines(s.directDomains)
                    val proxyCnt = countRuleLines(s.proxyDomains)
                    tvDomains.text = if (directCnt == 0 && proxyCnt == 0) {
                        "暂未添加"
                    } else {
                        "直连 $directCnt 条 · 代理 $proxyCnt 条"
                    }

                    if (st.connected && st.telemetry.ruleDomains > 0) {
                        val domStr = formatCount(st.telemetry.ruleDomains)
                        val verPart = st.telemetry.rulesVersion?.let { " · v$it" } ?: ""
                        val timePart = if (st.telemetry.rulesUpdatedAtMs > 0L) {
                            val fmt = java.text.SimpleDateFormat("MM-dd HH:mm", Locale.getDefault())
                            " · 更新于 ${fmt.format(java.util.Date(st.telemetry.rulesUpdatedAtMs))}"
                        } else {
                            ""
                        }
                        tvRulesSummary.text = "已加载 $domStr 域名 · ${st.telemetry.cnCidrs} 国内 IP$verPart$timePart"
                    } else {
                        tvRulesSummary.text = "点击立即同步国内外域名与 IP 库"
                    }

                    val trLabel = when (s.transport) {
                        "quic" -> "QUIC"
                        "tcp" -> "TCP"
                        else -> "Auto"
                    }
                    val ccLabel = when (s.congestion) {
                        "bbr" -> "BBR"
                        "brutal" -> "Brutal (${s.maxRxMbps}/${s.maxTxMbps} Mbps)"
                        else -> "Auto (${s.maxRxMbps}/${s.maxTxMbps} Mbps)"
                    }
                    tvTransportSummary.text = "$trLabel · $ccLabel"
                    tvTailscaleSummary.text = formatTailscaleSummary(s, st.connected)

                    if (swNotifSpeed.isChecked != s.showSpeedInNotification) {
                        swNotifSpeed.isChecked = s.showSpeedInNotification
                    }
                    if (swBootStart.isChecked != s.autoStartOnBoot) {
                        swBootStart.isChecked = s.autoStartOnBoot
                    }

                    suppressCallbacks = false
                }
            }
        }
    }

    private fun formatAdblockSummary(enabled: Boolean, connected: Boolean, t: LiveTelemetry): String {
        if (!enabled) return "关闭"
        if (!connected) return "已开启 · 连接后自动拦截广告与追踪域名"
        val rulesText = when {
            t.rejectDomains >= 10_000 -> "${formatCount(t.rejectDomains)} 条规则"
            t.rejectDomains > 0 -> "内置 ${t.rejectDomains} 条（正在同步完整库…）"
            else -> "准备中…"
        }
        return if (t.rejectedConns > 0) {
            "已生效 · $rulesText · 已拦截 ${t.rejectedConns} 次"
        } else {
            "已生效 · $rulesText"
        }
    }

    private fun formatCount(n: Long): String =
        if (n >= 10_000) String.format(Locale.US, "%.1f万", n / 10_000.0) else n.toString()

    private fun countRuleLines(raw: String): Int =
        raw.lineSequence().map { it.trim() }.count { it.isNotEmpty() && !it.startsWith("#") }

    private fun formatTailscaleSummary(s: AppSettings, vpnConnected: Boolean): String {
        if (!s.tailscaleEnabled) return "未启用 · 支持 Headscale 与远端内网自动分流"
        if (!WindhopTailscale.isAvailable(requireContext())) return "当前安装包未内置 Tailscale 模块"
        if (!vpnConnected) return "已启用 · 连接 VPN 后自动组网并发现子网"
        return "已启用 · 自动发现子网 · 点击查看状态"
    }

    private fun showTailscaleDialog() {
        val ctx = requireContext()
        val s = WindhopController.store.current().settings
        val pad = (20 * resources.displayMetrics.density).toInt()
        val scroll = androidx.core.widget.NestedScrollView(ctx)
        val layout = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad / 2, pad, 0)
        }
        scroll.addView(layout)

        val tvStatus = TextView(ctx).apply {
            text = if (WindhopController.state.value.connected && s.tailscaleEnabled) {
                "状态：正在查询…"
            } else {
                ""
            }
            textSize = 13f
            setPadding(0, 0, 0, pad / 2)
            visibility = if (text.isNotEmpty()) View.VISIBLE else View.GONE
        }
        layout.addView(tvStatus)
        if (WindhopController.state.value.connected && s.tailscaleEnabled) {
            viewLifecycleOwner.lifecycleScope.launch {
                val tsStatus = withContext(Dispatchers.IO) { WindhopTailscale.status() }
                if (!isAdded) return@launch
                if (tsStatus.running || tsStatus.lastError.isNotEmpty()) {
                    tvStatus.text = buildString {
                        if (tsStatus.connected) {
                            append("状态：已连接 (${tsStatus.selfIp}) · ${tsStatus.peerCount} 个节点")
                        } else if (tsStatus.lastError.isNotEmpty()) {
                            append("状态：${tsStatus.lastError}")
                        } else {
                            append("状态：${tsStatus.backendState.ifEmpty { "连接中…" }}")
                        }
                        if (tsStatus.subnetRoutes.isNotEmpty()) {
                            append("\n远端广播网段：${tsStatus.subnetRoutes.joinToString(", ")}")
                        }
                    }
                    tvStatus.visibility = View.VISIBLE
                } else {
                    tvStatus.visibility = View.GONE
                }
            }
        }

        val swEnable = MaterialSwitch(ctx).apply {
            text = "启用 Tailscale 组网"
            textSize = 15f
            isChecked = s.tailscaleEnabled
        }
        layout.addView(swEnable)

        val lblUrl = TextView(ctx).apply {
            text = "控制服务器 URL（可选，留空使用官方 Tailscale）"
            textSize = 13f
            setPadding(0, pad / 2, 0, 0)
        }
        val etUrl = EditText(ctx).apply {
            setText(s.tailscaleControlUrl)
            hint = "例如：https://headscale.example.com"
            textSize = 14f
            typeface = android.graphics.Typeface.DEFAULT
            isSingleLine = true
        }

        val lblKey = TextView(ctx).apply {
            text = "预认证密钥 Auth Key（首次注册后可留空）"
            textSize = 13f
            setPadding(0, pad / 2, 0, 0)
        }
        val etKey = EditText(ctx).apply {
            setText(s.tailscaleAuthKey)
            hint = "tskey-auth-... 或 Headscale PreAuthKey"
            textSize = 14f
            inputType = android.text.InputType.TYPE_CLASS_TEXT or
                android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
            typeface = android.graphics.Typeface.DEFAULT
            isSingleLine = true
        }

        val lblSubnets = TextView(ctx).apply {
            text = "额外远端网段 CIDR（可选，留空自动发现，本地 Wi-Fi 自动避让）"
            textSize = 13f
            setPadding(0, pad / 2, 0, 0)
        }
        val etSubnets = EditText(ctx).apply {
            setText(s.tailscaleSubnets)
            hint = "通常留空即可；需要补充时每行填一个 CIDR"
            textSize = 14f
            typeface = android.graphics.Typeface.DEFAULT
            minLines = 1
            maxLines = 3
            isSingleLine = false
        }

        val lblHost = TextView(ctx).apply {
            text = "设备名称（可选）"
            textSize = 13f
            setPadding(0, pad / 2, 0, 0)
        }
        val etHost = EditText(ctx).apply {
            setText(s.tailscaleHostname)
            hint = WindhopTailscale.defaultHostname()
            textSize = 14f
            typeface = android.graphics.Typeface.DEFAULT
            isSingleLine = true
        }

        layout.addView(lblUrl)
        layout.addView(etUrl)
        layout.addView(lblKey)
        layout.addView(etKey)
        layout.addView(lblSubnets)
        layout.addView(etSubnets)
        layout.addView(lblHost)
        layout.addView(etHost)

        MaterialAlertDialogBuilder(ctx)
            .setTitle("Tailscale 组网设置")
            .setView(scroll)
            .setPositiveButton(R.string.save) { _, _ ->
                val enabled = swEnable.isChecked
                val url = etUrl.text.toString().trim()
                val key = etKey.text.toString().trim()
                val subnets = etSubnets.text.toString().trim()
                val host = etHost.text.toString().trim()

                if (enabled && key.isEmpty() && !WindhopTailscale.hasSavedState(ctx)) {
                    Toast.makeText(ctx, "首次启用请填写 Auth Key", Toast.LENGTH_LONG).show()
                    return@setPositiveButton
                }
                val controlChanged = url != s.tailscaleControlUrl
                if (controlChanged) {
                    WindhopTailscale.clearSavedState(ctx)
                }

                WindhopController.updateSettings(restartVpnIfConnected = true) {
                    it.copy(
                        tailscaleEnabled = enabled,
                        tailscaleControlUrl = url,
                        tailscaleAuthKey = key,
                        tailscaleSubnets = subnets,
                        tailscaleHostname = host
                    )
                }
                Toast.makeText(ctx, "Tailscale 设置已保存", Toast.LENGTH_SHORT).show()
            }
            .setNeutralButton("重置节点") { _, _ ->
                WindhopTailscale.clearSavedState(ctx)
                Toast.makeText(ctx, "已清除 Tailscale 节点状态，重连后将使用 Auth Key 重新注册", Toast.LENGTH_LONG).show()
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun showTransportSheet() {
        val ctx = requireContext()
        val s = WindhopController.store.current().settings
        val sheet = BottomSheetDialog(ctx)
        val content = LayoutInflater.from(ctx).inflate(R.layout.sheet_transport_settings, null)

        val tgTransport = content.findViewById<MaterialButtonToggleGroup>(R.id.tg_transport)
        val tgCongestion = content.findViewById<MaterialButtonToggleGroup>(R.id.tg_congestion)
        val etRx = content.findViewById<TextInputEditText>(R.id.et_max_rx)
        val etTx = content.findViewById<TextInputEditText>(R.id.et_max_tx)
        val btnCancel = content.findViewById<MaterialButton>(R.id.btn_transport_cancel)
        val btnSave = content.findViewById<MaterialButton>(R.id.btn_transport_save)

        tgTransport.check(
            when (s.transport) {
                "quic" -> R.id.btn_tr_quic
                "tcp" -> R.id.btn_tr_tcp
                else -> R.id.btn_tr_auto
            }
        )
        tgCongestion.check(
            when (s.congestion) {
                "brutal" -> R.id.btn_cc_brutal
                "bbr" -> R.id.btn_cc_bbr
                else -> R.id.btn_cc_auto
            }
        )
        etRx.setText(s.maxRxMbps.toString())
        etTx.setText(s.maxTxMbps.toString())

        btnCancel.setOnClickListener { sheet.dismiss() }
        btnSave.setOnClickListener {
            val transport = when (tgTransport.checkedButtonId) {
                R.id.btn_tr_quic -> "quic"
                R.id.btn_tr_tcp -> "tcp"
                else -> "auto"
            }
            val congestion = when (tgCongestion.checkedButtonId) {
                R.id.btn_cc_brutal -> "brutal"
                R.id.btn_cc_bbr -> "bbr"
                else -> "auto"
            }
            val rx = etRx.text?.toString()?.toIntOrNull()?.coerceIn(1, 2000) ?: s.maxRxMbps
            val tx = etTx.text?.toString()?.toIntOrNull()?.coerceIn(1, 2000) ?: s.maxTxMbps

            val changed = transport != s.transport || congestion != s.congestion ||
                rx != s.maxRxMbps || tx != s.maxTxMbps
            if (changed) {
                WindhopController.updateSettings(restartVpnIfConnected = true) {
                    it.copy(
                        transport = transport,
                        congestion = congestion,
                        maxRxMbps = rx,
                        maxTxMbps = tx
                    )
                }
                Toast.makeText(ctx, "传输设置已保存", Toast.LENGTH_SHORT).show()
            }
            sheet.dismiss()
        }

        sheet.setContentView(content)
        sheet.show()
    }

    private fun showCustomDomainsDialog() {
        val ctx = requireContext()
        val s = WindhopController.store.current().settings
        val pad = (20 * resources.displayMetrics.density).toInt()
        val layout = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad / 2, pad, 0)
        }

        val lblDirect = TextView(ctx).apply { text = "自定义直连域名 / CIDR（每行一个）"; textSize = 12f }
        val etDirect = EditText(ctx).apply {
            setText(s.directDomains)
            hint = "例如：example.cn"
            minLines = 3
            maxLines = 5
            isSingleLine = false
        }
        val lblProxy = TextView(ctx).apply {
            text = "自定义代理域名 / CIDR（每行一个）"
            textSize = 12f
            setPadding(0, pad / 2, 0, 0)
        }
        val etProxy = EditText(ctx).apply {
            setText(s.proxyDomains)
            hint = "例如：openai.com"
            minLines = 3
            maxLines = 5
            isSingleLine = false
        }

        layout.addView(lblDirect)
        layout.addView(etDirect)
        layout.addView(lblProxy)
        layout.addView(etProxy)

        MaterialAlertDialogBuilder(ctx)
            .setTitle("自定义分流规则")
            .setView(layout)
            .setPositiveButton(R.string.save) { _, _ ->
                WindhopController.updateSettings(restartVpnIfConnected = true) {
                    it.copy(
                        directDomains = etDirect.text.toString(),
                        proxyDomains = etProxy.text.toString()
                    )
                }
                Toast.makeText(ctx, "自定义规则已保存", Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun performUpdateCheck(tvSummary: TextView, pb: ProgressBar) {
        if (checkingUpdate) return
        checkingUpdate = true
        pb.visibility = View.VISIBLE

        viewLifecycleOwner.lifecycleScope.launch {
            try {
                val info = updater.checkForUpdate()
                checkingUpdate = false
                if (!isAdded) return@launch
                pb.visibility = View.GONE

                if (info == null) {
                    Toast.makeText(requireContext(), R.string.no_matching_abi, Toast.LENGTH_SHORT).show()
                } else if (!info.isNewer) {
                    tvSummary.text = getString(
                        R.string.current_version,
                        BuildConfig.VERSION_NAME,
                        BuildConfig.VERSION_CODE
                    )
                    Toast.makeText(requireContext(), R.string.no_update_available, Toast.LENGTH_SHORT).show()
                } else {
                    tvSummary.text = getString(R.string.new_version_available, info.versionName)
                    showUpdateDialog(info)
                }
            } catch (e: Exception) {
                checkingUpdate = false
                if (!isAdded) return@launch
                pb.visibility = View.GONE
                Toast.makeText(
                    requireContext(),
                    "检查更新失败: ${e.message ?: "请检查网络或先连接 VPN"}",
                    Toast.LENGTH_LONG
                ).show()
            }
        }
    }

    private fun showUpdateDialog(info: UpdateInfo) {
        val ctx = requireContext()
        val msg = buildString {
            append("文件: ${info.assetName}\n")
            append("大小: ${WindhopController.formatBytes(info.assetSize)}\n")
            if (info.releaseNotes.isNotBlank()) {
                append("\n更新日志:\n${info.releaseNotes}")
            }
        }
        MaterialAlertDialogBuilder(ctx)
            .setTitle(getString(R.string.update_dialog_title, info.versionName, info.versionCode))
            .setMessage(msg)
            .setPositiveButton(R.string.update_dialog_btn_download) { _, _ ->
                startApkDownload(info)
            }
            .setNegativeButton(R.string.update_later, null)
            .show()
    }

    private fun startApkDownload(info: UpdateInfo) {
        val ctx = requireContext()
        val dialog = MaterialAlertDialogBuilder(ctx)
            .setTitle(R.string.downloading_update)
            .setMessage("${info.assetName} (${WindhopController.formatBytes(info.assetSize)})")
            .setCancelable(false)
            .create()
        dialog.show()

        viewLifecycleOwner.lifecycleScope.launch {
            try {
                val apkFile = updater.downloadApk(info)
                dialog.dismiss()
                if (!isAdded) return@launch
                Toast.makeText(ctx, R.string.download_success, Toast.LENGTH_SHORT).show()
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !updater.canRequestPackageInstalls()) {
                    pendingInstallApk = apkFile
                    Toast.makeText(ctx, R.string.install_permission_denied, Toast.LENGTH_LONG).show()
                    updater.installApk(apkFile)
                } else {
                    updater.installApk(apkFile)
                }
            } catch (e: Exception) {
                dialog.dismiss()
                if (!isAdded) return@launch
                Toast.makeText(ctx, "下载失败: ${e.message}", Toast.LENGTH_LONG).show()
            }
        }
    }
}
