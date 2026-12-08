package com.windhop.android

import android.content.res.ColorStateList
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ImageView
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.core.content.ContextCompat
import androidx.core.widget.ImageViewCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.navigation.fragment.findNavController
import com.google.android.material.button.MaterialButton
import com.google.android.material.button.MaterialButtonToggleGroup
import com.google.android.material.card.MaterialCardView
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class HomeFragment : Fragment() {

    private var suppressModeCallback = false
    private var probingLatency = false

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View = inflater.inflate(R.layout.fragment_home, container, false)

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        val heroCard = view.findViewById<MaterialCardView>(R.id.hero_card)
        val heroLogo = view.findViewById<View>(R.id.hero_logo_container)
        val ivHeroLogo = view.findViewById<ImageView>(R.id.iv_hero_logo)
        val tvStatusTitle = view.findViewById<TextView>(R.id.tv_status_title)
        val tvChannelPill = view.findViewById<TextView>(R.id.tv_channel_pill)
        val rowActiveNode = view.findViewById<View>(R.id.row_active_node)
        val tvActiveNodeName = view.findViewById<TextView>(R.id.tv_active_node_name)
        val tvActiveNodeHost = view.findViewById<TextView>(R.id.tv_active_node_host)
        val tvSwitchHint = view.findViewById<TextView>(R.id.tv_switch_node_hint)
        val btnToggle = view.findViewById<MaterialButton>(R.id.btn_toggle_vpn)
        val modeGroup = view.findViewById<MaterialButtonToggleGroup>(R.id.route_mode_toggle)
        val tvLogsSummary = view.findViewById<TextView>(R.id.tv_logs_summary)
        val tvLatencyValue = view.findViewById<TextView>(R.id.tv_latency_value)
        val pbLatency = view.findViewById<ProgressBar>(R.id.pb_latency)

        rowActiveNode.setOnClickListener {
            showQuickNodePicker()
        }

        val triggerToggle: () -> Unit = {
            val st = WindhopController.state.value
            if (st.connected || st.connecting) {
                WindhopController.stopVpn(requireContext())
            } else {
                val node = st.config.activeNode()
                if (node == null || !node.isValid) {
                    Toast.makeText(requireContext(), R.string.windhop_need_config, Toast.LENGTH_SHORT).show()
                    (activity as? MainActivity)?.switchToNodesTab()
                } else {
                    (activity as? MainActivity)?.requestVpnConnect()
                }
            }
        }
        heroLogo.setOnClickListener { triggerToggle() }
        btnToggle.setOnClickListener { triggerToggle() }

        modeGroup.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (!isChecked || suppressModeCallback) return@addOnButtonCheckedListener
            val mode = when (checkedId) {
                R.id.btn_mode_global -> "global"
                R.id.btn_mode_direct -> "direct"
                else -> "rule"
            }
            WindhopController.setRouteMode(mode)
        }

        view.findViewById<View>(R.id.row_logs).setOnClickListener {
            findNavController().navigate(R.id.action_home_to_logs)
        }

        view.findViewById<View>(R.id.row_latency).setOnClickListener {
            if (probingLatency) return@setOnClickListener
            if (!WindhopController.state.value.connected) {
                Toast.makeText(requireContext(), R.string.service_stopped, Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            probingLatency = true
            tvLatencyValue.visibility = View.GONE
            pbLatency.visibility = View.VISIBLE
            viewLifecycleOwner.lifecycleScope.launch {
                val ms = withContext(Dispatchers.IO) {
                    WindhopCore.probeLatencyMs("https://www.google.com/generate_204")
                }
                probingLatency = false
                if (!isAdded) return@launch
                pbLatency.visibility = View.GONE
                tvLatencyValue.visibility = View.VISIBLE
                if (ms >= 0) {
                    tvLatencyValue.text = "$ms ms"
                    tvLatencyValue.setTextColor(
                        ContextCompat.getColor(requireContext(), R.color.status_connected)
                    )
                } else {
                    tvLatencyValue.text = getString(R.string.delay_test_fail)
                    tvLatencyValue.setTextColor(
                        ContextCompat.getColor(requireContext(), R.color.tag_reject_fg)
                    )
                }
            }
        }

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    WindhopController.state.collect { st ->
                        val ctx = requireContext()
                        val node = st.config.activeNode()

                        if (node != null) {
                            tvActiveNodeName.text = node.name
                            tvActiveNodeHost.text = node.server
                            tvActiveNodeHost.visibility = View.VISIBLE
                            tvSwitchHint.text = if (st.config.nodes.size > 1) "切换 ›" else "节点 ›"
                        } else {
                            tvActiveNodeName.text = getString(R.string.windhop_need_config)
                            tvActiveNodeHost.visibility = View.GONE
                            tvSwitchHint.text = "添加 ›"
                        }

                        when {
                            st.connecting -> {
                                heroLogo.setBackgroundResource(R.drawable.bg_hero_logo_idle)
                                ImageViewCompat.setImageTintList(
                                    ivHeroLogo,
                                    ColorStateList.valueOf(ContextCompat.getColor(ctx, R.color.hero_badge_idle_fg))
                                )
                                tvStatusTitle.text = getString(R.string.status_connecting)
                                tvStatusTitle.setTextColor(ContextCompat.getColor(ctx, R.color.status_idle))
                                btnToggle.text = getString(R.string.service_disconnect)
                                btnToggle.setIconResource(R.drawable.ic_close_24)
                                val disBg = ColorStateList.valueOf(ContextCompat.getColor(ctx, R.color.button_disable))
                                val disFg = ColorStateList.valueOf(ContextCompat.getColor(ctx, R.color.button_disable_fg))
                                btnToggle.backgroundTintList = disBg
                                btnToggle.setTextColor(disFg)
                                btnToggle.iconTint = disFg
                            }
                            st.connected -> {
                                heroLogo.setBackgroundResource(R.drawable.bg_hero_logo_active)
                                ImageViewCompat.setImageTintList(
                                    ivHeroLogo,
                                    ColorStateList.valueOf(ContextCompat.getColor(ctx, R.color.hero_badge_active_fg))
                                )
                                heroCard.setCardBackgroundColor(
                                    ContextCompat.getColor(ctx, R.color.home_card_background_color_active)
                                )
                                tvStatusTitle.text = getString(R.string.status_connected)
                                tvStatusTitle.setTextColor(ContextCompat.getColor(ctx, R.color.status_connected))
                                btnToggle.text = getString(R.string.service_disconnect)
                                btnToggle.setIconResource(R.drawable.ic_close_24)
                                val disBg = ColorStateList.valueOf(ContextCompat.getColor(ctx, R.color.button_disable))
                                val disFg = ColorStateList.valueOf(ContextCompat.getColor(ctx, R.color.button_disable_fg))
                                btnToggle.backgroundTintList = disBg
                                btnToggle.setTextColor(disFg)
                                btnToggle.iconTint = disFg
                                tvChannelPill.visibility = View.VISIBLE

                                val t = st.telemetry
                                val ccPart = t.activeCc?.let { " · ${it.uppercase()}" } ?: ""
                                val rttStr = if (t.rttMs != null) " · ${t.rttMs} ms" else ""
                                tvChannelPill.text = "${t.channel}$ccPart$rttStr"

                                tvLogsSummary.text = if (t.rejectedConns > 0) {
                                    "直连 ${t.directConns} · 代理 ${t.proxyConns} · 拦截 ${t.rejectedConns}"
                                } else {
                                    "直连 ${t.directConns} · 代理 ${t.proxyConns}"
                                }
                            }
                            else -> {
                                heroLogo.setBackgroundResource(R.drawable.bg_hero_logo_idle)
                                ImageViewCompat.setImageTintList(
                                    ivHeroLogo,
                                    ColorStateList.valueOf(ContextCompat.getColor(ctx, R.color.hero_badge_idle_fg))
                                )
                                heroCard.setCardBackgroundColor(
                                    ContextCompat.getColor(ctx, R.color.home_card_background_color)
                                )
                                tvStatusTitle.text = getString(R.string.status_disconnected)
                                tvStatusTitle.setTextColor(ContextCompat.getColor(ctx, R.color.status_idle))
                                btnToggle.text = getString(R.string.service_connect)
                                btnToggle.setIconResource(R.drawable.ic_outline_play_arrow_24)
                                val enBg = ColorStateList.valueOf(ContextCompat.getColor(ctx, R.color.brand_primary))
                                val enFg = ColorStateList.valueOf(ContextCompat.getColor(ctx, R.color.brand_on_primary))
                                btnToggle.backgroundTintList = enBg
                                btnToggle.setTextColor(enFg)
                                btnToggle.iconTint = enFg
                                tvChannelPill.visibility = View.GONE
                                tvLatencyValue.visibility = View.GONE
                                tvLogsSummary.setText(R.string.live_logs_summary)
                            }
                        }

                        val targetBtn = when (st.config.settings.routeMode) {
                            "global" -> R.id.btn_mode_global
                            "direct" -> R.id.btn_mode_direct
                            else -> R.id.btn_mode_rule
                        }
                        if (modeGroup.checkedButtonId != targetBtn) {
                            suppressModeCallback = true
                            modeGroup.check(targetBtn)
                            suppressModeCallback = false
                        }
                    }
                }

                // Foreground telemetry refresh (direct in-memory JNI read, zero HTTP)
                launch {
                    while (isActive) {
                        if (WindhopController.state.value.connected) {
                            withContext(Dispatchers.IO) {
                                WindhopController.pollTelemetryOnce()
                            }
                        }
                        delay(1500)
                    }
                }
            }
        }
    }

    private fun showQuickNodePicker() {
        val st = WindhopController.state.value
        val nodes = st.config.nodes
        if (nodes.isEmpty()) {
            (activity as? MainActivity)?.switchToNodesTab()
            return
        }
        val activeId = st.config.activeNode()?.id ?: ""
        val labels = nodes.map { "${it.name}\n${it.server}" }.toTypedArray()
        val checkedIdx = nodes.indexOfFirst { it.id == activeId }.coerceAtLeast(0)

        MaterialAlertDialogBuilder(requireContext())
            .setTitle("选择节点")
            .setSingleChoiceItems(labels, checkedIdx) { dialog, which ->
                val chosen = nodes[which]
                if (chosen.id != activeId) {
                    WindhopController.selectNode(chosen.id) { err ->
                        activity?.runOnUiThread {
                            Toast.makeText(requireContext(), err, Toast.LENGTH_SHORT).show()
                        }
                    }
                    val msg = if (st.connected) "已热切换至 ${chosen.name}" else "已选中 ${chosen.name}"
                    Toast.makeText(requireContext(), msg, Toast.LENGTH_SHORT).show()
                }
                dialog.dismiss()
            }
            .setNeutralButton("管理节点") { _, _ ->
                (activity as? MainActivity)?.switchToNodesTab()
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }
}
