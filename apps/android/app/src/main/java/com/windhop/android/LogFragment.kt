package com.windhop.android

import android.content.res.ColorStateList
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.button.MaterialButtonToggleGroup
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Live connection & routing log screen reading directly from Rust `WindhopCore.logsJson`
 * via JNI (zero loopback HTTP polling, zero `READ_LOGS` permission).
 */
class LogFragment : Fragment() {
    private lateinit var recyclerView: RecyclerView
    private lateinit var emptyView: TextView
    private lateinit var logAdapter: LogAdapter

    private var allItems: List<LogItem> = emptyList()
    private var currentFilter: String = "all"

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View = inflater.inflate(R.layout.fragment_log, container, false)

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        recyclerView = view.findViewById(R.id.logRecyclerView)
        emptyView = view.findViewById(R.id.tvEmptyLogs)
        logAdapter = LogAdapter()

        recyclerView.layoutManager = LinearLayoutManager(requireContext())
        recyclerView.adapter = logAdapter

        val filterGroup = view.findViewById<MaterialButtonToggleGroup>(R.id.log_filter_toggle)
        filterGroup.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (!isChecked) return@addOnButtonCheckedListener
            currentFilter = when (checkedId) {
                R.id.filter_proxy -> "proxy"
                R.id.filter_direct -> "direct"
                R.id.filter_reject -> "reject"
                else -> "all"
            }
            applyFilter()
        }

        val tvStatus = view.findViewById<TextView>(R.id.tvServiceStatus)
        val tvSpeed = view.findViewById<TextView>(R.id.tvSpeedSummary)
        val tvMeta = view.findViewById<TextView>(R.id.tvMetaSummary)
        val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                var lastHeadTs = -1L
                var lastCount = -1

                while (isActive) {
                    val running = WindhopController.state.value.connected
                    if (running) {
                        val (t, logs) = withContext(Dispatchers.IO) {
                            val tel = WindhopController.pollTelemetryOnce()
                            val arr = WindhopCore.logsJson(200)
                            val parsed = ArrayList<LogItem>(arr.length())
                            for (i in 0 until arr.length()) {
                                val obj = arr.getJSONObject(i)
                                val ts = obj.optLong("ts_ms", 0L)
                                val timeStr = if (ts > 0L) timeFmt.format(Date(ts)) else ""
                                val action = obj.optString("action", "proxy").lowercase(Locale.US)
                                val target = obj.optString("target", "")
                                val sniffed = obj.optString("sniffed", "")
                                val rule = obj.optString("rule", "")
                                val inbound = obj.optString("inbound", "")

                                val host = if (sniffed.isNotEmpty()) sniffed else target
                                val metaParts = ArrayList<String>(3)
                                if (rule.isNotEmpty()) metaParts.add(rule)
                                if (sniffed.isNotEmpty() && target.isNotEmpty() && !target.startsWith(sniffed)) {
                                    metaParts.add(target)
                                }
                                if (inbound.isNotEmpty()) metaParts.add(inbound)
                                parsed.add(LogItem(action, host, metaParts.joinToString(" · "), timeStr, ts))
                            }
                            Pair(tel, parsed)
                        }

                        val rtt = if (t.rttMs == null) "待机" else "${t.rttMs}ms"
                        tvStatus.text = "● ${t.channel} · $rtt"
                        tvStatus.setTextColor(ContextCompat.getColor(requireContext(), R.color.status_connected))
                        tvSpeed.text =
                            "↓ ${WindhopController.formatBytes(t.downBps)}/s  ↑ ${WindhopController.formatBytes(t.upBps)}/s"
                        val ruleLabel = if (t.ruleDomains >= 10000) {
                            String.format(Locale.US, "%.1f万", t.ruleDomains / 10000.0)
                        } else {
                            t.ruleDomains.toString()
                        }
                        tvMeta.text =
                            "直连 ${t.directConns} · 代理 ${t.proxyConns} · DNS ${t.dnsCache} · 规则 $ruleLabel 域"

                        val headTs = logs.firstOrNull()?.tsMs ?: 0L
                        if (logs.size != lastCount || headTs != lastHeadTs) {
                            lastCount = logs.size
                            lastHeadTs = headTs
                            allItems = logs
                            applyFilter()
                        }
                    } else {
                        tvStatus.text = "● 已停止"
                        tvStatus.setTextColor(ContextCompat.getColor(requireContext(), R.color.status_idle))
                        tvSpeed.text = "↓ 0 B/s  ↑ 0 B/s"
                        tvMeta.setText(R.string.log_empty)
                        if (allItems.isNotEmpty()) {
                            allItems = emptyList()
                            applyFilter()
                        } else {
                            emptyView.visibility = View.VISIBLE
                        }
                    }
                    delay(1000)
                }
            }
        }
    }

    private fun applyFilter() {
        val filtered = if (currentFilter == "all") {
            allItems
        } else {
            allItems.filter { it.action.equals(currentFilter, ignoreCase = true) }
        }
        logAdapter.submitList(filtered)
        emptyView.visibility = if (filtered.isEmpty()) View.VISIBLE else View.GONE
    }
}

class LogAdapter : RecyclerView.Adapter<LogAdapter.LogViewHolder>() {
    private var logItems: List<LogItem> = emptyList()

    fun submitList(newList: List<LogItem>) {
        logItems = newList
        notifyDataSetChanged()
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): LogViewHolder {
        val view = LayoutInflater.from(parent.context).inflate(R.layout.item_log, parent, false)
        return LogViewHolder(view)
    }

    override fun onBindViewHolder(holder: LogViewHolder, position: Int) {
        holder.bind(logItems[position])
    }

    override fun getItemCount(): Int = logItems.size

    class LogViewHolder(itemView: View) : RecyclerView.ViewHolder(itemView) {
        private val badgeView: TextView = itemView.findViewById(R.id.logActionBadge)
        private val hostView: TextView = itemView.findViewById(R.id.logHostTextView)
        private val timeView: TextView = itemView.findViewById(R.id.logTimestampTextView)
        private val metaView: TextView = itemView.findViewById(R.id.logMetaTextView)

        fun bind(item: LogItem) {
            val ctx = itemView.context
            badgeView.text = item.action.uppercase(Locale.US)
            val (bgRes, fgRes) = when (item.action) {
                "direct" -> Pair(R.color.tag_direct_bg, R.color.tag_direct_fg)
                "reject" -> Pair(R.color.tag_reject_bg, R.color.tag_reject_fg)
                else -> Pair(R.color.tag_proxy_bg, R.color.tag_proxy_fg)
            }
            badgeView.backgroundTintList = ColorStateList.valueOf(ContextCompat.getColor(ctx, bgRes))
            badgeView.setTextColor(ContextCompat.getColor(ctx, fgRes))

            hostView.text = item.host
            timeView.text = item.time
            metaView.text = item.meta
        }
    }
}

data class LogItem(
    val action: String,
    val host: String,
    val meta: String,
    val time: String,
    val tsMs: Long = 0L
)
