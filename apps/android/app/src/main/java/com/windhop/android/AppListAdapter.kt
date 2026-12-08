package com.windhop.android

import android.content.Context
import android.content.pm.PackageInfo
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.CheckBox
import android.widget.ImageView
import android.widget.TextView
import androidx.recyclerview.widget.RecyclerView
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class AppInfoItem(
    val packageInfo: PackageInfo,
    val label: String,
    val packageName: String = packageInfo.packageName
)

class AppListAdapter(
    private val context: Context,
    private val lifecycleScope: CoroutineScope
) : RecyclerView.Adapter<AppListAdapter.AppViewHolder>() {
    private var fullAppList: List<AppInfoItem> = emptyList()
    private var displayedAppList: List<AppInfoItem> = emptyList()
    private var currentQuery: String = ""

    private val selectedApps: MutableSet<String> =
        WindhopController.store.current().settings.selectedApps.toMutableSet()

    fun setAppList(list: List<AppInfoItem>) {
        fullAppList = list
        applyFilter()
    }

    fun filter(query: String) {
        currentQuery = query.trim()
        applyFilter()
    }

    private fun applyFilter() {
        displayedAppList = if (currentQuery.isEmpty()) {
            fullAppList
        } else {
            fullAppList.filter {
                it.label.contains(currentQuery, ignoreCase = true) ||
                    it.packageName.contains(currentQuery, ignoreCase = true)
            }
        }
        notifyDataSetChanged()
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): AppViewHolder {
        val view = LayoutInflater.from(parent.context).inflate(R.layout.item_app, parent, false)
        return AppViewHolder(view)
    }

    override fun onBindViewHolder(holder: AppViewHolder, position: Int) {
        holder.bind(displayedAppList[position])
    }

    override fun getItemCount(): Int = displayedAppList.size

    private fun saveSelectedApps() {
        val copy = selectedApps.toSet()
        WindhopController.updateSettings(restartVpnIfConnected = true) {
            it.copy(selectedApps = copy)
        }
    }

    inner class AppViewHolder(itemView: View) : RecyclerView.ViewHolder(itemView) {
        private val appNameTextView: TextView = itemView.findViewById(R.id.appName)
        private val packageNameTextView: TextView = itemView.findViewById(R.id.packageName)
        private val appIconImageView: ImageView = itemView.findViewById(R.id.appIcon)
        private val checkBox: CheckBox = itemView.findViewById(R.id.checkbox)

        fun bind(appItem: AppInfoItem) {
            packageNameTextView.text = appItem.packageName
            checkBox.isChecked = selectedApps.contains(appItem.packageName)
            appNameTextView.text = appItem.label
            appIconImageView.setImageResource(R.drawable.sync_24px)

            lifecycleScope.launch {
                val icon = withContext(Dispatchers.IO) {
                    appItem.packageInfo.applicationInfo?.loadIcon(context.packageManager)
                }
                if (icon != null) {
                    appIconImageView.setImageDrawable(icon)
                }
            }

            val toggle = {
                val next = !selectedApps.contains(appItem.packageName)
                checkBox.isChecked = next
                if (next) selectedApps.add(appItem.packageName) else selectedApps.remove(appItem.packageName)
                saveSelectedApps()
            }
            checkBox.setOnClickListener {
                if (checkBox.isChecked) selectedApps.add(appItem.packageName) else selectedApps.remove(appItem.packageName)
                saveSelectedApps()
            }
            itemView.setOnClickListener { toggle() }
        }
    }
}
