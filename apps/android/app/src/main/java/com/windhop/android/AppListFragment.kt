package com.windhop.android

import android.Manifest
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Bundle
import android.view.LayoutInflater
import android.view.Menu
import android.view.MenuInflater
import android.view.MenuItem
import android.view.View
import android.view.ViewGroup
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.ProgressBar
import android.widget.Spinner
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.SearchView
import androidx.core.view.MenuHost
import androidx.core.view.MenuProvider
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.Collator
import java.util.Locale

class AppListFragment : Fragment() {
    private lateinit var recyclerView: RecyclerView
    private lateinit var adapter: AppListAdapter
    private lateinit var progressBar: ProgressBar

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        val view = inflater.inflate(R.layout.fragment_app_list, container, false)
        recyclerView = view.findViewById(R.id.recyclerView)
        recyclerView.layoutManager = LinearLayoutManager(requireContext())
        progressBar = view.findViewById(R.id.progressBar)

        val currentMode = WindhopController.store.current().settings.appProxyMode
        adapter = AppListAdapter(requireContext(), lifecycleScope)
        recyclerView.recycledViewPool.setMaxRecycledViews(0, 100)
        recyclerView.adapter = adapter

        val modeSpinner = view.findViewById<Spinner>(R.id.spinnerRoutingMode)
        val modes = arrayOf(
            getString(R.string.routing_mode_bypass),
            getString(R.string.routing_mode_proxy)
        )
        val spinnerAdapter = ArrayAdapter(requireContext(), android.R.layout.simple_spinner_item, modes)
        spinnerAdapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item)
        modeSpinner.adapter = spinnerAdapter

        if (currentMode == "proxy") {
            modeSpinner.setSelection(1)
            (requireActivity() as? AppCompatActivity)?.supportActionBar?.setTitle(R.string.applist_title_proxy)
        } else {
            modeSpinner.setSelection(0)
            (requireActivity() as? AppCompatActivity)?.supportActionBar?.setTitle(R.string.applist_title)
        }

        modeSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, v: View?, position: Int, id: Long) {
                val mode = if (position == 1) "proxy" else "bypass"
                val titleRes = if (position == 1) R.string.applist_title_proxy else R.string.applist_title
                (requireActivity() as? AppCompatActivity)?.supportActionBar?.setTitle(titleRes)

                if (WindhopController.store.current().settings.appProxyMode != mode) {
                    WindhopController.updateSettings(restartVpnIfConnected = true) {
                        it.copy(appProxyMode = mode)
                    }
                }
            }

            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        loadAppList()
        return view
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        val menuHost: MenuHost = requireActivity()
        menuHost.addMenuProvider(object : MenuProvider {
            override fun onCreateMenu(menu: Menu, menuInflater: MenuInflater) {
                menuInflater.inflate(R.menu.menu_applist, menu)
                menu.findItem(R.id.action_show_system_apps)?.isChecked =
                    WindhopController.store.current().settings.showSystemApps

                val searchItem = menu.findItem(R.id.action_search)
                val searchView = searchItem?.actionView as? SearchView
                searchView?.queryHint = getString(R.string.search_hint)
                searchView?.setOnQueryTextListener(object : SearchView.OnQueryTextListener {
                    override fun onQueryTextSubmit(query: String?): Boolean {
                        adapter.filter(query.orEmpty())
                        return true
                    }

                    override fun onQueryTextChange(newText: String?): Boolean {
                        adapter.filter(newText.orEmpty())
                        return true
                    }
                })
                searchItem?.setOnActionExpandListener(object : MenuItem.OnActionExpandListener {
                    override fun onMenuItemActionExpand(item: MenuItem): Boolean = true
                    override fun onMenuItemActionCollapse(item: MenuItem): Boolean {
                        adapter.filter("")
                        return true
                    }
                })
            }

            override fun onMenuItemSelected(menuItem: MenuItem): Boolean {
                return when (menuItem.itemId) {
                    R.id.action_show_system_apps -> {
                        val next = !menuItem.isChecked
                        menuItem.isChecked = next
                        WindhopController.updateSettings(restartVpnIfConnected = false) {
                            it.copy(showSystemApps = next)
                        }
                        loadAppList()
                        true
                    }
                    else -> false
                }
            }
        }, viewLifecycleOwner, Lifecycle.State.RESUMED)
    }

    private fun loadAppList() {
        val appContext = context?.applicationContext ?: return
        lifecycleScope.launch {
            progressBar.visibility = View.VISIBLE
            val appList = withContext(Dispatchers.IO) {
                getInstalledApps(appContext)
            }
            if (isAdded) {
                adapter.setAppList(appList)
                progressBar.visibility = View.GONE
            }
        }
    }

    private fun getInstalledApps(context: Context): List<AppInfoItem> {
        val pm = context.packageManager
        val settings = WindhopController.store.current().settings
        val showSystem = settings.showSystemApps
        val selectedApps = settings.selectedApps
        val selfPkg = context.packageName

        val packages = pm.getInstalledPackages(
            PackageManager.MATCH_UNINSTALLED_PACKAGES
                or PackageManager.GET_PERMISSIONS
                or PackageManager.GET_PROVIDERS
                or PackageManager.GET_META_DATA
        )

        val filtered = packages.filter { pkg ->
            val appInfo = pkg.applicationInfo ?: return@filter false
            val isSystem = (appInfo.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0
            val hasInternet = pkg.requestedPermissions?.contains(Manifest.permission.INTERNET) == true
            val keep = if (showSystem) (isSystem || hasInternet) else (!isSystem && hasInternet)
            keep && pkg.packageName != selfPkg
        }

        val items = filtered.map { pkg ->
            val label = pkg.applicationInfo?.loadLabel(pm)?.toString() ?: pkg.packageName
            AppInfoItem(packageInfo = pkg, label = label)
        }

        val collator = Collator.getInstance(Locale.getDefault())
        return items.sortedWith(
            compareBy<AppInfoItem> { !selectedApps.contains(it.packageName) }
                .thenComparator { a, b -> collator.compare(a.label, b.label) }
        )
    }
}
