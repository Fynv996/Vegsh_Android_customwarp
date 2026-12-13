package com.vegsh.vpn.ui

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.vegsh.vpn.R
import com.vegsh.vpn.data.AppEntry
import com.vegsh.vpn.data.PerAppMode
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.data.SmartSplitRoutes
import com.vegsh.vpn.databinding.FragmentPerAppBinding
import com.vegsh.vpn.databinding.ItemAppEntryBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class PerAppFragment : Fragment() {

    private var _binding: FragmentPerAppBinding? = null
    private val binding get() = _binding!!

    private lateinit var store: PrefsStore
    private lateinit var adapter: AppListAdapter

    private var allApps: List<AppEntry> = emptyList()
    private val checkedPackages = mutableSetOf<String>()
    private var searchQuery: String = ""

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        _binding = FragmentPerAppBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        store = PrefsStore(requireContext())
        checkedPackages.clear()
        checkedPackages.addAll(store.getCheckedPackages())

        setupModeRadioGroup()

        adapter = AppListAdapter(requireContext().packageManager) { pkg, checked ->
            if (checked) checkedPackages.add(pkg) else checkedPackages.remove(pkg)
            store.setCheckedPackages(checkedPackages)
            updateCheckedCounter()
        }

        binding.rvApps.layoutManager = LinearLayoutManager(requireContext())
        binding.rvApps.adapter = adapter

        binding.etSearchApp.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                searchQuery = s?.toString().orEmpty().trim()
                applyFilter()
            }
            override fun afterTextChanged(s: Editable?) {}
        })

        binding.cbShowSystemApps.setOnCheckedChangeListener { _, _ -> applyFilter() }
        binding.cbOnlyChecked.setOnCheckedChangeListener { _, _ -> applyFilter() }

        updateCheckedCounter()
        loadInstalledApps()
    }

    private fun setupModeRadioGroup() {
        when (store.getPerAppMode()) {
            PerAppMode.BYPASS_CHECKED -> binding.rbBypassChecked.isChecked = true
            PerAppMode.PROXY_CHECKED -> binding.rbProxyChecked.isChecked = true
            PerAppMode.GLOBAL_ALL -> binding.rbGlobalAll.isChecked = true
            PerAppMode.SMART_SPLIT -> binding.rbSmartSplit.isChecked = true
        }
        updateSmartSplitHint(store.getPerAppMode())
        binding.rgPerAppMode.setOnCheckedChangeListener { _, checkedId ->
            val mode = when (checkedId) {
                R.id.rbProxyChecked -> PerAppMode.PROXY_CHECKED
                R.id.rbGlobalAll -> PerAppMode.GLOBAL_ALL
                R.id.rbSmartSplit -> PerAppMode.SMART_SPLIT
                else -> PerAppMode.BYPASS_CHECKED
            }
            store.setPerAppMode(mode)
            updateSmartSplitHint(mode)
        }
    }

    /**
     * 智能分流与「勾选应用」无关（它按目标 IP 分流，对所有应用统一生效），
     * 所以选中时给一条醒目说明，避免用户以为还得去下面勾应用才生效。
     */
    private fun updateSmartSplitHint(mode: PerAppMode) {
        val isSmart = mode == PerAppMode.SMART_SPLIT
        binding.tvSmartSplitHint.visibility = if (isSmart) View.VISIBLE else View.GONE
        if (isSmart) {
            val dnsNote = if (store.isSmartSplitCnDnsFirst()) {
                "DNS 国内优先"
            } else {
                "DNS 国外优先"
            }
            binding.tvSmartSplitHint.text =
                "智能分流已启用（排除 ${SmartSplitRoutes.CN_V4_COUNT} 条国内 IPv4 + " +
                    "${SmartSplitRoutes.CN_V6_COUNT} 条国内 IPv6 网段 · $dnsNote）· " +
                    "全部流量先进 VPN 隧道，再把这些国内网段摘出来走本机真实出口；" +
                    "IPv4 与 IPv6 都参与分流，下方勾选列表在此模式下不生效，所有应用统一按此规则分流"
        }
    }

    private fun loadInstalledApps() {
        val ctx = requireContext().applicationContext
        val selfPkg = ctx.packageName
        viewLifecycleOwner.lifecycleScope.launch {
            val loaded = withContext(Dispatchers.IO) {
                val pm = ctx.packageManager
                val apps = pm.getInstalledApplications(PackageManager.GET_META_DATA)
                apps.asSequence()
                    .filter { it.packageName != selfPkg }
                    .map { info ->
                        val isSys = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                        val label = try {
                            pm.getApplicationLabel(info).toString()
                        } catch (_: Throwable) {
                            info.packageName
                        }
                        AppEntry(
                            packageName = info.packageName,
                            label = label,
                            isSystemApp = isSys,
                            isChecked = checkedPackages.contains(info.packageName)
                        )
                    }
                    .sortedWith(
                        compareByDescending<AppEntry> { it.isChecked }
                            .thenBy { it.isSystemApp }
                            .thenBy(String.CASE_INSENSITIVE_ORDER) { it.label }
                    )
                    .toList()
            }
            if (_binding == null) return@launch
            allApps = loaded
            applyFilter()
        }
    }

    private fun applyFilter() {
        val showSys = binding.cbShowSystemApps.isChecked
        val onlyChecked = binding.cbOnlyChecked.isChecked
        val q = searchQuery.lowercase()

        val filtered = allApps.asSequence()
            .map { it.copy(isChecked = checkedPackages.contains(it.packageName)) }
            .filter { showSys || !it.isSystemApp || it.isChecked }
            .filter { !onlyChecked || it.isChecked }
            .filter {
                q.isEmpty() ||
                    it.label.lowercase().contains(q) ||
                    it.packageName.lowercase().contains(q)
            }
            .toList()

        adapter.submitList(filtered)
    }

    private fun updateCheckedCounter() {
        binding.tvCheckedCount.text = "已选 ${checkedPackages.size}"
    }

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }

    private class AppListAdapter(
        private val pm: PackageManager,
        private val onToggle: (String, Boolean) -> Unit
    ) : RecyclerView.Adapter<AppListAdapter.VH>() {

        private var items: MutableList<AppEntry> = mutableListOf()
        private val iconCache = mutableMapOf<String, Drawable?>()

        fun submitList(list: List<AppEntry>) {
            items = list.toMutableList()
            notifyDataSetChanged()
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val b = ItemAppEntryBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            return VH(b)
        }

        override fun onBindViewHolder(holder: VH, position: Int) {
            val item = items[position]
            holder.binding.tvAppName.text = item.label
            holder.binding.tvPackageName.text = item.packageName
            holder.binding.tvSysBadge.visibility = if (item.isSystemApp) View.VISIBLE else View.GONE

            val icon = iconCache.getOrPut(item.packageName) {
                try {
                    pm.getApplicationIcon(item.packageName)
                } catch (_: Throwable) {
                    null
                }
            }
            if (icon != null) {
                holder.binding.ivAppIcon.setImageDrawable(icon)
            } else {
                holder.binding.ivAppIcon.setImageResource(R.drawable.ic_vegsh_launcher)
            }

            holder.binding.cbAppSelected.setOnCheckedChangeListener(null)
            holder.binding.cbAppSelected.isChecked = item.isChecked

            val toggle = { newChecked: Boolean ->
                items[holder.bindingAdapterPosition] = item.copy(isChecked = newChecked)
                onToggle(item.packageName, newChecked)
            }

            holder.binding.cbAppSelected.setOnCheckedChangeListener { _, isChecked ->
                toggle(isChecked)
            }
            holder.itemView.setOnClickListener {
                holder.binding.cbAppSelected.isChecked = !holder.binding.cbAppSelected.isChecked
            }
        }

        override fun getItemCount(): Int = items.size

        class VH(val binding: ItemAppEntryBinding) : RecyclerView.ViewHolder(binding.root)
    }
}
