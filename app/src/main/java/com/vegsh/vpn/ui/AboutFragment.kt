package com.vegsh.vpn.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.vegsh.vpn.BuildConfig
import com.vegsh.vpn.data.AppTheme
import com.vegsh.vpn.data.OpenSourceItem
import com.vegsh.vpn.data.OpenSourceRegistry
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.data.ProxyMode
import com.vegsh.vpn.data.UpdateChecker
import com.vegsh.vpn.data.WarpTransportProtocol
import com.vegsh.vpn.databinding.FragmentAboutBinding
import com.vegsh.vpn.databinding.ItemOpenSourceBinding
import com.vegsh.vpn.vpn.ConnectionState
import com.vegsh.vpn.vpn.DiagLog
import com.vegsh.vpn.vpn.VegshVpnService
import com.vegsh.vpn.vpn.VpnRuntimeState
import kotlinx.coroutines.launch
import java.net.Inet4Address
import java.net.NetworkInterface

class AboutFragment : Fragment() {

    private var _binding: FragmentAboutBinding? = null
    private val binding get() = _binding!!
    private lateinit var store: PrefsStore
    private var isCheckingUpdate: Boolean = false

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        _binding = FragmentAboutBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        store = PrefsStore(requireContext())

        binding.swGoogleConnectivityCheck.isChecked = store.isGoogleConnectivityCheckEnabled()
        binding.swGoogleConnectivityCheck.setOnCheckedChangeListener { _, checked ->
            store.setGoogleConnectivityCheckEnabled(checked)
        }

        // 智能分流优先用国内 DNS（默认开）。改完需要重连才生效，因为 DNS 是建立隧道时下发的。
        binding.swSmartSplitCnDnsFirst.isChecked = store.isSmartSplitCnDnsFirst()
        binding.swSmartSplitCnDnsFirst.setOnCheckedChangeListener { _, checked ->
            store.setSmartSplitCnDnsFirst(checked)
            if (VpnRuntimeState.snapshot.value.state == ConnectionState.CONNECTED) {
                Toast.makeText(requireContext(), "已保存，重连后生效", Toast.LENGTH_SHORT).show()
            }
        }

        setupBeginnerModeSwitch()

        val initialLanEnabled = store.isLanProxyEnabled()
        val initialPort = store.getLanProxyPort()
        binding.swLanProxy.isChecked = initialLanEnabled
        binding.etLanProxyPort.setText(initialPort.toString())
        refreshLanProxyUi(initialLanEnabled, initialPort)

        binding.swLanProxy.setOnCheckedChangeListener { _, checked ->
            store.setLanProxyEnabled(checked)
            val port = store.getLanProxyPort()
            refreshLanProxyUi(checked, port)
            syncLanProxyToServiceIfConnected()
        }

        binding.btnApplyLanPort.setOnClickListener {
            val parsed = binding.etLanProxyPort.text?.toString()?.trim()?.toIntOrNull()
            if (parsed == null || parsed !in 1024..65535) {
                Toast.makeText(requireContext(), "端口范围 1024-65535", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            store.setLanProxyPort(parsed)
            refreshLanProxyUi(binding.swLanProxy.isChecked, parsed)
            syncLanProxyToServiceIfConnected()
            Toast.makeText(requireContext(), "已保存端口 $parsed", Toast.LENGTH_SHORT).show()
        }

        binding.tvLanProxyAddress.setOnClickListener {
            val addr = binding.tvLanProxyAddress.text?.toString().orEmpty()
            if (addr.isNotBlank()) {
                val cm = requireContext().getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("Vegsh LAN Proxy", addr))
                Toast.makeText(requireContext(), "已复制 $addr", Toast.LENGTH_SHORT).show()
            }
        }

        binding.tvAboutVersion.text = "v${BuildConfig.VERSION_NAME}"
        setupThemeSwitch()
        binding.tvAboutRepoLink.text = UpdateChecker.GITHUB_REPO_URL

        val openRepo = {
            UpdateChecker.openUrl(requireContext(), UpdateChecker.GITHUB_REPO_URL)
        }
        binding.tvAboutRepoLink.setOnClickListener { openRepo() }
        binding.btnOpenGithubRepo.setOnClickListener { openRepo() }
        binding.btnCheckUpdateAbout.setOnClickListener { checkForUpdates() }
        binding.btnExportDiag.setOnClickListener { exportDiag() }

        binding.rvOpenSource.layoutManager = LinearLayoutManager(requireContext())
        binding.rvOpenSource.adapter = OpenSourceAdapter(OpenSourceRegistry.items) { url ->
            UpdateChecker.openUrl(requireContext(), url)
        }
    }

    private fun exportDiag() {
        val ctx = requireContext()
        DiagLog.init(ctx)
        // 导出前补几条「当下」的现场，前面的运行记录可能已经滚过缓冲。
        DiagLog.logNow("ui", "用户手动导出诊断")
        DiagLog.logNow("ui", "当前连接状态=${VpnRuntimeState.snapshot.value?.state}")
        appendNetworkSnapshot(ctx)
        val name = DiagLog.export()
        if (name == null) {
            Toast.makeText(ctx, "导出失败：无法写入 Download", Toast.LENGTH_LONG).show()
            return
        }
        Toast.makeText(ctx, "已导出到 Download/$name", Toast.LENGTH_LONG).show()
        binding.tvDiagHint.text = "上次导出：Download/$name（${DiagLog.dump().lines().size} 行）"
    }

    /**
     * 把「系统当前有哪些网络、哪些带 VPN 标记」记下来。
     *
     * 这一段是判断 bindSocket 能否成功的直接依据：如果这里列不出 TRANSPORT_VPN，
     * 说明 establish() 之后也没拿到 Network，而不仅是时机问题。
     */
    private fun appendNetworkSnapshot(ctx: Context) {
        try {
            val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager
            if (cm == null) {
                DiagLog.log("net", "取不到 ConnectivityManager")
                return
            }
            val nets = cm.allNetworks
            DiagLog.log("net", "allNetworks 共 ${nets.size} 个")
            for (n in nets) {
                val caps = cm.getNetworkCapabilities(n)
                val transports = buildList {
                    if (caps != null) {
                        if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) add("VPN")
                        if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI)) add("WIFI")
                        if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR)) add("CELL")
                        if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET)) add("ETH")
                    }
                }.joinToString("|")
                DiagLog.log("net", "$n transports=${transports.ifEmpty { "无" }}")
            }
        } catch (t: Throwable) {
            DiagLog.log("net", "网络快照失败：${t.javaClass.simpleName} ${t.message}")
        }
    }

    private fun checkForUpdates() {
        if (isCheckingUpdate) return
        isCheckingUpdate = true
        binding.btnCheckUpdateAbout.isEnabled = false
        binding.btnCheckUpdateAbout.text = "检查中…"
        binding.tvUpdateStatusAbout.visibility = View.VISIBLE
        binding.tvUpdateStatusAbout.text = "正在检查更新…"

        viewLifecycleOwner.lifecycleScope.launch {
            val res = UpdateChecker.checkLatestRelease(BuildConfig.VERSION_NAME)
            isCheckingUpdate = false
            if (_binding == null) return@launch
            binding.btnCheckUpdateAbout.isEnabled = true
            binding.btnCheckUpdateAbout.text = "检查更新"

            res.onSuccess { info ->
                binding.tvUpdateStatusAbout.text = if (info.hasUpdate) {
                    "发现新版本：v${info.latestVersion}（当前 v${info.currentVersion}）"
                } else {
                    "当前已是最新版本（v${info.currentVersion} / 远端 v${info.latestVersion}）"
                }
                UpdateChecker.showUpdateDialog(requireContext(), info)
            }.onFailure { err ->
                val msg = err.message ?: "无法连接 GitHub"
                binding.tvUpdateStatusAbout.text = "检查更新失败：$msg"
                Toast.makeText(
                    requireContext(),
                    "检查更新失败：$msg（可先开启代理后重试）",
                    Toast.LENGTH_LONG
                ).show()
            }
        }
    }

    /**
     * 主题切换入口：显示当前主题，点「切换」弹单选，选中后交给 MainActivity 重建换肤。
     * 这里只负责展示与转交，真正的 setTheme + recreate 在 MainActivity.applyTheme()。
     */
    private fun setupThemeSwitch() {
        val current = store.getTheme()
        binding.tvThemeCurrent.text = "${current.title} · ${current.subtitle}"
        binding.btnThemeSwitch.setOnClickListener {
            val themes = AppTheme.values()
            val labels = themes.map { "${it.title}（${it.subtitle}）" }.toTypedArray()
            val checkedIndex = themes.indexOf(store.getTheme()).coerceAtLeast(0)
            MaterialAlertDialogBuilder(requireContext())
                .setTitle("选择主题")
                .setSingleChoiceItems(labels, checkedIndex) { dialog, which ->
                    dialog.dismiss()
                    val picked = themes[which]
                    if (picked != store.getTheme()) {
                        (requireActivity() as? MainActivity)?.applyTheme(picked)
                    }
                }
                .setNegativeButton("取消", null)
                .show()
        }
    }

    private fun setupBeginnerModeSwitch() {
        val beginner = store.isBeginnerMode()
        binding.swBeginnerMode.isChecked = beginner
        binding.swBeginnerMode.setOnCheckedChangeListener { _, checked ->
            store.setBeginnerMode(checked)
            // 小白模式要立刻把协议与模式收敛到 AWG / WARP 直连，
            // 否则界面上隐藏了入口，实际连接用的还是上次残留的链式路由配置。
            if (checked) {
                store.setWarpProtocol(WarpTransportProtocol.AWG)
                store.setProxyMode(ProxyMode.WARP_DIRECT)
            }
            // 让主界面与底部导航立刻按新模式重排（隐藏/显示「出口连接」等）
            (activity as? MainActivity)?.applyBeginnerMode()
        }
    }

    private fun refreshLanProxyUi(enabled: Boolean, port: Int) {
        binding.layoutLanProxyDetails.visibility = if (enabled) View.VISIBLE else View.GONE
        val ip = detectLanIpv4()
        binding.tvLanProxyAddress.text = "$ip:$port"
    }

    private fun syncLanProxyToServiceIfConnected() {
        if (VpnRuntimeState.snapshot.value.state == ConnectionState.CONNECTED) {
            val intent = Intent(requireContext(), VegshVpnService::class.java).apply {
                action = VegshVpnService.ACTION_SYNC_LAN_PROXY
            }
            runCatching { requireContext().startService(intent) }
        }
    }

    private fun detectLanIpv4(): String {
        return try {
            val candidates = mutableListOf<Pair<String, String>>()
            val ifaces = NetworkInterface.getNetworkInterfaces()
            while (ifaces != null && ifaces.hasMoreElements()) {
                val nif = ifaces.nextElement()
                if (!nif.isUp || nif.isLoopback || nif.isVirtual) continue
                val name = nif.name.lowercase()
                if (name.startsWith("tun") || name.startsWith("rmnet") || name.startsWith("ccmni")) continue
                val addrs = nif.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr = addrs.nextElement()
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
                        val ip = addr.hostAddress ?: continue
                        if (ip.startsWith("192.168.") || ip.startsWith("10.") || ip.startsWith("172.")) {
                            candidates.add(name to ip)
                        }
                    }
                }
            }
            candidates.firstOrNull { it.first.startsWith("wlan") || it.first.startsWith("ap") || it.first.startsWith("eth") }?.second
                ?: candidates.firstOrNull()?.second
                ?: "0.0.0.0"
        } catch (_: Throwable) {
            "0.0.0.0"
        }
    }

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }

    private class OpenSourceAdapter(
        private val items: List<OpenSourceItem>,
        private val onClickUrl: (String) -> Unit
    ) : RecyclerView.Adapter<OpenSourceAdapter.VH>() {

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val b = ItemOpenSourceBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            return VH(b)
        }

        override fun onBindViewHolder(holder: VH, position: Int) {
            val item = items[position]
            holder.binding.tvOsName.text = item.name
            holder.binding.tvOsLicense.text = item.license
            holder.binding.tvOsRole.text = item.role
            holder.binding.tvOsUrl.text = item.url
            holder.itemView.setOnClickListener { onClickUrl(item.url) }
        }

        override fun getItemCount(): Int = items.size

        class VH(val binding: ItemOpenSourceBinding) : RecyclerView.ViewHolder(binding.root)
    }
}
