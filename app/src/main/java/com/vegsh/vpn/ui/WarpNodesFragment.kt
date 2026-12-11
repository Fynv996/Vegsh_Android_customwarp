package com.vegsh.vpn.ui

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.vegsh.vpn.R
import com.vegsh.vpn.core.NativeVpnCore
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.data.ProxyMode
import com.vegsh.vpn.data.WarpEndpoint
import com.vegsh.vpn.data.WarpGoogleProbeRequest
import com.vegsh.vpn.data.WarpHandshakeProbeRequest
import com.vegsh.vpn.data.WireGuardNativeConfig
import com.vegsh.vpn.vpn.ConnectionState
import com.vegsh.vpn.vpn.VpnRuntimeState
import com.vegsh.vpn.data.WarpRepository
import com.vegsh.vpn.data.WarpScanCoordinator
import com.vegsh.vpn.data.WarpScanUiState
import com.vegsh.vpn.databinding.DialogCustomWarpNodeBinding
import com.vegsh.vpn.databinding.FragmentWarpNodesBinding
import com.vegsh.vpn.databinding.ItemWarpNodeBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class WarpNodesFragment : Fragment() {

    private var _binding: FragmentWarpNodesBinding? = null
    private val binding get() = _binding!!

    private lateinit var store: PrefsStore
    private lateinit var warpRepo: WarpRepository
    private lateinit var adapter: WarpNodeAdapter
    private lateinit var layoutManager: LinearLayoutManager
    private var selectedScope: String = "all"
    private var hasRestoredScroll: Boolean = false

    /** 当前分组标签页：0 = 固定节点，1 = 扫描节点。 */
    private var selectedTab: Int = TAB_PINNED

    /** 全量节点（固定 + 扫描），tab 切换只做视图过滤，不改数据源。 */
    private var allNodes: List<WarpEndpoint> = emptyList()

    /** 每个分组各自记住滚动位置，互不干扰。 */
    private val tabScrollPos = IntArray(2)
    private val tabScrollOffset = IntArray(2)

    companion object {
        private const val TAB_PINNED = 0
        private const val TAB_SCANNED = 1
    }

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        _binding = FragmentWarpNodesBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        store = PrefsStore(requireContext())
        warpRepo = WarpRepository(store)
        WarpScanCoordinator.ensureLoaded(store)

        binding.swAutoLowest.isChecked = store.isAutoLowestWarp()
        binding.swAutoLowest.setOnCheckedChangeListener { _, checked ->
            store.setAutoLowestWarp(checked)
            adapter.refreshSelection(checked, store.getManualWarpNode())
        }

        selectedScope = store.getWarpScanScope()
        val initialChipId = when (selectedScope) {
            "only_8x" -> R.id.chipScope8x
            "ipv6" -> R.id.chipScopeIpv6
            "dual" -> R.id.chipScopeDual
            else -> R.id.chipScopeAll
        }
        binding.chipGroupScope.check(initialChipId)
        binding.chipGroupScope.setOnCheckedStateChangeListener { _, checkedIds ->
            selectedScope = when {
                checkedIds.contains(R.id.chipScope8x) -> "only_8x"
                checkedIds.contains(R.id.chipScopeIpv6) -> "ipv6"
                checkedIds.contains(R.id.chipScopeDual) -> "dual"
                else -> "all"
            }
            store.setWarpScanScope(selectedScope)
        }

        adapter = WarpNodeAdapter(
            onClick = { node ->
                val prevManual = store.getManualWarpNode()
                val wasAuto = store.isAutoLowestWarp()
                store.setAutoLowestWarp(false)
                store.setManualWarpNode(node)
                binding.swAutoLowest.isChecked = false
                adapter.refreshSelection(false, node)

                val regionPart = node.regionDisplay.takeIf { it.isNotBlank() }?.let { " [$it]" }.orEmpty()
                val runtime = VpnRuntimeState.snapshot.value
                val isActive = runtime.state == ConnectionState.CONNECTED ||
                    runtime.state == ConnectionState.CONNECTING
                val usesWarp = store.getProxyMode() != ProxyMode.VPNGATE_DIRECT
                val isSameConnectedNode = !wasAuto &&
                    prevManual?.address == node.address &&
                    runtime.activeWarpEndpoint.contains(node.address)

                if (isActive && usesWarp && !isSameConnectedNode) {
                    Toast.makeText(
                        requireContext(),
                        "正在切换至 ${node.address}$regionPart…",
                        Toast.LENGTH_SHORT
                    ).show()
                    (activity as? MainActivity)?.connectVpnNow()
                } else {
                    val rttPart = if (node.rttMs > 0) " (${node.rttMs}ms)" else ""
                    Toast.makeText(
                        requireContext(),
                        "已手动选择 WARP 节点: ${node.address}$regionPart$rttPart",
                        Toast.LENGTH_SHORT
                    ).show()
                }
            },
            onMenu = { node -> showNodeMenu(node) }
        )

        layoutManager = LinearLayoutManager(requireContext())
        binding.rvWarpNodes.layoutManager = layoutManager
        binding.rvWarpNodes.adapter = adapter

        // Immediately render current preserved state & restore scroll position before returning to screen
        hasRestoredScroll = false
        renderState(WarpScanCoordinator.state.value)

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                WarpScanCoordinator.state.collect { uiState ->
                    renderState(uiState)
                }
            }
        }

        binding.btnQuickScan.setOnClickListener {
            WarpScanCoordinator.saveScrollPosition(0, 0)
            WarpScanCoordinator.startScan(store, warpRepo, fullScan = false, scope = selectedScope)
        }
        binding.btnFullScan.setOnClickListener {
            WarpScanCoordinator.saveScrollPosition(0, 0)
            WarpScanCoordinator.startScan(store, warpRepo, fullScan = true, scope = selectedScope)
        }
        binding.btnStopScan.setOnClickListener {
            WarpScanCoordinator.stopScan(store, warpRepo, allNodes)
        }
        binding.btnAddCustomNode.setOnClickListener { showCustomNodeDialog(null) }
        binding.btnQuickAddFromList.setOnClickListener { pinBestCurrentNode() }

        // 分组标签条：固定节点 / 扫描节点 分开放，仿 FlClash 的分组切换
        binding.chipGroupTabs.check(
            if (selectedTab == TAB_PINNED) R.id.chipTabPinned else R.id.chipTabScanned
        )
        binding.chipGroupTabs.setOnCheckedStateChangeListener { _, checkedIds ->
            val newTab = if (checkedIds.contains(R.id.chipTabScanned)) TAB_SCANNED else TAB_PINNED
            applyTabSwitch(newTab)
        }

        // 顶部控制区折叠：收起后只剩「分组标签 + 节点列表」
        applyControlCollapsed(store.isWarpControlCollapsed(), animate = false)
        binding.btnToggleControl.setOnClickListener {
            val collapseNow = binding.layoutControlPanel.visibility == View.VISIBLE
            applyControlCollapsed(collapseNow, animate = true)
            store.setWarpControlCollapsed(collapseNow)
        }
    }

    /** 应用顶部控制区的收起/展开状态。 */
    private fun applyControlCollapsed(collapsed: Boolean, animate: Boolean) {
        if (_binding == null) return
        val target = if (collapsed) View.GONE else View.VISIBLE
        binding.layoutControlPanel.visibility = target
        binding.btnToggleControl.text = if (collapsed) "展开" else "收起"
        // 箭头：展开时朝下（可收起），收起时朝上（可展开）
        binding.btnToggleControl.rotation =
            if (collapsed) 180f else 0f
        if (animate) {
            binding.layoutControlPanel.alpha = 0f
            binding.layoutControlPanel.animate()
                .alpha(1f)
                .setDuration(140)
                .start()
        }
    }

    /** 保存指定分组的滚动位置。 */
    private fun saveTabScroll(tab: Int) {
        if (_binding == null) return
        val firstPos = layoutManager.findFirstVisibleItemPosition()
        if (firstPos != RecyclerView.NO_POSITION) {
            tabScrollPos[tab] = firstPos
            tabScrollOffset[tab] = layoutManager.findViewByPosition(firstPos)?.top ?: 0
        }
    }

    /**
     * 统一的切换入口：保存旧分组滚动位置 → 切到新分组 → 重渲染 → 恢复新分组滚动位置。
     * 已在该分组时直接返回，避免重复刷新。
     */
    private fun applyTabSwitch(tab: Int) {
        if (_binding == null || selectedTab == tab) return
        saveTabScroll(selectedTab)
        selectedTab = tab
        renderTabContent()
        // submitList 会触发 notifyDataSetChanged，必须等布局完成再恢复滚动位置，否则会被回弹到顶部
        val pos = tabScrollPos[tab]
        val offset = tabScrollOffset[tab]
        binding.rvWarpNodes.post {
            if (_binding != null) {
                layoutManager.scrollToPositionWithOffset(pos, offset)
            }
        }
    }

    /** 程序内切换分组，并同步 chip 选中态。 */
    private fun switchTab(tab: Int) {
        if (_binding == null || selectedTab == tab) return
        val chipId = if (tab == TAB_PINNED) R.id.chipTabPinned else R.id.chipTabScanned
        if (binding.chipGroupTabs.checkedChipId != chipId) {
            // check() 会回调 listener 触发 applyTabSwitch，无需在此重复处理
            binding.chipGroupTabs.check(chipId)
        } else {
            applyTabSwitch(tab)
        }
    }

    /** 当前分组应显示的节点：固定分组只显示 custom，扫描分组只显示非 custom。 */
    private fun nodesForCurrentTab(): List<WarpEndpoint> {
        return if (selectedTab == TAB_PINNED) {
            allNodes.filter { it.custom }
        } else {
            allNodes.filter { !it.custom }
        }
    }

    /** 刷新分组标签数量、说明文字、空状态与列表内容。 */
    private fun renderTabContent() {
        if (_binding == null) return
        val pinnedCount = allNodes.count { it.custom }
        val scannedCount = allNodes.size - pinnedCount
        binding.chipTabPinned.text = "固定节点 ($pinnedCount)"
        binding.chipTabScanned.text = "扫描节点 ($scannedCount)"

        val shown = nodesForCurrentTab()
        binding.tvGroupCaption.text = if (selectedTab == TAB_PINNED) {
            if (pinnedCount == 0) "还没有固定节点" else "固定 $pinnedCount 个 · 扫描刷新不会覆盖"
        } else {
            if (scannedCount == 0) "还没有扫描结果" else "扫描所得 $scannedCount 个 · 可固定到上一分组"
        }

        if (shown.isEmpty()) {
            binding.tvEmptyHint.visibility = View.VISIBLE
            binding.tvEmptyHint.text = if (selectedTab == TAB_PINNED) {
                "暂无固定节点\n点上方「+ 自定义节点」手动添加\n或在扫描分组里点节点右侧 ⋮ 固定"
            } else {
                "暂无扫描节点\n点上方「快速刷新扫描」开始扫描"
            }
        } else {
            binding.tvEmptyHint.visibility = View.GONE
        }

        adapter.submitList(
            shown,
            store.isAutoLowestWarp(),
            store.getManualWarpNode(),
            globalLowestIp()
        )
    }

    /** 全量节点里延迟最优的 IP（仅统计已测出有效延迟的节点）。 */
    private fun globalLowestIp(): String? =
        allNodes.filter { it.hasRtt }.minByOrNull { it.rttMs }?.ip

    /** 一键把当前列表里延迟最优（未固定）的节点固定下来。 */
    private fun pinBestCurrentNode() {
        // 从全量数据里挑，而不是只看当前分组，避免停在「固定节点」页时误判为空
        val candidates = allNodes.filter { !it.custom }
        val best = candidates.minByOrNull { if (it.rttMs > 0) it.rttMs else Long.MAX_VALUE }
        if (best == null) {
            Toast.makeText(requireContext(), "当前列表暂无可固定的扫描节点，先扫描一次或手动添加", Toast.LENGTH_SHORT).show()
            return
        }
        pinNode(best)
    }

    private fun pinNode(node: WarpEndpoint) {
        val entry = node.copy(
            custom = true,
            note = node.noteText,
            rttMs = if (node.rttMs > 0) node.rttMs else 9999L
        )
        if (!store.addCustomWarpNode(entry)) {
            Toast.makeText(requireContext(), "${node.ip} 已在固定列表中", Toast.LENGTH_SHORT).show()
            return
        }
        WarpScanCoordinator.refreshPinned(store)
        // 固定成功后自动跳到「固定节点」分组，让用户立刻看到结果
        switchTab(TAB_PINNED)
        Toast.makeText(requireContext(), "已固定 ${node.address}，以后扫描不会再丢失", Toast.LENGTH_SHORT).show()
    }

    private fun unpinNode(node: WarpEndpoint) {
        store.removeCustomWarpNode(node.ip)
        val manual = store.getManualWarpNode()
        if (manual != null && manual.ip == node.ip) {
            val scanned = store.getScannedWarpNodes().firstOrNull { it.ip == node.ip }
            store.setManualWarpNode(scanned)
        }
        WarpScanCoordinator.refreshPinned(store)
        // 取消固定后该节点回到「扫描节点」分组，自动跳过去让用户看到结果
        switchTab(TAB_SCANNED)
        Toast.makeText(requireContext(), "已取消固定 ${node.ip}，可在扫描分组重新固定", Toast.LENGTH_SHORT).show()
    }

    /** 节点右侧「⋮」菜单：固定 / 取消固定 / 编辑 / 测延迟 / 删除 */
    private fun showNodeMenu(node: WarpEndpoint) {
        val actions = mutableListOf<String>()
        if (node.custom) {
            actions.add("取消固定")
            actions.add("编辑固定节点")
            actions.add("测试延迟与地区")
            actions.add("删除固定节点")
        } else {
            actions.add("固定此节点")
            actions.add("测试延迟与地区")
        }

        MaterialAlertDialogBuilder(requireContext())
            .setTitle(node.address + if (node.noteText.isNotBlank()) " · ${node.noteText}" else "")
            .setItems(actions.toTypedArray()) { _, which ->
                when (actions[which]) {
                    "固定此节点" -> pinNode(node)
                    "取消固定" -> unpinNode(node)
                    "编辑固定节点" -> showCustomNodeDialog(node)
                    "测试延迟与地区" -> probeCustomNode(node)
                    "删除固定节点" -> unpinNode(node)
                }
            }
            .setNegativeButton("关闭", null)
            .show()
    }

    /** 新增/编辑自定义节点对话框。editing 为 null 表示新增。 */
    private fun showCustomNodeDialog(editing: WarpEndpoint?) {
        val dialogBinding = DialogCustomWarpNodeBinding.inflate(layoutInflater)
        val builder = MaterialAlertDialogBuilder(requireContext())
            .setTitle(if (editing == null) "添加自定义 WARP 节点" else "编辑固定节点")
            .setView(dialogBinding.root)
            .setPositiveButton(if (editing == null) "保存并固定" else "保存", null)
            .setNegativeButton("取消", null)

        if (editing != null) {
            dialogBinding.etCustomIp.setText(editing.ip)
            dialogBinding.etCustomPort.setText(editing.port.toString())
            dialogBinding.etCustomNote.setText(editing.noteText)
            builder.setNeutralButton("删除") { _, _ -> unpinNode(editing) }
        } else {
            dialogBinding.etCustomPort.setText("2408")
            // 预填当前手动选中的节点，方便「就地固定」
            store.getManualWarpNode()?.let { manual ->
                if (!manual.custom) {
                    dialogBinding.etCustomIp.setText(manual.ip)
                    dialogBinding.etCustomPort.setText(manual.port.toString())
                }
            }
        }

        val dialog = builder.create()
        dialog.setOnShowListener {
            dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val rawIp = dialogBinding.etCustomIp.text?.toString()?.trim().orEmpty()
                    .removePrefix("[").removeSuffix("]")
                val portText = dialogBinding.etCustomPort.text?.toString()?.trim().orEmpty()
                val note = dialogBinding.etCustomNote.text?.toString()?.trim().orEmpty()
                val port = portText.toIntOrNull()

                if (!isValidHost(rawIp)) {
                    dialogBinding.tilCustomIp.error = "IP 格式不正确（IPv4 或 IPv6）"
                    return@setOnClickListener
                }
                dialogBinding.tilCustomIp.error = null
                if (port == null || port !in 1..65535) {
                    dialogBinding.tilCustomPort.error = "端口需为 1-65535"
                    return@setOnClickListener
                }
                dialogBinding.tilCustomPort.error = null

                val others = store.getCustomWarpNodes().filter { it.ip != editing?.ip }
                if (others.any { it.ip == rawIp }) {
                    dialogBinding.tilCustomIp.error = "该 IP 已在固定列表中"
                    return@setOnClickListener
                }

                // 编辑时如果 IP 没变，保留原有的延迟/地区等探测结果，避免改备注就把数据清空
                val sameIp = editing != null && editing.ip == rawIp
                val scanned = store.getScannedWarpNodes().firstOrNull { it.ip == rawIp }
                val base = if (sameIp) editing else scanned
                val entry = WarpEndpoint(
                    ip = rawIp,
                    port = port,
                    rttMs = base?.rttMs?.takeIf { it > 0 } ?: 9999L,
                    googleRttMs = base?.googleRttMs ?: 0L,
                    colo = base?.colo.orEmpty(),
                    region = base?.region.orEmpty(),
                    custom = true,
                    note = note
                )

                if (editing == null) {
                    if (store.addCustomWarpNode(entry)) {
                        WarpScanCoordinator.refreshPinned(store)
                        Toast.makeText(requireContext(), "已添加固定节点 ${entry.address}", Toast.LENGTH_SHORT).show()
                    }
                } else {
                    store.updateCustomWarpNode(editing.ip, entry)
                    val manual = store.getManualWarpNode()
                    if (manual != null && manual.ip == editing.ip) {
                        store.setManualWarpNode(entry)
                    }
                    WarpScanCoordinator.refreshPinned(store)
                    Toast.makeText(requireContext(), "已保存固定节点 ${entry.address}", Toast.LENGTH_SHORT).show()
                }
                dialog.dismiss()
            }
        }
        dialog.show()
    }

    private fun isValidHost(host: String): Boolean {
        if (host.isBlank() || host.contains(" ") || host.contains("/")) return false
        if (host.contains(":")) {
            // IPv6 字面量校验（不触发任何 DNS 解析）
            val allowed = host.all {
                it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.'
            }
            if (!allowed) return false
            val colons = host.count { it == ':' }
            return if (host.contains("::")) colons in 2..7 else colons == 7
        }
        val parts = host.split(".")
        if (parts.size != 4) return false
        return parts.all { p ->
            p.isNotEmpty() && p.length <= 3 && p.all { it.isDigit() } && (p.toIntOrNull() ?: -1) in 0..255
        }
    }

    /** 用真实 WireGuard 握手 + Google 204 探测单个节点，并回写延迟 / 地区。 */
    private fun probeCustomNode(node: WarpEndpoint) {
        val runtime = VpnRuntimeState.snapshot.value
        val isActive = runtime.state == ConnectionState.CONNECTED ||
            runtime.state == ConnectionState.CONNECTING
        Toast.makeText(requireContext(), "正在测试 ${node.address}…", Toast.LENGTH_SHORT).show()
        viewLifecycleOwner.lifecycleScope.launch {
            // 已连接时改用独立的 helper 账号探测，避免与当前隧道抢同一个 WARP 会话密钥
            val account = if (isActive) {
                warpRepo.getOrRegisterHelperAccount().getOrNull() ?: store.getWarpAccount()
            } else {
                store.getWarpAccount()
            }
            if (account == null || !account.isValid) {
                if (_binding != null) {
                    Toast.makeText(requireContext(), "请先在首页注册 WARP 账号后再测延迟", Toast.LENGTH_SHORT).show()
                }
                return@launch
            }

            // ① 先测「节点 <-> 本机」握手延迟：这一步不需要建隧道，纯 UDP 往返，
            //    即使隧道连不上也能拿到真实网络延迟。
            val handshake = withContext(Dispatchers.IO) {
                NativeVpnCore.probeWarpHandshakeParsed(
                    WarpHandshakeProbeRequest(
                        privateKey = account.privateKey,
                        peerPublicKey = account.peerPublicKey,
                        endpoint = node.ip,
                        port = node.port,
                        reserved = account.reserved,
                        timeoutMs = 3000,
                        attempts = 3
                    )
                )
            }
            if (_binding == null) return@launch

            if (!handshake.ok) {
                Toast.makeText(
                    requireContext(),
                    "${node.address} 不可用：${handshake.error.ifBlank { "WireGuard 握手无响应" }}",
                    Toast.LENGTH_LONG
                ).show()
                return@launch
            }

            // ② 再测隧道内的 Google 204 延迟：必须先握手成功才有意义。
            val resp = withContext(Dispatchers.IO) {
                NativeVpnCore.probeWarpGoogle204Parsed(
                    WarpGoogleProbeRequest(
                        warpConfig = WireGuardNativeConfig(
                            privateKey = account.privateKey,
                            peerPublicKey = account.peerPublicKey,
                            endpoint = node.address,
                            addressV4 = account.addressV4.ifBlank { "172.16.0.2" },
                            addressV6 = account.addressV6,
                            reserved = account.reserved,
                            mtu = 1280
                        ),
                        timeoutMs = 6000
                    )
                )
            }
            if (_binding == null) return@launch

            val handshakeRtt = handshake.bestRttMs.coerceAtLeast(1L)
            if (resp.ok) {
                val updated = node.copy(
                    rttMs = handshakeRtt,
                    googleRttMs = resp.rttMs.coerceAtLeast(1L)
                )
                if (applyProbeResult(updated)) {
                    WarpScanCoordinator.refreshPinned(store)
                    Toast.makeText(
                        requireContext(),
                        "${updated.address} 节点 ${handshakeRtt}ms · Google ${extendedRtt(resp.rttMs)}ms",
                        Toast.LENGTH_LONG
                    ).show()
                }
            } else {
                // 握手成功但隧道内 204 失败：节点可达但出口不佳，仍记录握手延迟
                val updated = node.copy(rttMs = handshakeRtt, googleRttMs = 0L)
                applyProbeResult(updated)
                WarpScanCoordinator.refreshPinned(store)
                Toast.makeText(
                    requireContext(),
                    "${node.address} 节点 ${handshakeRtt}ms，但隧道内 Google 探测失败：${resp.error.ifBlank { "超时" }}",
                    Toast.LENGTH_LONG
                ).show()
            }
        }
    }

    private fun extendedRtt(rtt: Long): String = if (rtt < 0) "?" else rtt.toString()

    /** 若该节点是固定节点则把探测结果写回固定列表，否则写入扫描结果。 */
    private fun applyProbeResult(updated: WarpEndpoint): Boolean {
        return if (updated.custom || store.isCustomWarpNode(updated.ip)) {
            store.updateCustomWarpNode(updated.ip, updated.copy(custom = true))
            true
        } else {
            val scanned = store.getScannedWarpNodes().map {
                if (it.ip == updated.ip) updated.copy(custom = false) else it
            }
            store.saveWarpNodes(scanned)
            WarpScanCoordinator.refreshPinned(store)
            true
        }
    }

    private fun renderState(uiState: WarpScanUiState) {
        if (_binding == null) return
        setScanningUi(uiState.isScanning)
        if (uiState.isScanning) {
            binding.progressScan.max = uiState.total.coerceAtLeast(1)
            binding.progressScan.progress = uiState.scanned.coerceIn(0, uiState.total.coerceAtLeast(1))
        }
        binding.tvScanSummary.visibility = if (uiState.summaryText.isBlank()) View.GONE else View.VISIBLE
        binding.tvScanSummary.text = uiState.summaryText

        // 数据源保持全量，两个分组各自过滤，互不覆盖
        allNodes = uiState.nodes.distinctBy { it.ip }
        renderTabContent()

        if (!hasRestoredScroll && allNodes.isNotEmpty()) {
            hasRestoredScroll = true
            val pos = WarpScanCoordinator.lastScrollPosition
            val offset = WarpScanCoordinator.lastScrollOffset
            tabScrollPos[selectedTab] = pos
            tabScrollOffset[selectedTab] = offset
            if (pos in nodesForCurrentTab().indices) {
                layoutManager.scrollToPositionWithOffset(pos, offset)
            }
        }
    }

    private fun setScanningUi(scanning: Boolean) {
        if (_binding == null) return
        binding.btnQuickScan.isEnabled = !scanning
        binding.btnFullScan.isEnabled = !scanning
        binding.chipScopeAll.isEnabled = !scanning
        binding.chipScope8x.isEnabled = !scanning
        binding.chipScopeIpv6.isEnabled = !scanning
        binding.chipScopeDual.isEnabled = !scanning
        binding.btnStopScan.visibility = if (scanning) View.VISIBLE else View.GONE
        binding.progressScan.visibility = if (scanning) View.VISIBLE else View.GONE
    }

    private fun persistScrollPosition() {
        if (_binding == null) return
        val firstPos = layoutManager.findFirstVisibleItemPosition()
        if (firstPos != RecyclerView.NO_POSITION) {
            val firstView = layoutManager.findViewByPosition(firstPos)
            val offset = firstView?.top ?: 0
            tabScrollPos[selectedTab] = firstPos
            tabScrollOffset[selectedTab] = offset
            WarpScanCoordinator.saveScrollPosition(firstPos, offset)
        }
    }

    override fun onPause() {
        persistScrollPosition()
        super.onPause()
    }

    override fun onDestroyView() {
        persistScrollPosition()
        super.onDestroyView()
        _binding = null
    }

    private class WarpNodeAdapter(
        private val onClick: (WarpEndpoint) -> Unit,
        private val onMenu: (WarpEndpoint) -> Unit
    ) : RecyclerView.Adapter<WarpNodeAdapter.VH>() {

        private var items: List<WarpEndpoint> = emptyList()
        private var autoLowest: Boolean = true
        private var manualSelected: WarpEndpoint? = null
        private var lowestIp: String? = null

        fun currentItems(): List<WarpEndpoint> = items.toList()

        /**
         * @param lowestIp 全量节点里延迟最优的 IP，由调用方按全量数据算好传入。
         *                 否则切到「固定节点」分组时会误把固定节点里最低的那个标成「自动首选」。
         */
        fun submitList(
            list: List<WarpEndpoint>,
            auto: Boolean,
            manual: WarpEndpoint?,
            globalLowestIp: String?
        ) {
            // Preserve the exact order passed in (only deduplicate by IP)
            val clean = list.distinctBy { it.ip }
            if (clean == items && autoLowest == auto &&
                manualSelected == manual && lowestIp == globalLowestIp
            ) {
                return
            }
            items = clean
            autoLowest = auto
            manualSelected = manual
            lowestIp = globalLowestIp
            notifyDataSetChanged()
        }

        fun refreshSelection(auto: Boolean, manual: WarpEndpoint?) {
            if (autoLowest == auto && manualSelected == manual) return
            autoLowest = auto
            manualSelected = manual
            notifyDataSetChanged()
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val b = ItemWarpNodeBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            return VH(b)
        }

        override fun onBindViewHolder(holder: VH, position: Int) {
            val item = items[position]
            val ctx = holder.itemView.context
            holder.binding.tvEndpoint.text = item.ip
            if (item.rttMs in 1L..9998L) {
                holder.binding.tvRtt.text = "${item.rttMs} ms"
            } else {
                holder.binding.tvRtt.text = "未测"
            }
            val isLowest = lowestIp != null && item.ip == lowestIp
            holder.binding.tvLowestBadge.visibility = if (isLowest) View.VISIBLE else View.GONE
            holder.binding.tvCustomBadge.visibility = if (item.custom) View.VISIBLE else View.GONE
            holder.binding.btnNodeMenu.visibility = View.VISIBLE
            if (item.is8x) {
                holder.binding.tv8xBadge.visibility = View.VISIBLE
                holder.binding.tv8xBadge.text = "8.x"
            } else if (item.isIPv6) {
                holder.binding.tv8xBadge.visibility = View.VISIBLE
                holder.binding.tv8xBadge.text = "IPv6"
            } else {
                holder.binding.tv8xBadge.visibility = View.GONE
            }
            if (item.custom && item.noteText.isNotBlank()) {
                holder.binding.tvRegionBadge.visibility = View.VISIBLE
                holder.binding.tvRegionBadge.text = item.noteText
            } else {
                val regionText = item.regionDisplay
                if (regionText.isNotBlank()) {
                    holder.binding.tvRegionBadge.visibility = View.VISIBLE
                    holder.binding.tvRegionBadge.text = regionText
                } else {
                    holder.binding.tvRegionBadge.visibility = View.GONE
                }
            }
            // 延迟档位配色：<=80 绿 / <=180 琥珀 / 其余红 / 未测灰（仿 FlClash 的延迟徽标）
            val rttColor = when {
                item.rttMs !in 1L..9998L -> R.color.text_muted
                item.rttMs <= 80 -> R.color.accent_primary
                item.rttMs <= 180 -> R.color.accent_amber
                else -> R.color.accent_danger
            }
            holder.binding.tvRtt.setTextColor(ContextCompat.getColor(ctx, rttColor))

            // 选中态：FlClash 用左侧竖条，而非整卡描边
            val isSelected = if (autoLowest) {
                isLowest
            } else {
                manualSelected?.ip == item.ip && manualSelected?.port == item.port
            }
            holder.binding.viewSelectedBar.visibility =
                if (isSelected) View.VISIBLE else View.INVISIBLE
            holder.binding.cardWarpNode.strokeColor = ContextCompat.getColor(
                ctx,
                if (isSelected) R.color.accent_primary else R.color.stroke_subtle
            )
            holder.binding.cardWarpNode.strokeWidth = if (isSelected) 2 else 1

            // 副标题：同时给出「节点↔本机」握手延迟与「隧道内 Google」延迟
            val parts = buildList {
                add("UDP ${item.port}")
                if (item.custom) add("自定义固定")
                if (item.googleRttMs in 1L..9998L) {
                    add("Google ${item.googleRttMs} ms")
                } else if (item.hasRtt) {
                    add("Google 未测")
                }
                when {
                    isSelected && autoLowest -> add("自动首选")
                    isSelected -> add("已选中")
                }
            }
            holder.binding.tvNodeSubtitle.visibility = View.VISIBLE
            holder.binding.tvNodeSubtitle.text = parts.joinToString(" · ")
            holder.binding.cardWarpNode.setOnClickListener { onClick(item) }
            holder.binding.btnNodeMenu.setOnClickListener { onMenu(item) }
        }

        override fun getItemCount(): Int = items.size

        class VH(val binding: ItemWarpNodeBinding) : RecyclerView.ViewHolder(binding.root)
    }
}
