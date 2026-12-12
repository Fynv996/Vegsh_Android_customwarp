package com.vegsh.vpn.ui

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.GridLayoutManager
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.color.MaterialColors
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.vegsh.vpn.R
import com.vegsh.vpn.core.NativeVpnCore
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.data.ProxyMode
import com.vegsh.vpn.data.WarpEndpoint
import com.vegsh.vpn.data.WarpAccount
import com.vegsh.vpn.data.WarpGoogleProbeRequest
import com.vegsh.vpn.data.WarpHandshakeProbeRequest
import com.vegsh.vpn.data.WireGuardNativeConfig
import com.vegsh.vpn.vpn.ConnectionState
import com.vegsh.vpn.vpn.VpnRuntimeState
import com.vegsh.vpn.data.WarpRepository
import com.vegsh.vpn.data.WarpScanCoordinator
import com.vegsh.vpn.data.WarpScanUiState
import com.vegsh.vpn.data.WARP_ENDPOINT_RANK
import com.vegsh.vpn.databinding.DialogCustomWarpNodeBinding
import com.vegsh.vpn.databinding.FragmentWarpNodesBinding
import com.vegsh.vpn.databinding.ItemWarpNodeBinding
import com.vegsh.vpn.databinding.ItemWarpNodePinnedBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class WarpNodesFragment : Fragment() {

    private var _binding: FragmentWarpNodesBinding? = null
    private val binding get() = _binding!!

    private lateinit var store: PrefsStore
    private lateinit var warpRepo: WarpRepository
    private lateinit var adapter: WarpNodeAdapter
    private lateinit var layoutManager: RecyclerView.LayoutManager
    private var selectedScope: String = "all"
    private var hasRestoredScroll: Boolean = false

    /** 当前分组标签页：0 = 固定节点，1 = 扫描节点。 */
    private var selectedTab: Int = TAB_PINNED

    /** 全量节点（固定 + 扫描），tab 切换只做视图过滤，不改数据源。 */
    private var allNodes: List<WarpEndpoint> = emptyList()
    /** 批量测速进行中，防止重复点击 */
    private var speedTesting: Boolean = false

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

                // 不再弹「已手动选择 WARP 节点」提示，选中效果由卡片边框体现。
                if (isActive && usesWarp && !isSameConnectedNode) {
                    Toast.makeText(
                        requireContext(),
                        "正在切换至 ${node.address}$regionPart…",
                        Toast.LENGTH_SHORT
                    ).show()
                    (activity as? MainActivity)?.connectVpnNow()
                }
            },
            onMenu = { node -> showNodeMenu(node) }
        )

        layoutManager = LinearLayoutManager(requireContext())
        // 扫描分组是单列（原项目排版），固定分组是双列网格。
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
        binding.btnSpeedTest.setOnClickListener { runSpeedTestForCurrentTab() }
        // 往下滑动列表时把按钮「沉底」只露上半，避免挡住最后几行节点
        binding.rvWarpNodes.addOnScrollListener(object : RecyclerView.OnScrollListener() {
            override fun onScrolled(rv: RecyclerView, dx: Int, dy: Int) {
                if (dy > 0) setSpeedTestButtonHalfHidden(true)
                else if (dy < 0) setSpeedTestButtonHalfHidden(false)
            }
        })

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
        binding.tvToggleControl.text = if (collapsed) "展开" else "收起"
        // 只旋转箭头：原来旋转整个按钮，文字会跟着转 180°，收起后「展开」是倒着的。
        binding.ivToggleArrow.rotation = if (collapsed) 180f else 0f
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
        val lm = layoutManager as? LinearLayoutManager ?: return
        val firstPos = lm.findFirstVisibleItemPosition()
        if (firstPos != RecyclerView.NO_POSITION) {
            tabScrollPos[tab] = firstPos
            tabScrollOffset[tab] = lm.findViewByPosition(firstPos)?.top ?: 0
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
                (layoutManager as? LinearLayoutManager)?.scrollToPositionWithOffset(pos, offset)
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
            // 固定节点保持用户添加的先后顺序，绝不排序
            allNodes.filter { it.custom }
        } else {
            // 扫描节点每次显示前都按「Google 延迟 + 握手延迟」合计值重排一次。
            // 显示侧兜底的原因：扫描结果的排序只在解析时发生一次，
            // 之后「测速」按钮、单个节点重测、从存储恢复等路径都会改写节点数值，
            // 不重排就会出现「数值变了、顺序不变」——看起来就像测完不排序。
            allNodes.filter { !it.custom }.sortedWith(WARP_ENDPOINT_RANK)
        }
    }

    /**
     * 按当前分组切换列表排布：
     *   扫描分组 —— LinearLayoutManager 单列（与项目原版完全一致）
     *   固定分组 —— GridLayoutManager 双列（一行两个，单数末项只占左半格）
     */
    private fun applyLayoutForTab() {
        if (_binding == null) return
        val wantPinned = selectedTab == TAB_PINNED
        if (isGridLayout == wantPinned) return
        isGridLayout = wantPinned
        layoutManager = if (wantPinned) {
            GridLayoutManager(requireContext(), 2)
        } else {
            LinearLayoutManager(requireContext())
        }
        binding.rvWarpNodes.layoutManager = layoutManager
    }

    /** 当前列表处于固定节点的双列网格模式，用于保存/恢复滚动位置。 */
    private var isGridLayout: Boolean = false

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
            val scanned = allNodes.filter { !it.custom }
            val withGoogle = scanned.count { it.googleRttMs > 0L }
            when {
                scannedCount == 0 -> "还没有扫描结果"
                // 排序口径是「Google + 握手」合计值，右侧数字只是握手延迟，
                // 所以数字不一定递增——这里说明一句，免得误以为没排序。
                withGoogle == 0 -> "扫描所得 $scannedCount 个 · 按握手延迟排序"
                else -> "扫描所得 $scannedCount 个 · 按合计延迟排序（右侧显示握手）"
            }
        }

        if (shown.isEmpty()) {
            binding.tvEmptyHint.visibility = View.VISIBLE
            binding.tvEmptyHint.text = if (selectedTab == TAB_PINNED) {
                "暂无固定节点\n点上方「+ 自定义节点」手动添加\n或在扫描分组里长按节点固定"
            } else {
                "暂无扫描节点\n点上方「快速刷新扫描」开始扫描"
            }
        } else {
            binding.tvEmptyHint.visibility = View.GONE
        }

        // 两个分组用不同的排布：扫描分组单列（原项目排版），固定分组双列网格。
        applyLayoutForTab()

        adapter.submitList(
            shown,
            store.isAutoLowestWarp(),
            store.getManualWarpNode(),
            globalLowestIp(),
            selectedTab == TAB_PINNED
        )
    }

    /** 全量节点里最优的 IP（扫描节点口径：按「Google 延迟 + 握手延迟」合计值 + 完整性）。 */
    private fun globalLowestIp(): String? =
        allNodes.filter { it.hasRtt }.minWithOrNull(WARP_ENDPOINT_RANK)?.ip

    /** 一键把当前列表里最优（未固定）的节点固定下来。 */
    private fun pinBestCurrentNode() {
        // 从全量数据里挑，而不是只看当前分组，避免停在「固定节点」页时误判为空
        val candidates = allNodes.filter { !it.custom }
        val best = candidates.minWithOrNull(WARP_ENDPOINT_RANK)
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
            // 与批量测速保持一致：ok=true 但 rttMs<=0 视为「没量到」，不要伪造成 1ms
            val googleRtt = if (resp.ok && resp.rttMs > 0L) resp.rttMs else 0L
            if (googleRtt > 0L) {
                val updated = node.copy(
                    rttMs = handshakeRtt,
                    googleRttMs = googleRtt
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

    /**
     * 测速按钮：只测「当前分组」的节点。
     *
     * 固定节点页签 → 只测 custom 节点；扫描节点页签 → 只测扫描结果。
     * 两边互不影响，结果也分别写回各自的存储。
     * 已连接时统一用 helper 账号探测，避免和当前隧道抢同一个 WARP 会话密钥。
     */
    private fun runSpeedTestForCurrentTab() {
        if (speedTesting) return
        val targets = nodesForCurrentTab()
        if (targets.isEmpty()) {
            Toast.makeText(requireContext(), "当前分组没有可测速的节点", Toast.LENGTH_SHORT).show()
            return
        }
        val runtime = VpnRuntimeState.snapshot.value
        val isActive = runtime.state == ConnectionState.CONNECTED ||
            runtime.state == ConnectionState.CONNECTING
        speedTesting = true
        updateSpeedTestButton()
        val label = if (selectedTab == TAB_PINNED) "固定节点" else "扫描节点"
        Toast.makeText(requireContext(), "开始测试 $label（共 ${targets.size} 个）…", Toast.LENGTH_SHORT).show()

        viewLifecycleOwner.lifecycleScope.launch {
            val account = if (isActive) {
                warpRepo.getOrRegisterHelperAccount().getOrNull() ?: store.getWarpAccount()
            } else {
                store.getWarpAccount()
            }
            if (account == null || !account.isValid) {
                speedTesting = false
                updateSpeedTestButton()
                if (_binding != null) {
                    Toast.makeText(requireContext(), "请先在首页注册 WARP 账号后再测速", Toast.LENGTH_SHORT).show()
                }
                return@launch
            }

            var okCount = 0
            var done = 0
            for (node in targets) {
                if (_binding == null) break
                val result = probeOneNode(account, node)
                done++
                if (result != null) {
                    okCount++
                    applyProbeResult(result)
                }
                if (_binding == null) break
                updateSpeedTestButton(progress = "测速 $done/${targets.size}")
            }
            speedTesting = false
            updateSpeedTestButton()
            WarpScanCoordinator.refreshPinned(store)
            if (_binding != null) {
                Toast.makeText(
                    requireContext(),
                    "测速完成：$okCount/${targets.size} 个节点可用",
                    Toast.LENGTH_LONG
                ).show()
            }
        }
    }

    /**
     * 测单个节点：先握手拿真实网络延迟，再在隧道内探 Google 204。
     * 返回 null 表示节点不可用（握手失败），调用方据此统计成功数。
     */
    private suspend fun probeOneNode(
        account: WarpAccount,
        node: WarpEndpoint
    ): WarpEndpoint? = withContext(Dispatchers.IO) {
        val handshake = NativeVpnCore.probeWarpHandshakeParsed(
            WarpHandshakeProbeRequest(
                privateKey = account.privateKey,
                peerPublicKey = account.peerPublicKey,
                endpoint = node.ip,
                port = node.port,
                reserved = account.reserved,
                timeoutMs = 3000,
                attempts = 2
            )
        )
        if (!handshake.ok) return@withContext null
        val handshakeRtt = handshake.bestRttMs.coerceAtLeast(1L)
        val resp = NativeVpnCore.probeWarpGoogle204Parsed(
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
                timeoutMs = 5000
            )
        )
        // ok 只代表隧道内 204 通了，不代表真的量到了 RTT。
        // so 侧可能返回 ok=true 但 rttMs 还是 -1（未测量），
        // 原来这里写 coerceAtLeast(1L) 会把它硬掰成 1ms，
        // 于是「Google + 握手」合计值恒等于「握手 + 1」，
        // 排序看起来就跟只按握手排一模一样。现在缺失就如实置 0。
        val googleRtt = if (resp.ok && resp.rttMs > 0L) resp.rttMs else 0L
        node.copy(rttMs = handshakeRtt, googleRttMs = googleRtt)
    }

    /**
     * 按钮显示状态：
     *   空闲 → 完整显示，可点
     *   测速中 → 显示「测速 3/12」并禁用，防止重复触发
     * 半隐藏状态由 setSpeedTestButtonHalfHidden 单独控制，两者互不影响。
     */
    private fun updateSpeedTestButton(progress: String? = null) {
        val b = _binding ?: return
        b.btnSpeedTest.isEnabled = !speedTesting
        b.btnSpeedTest.text = when {
            speedTesting && progress != null -> progress
            speedTesting -> "测速中"
            else -> "测速"
        }
    }

    /**
     * 把测速按钮「沉」到屏幕底部一半，只露出上半截。
     *
     * 用 translationY 而不是改 margin：不改布局参数能避免触发重新测量，
     * 滚动时不会被拖得一顿一顿。位移量取按钮自身高度的一半，
     * 这样正好只露上半；露出的部分仍可点击（View 的可见区域才响应触摸）。
     */
    private fun setSpeedTestButtonHalfHidden(half: Boolean) {
        val b = _binding ?: return
        if (b.btnSpeedTest.translationY == 0f && !half) return
        val halfShift = b.btnSpeedTest.height / 2f
        b.btnSpeedTest.animate()
            .translationY(if (half) halfShift else 0f)
            .setDuration(160L)
            .start()
    }

    private fun extendedRtt(rtt: Long): String = if (rtt < 0) "?" else rtt.toString()

    /** 若该节点是固定节点则把探测结果写回固定列表，否则写入扫描结果。 */
    private fun applyProbeResult(updated: WarpEndpoint): Boolean {
        return if (updated.custom || store.isCustomWarpNode(updated.ip)) {
            // 固定节点：只更新数值，顺序保持用户添加的先后，不排序
            store.updateCustomWarpNode(updated.ip, updated.copy(custom = true))
            true
        } else {
            // 扫描节点：先换数值，再按「Google 延迟 + 握手延迟」合计值重排后写回。
            // 原来这里只有 map 替换、没有排序，所以测速测出的新数值不会改变列表位置。
            val scanned = store.getScannedWarpNodes().map {
                if (it.ip == updated.ip) updated.copy(custom = false) else it
            }.sortedWith(WARP_ENDPOINT_RANK)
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
                (layoutManager as? LinearLayoutManager)?.scrollToPositionWithOffset(pos, offset)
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
        val lm = layoutManager as? LinearLayoutManager ?: return
        val firstPos = lm.findFirstVisibleItemPosition()
        if (firstPos != RecyclerView.NO_POSITION) {
            val firstView = lm.findViewByPosition(firstPos)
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
    ) : RecyclerView.Adapter<RecyclerView.ViewHolder>() {

        /** 扫描节点分组：用原项目 item_warp_node.xml（单列，一横排一个）。 */
        private val VIEW_SCANNED = 0
        /** 固定节点分组：用 item_warp_node_pinned.xml（双列网格，一行两个）。 */
        private val VIEW_PINNED = 1

        private var items: List<WarpEndpoint> = emptyList()
        private var autoLowest: Boolean = true
        private var manualSelected: WarpEndpoint? = null
        private var lowestIp: String? = null
        /** true = 当前显示的是固定节点分组，决定用哪种卡片布局。 */
        private var pinnedTab: Boolean = false


        fun currentItems(): List<WarpEndpoint> = items.toList()

        /**
         * @param lowestIp 全量节点里延迟最优的 IP，由调用方按全量数据算好传入。
         *                 否则切到「固定节点」分组时会误把固定节点里最低的那个标成「自动首选」。
         */
        fun submitList(
            list: List<WarpEndpoint>,
            auto: Boolean,
            manual: WarpEndpoint?,
            globalLowestIp: String?,
            pinned: Boolean
        ) {
            // Preserve the exact order passed in (only deduplicate by IP)
            val clean = list.distinctBy { it.ip }
            if (clean == items && autoLowest == auto &&
                manualSelected == manual && lowestIp == globalLowestIp &&
                pinnedTab == pinned
            ) {
                return
            }
            items = clean
            autoLowest = auto
            manualSelected = manual
            lowestIp = globalLowestIp
            // 卡片类型由 pinnedTab 决定，切换分组时需整体重建
            pinnedTab = pinned
            notifyDataSetChanged()
        }

        fun refreshSelection(auto: Boolean, manual: WarpEndpoint?) {
            if (autoLowest == auto && manualSelected == manual) return
            autoLowest = auto
            manualSelected = manual
            notifyDataSetChanged()
        }

        /** 扫描分组用单列布局，固定分组用双列布局，两套 ViewHolder 各自持有自己的 binding。 */
        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): RecyclerView.ViewHolder {
            val inflater = LayoutInflater.from(parent.context)
            return if (viewType == VIEW_PINNED) {
                VHPinned(ItemWarpNodePinnedBinding.inflate(inflater, parent, false))
            } else {
                VH(ItemWarpNodeBinding.inflate(inflater, parent, false))
            }
        }

        override fun getItemViewType(position: Int): Int =
            if (pinnedTab) VIEW_PINNED else VIEW_SCANNED

        /** 一卡一节点，行数就是节点数。 */
        override fun getItemCount(): Int = items.size

        /**
         * 扫描节点卡片：与项目原版完全一致 ——
         *   主行「地址 + 8.x / IPv6 / 地区 / 最低延迟 徽标」，右侧大号延迟，
         *   小字行沿用原版逻辑（Google 延迟 + 自动首选 / 已选中 状态）。
         */
        override fun onBindViewHolder(holder: RecyclerView.ViewHolder, position: Int) {
            val item = items[position]
            if (holder is VHPinned) bindPinned(holder, item) else bindScanned(holder as VH, item)
        }

        private fun bindScanned(holder: VH, item: WarpEndpoint) {
            val b = holder.binding
            val ctx = holder.itemView.context
            b.tvEndpoint.text = item.address
            // 右侧大号延迟：只显示握手延迟（与历史版本一致）。
            // 注意显示口径与排序口径是分开的：
            //   排序按「Google 延迟 + 握手延迟」的合计值（sortKeyMs），
            //   显示只给握手延迟。所以列表顺序会按合计值从优到劣，
            //   但右侧数字本身不一定单调递增——这是有意为之，不是没排序。
            val displayRtt = item.rttMs
            b.tvRtt.text = if (displayRtt in 1L..9998L) "$displayRtt ms" else "?"

            val isLowest = lowestIp != null && item.ip == lowestIp
            b.tvLowestBadge.visibility = if (isLowest) View.VISIBLE else View.GONE

            if (item.is8x) {
                b.tv8xBadge.visibility = View.VISIBLE
                b.tv8xBadge.text = "8.x"
            } else if (item.isIPv6) {
                b.tv8xBadge.visibility = View.VISIBLE
                b.tv8xBadge.text = "IPv6"
            } else {
                b.tv8xBadge.visibility = View.GONE
            }

            val regionText = item.regionDisplay
            if (regionText.isNotBlank()) {
                b.tvRegionBadge.visibility = View.VISIBLE
                b.tvRegionBadge.text = regionText
            } else {
                b.tvRegionBadge.visibility = View.GONE
            }
            val rttColorAttr = when {
                displayRtt in 1L..80L -> R.attr.c_accent_primary
                displayRtt in 1L..180L -> R.attr.c_accent_amber
                else -> R.attr.c_accent_danger
            }
            b.tvRtt.setTextColor(MaterialColors.getColor(holder.itemView, rttColorAttr))

            val isSelected = if (autoLowest) {
                isLowest
            } else {
                manualSelected?.ip == item.ip && manualSelected?.port == item.port
            }
            applyCardSelection(b.cardWarpNode, holder.itemView, isSelected)

            // 小字行回复原版：只显示 Google 延迟 + 自动首选 / 已选中 状态。
            // 握手延迟已经在右侧大号数字里了，这里不再重复一遍。
            val parts = buildList {
                if (item.googleRttMs > 0) add("Google ${item.googleRttMs} ms")
                when {
                    isSelected && autoLowest -> add("自动首选")
                    isSelected -> add("已选中")
                }
            }
            if (parts.isEmpty()) {
                b.tvNodeSubtitle.visibility = View.GONE
            } else {
                b.tvNodeSubtitle.visibility = View.VISIBLE
                b.tvNodeSubtitle.text = parts.joinToString(" · ")
            }

            b.cellRoot.setOnClickListener { onClick(item) }
            b.cellRoot.setOnLongClickListener {
                onMenu(item)
                true
            }
        }

        /** 固定节点卡片：双列网格里的一格，结构与 v1.4.0 一致——名字 + 8.x 徽标 / 小字 / 延迟。 */
        private fun bindPinned(holder: VHPinned, item: WarpEndpoint) {
            val b = holder.binding

            // 名称优先级：备注名 > 地区 > IP
            b.tvNodeName.text = when {
                item.custom && item.noteText.isNotBlank() -> item.noteText
                item.regionDisplay.isNotBlank() -> item.regionDisplay
                else -> item.ip
            }

            b.tvRtt.text = "${item.rttMs} ms"

            if (item.is8x) {
                b.tv8xBadge.visibility = View.VISIBLE
                b.tv8xBadge.text = "8.x"
            } else if (item.isIPv6) {
                b.tv8xBadge.visibility = View.VISIBLE
                b.tv8xBadge.text = "IPv6"
            } else {
                b.tv8xBadge.visibility = View.GONE
            }

            val rttColorAttr = when {
                item.rttMs <= 80 -> R.attr.c_accent_primary
                item.rttMs <= 180 -> R.attr.c_accent_amber
                else -> R.attr.c_accent_danger
            }
            b.tvRtt.setTextColor(MaterialColors.getColor(holder.itemView, rttColorAttr))

            // 小字行：固定节点只显示 Google 延迟，不显示「自动首选 / 已选中」
            if (item.googleRttMs > 0) {
                b.tvNodeSubtitle.visibility = View.VISIBLE
                b.tvNodeSubtitle.text = "Google ${item.googleRttMs} ms"
            } else {
                b.tvNodeSubtitle.visibility = View.GONE
            }

            val isLowest = lowestIp != null && item.ip == lowestIp
            val isSelected = if (autoLowest) {
                isLowest
            } else {
                manualSelected?.ip == item.ip && manualSelected?.port == item.port
            }
            applyCardSelection(b.cardWarpNodePinned, holder.itemView, isSelected)

            b.cellRootPinned.setOnClickListener { onClick(item) }
            b.cellRootPinned.setOnLongClickListener {
                onMenu(item)
                true
            }
        }

        /**
         * 整卡边框高亮：选中时描边换成强调色并加粗到 2dp，未选中保持 1dp 细边。
         * strokeWidth 的单位是 px 且类型为 Int，必须自己把 dp 换算成 px 再取整。
         */
        private fun applyCardSelection(
            card: com.google.android.material.card.MaterialCardView,
            anchor: View,
            isSelected: Boolean
        ) {
            val density = anchor.resources.displayMetrics.density
            card.strokeColor = MaterialColors.getColor(
                anchor,
                if (isSelected) R.attr.c_accent_primary else R.attr.c_stroke_subtle
            )
            card.strokeWidth = ((if (isSelected) 2f else 1f) * density).toInt().coerceAtLeast(1)
        }

        class VH(val binding: ItemWarpNodeBinding) : RecyclerView.ViewHolder(binding.root)
        class VHPinned(val binding: ItemWarpNodePinnedBinding) : RecyclerView.ViewHolder(binding.root)
    }
}
