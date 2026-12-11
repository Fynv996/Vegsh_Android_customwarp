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
            WarpScanCoordinator.stopScan(store, warpRepo, adapter.currentItems())
        }

        binding.btnAddCustomNode.setOnClickListener { showCustomNodeDialog(null) }
        binding.btnQuickAddFromList.setOnClickListener { pinBestCurrentNode() }
    }

    /** 一键把当前列表里延迟最优（未固定）的节点固定下来。 */
    private fun pinBestCurrentNode() {
        val candidates = adapter.currentItems().filter { !it.custom }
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
        Toast.makeText(requireContext(), "已取消固定 ${node.ip}", Toast.LENGTH_SHORT).show()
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
            if (resp.ok) {
                val updated = node.copy(
                    rttMs = resp.rttMs.coerceAtLeast(1L),
                    googleRttMs = resp.rttMs.coerceAtLeast(1L)
                )
                if (applyProbeResult(updated)) {
                    WarpScanCoordinator.refreshPinned(store)
                    Toast.makeText(
                        requireContext(),
                        "${updated.address} 可用 · Google ${extendedRtt(resp.rttMs)}ms",
                        Toast.LENGTH_LONG
                    ).show()
                }
            } else {
                Toast.makeText(
                    requireContext(),
                    "${node.address} 不可用：${resp.error.ifBlank { "握手或 Google 探测失败" }}",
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

        val nodes = uiState.nodes
        adapter.submitList(nodes, store.isAutoLowestWarp(), store.getManualWarpNode())

        if (!hasRestoredScroll && nodes.isNotEmpty()) {
            hasRestoredScroll = true
            val pos = WarpScanCoordinator.lastScrollPosition
            val offset = WarpScanCoordinator.lastScrollOffset
            if (pos in nodes.indices) {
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

        fun submitList(list: List<WarpEndpoint>, auto: Boolean, manual: WarpEndpoint?) {
            // Preserve the exact order passed in (only deduplicate by IP)
            val clean = list.distinctBy { it.ip }
            if (clean == items && autoLowest == auto && manualSelected == manual) {
                return
            }
            items = clean
            autoLowest = auto
            manualSelected = manual
            lowestIp = items.filter { it.hasRtt }.minByOrNull { it.rttMs }?.ip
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
            holder.binding.tvEndpoint.text = item.address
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

            val rttColor = when {
                item.rttMs !in 1L..9998L -> R.color.text_muted
                item.rttMs <= 80 -> R.color.accent_primary
                item.rttMs <= 180 -> R.color.accent_amber
                else -> R.color.accent_danger
            }
            holder.binding.tvRtt.setTextColor(ContextCompat.getColor(ctx, rttColor))

            val isSelected = if (autoLowest) {
                isLowest
            } else {
                manualSelected?.ip == item.ip && manualSelected?.port == item.port
            }
            holder.binding.cardWarpNode.strokeColor = ContextCompat.getColor(
                ctx,
                if (isSelected) R.color.accent_primary else R.color.stroke_subtle
            )
            holder.binding.cardWarpNode.strokeWidth = if (isSelected) 3 else 1
            val parts = buildList {
                if (item.googleRttMs > 0) add("Google ${item.googleRttMs} ms")
                if (item.custom) add("自定义固定")
                when {
                    isSelected && autoLowest -> add("自动首选")
                    isSelected -> add("已选中")
                }
            }
            if (parts.isEmpty()) {
                holder.binding.tvNodeSubtitle.visibility = View.GONE
            } else {
                holder.binding.tvNodeSubtitle.visibility = View.VISIBLE
                holder.binding.tvNodeSubtitle.text = parts.joinToString(" · ")
            }

            holder.binding.cardWarpNode.setOnClickListener { onClick(item) }
            holder.binding.btnNodeMenu.setOnClickListener { onMenu(item) }
        }

        override fun getItemCount(): Int = items.size

        class VH(val binding: ItemWarpNodeBinding) : RecyclerView.ViewHolder(binding.root)
    }
}
