package com.vegsh.vpn.ui

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.color.MaterialColors
import com.google.android.material.chip.Chip
import com.vegsh.vpn.R
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.data.ProtonHumanVerificationException
import com.vegsh.vpn.data.ProtonRepository
import com.vegsh.vpn.data.ProtonServerNode
import com.vegsh.vpn.data.ProxyMode
import com.vegsh.vpn.data.VpnGateNode
import com.vegsh.vpn.data.VpnGateRepository
import com.vegsh.vpn.data.VpnGateTestProgress
import com.vegsh.vpn.data.WireGuardNativeConfig
import com.vegsh.vpn.databinding.FragmentVpngateBinding
import com.vegsh.vpn.databinding.ItemProtonNodeBinding
import com.vegsh.vpn.databinding.ItemVpngateNodeBinding
import com.vegsh.vpn.vpn.ConnectionState
import com.vegsh.vpn.vpn.VpnRuntimeState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import java.util.Locale

class VpnGateFragment : Fragment() {

    private var _binding: FragmentVpngateBinding? = null
    private val binding get() = _binding!!

    private lateinit var store: PrefsStore
    private lateinit var repo: VpnGateRepository
    private lateinit var protonRepo: ProtonRepository
    private lateinit var adapter: VpnGateAdapter
    private lateinit var protonAdapter: ProtonNodeAdapter

    // VPNGate state (collapsed by default)
    private var allNodes: List<VpnGateNode> = emptyList()
    private var selectedCountryCode: String = COUNTRY_ALL
    private var isRebuildingChips: Boolean = false
    private var isLoading: Boolean = false
    private var isTesting204: Boolean = false
    private var isVpnGateExpanded: Boolean = false
    private var testJob: Job? = null

    // Proton VPN state (collapsed by default)
    private var allProtonNodes: List<ProtonServerNode> = emptyList()
    private var selectedProtonCountryCode: String = COUNTRY_ALL
    private var isRebuildingProtonChips: Boolean = false
    private var isLoadingProton: Boolean = false
    private var isProtonExpanded: Boolean = false

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        _binding = FragmentVpngateBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        store = PrefsStore(requireContext())
        repo = VpnGateRepository(store)
        protonRepo = ProtonRepository(store)

        setupVpnGateSection()
        setupProtonSection()

        // Load cached nodes while keeping both sections collapsed by default
        allNodes = VpnGateRepository.sortNodesWith204Priority(store.getCachedVpnGateNodes())
        rebuildRegionChipsAndList()
        refreshSelectedBanner()
        setVpnGateExpanded(false)

        allProtonNodes = store.getCachedProtonServers()
        rebuildProtonRegionChipsAndList()
        refreshSelectedProtonBanner()
        setProtonExpanded(false)

        // If navigated here from Home Proton card "去连接", auto-refresh Proton and expand its list
        val host = activity as? MainActivity
        if (host?.pendingAutoRefreshProton == true) {
            host.pendingAutoRefreshProton = false
            triggerProtonRefreshAndExpand()
        }
    }

    fun triggerProtonRefreshAndExpand() {
        if (_binding == null) return
        binding.scrollExitConnections.post {
            _binding?.let { b ->
                b.scrollExitConnections.smoothScrollTo(0, b.cardProtonHeader.top)
            }
        }
        refreshProtonFromNetwork()
    }

    // =========================================================================
    // VPNGate Section
    // =========================================================================

    private fun setupVpnGateSection() {
        adapter = VpnGateAdapter(
            onUseChain = { node ->
                if (isTesting204) {
                    stop204Test()
                }
                store.setSelectedVpnGateNode(node)
                store.setProxyMode(ProxyMode.CHAIN_WARP_VPNGATE)
                refreshSelectedBanner()
                adapter.setSelected(node)
                Toast.makeText(
                    requireContext(),
                    "正在启动链式代理 (WARP → ${formatRegionLabel(node)})…",
                    Toast.LENGTH_SHORT
                ).show()
                (activity as? MainActivity)?.apply {
                    navigateToHome()
                    connectVpnNow()
                }
            },
            onUseDirect = { node ->
                store.setSelectedVpnGateNode(node)
                store.setProxyMode(ProxyMode.VPNGATE_DIRECT)
                refreshSelectedBanner()
                adapter.setSelected(node)
                Toast.makeText(
                    requireContext(),
                    "已设为直连节点 (${node.displayEndpoint})",
                    Toast.LENGTH_SHORT
                ).show()
                (activity as? MainActivity)?.navigateToHome()
            }
        )

        binding.rvVpnGateNodes.layoutManager = LinearLayoutManager(requireContext())
        binding.rvVpnGateNodes.adapter = adapter
        binding.rvVpnGateNodes.isNestedScrollingEnabled = false

        binding.chipGroupRegion.setOnCheckedStateChangeListener { group, checkedIds ->
            if (isRebuildingChips) return@setOnCheckedStateChangeListener
            val checkedId = checkedIds.firstOrNull()
            val chip = checkedId?.let { group.findViewById<Chip>(it) }
            val newCode = (chip?.tag as? String) ?: COUNTRY_ALL
            if (newCode != selectedCountryCode) {
                selectedCountryCode = newCode
                applyListOnly()
                if (!isVpnGateExpanded && allNodes.isNotEmpty()) {
                    setVpnGateExpanded(true)
                }
            }
        }

        binding.btnRefreshVpnGate.setOnClickListener { refreshFromNetwork() }
        binding.btnToggleVpnGate.setOnClickListener {
            if (!isVpnGateExpanded && allNodes.isEmpty() && !isLoading) {
                Toast.makeText(requireContext(), "暂无缓存节点，正在刷新 VPNGate…", Toast.LENGTH_SHORT).show()
                refreshFromNetwork()
            } else {
                setVpnGateExpanded(!isVpnGateExpanded)
            }
        }
        binding.btnTest204.setOnClickListener {
            if (isTesting204) {
                stop204Test()
            } else {
                start204Test()
            }
        }
    }

    private fun setVpnGateExpanded(expanded: Boolean) {
        isVpnGateExpanded = expanded
        val filteredCount = filteredNodes().size
        binding.rvVpnGateNodes.visibility = if (expanded && filteredCount > 0) View.VISIBLE else View.GONE
        updateVpnGateToggleButtonText(filteredCount)
    }

    private fun updateVpnGateToggleButtonText(count: Int = filteredNodes().size) {
        val countSuffix = if (count > 0) " ($count)" else ""
        binding.btnToggleVpnGate.text = if (isVpnGateExpanded) "收起$countSuffix" else "展开$countSuffix"
    }

    private fun refreshFromNetwork() {
        if (isLoading) return
        if (isTesting204) stop204Test()

        isLoading = true
        binding.btnRefreshVpnGate.isEnabled = false
        binding.btnTest204.isEnabled = false
        binding.progressVpnGate.isIndeterminate = true
        binding.progressVpnGate.visibility = View.VISIBLE

        val snap = VpnRuntimeState.snapshot.value
        val viaActiveWarp = snap.state == ConnectionState.CONNECTED && snap.activeWarpEndpoint.isNotBlank()
        binding.tvVpnGateStatus.text = if (viaActiveWarp) {
            "正在直接通过当前连接的 WARP (${snap.activeWarpEndpoint}) 拉取全部 VPNGate 节点…"
        } else {
            "正在通过 WARP 隧道拉取全部国家/地区的 VPNGate 节点…"
        }

        viewLifecycleOwner.lifecycleScope.launch {
            val res = repo.fetchNodes(probeJpNodes = false)
            isLoading = false
            if (_binding == null) return@launch
            binding.btnRefreshVpnGate.isEnabled = true
            binding.btnTest204.isEnabled = true
            binding.progressVpnGate.visibility = View.GONE
            res.onSuccess { fetchResult ->
                val list = VpnGateRepository.sortNodesWith204Priority(fetchResult.nodes)
                allNodes = list
                val regionCount = list.map { normalizeCountryKey(it) }.distinct().size
                binding.tvVpnGateStatus.text =
                    "已通过 ${fetchResult.routeDesc} 获取 ${list.size} 个节点（覆盖 $regionCount 个国家/地区），可按国家筛选或点「延迟测试」"
                rebuildRegionChipsAndList()
                // Auto-expand after clicking Refresh
                setVpnGateExpanded(true)
            }.onFailure { err ->
                binding.tvVpnGateStatus.text = "拉取失败：${err.message}"
                Toast.makeText(requireContext(), "VPNGate 刷新失败: ${err.message}", Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun start204Test() {
        if (isLoading || isTesting204) return
        val targets = filteredNodes()
        if (targets.isEmpty()) {
            Toast.makeText(requireContext(), "当前列表为空，请先点击「刷新」获取节点", Toast.LENGTH_SHORT).show()
            return
        }

        val targetKeys = targets.map { it.nodeKey }.toSet()
        allNodes = allNodes.map { n ->
            if (n.nodeKey in targetKeys) n.copy(google204Ms = -1L, google204Tested = false) else n
        }
        rebuildRegionChipsAndList()
        if (!isVpnGateExpanded) {
            setVpnGateExpanded(true)
        }

        isTesting204 = true
        binding.btnRefreshVpnGate.isEnabled = false
        binding.btnTest204.text = "停止测试"
        binding.progressVpnGate.isIndeterminate = false
        binding.progressVpnGate.max = targets.size
        binding.progressVpnGate.progress = 0
        binding.progressVpnGate.visibility = View.VISIBLE
        binding.tvVpnGateStatus.text = "正在通过 WARP 以 20 并发测试 ${targets.size} 个节点的 Google 204 连通性…"

        testJob?.cancel()
        testJob = viewLifecycleOwner.lifecycleScope.launch {
            val res = repo.testNodesGoogle204(
                nodes = targets,
                concurrency = 20
            ) { prog ->
                viewLifecycleOwner.lifecycleScope.launch(Dispatchers.Main) {
                    if (_binding == null) return@launch
                    applyTestProgress(prog)
                }
            }

            isTesting204 = false
            if (_binding == null) return@launch
            binding.btnRefreshVpnGate.isEnabled = true
            binding.btnTest204.text = "延迟测试"
            binding.progressVpnGate.visibility = View.GONE

            res.onSuccess { finalProg ->
                applyTestProgress(finalProg)
                val route = finalProg.routeDesc.takeIf { it.isNotBlank() }?.let { " ($it)" }.orEmpty()
                binding.tvVpnGateStatus.text =
                    "Google 204 并发测试完成$route：共测 ${finalProg.tested}/${finalProg.total} 个，${finalProg.passed} 个通过并已置顶排序"
            }.onFailure { err ->
                binding.tvVpnGateStatus.text = "延迟测试失败：${err.message}"
                Toast.makeText(requireContext(), "延迟测试失败: ${err.message}", Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun stop204Test() {
        repo.cancel204Test()
        binding.tvVpnGateStatus.text = "已停止测试，当前已通过 Google 204 的节点已置顶"
    }

    private fun applyTestProgress(prog: VpnGateTestProgress) {
        if (prog.total > 0) {
            binding.progressVpnGate.isIndeterminate = false
            binding.progressVpnGate.max = prog.total
            binding.progressVpnGate.progress = prog.tested
        }
        if (prog.phase.isNotBlank()) {
            binding.tvVpnGateStatus.text = prog.phase
        }
        val results = prog.results.orEmpty()
        if (results.isNotEmpty()) {
            val map = results.associateBy { it.key }
            allNodes = VpnGateRepository.sortNodesWith204Priority(
                allNodes.map { n ->
                    val r = map[n.nodeKey]
                    if (r != null) {
                        n.copy(google204Ms = r.rttMs, google204Tested = true)
                    } else {
                        n
                    }
                }
            )
            rebuildRegionChipsAndList()
        }
    }

    private fun filteredNodes(): List<VpnGateNode> {
        val base = if (selectedCountryCode == COUNTRY_ALL) {
            allNodes
        } else {
            allNodes.filter { normalizeCountryKey(it) == selectedCountryCode }
        }
        return VpnGateRepository.sortNodesWith204Priority(base)
    }

    private fun rebuildRegionChipsAndList() {
        val group = binding.chipGroupRegion
        val grouped = allNodes.groupBy { normalizeCountryKey(it) }
            .entries
            .sortedWith(
                compareByDescending<Map.Entry<String, List<VpnGateNode>>> { it.value.size }
                    .thenBy { it.key }
            )

        if (selectedCountryCode != COUNTRY_ALL && grouped.none { it.key == selectedCountryCode }) {
            selectedCountryCode = COUNTRY_ALL
        }

        isRebuildingChips = true
        try {
            group.removeAllViews()

            val allPass = allNodes.count { it.passedGoogle204 }
            val allLabel = if (allPass > 0) {
                "全部 ($allPass/${allNodes.size})"
            } else {
                "全部 (${allNodes.size})"
            }
            group.addView(createRegionChip(group, COUNTRY_ALL, allLabel, selectedCountryCode == COUNTRY_ALL))

            for ((code, nodes) in grouped) {
                val sample = nodes.first()
                val name = localizedCountryName(code, sample.countryLong)
                val passCount = nodes.count { it.passedGoogle204 }
                val label = if (passCount > 0) {
                    "$name ($passCount/${nodes.size})"
                } else {
                    "$name (${nodes.size})"
                }
                group.addView(createRegionChip(group, code, label, selectedCountryCode == code))
            }
        } finally {
            isRebuildingChips = false
        }

        applyListOnly()
    }

    private fun applyListOnly() {
        val list = filteredNodes()
        adapter.submitList(list, store.getSelectedVpnGateNode())
        binding.rvVpnGateNodes.visibility = if (isVpnGateExpanded && list.isNotEmpty()) View.VISIBLE else View.GONE
        updateVpnGateToggleButtonText(list.size)
    }

    private fun refreshSelectedBanner() {
        val sel = store.getSelectedVpnGateNode()
        binding.tvSelectedVpnGate.text = if (sel == null) {
            "当前未选择 VPNGate 出口节点"
        } else {
            val tagLatency = if (sel.passedGoogle204) " · ${sel.google204Ms}ms" else ""
            "当前已选：${formatRegionLabel(sel)} · ${sel.displayEndpoint}$tagLatency"
        }
    }

    // =========================================================================
    // Proton VPN Section
    // =========================================================================

    private fun setupProtonSection() {
        protonAdapter = ProtonNodeAdapter(
            onUseChain = { node ->
                if (isTesting204) {
                    stop204Test()
                }
                store.setSelectedProtonServer(node)
                store.setProxyMode(ProxyMode.CHAIN_WARP_PROTON)
                refreshSelectedProtonBanner()
                protonAdapter.setSelected(node)
                Toast.makeText(
                    requireContext(),
                    "正在启动链式代理 (WARP → Proton ${node.name})…",
                    Toast.LENGTH_SHORT
                ).show()
                (activity as? MainActivity)?.apply {
                    navigateToHome()
                    connectVpnNow()
                }
            }
        )

        binding.rvProtonNodes.layoutManager = LinearLayoutManager(requireContext())
        binding.rvProtonNodes.adapter = protonAdapter
        binding.rvProtonNodes.isNestedScrollingEnabled = false

        binding.chipGroupProtonRegion.setOnCheckedStateChangeListener { group, checkedIds ->
            if (isRebuildingProtonChips) return@setOnCheckedStateChangeListener
            val checkedId = checkedIds.firstOrNull()
            val chip = checkedId?.let { group.findViewById<Chip>(it) }
            val newCode = (chip?.tag as? String) ?: COUNTRY_ALL
            if (newCode != selectedProtonCountryCode) {
                selectedProtonCountryCode = newCode
                applyProtonListOnly()
                if (!isProtonExpanded && allProtonNodes.isNotEmpty()) {
                    setProtonExpanded(true)
                }
            }
        }

        binding.btnRefreshProton.setOnClickListener {
            refreshProtonFromNetwork()
        }

        binding.btnToggleProton.setOnClickListener {
            if (!isProtonExpanded && allProtonNodes.isEmpty() && !isLoadingProton) {
                Toast.makeText(requireContext(), "暂无缓存节点，正在刷新 Proton 免费节点…", Toast.LENGTH_SHORT).show()
                refreshProtonFromNetwork()
            } else {
                setProtonExpanded(!isProtonExpanded)
            }
        }
    }

    private fun setProtonExpanded(expanded: Boolean) {
        isProtonExpanded = expanded
        val count = filteredProtonNodes().size
        binding.rvProtonNodes.visibility = if (expanded && count > 0) View.VISIBLE else View.GONE
        updateProtonToggleButtonText(count)
    }

    private fun updateProtonToggleButtonText(count: Int = filteredProtonNodes().size) {
        val countSuffix = if (count > 0) " ($count)" else ""
        binding.btnToggleProton.text = if (isProtonExpanded) "收起$countSuffix" else "展开$countSuffix"
    }

    private fun refreshProtonFromNetwork(
        hvToken: String = "",
        hvType: String = "",
        pendingUid: String = "",
        pendingToken: String = "",
        preferredWarpConfig: WireGuardNativeConfig? = null,
        preferredReusedPrimaryKey: Boolean = false,
        hvAttempt: Int = 0
    ) {
        if (isLoadingProton && hvAttempt == 0) return
        isLoadingProton = true
        binding.btnRefreshProton.isEnabled = false
        binding.btnRefreshProton.text = if (hvAttempt > 0) "验证中…" else "刷新中…"
        binding.progressProton.isIndeterminate = true
        binding.progressProton.visibility = View.VISIBLE

        val hasAccount = store.getProtonAccount()?.isValid == true
        binding.tvProtonStatus.text = when {
            hvAttempt > 0 -> "人机验证已通过，正在拉取 Proton 免费节点列表…"
            hasAccount -> "正在经由 WARP 通道刷新 Proton 免费节点与 WireGuard 证书…"
            else -> "尚未注册 Proton 游客账号，正在经由 WARP 通道自动注册并获取免费节点…"
        }

        viewLifecycleOwner.lifecycleScope.launch {
            val res = if (hasAccount) {
                protonRepo.refreshServersAndCert(
                    forceRefreshCert = false,
                    hvToken = hvToken,
                    hvType = hvType,
                    pendingUid = pendingUid,
                    pendingToken = pendingToken,
                    preferredWarpConfig = preferredWarpConfig,
                    preferredReusedPrimaryKey = preferredReusedPrimaryKey
                )
            } else {
                protonRepo.registerGuestAccount(
                    forceNew = true,
                    hvToken = hvToken,
                    hvType = hvType,
                    pendingUid = pendingUid,
                    pendingToken = pendingToken,
                    preferredWarpConfig = preferredWarpConfig,
                    preferredReusedPrimaryKey = preferredReusedPrimaryKey
                )
            }

            if (_binding == null) {
                isLoadingProton = false
                return@launch
            }

            res.onSuccess { resp ->
                isLoadingProton = false
                binding.btnRefreshProton.isEnabled = true
                binding.btnRefreshProton.text = "刷新"
                binding.progressProton.visibility = View.GONE

                allProtonNodes = store.getCachedProtonServers()
                rebuildProtonRegionChipsAndList()
                refreshSelectedProtonBanner()
                // Auto-expand Proton node list after refresh
                setProtonExpanded(true)

                val regionCount = allProtonNodes.map { normalizeProtonCountry(it) }.distinct().size
                val route = resp.routeDesc.takeIf { it.isNotBlank() }?.let { "经由 $it " }.orEmpty()
                binding.tvProtonStatus.text =
                    "已${route}获取 ${allProtonNodes.size} 个 Proton 免费节点（覆盖 $regionCount 个国家/地区），点击节点「链式使用」即可连接"
                binding.scrollExitConnections.post {
                    _binding?.let { b ->
                        b.scrollExitConnections.smoothScrollTo(0, b.cardProtonHeader.top)
                    }
                }
            }.onFailure { err ->
                if (err is ProtonHumanVerificationException && hvAttempt < 3) {
                    showProtonHumanVerificationDialog(
                        ex = err,
                        onVerified = { solvedToken, solvedType ->
                            if (_binding == null || !isAdded) {
                                isLoadingProton = false
                                return@showProtonHumanVerificationDialog
                            }
                            refreshProtonFromNetwork(
                                hvToken = solvedToken,
                                hvType = solvedType,
                                pendingUid = err.challenge.pendingUid,
                                pendingToken = err.challenge.pendingToken,
                                preferredWarpConfig = err.warpConfigUsed,
                                preferredReusedPrimaryKey = err.reusedPrimaryKey,
                                hvAttempt = hvAttempt + 1
                            )
                        },
                        onCancelled = {
                            isLoadingProton = false
                            if (_binding == null) return@showProtonHumanVerificationDialog
                            binding.btnRefreshProton.isEnabled = true
                            binding.btnRefreshProton.text = "刷新"
                            binding.progressProton.visibility = View.GONE
                            binding.tvProtonStatus.text = "已取消 Proton 人机验证，可随时点击「刷新」重试。"
                        }
                    )
                    return@onFailure
                }

                isLoadingProton = false
                binding.btnRefreshProton.isEnabled = true
                binding.btnRefreshProton.text = "刷新"
                binding.progressProton.visibility = View.GONE
                binding.tvProtonStatus.text = "刷新 Proton 失败：${err.message}"
                Toast.makeText(requireContext(), "刷新 Proton 节点失败: ${err.message}", Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun showProtonHumanVerificationDialog(
        ex: ProtonHumanVerificationException,
        onVerified: (solvedToken: String, solvedType: String) -> Unit,
        onCancelled: () -> Unit
    ) {
        if (!isAdded || parentFragmentManager.isStateSaved) {
            onCancelled()
            return
        }
        binding.tvProtonStatus.text = "Proton 要求完成人机验证，请在弹出窗口中完成验证…"
        (childFragmentManager.findFragmentByTag(ProtonVerifyDialogFragment.TAG) as? ProtonVerifyDialogFragment)
            ?.dismissAllowingStateLoss()

        val dialog = ProtonVerifyDialogFragment.newInstance(
            challenge = ex.challenge,
            warpConfig = ex.warpConfigUsed,
            reusedPrimaryKey = ex.reusedPrimaryKey
        )
        dialog.onVerified = onVerified
        dialog.onCancelled = onCancelled
        dialog.show(childFragmentManager, ProtonVerifyDialogFragment.TAG)
    }

    private fun filteredProtonNodes(): List<ProtonServerNode> {
        val base = if (selectedProtonCountryCode == COUNTRY_ALL) {
            allProtonNodes
        } else {
            allProtonNodes.filter { normalizeProtonCountry(it) == selectedProtonCountryCode }
        }
        return base.sortedWith(compareBy<ProtonServerNode> { it.load }.thenBy { it.name })
    }

    private fun rebuildProtonRegionChipsAndList() {
        val group = binding.chipGroupProtonRegion
        val grouped = allProtonNodes.groupBy { normalizeProtonCountry(it) }
            .entries
            .sortedWith(
                compareByDescending<Map.Entry<String, List<ProtonServerNode>>> { it.value.size }
                    .thenBy { it.key }
            )

        if (selectedProtonCountryCode != COUNTRY_ALL && grouped.none { it.key == selectedProtonCountryCode }) {
            selectedProtonCountryCode = COUNTRY_ALL
        }

        isRebuildingProtonChips = true
        try {
            group.removeAllViews()
            group.addView(
                createRegionChip(
                    group,
                    COUNTRY_ALL,
                    "全部 (${allProtonNodes.size})",
                    selectedProtonCountryCode == COUNTRY_ALL
                )
            )
            for ((code, nodes) in grouped) {
                val label = "${localizedCountryName(code, code)} (${nodes.size})"
                group.addView(createRegionChip(group, code, label, selectedProtonCountryCode == code))
            }
        } finally {
            isRebuildingProtonChips = false
        }

        applyProtonListOnly()
    }

    private fun applyProtonListOnly() {
        val list = filteredProtonNodes()
        protonAdapter.submitList(list, store.getSelectedProtonServer())
        binding.rvProtonNodes.visibility = if (isProtonExpanded && list.isNotEmpty()) View.VISIBLE else View.GONE
        updateProtonToggleButtonText(list.size)
    }

    private fun refreshSelectedProtonBanner() {
        val sel = store.getSelectedProtonServer()
        binding.tvSelectedProton.text = if (sel == null) {
            "当前未选择 Proton 出口节点"
        } else {
            val city = sel.city.takeIf { it.isNotBlank() }?.let { " · $it" }.orEmpty()
            "当前已选：${sel.name} (${ProtonRepository.countryDisplayName(sel.exitCountry)}$city) · 负载 ${sel.load}%"
        }
    }

    // =========================================================================
    // Shared Chip Helper & Lifecycle
    // =========================================================================

    private fun createRegionChip(parent: ViewGroup, code: String, label: String, checked: Boolean): Chip {
        val chip = layoutInflater.inflate(
            R.layout.item_region_chip,
            parent,
            false
        ) as Chip
        chip.id = View.generateViewId()
        chip.tag = code
        chip.text = label
        chip.isChecked = checked
        return chip
    }

    override fun onDestroyView() {
        if (isTesting204) {
            repo.cancel204Test()
            isTesting204 = false
        }
        testJob?.cancel()
        super.onDestroyView()
        _binding = null
    }

    // =========================================================================
    // Adapters
    // =========================================================================

    private class VpnGateAdapter(
        private val onUseChain: (VpnGateNode) -> Unit,
        private val onUseDirect: (VpnGateNode) -> Unit
    ) : RecyclerView.Adapter<VpnGateAdapter.VH>() {

        private var items: List<VpnGateNode> = emptyList()
        private var selected: VpnGateNode? = null

        fun submitList(list: List<VpnGateNode>, sel: VpnGateNode?) {
            items = list
            selected = sel
            notifyDataSetChanged()
        }

        fun setSelected(sel: VpnGateNode?) {
            selected = sel
            notifyDataSetChanged()
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val b = ItemVpngateNodeBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            return VH(b)
        }

        override fun onBindViewHolder(holder: VH, position: Int) {
            val item = items[position]

            holder.binding.tvVgCountryIsp.text = formatRegionLabel(item)

            when {
                item.passedGoogle204 -> {
                    holder.binding.tvVg204Badge.visibility = View.VISIBLE
                    holder.binding.tvVg204Badge.text = "${item.google204Ms}ms"
                    holder.binding.tvVg204Badge.setBackgroundColor(
                        MaterialColors.getColor(holder.itemView.rootView, R.attr.c_badge_green_bg)
                    )
                    holder.binding.tvVg204Badge.setTextColor(
                        MaterialColors.getColor(holder.itemView.rootView, R.attr.c_accent_primary)
                    )
                }
                item.google204Tested -> {
                    holder.binding.tvVg204Badge.visibility = View.VISIBLE
                    holder.binding.tvVg204Badge.text = "超时"
                    holder.binding.tvVg204Badge.setBackgroundColor(
                        MaterialColors.getColor(holder.itemView.rootView, R.attr.c_chip_bg)
                    )
                    holder.binding.tvVg204Badge.setTextColor(
                        MaterialColors.getColor(holder.itemView.rootView, R.attr.c_text_muted)
                    )
                }
                else -> {
                    holder.binding.tvVg204Badge.visibility = View.GONE
                }
            }

            holder.binding.tvVgEndpoint.text =
                "${item.displayEndpoint} (${item.protocol})"
            holder.binding.tvVgResidentialBadge.visibility =
                if (item.isHomeBroadband) View.VISIBLE else View.GONE
            if (item.hostName.isNotBlank()) {
                holder.binding.tvVgHostName.visibility = View.VISIBLE
                holder.binding.tvVgHostName.text = "· ${item.hostName}"
            } else {
                holder.binding.tvVgHostName.visibility = View.GONE
            }

            if (item.rdns.isNotBlank()) {
                holder.binding.tvVgRdns.visibility = View.VISIBLE
                holder.binding.tvVgRdns.text = "PTR: ${item.rdns}"
            } else {
                holder.binding.tvVgRdns.visibility = View.GONE
            }

            val pingPart = when {
                item.passedGoogle204 -> "延迟 ${item.google204Ms}ms"
                item.liveRttMs > 0 -> "握手 ${item.liveRttMs}ms"
                item.ping >= 0 -> "报告 ${item.ping}ms"
                else -> "延迟未知"
            }
            val speedStr = String.format(Locale.US, "%.1f Mbps", item.speedMbps)
            holder.binding.tvVgMetrics.text = "$pingPart · $speedStr · 在线 ${item.sessions}"

            val isSel = selected?.ip == item.ip && selected?.remotePort == item.remotePort
            holder.binding.cardVpnGate.strokeColor = MaterialColors.getColor(
                holder.itemView,
                when {
                    isSel -> R.attr.c_accent_secondary
                    item.passedGoogle204 -> R.attr.c_accent_primary
                    else -> R.attr.c_stroke_subtle
                }
            )
            holder.binding.cardVpnGate.strokeWidth = if (isSel) 3 else 1

            holder.binding.btnUseChain.setOnClickListener { onUseChain(item) }
            holder.binding.btnUseDirect.setOnClickListener { onUseDirect(item) }
        }

        override fun getItemCount(): Int = items.size

        class VH(val binding: ItemVpngateNodeBinding) : RecyclerView.ViewHolder(binding.root)
    }

    private class ProtonNodeAdapter(
        private val onUseChain: (ProtonServerNode) -> Unit
    ) : RecyclerView.Adapter<ProtonNodeAdapter.VH>() {

        private var items: List<ProtonServerNode> = emptyList()
        private var selected: ProtonServerNode? = null

        fun submitList(list: List<ProtonServerNode>, sel: ProtonServerNode?) {
            items = list
            selected = sel
            notifyDataSetChanged()
        }

        fun setSelected(sel: ProtonServerNode?) {
            selected = sel
            notifyDataSetChanged()
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val b = ItemProtonNodeBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            return VH(b)
        }

        override fun onBindViewHolder(holder: VH, position: Int) {
            val item = items[position]

            val countryLabel = ProtonRepository.countryDisplayName(item.exitCountry)
            holder.binding.tvProtonNodeTitle.text = "${item.name} · $countryLabel"

            holder.binding.tvProtonLoadBadge.text = "负载 ${item.load}%"
            val (bgAttr, textAttr) = when {
                item.load < 60 -> R.attr.c_badge_green_bg to R.attr.c_accent_primary
                item.load < 85 -> R.attr.c_badge_blue_bg to R.attr.c_accent_amber
                else -> R.attr.c_badge_rose_bg to R.attr.c_accent_danger
            }
            holder.binding.tvProtonLoadBadge.setBackgroundColor(
                MaterialColors.getColor(holder.itemView, bgAttr)
            )
            holder.binding.tvProtonLoadBadge.setTextColor(
                MaterialColors.getColor(holder.itemView, textAttr)
            )

            holder.binding.tvProtonNodeEndpoint.text = "${item.displayEndpoint} (WireGuard)"
            val cityPart = item.city.takeIf { it.isNotBlank() }?.let { "$it · " }.orEmpty()
            holder.binding.tvProtonNodeMeta.text = "${cityPart}免费节点 · 双重 WireGuard 链式出口"

            val isSel = selected?.nodeKey == item.nodeKey
            holder.binding.cardProtonNode.strokeColor = MaterialColors.getColor(
                holder.itemView,
                if (isSel) R.attr.c_accent_secondary else R.attr.c_stroke_subtle
            )
            holder.binding.cardProtonNode.strokeWidth = if (isSel) 3 else 1

            holder.binding.btnUseProtonChain.setOnClickListener { onUseChain(item) }
        }

        override fun getItemCount(): Int = items.size

        class VH(val binding: ItemProtonNodeBinding) : RecyclerView.ViewHolder(binding.root)
    }

    companion object {
        private const val COUNTRY_ALL = "__ALL__"

        private val COUNTRY_CN_NAMES = mapOf(
            "JP" to "日本",
            "KR" to "韩国",
            "US" to "美国",
            "TW" to "中国台湾",
            "HK" to "中国香港",
            "SG" to "新加坡",
            "TH" to "泰国",
            "VN" to "越南",
            "ID" to "印度尼西亚",
            "MY" to "马来西亚",
            "PH" to "菲律宾",
            "IN" to "印度",
            "GB" to "英国",
            "UK" to "英国",
            "DE" to "德国",
            "FR" to "法国",
            "NL" to "荷兰",
            "RU" to "俄罗斯",
            "CA" to "加拿大",
            "AU" to "澳大利亚",
            "NZ" to "新西兰",
            "BR" to "巴西",
            "AR" to "阿根廷",
            "MX" to "墨西哥",
            "IT" to "意大利",
            "ES" to "西班牙",
            "SE" to "瑞典",
            "CH" to "瑞士",
            "PL" to "波兰",
            "UA" to "乌克兰",
            "TR" to "土耳其",
            "ZA" to "南非",
            "IL" to "以色列",
            "AE" to "阿联酋",
            "KH" to "柬埔寨",
            "LA" to "老挝",
            "MM" to "缅甸",
            "BD" to "孟加拉国",
            "PK" to "巴基斯坦",
            "MN" to "蒙古",
            "RO" to "罗马尼亚",
            "FI" to "芬兰",
            "NO" to "挪威",
            "DK" to "丹麦",
            "AT" to "奥地利",
            "BE" to "比利时",
            "IE" to "爱尔兰",
            "PT" to "葡萄牙",
            "CZ" to "捷克",
            "GR" to "希腊",
            "CL" to "智利",
            "CO" to "哥伦比亚",
            "PE" to "秘鲁",
            "VE" to "委内瑞拉",
            "EG" to "埃及"
        )

        private fun normalizeCountryKey(node: VpnGateNode): String {
            val shortCode = node.countryShort.trim().uppercase(Locale.US)
            if (shortCode.isNotBlank()) return shortCode
            val longName = node.countryLong.trim()
            return if (longName.isNotBlank()) longName else "OTHER"
        }

        private fun normalizeProtonCountry(node: ProtonServerNode): String {
            return node.exitCountry.trim().uppercase(Locale.US).ifBlank { "OTHER" }
        }

        private fun localizedCountryName(code: String, countryLong: String): String {
            return COUNTRY_CN_NAMES[code]
                ?: countryLong.takeIf { it.isNotBlank() }
                ?: code
        }

        private fun formatRegionLabel(node: VpnGateNode): String {
            val code = normalizeCountryKey(node)
            val regionName = localizedCountryName(code, node.countryLong)
            return if (node.ispLabel.isNotBlank()) {
                "$regionName ($code) · ${node.ispLabel}"
            } else {
                "$regionName ($code)"
            }
        }
    }
}
