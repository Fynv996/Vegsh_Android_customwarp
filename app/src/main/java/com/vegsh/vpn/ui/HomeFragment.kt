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
import com.google.android.material.color.MaterialColors
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.vegsh.vpn.BuildConfig
import com.vegsh.vpn.R
import com.vegsh.vpn.data.MasqueAccount
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.data.ProtonGuestAccount
import com.vegsh.vpn.data.ProtonHumanVerificationException
import com.vegsh.vpn.data.ProtonRepository
import com.vegsh.vpn.data.ProtonServerNode
import com.vegsh.vpn.data.ProxyMode
import com.vegsh.vpn.data.UpdateChecker
import com.vegsh.vpn.data.WarpAccount
import com.vegsh.vpn.data.WarpRepository
import com.vegsh.vpn.data.WarpTransportProtocol
import com.vegsh.vpn.data.WARP_ENDPOINT_RANK
import com.vegsh.vpn.data.WireGuardNativeConfig
import com.vegsh.vpn.databinding.FragmentHomeBinding
import com.vegsh.vpn.vpn.ConnectionState
import com.vegsh.vpn.vpn.VpnRuntimeSnapshot
import com.vegsh.vpn.vpn.VpnRuntimeState
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class HomeFragment : Fragment() {

    private var _binding: FragmentHomeBinding? = null
    private val binding get() = _binding!!

    private lateinit var store: PrefsStore
    private lateinit var warpRepo: WarpRepository
    private lateinit var protonRepo: ProtonRepository
    private var isCheckingUpdate: Boolean = false
    private var isBusyProton: Boolean = false
    private var lastRenderedState: ConnectionState? = null
    private var lastRenderedExitNode: String? = null

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        _binding = FragmentHomeBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        store = PrefsStore(requireContext())
        warpRepo = WarpRepository(store)
        protonRepo = ProtonRepository(store)

        setupProtocolSelector()
        setupModeSelector()
        applyBeginnerModeUi()
        refreshAccountCard()
        refreshProtonCard(store.getProtonAccount(), store.getCachedProtonServers(), store.getSelectedProtonServer())
        refreshTopologyAndPerApp()

        binding.btnConnectContainer.setOnClickListener {
            val snap = VpnRuntimeState.snapshot.value
            if (snap.state == ConnectionState.DISCONNECTED &&
                store.getProxyMode() == ProxyMode.CHAIN_WARP_PROTON &&
                store.getProtonAccount()?.isValid != true
            ) {
                registerProtonGuestAccount(connectAfter = true)
            } else {
                (activity as? MainActivity)?.toggleVpnConnection()
            }
        }

        binding.btnRegisterWarp.setOnClickListener {
            registerWarpAccount()
        }

        binding.btnRegisterProton.setOnClickListener {
            registerProtonGuestAccount(connectAfter = false)
        }

        binding.btnGoConnectProton.setOnClickListener {
            (activity as? MainActivity)?.navigateToExitConnections(autoRefreshProton = true)
        }

        binding.tvHomeRepoLink.text = UpdateChecker.GITHUB_REPO_URL
        binding.tvHomeVersionInfo.text = "当前版本：v${BuildConfig.VERSION_NAME}"
        binding.tvHomeRepoLink.setOnClickListener {
            UpdateChecker.openUrl(requireContext(), UpdateChecker.GITHUB_REPO_URL)
        }
        binding.btnCheckUpdateHome.setOnClickListener {
            checkForUpdates()
        }

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                VpnRuntimeState.snapshot.collect { snap ->
                    renderRuntimeState(snap)
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        syncProtocolToggle(store.getWarpProtocol())
        refreshAccountCard()
        refreshProtonCard(store.getProtonAccount(), store.getCachedProtonServers(), store.getSelectedProtonServer())
        refreshTopologyAndPerApp()
    }

    /**
     * 小白模式：把主界面上的高级入口收起来。
     *
     * 隐藏「传输协议」整行与「代理模式与链式路由」整块，同时把实际生效的值
     * 固定成 AWG + WARP 直连——只隐藏控件不改值的话，界面看着简单，
     * 但连接仍可能走上次残留的链式配置，那就成了假的「小白模式」。
     */
    private fun applyBeginnerModeUi() {
        val beginner = store.isBeginnerMode()
        binding.layoutProtocolRow.visibility = if (beginner) View.GONE else View.VISIBLE
        binding.layoutProxyModeBlock.visibility = if (beginner) View.GONE else View.VISIBLE
        // 卡片本身也要一起隐藏：内部两行都 GONE 后，卡片仍带着 16dp 内边距
        // 以 wrap_content 渲染，会留下一个空的描边小框。
        binding.cardProtocolMode.visibility = if (beginner) View.GONE else View.VISIBLE
        if (beginner) {
            if (store.getWarpProtocol() != WarpTransportProtocol.AWG) {
                store.setWarpProtocol(WarpTransportProtocol.AWG)
            }
            if (store.getProxyMode() != ProxyMode.WARP_DIRECT) {
                store.setProxyMode(ProxyMode.WARP_DIRECT)
            }
            syncProtocolToggle(WarpTransportProtocol.AWG)
            syncModeRadioChecked(ProxyMode.WARP_DIRECT)
            refreshTopologyAndPerApp()
        }
    }

    private fun setupProtocolSelector() {
        syncProtocolToggle(store.getWarpProtocol())

        binding.toggleWarpProtocol.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (!isChecked) return@addOnButtonCheckedListener
            val proto = when (checkedId) {
                R.id.btnProtoAwg -> WarpTransportProtocol.AWG
                R.id.btnProtoMasque -> WarpTransportProtocol.MASQUE
                else -> WarpTransportProtocol.WIREGUARD
            }
            if (store.getWarpProtocol() != proto) {
                store.setWarpProtocol(proto)
            }
            refreshAccountCard()
            refreshTopologyAndPerApp()
            if (VpnRuntimeState.snapshot.value.state == ConnectionState.DISCONNECTED) {
                binding.tvStatusText.text = disconnectedStatusText()
            }
        }
    }

    private fun syncProtocolToggle(protocol: WarpTransportProtocol) {
        val targetId = when (protocol) {
            WarpTransportProtocol.AWG -> R.id.btnProtoAwg
            WarpTransportProtocol.MASQUE -> R.id.btnProtoMasque
            WarpTransportProtocol.WIREGUARD -> R.id.btnProtoWireGuard
        }
        if (binding.toggleWarpProtocol.checkedButtonId != targetId) {
            binding.toggleWarpProtocol.check(targetId)
        }
    }

    private fun disconnectedStatusText(): String {
        return when (store.getWarpProtocol()) {
            WarpTransportProtocol.AWG -> "未连接 · AWG 协议"
            WarpTransportProtocol.MASQUE -> "未连接 · MASQUE 协议"
            WarpTransportProtocol.WIREGUARD -> "未连接 · WireGuard 协议"
        }
    }

    private fun setupModeSelector() {
        syncModeRadioChecked(store.getProxyMode())

        binding.rgProxyMode.setOnCheckedChangeListener { _, checkedId ->
            val mode = when (checkedId) {
                R.id.rbChainWarpVpnGate -> ProxyMode.CHAIN_WARP_VPNGATE
                R.id.rbChainWarpProton -> ProxyMode.CHAIN_WARP_PROTON
                R.id.rbVpnGateDirect -> ProxyMode.VPNGATE_DIRECT
                else -> ProxyMode.WARP_DIRECT
            }
            store.setProxyMode(mode)
            refreshTopologyAndPerApp()
        }
    }

    private fun syncModeRadioChecked(mode: ProxyMode) {
        val targetId = when (mode) {
            ProxyMode.WARP_DIRECT -> R.id.rbWarpDirect
            ProxyMode.CHAIN_WARP_VPNGATE -> R.id.rbChainWarpVpnGate
            ProxyMode.CHAIN_WARP_PROTON -> R.id.rbChainWarpProton
            ProxyMode.VPNGATE_DIRECT -> R.id.rbVpnGateDirect
        }
        if (binding.rgProxyMode.checkedRadioButtonId != targetId) {
            binding.rgProxyMode.check(targetId)
        }
    }

    private fun registerWarpAccount() {
        val proto = store.getWarpProtocol()
        binding.btnRegisterWarp.isEnabled = false
        binding.btnRegisterWarp.text = "注册中…"
        viewLifecycleOwner.lifecycleScope.launch {
            if (proto == WarpTransportProtocol.MASQUE) {
                val res = warpRepo.registerMasqueAccount()
                if (_binding == null) return@launch
                binding.btnRegisterWarp.isEnabled = true
                refreshAccountCard()
                res.onSuccess {
                    Toast.makeText(requireContext(), "WARP MASQUE 账号注册成功", Toast.LENGTH_SHORT).show()
                }.onFailure { err ->
                    Toast.makeText(requireContext(), "MASQUE 注册失败: ${err.message}", Toast.LENGTH_LONG).show()
                }
            } else {
                val res = warpRepo.registerAccount()
                if (_binding == null) return@launch
                binding.btnRegisterWarp.isEnabled = true
                refreshAccountCard()
                res.onSuccess {
                    Toast.makeText(requireContext(), "Cloudflare WARP 官方账号注册成功", Toast.LENGTH_SHORT).show()
                }.onFailure { err ->
                    Toast.makeText(requireContext(), "注册失败: ${err.message}", Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    private fun setProtonButtonsBusy(busy: Boolean, regText: String? = null) {
        isBusyProton = busy
        binding.btnRegisterProton.isEnabled = !busy
        binding.btnGoConnectProton.isEnabled = !busy
        if (regText != null) binding.btnRegisterProton.text = regText
    }

    private fun registerProtonGuestAccount(
        connectAfter: Boolean = false,
        hvToken: String = "",
        hvType: String = "",
        pendingUid: String = "",
        pendingToken: String = "",
        preferredWarpConfig: WireGuardNativeConfig? = null,
        preferredReusedPrimaryKey: Boolean = false,
        hvAttempt: Int = 0
    ) {
        if (isBusyProton && hvAttempt == 0) return
        setProtonButtonsBusy(true, regText = if (hvAttempt > 0) "提交验证…" else "注册中…")
        binding.tvProtonAccountInfo.text = if (hvAttempt > 0) {
            "人机验证已通过，正在提交验证令牌完成 Proton 游客注册并拉取免费节点…"
        } else {
            "正在本地生成密钥并经由 WARP 通道向 Proton 官方接口注册游客账号…"
        }

        viewLifecycleOwner.lifecycleScope.launch {
            val res = protonRepo.registerGuestAccount(
                forceNew = true,
                hvToken = hvToken,
                hvType = hvType,
                pendingUid = pendingUid,
                pendingToken = pendingToken,
                preferredWarpConfig = preferredWarpConfig,
                preferredReusedPrimaryKey = preferredReusedPrimaryKey
            )
            if (_binding == null) return@launch

            res.onSuccess { resp ->
                setProtonButtonsBusy(false)
                val servers = store.getCachedProtonServers()
                refreshProtonCard(resp.account, servers, store.getSelectedProtonServer())
                refreshTopologyAndPerApp()
                val route = resp.routeDesc.takeIf { it.isNotBlank() }?.let { "（经由 $it）" }.orEmpty()
                Toast.makeText(
                    requireContext(),
                    "Proton 游客注册成功$route，已获取 ${servers.size} 个免费节点",
                    Toast.LENGTH_SHORT
                ).show()
                if (connectAfter) {
                    (activity as? MainActivity)?.connectVpnNow()
                }
            }.onFailure { err ->
                if (err is ProtonHumanVerificationException && hvAttempt < 3) {
                    showProtonHumanVerificationDialog(
                        ex = err,
                        onVerified = { solvedToken, solvedType ->
                            if (_binding == null || !isAdded) return@showProtonHumanVerificationDialog
                            registerProtonGuestAccount(
                                connectAfter = connectAfter,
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
                            if (_binding == null) return@showProtonHumanVerificationDialog
                            setProtonButtonsBusy(false)
                            refreshProtonCard(
                                store.getProtonAccount(),
                                store.getCachedProtonServers(),
                                store.getSelectedProtonServer()
                            )
                            binding.tvProtonAccountInfo.text = "已取消 Proton 人机验证，可随时点击「本地注册游客」重试。"
                        }
                    )
                    return@onFailure
                }

                setProtonButtonsBusy(false)
                refreshProtonCard(store.getProtonAccount(), store.getCachedProtonServers(), store.getSelectedProtonServer())
                binding.tvProtonAccountInfo.text = "注册失败：${err.message}\n提示：请先在「WARP 节点」页扫描可用低延迟节点后重试。"
                Toast.makeText(
                    requireContext(),
                    "Proton 游客注册失败：${err.message}",
                    Toast.LENGTH_LONG
                ).show()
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
        binding.tvProtonAccountInfo.text = "Proton 要求完成人机验证，请在弹出的验证窗口中完成拼图/验证…"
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

    private fun refreshAccountCard() {
        val proto = store.getWarpProtocol()
        if (proto == WarpTransportProtocol.MASQUE) {
            binding.tvWarpAccountTitle.text = "Cloudflare WARP MASQUE 账号"
            val account: MasqueAccount? = store.getMasqueAccount()
            if (account == null || !account.isValid) {
                binding.btnRegisterWarp.text = "官方接口注册"
                binding.tvWarpAccountInfo.text = "尚未注册 MASQUE 账号"
                return
            }
            binding.btnRegisterWarp.text = "重新注册"
            binding.tvWarpAccountInfo.text = buildString {
                appendLine("设备 ID: ${account.deviceId}")
                appendLine("内网 IPv4: ${account.addressV4}")
                if (account.addressV6.isNotBlank()) {
                    appendLine("内网 IPv6: ${account.addressV6}")
                }
                append("端点: ${account.primaryEndpoint}")
            }
            return
        }

        binding.tvWarpAccountTitle.text = "Cloudflare WARP 官方账号"
        val account: WarpAccount? = store.getWarpAccount()
        if (account == null || !account.isValid) {
            binding.btnRegisterWarp.text = "官方接口注册"
            binding.tvWarpAccountInfo.text = "尚未注册 WARP 账号"
            return
        }
        binding.btnRegisterWarp.text = "重新注册"
        val resHex = account.reserved.joinToString(",")
        binding.tvWarpAccountInfo.text = buildString {
            appendLine("设备 ID: ${account.deviceId}")
            appendLine("内网 IPv4: ${account.addressV4}")
            if (account.addressV6.isNotBlank()) {
                appendLine("内网 IPv6: ${account.addressV6}")
            }
            appendLine("公钥: ${account.publicKey.take(24)}…")
            append("Reserved: [$resHex] (${account.clientId.ifBlank { "default" }})")
        }
    }

    private fun refreshProtonCard(
        account: ProtonGuestAccount?,
        servers: List<ProtonServerNode>,
        selected: ProtonServerNode?
    ) {
        if (account == null || !account.isValid) {
            binding.btnRegisterProton.text = "本地注册游客"
            binding.tvProtonAccountInfo.text =
                "尚未注册 Proton VPN 游客账号，点击「本地注册游客」完成注册，或点击「去连接」前往出口连接页刷新节点。"
            return
        }
        binding.btnRegisterProton.text = "重新注册"
        val expireText = if (account.certExpireAt > 0L) {
            SimpleDateFormat("MM-dd HH:mm", Locale.US).format(Date(account.certExpireAt * 1000L))
        } else {
            "自动续签"
        }
        val countriesCount = servers.map { it.exitCountry }.filter { it.isNotBlank() }.distinct().size
        val selDesc = selected?.let {
            val city = it.city.takeIf { c -> c.isNotBlank() }?.let { c -> " $c" }.orEmpty()
            "${it.name} (${ProtonRepository.countryDisplayName(it.exitCountry)}$city · 负载 ${it.load}%)"
        } ?: "自动选择最优免费节点"

        binding.tvProtonAccountInfo.text = buildString {
            appendLine("游客 UID: ${account.uid.take(18)}…")
            appendLine("WG 证书: #${account.certSerial.ifBlank { "有效" }}（有效期至 $expireText，到期自动续签）")
            appendLine("免费节点: ${servers.size} 个在线（覆盖 $countriesCount 个国家/地区）")
            append("当前出口: $selDesc")
        }
    }

    private fun refreshTopologyAndPerApp() {
        val mode = store.getProxyMode()
        val proto = store.getWarpProtocol()
        val protoLabel = proto.label

        binding.rbWarpDirect.text = "WARP 直连（$protoLabel）"
        binding.rbChainWarpVpnGate.text = "链式代理（WARP $protoLabel → VPNGate OpenVPN）"
        binding.rbChainWarpProton.text = "链式代理（WARP $protoLabel → Proton VPN）"

        val warpDesc = if (proto == WarpTransportProtocol.MASQUE) {
            store.getMasqueAccount()?.primaryEndpoint ?: "162.159.198.1:443"
        } else {
            val autoLowest = store.isAutoLowestWarp()
            val warpNodes = store.getWarpNodes()
            // 未测延迟（9999）的固定节点不参与「最低延迟」挑选
            val measuredWarp = warpNodes.filter { it.hasRtt }
            val bestWarp = if (autoLowest) {
                measuredWarp.minWithOrNull(WARP_ENDPOINT_RANK) ?: warpNodes.firstOrNull()
            } else {
                store.getManualWarpNode() ?: measuredWarp.minWithOrNull(WARP_ENDPOINT_RANK) ?: warpNodes.firstOrNull()
            }
            when {
                bestWarp != null -> {
                    val region = bestWarp.regionDisplay.takeIf { it.isNotBlank() }?.let { "$it · " }.orEmpty()
                    val rtt = if (bestWarp.rttMs in 1L..9998L) "${bestWarp.rttMs}ms" else "未测延迟"
                    val pin = if (bestWarp.custom) " · 固定" else ""
                    "${bestWarp.address} ($region$rtt$pin${if (autoLowest) " · 自动最低延迟" else ""})"
                }
                else -> "自动扫描最低延迟节点"
            }
        }

        val vgNode = store.getSelectedVpnGateNode()
        val vgDesc = vgNode?.let {
            "${it.ispLabel.ifBlank { it.countryLong }} (${it.displayEndpoint})"
        } ?: "未选择"

        val protonNode = store.getSelectedProtonServer()
        val protonDesc = protonNode?.let {
            "${it.name} · ${ProtonRepository.countryDisplayName(it.exitCountry)} (${it.displayEndpoint})"
        } ?: "自动选择免费节点"

        binding.tvProtocolBadge.text = when (mode) {
            ProxyMode.WARP_DIRECT -> "当前协议 · $protoLabel"
            ProxyMode.CHAIN_WARP_VPNGATE -> "链式协议 · $protoLabel → OpenVPN"
            ProxyMode.CHAIN_WARP_PROTON -> "链式协议 · $protoLabel → Proton WG"
            ProxyMode.VPNGATE_DIRECT -> "隧道协议 · OpenVPN"
        }

        binding.tvRouteTopology.text = when (mode) {
            ProxyMode.WARP_DIRECT -> "路由链路：本机 → WARP [$warpDesc] ($protoLabel)"
            ProxyMode.CHAIN_WARP_VPNGATE -> "链式路由：本机 → WARP [$warpDesc] ($protoLabel) → VPNGate [$vgDesc]"
            ProxyMode.CHAIN_WARP_PROTON -> "链式路由：本机 → WARP [$warpDesc] ($protoLabel) → Proton [$protonDesc]"
            ProxyMode.VPNGATE_DIRECT -> "直连路由：本机 → VPNGate [$vgDesc] (OpenVPN)"
        }
    }

    private fun renderRuntimeState(snap: VpnRuntimeSnapshot) {
        val stateOrExitChanged = lastRenderedState != snap.state || lastRenderedExitNode != snap.activeExitNode
        lastRenderedState = snap.state
        lastRenderedExitNode = snap.activeExitNode

        when (snap.state) {
            ConnectionState.CONNECTED -> {
                if (stateOrExitChanged) {
                    refreshAccountCard()
                    refreshProtonCard(store.getProtonAccount(), store.getCachedProtonServers(), store.getSelectedProtonServer())
                    refreshTopologyAndPerApp()
                }
                binding.tvConnectLabel.text = "已连接 · 点击断开"
                binding.ivPowerIcon.setColorFilter(MaterialColors.getColor(binding.root, R.attr.c_accent_primary))
                binding.tvStatusText.text = buildString {
                    append(snap.statusMessage)
                    if (snap.activeExitNode.isNotBlank()) {
                        append("\n出口：").append(snap.activeExitNode)
                    }
                }
                binding.tvErrorBanner.visibility = View.GONE
            }
            ConnectionState.CONNECTING -> {
                binding.tvConnectLabel.text = "连接中 · 点击取消"
                binding.ivPowerIcon.setColorFilter(MaterialColors.getColor(binding.root, R.attr.c_accent_amber))
                binding.tvStatusText.text = snap.statusMessage
                binding.tvErrorBanner.visibility = View.GONE
            }
            ConnectionState.STOPPING -> {
                binding.tvConnectLabel.text = "断开中 · 点击强制停止"
                binding.ivPowerIcon.setColorFilter(MaterialColors.getColor(binding.root, R.attr.c_text_muted))
                binding.tvStatusText.text = snap.statusMessage
            }
            ConnectionState.ERROR -> {
                binding.tvConnectLabel.text = "重试连接"
                binding.ivPowerIcon.setColorFilter(MaterialColors.getColor(binding.root, R.attr.c_accent_danger))
                binding.tvStatusText.text = snap.statusMessage
                binding.tvErrorBanner.visibility = View.VISIBLE
                binding.tvErrorBanner.text = snap.errorDetail.ifBlank { "连接失败，请检查网络或节点状态" }
            }
            ConnectionState.DISCONNECTED -> {
                binding.tvConnectLabel.text = "点击连接"
                binding.ivPowerIcon.setColorFilter(MaterialColors.getColor(binding.root, R.attr.c_text_secondary))
                binding.tvStatusText.text = disconnectedStatusText()
                binding.tvErrorBanner.visibility = View.GONE
            }
        }

        binding.tvRxStat.text = formatBytes(snap.rxBytes)
        binding.tvTxStat.text = formatBytes(snap.txBytes)
        binding.tvAssignedIp.text = snap.assignedIp.ifBlank { "--" }
    }

    private fun formatBytes(bytes: Long): String {
        return when {
            bytes < 1024L -> "$bytes B"
            bytes < 1024L * 1024L -> String.format(Locale.US, "%.1f KB", bytes / 1024.0)
            bytes < 1024L * 1024L * 1024L -> String.format(Locale.US, "%.2f MB", bytes / (1024.0 * 1024.0))
            else -> String.format(Locale.US, "%.2f GB", bytes / (1024.0 * 1024.0 * 1024.0))
        }
    }

    private fun checkForUpdates() {
        if (isCheckingUpdate) return
        isCheckingUpdate = true
        binding.btnCheckUpdateHome.isEnabled = false
        binding.btnCheckUpdateHome.text = "检查中…"
        binding.tvHomeVersionInfo.text = "正在从 GitHub Releases 检查最新版本…"

        viewLifecycleOwner.lifecycleScope.launch {
            val res = UpdateChecker.checkLatestRelease(BuildConfig.VERSION_NAME)
            isCheckingUpdate = false
            if (_binding == null) return@launch
            binding.btnCheckUpdateHome.isEnabled = true
            binding.btnCheckUpdateHome.text = "检查更新"

            res.onSuccess { info ->
                binding.tvHomeVersionInfo.text = if (info.hasUpdate) {
                    "发现新版本：v${info.latestVersion}（当前 v${info.currentVersion}）"
                } else {
                    "当前已是最新版本（v${info.currentVersion}）"
                }
                UpdateChecker.showUpdateDialog(requireContext(), info)
            }.onFailure { err ->
                val msg = err.message ?: "无法连接 GitHub"
                binding.tvHomeVersionInfo.text = "检查更新失败：$msg"
                Toast.makeText(
                    requireContext(),
                    "检查更新失败：$msg（可先开启代理后重试）",
                    Toast.LENGTH_LONG
                ).show()
            }
        }
    }

    override fun onDestroyView() {
        lastRenderedState = null
        lastRenderedExitNode = null
        super.onDestroyView()
        _binding = null
    }
}
