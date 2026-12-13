package com.vegsh.vpn.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.IpPrefix
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import com.vegsh.vpn.R
import com.vegsh.vpn.core.NativeVpnCore
import com.vegsh.vpn.data.AttachProtonRequest
import com.vegsh.vpn.data.ChainConnectRequest
import com.vegsh.vpn.data.ChainProtonRequest
import com.vegsh.vpn.data.ChainVpnGateCandidate
import com.vegsh.vpn.data.MasqueAccount
import com.vegsh.vpn.data.MasqueNativeConfig
import com.vegsh.vpn.data.MasqueProbeRequest
import com.vegsh.vpn.data.PerAppMode
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.data.ProtonGuestAccount
import com.vegsh.vpn.data.ProtonRepository
import com.vegsh.vpn.data.ProtonServerNode
import com.vegsh.vpn.data.ProxyMode
import com.vegsh.vpn.data.SmartSplitRoutes
import com.vegsh.vpn.data.VpnGateNode
import com.vegsh.vpn.data.VpnGateRepository
import com.vegsh.vpn.data.WarpAccount
import com.vegsh.vpn.data.WarpEndpoint
import com.vegsh.vpn.data.WarpGoogleProbeRequest
import com.vegsh.vpn.data.WarpRepository
import com.vegsh.vpn.data.WarpTransportProtocol
import com.vegsh.vpn.data.WARP_ENDPOINT_RANK
import com.vegsh.vpn.data.WireGuardNativeConfig
import com.vegsh.vpn.ui.MainActivity
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicLong

class VegshVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var store: PrefsStore
    private lateinit var warpRepo: WarpRepository

    private val connectionEpoch = AtomicLong(0L)

    /** 国内网段 -> IpPrefix 的缓存，见 cnExcludedPrefixes()。 */
    private val cnPrefixesLock = Any()

    @Volatile
    private var cnPrefixesCache: List<IpPrefix>? = null

    @Volatile
    private var statsJob: Job? = null

    @Volatile
    private var healthMonitorJob: Job? = null

    @Volatile
    private var connectJob: Job? = null

    @Volatile
    private var activePfd: ParcelFileDescriptor? = null

    @Volatile
    private var activeWarpEndpointForAlert: String = ""

    override fun onCreate() {
        super.onCreate()
        store = PrefsStore(this)
        warpRepo = WarpRepository(store)
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                // NEVER call blocking JNI/native methods on the Android Main Thread!
                forceStopAsync()
                return START_NOT_STICKY
            }
            ACTION_SYNC_LAN_PROXY -> {
                serviceScope.launch {
                    syncLanProxyState()
                }
            }
            ACTION_REFRESH_AND_SWITCH -> {
                val epoch = connectionEpoch.incrementAndGet()
                cancelHealthAlertNotification()
                startForegroundCompat("正在刷新节点并自动切换…")
                connectJob?.cancel()
                statsJob?.cancel()
                healthMonitorJob?.cancel()
                val failedEndpoint = activeWarpEndpointForAlert
                connectJob = serviceScope.launch {
                    refreshAndSwitchWarpNode(epoch, failedEndpoint)
                }
            }
            ACTION_START, null -> {
                val epoch = connectionEpoch.incrementAndGet()
                cancelHealthAlertNotification()
                startForegroundCompat("正在初始化 Vegsh VPN 内核…")
                connectJob?.cancel()
                statsJob?.cancel()
                healthMonitorJob?.cancel()
                connectJob = serviceScope.launch {
                    startVpnInternal(epoch)
                }
            }
        }
        return START_STICKY
    }

    private fun isCurrentEpoch(epoch: Long): Boolean = connectionEpoch.get() == epoch

    private suspend fun startVpnInternal(epoch: Long) {
        val mode = store.getProxyMode()
        if (!isCurrentEpoch(epoch)) return
        VpnRuntimeState.update {
            VpnRuntimeSnapshot(
                state = ConnectionState.CONNECTING,
                statusMessage = "正在准备 ${mode.label}…",
                mode = mode
            )
        }

        if (!NativeVpnCore.loaded) {
            fail(epoch, "内置原生 VPN 内核 (libvegshcore.so) 未加载")
            return
        }

        // Tear down any previous active tunnel cleanly before starting a new connection
        NativeVpnCore.stopLanProxySafe()
        runCatching { NativeVpnCore.stopVpn() }
        runCatching {
            activePfd?.close()
            activePfd = null
        }
        if (!isCurrentEpoch(epoch)) return

        try {
            when (mode) {
                ProxyMode.WARP_DIRECT -> startWarpDirect(epoch)
                ProxyMode.CHAIN_WARP_VPNGATE -> startChainWarpVpnGate(epoch)
                ProxyMode.CHAIN_WARP_PROTON -> startChainWarpProton(epoch)
                ProxyMode.VPNGATE_DIRECT -> startDirectVpnGate(epoch)
            }
        } catch (_: CancellationException) {
            // User clicked cancel/disconnect; forceStopAsync already reset state cleanly.
        } catch (t: Throwable) {
            if (isCurrentEpoch(epoch)) {
                fail(epoch, humanizeError(t.message ?: "VPN 启动异常"))
            }
        }
    }

    private data class VerifiedWarpSelection(
        val account: WarpAccount,
        val endpoint: WarpEndpoint,
        val googleRttMs: Long,
        val triedCount: Int
    )

    private suspend fun ensureWarpAccountAndVerifiedEndpoint(
        epoch: Long,
        useAwg: Boolean = store.getWarpProtocol() == WarpTransportProtocol.AWG
    ): VerifiedWarpSelection {
        var account = store.getWarpAccount()
        if (account == null) {
            updateConnecting(epoch, "正在通过 Cloudflare WARP 官方接口注册账号…")
            account = warpRepo.registerAccount().getOrElse {
                throw IllegalStateException("WARP 账号注册失败: ${it.message}")
            }
        }
        if (!isCurrentEpoch(epoch)) throw CancellationException()

        val autoLowest = store.isAutoLowestWarp()
        var scannedNodes = store.getWarpNodes()
        if (scannedNodes.isEmpty()) {
            updateConnecting(epoch, "正在自动扫描延迟最低的 WARP 节点…")
            scannedNodes = warpRepo.scanEndpoints(fullScan = false) {}.getOrDefault(emptyList())
        }
        if (!isCurrentEpoch(epoch)) throw CancellationException()

        val orderedCandidates = buildList {
            val seen = LinkedHashSet<String>()
            fun addUnique(ep: WarpEndpoint?) {
                if (ep != null && ep.address.isNotBlank() && seen.add(ep.address)) {
                    add(ep)
                }
            }
            if (!autoLowest) {
                addUnique(store.getManualWarpNode())
            }
            // 用户固定的自定义节点优先参与握手探测，排在最前面
            // 固定节点的顺序保持旧口径（Google 延迟优先，缺失则用握手延迟），不随扫描排序改动
            scannedNodes
                .filter { it.custom }
                .sortedBy { it.sortKeyMsForPinned }
                .forEach { addUnique(it) }
            // 其余扫描节点按「Google 延迟 + 握手延迟」合计值从小到大补齐
            scannedNodes
                .filter { !it.custom }
                .sortedWith(WARP_ENDPOINT_RANK)
                .forEach { addUnique(it) }

            // Safe Cloudflare fallback endpoints so auto-failover always has backups
            addUnique(WarpEndpoint("162.159.192.1", 2408, -1L))
            addUnique(WarpEndpoint("162.159.193.10", 2408, -1L))
            addUnique(WarpEndpoint("162.159.195.1", 2408, -1L))
            addUnique(WarpEndpoint("188.114.96.1", 2408, -1L))
        }.let { list ->
            // 固定节点数量超过 15 时以固定节点数为准，保证固定节点不被截断
            val limit = maxOf(15, list.count { it.custom })
            if (list.size <= limit) list else list.take(limit)
        }

        if (!store.isGoogleConnectivityCheckEnabled()) {
            val chosen = orderedCandidates.first()
            return VerifiedWarpSelection(
                account = account,
                endpoint = chosen,
                googleRttMs = -1L,
                triedCount = 1
            )
        }

        val protoName = if (useAwg) "AWG" else "WARP"
        var lastError = ""
        for ((index, ep) in orderedCandidates.withIndex()) {
            if (!isCurrentEpoch(epoch)) throw CancellationException()
            updateConnecting(
                epoch,
                "正在连接 $protoName 节点 ${index + 1}/${orderedCandidates.size} (${ep.address}) 并测试 Google 连通性…"
            )

            val probeCfg = WireGuardNativeConfig(
                privateKey = account.privateKey,
                peerPublicKey = account.peerPublicKey,
                endpoint = ep.address,
                addressV4 = account.addressV4.ifBlank { "172.16.0.2" },
                addressV6 = account.addressV6,
                reserved = account.reserved,
                mtu = 1280,
                awgEnabled = useAwg,
                awgJc = 3,
                awgJmin = 64,
                awgJmax = 128
            )
            val probeResp = withContext(Dispatchers.IO) {
                NativeVpnCore.probeWarpGoogle204Parsed(
                    WarpGoogleProbeRequest(
                        warpConfig = probeCfg,
                        timeoutMs = 5000
                    )
                )
            }
            if (!isCurrentEpoch(epoch)) throw CancellationException()

            if (probeResp.ok) {
                return VerifiedWarpSelection(
                    account = account,
                    endpoint = ep,
                    googleRttMs = probeResp.rttMs,
                    triedCount = index + 1
                )
            }

            lastError = probeResp.error.ifBlank { "Google 204 探测超时" }
            if (index + 1 < orderedCandidates.size) {
                updateConnecting(
                    epoch,
                    "$protoName ${ep.address} 无法连通 Google，正在自动切换下一个节点 (${index + 2}/${orderedCandidates.size})…"
                )
            }
        }

        throw IllegalStateException(
            "已依次尝试 ${orderedCandidates.size} 个 $protoName 节点均无法连通 Google（$lastError），请前往「WARP节点」页重新扫描可用节点"
        )
    }

    private data class VerifiedMasqueSelection(
        val account: MasqueAccount,
        val config: MasqueNativeConfig,
        val transport: String,
        val googleRttMs: Long,
        val triedCount: Int
    )

    private suspend fun ensureMasqueAccountAndVerifiedEndpoint(epoch: Long): VerifiedMasqueSelection {
        var account: MasqueAccount = store.getMasqueAccount() ?: run {
            updateConnecting(epoch, "正在通过 Cloudflare 官方接口注册 MASQUE 账号…")
            warpRepo.registerMasqueAccount().getOrElse {
                throw IllegalStateException("MASQUE 账号注册失败: ${it.message}")
            }
        }
        if (!isCurrentEpoch(epoch)) throw CancellationException()

        data class MasqueCandidate(val endpoint: String, val useHttp2: Boolean)

        fun buildCandidates(acc: MasqueAccount): List<MasqueCandidate> = buildList {
            val seen = LinkedHashSet<String>()
            fun addUnique(host: String, port: Int, useHttp2: Boolean) {
                val h = host.trim()
                if (h.isBlank() || port <= 0) return
                val ep = if (h.contains(":")) "[$h]:$port" else "$h:$port"
                val key = "$ep|$useHttp2"
                if (seen.add(key)) {
                    add(MasqueCandidate(ep, useHttp2))
                }
            }

            val primaryHost = acc.endpointV4.ifBlank { "162.159.198.1" }
            val ports = acc.ports.filter { it > 0 }.ifEmpty { listOf(443, 8443, 4443, 500, 4500) }
            val mainPort = ports.firstOrNull() ?: 443

            // Primary H3/QUIC candidates (auto-fallback to H2/TCP inside native dialer too)
            addUnique(primaryHost, mainPort, false)
            addUnique("162.159.198.1", 443, false)
            addUnique("162.159.198.2", 443, false)
            for (p in ports) {
                if (p != mainPort) {
                    addUnique(primaryHost, p, false)
                }
            }
            // Explicit HTTP/2 over TCP/443 fallback
            addUnique(primaryHost, 443, true)
            addUnique("162.159.198.1", 443, true)
        }.take(6)

        fun buildCfg(acc: MasqueAccount, c: MasqueCandidate) = MasqueNativeConfig(
            privateKey = acc.privateKey,
            endpointPublicKey = acc.endpointPublicKey,
            endpoint = c.endpoint,
            addressV4 = acc.addressV4.ifBlank { "172.16.0.2" },
            addressV6 = acc.addressV6,
            mtu = 1240,
            useHttp2 = c.useHttp2
        )

        var candidates = buildCandidates(account)

        if (!store.isGoogleConnectivityCheckEnabled()) {
            val first = candidates.first()
            return VerifiedMasqueSelection(
                account = account,
                config = buildCfg(account, first),
                transport = if (first.useHttp2) "H2/TCP" else "H3/QUIC",
                googleRttMs = -1L,
                triedCount = 1
            )
        }

        var retriedAuth = false
        var lastError = ""
        var index = 0
        while (index < candidates.size) {
            if (!isCurrentEpoch(epoch)) throw CancellationException()
            val cand = candidates[index]
            val protoTag = if (cand.useHttp2) "H2/TCP" else "H3/QUIC"
            updateConnecting(
                epoch,
                "正在连接 MASQUE 节点 ${index + 1}/${candidates.size} (${cand.endpoint} · $protoTag) 并测试 Google 连通性…"
            )
            val cfg = buildCfg(account, cand)
            val probeResp = withContext(Dispatchers.IO) {
                NativeVpnCore.probeMasqueGoogle204Parsed(
                    MasqueProbeRequest(
                        masqueConfig = cfg,
                        timeoutMs = 8500
                    )
                )
            }
            if (!isCurrentEpoch(epoch)) throw CancellationException()

            if (probeResp.ok) {
                val actualTransport = probeResp.transport.ifBlank { protoTag }
                val finalCfg = cfg.copy(useHttp2 = actualTransport.contains("H2", ignoreCase = true))
                return VerifiedMasqueSelection(
                    account = account,
                    config = finalCfg,
                    transport = actualTransport,
                    googleRttMs = probeResp.rttMs,
                    triedCount = index + 1
                )
            }

            lastError = probeResp.error.ifBlank { "MASQUE Google 204 探测超时" }
            if (!retriedAuth && lastError.contains("access denied", ignoreCase = true)) {
                retriedAuth = true
                updateConnecting(epoch, "MASQUE 凭据已失效，正在自动重新注册…")
                val refreshed = warpRepo.registerMasqueAccount().getOrNull()
                if (refreshed != null) {
                    account = refreshed
                    candidates = buildCandidates(account)
                    index = 0
                    continue
                }
            }
            index++
        }

        throw IllegalStateException(
            "已依次尝试 ${candidates.size} 个 MASQUE 端点均无法连通 Google（$lastError）"
        )
    }

    private suspend fun startWarpMasqueDirect(epoch: Long) {
        val selection = ensureMasqueAccountAndVerifiedEndpoint(epoch)
        val cfg = selection.config
        if (!isCurrentEpoch(epoch)) throw CancellationException()

        updateConnecting(
            epoch,
            if (selection.googleRttMs > 0) {
                "Google 连通性验证通过 (${selection.googleRttMs}ms)，正在建立 MASQUE 隧道 (${cfg.endpoint})…"
            } else {
                "正在建立 MASQUE 隧道 (${cfg.endpoint})…"
            }
        )

        val builder = buildBaseVpnBuilder(
            sessionName = "Vegsh MASQUE",
            ipv4 = cfg.addressV4.ifBlank { "172.16.0.2" },
            ipv6 = cfg.addressV6,
            mtu = 1240,
            dnsServers = listOf("1.1.1.1", "1.0.0.1")
        )

        if (!isCurrentEpoch(epoch)) throw CancellationException()
        val pfd = builder.establish() ?: throw IllegalStateException("系统未授予 VPN TUN 接口")
        if (!isCurrentEpoch(epoch)) {
            runCatching { pfd.close() }
            throw CancellationException()
        }
        val tunFd = pfd.detachFd()

        val res = NativeVpnCore.startMasqueConfig(tunFd, cfg)
        if (!isCurrentEpoch(epoch)) {
            runCatching { NativeVpnCore.stopVpn() }
            throw CancellationException()
        }
        val transport = res.getOrElse {
            throw it
        }

        val statusOverride = when {
            selection.googleRttMs > 0 ->
                "已连接 · MASQUE ($transport) · Google ${selection.googleRttMs}ms"
            else ->
                "已连接 · MASQUE ($transport)"
        }

        onTunnelConnected(
            epoch = epoch,
            mode = ProxyMode.WARP_DIRECT,
            warpEndpoint = cfg.endpoint,
            warpRttMs = selection.googleRttMs,
            exitNode = "Cloudflare WARP MASQUE (${cfg.endpoint} · $transport)",
            assignedIp = cfg.addressV4.ifBlank { "172.16.0.2" },
            customStatusMessage = statusOverride
        )
    }

    private suspend fun startWarpDirect(epoch: Long) {
        val protocol = store.getWarpProtocol()
        if (protocol == WarpTransportProtocol.MASQUE) {
            startWarpMasqueDirect(epoch)
            return
        }

        val useAwg = protocol == WarpTransportProtocol.AWG
        val protoLabel = protocol.label
        val selection = ensureWarpAccountAndVerifiedEndpoint(epoch, useAwg = useAwg)
        val account = selection.account
        val endpoint = selection.endpoint
        if (!isCurrentEpoch(epoch)) throw CancellationException()

        updateConnecting(
            epoch,
            if (selection.googleRttMs > 0) {
                "Google 连通性验证通过 (${selection.googleRttMs}ms)，正在建立 $protoLabel 隧道 (${endpoint.address})…"
            } else {
                "正在建立 $protoLabel 隧道 (${endpoint.address})…"
            }
        )

        val builder = buildBaseVpnBuilder(
            sessionName = "Vegsh $protoLabel",
            ipv4 = account.addressV4.ifBlank { "172.16.0.2" },
            ipv6 = account.addressV6,
            mtu = 1280,
            dnsServers = listOf("1.1.1.1", "1.0.0.1")
        )

        if (!isCurrentEpoch(epoch)) throw CancellationException()
        val pfd = builder.establish() ?: throw IllegalStateException("系统未授予 VPN TUN 接口")
        if (!isCurrentEpoch(epoch)) {
            runCatching { pfd.close() }
            throw CancellationException()
        }
        val tunFd = pfd.detachFd()

        val wgCfg = WireGuardNativeConfig(
            privateKey = account.privateKey,
            peerPublicKey = account.peerPublicKey,
            endpoint = endpoint.address,
            addressV4 = account.addressV4.ifBlank { "172.16.0.2" },
            addressV6 = account.addressV6,
            reserved = account.reserved,
            mtu = 1280,
            awgEnabled = useAwg,
            awgJc = 3,
            awgJmin = 64,
            awgJmax = 128
        )

        val res = NativeVpnCore.startWireGuardConfig(tunFd, wgCfg)
        if (!isCurrentEpoch(epoch)) {
            runCatching { NativeVpnCore.stopVpn() }
            throw CancellationException()
        }
        if (res.isFailure) {
            throw res.exceptionOrNull() ?: IllegalStateException("$protoLabel 内核启动失败")
        }

        val statusOverride = when {
            selection.googleRttMs > 0 && selection.triedCount > 1 ->
                "已连接 · $protoLabel · Google ${selection.googleRttMs}ms (自动切换至第 ${selection.triedCount} 个节点)"
            selection.googleRttMs > 0 ->
                "已连接 · $protoLabel · Google ${selection.googleRttMs}ms"
            else ->
                "已连接 · $protoLabel"
        }

        onTunnelConnected(
            epoch = epoch,
            mode = ProxyMode.WARP_DIRECT,
            warpEndpoint = endpoint.address,
            warpRttMs = if (selection.googleRttMs > 0) selection.googleRttMs else endpoint.rttMs,
            exitNode = "Cloudflare WARP $protoLabel (${endpoint.address})",
            assignedIp = account.addressV4.ifBlank { "172.16.0.2" },
            customStatusMessage = statusOverride
        )
    }

    private suspend fun startChainWarpVpnGate(epoch: Long) {
        val selectedNode = store.getSelectedVpnGateNode()
        val cachedNodes = store.getCachedVpnGateNodes()

        // Build ordered failover candidate list:
        // 1) User-selected node first
        // 2) Remaining cached nodes (prioritizing 204-passing + same country as selected)
        val candidateNodes: List<VpnGateNode> = buildList {
            if (selectedNode != null) {
                add(selectedNode)
            }
            val preferredCountry = selectedNode?.countryShort?.uppercase().orEmpty()
            val remaining = cachedNodes.filter { n ->
                selectedNode == null || n.nodeKey != selectedNode.nodeKey
            }
            val orderedRemaining = remaining.sortedWith(
                compareByDescending<VpnGateNode> { it.passedGoogle204 }
                    .thenByDescending {
                        preferredCountry.isNotBlank() && it.countryShort.equals(preferredCountry, ignoreCase = true)
                    }
                    .thenBy { if (it.passedGoogle204) it.google204Ms else Long.MAX_VALUE }
                    .thenByDescending { !it.google204Tested }
                    .thenBy { if (it.liveRttMs > 0) it.liveRttMs else Long.MAX_VALUE }
                    .thenByDescending { it.score }
            )
            addAll(orderedRemaining)
        }

        if (candidateNodes.isEmpty()) {
            throw IllegalStateException("请先在「出口连接」页刷新列表并选择一个链式出口节点")
        }

        val protocol = store.getWarpProtocol()
        val useMasque = protocol == WarpTransportProtocol.MASQUE
        val useAwg = protocol == WarpTransportProtocol.AWG
        var masqueSelection: VerifiedMasqueSelection? = null
        var wgSelection: VerifiedWarpSelection? = null
        if (useMasque) {
            masqueSelection = ensureMasqueAccountAndVerifiedEndpoint(epoch)
        } else {
            wgSelection = ensureWarpAccountAndVerifiedEndpoint(epoch, useAwg = useAwg)
        }
        if (!isCurrentEpoch(epoch)) throw CancellationException()

        val hop1Endpoint = if (useMasque) masqueSelection!!.config.endpoint else wgSelection!!.endpoint.address
        val hop1Rtt = if (useMasque) masqueSelection!!.googleRttMs else wgSelection!!.endpoint.rttMs
        val hop1ProtoLabel = protocol.label

        val firstNode = candidateNodes.first()
        val firstTitle = firstNode.ispLabel.ifBlank { firstNode.countryLong }
        updateConnecting(
            epoch,
            "链式第1跳：连接 WARP $hop1ProtoLabel ($hop1Endpoint) → 第2跳：$firstTitle (共 ${candidateNodes.size} 个候选节点，自动 204 切换)…"
        )

        val wgCfg = if (useMasque) {
            WireGuardNativeConfig("", "", "", "172.16.0.2", "", listOf(0, 0, 0), 1240)
        } else {
            val acc = wgSelection!!.account
            val ep = wgSelection.endpoint
            WireGuardNativeConfig(
                privateKey = acc.privateKey,
                peerPublicKey = acc.peerPublicKey,
                endpoint = ep.address,
                addressV4 = acc.addressV4.ifBlank { "172.16.0.2" },
                addressV6 = acc.addressV6,
                reserved = acc.reserved,
                mtu = 1280,
                awgEnabled = useAwg,
                awgJc = 3,
                awgJmin = 64,
                awgJmax = 128
            )
        }

        val chainReq = ChainConnectRequest(
            warpConfig = wgCfg,
            useMasque = useMasque,
            masqueConfig = masqueSelection?.config,
            candidates = candidateNodes.map { n ->
                ChainVpnGateCandidate(
                    hostName = n.hostName,
                    ip = n.ip,
                    remoteHost = n.remoteHost,
                    remotePort = n.remotePort,
                    ispLabel = n.ispLabel,
                    countryLong = n.countryLong,
                    ovpnDecoded = n.ovpnDecoded
                )
            },
            pingTimeoutMs = 5000
        )

        // Poll native kernel phase live so user watches Hop-1 -> Hop-2 -> Google 204 -> auto-failover
        val phasePoller = serviceScope.launch {
            while (isActive && isCurrentEpoch(epoch)) {
                delay(300)
                val phase = NativeVpnCore.getStatsParsed().phase
                if (phase.isNotBlank() && isCurrentEpoch(epoch)) {
                    updateConnecting(epoch, phase)
                }
            }
        }

        val chainResp = try {
            NativeVpnCore.prepareChainWarpVpnGateAutoParsed(chainReq)
        } finally {
            phasePoller.cancel()
        }

        if (!isCurrentEpoch(epoch)) {
            runCatching { NativeVpnCore.stopVpn() }
            throw CancellationException()
        }
        if (!chainResp.ok || chainResp.assignedIp.isBlank()) {
            throw IllegalStateException(
                humanizeError(chainResp.error.ifBlank { "链式代理连接失败" })
            )
        }

        val winIndex = chainResp.selectedIndex.coerceIn(0, candidateNodes.lastIndex)
        val winningNode = candidateNodes[winIndex].copy(
            google204Ms = chainResp.google204Ms,
            google204Tested = true
        )
        // Persist winning node & its verified Google 204 latency
        store.setSelectedVpnGateNode(winningNode)
        if (cachedNodes.isNotEmpty()) {
            val updated = VpnGateRepository.sortNodesWith204Priority(
                cachedNodes.map { n ->
                    if (n.nodeKey == winningNode.nodeKey) winningNode else n
                }
            )
            store.saveCachedVpnGateNodes(updated)
        }

        val assignedIp = chainResp.assignedIp
        updateConnecting(
            epoch,
            "连通性测试通过 (${chainResp.google204Ms}ms)，正在绑定系统 VPN 接口…"
        )

        val builder = buildBaseVpnBuilder(
            sessionName = "Vegsh Chain (${winningNode.hostName})",
            ipv4 = assignedIp,
            ipv6 = "",
            mtu = 1400,
            dnsServers = listOf("1.1.1.1", "8.8.8.8")
        )

        val pfd = builder.establish() ?: throw IllegalStateException("系统未授予 VPN TUN 接口")
        if (!isCurrentEpoch(epoch)) {
            runCatching { pfd.close() }
            runCatching { NativeVpnCore.stopVpn() }
            throw CancellationException()
        }
        val tunFd = pfd.detachFd()

        NativeVpnCore.attachTunToOpenVpnResult(tunFd).getOrElse {
            runCatching { NativeVpnCore.stopVpn() }
            throw IllegalStateException("绑定链式 TUN 失败: ${it.message}")
        }

        if (!isCurrentEpoch(epoch)) {
            runCatching { NativeVpnCore.stopVpn() }
            throw CancellationException()
        }

        val exitTitle = buildString {
            if (winningNode.ispLabel.isNotBlank()) append(winningNode.ispLabel).append(" · ")
            append(winningNode.displayEndpoint)
            if (chainResp.google204Ms > 0) {
                append(" · ").append(chainResp.google204Ms).append("ms")
            }
        }
        val statusOverride = if (chainResp.triedCount > 1) {
            "已连接 · ${chainResp.google204Ms}ms (自动切换至第 ${chainResp.triedCount} 个节点)"
        } else {
            "已连接 · $hop1ProtoLabel → OpenVPN (${chainResp.google204Ms}ms)"
        }
        onTunnelConnected(
            epoch = epoch,
            mode = ProxyMode.CHAIN_WARP_VPNGATE,
            warpEndpoint = hop1Endpoint,
            warpRttMs = hop1Rtt,
            exitNode = exitTitle,
            assignedIp = assignedIp,
            customStatusMessage = statusOverride
        )
    }

    private suspend fun startChainWarpProton(epoch: Long) {
        val protocol = store.getWarpProtocol()
        val useMasque = protocol == WarpTransportProtocol.MASQUE
        val useAwg = protocol == WarpTransportProtocol.AWG
        var masqueSelection: VerifiedMasqueSelection? = null
        var wgSelection: VerifiedWarpSelection? = null
        if (useMasque) {
            masqueSelection = ensureMasqueAccountAndVerifiedEndpoint(epoch)
        } else {
            wgSelection = ensureWarpAccountAndVerifiedEndpoint(epoch, useAwg = useAwg)
        }
        if (!isCurrentEpoch(epoch)) throw CancellationException()

        val hop1Endpoint = if (useMasque) masqueSelection!!.config.endpoint else wgSelection!!.endpoint.address
        val hop1Rtt = if (useMasque) masqueSelection!!.googleRttMs else wgSelection!!.endpoint.rttMs
        val hop1ProtoLabel = protocol.label

        val protonAccount = store.getProtonAccount() ?: ProtonGuestAccount()
        val selectedServer = store.getSelectedProtonServer()
        val cachedServers = store.getCachedProtonServers()

        val candidates: List<ProtonServerNode> = buildList {
            if (selectedServer != null) {
                add(selectedServer)
            }
            val preferredCountry = selectedServer?.exitCountry.orEmpty()
            val remaining = cachedServers.filter { n ->
                selectedServer == null || n.nodeKey != selectedServer.nodeKey
            }.sortedWith(
                compareByDescending<ProtonServerNode> {
                    preferredCountry.isNotBlank() && it.exitCountry.equals(preferredCountry, ignoreCase = true)
                }.thenBy { it.score }.thenBy { it.load }
            )
            addAll(remaining)
        }

        val firstLabel = selectedServer?.let { "${it.name} (${ProtonRepository.countryDisplayName(it.exitCountry)})" }
            ?: "自动注册游客账号并挑选免费节点"
        updateConnecting(
            epoch,
            "链式第1跳：连接 WARP $hop1ProtoLabel ($hop1Endpoint) → 第2跳：Proton VPN ($firstLabel)…"
        )

        val wgCfg = if (useMasque) {
            WireGuardNativeConfig("", "", "", "172.16.0.2", "", listOf(0, 0, 0), 1240)
        } else {
            val acc = wgSelection!!.account
            val ep = wgSelection.endpoint
            WireGuardNativeConfig(
                privateKey = acc.privateKey,
                peerPublicKey = acc.peerPublicKey,
                endpoint = ep.address,
                addressV4 = acc.addressV4.ifBlank { "172.16.0.2" },
                addressV6 = acc.addressV6,
                reserved = acc.reserved,
                mtu = 1420,
                awgEnabled = useAwg,
                awgJc = 3,
                awgJmin = 64,
                awgJmax = 128
            )
        }

        val chainReq = ChainProtonRequest(
            warpConfig = wgCfg,
            useMasque = useMasque,
            masqueConfig = masqueSelection?.config,
            account = protonAccount,
            candidates = candidates,
            pingTimeoutMs = 7000
        )

        val phasePoller = serviceScope.launch {
            while (isActive && isCurrentEpoch(epoch)) {
                delay(300)
                val phase = NativeVpnCore.getStatsParsed().phase
                if (phase.isNotBlank() && isCurrentEpoch(epoch)) {
                    updateConnecting(epoch, phase)
                }
            }
        }

        val chainResp = try {
            NativeVpnCore.prepareChainWarpProtonParsed(chainReq)
        } finally {
            phasePoller.cancel()
        }

        if (!isCurrentEpoch(epoch)) {
            runCatching { NativeVpnCore.stopVpn() }
            throw CancellationException()
        }

        chainResp.updatedAccount?.takeIf { it.isValid }?.let { updated ->
            store.saveProtonAccount(updated)
        }
        chainResp.updatedServers?.takeIf { it.isNotEmpty() }?.let { updatedList ->
            store.saveCachedProtonServers(updatedList)
        }

        val activeProtonAccount = chainResp.updatedAccount?.takeIf { it.isValid }
            ?: store.getProtonAccount()
            ?: protonAccount

        val winningNode = chainResp.selectedServer
        if (!chainResp.ok || winningNode == null || activeProtonAccount.wgPrivateKeyBase64.isBlank()) {
            throw IllegalStateException(
                humanizeError(chainResp.error.ifBlank { "WARP → Proton VPN 链式连接失败" })
            )
        }

        store.setSelectedProtonServer(winningNode)

        val assignedIp = chainResp.assignedIp.ifBlank { "10.2.0.2" }
        updateConnecting(
            epoch,
            "Proton ${winningNode.name} 连通 (${chainResp.google204Ms}ms)，正在绑定系统 VPN 接口…"
        )

        val builder = buildBaseVpnBuilder(
            sessionName = "Vegsh Proton (${winningNode.name})",
            ipv4 = assignedIp,
            ipv6 = "",
            mtu = 1280,
            dnsServers = listOf("10.2.0.1", "1.1.1.1")
        )

        val pfd = builder.establish() ?: throw IllegalStateException("系统未授予 VPN TUN 接口")
        if (!isCurrentEpoch(epoch)) {
            runCatching { pfd.close() }
            runCatching { NativeVpnCore.stopVpn() }
            throw CancellationException()
        }
        val tunFd = pfd.detachFd()

        val attachReq = AttachProtonRequest(
            wgPrivateKeyBase64 = activeProtonAccount.wgPrivateKeyBase64,
            peerPublicKey = winningNode.x25519PublicKey,
            entryIp = winningNode.entryIp,
            port = if (winningNode.port > 0) winningNode.port else 51820,
            mtu = 1280
        )

        NativeVpnCore.attachTunToProtonResult(tunFd, attachReq).getOrElse {
            runCatching { NativeVpnCore.stopVpn() }
            throw IllegalStateException("绑定 Proton 链式 TUN 失败: ${it.message}")
        }

        if (!isCurrentEpoch(epoch)) {
            runCatching { NativeVpnCore.stopVpn() }
            throw CancellationException()
        }

        val regionName = ProtonRepository.countryDisplayName(winningNode.exitCountry)
        val exitTitle = buildString {
            append("Proton ").append(winningNode.name).append(" · ").append(regionName)
            if (winningNode.city.isNotBlank()) {
                append(" ").append(winningNode.city)
            }
            if (chainResp.google204Ms > 0) {
                append(" · ").append(chainResp.google204Ms).append("ms")
            }
        }
        val statusOverride = if (chainResp.triedCount > 1) {
            "已连接 · ${chainResp.google204Ms}ms (自动切换至第 ${chainResp.triedCount} 个 Proton 节点)"
        } else {
            "已连接 · $hop1ProtoLabel → Proton VPN (${chainResp.google204Ms}ms)"
        }
        onTunnelConnected(
            epoch = epoch,
            mode = ProxyMode.CHAIN_WARP_PROTON,
            warpEndpoint = hop1Endpoint,
            warpRttMs = hop1Rtt,
            exitNode = exitTitle,
            assignedIp = assignedIp,
            customStatusMessage = statusOverride
        )
    }

    private suspend fun startDirectVpnGate(epoch: Long) {
        val vgNode = store.getSelectedVpnGateNode()
            ?: throw IllegalStateException("请先在「VPNGate」页选择一个节点")

        updateConnecting(epoch, "正在直连 VPNGate (${vgNode.displayEndpoint})…")

        val phasePoller = serviceScope.launch {
            while (isActive && isCurrentEpoch(epoch)) {
                delay(350)
                val phase = NativeVpnCore.getStatsParsed().phase
                if (phase.isNotBlank() && isCurrentEpoch(epoch)) {
                    updateConnecting(epoch, phase)
                }
            }
        }

        val watchdog = serviceScope.launch {
            delay(22_000L)
            if (isCurrentEpoch(epoch)) {
                runCatching { NativeVpnCore.stopVpn() }
            }
        }

        val assignedIp = try {
            NativeVpnCore.prepareDirectVpnGateConfig(vgNode.ovpnDecoded).getOrElse {
                if (!isCurrentEpoch(epoch)) throw CancellationException()
                throw IllegalStateException(humanizeError(it.message ?: "VPNGate OpenVPN 握手失败"))
            }
        } finally {
            watchdog.cancel()
            phasePoller.cancel()
        }

        if (!isCurrentEpoch(epoch)) {
            runCatching { NativeVpnCore.stopVpn() }
            throw CancellationException()
        }

        val builder = buildBaseVpnBuilder(
            sessionName = "Vegsh VPNGate (${vgNode.hostName})",
            ipv4 = assignedIp,
            ipv6 = "",
            mtu = 1400,
            dnsServers = listOf("1.1.1.1", "8.8.8.8")
        )

        val pfd = builder.establish() ?: throw IllegalStateException("系统未授予 VPN TUN 接口")
        if (!isCurrentEpoch(epoch)) {
            runCatching { pfd.close() }
            runCatching { NativeVpnCore.stopVpn() }
            throw CancellationException()
        }
        val tunFd = pfd.detachFd()

        NativeVpnCore.attachTunToOpenVpnResult(tunFd).getOrElse {
            runCatching { NativeVpnCore.stopVpn() }
            throw IllegalStateException("绑定 OpenVPN TUN 失败: ${it.message}")
        }

        val exitTitle = buildString {
            if (vgNode.ispLabel.isNotBlank()) append(vgNode.ispLabel).append(" · ")
            append(vgNode.displayEndpoint)
        }
        onTunnelConnected(
            epoch = epoch,
            mode = ProxyMode.VPNGATE_DIRECT,
            warpEndpoint = "",
            warpRttMs = -1L,
            exitNode = exitTitle,
            assignedIp = assignedIp
        )
    }

    private fun humanizeError(raw: String): String {
        return when {
            raw.contains("bad auth", ignoreCase = true) ->
                "VPNGate 节点拒绝连接（该志愿节点可能已满载或拒绝认证），请在「VPNGate」页换一个节点重试"
            raw.contains("context deadline exceeded", ignoreCase = true) ->
                "节点握手超时（${raw.take(80)}），建议换一个延迟更低的节点重试"
            else -> raw
        }
    }

    private fun buildBaseVpnBuilder(
        sessionName: String,
        ipv4: String,
        ipv6: String,
        mtu: Int,
        dnsServers: List<String>
    ): Builder {
        val builder = Builder()
            .setSession(sessionName)
            .setMtu(mtu)
            .addAddress(ipv4, 32)

        val perAppMode = store.getPerAppMode()
        val smartSplit = perAppMode == PerAppMode.SMART_SPLIT
        // 智能分流分两步走，先「全量收进隧道」，再「把国内段从隧道里减掉」：
        //   1. addRoute("0.0.0.0", 0) + addRoute("::", 0) 把全部流量都塞进隧道；
        //   2. excludeRoute() 逐条减掉国内网段（CN v4 5499 条 + CN v6 2020 条）。
        // 被 excludeRoute 掉的网段不进隧道，Android 交给系统默认网络，走本机真实出口。
        //
        // 为什么反过来做（旧版是「只加国外段」）：
        //   旧版依赖「隧道里没有匹配路由就回落系统默认网络」，但 IPv4 国外补集只覆盖
        //   78.22% 的地址空间，漏掉的那些段行为不可预期；IPv6 更是完全没接管，
        //   在 IPv6 网络下国外站点的 AAAA 记录直接裸奔出墙——这是「智能分流一开，
        //   国外好多连不上」的主因。
        //   excludeRoute 从 API 21 起可用，优先级高于 addRoute，minSdk 24 满足，
        //   翻转之后 IPv6 也被覆盖，且不再存在漏段。
        //
        // 注意：全量路由 + excludeRoute 是两种模式共用的底座，
        // 差别只在于智能分流会多挂一张国内段排除表（见 addSmartSplitExcludedRoutes）。
        builder.addRoute("0.0.0.0", 0)
        if (ipv6.isNotBlank()) {
            try {
                // IPv6 一律接管。旧版在智能分流下有意不接管 IPv6，理由是「2^128 枚举不出
                // CN 补集」，但换成「全量 + excludeRoute」之后这个理由不再成立。
                builder.addAddress(ipv6, 128)
                builder.addRoute("::", 0)
            } catch (_: Throwable) {
                // Ignore if device/kernel rejects IPv6 address
            }
        }
        if (smartSplit) {
            addSmartSplitExcludedRoutes(builder)
        }
        // 智能分流下 DNS 也参与分流：
        // 国外 DNS（1.1.1.1 等）是国外 IP，会走隧道 -> 不会被国内 DNS 污染；
        // 国内 DNS（223.5.5.5 / 119.29.29.29）被 excludeRoute 掉了，不进隧道 -> 直连本机、就近解析。
        // 说明：按「域名」做 DNS 分流做不到。tun 的 fd 已经交给 native 内核读包，
        // Kotlin 层收不到 DNS 报文；而 VpnService 只能下发 DNS 服务器 IP，
        // 没有「某域名走某个 DNS」的接口。所以这里按「DNS 服务器本身的 IP 归属」分流。
        val effectiveDns = if (perAppMode == PerAppMode.SMART_SPLIT) {
            smartSplitDnsServers(dnsServers)
        } else {
            dnsServers
        }
        for (dns in effectiveDns) {
            try {
                builder.addDnsServer(dns)
            } catch (_: Throwable) {
            }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }
        applyPerAppRules(builder)
        return builder
    }

    /**
     * Requirement 7: Per-app VPN routing, including:
     * "仅勾选应用直连，其余应用包括系统应用走VPN" (BYPASS_CHECKED)
     */
    private fun applyPerAppRules(builder: Builder) {
        val perAppMode = store.getPerAppMode()
        val checked = store.getCheckedPackages()

        when (perAppMode) {
            PerAppMode.BYPASS_CHECKED -> {
                safeDisallow(builder, packageName)
                for (pkg in checked) {
                    if (pkg != packageName) {
                        safeDisallow(builder, pkg)
                    }
                }
            }
            PerAppMode.PROXY_CHECKED -> {
                var addedAny = false
                for (pkg in checked) {
                    if (pkg != packageName && safeAllow(builder, pkg)) {
                        addedAny = true
                    }
                }
                if (!addedAny) {
                    safeDisallow(builder, packageName)
                }
            }
            PerAppMode.GLOBAL_ALL -> {
                safeDisallow(builder, packageName)
            }
            PerAppMode.SMART_SPLIT -> {
                // 智能分流是「按目标 IP 分流」，与应用身份无关，所以所有应用都进隧道，
                // 由路由表决定某条流量到底走节点还是走本机网络。
                safeDisallow(builder, packageName)
            }
        }
    }

    /**
     * 智能分流用的 DNS 列表。
     *
     * 顺序决定收益，这里刻意把**国内 DNS 排在最前**：
     *
     * 智能分流按「目标 IP」决定走隧道还是本机，而域名解析出来的地址直接决定这条流量走哪。
     * 如果让国外 DNS 优先（上一版就是 1.1.1.1 / 8.8.8.8 打头），会有两个代价：
     *   1. 每次域名解析都要跨境一个来回，延迟约等于节点 RTT（实测 100ms+）；
     *   2. 国内站点会被解析成国外 CDN 节点（CF 等），拿到的是国外 IP，
     *      于是本该直连的流量被判定为「国外」而进隧道，实测抖音 34ms → 103ms、B站 33ms → 387ms。
     * 把国内 DNS 放到最前，国内域名直接就近解析、拿到国内 CDN 地址，走本机出口；
     * 国外域名（google / youtube 等）国内 DNS 要么解析不出、要么被污染丢包，
     * 系统会按顺序回落到后面的国外 DNS，此时查询走隧道、拿到真实地址。
     *
     * 这是一次 DNS 列表顺序的调换，不涉及任何内核改动。
     * 真正理想的做法是按域名分流（国内域名问国内 DNS、国外域名问国外 DNS），
     * 但 tun 的 fd 已交给 native 内核读包，Kotlin 层收不到 DNS 报文，
     * 而 VpnService 只提供「下发 DNS 服务器 IP」这一个接口，没有「某域名走某个 DNS」的能力，
     * 内核对外的 JNI 也没暴露 DNS 分流开关（只有探测用的 netstack resolver）。
     * 所以在当前二进制条件下，DNS 顺序是最能拿到收益的一档。
     */
    private fun smartSplitDnsServers(base: List<String>): List<String> {
        val merged = LinkedHashSet<String>()
        val cnFirst = store.isSmartSplitCnDnsFirst()
        val cnDns = listOf(
            "223.5.5.5",      // 阿里
            "119.29.29.29",   // 腾讯
            "114.114.114.114"
        )
        val foreignDns = listOf("1.1.1.1", "8.8.8.8")
        if (cnFirst) {
            // 国内 DNS 优先：国内域名就近解析拿国内 CDN 地址 -> 走本机出口
            merged.addAll(cnDns)
            merged.addAll(foreignDns)
            merged.addAll(base)
        } else {
            // 国外 DNS 优先（旧行为）：防污染彻底，但解析全部跨境、国内站点易被判为国外 IP
            merged.addAll(foreignDns)
            merged.addAll(base)
            merged.addAll(cnDns)
        }
        return merged.toList()
    }

    /**
     * 智能分流：把国内网段从隧道里「减掉」，让它们走本机真实出口。
     *
     * 与旧版 addSmartSplitRoutes 的区别：
     *   旧版是 addRoute 国外补集（12052 条 IPv4），靠「无匹配则回落系统网络」实现国内直连；
     *   新版是 addRoute 全量 + excludeRoute 国内段（5499 条 v4 + 2020 条 v6 = 7519 条）。
     *   新版同时覆盖 IPv6，且不存在「补集漏段」问题。
     *
     * excludeRoute 需要 IpPrefix 对象（API 21+），不能用 (address, prefixLength) 重载。
     * 参数是纯 ASCII 的 "a.b.c.d/len" 字符串，正常情况下不会抛异常；
     * 这里仍包一层 try 并对失败计数，避免个别异常拖垮整个连接流程。
     */
    private fun addSmartSplitExcludedRoutes(builder: Builder) {
        val prefixes = cnExcludedPrefixes()
        var ok = 0
        var failed = 0

        // 先排国内段
        for (prefix in prefixes) {
            try {
                builder.excludeRoute(prefix)
                ok++
            } catch (_: Throwable) {
                failed++
            }
        }

        // 再排内网 / 回环 / 链路本地 / 组播 / CGNAT
        // 全量路由会把它们也收进隧道，不排除的话连上 VPN 后局域网就访问不到了。
        for (prefix in SPECIAL_PREFIXES) {
            try {
                builder.excludeRoute(prefix)
                ok++
            } catch (_: Throwable) {
                failed++
            }
        }

        if (failed > 0) {
            Log.w(TAG, "智能分流：$failed 条网段排除失败（成功 $ok 条 / 共 ${prefixes.size + SPECIAL_PREFIXES.size} 条）")
        } else {
            Log.i(
                TAG,
                "智能分流：已排除 $ok 条网段" +
                    "（国内 IPv4 ${SmartSplitRoutes.CN_V4_COUNT} + 国内 IPv6 ${SmartSplitRoutes.CN_V6_COUNT}" +
                    " + 内网/保留 ${SPECIAL_PREFIXES.size}），其余全部走隧道"
            )
        }
    }

    /**
     * 内网、回环、链路本地、组播、运营商级 NAT 等「绝对不该进隧道」的网段。
     *
     * 旧方案（只 addRoute 国外补集）在生成数据时就把这些段剔除了，所以它们天然不在路由表里。
     * 新方案是 addRoute("0.0.0.0", 0) 全量收进隧道，如果不显式排除，
     * 访问 192.168.1.1（路由器管理页）、打印机的 10.x 地址、或者链路上的组播都会被送进隧道，
     * 表现为「连上 VPN 后局域网就废了」。所以这里必须逐条 excludeRoute。
     *
     * 100.64.0.0/10 是运营商级 NAT 段（CGNAT），国内移动网络大量使用，同样不能进隧道。
     */
    private val SPECIAL_PREFIXES: List<IpPrefix> by lazy {
        val cidrs = listOf(
            // IPv4
            "0.0.0.0/8",          // 本网络
            "10.0.0.0/8",         // 私有 A
            "100.64.0.0/10",      // 运营商级 NAT (CGNAT)
            "127.0.0.0/8",        // 回环
            "169.254.0.0/16",     // 链路本地
            "172.16.0.0/12",      // 私有 B
            "192.168.0.0/16",     // 私有 C
            "224.0.0.0/4",        // 组播
            "240.0.0.0/4",        // 保留 + 广播
            // IPv6
            "::1/128",            // 回环
            "fe80::/10",          // 链路本地
            "fc00::/7",           // 唯一本地地址 (ULA)
            "ff00::/8"            // 组播
        )
        val out = ArrayList<IpPrefix>(cidrs.size)
        for (c in cidrs) {
            toPrefix(c)?.let { out.add(it) }
        }
        out
    }

    /**
     * 国内网段 -> IpPrefix 的转换结果。
     *
     * 7519 条 CIDR 每次重连都转一遍没必要（InetAddress.getByName 对 IPv6 还要走解析路径），
     * 这里缓存一次，整个进程生命周期复用。
     */
    private fun cnExcludedPrefixes(): List<IpPrefix> {
        cnPrefixesCache?.let { return it }
        synchronized(cnPrefixesLock) {
            cnPrefixesCache?.let { return it }
            val list = ArrayList<IpPrefix>(SmartSplitRoutes.TOTAL_COUNT)
            var bad = 0
            for (cidr in SmartSplitRoutes.cnV4()) {
                val p = toPrefix(cidr)
                if (p != null) list.add(p) else bad++
            }
            for (cidr in SmartSplitRoutes.cnV6()) {
                val p = toPrefix(cidr)
                if (p != null) list.add(p) else bad++
            }
            if (bad > 0) Log.w(TAG, "智能分流：$bad 条 CIDR 解析失败，已跳过")
            cnPrefixesCache = list
            return list
        }
    }

    private fun toPrefix(cidr: String): IpPrefix? {
        return try {
            val slash = cidr.indexOf('/')
            if (slash <= 0) return null
            val address = cidr.substring(0, slash)
            val prefix = cidr.substring(slash + 1).toIntOrNull() ?: return null
            IpPrefix(InetAddress.getByName(address), prefix)
        } catch (_: Throwable) {
            null
        }
    }

    private fun safeDisallow(builder: Builder, pkg: String) {
        try {
            builder.addDisallowedApplication(pkg)
        } catch (_: Throwable) {
        }
    }

    private fun safeAllow(builder: Builder, pkg: String): Boolean {
        return try {
            builder.addAllowedApplication(pkg)
            true
        } catch (_: Throwable) {
            false
        }
    }

    private fun onTunnelConnected(
        epoch: Long,
        mode: ProxyMode,
        warpEndpoint: String,
        warpRttMs: Long,
        exitNode: String,
        assignedIp: String,
        customStatusMessage: String? = null
    ) {
        if (!isCurrentEpoch(epoch)) return
        cancelHealthAlertNotification()
        activeWarpEndpointForAlert = warpEndpoint
        val now = System.currentTimeMillis()
        VpnRuntimeState.update {
            VpnRuntimeSnapshot(
                state = ConnectionState.CONNECTED,
                statusMessage = customStatusMessage ?: "已连接 · ${mode.protocolDesc}",
                mode = mode,
                activeWarpEndpoint = warpEndpoint,
                activeWarpRttMs = warpRttMs,
                activeExitNode = exitNode,
                assignedIp = assignedIp,
                connectedSinceMs = now
            )
        }
        updateNotification("已连接 (${mode.protocolDesc}) · $exitNode")
        serviceScope.launch {
            if (isCurrentEpoch(epoch)) {
                syncLanProxyState()
            }
        }
        startStatsPolling(epoch)
        startHealthMonitor(epoch, warpEndpoint, exitNode)
    }

    private fun syncLanProxyState() {
        val runtime = VpnRuntimeState.snapshot.value
        if (runtime.state == ConnectionState.CONNECTED && store.isLanProxyEnabled()) {
            val port = store.getLanProxyPort()
            NativeVpnCore.startLanProxySafe(port)
        } else {
            NativeVpnCore.stopLanProxySafe()
        }
    }

    private fun startHealthMonitor(epoch: Long, warpEndpoint: String, exitNode: String) {
        healthMonitorJob?.cancel()
        healthMonitorJob = serviceScope.launch {
            var alertedForThisNode = false
            val nodeDisplay = warpEndpoint.ifBlank { exitNode }.ifBlank { "当前节点" }
            while (isActive && isCurrentEpoch(epoch)) {
                delay(5000L)
                if (!isCurrentEpoch(epoch)) break
                val first = NativeVpnCore.pingActiveGoogle204Parsed(timeoutMs = 4500)
                if (first.ok) {
                    continue
                }
                if (!isCurrentEpoch(epoch) || alertedForThisNode) {
                    continue
                }
                // Quick confirmation probe to avoid false positives from a single packet drop
                delay(1000L)
                if (!isCurrentEpoch(epoch)) break
                val second = NativeVpnCore.pingActiveGoogle204Parsed(timeoutMs = 4000)
                if (!second.ok && isCurrentEpoch(epoch) && !alertedForThisNode) {
                    alertedForThisNode = true
                    showNodeUnreachableAlert(nodeDisplay)
                }
            }
        }
    }

    private suspend fun refreshAndSwitchWarpNode(epoch: Long, failedEndpoint: String) {
        val mode = store.getProxyMode()
        VpnRuntimeState.update {
            VpnRuntimeSnapshot(
                state = ConnectionState.CONNECTING,
                statusMessage = "正在刷新 WARP 节点并切换…",
                mode = mode
            )
        }
        updateNotification("正在刷新 WARP 节点并切换…")

        // Stop old broken tunnel first so scan runs cleanly over underlying network
        NativeVpnCore.stopLanProxySafe()
        runCatching { NativeVpnCore.stopVpn() }
        runCatching {
            activePfd?.close()
            activePfd = null
        }
        if (!isCurrentEpoch(epoch)) return

        try {
            val scanRes = warpRepo.scanEndpoints(
                fullScan = false,
                scope = store.getWarpScanScope(),
                persistResult = true,
                verifyGoogle = true,
                onProgress = { p ->
                    if (isCurrentEpoch(epoch) && p.found > 0) {
                        updateConnecting(epoch, "正在刷新 WARP 节点… 已发现 ${p.found} 个")
                    }
                }
            )
            if (!isCurrentEpoch(epoch)) return

            val scanned = scanRes.getOrElse { emptyList() }
            if (scanned.isNotEmpty()) {
                val cleanFailed = failedEndpoint.trim()
                val preferred = scanned.firstOrNull {
                    it.address.isNotBlank() && !cleanFailed.contains(it.address)
                } ?: scanned.first()

                if (!store.isAutoLowestWarp() || cleanFailed.contains(scanned.first().address)) {
                    store.setAutoLowestWarp(false)
                    store.setManualWarpNode(preferred)
                }
                updateConnecting(epoch, "已找到新节点 ${preferred.address}，正在重连…")
            } else {
                updateConnecting(epoch, "未扫描到新节点，正在尝试重新连接…")
            }

            if (isCurrentEpoch(epoch)) {
                startVpnInternal(epoch)
            }
        } catch (_: CancellationException) {
            // Cancelled by user stop/new connect
        } catch (t: Throwable) {
            if (isCurrentEpoch(epoch)) {
                fail(epoch, humanizeError(t.message ?: "刷新并切换节点失败"))
            }
        }
    }

    private fun startStatsPolling(epoch: Long) {
        statsJob?.cancel()
        statsJob = serviceScope.launch {
            var lastRx = 0L
            var lastTx = 0L
            var bgTick = 0
            while (isActive && isCurrentEpoch(epoch)) {
                val fg = VpnRuntimeState.isUiInForeground
                if (fg) {
                    delay(1000)
                    bgTick = 0
                } else {
                    // When app is in background, avoid waking JNI/WireGuard IpcGet every second.
                    // Check liveness only once every 10s so background CPU stays near 0%.
                    delay(2000)
                    bgTick++
                    if (bgTick < 5 && !VpnRuntimeState.isUiInForeground) {
                        continue
                    }
                    bgTick = 0
                }
                if (!isCurrentEpoch(epoch)) break
                val st = NativeVpnCore.getStatsParsed()
                if (!st.running) {
                    if (isCurrentEpoch(epoch)) {
                        if (st.lastError.isNotBlank()) {
                            fail(epoch, humanizeError(st.lastError))
                        } else {
                            forceStopAsync()
                        }
                    }
                    break
                }
                if (st.rxBytes != lastRx || st.txBytes != lastTx || VpnRuntimeState.isUiInForeground) {
                    val rxDelta = (st.rxBytes - lastRx).coerceAtLeast(0L)
                    val txDelta = (st.txBytes - lastTx).coerceAtLeast(0L)
                    lastRx = st.rxBytes
                    lastTx = st.txBytes
                    if (isCurrentEpoch(epoch)) {
                        VpnRuntimeState.update {
                            it.copy(
                                rxBytes = st.rxBytes,
                                txBytes = st.txBytes,
                                rxSpeedBps = rxDelta,
                                txSpeedBps = txDelta
                            )
                        }
                    }
                }
            }
        }
    }

    private fun updateConnecting(epoch: Long, msg: String) {
        if (!isCurrentEpoch(epoch)) return
        VpnRuntimeState.update {
            if (it.state == ConnectionState.CONNECTING) {
                it.copy(statusMessage = msg)
            } else {
                it
            }
        }
        updateNotification(msg)
    }

    private fun fail(epoch: Long, reason: String) {
        if (!isCurrentEpoch(epoch)) return
        statsJob?.cancel()
        healthMonitorJob?.cancel()
        cancelHealthAlertNotification()
        serviceScope.launch {
            NativeVpnCore.stopLanProxySafe()
            runCatching { NativeVpnCore.stopVpn() }
        }
        VpnRuntimeState.update {
            it.copy(
                state = ConnectionState.ERROR,
                statusMessage = "连接失败",
                errorDetail = reason
            )
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    /**
     * Instant, non-blocking force-stop safe to invoke on Android Main Thread.
     * Immediately updates UI to DISCONNECTED and aborts native handshakes off-thread.
     */
    private fun forceStopAsync() {
        val stopEpoch = connectionEpoch.incrementAndGet()
        connectJob?.cancel()
        statsJob?.cancel()
        healthMonitorJob?.cancel()
        cancelHealthAlertNotification()

        // Immediately reflect DISCONNECTED in UI so the button is responsive right away
        VpnRuntimeState.update {
            VpnRuntimeSnapshot(
                state = ConnectionState.DISCONNECTED,
                statusMessage = "未连接",
                mode = store.getProxyMode()
            )
        }
        stopForeground(STOP_FOREGROUND_REMOVE)

        // Abort native Go handshake & tear down tunnel off the Main Thread
        serviceScope.launch(Dispatchers.IO) {
            NativeVpnCore.stopLanProxySafe()
            runCatching { NativeVpnCore.cancelWarpScan() }
            runCatching { NativeVpnCore.stopVpn() }
            runCatching {
                activePfd?.close()
                activePfd = null
            }
            if (isCurrentEpoch(stopEpoch)) {
                stopSelf()
            }
        }
    }

    override fun onRevoke() {
        forceStopAsync()
        super.onRevoke()
    }

    override fun onDestroy() {
        connectionEpoch.incrementAndGet()
        statsJob?.cancel()
        healthMonitorJob?.cancel()
        connectJob?.cancel()
        cancelHealthAlertNotification()
        // Never block Main Thread on destroy
        Thread {
            NativeVpnCore.stopLanProxySafe()
            runCatching { NativeVpnCore.cancelWarpScan() }
            runCatching { NativeVpnCore.stopVpn() }
        }.start()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val ch = NotificationChannel(
                CHANNEL_ID,
                "Vegsh VPN 状态",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Vegsh 内置 WireGuard / 链式代理隧道运行通知"
            }
            nm.createNotificationChannel(ch)

            val alertCh = NotificationChannel(
                CHANNEL_ALERT_ID,
                "Vegsh 节点异常提醒",
                NotificationManager.IMPORTANCE_DEFAULT
            ).apply {
                description = "当当前 VPN 节点无法连通时提醒并支持一键刷新切换"
            }
            nm.createNotificationChannel(alertCh)
        }
    }

    private fun showNodeUnreachableAlert(nodeDisplay: String) {
        val openIntent = PendingIntent.getActivity(
            this, 10,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val refreshSwitchIntent = PendingIntent.getService(
            this, 11,
            Intent(this, VegshVpnService::class.java).apply {
                action = ACTION_REFRESH_AND_SWITCH
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val notif = NotificationCompat.Builder(this, CHANNEL_ALERT_ID)
            .setSmallIcon(R.drawable.ic_vpn_key)
            .setContentTitle("当前节点可能无法使用")
            .setContentText("节点 $nodeDisplay 无法连通 Google 204")
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .setAutoCancel(true)
            .setContentIntent(openIntent)
            .addAction(0, "刷新并切换", refreshSwitchIntent)
            .build()
        val nm = getSystemService(NotificationManager::class.java)
        runCatching { nm.notify(ALERT_NOTIF_ID, notif) }
    }

    private fun cancelHealthAlertNotification() {
        val nm = getSystemService(NotificationManager::class.java)
        runCatching { nm.cancel(ALERT_NOTIF_ID) }
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this, 1,
            Intent(this, VegshVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_vpn_key)
            .setContentTitle("Vegsh VPN")
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(0, "断开连接", stopIntent)
            .build()
    }

    private fun startForegroundCompat(text: String) {
        val notif = buildNotification(text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }

    private fun updateNotification(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIF_ID, buildNotification(text))
    }

    companion object {
        const val ACTION_START = "com.vegsh.vpn.ACTION_START"
        const val ACTION_STOP = "com.vegsh.vpn.ACTION_STOP"
        const val ACTION_SYNC_LAN_PROXY = "com.vegsh.vpn.ACTION_SYNC_LAN_PROXY"
        const val ACTION_REFRESH_AND_SWITCH = "com.vegsh.vpn.ACTION_REFRESH_AND_SWITCH"
        private const val CHANNEL_ID = "vegsh_vpn_channel"
        private const val CHANNEL_ALERT_ID = "vegsh_vpn_alert_channel"
        private const val NOTIF_ID = 1001
        private const val ALERT_NOTIF_ID = 1002
        private const val TAG = "VegshVpnService"
    }
}
