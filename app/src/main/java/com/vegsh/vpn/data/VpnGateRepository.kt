package com.vegsh.vpn.data

import com.vegsh.vpn.core.NativeVpnCore
import com.vegsh.vpn.vpn.ConnectionState
import com.vegsh.vpn.vpn.VpnRuntimeState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class VpnGateRepository(
    private val store: PrefsStore,
    private val warpRepo: WarpRepository = WarpRepository(store)
) {

    /**
     * Fetches VPNGate nodes, resolves Japanese PTR (rDNS) via 1.1.1.1, and probes live
     * TCP reachability for Japan residential broadband nodes.
     *
     * Routing strategy:
     * 1. When WARP is currently connected: ALWAYS fetch directly through the currently
     *    connected WARP node/tunnel inside the Go VPN kernel (immune to Android VpnService
     *    self-exclusion and local ISP blocking/DNS poisoning).
     *    - In Chain mode (WARP -> VPNGate): reuses the live WARP netstack directly.
     *    - In WARP Direct mode: dials the exact active WARP endpoint using a cached helper
     *      WARP keypair so the active primary WireGuard session is never interrupted.
     * 2. When WARP is NOT connected: tries a temporary WARP tunnel via the best scanned/saved
     *    WARP node (auto-registering if needed), falling back to direct network if WARP
     *    cannot be reached.
     */
    suspend fun fetchNodes(probeJpNodes: Boolean = false): Result<VpnGateFetchResult> =
        withContext(Dispatchers.IO) {
            if (!NativeVpnCore.loaded) {
                return@withContext Result.failure(IllegalStateException("内置 VPN 内核未加载，无法获取 VPNGate 节点"))
            }

            val snap = VpnRuntimeState.snapshot.value
            val isWarpConnected = snap.state == ConnectionState.CONNECTED &&
                snap.activeWarpEndpoint.isNotBlank()

            if (isWarpConnected) {
                val activeEndpoint = snap.activeWarpEndpoint

                // Prefer a dedicated helper keypair so the main WireGuard session is untouched.
                var reusedPrimary = false
                val account: WarpAccount? = if (snap.mode == ProxyMode.CHAIN_WARP_VPNGATE) {
                    // Chain mode reuses the live globalEngine.wgNet directly; config is only backup.
                    store.getWarpHelperAccount() ?: store.getWarpAccount()
                } else {
                    warpRepo.getOrRegisterHelperAccount().getOrElse {
                        reusedPrimary = true
                        store.getWarpAccount()
                    }
                }

                val wgCfg = account?.let { toNativeConfig(it, activeEndpoint) }
                val req = VpnGateFetchRequest(
                    useWarp = true,
                    preferActiveTunnel = true,
                    reusedPrimaryKey = reusedPrimary,
                    warpConfig = wgCfg,
                    probeJpNodes = probeJpNodes,
                    timeoutSec = 45
                )

                val resp = NativeVpnCore.fetchVpnGateNodesParsed(req)
                val list = resp.nodes.orEmpty()
                if (resp.error.isBlank() && list.isNotEmpty()) {
                    store.saveCachedVpnGateNodes(list)
                    val route = resp.routeDesc.ifBlank { "当前连接的 WARP ($activeEndpoint)" }
                    return@withContext Result.success(
                        VpnGateFetchResult(
                            nodes = list,
                            viaWarp = true,
                            warpEndpoint = resp.warpEndpoint.ifBlank { activeEndpoint },
                            routeDesc = route
                        )
                    )
                }

                // If helper key failed against active endpoint (rare), retry once with primary key if we didn't yet
                if (!reusedPrimary && snap.mode == ProxyMode.WARP_DIRECT) {
                    val primary = store.getWarpAccount()
                    if (primary != null) {
                        val retryReq = req.copy(
                            reusedPrimaryKey = true,
                            warpConfig = toNativeConfig(primary, activeEndpoint)
                        )
                        val retryResp = NativeVpnCore.fetchVpnGateNodesParsed(retryReq)
                        val retryList = retryResp.nodes.orEmpty()
                        if (retryResp.error.isBlank() && retryList.isNotEmpty()) {
                            store.saveCachedVpnGateNodes(retryList)
                            val route = retryResp.routeDesc.ifBlank { "当前连接的 WARP ($activeEndpoint)" }
                            return@withContext Result.success(
                                VpnGateFetchResult(
                                    nodes = retryList,
                                    viaWarp = true,
                                    warpEndpoint = retryResp.warpEndpoint.ifBlank { activeEndpoint },
                                    routeDesc = route
                                )
                            )
                        }
                    }
                }

                val errMsg = resp.error.ifBlank { "通过当前 WARP ($activeEndpoint) 拉取 VPNGate 失败" }
                return@withContext Result.failure(IllegalStateException(errMsg))
            }

            // Disconnected (or Direct VPNGate mode): try WARP temporary tunnel first so China ISP users work out of the box
            var lastError = ""
            val account = store.getWarpAccount() ?: warpRepo.registerAccount().getOrNull()
            if (account != null) {
                val candidateEndpoints = buildList {
                    if (!store.isAutoLowestWarp()) {
                        store.getManualWarpNode()?.let { add(it.address) }
                    }
                    store.getWarpNodes().take(2).forEach { ep ->
                        if (!contains(ep.address)) add(ep.address)
                    }
                    if (isEmpty()) {
                        add("162.159.192.1:2408")
                        add("8.35.211.10:2408")
                    }
                }

                for (ep in candidateEndpoints) {
                    val req = VpnGateFetchRequest(
                        useWarp = true,
                        preferActiveTunnel = false,
                        reusedPrimaryKey = false,
                        warpConfig = toNativeConfig(account, ep),
                        probeJpNodes = probeJpNodes,
                        timeoutSec = 35
                    )
                    val resp = NativeVpnCore.fetchVpnGateNodesParsed(req)
                    val list = resp.nodes.orEmpty()
                    if (resp.error.isBlank() && list.isNotEmpty()) {
                        store.saveCachedVpnGateNodes(list)
                        val route = resp.routeDesc.ifBlank { "WARP 临时隧道 ($ep)" }
                        return@withContext Result.success(
                            VpnGateFetchResult(
                                nodes = list,
                                viaWarp = true,
                                warpEndpoint = resp.warpEndpoint.ifBlank { ep },
                                routeDesc = route
                            )
                        )
                    }
                    lastError = resp.error
                }
            }

            // Final fallback when not connected to WARP: try direct fetch
            val directReq = VpnGateFetchRequest(
                useWarp = false,
                preferActiveTunnel = false,
                warpConfig = null,
                probeJpNodes = probeJpNodes,
                timeoutSec = 25
            )
            val directResp = NativeVpnCore.fetchVpnGateNodesParsed(directReq)
            val directList = directResp.nodes.orEmpty()
            if (directResp.error.isBlank() && directList.isNotEmpty()) {
                store.saveCachedVpnGateNodes(directList)
                return@withContext Result.success(
                    VpnGateFetchResult(
                        nodes = directList,
                        viaWarp = false,
                        warpEndpoint = "",
                        routeDesc = "直连网络"
                    )
                )
            }

            val finalErr = directResp.error.ifBlank { lastError.ifBlank { "无法获取 VPNGate 节点列表，请先连接 WARP 后重试" } }
            Result.failure(IllegalStateException(finalErr))
        }

    private fun toNativeConfig(account: WarpAccount, endpoint: String): WireGuardNativeConfig {
        return WireGuardNativeConfig(
            privateKey = account.privateKey,
            peerPublicKey = account.peerPublicKey,
            endpoint = endpoint,
            addressV4 = account.addressV4.ifBlank { "172.16.0.2" },
            addressV6 = account.addressV6,
            reserved = account.reserved,
            mtu = 1280
        )
    }

    /**
     * Tests VPNGate nodes in parallel (default 20 workers) by actually establishing OpenVPN
     * through WARP and requesting Google's generate_204 endpoint inside each tunnel.
     * Passing nodes are sorted to the front by lowest Google 204 RTT.
     */
    suspend fun testNodesGoogle204(
        nodes: List<VpnGateNode>,
        concurrency: Int = 20,
        onProgress: (VpnGateTestProgress) -> Unit
    ): Result<VpnGateTestProgress> = withContext(Dispatchers.IO) {
        if (!NativeVpnCore.loaded) {
            return@withContext Result.failure(IllegalStateException("内置 VPN 内核未加载"))
        }
        if (nodes.isEmpty()) {
            return@withContext Result.failure(IllegalStateException("没有可测试的 VPNGate 节点"))
        }

        val snap = VpnRuntimeState.snapshot.value
        val isWarpConnected = snap.state == ConnectionState.CONNECTED &&
            snap.activeWarpEndpoint.isNotBlank()

        var useWarp = true
        var preferActive = false
        var reusedPrimary = false
        var wgCfg: WireGuardNativeConfig? = null

        if (isWarpConnected) {
            preferActive = true
            val ep = snap.activeWarpEndpoint
            val acc: WarpAccount? = if (snap.mode == ProxyMode.CHAIN_WARP_VPNGATE) {
                store.getWarpHelperAccount() ?: store.getWarpAccount()
            } else {
                warpRepo.getOrRegisterHelperAccount().getOrElse {
                    reusedPrimary = true
                    store.getWarpAccount()
                }
            }
            wgCfg = acc?.let { toNativeConfig(it, ep) }
        } else {
            val acc = store.getWarpAccount() ?: warpRepo.registerAccount().getOrNull()
            if (acc != null) {
                val ep = if (!store.isAutoLowestWarp()) {
                    store.getManualWarpNode()?.address
                } else {
                    null
                } ?: store.getWarpNodes().filter { it.hasRtt }.minWithOrNull(WARP_ENDPOINT_RANK)?.address
                    ?: store.getWarpNodes().firstOrNull()?.address
                    ?: "162.159.192.1:2408"
                wgCfg = toNativeConfig(acc, ep)
            } else {
                useWarp = false
            }
        }

        val targets = nodes.map { n ->
            VpnGateTestTarget(
                key = n.nodeKey,
                hostName = n.hostName,
                ip = n.ip,
                remotePort = n.remotePort,
                ovpnDecoded = n.ovpnDecoded
            )
        }

        val req = VpnGateTestRequest(
            useWarp = useWarp,
            preferActiveTunnel = preferActive,
            reusedPrimaryKey = reusedPrimary,
            warpConfig = wgCfg,
            nodes = targets,
            concurrency = concurrency,
            timeoutMs = 10000
        )

        var finalProg = VpnGateTestProgress()
        coroutineScope {
            val poller = launch {
                while (isActive) {
                    delay(350)
                    val p = NativeVpnCore.getVpnGateTestProgressParsed()
                    onProgress(p)
                }
            }
            try {
                finalProg = NativeVpnCore.testVpnGate204Parsed(req)
            } finally {
                poller.cancel()
            }
        }

        if (finalProg.error.isNotBlank() && finalProg.results.isNullOrEmpty()) {
            return@withContext Result.failure(IllegalStateException(finalProg.error))
        }

        val resultMap = finalProg.results.orEmpty().associateBy { it.key }
        val updatedCache = sortNodesWith204Priority(
            store.getCachedVpnGateNodes().map { n ->
                val r = resultMap[n.nodeKey]
                if (r != null) {
                    n.copy(google204Ms = r.rttMs, google204Tested = true)
                } else {
                    n
                }
            }
        )
        if (updatedCache.isNotEmpty()) {
            store.saveCachedVpnGateNodes(updatedCache)
        }
        onProgress(finalProg.copy(testing = false))
        Result.success(finalProg)
    }

    fun cancel204Test() {
        NativeVpnCore.cancelVpnGateTest()
    }

    companion object {
        fun sortNodesWith204Priority(nodes: List<VpnGateNode>): List<VpnGateNode> {
            return nodes.sortedWith(
                compareByDescending<VpnGateNode> { it.passedGoogle204 }
                    .thenBy { if (it.passedGoogle204) it.google204Ms else Long.MAX_VALUE }
                    .thenByDescending { !it.google204Tested } // untested above confirmed-failed
                    .thenBy { if (it.liveRttMs > 0) it.liveRttMs else Long.MAX_VALUE }
                    .thenByDescending { it.score }
            )
        }
    }
}
