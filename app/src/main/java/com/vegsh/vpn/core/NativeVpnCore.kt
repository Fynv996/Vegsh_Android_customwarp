package com.vegsh.vpn.core

import com.google.gson.Gson
import com.vegsh.vpn.data.ActivePingResponse
import com.vegsh.vpn.data.AttachProtonRequest
import com.vegsh.vpn.data.ChainConnectRequest
import com.vegsh.vpn.data.ChainConnectResponse
import com.vegsh.vpn.data.ChainProtonRequest
import com.vegsh.vpn.data.ChainProtonResponse
import com.vegsh.vpn.data.EngineStats
import com.vegsh.vpn.data.MasqueNativeConfig
import com.vegsh.vpn.data.MasqueProbeRequest
import com.vegsh.vpn.data.MasqueProbeResponse
import com.vegsh.vpn.data.MasqueRegisterResponse
import com.vegsh.vpn.data.ProtonGuestRequest
import com.vegsh.vpn.data.ProtonGuestResponse
import com.vegsh.vpn.data.VpnGateFetchRequest
import com.vegsh.vpn.data.VpnGateFetchResponse
import com.vegsh.vpn.data.VpnGateTestProgress
import com.vegsh.vpn.data.VpnGateTestRequest
import com.vegsh.vpn.data.WarpEndpoint
import com.vegsh.vpn.data.WARP_ENDPOINT_RANK
import com.vegsh.vpn.data.WarpGoogleProbeRequest
import com.vegsh.vpn.data.WarpGoogleProbeResponse
import com.vegsh.vpn.data.WarpHandshakeProbeRequest
import com.vegsh.vpn.data.WarpHandshakeProbeResponse
import com.vegsh.vpn.data.WarpScanProgress
import com.vegsh.vpn.data.WarpScanRequest
import com.vegsh.vpn.data.WarpWebProxyRequest
import com.vegsh.vpn.data.WarpWebProxyResponse
import com.vegsh.vpn.data.WireGuardNativeConfig

object NativeVpnCore {
    private val gson = Gson()

    @Volatile
    var loaded: Boolean = false
        private set

    init {
        try {
            System.loadLibrary("vegshcore")
            loaded = true
        } catch (t: Throwable) {
            loaded = false
        }
    }

    external fun generateKeyPair(): String
    external fun scanWarpEndpoints(requestJson: String): String
    external fun getScanProgress(): String
    external fun cancelWarpScan()
    external fun startWireGuard(tunFd: Int, wgConfigJson: String): String
    external fun prepareChainWarpVpnGate(wgConfigJson: String, ovpnConfig: String): String
    external fun prepareDirectVpnGate(ovpnConfig: String): String
    external fun attachTunToOpenVPN(tunFd: Int): String
    external fun stopVpn(): String
    external fun getStats(): String
    external fun fetchVpnGateNodes(requestJson: String): String
    external fun prepareChainWarpVpnGateAuto(requestJson: String): String
    external fun testVpnGate204(requestJson: String): String
    external fun getVpnGateTestProgress(): String
    external fun cancelVpnGateTest()
    external fun registerOrRefreshProtonGuest(requestJson: String): String
    external fun prepareChainWarpProton(requestJson: String): String
    external fun attachTunToProton(tunFd: Int, requestJson: String): String
    external fun startWarpWebProxy(requestJson: String): String
    external fun stopWarpWebProxy()
    external fun probeWarpGoogle204(requestJson: String): String
    external fun probeWarpHandshake(requestJson: String): String
    external fun registerMasqueAccount(): String
    external fun probeMasqueGoogle204(requestJson: String): String
    external fun startMasque(tunFd: Int, cfgJson: String): String
    external fun startLanProxy(port: Int): String
    external fun stopLanProxy()
    external fun pingActiveGoogle204(timeoutMs: Int): String
    external fun setDnsIntercept(
        cnServersCsv: String,
        foreignServersCsv: String,
        cnSuffixesCsv: String,
        exitIP: String
    ): String
    external fun getDnsInterceptStats(): String
    external fun takeDnsLogs(): String

    data class KeyPairResult(
        val privateKey: String = "",
        val publicKey: String = ""
    )

    fun generateKeyPairParsed(): KeyPairResult {
        val raw = generateKeyPair()
        return gson.fromJson(raw, KeyPairResult::class.java)
    }

    fun scanWarpEndpointsParsed(request: WarpScanRequest): WarpScanProgress {
        val raw = scanWarpEndpoints(gson.toJson(request))
        return parseScanProgress(raw)
    }

    fun getScanProgressParsed(): WarpScanProgress {
        return parseScanProgress(getScanProgress())
    }

    private fun parseScanProgress(raw: String): WarpScanProgress {
        return try {
            val parsed = gson.fromJson(raw, WarpScanProgress::class.java)
            val dedup = (parsed.nodes ?: emptyList())
                .distinctBy { it.ip }
                // 扫描节点排序：Google 延迟 + 握手延迟 的合计值升序（详见 WARP_ENDPOINT_RANK）。
                .sortedWith(WARP_ENDPOINT_RANK)
            parsed.copy(nodes = dedup, found = dedup.size.toLong())
        } catch (_: Throwable) {
            WarpScanProgress()
        }
    }

    fun startWireGuardConfig(tunFd: Int, cfg: WireGuardNativeConfig): Result<Unit> {
        val res = startWireGuard(tunFd, gson.toJson(cfg))
        return if (res.isEmpty()) Result.success(Unit)
        else Result.failure(IllegalStateException(res.removePrefix("ERROR:")))
    }

    fun prepareChainWarpVpnGateConfig(
        wgCfg: WireGuardNativeConfig,
        ovpnConfig: String
    ): Result<String> {
        val res = prepareChainWarpVpnGate(gson.toJson(wgCfg), ovpnConfig)
        return if (res.startsWith("OK:")) Result.success(res.removePrefix("OK:"))
        else Result.failure(IllegalStateException(res.removePrefix("ERROR:")))
    }

    fun prepareDirectVpnGateConfig(ovpnConfig: String): Result<String> {
        val res = prepareDirectVpnGate(ovpnConfig)
        return if (res.startsWith("OK:")) Result.success(res.removePrefix("OK:"))
        else Result.failure(IllegalStateException(res.removePrefix("ERROR:")))
    }

    fun attachTunToOpenVpnResult(tunFd: Int): Result<Unit> {
        val res = attachTunToOpenVPN(tunFd)
        return if (res.isEmpty()) Result.success(Unit)
        else Result.failure(IllegalStateException(res.removePrefix("ERROR:")))
    }

    fun getStatsParsed(): EngineStats {
        return try {
            gson.fromJson(getStats(), EngineStats::class.java) ?: EngineStats()
        } catch (_: Throwable) {
            EngineStats()
        }
    }

    fun fetchVpnGateNodesParsed(req: VpnGateFetchRequest): VpnGateFetchResponse {
        if (!loaded) {
            return VpnGateFetchResponse(error = "内置 VPN 内核未加载")
        }
        return try {
            val raw = fetchVpnGateNodes(gson.toJson(req))
            gson.fromJson(raw, VpnGateFetchResponse::class.java)
                ?: VpnGateFetchResponse(error = "内核返回空响应")
        } catch (t: Throwable) {
            VpnGateFetchResponse(error = t.message ?: "内核拉取异常")
        }
    }

    fun prepareChainWarpVpnGateAutoParsed(req: ChainConnectRequest): ChainConnectResponse {
        if (!loaded) {
            return ChainConnectResponse(error = "内置 VPN 内核未加载")
        }
        return try {
            val raw = prepareChainWarpVpnGateAuto(gson.toJson(req))
            gson.fromJson(raw, ChainConnectResponse::class.java)
                ?: ChainConnectResponse(error = "内核返回空响应")
        } catch (t: Throwable) {
            ChainConnectResponse(error = t.message ?: "链式连接异常")
        }
    }

    fun testVpnGate204Parsed(req: VpnGateTestRequest): VpnGateTestProgress {
        if (!loaded) {
            return VpnGateTestProgress(error = "内置 VPN 内核未加载")
        }
        return try {
            val raw = testVpnGate204(gson.toJson(req))
            gson.fromJson(raw, VpnGateTestProgress::class.java)
                ?: VpnGateTestProgress(error = "内核返回空响应")
        } catch (t: Throwable) {
            VpnGateTestProgress(error = t.message ?: "延迟测试异常")
        }
    }

    fun getVpnGateTestProgressParsed(): VpnGateTestProgress {
        if (!loaded) return VpnGateTestProgress()
        return try {
            gson.fromJson(getVpnGateTestProgress(), VpnGateTestProgress::class.java)
                ?: VpnGateTestProgress()
        } catch (_: Throwable) {
            VpnGateTestProgress()
        }
    }

    fun registerOrRefreshProtonGuestParsed(req: ProtonGuestRequest): ProtonGuestResponse {
        if (!loaded) {
            return ProtonGuestResponse(error = "内置 VPN 内核未加载")
        }
        return try {
            val raw = registerOrRefreshProtonGuest(gson.toJson(req))
            gson.fromJson(raw, ProtonGuestResponse::class.java)
                ?: ProtonGuestResponse(error = "内核返回空响应")
        } catch (t: Throwable) {
            ProtonGuestResponse(error = t.message ?: "Proton 游客注册异常")
        }
    }

    fun prepareChainWarpProtonParsed(req: ChainProtonRequest): ChainProtonResponse {
        if (!loaded) {
            return ChainProtonResponse(error = "内置 VPN 内核未加载")
        }
        return try {
            val raw = prepareChainWarpProton(gson.toJson(req))
            gson.fromJson(raw, ChainProtonResponse::class.java)
                ?: ChainProtonResponse(error = "内核返回空响应")
        } catch (t: Throwable) {
            ChainProtonResponse(error = t.message ?: "Proton 链式连接异常")
        }
    }

    fun attachTunToProtonResult(tunFd: Int, req: AttachProtonRequest): Result<Unit> {
        if (!loaded) {
            return Result.failure(IllegalStateException("内置 VPN 内核未加载"))
        }
        val res = attachTunToProton(tunFd, gson.toJson(req))
        return if (res.isEmpty()) Result.success(Unit)
        else Result.failure(IllegalStateException(res.removePrefix("ERROR:")))
    }

    fun startWarpWebProxyParsed(req: WarpWebProxyRequest): WarpWebProxyResponse {
        if (!loaded) {
            return WarpWebProxyResponse(ok = false, error = "内置 VPN 内核未加载")
        }
        return try {
            val raw = startWarpWebProxy(gson.toJson(req))
            gson.fromJson(raw, WarpWebProxyResponse::class.java)
                ?: WarpWebProxyResponse(ok = false, error = "代理内核返回空响应")
        } catch (t: Throwable) {
            WarpWebProxyResponse(ok = false, error = t.message ?: "启动 WARP 网页代理异常")
        }
    }

    fun stopWarpWebProxySafe() {
        if (!loaded) return
        try {
            stopWarpWebProxy()
        } catch (_: Throwable) {
        }
    }

    fun probeWarpGoogle204Parsed(req: WarpGoogleProbeRequest): WarpGoogleProbeResponse {
        if (!loaded) {
            return WarpGoogleProbeResponse(ok = false, rttMs = -1L, error = "内置 VPN 内核未加载")
        }
        return try {
            val raw = probeWarpGoogle204(gson.toJson(req))
            gson.fromJson(raw, WarpGoogleProbeResponse::class.java)
                ?: WarpGoogleProbeResponse(ok = false, rttMs = -1L, error = "内核返回空响应")
        } catch (t: Throwable) {
            WarpGoogleProbeResponse(ok = false, rttMs = -1L, error = t.message ?: "Google 连通性检测异常")
        }
    }

    /** 只测节点与手机之间的 WireGuard 握手延迟（不建隧道，不依赖隧道连通性）。 */
    fun probeWarpHandshakeParsed(req: WarpHandshakeProbeRequest): WarpHandshakeProbeResponse {
        if (!loaded) {
            return WarpHandshakeProbeResponse(ok = false, rttMs = -1L, error = "内置 VPN 内核未加载")
        }
        return try {
            val raw = probeWarpHandshake(gson.toJson(req))
            gson.fromJson(raw, WarpHandshakeProbeResponse::class.java)
                ?: WarpHandshakeProbeResponse(ok = false, rttMs = -1L, error = "内核返回空响应")
        } catch (t: Throwable) {
            WarpHandshakeProbeResponse(ok = false, rttMs = -1L, error = t.message ?: "握手延迟检测异常")
        }
    }

    fun registerMasqueAccountParsed(): MasqueRegisterResponse {
        if (!loaded) {
            return MasqueRegisterResponse(ok = false, error = "内置 VPN 内核未加载")
        }
        return try {
            val raw = registerMasqueAccount()
            gson.fromJson(raw, MasqueRegisterResponse::class.java)
                ?: MasqueRegisterResponse(ok = false, error = "内核返回空响应")
        } catch (t: Throwable) {
            MasqueRegisterResponse(ok = false, error = t.message ?: "MASQUE 账号注册异常")
        }
    }

    fun probeMasqueGoogle204Parsed(req: MasqueProbeRequest): MasqueProbeResponse {
        if (!loaded) {
            return MasqueProbeResponse(ok = false, rttMs = -1L, error = "内置 VPN 内核未加载")
        }
        return try {
            val raw = probeMasqueGoogle204(gson.toJson(req))
            gson.fromJson(raw, MasqueProbeResponse::class.java)
                ?: MasqueProbeResponse(ok = false, rttMs = -1L, error = "内核返回空响应")
        } catch (t: Throwable) {
            MasqueProbeResponse(ok = false, rttMs = -1L, error = t.message ?: "MASQUE Google 连通性检测异常")
        }
    }

    fun startMasqueConfig(tunFd: Int, cfg: MasqueNativeConfig): Result<String> {
        if (!loaded) {
            return Result.failure(IllegalStateException("内置 VPN 内核未加载"))
        }
        val res = startMasque(tunFd, gson.toJson(cfg))
        return when {
            res.startsWith("OK:") -> Result.success(res.removePrefix("OK:"))
            res.isEmpty() -> Result.success("H3/QUIC")
            else -> Result.failure(IllegalStateException(res.removePrefix("ERROR:")))
        }
    }

    fun startLanProxySafe(port: Int): Result<Int> {
        if (!loaded) {
            return Result.failure(IllegalStateException("内置 VPN 内核未加载"))
        }
        return try {
            val res = startLanProxy(port)
            if (res.startsWith("OK:")) {
                Result.success(res.removePrefix("OK:").toIntOrNull() ?: port)
            } else {
                Result.failure(IllegalStateException(res.removePrefix("ERROR:")))
            }
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    fun stopLanProxySafe() {
        if (!loaded) return
        runCatching { stopLanProxy() }
    }

    fun pingActiveGoogle204Parsed(timeoutMs: Int = 4500): ActivePingResponse {
        if (!loaded) {
            return ActivePingResponse(ok = false, rttMs = -1L, error = "内置 VPN 内核未加载")
        }
        return try {
            val raw = pingActiveGoogle204(timeoutMs)
            gson.fromJson(raw, ActivePingResponse::class.java)
                ?: ActivePingResponse(ok = false, rttMs = -1L, error = "内核返回空响应")
        } catch (t: Throwable) {
            ActivePingResponse(ok = false, rttMs = -1L, error = t.message ?: "检测异常")
        }
    }

    /**
     * 启用 tun 内 DNS 拦截（内核侧真分流）。
     *
     * 与上一版（DnsSplitProxy 抢 53 端口）的根本区别：不再绑定任何端口。
     * 内核在 tun 上行咽喉（WrapTunWithMux / masque / OpenVPN）就地截获
     * 「UDP 目的端口 53」的包，按域名决定用国内 DNS 直连解析还是经隧道解析，
     * 然后把应答包写回 tun。系统只需要被下发一个虚拟 DNS 地址即可。
     *
     * @param cnServers 国内 DNS 上游（直连，不经隧道）
     * @param foreignServers 国外 DNS 上游（经隧道解析，避免污染）
     * @param cnSuffixes 国内域名后缀表，命中则走国内 DNS
     * @param exitIP 直连出口源地址，仅诊断用途
     * @return 成功时返回空串；失败返回错误描述
     */
    fun setDnsInterceptConfig(
        cnServers: List<String>,
        foreignServers: List<String>,
        cnSuffixes: Collection<String>,
        exitIP: String = ""
    ): Result<Unit> {
        if (!loaded) {
            return Result.failure(IllegalStateException("内置 VPN 内核未加载"))
        }
        return try {
            val res = setDnsIntercept(
                cnServers.joinToString(","),
                foreignServers.joinToString(","),
                cnSuffixes.joinToString(","),
                exitIP
            )
            if (res.isEmpty() || res.startsWith("OK")) Result.success(Unit)
            else Result.failure(IllegalStateException(res.removePrefix("ERROR:")))
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    /** 读取内核 DNS 拦截统计（单行文本），用于诊断文件。 */
    fun getDnsInterceptStatsSafe(): String {
        if (!loaded) return "内核未加载"
        return try {
            getDnsInterceptStats()
        } catch (t: Throwable) {
            "读取失败：${t.message}"
        }
    }

    /**
     * 拉取内核累积的 DNS 明细日志（v1.5.5）。
     *
     * 语义与 [getDnsInterceptStatsSafe] 不同：**取走后内核缓冲会被清空**，
     * 因此调用方负责把内容及时落盘，重复调用不会拿到重复内容。
     *
     * 为什么不用回调推：Go goroutine 回调 Java 需要 AttachCurrentThread，
     * 一旦 JNI 状态不对就是整进程崩溃，在 VPN 服务里表现为「一开分流就闪退」。
     * 走「Kotlin 线程主动拉」没有这个风险。
     *
     * @return 每条明细一行；无内容或内核未加载时返回空串。
     */
    fun takeDnsLogsSafe(): String {
        if (!loaded) return ""
        return try {
            takeDnsLogs()
        } catch (t: Throwable) {
            ""
        }
    }
}
