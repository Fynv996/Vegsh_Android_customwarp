package com.vegsh.vpn.data

import com.google.gson.annotations.SerializedName

data class WarpAccount(
    val deviceId: String = "",
    val token: String = "",
    val privateKey: String = "",
    val publicKey: String = "",
    val peerPublicKey: String = DEFAULT_WARP_PEER_PUBKEY,
    val addressV4: String = "172.16.0.2",
    val addressV6: String = "",
    val clientId: String = "",
    val reserved: List<Int> = listOf(0, 0, 0),
    val registeredAt: Long = 0L
) {
    val isValid: Boolean
        get() = deviceId.isNotBlank() && privateKey.isNotBlank() && peerPublicKey.isNotBlank()

    companion object {
        const val DEFAULT_WARP_PEER_PUBKEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
    }
}

data class WarpEndpoint(
    val ip: String = "",
    val port: Int = 2408,
    val rttMs: Long = 9999L,
    val googleRttMs: Long = 0L,
    val colo: String = "",
    val region: String = "",
    /** true = 用户手动固定（自定义）的节点，扫描结果不会覆盖它 */
    val custom: Boolean = false,
    /** 自定义节点的备注名（Gson 反序列化旧数据时为 null） */
    val note: String? = null
) {
    val isIPv6: Boolean get() = ip.contains(":")
    val address: String get() = if (isIPv6) "[$ip]:$port" else "$ip:$port"
    val is8x: Boolean get() = ip.startsWith("8.")
    /** 备注的安全读取（旧数据没有该字段时 Gson 会写入 null） */
    val noteText: String get() = note.orEmpty()
    /** 延迟是否已被探测过 */
    val hasRtt: Boolean get() = rttMs in 1L..9998L
    val regionDisplay: String
        get() = when {
            region.isNotBlank() && colo.isNotBlank() && region != colo -> "$region · $colo"
            region.isNotBlank() -> region
            colo.isNotBlank() -> colo
            else -> ""
        }

    /**
     * 扫描节点的排序键：Google 延迟 + 握手延迟 的合计值。
     *
     * 为什么不再「二选一」：
     * 只看 Google 延迟会忽略握手质量，只看握手延迟又跟实际上网速度脱节。
     * 两者相加能同时反映「能不能通」和「通得快不快」——握手慢的节点，
     * 即使一次 204 探测侥幸很快，实际传输也容易抖动。
     *
     * 单边缺失的处理：缺的那一项不计入（不按 0 处理，避免凭一项占便宜），
     * 但至少要有一项有效；两项都没测出来的节点排到最后。
     */
    val sortKeyMs: Long
        get() {
            val hasGoogle = googleRttMs > 0L
            val hasRtt = rttMs in 1L..9998L
            if (!hasGoogle && !hasRtt) return Long.MAX_VALUE
            var sum = 0L
            if (hasGoogle) sum += googleRttMs
            if (hasRtt) sum += rttMs
            return sum
        }

    /** 排序时优先把两项都测出来的节点排在前面，再按合计延迟升序。 */
    val sortCompleteness: Int
        get() {
            val hasGoogle = googleRttMs > 0L
            val hasRtt = rttMs in 1L..9998L
            return when {
                hasGoogle && hasRtt -> 0
                hasGoogle || hasRtt -> 1
                else -> 2
            }
        }

    /**
     * 旧版排序键（Google 延迟优先，没有 Google 延迟时退回握手延迟）。
     *
     * 只给「固定节点」用：用户明确要求固定节点的行为保持原样，
     * 所以固定节点的探测顺序仍然沿用这套二选一的判断，不跟着扫描节点一起改。
     */
    val sortKeyMsForPinned: Long
        get() = if (googleRttMs > 0L) googleRttMs
        else if (rttMs in 1L..9998L) rttMs
        else Long.MAX_VALUE
}

/**
 * 全局统一的节点优劣比较器：先看探测完整性，再看「Google 延迟 + 握手延迟」合计值，
 * 最后按 IP 字典序兜底，保证两次排序结果稳定一致。
 *
 * 所有「挑一个最优节点」的地方都应该用这个比较器，
 * 避免扫描列表用合计值、而自动选优还在用单项延迟，导致「列表第一名」和「自动连上的节点」不是同一个。
 */
val WARP_ENDPOINT_RANK: Comparator<WarpEndpoint> =
    compareBy<WarpEndpoint> { it.sortCompleteness }
        .thenBy { it.sortKeyMs }
        .thenBy { it.ip }

data class WarpScanRequest(
    val privateKey: String,
    val peerPublicKey: String,
    val addressV4: String = "172.16.0.2",
    val reserved: List<Int>,
    val cidrs: List<String> = emptyList(),
    val scope: String = "all",
    val ports: List<Int> = emptyList(),
    val fastPorts: Boolean = true,
    val probeColo: Boolean = true,
    val verifyGoogle: Boolean = true,
    val verifyConcurrency: Int = 12,
    val verifyTimeoutMs: Int = 3800,
    val concurrency: Int = 32,
    val timeoutMs: Int = 1150,
    val maxIps: Int = 0
)

data class WarpScanProgress(
    val scanning: Boolean = false,
    val scanned: Long = 0L,
    val total: Long = 0L,
    val found: Long = 0L,
    val handshakeFound: Long = 0L,
    val googleFailed: Long = 0L,
    val phase: String = "",
    val nodes: List<WarpEndpoint>? = emptyList()
)

data class WireGuardNativeConfig(
    val privateKey: String,
    val peerPublicKey: String,
    val endpoint: String,
    val addressV4: String,
    val addressV6: String,
    val reserved: List<Int>,
    val mtu: Int = 1280,
    val awgEnabled: Boolean = false,
    val awgJc: Int = 4,
    val awgJmin: Int = 40,
    val awgJmax: Int = 120,
    val awgI1: String = ""
)

data class EngineStats(
    val running: Boolean = false,
    val connecting: Boolean = false,
    val mode: String = "idle",
    val phase: String = "",
    val endpoint: String = "",
    val exitNode: String = "",
    @SerializedName("assignedIp")
    val assignedIp: String = "",
    val rxBytes: Long = 0L,
    val txBytes: Long = 0L,
    val lastError: String = ""
)

data class VpnGateNode(
    val hostName: String = "",
    val ip: String = "",
    val score: Long = 0L,
    val ping: Int = -1,
    val speedBps: Long = 0L,
    val countryLong: String = "",
    val countryShort: String = "",
    val sessions: Int = 0,
    val uptimeSec: Long = 0L,
    val operator: String = "",
    val ovpnBase64: String = "",
    val ovpnDecoded: String = "",
    val remoteHost: String = "",
    val remotePort: Int = 0,
    val protocol: String = "TCP",
    val rdns: String = "",
    val ispLabel: String = "",
    val isJapanResidential: Boolean = false,
    val isResidential: Boolean = false,
    val liveRttMs: Long = -1L,
    val google204Ms: Long = -1L,
    val google204Tested: Boolean = false
) {
    val speedMbps: Double get() = speedBps / 1_000_000.0
    val displayEndpoint: String get() = "${remoteHost.ifBlank { ip }}:$remotePort"
    val nodeKey: String get() = "$ip:$remotePort"
    val passedGoogle204: Boolean get() = google204Ms > 0L
    val isHomeBroadband: Boolean
        get() = isResidential || isJapanResidential ||
            ispLabel.contains("家宽") || ispLabel.contains("家庭宽带") ||
            ispLabel.contains("光宽带") || ispLabel.contains("住宅宽带")
}

data class ActivePingResponse(
    val ok: Boolean = false,
    val rttMs: Long = -1L,
    val error: String = ""
)

data class ChainVpnGateCandidate(
    val hostName: String = "",
    val ip: String = "",
    val remoteHost: String = "",
    val remotePort: Int = 0,
    val ispLabel: String = "",
    val countryLong: String = "",
    val ovpnDecoded: String = ""
)

data class ChainConnectRequest(
    val warpConfig: WireGuardNativeConfig,
    val useMasque: Boolean = false,
    val masqueConfig: MasqueNativeConfig? = null,
    val candidates: List<ChainVpnGateCandidate>,
    val pingTimeoutMs: Int = 5000
)

data class ChainConnectResponse(
    val ok: Boolean = false,
    val assignedIp: String = "",
    val selectedIndex: Int = -1,
    val selectedIp: String = "",
    val selectedPort: Int = 0,
    val selectedLabel: String = "",
    val google204Ms: Long = -1L,
    val triedCount: Int = 0,
    val error: String = ""
)

data class VpnGateTestTarget(
    val key: String = "",
    val hostName: String = "",
    val ip: String = "",
    val remotePort: Int = 0,
    val ovpnDecoded: String = ""
)

data class VpnGateTestRequest(
    val useWarp: Boolean = true,
    val preferActiveTunnel: Boolean = true,
    val reusedPrimaryKey: Boolean = false,
    val warpConfig: WireGuardNativeConfig? = null,
    val nodes: List<VpnGateTestTarget> = emptyList(),
    val concurrency: Int = 20,
    val timeoutMs: Int = 10000
)

data class VpnGate204Result(
    val key: String = "",
    val rttMs: Long = -1L,
    val error: String = ""
)

data class VpnGateTestProgress(
    val testing: Boolean = false,
    val tested: Int = 0,
    val total: Int = 0,
    val passed: Int = 0,
    val phase: String = "",
    val routeDesc: String = "",
    val error: String = "",
    val results: List<VpnGate204Result>? = emptyList()
)

data class VpnGateFetchRequest(
    val useWarp: Boolean = true,
    val preferActiveTunnel: Boolean = true,
    val reusedPrimaryKey: Boolean = false,
    val warpConfig: WireGuardNativeConfig? = null,
    val probeJpNodes: Boolean = true,
    val timeoutSec: Int = 45
)

data class VpnGateFetchResponse(
    val nodes: List<VpnGateNode>? = emptyList(),
    val viaWarp: Boolean = false,
    val warpEndpoint: String = "",
    val routeDesc: String = "",
    val error: String = ""
)

data class VpnGateFetchResult(
    val nodes: List<VpnGateNode>,
    val viaWarp: Boolean,
    val warpEndpoint: String,
    val routeDesc: String
)

data class ProtonGuestAccount(
    val uid: String = "",
    val userId: String = "",
    val accessToken: String = "",
    val refreshToken: String = "",
    val ed25519SeedBase64: String = "",
    val wgPrivateKeyBase64: String = "",
    val certSerial: String = "",
    val certExpireAt: Long = 0L,
    val certRefreshAt: Long = 0L,
    val registeredAt: Long = 0L
) {
    val isValid: Boolean
        get() = uid.isNotBlank() && accessToken.isNotBlank() && wgPrivateKeyBase64.isNotBlank()
}

data class ProtonServerNode(
    val name: String = "",
    val exitCountry: String = "",
    val city: String = "",
    val load: Int = 0,
    val score: Double = 0.0,
    val entryIp: String = "",
    val exitIp: String = "",
    val domain: String = "",
    val x25519PublicKey: String = "",
    val port: Int = 51820
) {
    val nodeKey: String get() = "$name|$entryIp"
    val displayEndpoint: String get() = "$entryIp:${if (port > 0) port else 51820}"
}

data class ProtonHumanVerificationChallenge(
    val token: String = "",
    val methods: List<String> = emptyList(),
    val webUrl: String = "",
    val pendingUid: String = "",
    val pendingToken: String = "",
    val errorMessage: String = ""
)

data class ProtonGuestRequest(
    val useWarp: Boolean = true,
    val preferActiveTunnel: Boolean = true,
    val reusedPrimaryKey: Boolean = false,
    val warpConfig: WireGuardNativeConfig? = null,
    val account: ProtonGuestAccount? = null,
    val forceNewAccount: Boolean = false,
    val forceRefreshCert: Boolean = false,
    val timeoutSec: Int = 45,
    val humanVerificationToken: String = "",
    val humanVerificationType: String = "",
    val pendingSessionUid: String = "",
    val pendingSessionToken: String = ""
)

data class ProtonGuestResponse(
    val ok: Boolean = false,
    val account: ProtonGuestAccount? = null,
    val servers: List<ProtonServerNode>? = emptyList(),
    val routeDesc: String = "",
    val error: String = "",
    val humanVerification: ProtonHumanVerificationChallenge? = null
)

data class WarpWebProxyRequest(
    val useWarp: Boolean = true,
    val reusedPrimaryKey: Boolean = false,
    val warpConfig: WireGuardNativeConfig? = null
)

data class WarpWebProxyResponse(
    val ok: Boolean = false,
    val port: Int = 0,
    val routeDesc: String = "",
    val error: String = ""
)

data class WarpGoogleProbeRequest(
    val warpConfig: WireGuardNativeConfig,
    val timeoutMs: Int = 5000
)

data class WarpGoogleProbeResponse(
    val ok: Boolean = false,
    val rttMs: Long = -1L,
    val error: String = ""
)

/**
 * 只测「节点 <-> 本机」这一跳的 WireGuard 握手延迟。
 * 不建立隧道、不发业务流量，已连接状态下也可安全使用。
 */
data class WarpHandshakeProbeRequest(
    val privateKey: String,
    val peerPublicKey: String,
    /** 裸 IP（IPv6 不要带方括号） */
    val endpoint: String,
    val port: Int = 2408,
    val reserved: List<Int> = emptyList(),
    val timeoutMs: Int = 3000,
    val attempts: Int = 3
)

data class WarpHandshakeProbeResponse(
    val ok: Boolean = false,
    val rttMs: Long = -1L,
    val bestRttMs: Long = -1L,
    val samples: Int = 0,
    val error: String = ""
)

data class ChainProtonRequest(
    val warpConfig: WireGuardNativeConfig,
    val useMasque: Boolean = false,
    val masqueConfig: MasqueNativeConfig? = null,
    val account: ProtonGuestAccount,
    val candidates: List<ProtonServerNode>,
    val pingTimeoutMs: Int = 7000
)

data class ChainProtonResponse(
    val ok: Boolean = false,
    val assignedIp: String = "",
    val selectedIndex: Int = -1,
    val selectedServer: ProtonServerNode? = null,
    val google204Ms: Long = -1L,
    val triedCount: Int = 0,
    val updatedAccount: ProtonGuestAccount? = null,
    val updatedServers: List<ProtonServerNode>? = emptyList(),
    val error: String = ""
)

data class AttachProtonRequest(
    val wgPrivateKeyBase64: String,
    val peerPublicKey: String,
    val entryIp: String,
    val port: Int = 51820,
    val mtu: Int = 1280
)

enum class WarpTransportProtocol(val label: String) {
    WIREGUARD("WireGuard"),
    AWG("AWG"),
    MASQUE("MASQUE")
}

data class MasqueAccount(
    val deviceId: String = "",
    val token: String = "",
    val privateKey: String = "",
    val endpointPublicKey: String = "",
    val endpointV4: String = "162.159.198.1",
    val ports: List<Int> = listOf(443, 8443, 4443, 500, 4500),
    val addressV4: String = "172.16.0.2",
    val addressV6: String = "",
    val registeredAt: Long = 0L
) {
    val isValid: Boolean
        get() = privateKey.isNotBlank() && endpointPublicKey.isNotBlank()

    val primaryEndpoint: String
        get() {
            val host = endpointV4.ifBlank { "162.159.198.1" }
            val port = ports.firstOrNull { it > 0 } ?: 443
            return "$host:$port"
        }
}

data class MasqueRegisterResponse(
    val ok: Boolean = false,
    val deviceId: String = "",
    val token: String = "",
    val privateKey: String = "",
    val endpointPublicKey: String = "",
    val endpointV4: String = "162.159.198.1",
    val ports: List<Int>? = emptyList(),
    val addressV4: String = "172.16.0.2",
    val addressV6: String = "",
    val error: String = ""
)

data class MasqueNativeConfig(
    val privateKey: String,
    val endpointPublicKey: String,
    val endpoint: String,
    val addressV4: String = "172.16.0.2",
    val addressV6: String = "",
    val sni: String = "consumer-masque.cloudflareclient.com",
    val mtu: Int = 1240,
    val useHttp2: Boolean = false
)

data class MasqueProbeRequest(
    val masqueConfig: MasqueNativeConfig,
    val timeoutMs: Int = 8000
)

data class MasqueProbeResponse(
    val ok: Boolean = false,
    val rttMs: Long = -1L,
    val transport: String = "",
    val error: String = ""
)

enum class ProxyMode(val label: String, val protocolDesc: String) {
    WARP_DIRECT("WARP 直连 (默认)", "WireGuard"),
    CHAIN_WARP_VPNGATE("链式代理 (WARP → VPNGate)", "WireGuard → OpenVPN"),
    CHAIN_WARP_PROTON("链式代理 (WARP → Proton VPN)", "WireGuard → WireGuard"),
    VPNGATE_DIRECT("仅 VPNGate 节点", "OpenVPN")
}

enum class PerAppMode(val title: String, val subtitle: String) {
    BYPASS_CHECKED(
        "仅勾选应用直连，其余应用（含系统应用）走VPN",
        "未勾选的所有用户应用与系统应用均经过 VPN 隧道，勾选的应用直接连接网络"
    ),
    PROXY_CHECKED(
        "仅勾选应用走VPN，其余应用直连",
        "只有下方勾选的应用会走 VPN，其余所有应用直连"
    ),
    GLOBAL_ALL(
        "全局代理（所有应用含系统应用走VPN）",
        "设备上全部应用与系统服务均通过 VPN 代理"
    ),
    SMART_SPLIT(
        "智能分流（国内直连本机IP，国外走节点）",
        "所有应用统一生效：访问中国大陆 IP 时直接走本机网络（真实 IP），访问国外 IP 时才进入 VPN 隧道走节点。内网、局域网、组播地址始终直连"
    );
}

data class AppEntry(
    val packageName: String,
    val label: String,
    val isSystemApp: Boolean,
    val isChecked: Boolean
)

data class OpenSourceItem(
    val name: String,
    val role: String,
    val license: String,
    val url: String
)
