package com.vegsh.vpn.data

import com.vegsh.vpn.core.NativeVpnCore
import com.vegsh.vpn.vpn.ConnectionState
import com.vegsh.vpn.vpn.VpnRuntimeState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class ProtonHumanVerificationException(
    val challenge: ProtonHumanVerificationChallenge,
    val routeDesc: String,
    val warpConfigUsed: WireGuardNativeConfig?,
    val reusedPrimaryKey: Boolean
) : IllegalStateException(
    challenge.errorMessage.ifBlank { "Proton 要求完成人机验证 (Code 9001)" }
)

class ProtonRepository(private val store: PrefsStore) {

    private val warpRepo = WarpRepository(store)

    suspend fun registerGuestAccount(
        forceNew: Boolean = true,
        hvToken: String = "",
        hvType: String = "",
        pendingUid: String = "",
        pendingToken: String = "",
        preferredWarpConfig: WireGuardNativeConfig? = null,
        preferredReusedPrimaryKey: Boolean = false
    ): Result<ProtonGuestResponse> =
        withContext(Dispatchers.IO) {
            runCatching {
                executeNativeRequest(
                    forceNewAccount = forceNew,
                    forceRefreshCert = forceNew,
                    hvToken = hvToken,
                    hvType = hvType,
                    pendingUid = pendingUid,
                    pendingToken = pendingToken,
                    preferredWarpConfig = preferredWarpConfig,
                    preferredReusedPrimaryKey = preferredReusedPrimaryKey
                )
            }
        }

    suspend fun refreshServersAndCert(
        forceRefreshCert: Boolean = false,
        hvToken: String = "",
        hvType: String = "",
        pendingUid: String = "",
        pendingToken: String = "",
        preferredWarpConfig: WireGuardNativeConfig? = null,
        preferredReusedPrimaryKey: Boolean = false
    ): Result<ProtonGuestResponse> =
        withContext(Dispatchers.IO) {
            runCatching {
                executeNativeRequest(
                    forceNewAccount = false,
                    forceRefreshCert = forceRefreshCert,
                    hvToken = hvToken,
                    hvType = hvType,
                    pendingUid = pendingUid,
                    pendingToken = pendingToken,
                    preferredWarpConfig = preferredWarpConfig,
                    preferredReusedPrimaryKey = preferredReusedPrimaryKey
                )
            }
        }

    private suspend fun executeNativeRequest(
        forceNewAccount: Boolean,
        forceRefreshCert: Boolean,
        hvToken: String,
        hvType: String,
        pendingUid: String,
        pendingToken: String,
        preferredWarpConfig: WireGuardNativeConfig?,
        preferredReusedPrimaryKey: Boolean
    ): ProtonGuestResponse {
        val snap = VpnRuntimeState.snapshot.value
        val isWarpConnected = snap.state == ConnectionState.CONNECTED &&
            snap.activeWarpEndpoint.isNotBlank()

        val existingAccount = if (forceNewAccount) null else store.getProtonAccount()

        // Fast path: when retrying right after Human Verification, reuse the exact WARP config that received the challenge
        if (preferredWarpConfig != null) {
            val req = ProtonGuestRequest(
                useWarp = true,
                preferActiveTunnel = isWarpConnected,
                reusedPrimaryKey = preferredReusedPrimaryKey,
                warpConfig = preferredWarpConfig,
                account = existingAccount,
                forceNewAccount = forceNewAccount,
                forceRefreshCert = forceRefreshCert,
                timeoutSec = 45,
                humanVerificationToken = hvToken,
                humanVerificationType = hvType,
                pendingSessionUid = pendingUid,
                pendingSessionToken = pendingToken
            )
            val resp = NativeVpnCore.registerOrRefreshProtonGuestParsed(req)
            resp.humanVerification?.takeIf { it.token.isNotBlank() }?.let { ch ->
                throw ProtonHumanVerificationException(
                    challenge = ch,
                    routeDesc = resp.routeDesc,
                    warpConfigUsed = preferredWarpConfig,
                    reusedPrimaryKey = preferredReusedPrimaryKey
                )
            }
            if (resp.ok && resp.account != null) {
                return persistAndReturn(resp)
            }
            val routeHint = resp.routeDesc.takeIf { it.isNotBlank() }?.let { " [$it]" }.orEmpty()
            throw IllegalStateException("${resp.error.ifBlank { "Proton VPN 游客注册失败" }}$routeHint")
        }

        if (isWarpConnected) {
            val activeEndpoint = snap.activeWarpEndpoint
            val isChainMode = snap.mode == ProxyMode.CHAIN_WARP_VPNGATE ||
                snap.mode == ProxyMode.CHAIN_WARP_PROTON

            var reusedPrimary = false
            val account: WarpAccount? = if (isChainMode) {
                // Chain mode reuses live globalEngine.wgNet directly; config is only fallback.
                store.getWarpHelperAccount() ?: store.getWarpAccount()
            } else {
                warpRepo.getOrRegisterHelperAccount().getOrElse {
                    reusedPrimary = true
                    store.getWarpAccount()
                }
            }

            val wgCfg = account?.let { toNativeConfig(it, activeEndpoint) }
            val req = ProtonGuestRequest(
                useWarp = wgCfg != null,
                preferActiveTunnel = true,
                reusedPrimaryKey = reusedPrimary,
                warpConfig = wgCfg,
                account = existingAccount,
                forceNewAccount = forceNewAccount,
                forceRefreshCert = forceRefreshCert,
                timeoutSec = 45,
                humanVerificationToken = hvToken,
                humanVerificationType = hvType,
                pendingSessionUid = pendingUid,
                pendingSessionToken = pendingToken
            )

            val resp = NativeVpnCore.registerOrRefreshProtonGuestParsed(req)
            resp.humanVerification?.takeIf { it.token.isNotBlank() }?.let { ch ->
                throw ProtonHumanVerificationException(
                    challenge = ch,
                    routeDesc = resp.routeDesc,
                    warpConfigUsed = wgCfg,
                    reusedPrimaryKey = reusedPrimary
                )
            }
            if (resp.ok && resp.account != null) {
                return persistAndReturn(resp)
            }

            // If helper key failed in WARP_DIRECT mode, retry once with primary key against active endpoint
            if (!reusedPrimary && snap.mode == ProxyMode.WARP_DIRECT) {
                val primary = store.getWarpAccount()
                if (primary != null) {
                    val primaryCfg = toNativeConfig(primary, activeEndpoint)
                    val retryResp = NativeVpnCore.registerOrRefreshProtonGuestParsed(
                        req.copy(
                            reusedPrimaryKey = true,
                            warpConfig = primaryCfg
                        )
                    )
                    retryResp.humanVerification?.takeIf { it.token.isNotBlank() }?.let { ch ->
                        throw ProtonHumanVerificationException(
                            challenge = ch,
                            routeDesc = retryResp.routeDesc,
                            warpConfigUsed = primaryCfg,
                            reusedPrimaryKey = true
                        )
                    }
                    if (retryResp.ok && retryResp.account != null) {
                        return persistAndReturn(retryResp)
                    }
                    val routeHint = retryResp.routeDesc.takeIf { it.isNotBlank() }?.let { " [$it]" }.orEmpty()
                    throw IllegalStateException("${retryResp.error.ifBlank { "Proton VPN 游客注册失败" }}$routeHint")
                }
            }

            val routeHint = resp.routeDesc.takeIf { it.isNotBlank() }?.let { " [$it]" }.orEmpty()
            throw IllegalStateException("${resp.error.ifBlank { "Proton VPN 游客注册失败" }}$routeHint")
        }

        // Disconnected (or direct VPNGate mode): try up to 3 candidate WARP endpoints so stale/blocked IPs never break registration
        val account = store.getWarpAccount() ?: warpRepo.registerAccount().getOrNull()
        var lastError = ""

        if (account != null) {
            val candidates = collectCandidateWarpEndpoints()
            for (endpointAddr in candidates) {
                val wgCfg = toNativeConfig(account, endpointAddr)
                val req = ProtonGuestRequest(
                    useWarp = true,
                    preferActiveTunnel = false,
                    reusedPrimaryKey = false,
                    warpConfig = wgCfg,
                    account = existingAccount,
                    forceNewAccount = forceNewAccount,
                    forceRefreshCert = forceRefreshCert,
                    timeoutSec = 35,
                    humanVerificationToken = hvToken,
                    humanVerificationType = hvType,
                    pendingSessionUid = pendingUid,
                    pendingSessionToken = pendingToken
                )
                val resp = NativeVpnCore.registerOrRefreshProtonGuestParsed(req)
                resp.humanVerification?.takeIf { it.token.isNotBlank() }?.let { ch ->
                    throw ProtonHumanVerificationException(
                        challenge = ch,
                        routeDesc = resp.routeDesc,
                        warpConfigUsed = wgCfg,
                        reusedPrimaryKey = false
                    )
                }
                if (resp.ok && resp.account != null) {
                    return persistAndReturn(resp)
                }
                val routeHint = resp.routeDesc.takeIf { it.isNotBlank() }?.let { " [$it]" }.orEmpty()
                lastError = "${resp.error.ifBlank { "Proton VPN 游客注册失败" }}$routeHint"
            }
            throw IllegalStateException(lastError.ifBlank { "通过 WARP 注册 Proton 游客账号失败" })
        }

        // No WARP account available at all: last-resort direct attempt
        val directReq = ProtonGuestRequest(
            useWarp = false,
            preferActiveTunnel = false,
            reusedPrimaryKey = false,
            warpConfig = null,
            account = existingAccount,
            forceNewAccount = forceNewAccount,
            forceRefreshCert = forceRefreshCert,
            timeoutSec = 30,
            humanVerificationToken = hvToken,
            humanVerificationType = hvType,
            pendingSessionUid = pendingUid,
            pendingSessionToken = pendingToken
        )
        val resp = NativeVpnCore.registerOrRefreshProtonGuestParsed(directReq)
        resp.humanVerification?.takeIf { it.token.isNotBlank() }?.let { ch ->
            throw ProtonHumanVerificationException(
                challenge = ch,
                routeDesc = resp.routeDesc,
                warpConfigUsed = null,
                reusedPrimaryKey = false
            )
        }
        if (!resp.ok || resp.account == null) {
            val routeHint = resp.routeDesc.takeIf { it.isNotBlank() }?.let { " [$it]" }.orEmpty()
            throw IllegalStateException("${resp.error.ifBlank { "Proton VPN 游客注册失败（请先确保 WARP 账号可用）" }}$routeHint")
        }
        return persistAndReturn(resp)
    }

    private fun persistAndReturn(resp: ProtonGuestResponse): ProtonGuestResponse {
        val account = resp.account ?: return resp
        store.saveProtonAccount(account)
        val servers = resp.servers.orEmpty()
        if (servers.isNotEmpty()) {
            store.saveCachedProtonServers(servers)
            val currentSel = store.getSelectedProtonServer()
            val stillValid = currentSel != null && servers.any { it.nodeKey == currentSel.nodeKey }
            if (!stillValid) {
                store.setSelectedProtonServer(servers.first())
            }
        }
        return resp
    }

    private fun toNativeConfig(account: WarpAccount, endpointAddr: String): WireGuardNativeConfig {
        return WireGuardNativeConfig(
            privateKey = account.privateKey,
            peerPublicKey = account.peerPublicKey,
            endpoint = endpointAddr,
            addressV4 = account.addressV4.ifBlank { "172.16.0.2" },
            addressV6 = account.addressV6,
            reserved = account.reserved,
            mtu = 1280
        )
    }

    private suspend fun collectCandidateWarpEndpoints(): List<String> {
        val result = LinkedHashSet<String>()
        if (!store.isAutoLowestWarp()) {
            store.getManualWarpNode()?.let { result.add(it.address) }
        }
        val cached = store.getWarpNodes().sortedBy { if (it.rttMs > 0) it.rttMs else Long.MAX_VALUE }
        cached.take(3).forEach { result.add(it.address) }

        if (result.isEmpty()) {
            val scanned = warpRepo.scanEndpoints(fullScan = false) {}.getOrDefault(emptyList())
            scanned.sortedBy { if (it.rttMs > 0) it.rttMs else Long.MAX_VALUE }
                .take(3)
                .forEach { result.add(it.address) }
        }
        if (result.size < 2) {
            result.add("162.159.192.1:2408")
            result.add("162.159.193.10:2408")
        }
        return result.take(3)
    }

    companion object {
        fun countryDisplayName(code: String): String {
            return when (code.uppercase()) {
                "JP" -> "日本 (JP)"
                "US" -> "美国 (US)"
                "NL" -> "荷兰 (NL)"
                "SG" -> "新加坡 (SG)"
                "CA" -> "加拿大 (CA)"
                "RO" -> "罗马尼亚 (RO)"
                "NO" -> "挪威 (NO)"
                "MX" -> "墨西哥 (MX)"
                "CH" -> "瑞士 (CH)"
                "PL" -> "波兰 (PL)"
                "DE" -> "德国 (DE)"
                "GB", "UK" -> "英国 (GB)"
                "FR" -> "法国 (FR)"
                else -> code.uppercase().ifBlank { "未知" }
            }
        }
    }
}
