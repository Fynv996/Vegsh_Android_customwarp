package com.vegsh.vpn.data

import android.os.Build
import android.util.Base64
import com.google.gson.JsonParser
import com.vegsh.vpn.core.NativeVpnCore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicLong
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.TimeUnit

class WarpRepository(private val store: PrefsStore) {

    private val client = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(20, TimeUnit.SECONDS)
        .writeTimeout(15, TimeUnit.SECONDS)
        .build()

    private val regEndpoints = listOf(
        "https://api.cloudflareclient.com/v0a2158/reg",
        "https://api.cloudflareclient.com/v0a2483/reg",
        "https://api.cloudflareclient.com/v0a4005/reg"
    )

    /**
     * Registers a new primary device account directly via Cloudflare WARP's official API.
     */
    suspend fun registerAccount(): Result<WarpAccount> = registerAccountInternal().onSuccess {
        store.saveWarpAccount(it)
    }

    /**
     * Registers a new Cloudflare WARP MASQUE device account (ECDSA P-256 + tunnel_type=masque)
     * through the native Go kernel and persists it.
     */
    suspend fun registerMasqueAccount(): Result<MasqueAccount> = withContext(Dispatchers.IO) {
        val resp = NativeVpnCore.registerMasqueAccountParsed()
        if (!resp.ok || resp.privateKey.isBlank() || resp.endpointPublicKey.isBlank()) {
            return@withContext Result.failure(
                IllegalStateException(resp.error.ifBlank { "MASQUE 官方接口注册失败" })
            )
        }
        val ports = resp.ports?.filter { it > 0 }.orEmpty().ifEmpty {
            listOf(443, 8443, 4443, 500, 4500)
        }
        val account = MasqueAccount(
            deviceId = resp.deviceId,
            token = resp.token,
            privateKey = resp.privateKey,
            endpointPublicKey = resp.endpointPublicKey,
            endpointV4 = resp.endpointV4.ifBlank { "162.159.198.1" },
            ports = ports,
            addressV4 = resp.addressV4.ifBlank { "172.16.0.2" },
            addressV6 = resp.addressV6,
            registeredAt = System.currentTimeMillis()
        )
        store.saveMasqueAccount(account)
        Result.success(account)
    }

    /**
     * Returns a cached secondary WARP account (or registers one) for in-app helper tunnels
     * such as fetching VPNGate through the currently connected WARP endpoint without ever
     * conflicting with the primary WireGuard session key.
     */
    suspend fun getOrRegisterHelperAccount(): Result<WarpAccount> {
        store.getWarpHelperAccount()?.let { return Result.success(it) }
        return registerAccountInternal().onSuccess {
            store.saveWarpHelperAccount(it)
        }
    }

    private suspend fun registerAccountInternal(): Result<WarpAccount> = withContext(Dispatchers.IO) {
        try {
            val kp = NativeVpnCore.generateKeyPairParsed()
            if (kp.privateKey.isBlank() || kp.publicKey.isBlank()) {
                return@withContext Result.failure(IllegalStateException("无法生成 WireGuard Curve25519 密钥对"))
            }

            val sdf = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply {
                timeZone = TimeZone.getTimeZone("UTC")
            }
            val tos = sdf.format(Date())

            val payload = JSONObject().apply {
                put("key", kp.publicKey)
                put("install_id", "")
                put("fcm_token", "")
                put("tos", tos)
                put("model", Build.MODEL ?: "Android")
                put("type", "Android")
                put("locale", "zh_CN")
            }.toString()

            val mediaType = "application/json; charset=UTF-8".toMediaType()
            var lastErr: Exception? = null

            for (url in regEndpoints) {
                try {
                    val req = Request.Builder()
                        .url(url)
                        .post(payload.toRequestBody(mediaType))
                        .header("Content-Type", "application/json; charset=UTF-8")
                        .header("User-Agent", "okhttp/3.12.1")
                        .header("CF-Client-Version", "a-6.11-2223")
                        .build()

                    client.newCall(req).execute().use { resp ->
                        val bodyStr = resp.body?.string().orEmpty()
                        if (!resp.isSuccessful) {
                            lastErr = IllegalStateException("HTTP ${resp.code}: ${bodyStr.take(180)}")
                            return@use
                        }
                        val root = JsonParser.parseString(bodyStr).asJsonObject
                        val id = root.get("id")?.asString.orEmpty()
                        val token = root.get("token")?.asString.orEmpty()
                        val cfg = root.getAsJsonObject("config")
                        val clientId = cfg?.get("client_id")?.asString.orEmpty()

                        val addresses = cfg?.getAsJsonObject("interface")?.getAsJsonObject("addresses")
                        val v4 = addresses?.get("v4")?.asString?.ifBlank { "172.16.0.2" } ?: "172.16.0.2"
                        val v6 = addresses?.get("v6")?.asString.orEmpty()

                        val peers = cfg?.getAsJsonArray("peers")
                        val peerPub = if (peers != null && peers.size() > 0) {
                            peers[0].asJsonObject.get("public_key")?.asString
                                ?: WarpAccount.DEFAULT_WARP_PEER_PUBKEY
                        } else {
                            WarpAccount.DEFAULT_WARP_PEER_PUBKEY
                        }

                        val reserved = decodeReserved(clientId)
                        val account = WarpAccount(
                            deviceId = id,
                            token = token,
                            privateKey = kp.privateKey,
                            publicKey = kp.publicKey,
                            peerPublicKey = peerPub,
                            addressV4 = v4,
                            addressV6 = v6,
                            clientId = clientId,
                            reserved = reserved,
                            registeredAt = System.currentTimeMillis()
                        )
                        if (!account.isValid) {
                            lastErr = IllegalStateException("WARP 返回数据缺少必要字段")
                            return@use
                        }

                        // Best-effort enable WARP flag on the newly registered device
                        enableWarpFlag(url, id, token)

                        return@withContext Result.success(account)
                    }
                } catch (e: Exception) {
                    lastErr = e
                }
            }

            Result.failure(lastErr ?: IllegalStateException("WARP 官方接口注册失败"))
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    private fun enableWarpFlag(regBaseUrl: String, deviceId: String, token: String) {
        if (deviceId.isBlank() || token.isBlank()) return
        try {
            val mediaType = "application/json; charset=UTF-8".toMediaType()
            val req = Request.Builder()
                .url("$regBaseUrl/$deviceId")
                .patch("""{"warp_enabled":true}""".toRequestBody(mediaType))
                .header("Authorization", "Bearer $token")
                .header("User-Agent", "okhttp/3.12.1")
                .build()
            client.newCall(req).execute().close()
        } catch (_: Throwable) {
            // Optional step; registration already enables WireGuard peer
        }
    }

    private fun decodeReserved(clientId: String): List<Int> {
        if (clientId.isBlank()) return listOf(0, 0, 0)
        return try {
            val bytes = Base64.decode(clientId, Base64.DEFAULT)
            if (bytes.size >= 3) {
                listOf(
                    bytes[0].toInt() and 0xFF,
                    bytes[1].toInt() and 0xFF,
                    bytes[2].toInt() and 0xFF
                )
            } else listOf(0, 0, 0)
        } catch (_: Throwable) {
            listOf(0, 0, 0)
        }
    }

    /**
     * Scans Cloudflare WARP WireGuard endpoints (including all verified 8.x.x.x subnets
     * and 162.159.x / 188.114.x subnets) using real WireGuard Noise_IKpsk2 handshake
     * packets. Guarantees at most ONE reachable port per unique IP and detects real PoP region.
     */
    suspend fun scanEndpoints(
        fullScan: Boolean,
        scope: String = "all",
        persistResult: Boolean = true,
        verifyGoogle: Boolean = store.isGoogleConnectivityCheckEnabled(),
        onProgress: (WarpScanProgress) -> Unit
    ): Result<List<WarpEndpoint>> = withContext(Dispatchers.IO) {
        try {
            val account = store.getWarpAccount() ?: registerAccount().getOrElse {
                return@withContext Result.failure(it)
            }

            val maxIps = when {
                fullScan -> if (scope == "ipv6") 300 else 0
                scope == "only_8x" -> 160
                scope == "ipv6" -> 140
                scope == "dual" -> 210
                else -> 180
            }

            val req = WarpScanRequest(
                privateKey = account.privateKey,
                peerPublicKey = account.peerPublicKey,
                addressV4 = account.addressV4.ifBlank { "172.16.0.2" },
                reserved = account.reserved,
                scope = scope,
                fastPorts = !fullScan,
                probeColo = true,
                verifyGoogle = verifyGoogle,
                verifyConcurrency = if (fullScan) 14 else 12,
                verifyTimeoutMs = 3800,
                concurrency = if (fullScan) 40 else 32,
                timeoutMs = if (fullScan) 1050 else 1200,
                maxIps = maxIps
            )

            var finalResult = WarpScanProgress()
            coroutineScope {
                val poller = launch {
                    while (isActive) {
                        delay(300)
                        val p = NativeVpnCore.getScanProgressParsed()
                        onProgress(p)
                    }
                }
                try {
                    finalResult = NativeVpnCore.scanWarpEndpointsParsed(req)
                } finally {
                    poller.cancel()
                }
            }

            // Preserve the exact order reported by the native scanner (only deduplicate by IP)
            val deduped = (finalResult.nodes ?: emptyList()).distinctBy { it.ip }

            if (persistResult && deduped.isNotEmpty()) {
                store.saveWarpNodes(deduped)
                WarpScanCoordinator.syncExternalNodes(store, deduped)
            }
            onProgress(finalResult.copy(scanning = false, nodes = deduped, found = deduped.size.toLong()))
            Result.success(deduped)
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    fun cancelScan() {
        NativeVpnCore.cancelWarpScan()
    }
}

data class WarpScanUiState(
    val isScanning: Boolean = false,
    val scanned: Int = 0,
    val total: Int = 1,
    val nodes: List<WarpEndpoint> = emptyList(),
    val summaryText: String = "",
    val hasCustomSummary: Boolean = false
) {
    companion object {
        const val DEFAULT_SUMMARY = ""
    }
}

/**
 * Process-scoped coordinator for WARP endpoint scanning so that:
 * 1. Switching between fragments never cancels an active scan or loses the current list order.
 * 2. Stopping a scan manually immediately freezes and persists the exact displayed node list
 *    and order at the moment Stop was pressed, blocking any late native callbacks from overwriting it.
 * 3. Completing a scan persists the exact final displayed order and restores it faithfully across
 *    fragment switches and app restarts.
 */
object WarpScanCoordinator {
    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val scanGeneration = AtomicLong(0L)

    private var activeJob: Job? = null
    private var hasDiscoveredInCurrentScan: Boolean = false
    private var preScanNodes: List<WarpEndpoint> = emptyList()
    private var initializedFromPrefs: Boolean = false

    @Volatile
    var lastScrollPosition: Int = 0
        private set

    @Volatile
    var lastScrollOffset: Int = 0
        private set

    private val _state = MutableStateFlow(WarpScanUiState())
    val state: StateFlow<WarpScanUiState> = _state.asStateFlow()

    fun saveScrollPosition(position: Int, offset: Int) {
        if (position >= 0) {
            lastScrollPosition = position
            lastScrollOffset = offset
        }
    }

    fun ensureLoaded(store: PrefsStore) {
        if (initializedFromPrefs) return
        initializedFromPrefs = true
        val cached = mergePinned(store, store.getScannedWarpNodes())
        if (cached.isNotEmpty() && !_state.value.isScanning) {
            _state.value = WarpScanUiState(
                isScanning = false,
                nodes = cached,
                summaryText = buildCachedSummary(cached),
                hasCustomSummary = true
            )
        }
    }
    fun syncExternalNodes(store: PrefsStore, nodes: List<WarpEndpoint>) {
        val clean = nodes.distinctBy { it.ip }
        if (clean.isEmpty() || _state.value.isScanning) return
        initializedFromPrefs = true
        val merged = mergePinned(store, clean)
        _state.value = _state.value.copy(
            nodes = merged,
            summaryText = buildCachedSummary(merged),
            hasCustomSummary = true
        )
    }

    /**
     * 把用户固定（自定义）节点合并到扫描结果前面，扫描进度只负责扫描出来的部分，
     * 固定节点永远不会被刷新覆盖或清空。
     */
    fun mergePinned(store: PrefsStore, scanned: List<WarpEndpoint>): List<WarpEndpoint> {
        val pinned = store.getCustomWarpNodes()
        if (pinned.isEmpty()) return scanned
        val pinnedIps = pinned.mapTo(HashSet()) { it.ip }
        return pinned + scanned.filter { it.ip !in pinnedIps }
    }

    /** 固定/取消固定节点后立即刷新列表（固定节点合并到最前，扫描节点保持原顺序）。 */
    fun refreshPinned(store: PrefsStore) {
        initializedFromPrefs = true
        val base = if (_state.value.isScanning) {
            _state.value.nodes.filter { !it.custom }
        } else {
            store.getScannedWarpNodes()
        }
        val merged = mergePinned(store, base)
        _state.value = _state.value.copy(
            nodes = merged,
            summaryText = if (_state.value.isScanning) _state.value.summaryText else buildCachedSummary(merged),
            hasCustomSummary = true
        )
    }


    fun startScan(store: PrefsStore, warpRepo: WarpRepository, fullScan: Boolean, scope: String) {
        ensureLoaded(store)
        store.setWarpScanScope(scope)

        val verifyGoogle = store.isGoogleConnectivityCheckEnabled()
        val gen = scanGeneration.incrementAndGet()
        activeJob?.cancel()
        warpRepo.cancelScan()

        val existing = _state.value.nodes.ifEmpty { store.getWarpNodes() }
        preScanNodes = existing
        hasDiscoveredInCurrentScan = false

        val startSummary = if (fullScan) "正在全量扫描…" else "正在扫描…"

        // When Google connectivity check is ON, do NOT show unverified/stale nodes up front —
        // nodes will stream into the list in real time only after passing Google 204.
        // 用户固定的自定义节点始终常驻列表，不受扫描覆盖。
        _state.value = WarpScanUiState(
            isScanning = true,
            scanned = 0,
            total = 1,
            nodes = if (verifyGoogle) store.getCustomWarpNodes() else existing,
            summaryText = startSummary,
            hasCustomSummary = true
        )

        activeJob = appScope.launch {
            var finished = false
            var lastPersistedSnapshot: List<WarpEndpoint> = emptyList()

            val result = warpRepo.scanEndpoints(
                fullScan = fullScan,
                scope = scope,
                persistResult = false,
                verifyGoogle = verifyGoogle
            ) { progress ->
                if (!progress.scanning) return@scanEndpoints
                appScope.launch {
                    if (finished || scanGeneration.get() != gen) return@launch
                    val total = progress.total.coerceAtLeast(1L).toInt()
                    val scanned = progress.scanned.toInt().coerceIn(0, total)
                    val progressNodes = (progress.nodes ?: emptyList()).distinctBy { it.ip }

                    if (progressNodes.isNotEmpty()) {
                        hasDiscoveredInCurrentScan = true
                        if (progressNodes != lastPersistedSnapshot) {
                            lastPersistedSnapshot = progressNodes
                            store.saveWarpNodes(progressNodes)
                        }
                    }
                    val scannedDisplay = when {
                        verifyGoogle -> progressNodes // Strictly show only Google-verified nodes in real time
                        hasDiscoveredInCurrentScan -> progressNodes
                        else -> preScanNodes.filter { !store.isCustomWarpNode(it.ip) }
                    }
                    val displayNodes = mergePinned(store, scannedDisplay)
                    val summary = if (verifyGoogle) {
                        if (progress.phase == "verifying_google") {
                            "验证连通性中 · 可用 ${displayNodes.size}"
                        } else {
                            "扫描 ${progress.scanned}/${progress.total} · 可用 ${displayNodes.size}"
                        }
                    } else {
                        if (progress.phase == "detecting_region") {
                            "识别地区中 · 共 ${displayNodes.size} 个"
                        } else {
                            "扫描 ${progress.scanned}/${progress.total} · 发现 ${displayNodes.size}"
                        }
                    }

                    _state.value = WarpScanUiState(
                        isScanning = true,
                        scanned = scanned,
                        total = total,
                        nodes = displayNodes,
                        summaryText = summary,
                        hasCustomSummary = true
                    )
                }
            }

            finished = true
            if (scanGeneration.get() != gen) return@launch

            result.onSuccess { list ->
                val clean = list.distinctBy { it.ip }
                val finalScanned = if (clean.isNotEmpty()) {
                    store.saveWarpNodes(clean)
                    clean
                } else {
                    // Keep previously saved nodes if nothing reachable was found
                    preScanNodes.filter { !store.isCustomWarpNode(it.ip) }
                }
                val finalNodes = mergePinned(store, finalScanned)
                val summary = if (finalScanned.isEmpty() && finalNodes.isEmpty()) {
                    "未扫描到可用节点"
                } else if (finalScanned.isEmpty()) {
                    "完成 · 仅保留 ${finalNodes.size} 个固定节点"
                } else {
                    val measuredFinal = finalScanned.filter { it.hasRtt }
                    val minRtt = measuredFinal.minOfOrNull { it.sortKeyMs }
                    "完成 · ${finalScanned.size} 个可用节点" +
                        (if (minRtt != null) " · 最低 $minRtt ms" else "") +
                        (if (finalNodes.size > finalScanned.size) {
                            " · 固定 ${finalNodes.size - finalScanned.size} 个"
                        } else {
                            ""
                        })
                }
                _state.value = WarpScanUiState(
                    isScanning = false,
                    scanned = _state.value.total,
                    total = _state.value.total,
                    nodes = finalNodes,
                    summaryText = summary,
                    hasCustomSummary = true
                )
            }.onFailure { err ->
                if (err is CancellationException) return@onFailure
                _state.value = _state.value.copy(
                    isScanning = false,
                    nodes = if (_state.value.nodes.isNotEmpty()) _state.value.nodes else preScanNodes,
                    summaryText = "扫描失败：${err.message}",
                    hasCustomSummary = true
                )
            }
        }
    }

    /**
     * Immediately stops an active scan and persists the exact node list & order that was
     * visible on screen when the user pressed Stop.
     */
    fun stopScan(store: PrefsStore, warpRepo: WarpRepository, displayedNodes: List<WarpEndpoint>) {
        // Bump generation FIRST so no in-flight progress callback or scan completion can overwrite
        scanGeneration.incrementAndGet()
        warpRepo.cancelScan()
        activeJob?.cancel()
        activeJob = null

        val candidate = when {
            hasDiscoveredInCurrentScan && displayedNodes.isNotEmpty() -> displayedNodes
            hasDiscoveredInCurrentScan && _state.value.nodes.isNotEmpty() -> _state.value.nodes
            displayedNodes.isNotEmpty() -> displayedNodes
            preScanNodes.isNotEmpty() -> preScanNodes
            else -> store.getWarpNodes()
        }.distinctBy { it.ip }

        // 固定节点单独持久化，不写入扫描结果，避免下次扫描时被当成扫描节点覆盖
        val scannedOnly = candidate.filter { !it.custom && !store.isCustomWarpNode(it.ip) }
        if (scannedOnly.isNotEmpty()) {
            store.saveWarpNodes(scannedOnly)
        }

        val stoppedNodes = mergePinned(store, scannedOnly).ifEmpty { candidate }
        val measuredStopped = stoppedNodes.filter { it.hasRtt }
        val pinnedCount = stoppedNodes.count { it.custom }
        val pinSuffix = if (pinnedCount > 0) " · 固定 $pinnedCount 个" else ""
        val summary = when {
            stoppedNodes.isEmpty() -> "已停止"
            measuredStopped.isEmpty() -> "已停止 · ${stoppedNodes.size} 个节点$pinSuffix"
            else -> "已停止 · ${stoppedNodes.size} 个节点 · 最低 ${measuredStopped.minOf { it.rttMs }} ms$pinSuffix"
        }

        _state.value = _state.value.copy(
            isScanning = false,
            nodes = stoppedNodes,
            summaryText = summary,
            hasCustomSummary = true
        )
    }

    private fun buildCachedSummary(nodes: List<WarpEndpoint>): String {
        if (nodes.isEmpty()) return ""
        val pinned = nodes.count { it.custom }
        // 未测延迟的固定节点（rttMs=9999）不能参与「最低延迟」计算
        val measured = nodes.filter { it.hasRtt }
        val pinPart = if (pinned > 0) " · 固定 $pinned 个" else ""
        if (measured.isEmpty()) return "${nodes.size} 个节点$pinPart"
        val minRtt = measured.minOf { it.rttMs }
        return "${nodes.size} 个节点 · 最低 $minRtt ms$pinPart"
    }
}
