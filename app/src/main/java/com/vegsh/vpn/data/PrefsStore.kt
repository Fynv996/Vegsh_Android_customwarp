package com.vegsh.vpn.data

import android.content.Context
import com.google.gson.Gson
import com.google.gson.reflect.TypeToken

class PrefsStore(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences("vegsh_prefs", Context.MODE_PRIVATE)
    private val gson = Gson()

    fun getWarpAccount(): WarpAccount? {
        val raw = prefs.getString(KEY_WARP_ACCOUNT, null) ?: return null
        return try {
            gson.fromJson(raw, WarpAccount::class.java)?.takeIf { it.isValid }
        } catch (_: Throwable) {
            null
        }
    }

    fun saveWarpAccount(account: WarpAccount) {
        prefs.edit().putString(KEY_WARP_ACCOUNT, gson.toJson(account)).apply()
    }

    fun getMasqueAccount(): MasqueAccount? {
        val raw = prefs.getString(KEY_MASQUE_ACCOUNT, null) ?: return null
        return try {
            gson.fromJson(raw, MasqueAccount::class.java)?.takeIf { it.isValid }
        } catch (_: Throwable) {
            null
        }
    }

    fun saveMasqueAccount(account: MasqueAccount) {
        prefs.edit().putString(KEY_MASQUE_ACCOUNT, gson.toJson(account)).apply()
    }

    fun getWarpProtocol(): WarpTransportProtocol {
        // 默认传输协议改为 AWG（WireGuard 的混淆变体）。
        // 注意：这里只换「新装用户 / 未写入过该键」的默认值，
        // 用户自己选过的协议照旧从 prefs 读，不会被强制改回 AWG。
        val name = prefs.getString(KEY_WARP_PROTOCOL, WarpTransportProtocol.AWG.name)
        return try {
            WarpTransportProtocol.valueOf(name ?: WarpTransportProtocol.AWG.name)
        } catch (_: Throwable) {
            WarpTransportProtocol.AWG
        }
    }

    fun setWarpProtocol(protocol: WarpTransportProtocol) {
        prefs.edit().putString(KEY_WARP_PROTOCOL, protocol.name).apply()
    }

    fun getWarpHelperAccount(): WarpAccount? {
        val raw = prefs.getString(KEY_WARP_HELPER_ACCOUNT, null) ?: return null
        return try {
            gson.fromJson(raw, WarpAccount::class.java)?.takeIf { it.isValid }
        } catch (_: Throwable) {
            null
        }
    }

    fun saveWarpHelperAccount(account: WarpAccount) {
        prefs.edit().putString(KEY_WARP_HELPER_ACCOUNT, gson.toJson(account)).apply()
    }

    /** 扫描得到的原始节点（每次扫描都会被整体覆盖）。 */
    fun getScannedWarpNodes(): List<WarpEndpoint> {
        val raw = prefs.getString(KEY_WARP_NODES, null) ?: return emptyList()
        return try {
            val type = object : TypeToken<List<WarpEndpoint>>() {}.type
            val list: List<WarpEndpoint> = gson.fromJson(raw, type) ?: emptyList()
            // Preserve the exact saved order without re-sorting
            list.distinctBy { it.ip }
        } catch (_: Throwable) {
            emptyList()
        }
    }

    /**
     * 用户自定义（固定）的 WARP 节点，扫描器永远不会写入/覆盖这里，
     * 因此无论快速刷新、全量扫描还是重启 App 都会一直保留。
     */
    fun getCustomWarpNodes(): List<WarpEndpoint> {
        val raw = prefs.getString(KEY_CUSTOM_WARP_NODES, null) ?: return emptyList()
        return try {
            val type = object : TypeToken<List<WarpEndpoint>>() {}.type
            val list: List<WarpEndpoint> = gson.fromJson(raw, type) ?: emptyList()
            list.filter { it.ip.isNotBlank() && it.port in 1..65535 }
                .distinctBy { it.ip }
                .map { it.copy(custom = true) }
        } catch (_: Throwable) {
            emptyList()
        }
    }

    fun saveCustomWarpNodes(nodes: List<WarpEndpoint>) {
        val clean = nodes
            .filter { it.ip.isNotBlank() && it.port in 1..65535 }
            .distinctBy { it.ip }
            .map { it.copy(custom = true) }
        prefs.edit().putString(KEY_CUSTOM_WARP_NODES, gson.toJson(clean)).apply()
    }

    /** 新增固定节点（最新添加的排在同组最前面）；IP 已存在时返回 false。 */
    fun addCustomWarpNode(node: WarpEndpoint): Boolean {
        if (node.ip.isBlank() || node.port !in 1..65535) return false
        val current = getCustomWarpNodes().toMutableList()
        if (current.any { it.ip == node.ip }) return false
        current.add(0, node)
        saveCustomWarpNodes(current)
        return true
    }

    /** 编辑固定节点（IP 或端口变化），保持原有排序位置。 */
    fun updateCustomWarpNode(oldIp: String, node: WarpEndpoint) {
        if (node.ip.isBlank() || node.port !in 1..65535) return
        val current = getCustomWarpNodes()
        val index = current.indexOfFirst { it.ip == oldIp }.let { if (it < 0) 0 else it }
        val rest = current.filter { it.ip != oldIp && it.ip != node.ip }.toMutableList()
        rest.add(index.coerceIn(0, rest.size), node)
        saveCustomWarpNodes(rest)
    }

    fun removeCustomWarpNode(ip: String) {
        saveCustomWarpNodes(getCustomWarpNodes().filter { it.ip != ip })
    }

    fun getCustomWarpNodeIps(): Set<String> = getCustomWarpNodes().mapTo(HashSet()) { it.ip }

    fun isCustomWarpNode(ip: String): Boolean = getCustomWarpNodes().any { it.ip == ip }

    /**
     * UI / 连接逻辑使用的完整节点列表：固定节点在前（保持用户顺序），扫描节点在后（保持扫描顺序）。
     * 同 IP 时固定节点优先，保证用户自定义的端口与备注不被扫描结果覆盖。
     */
    fun getWarpNodes(): List<WarpEndpoint> {
        val pinned = getCustomWarpNodes()
        val scanned = getScannedWarpNodes()
        if (pinned.isEmpty()) return scanned
        val pinnedIps = pinned.mapTo(HashSet()) { it.ip }
        return pinned + scanned.filter { it.ip !in pinnedIps }
    }

    fun saveWarpNodes(nodes: List<WarpEndpoint>) {
        // Preserve the exact display/stop order when persisting.
        // 固定节点（custom）只存在自定义列表里，这里一律过滤，避免被下次扫描覆盖或列表重复。
        val pinnedIps = getCustomWarpNodeIps()
        val clean = nodes
            .filter { !it.custom && it.ip !in pinnedIps }
            .distinctBy { it.ip }
        prefs.edit().putString(KEY_WARP_NODES, gson.toJson(clean)).apply()
    }

    fun getWarpScanScope(): String = prefs.getString(KEY_WARP_SCAN_SCOPE, "all") ?: "all"

    fun setWarpScanScope(scope: String) {
        prefs.edit().putString(KEY_WARP_SCAN_SCOPE, scope).apply()
    }

    /**
     * Global toggle for Google connectivity check (enabled by default).
     * Controls both WARP node scan concurrent Google 204 filtering and pre-connect probing.
     */
    fun isGoogleConnectivityCheckEnabled(): Boolean =
        prefs.getBoolean(KEY_GOOGLE_CONNECTIVITY_CHECK, true)

    fun setGoogleConnectivityCheckEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_GOOGLE_CONNECTIVITY_CHECK, enabled).apply()
    }

    /**
     * 智能分流下 DNS 的优先顺序。
     *
     * true（默认）= 国内 DNS 优先：国内域名就近解析拿国内 CDN 地址，走本机出口；
     *               国外域名国内 DNS 解析不出/被污染，系统回落到国外 DNS，查询走隧道。
     *               实测这能把国内站点从「跟着节点绕一圈」拉回到接近直连的延迟。
     * false = 国外 DNS 优先（旧行为）：防污染更彻底，但所有域名解析都跨境，
     *         国内站点还会被解析到国外 CDN、被判定为国外 IP 而进隧道。
     */
    fun isSmartSplitCnDnsFirst(): Boolean =
        prefs.getBoolean(KEY_SMART_SPLIT_CN_DNS_FIRST, true)

    fun setSmartSplitCnDnsFirst(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_SMART_SPLIT_CN_DNS_FIRST, enabled).apply()
    }
    fun isAutoLowestWarp(): Boolean = prefs.getBoolean(KEY_AUTO_LOWEST_WARP, true)

    /** WARP 页顶部控制区是否处于收起状态（默认展开）。 */
    fun isWarpControlCollapsed(): Boolean =
        prefs.getBoolean(KEY_WARP_CONTROL_COLLAPSED, false)

    fun setWarpControlCollapsed(collapsed: Boolean) {
        prefs.edit().putBoolean(KEY_WARP_CONTROL_COLLAPSED, collapsed).apply()
    }

    fun setAutoLowestWarp(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_AUTO_LOWEST_WARP, enabled).apply()
    }

    fun getManualWarpNode(): WarpEndpoint? {
        val raw = prefs.getString(KEY_MANUAL_WARP_NODE, null) ?: return null
        return try {
            gson.fromJson(raw, WarpEndpoint::class.java)
        } catch (_: Throwable) {
            null
        }
    }

    fun setManualWarpNode(node: WarpEndpoint?) {
        if (node == null) {
            prefs.edit().remove(KEY_MANUAL_WARP_NODE).apply()
        } else {
            prefs.edit().putString(KEY_MANUAL_WARP_NODE, gson.toJson(node)).apply()
        }
    }

    fun getProxyMode(): ProxyMode {
        val name = prefs.getString(KEY_PROXY_MODE, ProxyMode.WARP_DIRECT.name)
        return try {
            ProxyMode.valueOf(name ?: ProxyMode.WARP_DIRECT.name)
        } catch (_: Throwable) {
            ProxyMode.WARP_DIRECT
        }
    }

    fun setProxyMode(mode: ProxyMode) {
        prefs.edit().putString(KEY_PROXY_MODE, mode.name).apply()
    }

    fun getSelectedVpnGateNode(): VpnGateNode? {
        val raw = prefs.getString(KEY_SELECTED_VPNGATE, null) ?: return null
        return try {
            gson.fromJson(raw, VpnGateNode::class.java)
        } catch (_: Throwable) {
            null
        }
    }

    fun setSelectedVpnGateNode(node: VpnGateNode?) {
        if (node == null) {
            prefs.edit().remove(KEY_SELECTED_VPNGATE).apply()
        } else {
            prefs.edit().putString(KEY_SELECTED_VPNGATE, gson.toJson(node)).apply()
        }
    }

    fun getCachedVpnGateNodes(): List<VpnGateNode> {
        val raw = prefs.getString(KEY_CACHED_VPNGATE, null) ?: return emptyList()
        return try {
            val type = object : TypeToken<List<VpnGateNode>>() {}.type
            gson.fromJson(raw, type) ?: emptyList()
        } catch (_: Throwable) {
            emptyList()
        }
    }

    fun saveCachedVpnGateNodes(nodes: List<VpnGateNode>) {
        prefs.edit().putString(KEY_CACHED_VPNGATE, gson.toJson(nodes)).apply()
    }

    fun getProtonAccount(): ProtonGuestAccount? {
        val raw = prefs.getString(KEY_PROTON_ACCOUNT, null) ?: return null
        return try {
            gson.fromJson(raw, ProtonGuestAccount::class.java)?.takeIf { it.isValid }
        } catch (_: Throwable) {
            null
        }
    }

    fun saveProtonAccount(account: ProtonGuestAccount) {
        prefs.edit().putString(KEY_PROTON_ACCOUNT, gson.toJson(account)).apply()
    }

    fun getSelectedProtonServer(): ProtonServerNode? {
        val raw = prefs.getString(KEY_SELECTED_PROTON, null) ?: return null
        return try {
            gson.fromJson(raw, ProtonServerNode::class.java)?.takeIf { it.entryIp.isNotBlank() }
        } catch (_: Throwable) {
            null
        }
    }

    fun setSelectedProtonServer(node: ProtonServerNode?) {
        if (node == null) {
            prefs.edit().remove(KEY_SELECTED_PROTON).apply()
        } else {
            prefs.edit().putString(KEY_SELECTED_PROTON, gson.toJson(node)).apply()
        }
    }

    fun getCachedProtonServers(): List<ProtonServerNode> {
        val raw = prefs.getString(KEY_CACHED_PROTON, null) ?: return emptyList()
        return try {
            val type = object : TypeToken<List<ProtonServerNode>>() {}.type
            gson.fromJson(raw, type) ?: emptyList()
        } catch (_: Throwable) {
            emptyList()
        }
    }

    fun saveCachedProtonServers(nodes: List<ProtonServerNode>) {
        prefs.edit().putString(KEY_CACHED_PROTON, gson.toJson(nodes)).apply()
    }

    fun getPerAppMode(): PerAppMode {
        // 默认智能分流：国内直连本机 IP、国外才走节点。
        // 老用户已经选过的模式照旧读取，只有从未写入过该键时才用这个默认值。
        val name = prefs.getString(KEY_PER_APP_MODE, PerAppMode.SMART_SPLIT.name)
        return try {
            PerAppMode.valueOf(name ?: PerAppMode.SMART_SPLIT.name)
        } catch (_: Throwable) {
            PerAppMode.SMART_SPLIT
        }
    }

    fun setPerAppMode(mode: PerAppMode) {
        prefs.edit().putString(KEY_PER_APP_MODE, mode.name).apply()
    }

    fun getCheckedPackages(): Set<String> {
        return prefs.getStringSet(KEY_CHECKED_PACKAGES, emptySet())?.toSet() ?: emptySet()
    }

    fun setCheckedPackages(packages: Set<String>) {
        prefs.edit().putStringSet(KEY_CHECKED_PACKAGES, packages.toSet()).apply()
    }
    fun isLanProxyEnabled(): Boolean = prefs.getBoolean(KEY_LAN_PROXY_ENABLED, false)

    fun setLanProxyEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_LAN_PROXY_ENABLED, enabled).apply()
    }

    /** 当前主题：见 AppTheme，默认原版绿色。 */
    fun getTheme(): AppTheme {
        val name = prefs.getString(KEY_THEME, AppTheme.GREEN.name)
        return try {
            AppTheme.valueOf(name ?: AppTheme.GREEN.name)
        } catch (_: Throwable) {
            AppTheme.GREEN
        }
    }

    fun setTheme(theme: AppTheme) {
        prefs.edit().putString(KEY_THEME, theme.name).apply()
    }

    /**
     * 小白模式（默认开启）/ 高手模式。
     *
     * 小白模式为了「打开就能用、不用选」，会隐藏一批高级入口：
     * 出口连接页、传输协议选择、代理模式与链式路由，并把协议固定为 AWG、
     * 模式固定为 WARP 直连。数据不会丢，切回高手模式后原有选择原样回来。
     */
    fun isBeginnerMode(): Boolean = prefs.getBoolean(KEY_BEGINNER_MODE, true)

    fun setBeginnerMode(beginner: Boolean) {
        prefs.edit().putBoolean(KEY_BEGINNER_MODE, beginner).apply()
    }

    fun getLanProxyPort(): Int {
        val p = prefs.getInt(KEY_LAN_PROXY_PORT, DEFAULT_LAN_PROXY_PORT)
        return if (p in 1024..65535) p else DEFAULT_LAN_PROXY_PORT
    }

    fun setLanProxyPort(port: Int) {
        val safe = if (port in 1024..65535) port else DEFAULT_LAN_PROXY_PORT
        prefs.edit().putInt(KEY_LAN_PROXY_PORT, safe).apply()
    }

    companion object {
        const val DEFAULT_LAN_PROXY_PORT = 10808
        private const val KEY_WARP_ACCOUNT = "warp_account"
        private const val KEY_MASQUE_ACCOUNT = "masque_account"
        private const val KEY_WARP_PROTOCOL = "warp_transport_protocol"
        private const val KEY_WARP_HELPER_ACCOUNT = "warp_helper_account"
        private const val KEY_WARP_NODES = "warp_nodes"
        private const val KEY_CUSTOM_WARP_NODES = "warp_custom_nodes"
        private const val KEY_WARP_SCAN_SCOPE = "warp_scan_scope"
        private const val KEY_GOOGLE_CONNECTIVITY_CHECK = "google_connectivity_check_enabled"
        private const val KEY_SMART_SPLIT_CN_DNS_FIRST = "smart_split_cn_dns_first"
        private const val KEY_AUTO_LOWEST_WARP = "auto_lowest_warp"
        private const val KEY_WARP_CONTROL_COLLAPSED = "warp_control_collapsed"
        private const val KEY_MANUAL_WARP_NODE = "manual_warp_node"
        private const val KEY_PROXY_MODE = "proxy_mode"
        private const val KEY_SELECTED_VPNGATE = "selected_vpngate"
        private const val KEY_CACHED_VPNGATE = "cached_vpngate"
        private const val KEY_PROTON_ACCOUNT = "proton_guest_account"
        private const val KEY_SELECTED_PROTON = "selected_proton_server"
        private const val KEY_CACHED_PROTON = "cached_proton_servers"
        private const val KEY_PER_APP_MODE = "per_app_mode"
        private const val KEY_CHECKED_PACKAGES = "checked_packages"
        private const val KEY_LAN_PROXY_ENABLED = "lan_proxy_enabled"
        private const val KEY_LAN_PROXY_PORT = "lan_proxy_port"
        private const val KEY_THEME = "app_theme"
        private const val KEY_BEGINNER_MODE = "beginner_mode"
    }
}
