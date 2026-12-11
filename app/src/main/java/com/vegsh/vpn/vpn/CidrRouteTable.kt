package com.vegsh.vpn.vpn

import android.content.Context
import android.util.Log

/**
 * 分流用的 CIDR 数据源。
 *
 * 数据来自 misakaio/chnroutes2 的聚合结果，并把国内网段统一粗化到 /16
 * （多的地址方向是「多判为国内」＝更保守，不会把国内站点误送进代理）。
 *
 * 分流实现走 VpnService.Builder 的路由表，而不是在 Go 数据面做 socket 级绕过：
 *   - TUN 只接管「国外网段」→ 国内流量根本不进隧道，天然走本机网络；
 *   - 因此不需要 protect()/SO_MARK，也不存在「直连又被 TUN 抓回去」的死循环。
 *
 * API 33+ 有 excludeRoute()，可以直接「全量路由 + 排除国内」，路由条数只要 1249；
 * 低版本用「正向下发国外网段」，2344 条。两者互斥。
 */
object CidrRouteTable {

    private const val TAG = "CidrRouteTable"

    /** 国内网段（/16 粗化后 1249 条） */
    private val chinaCache = ArrayList<String>(1300)

    /** 国外网段（0.0.0.0/0 减去国内后的补集，2344 条） */
    private val foreignCache = ArrayList<String>(2400)

    private const val CHINA_ASSET = "china_cidr.txt"
    private const val FOREIGN_ASSET = "foreign_cidr.txt"

    @Synchronized
    fun china(context: Context): List<String> {
        if (chinaCache.isEmpty()) {
            chinaCache.addAll(load(context, CHINA_ASSET))
        }
        return chinaCache
    }

    @Synchronized
    fun foreign(context: Context): List<String> {
        if (foreignCache.isEmpty()) {
            foreignCache.addAll(load(context, FOREIGN_ASSET))
        }
        return foreignCache
    }

    private fun load(context: Context, name: String): List<String> {
        val out = ArrayList<String>(2600)
        try {
            context.assets.open(name).bufferedReader().useLines { lines ->
                lines.forEach { raw ->
                    val line = raw.trim()
                    if (line.isNotEmpty() && !line.startsWith("#")) {
                        out.add(line)
                    }
                }
            }
        } catch (t: Throwable) {
            Log.w(TAG, "读取分流数据失败: $name", t)
        }
        return out
    }

    /** 粗略校验一条 "ip/len" 是否可解析，失败的路由直接跳过，避免 establish() 整体抛异常。 */
    fun splitCidr(cidr: String): Pair<String, Int>? {
        val idx = cidr.lastIndexOf('/')
        if (idx <= 0 || idx == cidr.length - 1) return null
        val addr = cidr.substring(0, idx).trim()
        val len = cidr.substring(idx + 1).trim().toIntOrNull() ?: return null
        if (addr.isEmpty() || len !in 0..32) return null
        // 只接受 IPv4 点分十进制
        val parts = addr.split('.')
        if (parts.size != 4) return null
        for (p in parts) {
            val v = p.toIntOrNull() ?: return null
            if (v !in 0..255) return null
        }
        return addr to len
    }
}