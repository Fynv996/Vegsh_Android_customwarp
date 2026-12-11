package com.vegsh.vpn.vpn

import android.content.Context
import android.util.Log

/**
 * 分流用的 CIDR 数据源。
 *
 * 数据来自 misakaio/chnroutes2，国内网段粗化到 /20 后再取精确补集：
 *   - 国内 2534 条，覆盖 2.87 亿个 IP（原始 3859 条覆盖 2.82 亿，几乎没有损失）
 *   - 国外 5786 条，并且已把私网/保留段（10/8、192.168/16、100.64/10 等）
 *     从国外网段里剔除，保证这些地址永远走本机直连
 *
 * 相比旧版（/16 粗化 + 手写补集算法）修正了两个真实缺陷：
 *   1. 旧版把国内网段一律扩到 /16，多判了 4800 万个地址为国内 —— 这些地址
 *      本该走节点却直连了，表现为「部分境外网站打不开/必须挂梯子才行」。
 *   2. 旧版补集算法不完整，国外只覆盖 92% 的地址空间（漏约 3.3 亿个 IP），
 *      且与国内网段存在重叠。低版本 Android 正向下发这条路由表时，
 *      落在这 8% 里的境外地址根本不会进隧道。
 *
 * 分流实现走 VpnService.Builder 的路由表，而不是在 Go 数据面做 socket 级绕过：
 *   - TUN 只接管「国外网段」→ 国内流量根本不进隧道，天然走本机网络；
 *   - 因此不需要 protect()/SO_MARK，也不存在「直连又被 TUN 抓回去」的死循环。
 *
 * API 33+ 有 excludeRoute()，可以「全量路由 + 排除国内」，下发 2534 条；
 * 低版本用「正向下发国外网段」，下发 5786 条。两者互斥。
 */
object CidrRouteTable {

    private const val TAG = "CidrRouteTable"

    private const val CHINA_ASSET = "china_cidr.txt"
    private const val FOREIGN_ASSET = "foreign_cidr.txt"

    /** 国内网段（/20 粗化后 2534 条） */
    @Volatile
    private var chinaCache: List<String>? = null

    /** 国外网段（精确补集，已剔除私网与保留段，共 5786 条） */
    @Volatile
    private var foreignCache: List<String>? = null

    @Synchronized
    fun china(context: Context): List<String> {
        chinaCache?.let { return it }
        val loaded = load(context, CHINA_ASSET)
        chinaCache = loaded
        return loaded
    }

    @Synchronized
    fun foreign(context: Context): List<String> {
        foreignCache?.let { return it }
        val loaded = load(context, FOREIGN_ASSET)
        foreignCache = loaded
        return loaded
    }

    private fun load(context: Context, name: String): List<String> {
        val out = ArrayList<String>(6200)
        try {
            context.assets.open(name).bufferedReader().useLines { lines ->
                lines.forEach { raw ->
                    val line = raw.trim()
                    if (line.isEmpty() || line.startsWith("#")) return@forEach
                    // 只收合法条目，脏数据会让 establish() 整体抛异常
                    if (splitCidr(line) != null) out.add(line)
                }
            }
        } catch (t: Throwable) {
            Log.w(TAG, "读取分流数据失败: $name", t)
        }
        Log.i(TAG, "分流数据 $name 载入 ${out.size} 条")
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
        // 规范化：去掉前导零，避免个别 ROM 的解析器把 "010" 当成八进制
        val normalized = parts.joinToString(".") { it.toInt().toString() }
        return normalized to len
    }
}