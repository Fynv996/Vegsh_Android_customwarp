package com.vegsh.vpn.vpn

import android.util.Log
import com.vegsh.vpn.data.CnDomainSuffixes
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * 智能分流的本地 DNS 分流代理：**按域名**决定这条查询问国内 DNS 还是国外 DNS。
 * 与 Clash / FlClash（mihomo）的 `dns.nameserver-policy` 是同一套思路。
 *
 * ## 为什么需要它（实测根因）
 *
 * 只按目标 IP 分流时，DNS 解析这一步是失控的，而它恰恰决定了后面走哪条路。
 * 国内 DNS 对被污染的域名返回的**不是超时，而是一个假的 A 记录**，
 * 系统看到有结果就不再去问列表里的下一个 DNS：
 *
 * | 域名 | 223.5.5.5 返回 | 真伪 |
 * |---|---|---|
 * | www.google.com | 185.45.5.35 | 假 |
 * | www.youtube.com | 174.132.167.2 | 假 |
 * | chatgpt.com | 202.160.130.6 | 假 |
 * | github.com | 20.247.166.64 | 真 |
 * | www.baidu.com | 183.2.172.177 | 真 |
 *
 * 用 TLS 加密的 DoT（853 端口）查同一个 DNS，google 返回的还是 185.45.5.35
 * —— 假记录是国内 DNS 服务端自己给的，不是中间人劫持，换加密协议绕不过去。
 *
 * 假 IP 不在国内网段内 → 被判「国外」→ 进隧道 → 连假服务器 → 超时。
 * 这就是「GitHub 能连、Google 连不上」的原因，也是 14 个站点集体超时的原因。
 * 系统级的「多 DNS 顺序回退」在这里天然失效，因为根本没有「失败」能触发回退。
 *
 * ## 怎么做的
 *
 * 把自己注册成 VPN 的 DNS 服务器（`VpnService.Builder.addDnsServer("127.0.0.1")`），
 * 系统把所有查询发到本机 53，这里按域名分派：
 *
 * - **国内域名** → 直接 UDP 问 223.5.5.5 / 119.29.29.29 / 114.114.114.114。
 *   本应用在智能分流下被 `addDisallowedApplication` 排除，这些查询直连物理网络，
 *   就近解析拿到国内 CDN 地址；该地址在排除表里，于是业务流量也走本机出口，延迟最低。
 * - **其它域名** → 问 1.1.1.1 / 8.8.8.8，但 socket 先经 `vpnSocketBinder` 绑到 VPN 网络，
 *   包因此写进 tun、由内核（gVisor 网络栈）从节点送出，拿到未被污染的真实地址。
 *
 * `addDisallowedApplication` 只影响本应用 socket 的**默认**出口，
 * 用 `Network.bindSocket` 可以针对单个 socket 覆盖它 —— 所以国外查询能单独进隧道，
 * 而本应用其它连接和内核自身的出站 socket 都不受影响，不存在自环风险。
 *
 * ## 端口约束
 *
 * `addDnsServer` 只接受 IP，端口由系统固定为 53，所以本代理**必须绑上 53**。
 * Android 的 `ip_unprivileged_port_start` 通常为 0，非 root 应用绑 53 是允许的；
 * 若该设备不允许，`start()` 会退化为随机端口并返回非 53 的值，
 * 调用方据此放弃启用，整套行为退回 v1.5.1（多 DNS 列表）。
 *
 * ## 失败策略
 *
 * 国外查询如果绑不上隧道网络，**不做直连兜底**：直连必然拿到被污染的假地址，
 * 那会让上层以为解析成功、然后去连假服务器，比直接失败更糟。
 * 这里选择「不回包」，让客户端超时，并由系统回落到下一台 DNS
 * （调用方会把 1.1.1.1 / 8.8.8.8 作为后备一起下发，它们走隧道是干净的）。
 */
class DnsSplitProxy(
    /** 国内上游 DNS。 */
    private val cnServers: List<String>,
    /** 国外上游 DNS（需经隧道查询，避免被污染）。 */
    private val foreignServers: List<String>,
    /**
     * 把 socket 绑到 VPN 网络，返回 true 表示绑定成功；null 表示当前没有隧道。
     * 由 VegshVpnService 注入（内部是 Network.bindSocket）。
     */
    private val vpnSocketBinder: ((DatagramSocket) -> Boolean)? = null
) {
    companion object {
        private const val TAG = "DnsSplitProxy"
        /** 国内 UDP 上游超时。 */
        private const val CN_TIMEOUT_MS = 2500
        /** 国外 UDP 上游超时，多一个节点 RTT。 */
        private const val FOREIGN_TIMEOUT_MS = 4000
        /** 并发处理上限。 */
        private const val MAX_PARALLEL = 32
        /** DNS 端口，由系统固定。 */
        const val DNS_PORT = 53
        /** 收包缓冲：留足 EDNS0 上限，避免大应答被截断。 */
        private const val MAX_PACKET = 4096
    }

    @Volatile
    private var running = false

    private var socket: DatagramSocket? = null
    private var worker: Thread? = null

    /** 绑定后的本地端口；未启动时为 0。 */
    @Volatile
    var localPort: Int = 0
        private set

    private val inFlight = AtomicInteger(0)
    private val totalQueries = AtomicLong(0)
    private val cnQueries = AtomicLong(0)
    private val foreignQueries = AtomicLong(0)
    private val failures = AtomicLong(0)
    private val bindFailures = AtomicLong(0)

    /**
     * 启动代理，返回实际绑定的端口。
     *
     * 优先绑 53；绑不上则退化为随机端口，此时 [localPort] != 53，
     * 调用方应当放弃启用（`addDnsServer` 无法指定端口）。
     */
    fun start(preferredPort: Int = DNS_PORT): Int {
        if (running) return localPort
        val loopback = InetAddress.getByName("127.0.0.1")
        var s: DatagramSocket? = null
        var bound = 0
        if (preferredPort > 0) {
            try {
                val cand = DatagramSocket(preferredPort, loopback)
                // 必须显式设成收发混合，否则某些 ROM 上只读不写
                cand.soTimeout = 0
                s = cand
                bound = preferredPort
            } catch (t: Throwable) {
                Log.w(TAG, "绑定 127.0.0.1:$preferredPort 失败：${t.message}")
                s = null
            }
        }
        if (s == null) {
            s = DatagramSocket(0, loopback)
            s.soTimeout = 0
            bound = s.localPort
        }
        socket = s
        localPort = bound
        running = true
        worker = Thread({ loop() }, "dns-split-proxy").apply {
            isDaemon = true
            start()
        }
        DiagLog.logNow(
            "proxy",
            "启动 127.0.0.1:$bound（期望 $preferredPort）国内=$cnServers 国外=$foreignServers"
        )
        return bound
    }

    fun stop() {
        if (!running && socket == null) return
        running = false
        runCatching { socket?.close() }
        socket = null
        worker = null
        localPort = 0
        Log.i(TAG, "代理已停止：${statsLine()}")
    }
    /** 供日志 / 状态用的一行统计。 */
    fun statsLine(): String =
        "共 $totalQueries · 国内 $cnQueries · 国外 $foreignQueries · 绑隧道失败 $bindFailures · 无应答 $failures"

    private fun loop() {
        val buf = ByteArray(MAX_PACKET)
        while (running) {
            val s = socket ?: break
            val pkt = DatagramPacket(buf, buf.size)
            try {
                s.receive(pkt)
            } catch (_: Throwable) {
                if (!running) break
                continue
            }
            if (pkt.length < 12) continue
            val raw = pkt.data.copyOfRange(pkt.offset, pkt.offset + pkt.length)
            val client = pkt.socketAddress as? InetSocketAddress ?: continue
            if (inFlight.get() >= MAX_PARALLEL) {
                failures.incrementAndGet()
                continue
            }
            inFlight.incrementAndGet()
            Thread({
                try {
                    handle(raw, client)
                } catch (t: Throwable) {
                    failures.incrementAndGet()
                    Log.w(TAG, "处理查询失败：${t.message}")
                } finally {
                    inFlight.decrementAndGet()
                }
            }, "dns-q").apply { isDaemon = true }.start()
        }
    }

    private fun handle(raw: ByteArray, client: InetSocketAddress) {
        totalQueries.incrementAndGet()
        val qname = extractQName(raw)
        val toCnGroup = shouldUseCnGroup(qname)

        val answer = if (toCnGroup) {
            cnQueries.incrementAndGet()
            queryUpstreams(raw, cnServers, CN_TIMEOUT_MS, useVpn = false)
        } else {
            foreignQueries.incrementAndGet()
            queryUpstreams(raw, foreignServers, FOREIGN_TIMEOUT_MS, useVpn = true)
        }

        if (answer == null) {
            failures.incrementAndGet()
            DiagLog.log("dns", "无应答 $qname（${if (toCnGroup) "国内" else "国外"}）")
            return
        }
        DiagLog.log(
            "dns",
            "$qname → ${if (toCnGroup) "国内组" else "国外组"} 成功 $qname => ${firstAnswerIp(answer)}"
        )
        runCatching {
            socket?.send(DatagramPacket(answer, answer.size, client.address, client.port))
        }
    }

    /**
     * 从应答里取出第一个 A / AAAA 记录，用于诊断「解析出的到底是不是污染地址」。
     * 拿不到就返回 "-"。
     */
    private fun firstAnswerIp(pkt: ByteArray): String {
        return try {
            if (pkt.size < 12) return "-"
            val anCount = ((pkt[6].toInt() and 0xFF) shl 8) or (pkt[7].toInt() and 0xFF)
            if (anCount < 1) return "-"
            var pos = 12
            // 跳过 question
            val qd = ((pkt[4].toInt() and 0xFF) shl 8) or (pkt[5].toInt() and 0xFF)
            for (i in 0 until qd) {
                while (pos < pkt.size) {
                    val len = pkt[pos].toInt() and 0xFF
                    if (len == 0) { pos++; break }
                    if (len and 0xC0 != 0) { pos += 2; break }
                    pos += len + 1
                }
                pos += 4 // qtype + qclass
            }
            // 解析第一个 answer
            if (pos + 10 > pkt.size) return "-"
            if (pkt[pos].toInt() and 0xC0 != 0) pos += 2 else { while (pos < pkt.size && pkt[pos].toInt() != 0) pos++; pos++ }
            if (pos + 10 > pkt.size) return "-"
            val type = ((pkt[pos].toInt() and 0xFF) shl 8) or (pkt[pos + 1].toInt() and 0xFF)
            val rdLen = ((pkt[pos + 8].toInt() and 0xFF) shl 8) or (pkt[pos + 9].toInt() and 0xFF)
            val rdStart = pos + 10
            if (rdStart + rdLen > pkt.size) return "-"
            when (type) {
                1 -> if (rdLen == 4) {
                    "${pkt[rdStart].toInt() and 0xFF}.${pkt[rdStart + 1].toInt() and 0xFF}." +
                        "${pkt[rdStart + 2].toInt() and 0xFF}.${pkt[rdStart + 3].toInt() and 0xFF}"
                } else "-"
                28 -> if (rdLen == 16) {
                    (0 until 8).joinToString(":") {
                        Integer.toHexString(
                            ((pkt[rdStart + it * 2].toInt() and 0xFF) shl 8) or
                                (pkt[rdStart + it * 2 + 1].toInt() and 0xFF)
                        )
                    }
                } else "-"
                else -> "-"
            }
        } catch (_: Throwable) {
            "-"
        }
    }

    /**
     * 判定该走国内组还是国外组。
     *
     * - 命中国内域名后缀表 → 国内组。
     * - 不含点的单标签名、`.arpa` 反向解析 → 国内组（这类查询只有本地 DNS 答得快且准）。
     * - 其它 → 国外组（必须进隧道拿干净结果）。
     */
    private fun shouldUseCnGroup(qname: String?): Boolean {
        if (qname == null) return false
        if (qname.endsWith(".arpa")) return true
        if (!qname.contains('.')) return true
        return CnDomainSuffixes.isCnDomain(qname)
    }

    /**
     * 组内全部并发发出，取最先回来的有效应答。
     *
     * 组内各服务器理论上都能给出正确结果（国内组 / 国外组各自纯净），
     * 所以并发不会把污染答案和真实答案混在一起 —— 这正是分组的意义。
     *
     * 注意：必须等**所有子查询都结束**才判定失败，不能用「已派发数量」当完成数量，
     * 否则会在首个 100ms 轮询后就误判无应答。
     */
    private fun queryUpstreams(
        query: ByteArray,
        servers: List<String>,
        timeoutMs: Int,
        useVpn: Boolean
    ): ByteArray? {
        if (servers.isEmpty()) return null
        val results = LinkedBlockingQueue<ByteArray>()
        val finished = AtomicInteger(0)
        val n = servers.size

        for (server in servers) {
            Thread({
                try {
                    val r = udpQuery(query, server, timeoutMs, useVpn)
                    if (r != null) results.offer(r)
                } catch (_: Throwable) {
                } finally {
                    finished.incrementAndGet()
                }
            }, "dns-up").apply { isDaemon = true }.start()
        }

        val deadline = System.currentTimeMillis() + timeoutMs + 800L
        while (System.currentTimeMillis() < deadline) {
            val r = results.poll(100, TimeUnit.MILLISECONDS)
            if (r != null) return r
            if (finished.get() >= n) {
                return results.poll()
            }
        }
        return results.poll()
    }

    private fun udpQuery(query: ByteArray, server: String, timeoutMs: Int, useVpn: Boolean): ByteArray? {
        var s: DatagramSocket? = null
        try {
            s = DatagramSocket()
            s.soTimeout = timeoutMs
            val addr = InetAddress.getByName(server)
            if (useVpn) {
                // 国内查询走物理网络（近、快）；国外查询必须进隧道，否则一定拿到污染地址。
                val binder = vpnSocketBinder
                if (binder == null) {
                    bindFailures.incrementAndGet()
                    DiagLog.log("bind", "binder 为 null（未注入），放弃查询 $server")
                    return null
                }
                if (!binder(s)) {
                    bindFailures.incrementAndGet()
                    DiagLog.log("bind", "bindSocket 失败，放弃查询 $server")
                    return null
                }
            }
            s.send(DatagramPacket(query, query.size, addr, 53))

            // 事务 ID 不匹配的包是迟到 / 错配的，丢掉继续等到超时，
            // 不能因为收到一个杂包就整条查询失败。
            val tid0 = query[0]
            val tid1 = query[1]
            val buf = ByteArray(MAX_PACKET)
            val until = System.currentTimeMillis() + timeoutMs
            while (true) {
                val left = until - System.currentTimeMillis()
                if (left <= 0) return null
                s.soTimeout = left.toInt().coerceAtLeast(1)
                val resp = DatagramPacket(buf, buf.size)
                try {
                    s.receive(resp)
                } catch (_: java.net.SocketTimeoutException) {
                    return null
                }
                if (resp.length < 12) continue
                if (resp.data[resp.offset] != tid0 || resp.data[resp.offset + 1] != tid1) continue
                return resp.data.copyOfRange(resp.offset, resp.offset + resp.length)
            }
        } catch (_: Throwable) {
            return null
        } finally {
            runCatching { s?.close() }
        }
    }

    /**
     * 从查询报文里取第一个 question 的名字（小写、不带末尾点）。结构异常返回 null。
     */
    private fun extractQName(pkt: ByteArray): String? {
        if (pkt.size < 13) return null
        val qdCount = ((pkt[4].toInt() and 0xFF) shl 8) or (pkt[5].toInt() and 0xFF)
        if (qdCount < 1) return null
        var pos = 12
        val sb = StringBuilder()
        var guard = 0
        while (pos < pkt.size) {
            if (guard++ > 128) return null
            val len = pkt[pos].toInt() and 0xFF
            if (len == 0) return if (sb.isEmpty()) null else sb.toString().lowercase()
            // 压缩指针（question 段理论上不会出现，防御性处理）
            if (len and 0xC0 != 0) return if (sb.isEmpty()) null else sb.toString().lowercase()
            pos++
            if (pos + len > pkt.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(pkt, pos, len, Charsets.UTF_8))
            pos += len
        }
        return null
    }
}
