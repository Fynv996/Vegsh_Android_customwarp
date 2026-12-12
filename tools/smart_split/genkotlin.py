#!/usr/bin/env python3
"""把 foreign_v4_routes.txt 生成 Kotlin 源文件（分片字符串常量，规避 64KB 常量池上限）。"""
import os

SRC = 'foreign_v4_routes.txt'
OUT = '/root/vegsh/Vegsh_Android-main/app/src/main/java/com/vegsh/vpn/data/SmartSplitRoutes.kt'
LINES_PER_CHUNK = 260
CN_COUNT = len([l for l in open('cn_v4_routes.txt') if l.strip()])

routes = [l.strip() for l in open(SRC) if l.strip()]
total = len(routes)
print('routes:', total, 'bytes ~', sum(len(r) + 1 for r in routes))

chunks = []
for i in range(0, total, LINES_PER_CHUNK):
    chunks.append(routes[i:i + LINES_PER_CHUNK])
print('chunks:', len(chunks), 'max chunk bytes:', max(sum(len(r) + 1 for r in c) for c in chunks))

body = '\n'.join('        """\n' + '\n'.join(c) + '\n""",' for c in chunks)

content = '''package com.vegsh.vpn.data

/**
 * 智能分流用的「国外 IPv4 网段表」。
 *
 * 数据来源：APNIC 官方 delegated-apnic-latest 里 CN 的 ipv4 分配（%d 条），
 * 取全集 0.0.0.0/0 减去 CN 段、以及内网/回环/组播等特殊用途段之后的补集，
 * 再用 ipaddress.collapse_addresses 合并成最小 CIDR，得到 %d 条。
 *
 * 这些网段 = 只有它们需要被路由进 VPN 隧道。
 * 不在表里的地址（国内 IP、192.168.x.x、10.x、127.x、组播）不会被路由进隧道，
 * Android 会把它们交给系统默认网络，也就是走本机自己的出口、用真实 IP。
 *
 * 为什么不在内核里做分流：
 * 内核 libvegshcore.so 是 Go 编译好的二进制（go1.25，无源码），插不进分流逻辑；
 * 唯一可用的下手处就是 VpnService.Builder 的路由表，这也是本方案的全部实现基础。
 *
 * 运行时开销：常量字符串惰性 split 一次，约 %d 条，之后只读缓存，不复解析。
 * 每片 %d 行是为了避开 JVM 单个字符串常量 64KB 的上限。
 */
object SmartSplitRoutes {

    /** 国外路由条数（编译期常量，不需要解析就能拿到，UI 里直接显示）。 */
    const val FOREIGN_COUNT = %d

    /** 数据来源里 CN 网段的条数，仅用于说明。 */
    const val CN_COUNT = %d

    private val CHUNKS = arrayOf(
%s
    )

    private val parsed: List<String> by lazy {
        val out = ArrayList<String>(FOREIGN_COUNT)
        for (chunk in CHUNKS) {
            for (line in chunk.lineSequence()) {
                val s = line.trim()
                if (s.isNotEmpty()) out.add(s)
            }
        }
        out
    }

    /** 需要路由进隧道的国外网段（"a.b.c.d/len" 形式），首次访问时解析一次。 */
    fun routes(): List<String> = parsed

    fun count(): Int = FOREIGN_COUNT
}
''' % (CN_COUNT, total, total, LINES_PER_CHUNK, total, CN_COUNT, body)

with open(OUT, 'w', encoding='utf-8') as f:
    f.write(content)

print('written:', OUT, os.path.getsize(OUT), 'bytes')