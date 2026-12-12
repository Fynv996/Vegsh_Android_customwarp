#!/usr/bin/env python3
"""计算「需要进 VPN 隧道」的 IPv4 网段。

= 0.0.0.0/0 减去 (CN 段 ∪ 特殊用途段)

特殊用途段必须排除，否则风险很实在：
- 10/8、172.16/12、192.168/16 是内网，路由进隧道会直接访问不到路由器/局域网设备
- 127/8 回环、169.254/16 链路本地（mDNS、APIPA）
- 100.64/10 运营商级 NAT（国内移动网络大量在用）
- 224/4 组播、240/4 保留
"""
import ipaddress
from collections import Counter

MAX32 = 2 ** 32

SPECIAL = [
    '0.0.0.0/8',
    '10.0.0.0/8',
    '100.64.0.0/10',
    '127.0.0.0/8',
    '169.254.0.0/16',
    '172.16.0.0/12',
    '192.0.0.0/24',
    '192.0.2.0/24',
    '192.168.0.0/16',
    '198.18.0.0/15',
    '198.51.100.0/24',
    '203.0.113.0/24',
    '224.0.0.0/4',
    '240.0.0.0/4',
]


def read_nets(path):
    nets = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                nets.append(ipaddress.ip_network(line))
    return nets


def complement(nets):
    nets = sorted(nets, key=lambda n: (int(n.network_address), n.prefixlen))
    out = []
    cur = 0

    def emit(start, span):
        base = start
        remaining = span
        while remaining > 0:
            size = 1
            while size * 2 <= remaining and (base % (size * 2) == 0):
                size *= 2
            out.append(ipaddress.ip_network((base, 32 - (size.bit_length() - 1)), strict=False))
            base += size
            remaining -= size

    for n in nets:
        start = int(n.network_address)
        end = start + n.num_addresses
        if start > cur:
            emit(cur, start - cur)
        if end > cur:
            cur = end
    if cur < MAX32:
        emit(cur, MAX32 - cur)
    return out


def main():
    cn = read_nets('cn_v4_routes.txt')
    special = [ipaddress.ip_network(s) for s in SPECIAL]
    excl = list(ipaddress.collapse_addresses(cn + special))
    print('CN 段 %d + 特殊段 %d → 合并为 %d 条排除项' % (len(cn), len(special), len(excl)))

    out = complement(excl)
    merged = list(ipaddress.collapse_addresses(out))
    merged.sort(key=lambda n: (int(n.network_address), n.prefixlen))
    addrs = sum(n.num_addresses for n in merged)
    print('国外段(进隧道): %d 条, 覆盖 %d 地址 (%.2f%%)' % (len(merged), addrs, addrs * 100.0 / MAX32))

    c = Counter(n.prefixlen for n in merged)
    print('前缀长度分布:', dict(sorted(c.items())))

    with open('foreign_v4_routes.txt', 'w') as f:
        for n in merged:
            f.write('%s/%d\n' % (n.network_address, n.prefixlen))

    bad = [n for n in merged
           if n.overlaps(ipaddress.ip_network('127.0.0.0/8'))
           or n.overlaps(ipaddress.ip_network('192.168.0.0/16'))
           or n.overlaps(ipaddress.ip_network('10.0.0.0/8'))
           or n.overlaps(ipaddress.ip_network('172.16.0.0/12'))
           or n.overlaps(ipaddress.ip_network('100.64.0.0/10'))
           or n.overlaps(ipaddress.ip_network('224.0.0.0/4'))]
    print('特殊段污染检查:', 'OK 无污染' if not bad else ('失败 ' + str(bad[:5])))

    # 抽查几个代表性地址归属
    for probe in ['8.8.8.8', '1.1.1.1', '114.114.114.114', '223.5.5.5', '192.168.1.1', '10.0.0.1']:
        ip = ipaddress.ip_address(probe)
        in_tunnel = any(n.overlaps(ipaddress.ip_network(probe + '/32')) for n in merged)
        print('  %-16s -> %s' % (probe, '进隧道' if in_tunnel else '直连(本机IP)'))


if __name__ == '__main__':
    main()