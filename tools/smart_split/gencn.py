#!/usr/bin/env python3
"""把 APNIC delegated 数据里的 CN IPv4 段合并成最小 CIDR 列表，并写出 Kotlin 资源片段。"""
import ipaddress
import sys


def load_cn_v4(path):
    nets = []
    with open(path, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            parts = line.strip().split('|')
            if len(parts) < 7:
                continue
            registry, cc, rtype, start, value = parts[0], parts[1], parts[2], parts[3], parts[4]
            if registry != 'apnic' or cc != 'CN' or rtype != 'ipv4':
                continue
            try:
                count = int(value)
                base = int(ipaddress.IPv4Address(start))
                # APNIC 给的是"总数"，转成等价的 CIDR 前缀长度
                prefix = 32 - (count.bit_length() - 1)
                if count & (count - 1) != 0:
                    # 非 2 的幂，拆成多个
                    remaining = count
                    cur = base
                    while remaining > 0:
                        size = 1 << (remaining.bit_length() - 1)
                        if size > remaining:
                            size >>= 1
                        p = 32 - (size.bit_length() - 1)
                        nets.append(ipaddress.ip_network((cur, p), strict=False))
                        cur += size
                        remaining -= size
                    continue
                nets.append(ipaddress.ip_network((base, prefix), strict=False))
            except Exception as e:
                print('skip', line.strip(), e, file=sys.stderr)
    return nets


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else 'apnic.txt'
    raw = load_cn_v4(path)
    print('原始 CN IPv4 段数:', len(raw))
    merged = list(ipaddress.collapse_addresses(raw))
    merged.sort(key=lambda n: (int(n.network_address), n.prefixlen))
    print('合并后最小 CIDR 数:', len(merged))
    addrs = sum(n.num_addresses for n in merged)
    print('覆盖地址数: %d (%.2f 个 A 类 / %.3f 亿)' % (addrs, addrs / 16777216, addrs / 1e8))

    # 同时统计这些段的地址空间占比
    with open('cn_v4_routes.txt', 'w') as f:
        for n in merged:
            f.write('%s/%d\n' % (n.network_address, n.prefixlen))
    print('已写出 cn_v4_routes.txt')
    print('前 5 条:', [str(n) for n in merged[:5]])
    print('后 5 条:', [str(n) for n in merged[-5:]])


if __name__ == '__main__':
    main()