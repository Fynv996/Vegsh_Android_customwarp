# 智能分流（国内直连本机 IP，国外走节点）

## 这个模式做了什么

分应用代理页面新增第 4 个模式：**智能分流（国内直连本机IP，国外走节点）**。

它对所有应用统一生效，不再依赖勾选列表：

| 目标地址 | 走向 |
|---|---|
| 中国大陆 IP（APNIC 分配给 CN 的段） | 直连，走本机真实出口，用真实 IP |
| 国外 IP（其余所有地址） | 进入 VPN 隧道，走你选的节点 |
| 内网 10.x / 172.16-31.x / 192.168.x | 直连，不影响局域网、路由器、投屏 |
| 回环 127.x、链路本地 169.254.x、组播 224-239.x | 直连 |
| 运营商级 NAT 100.64/10 | 直连 |
| 所有 IPv6 | 直连（原因见下） |

## 实现原理（只有一条路可走）

内核 `libvegshcore.so` 是 Go 编译好的二进制（go1.25），没有源码，插不进分流判断。

唯一能下手的地方是 `VpnService.Builder` 的路由表：

- 原来：`builder.addRoute("0.0.0.0", 0)` —— 全部流量进隧道
- 现在：不加 `0.0.0.0/0`，只加 12052 条**国外**网段

Android 的路由规则是「隧道里没有匹配到路由的流量，交给系统默认网络」。所以国内 IP 自然就从本机出去了，不需要内核参与，也不需要 root。

## 数据来源与更新方法

镜像 APNIC 官方 `delegated-apnic-latest`，取 CN 的 ipv4 分配，做补集。

```bash
# 1. 拉最新分配数据
curl -o apnic.txt https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest

# 2. 提取 CN 段并合并成最小 CIDR（约 5499 条）
python3 tools/smart_split/gencn.py apnic.txt

# 3. 算补集，排除 CN + 内网/回环/组播/运营商 NAT（约 12052 条）
python3 tools/smart_split/genforeign.py

# 4. 生成 Kotlin 常量文件（分片规避 64KB 常量池上限）
python3 tools/smart_split/genkotlin.py
```

第 4 步会直接改写 `app/src/main/java/com/vegsh/vpn/data/SmartSplitRoutes.kt`。

## 为什么 IPv6 完全不接管

IPv6 是 2^128，没法像 IPv4 那样算「CN 的补集」表（枚举不出来）。

如果智能分流下照样把 `::/0` 路由进隧道，国内站点走 IPv6 时也会从节点出去，你看到的就是国外 IP，跟「国内走本机」正好相反。所以这个模式下 IPv6 有意留在系统默认网络，隧道只处理 IPv4 的国外段。

代价：国外纯 IPv6 站点会直连。实际影响不大，google/youtube 等都有 IPv4。

## 已知限制

1. **DNS 仍然走隧道**（连接时下发的 1.1.1.1 等）。国内域名解析会从节点出去，拿到的 CDN 结果可能不是国内最优。不影响「流量走本机」的判定，因为分流看的是目的 IP。
2. **路由条数接近 Android VPN 的 binder 事务上限**。12052 条经实测可通，但如果以后 APNIC 分配变动导致条数明显上涨，需要改成「CN 段 + 反转判断」的方案，或按地区裁剪。
3. **只在 IPv4 上实现分流**，原因见上。
