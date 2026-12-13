package main

// DNS 拦截与按域名分流（方案 B 核心）。
//
// ## 为什么必须放在内核里
//
// Android 的 VpnService.Builder.addDnsServer(ip) **只能填 IP，不能填端口**。
// 于是想用「进程内起一个 127.0.0.1:53 的 DNS 代理」，就必须抢到 53 端口。
// 而普通应用在 Android 上没有 CAP_NET_BIND_SERVICE，必然绑不上：
//
//	[proxy]    启动 127.0.0.1:42740（期望 53）
//	[split]    只能绑到 42740 而非 53，放弃启用，退回多 DNS 列表
//	[dnsfinal] 未启用代理，下发 DNS=[223.5.5.5, ...]   ← 全程被国内 DNS 污染
//
// 这就是 v1.5.2 从未真正生效的原因 —— 不是设备问题，是方案本身不成立。
//
// ## 正确做法
//
// 下发的 DNS 指向一个**保留段里的虚拟地址**（198.18.0.1，RFC 2544 基准测试段）。
// 智能分流本来就 addRoute("0.0.0.0", 0) 把全部流量收进隧道，所以这个地址不需要
// 真实存在 —— 只要包会被写进 tun 就够。内核在 tun 的上行咽喉处认出
// 「UDP 且 dstPort == 53」的包，就地解析，再构造应答写回 tun。
//
// 这条路完全不碰特权端口，也不需要外部进程，行为与 mihomo 的
// `dns-hijack: any:53` 同构。
//
// ## 为什么是在这里拦截（而不是在 Kotlin 侧）
//
// tun fd 在 establish() 之后被 detachFd() 交给 Go，所有权已经转移。
// Kotlin 再 read 同一个 fd 就是和内核抢包，两边都会被切碎。
// 唯一正确的拦截点是 tun 设备的 Read/Write 咽喉：
//
//	muxTunDevice.Read   ← 所有上行包（real.Read + netstack）都汇到 uplinkCh
//	muxTunDevice.Write  ← 所有下行包（TryDeliverDownlink 优先，其余下沉 real.Write）
//
// 在这两处加钩子，不存在「只截到一半」的可能。
//
// ## 分流口径
//
// 复用 Kotlin 侧同一份域名后缀表（由 VegshSetDnsIntercept 注入，306 条）：
//   - 命中后缀 → 问国内 DNS（223.5.5.5 等），直连出口，就近解析；
//   - 未命中   → 经隧道问 1.1.1.1 / 8.8.8.8，物理上碰不到国内 DNS，拿不到污染记录。
//
// 这一条正是「GitHub 能连、Google 连不上」的解法：GitHub 只是被封 IP 不被污染，
// 而 Google 的域名被国内 DNS 返回假 A 记录（185.45.5.5 那类），
// 假 IP 又被路由判成「国外」送进隧道，最后连假服务器超时。

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// dnsVirtualAddr 是下发给系统的「DNS 服务器地址」。
	//
	// 用 198.18.0.0/15（RFC 2544）而不是随便挑的公网 IP：
	//   - 该段是保留段，正常不会有真实主机，误伤概率极低；
	//   - 已核对 SmartSplitRoutes.kt 的 5499 条 CN v4 路由，不含此段，
	//     因此不会被 excludeRoute 踢出隧道（一旦被踢出，包就绕过内核，拦截失效）。
	dnsVirtualAddr = "198.18.0.1"

	// dnsVirtualAddrV6 预留给 IPv6 下发（当前未启用，保持与 v4 同构）。
	dnsVirtualAddrV6 = "fd00:198:18::1"

	dnsUpstreamPort = 53
	dnsQueryTimeout = 5 * time.Second

	// --- DoH（DNS over HTTPS，RFC 8484）相关常量（v1.5.5）---

	// dohQueryTimeout 单次 DoH 查询超时。
	//
	// 比明文 UDP 的 5s 短：UDP 是「发出去等一条应答」，超时基本等于失败；
	// DoH 要建 TCP + TLS 握手 + HTTP 往返，链路上每一步都可能慢，
	// 给 6s 是为了容忍跨国节点的高 RTT，但也不能太长，
	// 否则系统侧 DNS 会先超时，user 体感就是「网页一直转圈」。
	dohQueryTimeout = 6 * time.Second

	// dohMaxResponseBytes DoH 应答体上限（DNS 报文理论上最大 64KB）。
	dohMaxResponseBytes = 64 * 1024

	// dohContentType 是 RFC 8484 规定的唯一合法请求/应答媒体类型。
	dohContentType = "application/dns-message"
)

// dohEndpoint 描述一个 DoH 上游。
type dohEndpoint struct {
	// host 用于 TLS SNI 与 HTTP Host 头，必须是域名（不能是 IP），
	// 否则证书校验通不过。
	host string
	// bootstrapIP 该 DoH 服务器自身的 IP。
	//
	// 为什么必须写死 IP：DoH 解决的是「解析域名」这件事本身，
	// 如果要先解析 DoH 服务器自己的域名才能连它，就形成循环依赖，
	// 而且在被污染的网络里这个前置解析同样会拿到假地址。
	// 因此这里直接用 IP 建连，host 只用于 SNI / Host。
	bootstrapIP string
	// path DoH 接口路径。
	path string
}

// dohEndpoints 国外域名经隧道使用的 DoH 上游（按顺序尝试）。
//
// 全部走 HTTPS/443：隧道里 TCP 443 出站是已有的成熟链路
// （PingActiveTunnelGoogle204 就是用 mux.tnet 拨 TCP 443 + TLS 访问
// www.google.com/generate_204，能稳定通过），而明文 UDP 53 拿回的应答
// 真假无法保证 —— 这正是 v1.5.4 里「解析成功但 Google 打不开」的原因。
//
// 选 Cloudflare 为主、Google 为备：两者都有到国内的直连优化，
// 且都提供 RFC 8484 标准接口，不依赖 ECS 之类的非标准扩展。
var dohEndpoints = []dohEndpoint{
	{host: "cloudflare-dns.com", bootstrapIP: "1.1.1.1", path: "/dns-query"},
	{host: "dns.google", bootstrapIP: "8.8.8.8", path: "/dns-query"},
}

// dohTestRootCAs 仅供单元测试注入自签证书池；生产环境恒为 nil。
//
// 之所以留这个变量而不是在测试里直接改系统根证书：
// 收紧到「一个可注入的 RootCAs」能保证生产路径永远是
// 「用系统根证书做完整校验」，不存在被误配置成跳过校验的风险。
var dohTestRootCAs *x509.CertPool

// dnsInterceptConfig 由 Kotlin 侧通过 VegshSetDnsIntercept 注入。
type dnsInterceptConfig struct {
	// cnServers 国内上游 DNS（直连出口查询）。
	cnServers []string
	// foreignServers 国外上游 DNS（经隧道查询，防污染）。
	foreignServers []string
	// cnSuffixes 国内域名后缀表，语义与 Clash 的 DOMAIN-SUFFIX 一致。
	cnSuffixes map[string]struct{}
}

var (
	// dnsCfg 当前生效配置；nil 表示拦截未启用，此时包一律原样放行。
	dnsCfg atomic.Pointer[dnsInterceptConfig]

	// dnsStats 供诊断输出使用。
	dnsIntercepted atomic.Int64
	dnsResolvedCn  atomic.Int64
	dnsResolvedFr  atomic.Int64
	dnsFailed      atomic.Int64
	dnsPassthrough atomic.Int64

	// dnsExitIP 内核直连出口使用的本机源地址（由 Kotlin 侧注入 tun 的 v4 地址）。
	// 留空时由系统路由决定。
	dnsExitIP atomic.Pointer[netip.Addr]

	// dnsLogFn 由 jni_bridge 注入，用于把诊断写进 DiagLog。
	dnsLogMu sync.RWMutex
	dnsLogFn func(string)

	// dnsLogRing 是 DNS 明细的环形缓冲（v1.5.5）。
	//
	// 为什么需要它：v1.5.4 里 dnsLogFn 从来没被注入过，导致单条 DNS 记录
	// 全部丢失，诊断文件只有统计数据，看不出「哪个域名解析成了哪个 IP」，
	// 也就无法区分「解析失败」和「解析成功但被污染」。
	//
	// 现在改为：Kotlin 侧定时调用 TakeDnsLogs 拉取，内核侧只负责堆积。
	// 走「拉」而不是「推」，是因为跨线程 JNI 回调（Go goroutine → Java）
	// 必须 AttachCurrentThread，出错就会整个进程崩溃，代价太高。
	dnsLogRingMu sync.Mutex
	dnsLogRing   []string
)

// dnsLogRingMax 环形缓冲上限。超出后丢弃最旧的，保证内存可控。
const dnsLogRingMax = 400

// SetDnsLogFunc 允许桥接层把内核侧日志回调到 Kotlin 的 DiagLog。
func SetDnsLogFunc(fn func(string)) {
	dnsLogMu.Lock()
	dnsLogFn = fn
	dnsLogMu.Unlock()
}

func dnsLog(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	dnsLogMu.RLock()
	fn := dnsLogFn
	dnsLogMu.RUnlock()
	if fn != nil {
		fn(line)
		return
	}
	// 没有回调时就进环形缓冲，等 Kotlin 侧来拉。
	dnsLogRingMu.Lock()
	if len(dnsLogRing) >= dnsLogRingMax {
		// 丢最旧的一半，避免每次 append 都做整体搬移
		drop := len(dnsLogRing) / 2
		dnsLogRing = append([]string(nil), dnsLogRing[drop:]...)
	}
	dnsLogRing = append(dnsLogRing, line)
	dnsLogRingMu.Unlock()
}

// TakeDnsLogs 取走当前累积的 DNS 明细并清空缓冲（供 Kotlin 侧定时拉取）。
//
// 返回按时间顺序排列的行，最多 dnsLogRingMax 条；无内容时返回空串。
func TakeDnsLogs() string {
	dnsLogRingMu.Lock()
	defer dnsLogRingMu.Unlock()
	if len(dnsLogRing) == 0 {
		return ""
	}
	out := strings.Join(dnsLogRing, "\n")
	dnsLogRing = nil
	return out
}

// SetDnsInterceptConfig 启用 / 更新 / 关闭 DNS 拦截。
//
// cnSuffixes 传空且 cnServers 为空时视为关闭拦截（包原样放行）。
func SetDnsInterceptConfig(cnServers, foreignServers, cnSuffixes []string, exitIP string) {
	if len(cnServers) == 0 && len(foreignServers) == 0 {
		dnsCfg.Store(nil)
		dnsLog("DNS 拦截已关闭，所有 DNS 包原样放行")
		return
	}
	cfg := &dnsInterceptConfig{
		cnServers:      append([]string(nil), cnServers...),
		foreignServers: append([]string(nil), foreignServers...),
		cnSuffixes:     make(map[string]struct{}, len(cnSuffixes)),
	}
	for _, s := range cnSuffixes {
		s = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(s, ".")))
		if s != "" {
			cfg.cnSuffixes[s] = struct{}{}
		}
	}
	if ip, err := netip.ParseAddr(strings.TrimSpace(exitIP)); err == nil {
		dnsExitIP.Store(&ip)
	} else {
		dnsExitIP.Store(nil)
	}
	dnsCfg.Store(cfg)
	dnsLog("DNS 拦截已启用：虚拟=%s 国内=%v 国外=%v 后缀=%d 条 出口源地址=%s",
		dnsVirtualAddr, cfg.cnServers, cfg.foreignServers, len(cfg.cnSuffixes), exitIP)
}

// DnsInterceptStats 返回一行诊断文本。
func DnsInterceptStats() string {
	return fmt.Sprintf(
		"DNS 拦截统计：拦截=%d 国内解析=%d 国外解析=%d 失败=%d 放行=%d",
		dnsIntercepted.Load(), dnsResolvedCn.Load(), dnsResolvedFr.Load(),
		dnsFailed.Load(), dnsPassthrough.Load(),
	)
}

// dnsEnabled 判断当前是否应拦截。
func dnsEnabled() bool {
	return dnsCfg.Load() != nil
}

// isDnsQueryPacket 判断一个上行包是否是需要接管的 DNS 查询。
//
// 只认：IPv4 UDP、目的端口 53、来源是 tun 内网地址（非内部 netstack 流）。
// 返回负载偏移；不匹配返回 false。
func isDnsQueryPacket(pkt []byte) (payloadOff int, ok bool) {
	if len(pkt) < 28 {
		return 0, false
	}
	if pkt[0]>>4 != 4 {
		return 0, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return 0, false
	}
	if pkt[9] != 17 { // UDP
		return 0, false
	}
	// 分片包不处理（DNS 查询几乎不会分片，交给系统）
	if frag := binary.BigEndian.Uint16(pkt[6:8]); frag&0x3fff != 0 {
		return 0, false
	}
	dstPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	if dstPort != dnsUpstreamPort {
		return 0, false
	}
	return ihl + 8, true
}

// buildDnsServfailPacket 构造一个 SERVFAIL 应答包（rcode=2）。
//
// 为什么需要它：下发列表里 198.18.0.1 排在第一位。如果拦截器解析失败却
// **什么都不回**，系统会一直等到该 DNS 超时（默认数秒）才尝试下一个，
// 整台设备的域名解析都会变慢——那比不启用还差。
// 因此解析失败时立刻回 SERVFAIL，系统会马上换下一个 DNS，用户几乎无感。
//
// SERVFAIL 应答 = 原始报文 + 头部 QR=1 / RA=1 / rcode=2，问题段原样保留，
// 且不附带任何回答记录（QDCOUNT 保持 1，ANCOUNT=0）。
func buildDnsServfailPacket(queryPkt []byte, queryOff int) ([]byte, bool) {
	if len(queryPkt) < queryOff+12 {
		return nil, false
	}
	payload := queryPkt[queryOff:]
	// 问题段长度：12 字节头 + 域名 + 4 字节（QTYPE/QCLASS）
	qEnd, ok := dnsQuestionEnd(payload)
	if !ok {
		return nil, false
	}
	respPayload := make([]byte, qEnd)
	copy(respPayload, payload[:qEnd])
	// QR=1（响应）、RD 沿用、RA=1、rcode=2（SERVFAIL）
	respPayload[2] = 0x80 | (payload[2] & 0x01)     // QR=1，保留 RD
	respPayload[3] = 0x80 | 0x02                    // RA=1，rcode=2
	binary.BigEndian.PutUint16(respPayload[4:6], 1) // QDCOUNT
	binary.BigEndian.PutUint16(respPayload[6:8], 0) // ANCOUNT
	binary.BigEndian.PutUint16(respPayload[8:10], 0)
	binary.BigEndian.PutUint16(respPayload[10:12], 0)
	return buildDnsResponsePacket(queryPkt, queryOff, respPayload)
}

// dnsQuestionEnd 返回 DNS 载荷中问题段结束位置（含 4 字节 QTYPE/QCLASS）。
func dnsQuestionEnd(payload []byte) (int, bool) {
	if len(payload) < 13 {
		return 0, false
	}
	i := 12
	for {
		if i >= len(payload) {
			return 0, false
		}
		l := int(payload[i])
		i++
		if l == 0 {
			break
		}
		if l&0xC0 == 0xC0 {
			// 压缩指针，2 字节
			if i+1 >= len(payload) {
				return 0, false
			}
			i += 1
			break
		}
		if l > 63 || i+l > len(payload) {
			return 0, false
		}
		i += l
	}
	if i+4 > len(payload) {
		return 0, false
	}
	return i + 4, true
}

// buildDnsResponsePacket 把 DNS 应答封装回一个「发回给原客户端」的 IP/UDP 包。
//
// 做法是对调原来的源/目的地址与端口，校验和重新计算。
func buildDnsResponsePacket(queryPkt []byte, queryOff int, answer []byte) ([]byte, bool) {
	if len(queryPkt) < queryOff || len(answer) == 0 {
		return nil, false
	}
	ihl := queryOff - 8
	if ihl < 20 {
		return nil, false
	}
	total := ihl + 8 + len(answer)
	buf := make([]byte, total)

	// IPv4 头：直接复制原头再对调地址，重置长度与校验和
	copy(buf[:ihl], queryPkt[:ihl])
	copy(buf[12:16], queryPkt[16:20]) // 源 <- 原目的
	copy(buf[16:20], queryPkt[12:16]) // 目的 <- 原源
	binary.BigEndian.PutUint16(buf[2:4], uint16(total))
	buf[8] = 64 // TTL
	buf[10], buf[11] = 0, 0
	binary.BigEndian.PutUint16(buf[10:12], ipv4Checksum(buf[:ihl]))

	// UDP 头：对调端口
	udp := buf[ihl:]
	copy(udp[0:2], queryPkt[ihl+2:ihl+4]) // 源端口 <- 原目的端口(53)
	copy(udp[2:4], queryPkt[ihl:ihl+2])   // 目的端口 <- 原源端口
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(answer)))
	udp[6], udp[7] = 0, 0 // UDP 校验和置 0（IPv4 下合法，接收端不校验）

	copy(udp[8:], answer)
	return buf, true
}

// ipv4Checksum 计算 IPv4 首部校验和。
func ipv4Checksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	if len(hdr)%2 != 0 {
		sum += uint32(hdr[len(hdr)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// extractDnsQName 从 DNS 查询报文里取出域名（小写、无尾点）。
func extractDnsQName(payload []byte) (string, bool) {
	if len(payload) < 13 {
		return "", false
	}
	qdCount := binary.BigEndian.Uint16(payload[4:6])
	if qdCount == 0 {
		return "", false
	}
	var sb strings.Builder
	off := 12
	// 压缩指针不应该出现在 question 段，但做防御性限制
	for i := 0; i < 128; i++ {
		if off >= len(payload) {
			return "", false
		}
		l := int(payload[off])
		off++
		if l == 0 {
			break
		}
		if l&0xc0 != 0 { // 压缩指针
			return "", false
		}
		if off+l > len(payload) {
			return "", false
		}
		if sb.Len() > 0 {
			sb.WriteByte('.')
		}
		sb.Write(payload[off : off+l])
		off += l
	}
	name := strings.ToLower(strings.TrimSuffix(sb.String(), "."))
	if name == "" {
		return "", false
	}
	return name, true
}

// shouldUseCnUpstream 按后缀表判断该域名该问国内还是国外 DNS。
//
// 语义与 Android 侧 CnDomainSuffixes 完全一致（Clash DOMAIN-SUFFIX）：
// 逐级去掉最前面的标签，任一级命中即判为国内。
func shouldUseCnUpstream(name string) bool {
	cfg := dnsCfg.Load()
	if cfg == nil || len(cfg.cnSuffixes) == 0 {
		return false
	}
	rest := name
	for {
		if _, ok := cfg.cnSuffixes[rest]; ok {
			return true
		}
		idx := strings.IndexByte(rest, '.')
		if idx < 0 {
			return false
		}
		rest = rest[idx+1:]
		if rest == "" {
			return false
		}
	}
}

// dnsQueryUDP 向指定服务器发一条 UDP DNS 查询并等待应答。
//
// dialer 为 nil 时走系统默认路由（国内直连出口）；
// 非 nil 时走该 dialer（隧道内部 netstack）。
func dnsQueryUDP(query []byte, server string, dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}) ([]byte, error) {
	addr := server
	if !strings.Contains(addr, ":") {
		addr = net.JoinHostPort(server, "53")
	}
	conn, err := func() (net.Conn, error) {
		if dialer != nil {
			ctx, cancel := context.WithTimeout(context.Background(), dnsQueryTimeout)
			defer cancel()
			return dialer.DialContext(ctx, "udp", addr)
		}
		return net.DialTimeout("udp", addr, dnsQueryTimeout)
	}()
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(dnsQueryTimeout))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	if n <= 0 {
		return nil, errors.New("空应答")
	}
	out := make([]byte, n)
	copy(out, buf[:n])
	return out, nil
}

// resolveViaTunnel 解析国外域名：**优先走隧道内 DoH，并保留明文 UDP 53 兜底**。
//
// ## 为什么不再默认用明文 UDP 53（v1.5.5 的关键改动）
//
// v1.5.4 的国外解析是「经隧道向 1.1.1.1:53 发明文 UDP」。诊断文件显示
// 「拦截=38 国外解析=36 失败=0」，机制上确实走了隧道、也确实收到了应答，
// 但用户体感是「Google 打不开、其他站点能开」。
//
// 关键反证来自代码自身：resolveGstaticIPv4 用的是**完全相同的隧道内 UDP 53
// 通道**，而依赖它的 Google 204 延迟测试能稳定通过 —— 说明这条通道本身可达，
// 问题出在**拿回来的应答内容**上。明文 UDP 53 在整条路径上没有任何完整性保护，
// 途中任何一跳都可以改写它而不被察觉，而 v1.5.4 又把单条明细日志丢了，
// 于是表现为「全部成功但解析结果不可用」。
//
// 所以这里改成代理软件（Clash / mihomo / sing-box）的标准做法：
// 国外解析走 **DoH over TLS(443)**，应答由 TLS 保证不可篡改；
// 隧道内 TCP 443 是已被 Google 204 验证过的成熟链路。
// 明文 UDP 53 仅作兜底，且失败/成功都会被明细日志记录下来。
func resolveViaTunnel(mux *TunnelMux, query []byte, servers []string) ([]byte, error) {
	if mux == nil {
		return nil, errors.New("隧道 mux 未就绪")
	}
	// 第一优先：DoH over 隧道内 TCP 443
	if ans, err := resolveViaDoh(mux, query); err == nil && len(ans) > 0 {
		return ans, nil
	} else if err != nil {
		dnsLog("DoH 全部上游失败：%v，回退明文 UDP 53", err)
	}
	// 兜底：明文 UDP 53（经隧道）。仍保留，避免 DoH 被单点封锁时整网解析瘫痪。
	var lastErr error
	for _, s := range servers {
		if ans, err := dnsQueryUDP(query, s, mux.tnet); err == nil && len(ans) > 0 {
			dnsLog("明文 UDP 兜底命中上游 %s", s)
			return ans, nil
		} else if err != nil {
			lastErr = err
		}
	}
	if lastErr == nil {
		lastErr = errors.New("无可用上游")
	}
	return nil, lastErr
}

// resolveViaDoh 依次尝试 dohEndpoints，用 RFC 8484 的方式经隧道取应答。
func resolveViaDoh(mux *TunnelMux, query []byte) ([]byte, error) {
	var lastErr error
	for _, ep := range dohEndpoints {
		ans, err := dohQuery(mux, ep, query)
		if err == nil && len(ans) > 0 {
			dnsLog("DoH %s 成功 => %s", ep.host, firstAnswerIP(ans))
			return ans, nil
		}
		if err != nil {
			lastErr = err
			dnsLog("DoH %s 失败：%v", ep.host, err)
		}
	}
	if lastErr == nil {
		lastErr = errors.New("DoH 无可用上游")
	}
	return nil, lastErr
}

// dohQuery 对单个 DoH 上游发起一次 RFC 8484 查询。
//
// 链路：mux.tnet 拨 TCP -> 1.1.1.1:443 -> TLS(SNI=cloudflare-dns.com)
//
//	-> POST /dns-query  Content-Type: application/dns-message
//
// 为什么用 POST 而不是 GET+base64url：
//   - POST 直接把原始 DNS 报文放进 body，不需要 base64，报文更短；
//   - GET 需要 URL 编码，长域名（如超长 CNAME 查询）容易踩到
//     中间设备对 URI 长度的限制；
//   - RFC 8484 规定服务器**必须**支持 POST，GET 是可选的。
//
// 这里手工写 HTTP 而不是用 net/http 的 Client：
// mux.tnet 提供的是 DialContext，构造 http.Client 需要额外的 Transport 配置，
// 而一次查询只需要一个请求，手写更直观，也避免 Transport 复用连接
// 带来的「隧道重建后连接池里挂着死连接」问题。
func dohQuery(mux *TunnelMux, ep dohEndpoint, query []byte) ([]byte, error) {
	return dohQueryDial(ep, query, mux.tnet.DialContext)
}

// dohDialFunc 是 dohQueryDial 所需的拨号能力。
//
// 单独抽出来是为了可测：真实的 mux.tnet 只能在 Android 上拿到，
// 单元测试里用本地 TLS 服务端冒充即可完整覆盖 RFC 8484 的
// 请求构造、状态码校验、Content-Type 校验与应答读取。
type dohDialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// dohQueryDial 用给定拨号能力对单个 DoH 上游发起一次 RFC 8484 查询。
func dohQueryDial(ep dohEndpoint, query []byte, dial dohDialFunc) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dohQueryTimeout)
	defer cancel()

	addr := net.JoinHostPort(ep.bootstrapIP, "443")
	rawConn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("拨号 %s 失败: %w", addr, err)
	}
	defer func() { _ = rawConn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	}

	// ServerName 必须是域名：用 IP 建连、域名做 SNI，这是 DoH bootstrap 的标准姿势。
	tlsCfg := &tls.Config{
		ServerName: ep.host,
		MinVersion: tls.VersionTLS12,
	}
	// dohTestRootCAs 只在单元测试里被设为自签证书池；生产环境恒为 nil，
	// 走系统根证书校验。留这个口子是为了让测试能覆盖「TLS 成功 + HTTP 语义校验」，
	// 而不是只测到握手失败就返回。
	if dohTestRootCAs != nil {
		tlsCfg.RootCAs = dohTestRootCAs
	}
	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("TLS 握手失败: %w", err)
	}
	defer func() { _ = tlsConn.Close() }()

	// 构造 HTTP/1.1 请求体
	var req bytes.Buffer
	req.WriteString("POST " + ep.path + " HTTP/1.1\r\n")
	req.WriteString("Host: " + ep.host + "\r\n")
	req.WriteString("User-Agent: vegsh/1.5.5\r\n")
	req.WriteString("Accept: " + dohContentType + "\r\n")
	req.WriteString("Content-Type: " + dohContentType + "\r\n")
	req.WriteString("Content-Length: " + strconv.Itoa(len(query)) + "\r\n")
	req.WriteString("Connection: close\r\n")
	req.WriteString("\r\n")
	req.Write(query)

	if _, err := tlsConn.Write(req.Bytes()); err != nil {
		return nil, fmt.Errorf("写入请求失败: %w", err)
	}

	br := bufio.NewReader(tlsConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
	if err != nil {
		return nil, fmt.Errorf("读取响应失败: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP 状态 %d", resp.StatusCode)
	}
	// RFC 8484：应答必须是 application/dns-message。
	// 中间设备塞进来的门户页/错误页会在这里被挡掉，
	// 这一点比明文 UDP 强得多 —— 后者无法区分「DNS 应答」和「任意 40 字节垃圾」。
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(strings.ToLower(ct), dohContentType) {
		return nil, fmt.Errorf("Content-Type 非 DNS 报文: %q", ct)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, dohMaxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("读取应答体失败: %w", err)
	}
	if len(body) < 12 {
		return nil, fmt.Errorf("应答过短: %d 字节", len(body))
	}
	return body, nil
}

// resolveDirect 走系统默认路由（国内直连）解析。
func resolveDirect(query []byte, servers []string) ([]byte, error) {
	var lastErr error
	for _, s := range servers {
		if ans, err := dnsQueryUDP(query, s, nil); err == nil && len(ans) > 0 {
			return ans, nil
		} else if err != nil {
			lastErr = err
		}
	}
	if lastErr == nil {
		lastErr = errors.New("无可用上游")
	}
	return nil, lastErr
}

// HandleDnsQuery 处理一条被截获的 DNS 查询，返回可写回 tun 的完整 IP 包。
//
// 返回值 nil 表示不接管，调用方应把原包原样放行。
func HandleDnsQuery(mux *TunnelMux, pkt []byte, off int) []byte {
	cfg := dnsCfg.Load()
	if cfg == nil {
		return nil
	}
	payload := pkt[off:]
	if len(payload) < 12 {
		return nil
	}
	name, ok := extractDnsQName(payload)
	if !ok {
		// 解析不出域名（可能是反向查询等），不接管
		dnsPassthrough.Add(1)
		return nil
	}

	toCn := shouldUseCnUpstream(name)
	var (
		answer []byte
		err    error
	)
	if toCn {
		answer, err = resolveDirect(payload, cfg.cnServers)
		if err != nil && len(cfg.foreignServers) > 0 {
			// 国内上游失败时兜底走隧道，避免整站解析失败
			answer, err = resolveViaTunnel(mux, payload, cfg.foreignServers)
		}
		if err == nil {
			dnsResolvedCn.Add(1)
		}
	} else {
		answer, err = resolveViaTunnel(mux, payload, cfg.foreignServers)
		if err != nil && len(cfg.cnServers) > 0 {
			answer, err = resolveDirect(payload, cfg.cnServers)
		}
		if err == nil {
			dnsResolvedFr.Add(1)
		}
	}

	if err != nil || len(answer) == 0 {
		dnsFailed.Add(1)
		dnsLog("DNS 解析失败 %s（%s）：%v", name, groupLabel(toCn), err)
		// 关键：解析失败也必须回一个 SERVFAIL，而不是丢包。
		// 198.18.0.1 排在系统 DNS 列表首位，丢包会让系统等满超时才回退，
		// 整机解析变慢；回 SERVFAIL 则系统立刻换下一个 DNS。
		if sf, ok := buildDnsServfailPacket(pkt, off); ok {
			return sf
		}
		return nil
	}

	group := groupLabel(toCn)
	dnsLog("DNS %s → %s 成功 %s => %s", name, group, name, firstAnswerIP(answer))

	resp, ok := buildDnsResponsePacket(pkt, off, answer)
	if !ok {
		dnsPassthrough.Add(1)
		return nil
	}
	return resp
}

func groupLabel(toCn bool) string {
	if toCn {
		return "国内组"
	}
	return "国外组"
}

// firstAnswerIP 从 DNS 应答里取第一个 A/AAAA 记录，仅用于诊断。
func firstAnswerIP(pkt []byte) string {
	if len(pkt) < 12 {
		return "-"
	}
	qd := int(binary.BigEndian.Uint16(pkt[4:6]))
	an := int(binary.BigEndian.Uint16(pkt[6:8]))
	off := 12
	// 跳过 question
	for i := 0; i < qd; i++ {
		for {
			if off >= len(pkt) {
				return "-"
			}
			l := int(pkt[off])
			off++
			if l == 0 {
				break
			}
			if l&0xc0 != 0 {
				if off >= len(pkt) {
					return "-"
				}
				off++
				break
			}
			off += l
			if off > len(pkt) {
				return "-"
			}
		}
		off += 4 // type + class
		if off > len(pkt) {
			return "-"
		}
	}
	// 遍历 answer
	for i := 0; i < an; i++ {
		if off >= len(pkt) {
			return "-"
		}
		l := int(pkt[off])
		if l&0xc0 != 0 {
			off += 2
		} else if l == 0 {
			off++
		} else {
			off += 1 + l
		}
		if off+10 > len(pkt) {
			return "-"
		}
		typ := binary.BigEndian.Uint16(pkt[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(pkt[off+8 : off+10]))
		off += 10
		if off+rdlen > len(pkt) {
			return "-"
		}
		switch typ {
		case 1: // A
			if rdlen == 4 {
				return net.IP(pkt[off : off+4]).String()
			}
		case 28: // AAAA
			if rdlen == 16 {
				return net.IP(pkt[off : off+16]).String()
			}
		}
		off += rdlen
	}
	return "-"
}

// StartDnsInterceptSweeper 定期输出统计，便于确认拦截是否真的在工作。
func StartDnsInterceptSweeper(stop <-chan struct{}) {
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if !dnsEnabled() {
					continue
				}
				if dnsIntercepted.Load() > 0 {
					dnsLog("%s", DnsInterceptStats())
				}
			}
		}
	}()
}
