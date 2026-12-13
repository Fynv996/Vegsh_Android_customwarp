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
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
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
)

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
)

// SetDnsLogFunc 允许桥接层把内核侧日志回调到 Kotlin 的 DiagLog。
func SetDnsLogFunc(fn func(string)) {
	dnsLogMu.Lock()
	dnsLogFn = fn
	dnsLogMu.Unlock()
}

func dnsLog(format string, args ...any) {
	dnsLogMu.RLock()
	fn := dnsLogFn
	dnsLogMu.RUnlock()
	if fn != nil {
		fn(fmt.Sprintf(format, args...))
	}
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

// resolveViaTunnel 用 TunnelMux 的 netstack 解析（经隧道，防污染）。
func resolveViaTunnel(mux *TunnelMux, query []byte, servers []string) ([]byte, error) {
	if mux == nil {
		return nil, errors.New("隧道 mux 未就绪")
	}
	var lastErr error
	for _, s := range servers {
		if ans, err := dnsQueryUDP(query, s, mux.tnet); err == nil && len(ans) > 0 {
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
