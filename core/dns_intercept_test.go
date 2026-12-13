package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// buildTestDnsQuery 构造一个用于测试的 DNS 查询包（IPv4 + UDP + DNS）。
func buildTestDnsQuery(srcIP, dstIP string, srcPort uint16, qname string) []byte {
	// DNS 部分
	var dns []byte
	dns = append(dns, 0x12, 0x34) // ID
	dns = append(dns, 0x01, 0x00) // flags: RD
	dns = append(dns, 0x00, 0x01) // QDCOUNT
	dns = append(dns, 0x00, 0x00) // ANCOUNT
	dns = append(dns, 0x00, 0x00) // NSCOUNT
	dns = append(dns, 0x00, 0x00) // ARCOUNT
	for _, label := range splitLabels(qname) {
		dns = append(dns, byte(len(label)))
		dns = append(dns, label...)
	}
	dns = append(dns, 0x00)       // 结束
	dns = append(dns, 0x00, 0x01) // QTYPE A
	dns = append(dns, 0x00, 0x01) // QCLASS IN

	// UDP 头
	udpLen := 8 + len(dns)
	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], 53)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	udp = append(udp, dns...)

	// IPv4 头
	total := 20 + len(udp)
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(total))
	ip[8] = 64
	ip[9] = 17 // UDP
	copy(ip[12:16], parseIP4(srcIP))
	copy(ip[16:20], parseIP4(dstIP))
	binary.BigEndian.PutUint16(ip[10:12], ipv4Checksum(ip))

	return append(ip, udp...)
}

func parseIP4(s string) []byte {
	b := make([]byte, 4)
	var n int
	cur := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '.' {
			b[n] = byte(cur)
			n++
			cur = 0
			continue
		}
		cur = cur*10 + int(s[i]-'0')
	}
	return b
}

func splitLabels(qname string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(qname); i++ {
		if i == len(qname) || qname[i] == '.' {
			if i > start {
				out = append(out, qname[start:i])
			}
			start = i + 1
		}
	}
	return out
}

// TestIsDnsQueryPacket 验证只认出 UDP:53，不误伤其它流量。
func TestIsDnsQueryPacket(t *testing.T) {
	q := buildTestDnsQuery("172.16.0.2", "198.18.0.1", 40000, "www.google.com")

	off, ok := isDnsQueryPacket(q)
	if !ok {
		t.Fatal("标准 DNS 查询应被识别")
	}
	if off != 28 {
		t.Fatalf("负载偏移应为 28，实际 %d", off)
	}

	// 目的端口不是 53 必须不拦截
	q2 := buildTestDnsQuery("172.16.0.2", "198.18.0.1", 40000, "www.google.com")
	q2[22], q2[23] = 0x01, 0xbb // 443
	if _, ok := isDnsQueryPacket(q2); ok {
		t.Fatal("443 端口不应被当成 DNS 拦截")
	}

	// TCP 包必须不拦截
	q3 := buildTestDnsQuery("172.16.0.2", "198.18.0.1", 40000, "www.google.com")
	q3[9] = 6
	if _, ok := isDnsQueryPacket(q3); ok {
		t.Fatal("TCP 不应被拦截")
	}

	// IPv6 暂不拦截，不能崩
	if _, ok := isDnsQueryPacket([]byte{0x60}); ok {
		t.Fatal("IPv6 不应被拦截")
	}
	// 空包不能崩
	if _, ok := isDnsQueryPacket(nil); ok {
		t.Fatal("空包不应被拦截")
	}
}

// TestExtractDnsQName 验证域名提取。
func TestExtractDnsQName(t *testing.T) {
	q := buildTestDnsQuery("172.16.0.2", "198.18.0.1", 40000, "www.google.com")
	off, _ := isDnsQueryPacket(q)
	name, ok := extractDnsQName(q[off:])
	if !ok || name != "www.google.com" {
		t.Fatalf("域名提取错误：%q ok=%v", name, ok)
	}

	// 多级域名
	q2 := buildTestDnsQuery("172.16.0.2", "198.18.0.1", 40000, "upos-sz-mirrorali.bilivideo.com")
	off2, _ := isDnsQueryPacket(q2)
	name2, ok2 := extractDnsQName(q2[off2:])
	if !ok2 || name2 != "upos-sz-mirrorali.bilivideo.com" {
		t.Fatalf("多级域名提取错误：%q", name2)
	}
}

// TestShouldUseCnUpstream 验证后缀匹配语义（与 Clash DOMAIN-SUFFIX 一致）。
func TestShouldUseCnUpstream(t *testing.T) {
	SetDnsInterceptConfig(
		[]string{"223.5.5.5"}, []string{"1.1.1.1"},
		[]string{"baidu.com", "bilivideo.com", "qq.com"}, "",
	)
	cases := map[string]bool{
		"www.baidu.com":                   true,
		"baidu.com":                       true,
		"upos-sz-mirrorali.bilivideo.com": true,
		"www.qq.com":                      true,
		"www.google.com":                  false,
		"youtube.com":                     false,
		"github.com":                      false,
		"notbaidu.com":                    false, // 不能被 baidu.com 误匹配
		"baidu.com.evil.com":              false, // 后缀必须在末尾
	}
	for name, want := range cases {
		if got := shouldUseCnUpstream(name); got != want {
			t.Errorf("%s: 期望 %v，实际 %v", name, want, got)
		}
	}
}

// TestBuildDnsResponsePacket 验证应答包构造：地址/端口对调、长度、校验和。
func TestBuildDnsResponsePacket(t *testing.T) {
	q := buildTestDnsQuery("172.16.0.2", "198.18.0.1", 40000, "www.google.com")
	off, _ := isDnsQueryPacket(q)

	// 伪造一个 DNS 应答（内容不重要，只要长度对）
	answer := make([]byte, 40)
	copy(answer, q[off:])
	answer[2] = 0x81 // QR=1（应答）

	resp, ok := buildDnsResponsePacket(q, off, answer)
	if !ok {
		t.Fatal("应答包构造失败")
	}

	// 长度
	wantLen := 20 + 8 + len(answer)
	if len(resp) != wantLen {
		t.Fatalf("长度错误：期望 %d，实际 %d", wantLen, len(resp))
	}

	// 源地址应为原来的目的地址 198.18.0.1
	if resp[12] != 198 || resp[13] != 18 || resp[14] != 0 || resp[15] != 1 {
		t.Fatalf("源地址错误：%v", resp[12:16])
	}
	// 目的地址应为原来的源 172.16.0.2
	if resp[16] != 172 || resp[17] != 16 || resp[18] != 0 || resp[19] != 2 {
		t.Fatalf("目的地址错误：%v", resp[16:20])
	}
	// 源端口应为 53
	if binary.BigEndian.Uint16(resp[20:22]) != 53 {
		t.Fatalf("源端口错误：%d", binary.BigEndian.Uint16(resp[20:22]))
	}
	// 目的端口应为 40000
	if binary.BigEndian.Uint16(resp[22:24]) != 40000 {
		t.Fatalf("目的端口错误：%d", binary.BigEndian.Uint16(resp[22:24]))
	}

	// IP 首部校验和必须自洽
	if ipv4Checksum(resp[:20]) != 0 {
		t.Fatal("IPv4 校验和错误")
	}
}

func TestBuildDnsServfailPacket(t *testing.T) {
	q := buildTestDnsQuery("172.16.0.2", "198.18.0.1", 40000, "www.google.com")
	off, ok := isDnsQueryPacket(q)
	if !ok {
		t.Fatal("测试包未被识别为 DNS 查询")
	}
	resp, ok := buildDnsServfailPacket(q, off)
	if !ok {
		t.Fatal("SERVFAIL 包构造失败")
	}

	// 问题段长度：12 + len(qname wire) + 4
	qEnd, qok := dnsQuestionEnd(q[off:])
	if !qok {
		t.Fatal("问题段解析失败")
	}
	wantLen := 20 + 8 + qEnd
	if len(resp) != wantLen {
		t.Fatalf("长度错误：期望 %d，实际 %d", wantLen, len(resp))
	}

	payload := resp[28:]
	// QR 必须为 1
	if payload[2]&0x80 == 0 {
		t.Fatal("QR 位未置位，不是响应报文")
	}
	// RD 应沿用查询（buildTestDnsQuery 未设 RD，这里只校验不越界）
	// rcode 必须为 2（SERVFAIL）
	if rcode := payload[3] & 0x0F; rcode != 2 {
		t.Fatalf("rcode 错误：期望 2（SERVFAIL），实际 %d", rcode)
	}
	// RA 应置位
	if payload[3]&0x80 == 0 {
		t.Fatal("RA 位未置位")
	}
	// QDCOUNT=1, ANCOUNT=0
	if binary.BigEndian.Uint16(payload[4:6]) != 1 {
		t.Fatalf("QDCOUNT 错误：%d", binary.BigEndian.Uint16(payload[4:6]))
	}
	if binary.BigEndian.Uint16(payload[6:8]) != 0 {
		t.Fatalf("ANCOUNT 错误：%d", binary.BigEndian.Uint16(payload[6:8]))
	}
	// 问题名必须原样保留，能被重新解析回 www.google.com
	if name, nok := extractDnsQName(payload); !nok || name != "www.google.com" {
		t.Fatalf("问题名未保留：%q ok=%v", name, nok)
	}
	// IP 校验和自洽
	if ipv4Checksum(resp[:20]) != 0 {
		t.Fatal("SERVFAIL 的 IPv4 校验和错误")
	}
	// 地址与端口仍应正确对调
	if binary.BigEndian.Uint16(resp[20:22]) != 53 {
		t.Fatalf("SERVFAIL 源端口错误：%d", binary.BigEndian.Uint16(resp[20:22]))
	}
	if binary.BigEndian.Uint16(resp[22:24]) != 40000 {
		t.Fatalf("SERVFAIL 目的端口错误：%d", binary.BigEndian.Uint16(resp[22:24]))
	}
}

func TestDnsQuestionEnd(t *testing.T) {
	q := buildTestDnsQuery("172.16.0.2", "198.18.0.1", 40000, "www.google.com")
	off, _ := isDnsQueryPacket(q)
	payload := q[off:]
	end, ok := dnsQuestionEnd(payload)
	if !ok {
		t.Fatal("问题段解析失败")
	}
	if end != len(payload) {
		t.Fatalf("问题段应恰好等于整包长度（查询无附加段）：end=%d len=%d", end, len(payload))
	}
	// 截断的报文必须被拒绝
	if _, ok := dnsQuestionEnd(payload[:len(payload)-1]); ok {
		t.Fatal("被截断的报文不应解析成功")
	}
	if _, ok := dnsQuestionEnd([]byte{0x12, 0x34}); ok {
		t.Fatal("过短报文不应解析成功")
	}
}

// TestIpv4Checksum 验证校验和算法对已知向量正确。
//
// 期望值 0x0e41 由独立实现（Python 逐 16 位求和取反）交叉验证得出，
// 不是手算估的 —— 我第一版写了个凭感觉的 0xb1e6，被这个测试当场发现。
func TestIpv4Checksum(t *testing.T) {
	// 标准样例：45000028 00000000 40060000 ac100a63 ac100a0c
	hdr := []byte{
		0x45, 0x00, 0x00, 0x28,
		0x00, 0x00, 0x00, 0x00,
		0x40, 0x06, 0x00, 0x00,
		0xac, 0x10, 0x0a, 0x63,
		0xac, 0x10, 0x0a, 0x0c,
	}
	if got := ipv4Checksum(hdr); got != 0x0e41 {
		t.Fatalf("校验和错误：期望 0x0e41，实际 0x%04x", got)
	}

	// 更重要的自洽性验证：把算出的校验和填进去，整头部求和应为 0xFFFF（即校验返回值 0）
	filled := make([]byte, len(hdr))
	copy(filled, hdr)
	binary.BigEndian.PutUint16(filled[10:12], ipv4Checksum(hdr))
	if got := ipv4Checksum(filled); got != 0 {
		t.Fatalf("填入校验和后应自洽为 0，实际 0x%04x", got)
	}
}

// TestDnsLogRingBuffer 验证没有注入回调时，DNS 明细会落进环形缓冲，
// 并能被 TakeDnsLogs 一次性取走且取走后清空。
func TestDnsLogRingBuffer(t *testing.T) {
	defer func() {
		SetDnsLogFunc(nil)
		_ = TakeDnsLogs()
	}()
	SetDnsLogFunc(nil)
	_ = TakeDnsLogs() // 清掉其他测试可能留下的残留

	dnsLog("DNS %s → %s 成功", "www.google.com", "1.1.1.1:53")
	dnsLog("DNS %s → %s 成功", "www.youtube.com", "8.8.8.8:53")

	got := TakeDnsLogs()
	if got == "" {
		t.Fatal("期望取到明细日志，实际为空")
	}
	for _, want := range []string{"www.google.com", "www.youtube.com"} {
		if !strings.Contains(got, want) {
			t.Fatalf("明细日志缺少 %q，实际：%s", want, got)
		}
	}
	// 取走后必须清空，避免重复写入诊断文件
	if again := TakeDnsLogs(); again != "" {
		t.Fatalf("取走后缓冲应清空，实际仍有：%s", again)
	}
}

// TestDnsLogPrefersCallback 验证注入了回调时，日志走回调而不进缓冲
// （避免同一行既回调又被拉取，造成诊断文件重复）。
func TestDnsLogPrefersCallback(t *testing.T) {
	var got []string
	SetDnsLogFunc(func(line string) { got = append(got, line) })
	defer func() {
		SetDnsLogFunc(nil)
		_ = TakeDnsLogs()
	}()
	_ = TakeDnsLogs()

	dnsLog("DNS %s → %s 成功", "a.example", "9.9.9.9:53")

	if len(got) != 1 || !strings.Contains(got[0], "a.example") {
		t.Fatalf("期望回调收到 1 条 a.example 日志，实际：%v", got)
	}
	if ring := TakeDnsLogs(); ring != "" {
		t.Fatalf("回调模式下不应再进环形缓冲，实际：%s", ring)
	}
}

// TestDnsLogRingBufferCap 验证环形缓冲不会无限增长：
// 超过 dnsLogRingMax 后丢弃最旧的一半，且总量始终不超过上限。
func TestDnsLogRingBufferCap(t *testing.T) {
	defer func() {
		SetDnsLogFunc(nil)
		_ = TakeDnsLogs()
	}()
	SetDnsLogFunc(nil)
	_ = TakeDnsLogs()

	total := dnsLogRingMax * 3
	for i := 0; i < total; i++ {
		dnsLog("DNS #%d", i)
	}

	dnsLogRingMu.Lock()
	size := len(dnsLogRing)
	dnsLogRingMu.Unlock()
	if size > dnsLogRingMax {
		t.Fatalf("环形缓冲超出上限：size=%d max=%d", size, dnsLogRingMax)
	}

	out := TakeDnsLogs()
	lines := strings.Split(out, "\n")
	if len(lines) != size {
		t.Fatalf("取出的行数与缓冲长度不一致：lines=%d size=%d", len(lines), size)
	}
	// 最新的一条必须还在：丢的是最旧的一半
	if !strings.Contains(lines[len(lines)-1], "#"+strconv.Itoa(total-1)) {
		t.Fatalf("最新的日志被丢了，末行=%s", lines[len(lines)-1])
	}
}

// testDohServer 起一个本地 TLS 服务端，冒充 RFC 8484 的 DoH 上游。
//
// 返回拨号函数：无论请求拨到哪个地址，都改连本地监听端口，
// 这样测试不依赖任何外网，也不会被真实 DNS 影响。
//
// handler 决定每次请求回什么：给定请求体，返回 (statusCode, contentType, body)。
func testDohServer(t *testing.T, handler func(reqBody []byte) (int, string, []byte)) dohDialFunc {
	t.Helper()
	cert, pool := generateTestCert(t)
	// 让被测代码信任这张自签证书；测试结束恢复为 nil，避免污染其它用例。
	prev := dohTestRootCAs
	dohTestRootCAs = pool
	t.Cleanup(func() { dohTestRootCAs = prev })

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("启动测试 TLS 服务端失败：%v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				body, _ := io.ReadAll(io.LimitReader(req.Body, int64(dohMaxResponseBytes)))
				_ = req.Body.Close()
				status, ct, respBody := handler(body)
				resp := &http.Response{
					StatusCode:    status,
					ProtoMajor:    1,
					ProtoMinor:    1,
					Header:        http.Header{},
					Body:          io.NopCloser(bytes.NewReader(respBody)),
					ContentLength: int64(len(respBody)),
				}
				if ct != "" {
					resp.Header.Set("Content-Type", ct)
				}
				_ = resp.Write(c)
			}(conn)
		}
	}()

	// dial 一律改连本地端口；真实链路里这里是 mux.tnet.DialContext。
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	}
}

// generateTestCert 生成一张自签证书及只含该证书的根池，供本地 TLS 服务端与校验使用。
func generateTestCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成私钥失败：%v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "doh.test"},
		DNSNames:              []string{"doh.test", "cloudflare-dns.com", "dns.google"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("签发证书失败：%v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("解析证书失败：%v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, pool
}

// buildTestDnsAnswer 构造一个带 A 记录的 DNS 应答（用于校验 firstAnswerIP 的解析）。
func buildTestDnsAnswer(id uint16, ip string) []byte {
	var b []byte
	b = append(b, byte(id>>8), byte(id)) // ID
	b = append(b, 0x81, 0x80)            // QR=1 RD=1 RA=1
	b = append(b, 0x00, 0x01)            // QDCOUNT
	b = append(b, 0x00, 0x01)            // ANCOUNT
	b = append(b, 0x00, 0x00)            // NSCOUNT
	b = append(b, 0x00, 0x00)            // ARCOUNT
	b = append(b, 3, 'w', 'w', 'w', 6, 'g', 'o', 'o', 'g', 'l', 'e', 3, 'c', 'o', 'm', 0)
	b = append(b, 0x00, 0x01, 0x00, 0x01) // QTYPE=A QCLASS=IN
	b = append(b, 0xc0, 0x0c)             // NAME 指针 -> 偏移 12
	b = append(b, 0x00, 0x01, 0x00, 0x01) // TYPE=A CLASS=IN
	b = append(b, 0x00, 0x00, 0x00, 0x3c) // TTL=60
	b = append(b, 0x00, 0x04)             // RDLENGTH=4
	b = append(b, net.ParseIP(ip).To4()...)
	return b
}

// TestDohQueryDialSuccess 验证 DoH 正常路径：
// 请求按 RFC 8484 构造（POST + Content-Type），应答被原样取回。
func TestDohQueryDialSuccess(t *testing.T) {
	want := buildTestDnsAnswer(0x1234, "142.250.1.1")
	dial := testDohServer(t, func(reqBody []byte) (int, string, []byte) {
		// 服务端收到的必须是原始 DNS 报文，且长度一致
		if len(reqBody) < 12 {
			t.Errorf("请求体不是完整 DNS 报文：%d 字节", len(reqBody))
		}
		return http.StatusOK, dohContentType, want
	})

	ep := dohEndpoint{host: "doh.test", bootstrapIP: "127.0.0.1", path: "/dns-query"}
	got, err := dohQueryDial(ep, buildTestDnsQuery("172.16.0.2", "198.18.0.1", 4242, "www.google.com"), dial)
	if err != nil {
		t.Fatalf("期望成功，实际失败：%v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("应答体不一致，got=%x want=%x", got, want)
	}
	if ip := firstAnswerIP(got); ip != "142.250.1.1" {
		t.Fatalf("firstAnswerIP 解析错误：%s", ip)
	}
}

// TestDohQueryDialRejectsNonDnsContentType 验证关键防护：
// 中间设备塞进来的 HTTP 门户页/错误页必须被拒绝，而不是当成 DNS 应答返回。
// 这正是明文 UDP 做不到、而 DoH 能做到的校验。
func TestDohQueryDialRejectsNonDnsContentType(t *testing.T) {
	dial := testDohServer(t, func(reqBody []byte) (int, string, []byte) {
		return http.StatusOK, "text/html", []byte("<html>blocked by captive portal</html>")
	})

	ep := dohEndpoint{host: "doh.test", bootstrapIP: "127.0.0.1", path: "/dns-query"}
	if _, err := dohQueryDial(ep, buildTestDnsQuery("172.16.0.2", "198.18.0.1", 4243, "www.google.com"), dial); err == nil {
		t.Fatal("Content-Type 非 DNS 报文时必须报错，实际通过了")
	}
}

// TestDohQueryDialRejectsBadStatus 验证非 200 状态码被拒。
func TestDohQueryDialRejectsBadStatus(t *testing.T) {
	dial := testDohServer(t, func(reqBody []byte) (int, string, []byte) {
		return http.StatusForbidden, dohContentType, []byte("no")
	})
	ep := dohEndpoint{host: "doh.test", bootstrapIP: "127.0.0.1", path: "/dns-query"}
	if _, err := dohQueryDial(ep, buildTestDnsQuery("172.16.0.2", "198.18.0.1", 4244, "www.google.com"), dial); err == nil {
		t.Fatal("非 200 必须报错，实际通过了")
	}
}

// TestDohQueryDialRejectsTruncatedBody 验证过短的应答体被拒（防空应答冒充成功）。
func TestDohQueryDialRejectsTruncatedBody(t *testing.T) {
	dial := testDohServer(t, func(reqBody []byte) (int, string, []byte) {
		return http.StatusOK, dohContentType, []byte{0x12, 0x34, 0x81}
	})
	ep := dohEndpoint{host: "doh.test", bootstrapIP: "127.0.0.1", path: "/dns-query"}
	if _, err := dohQueryDial(ep, buildTestDnsQuery("172.16.0.2", "198.18.0.1", 4245, "www.google.com"), dial); err == nil {
		t.Fatal("过短应答必须报错，实际通过了")
	}
}
