package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ooni/minivpn/pkg/config"
	"github.com/ooni/minivpn/pkg/tunnel"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const defaultGoogle204FallbackIP = "142.250.196.132"

// resolveGstaticIPv4 resolves www.google.com via 1.1.1.1 inside WARP (or direct resolver)
// so Google 204 probes always hit a fresh www.google.com IPv4 without DNS poisoning.
func resolveGstaticIPv4(ctx context.Context, resolver *net.Resolver) string {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	for _, host := range []string{"www.google.com"} {
		rCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		ips, err := resolver.LookupHost(rCtx, host)
		cancel()
		if err == nil {
			for _, ipStr := range ips {
				if p := net.ParseIP(ipStr); p != nil && p.To4() != nil {
					return p.To4().String()
				}
			}
		}
	}
	return defaultGoogle204FallbackIP
}

// probeOpenVPNGoogle204 attaches an ephemeral userspace netstack TUN onto an
// already-connected minivpn OpenVPN TUN, executes a real HTTPS GET
// `https://www.google.com/generate_204` through the tunnel, verifies HTTP 204,
// and cleanly detaches (leaving ovpnTun completely intact and reusable!).
func probeOpenVPNGoogle204(
	ctx context.Context,
	ovpnTun *tunnel.TUN,
	assignedIP string,
	targetIPv4 string,
) (int64, error) {
	localAddr, err := netip.ParseAddr(strings.TrimSpace(assignedIP))
	if err != nil || !localAddr.Is4() {
		localAddr = netip.MustParseAddr("10.211.1.2")
	}
	if targetIPv4 == "" {
		targetIPv4 = defaultGoogle204FallbackIP
	}

	netTun, tnet, err := netstack.CreateNetTUN(
		[]netip.Addr{localAddr},
		[]netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("1.1.1.1")},
		1400,
	)
	if err != nil {
		return -1, fmt.Errorf("create probe netstack: %w", err)
	}

	var stopping atomic.Bool

	// Goroutine 1: netstack -> ovpnTun (uplink IPv4 packets)
	uplinkDone := make(chan struct{})
	go func() {
		defer close(uplinkDone)
		bufs := [][]byte{make([]byte, 65535)}
		sizes := []int{0}
		for !stopping.Load() {
			n, rerr := netTun.Read(bufs, sizes, 0)
			if rerr != nil || n <= 0 {
				return
			}
			sz := sizes[0]
			if sz <= 0 || (bufs[0][0]>>4) != 4 {
				continue
			}
			// Must copy slice because minivpn's TUN.Write passes slice ownership on a channel
			pktCopy := make([]byte, sz)
			copy(pktCopy, bufs[0][:sz])
			_ = ovpnTun.SetWriteDeadline(time.Now().Add(2 * time.Second))
			if _, werr := ovpnTun.Write(pktCopy); werr != nil && stopping.Load() {
				return
			}
		}
	}()

	// Goroutine 2: ovpnTun -> netstack (downlink IPv4 packets)
	downlinkDone := make(chan struct{})
	go func() {
		defer close(downlinkDone)
		buf := make([]byte, 65535)
		for !stopping.Load() {
			_ = ovpnTun.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, rerr := ovpnTun.Read(buf)
			if rerr != nil {
				if stopping.Load() || errors.Is(rerr, net.ErrClosed) {
					return
				}
				continue
			}
			if n <= 0 || (buf[0]>>4) != 4 {
				continue
			}
			_, _ = netTun.Write([][]byte{buf[:n]}, 0)
		}
	}()

	// Clean detach guarantees ZERO leaked goroutines and restores ovpnTun deadlines
	detach := func() {
		stopping.Store(true)
		_ = netTun.Close()
		_ = ovpnTun.SetReadDeadline(time.Now().Add(-time.Second))
		_ = ovpnTun.SetWriteDeadline(time.Now().Add(-time.Second))
		<-uplinkDone
		<-downlinkDone
		_ = ovpnTun.SetReadDeadline(time.Time{})
		_ = ovpnTun.SetWriteDeadline(time.Time{})
	}
	defer detach()

	start := time.Now()
	tcpConn, err := tnet.DialContext(ctx, "tcp", net.JoinHostPort(targetIPv4, "443"))
	if err != nil {
		return -1, fmt.Errorf("google 204 tcp dial failed: %w", err)
	}
	defer tcpConn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = tcpConn.SetDeadline(dl)
	} else {
		_ = tcpConn.SetDeadline(time.Now().Add(5 * time.Second))
	}

	tlsConn := tls.Client(tcpConn, &tls.Config{
		ServerName:         "www.google.com",
		InsecureSkipVerify: true,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return -1, fmt.Errorf("google 204 tls handshake failed: %w", err)
	}
	defer tlsConn.Close()

	reqStr := "GET /generate_204 HTTP/1.1\r\n" +
		"Host: www.google.com\r\n" +
		"User-Agent: Mozilla/5.0 (Linux; Android 14)\r\n" +
		"Connection: close\r\n\r\n"
	if _, err := tlsConn.Write([]byte(reqStr)); err != nil {
		return -1, fmt.Errorf("google 204 write failed: %w", err)
	}

	br := bufio.NewReaderSize(tlsConn, 1024)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		return -1, fmt.Errorf("google 204 read failed: %w", err)
	}
	statusLine = strings.TrimSpace(statusLine)
	if !strings.Contains(statusLine, " 204") {
		return -1, fmt.Errorf("google 204 unexpected status: %s", statusLine)
	}

	ms := time.Since(start).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	return ms, nil
}

// =========================================================================
// Parallel 20-worker VPNGate Google 204 Latency Tester
// =========================================================================

type VpnGateTestTarget struct {
	Key         string `json:"key"` // "ip:remotePort"
	HostName    string `json:"hostName"`
	IP          string `json:"ip"`
	RemotePort  int    `json:"remotePort"`
	OvpnDecoded string `json:"ovpnDecoded"`
}

type VpnGateTestRequest struct {
	UseWarp            bool                `json:"useWarp"`
	PreferActiveTunnel bool                `json:"preferActiveTunnel"`
	ReusedPrimaryKey   bool                `json:"reusedPrimaryKey"`
	WarpConfig         WireGuardConfig     `json:"warpConfig"`
	Nodes              []VpnGateTestTarget `json:"nodes"`
	Concurrency        int                 `json:"concurrency"` // default 20
	TimeoutMs          int                 `json:"timeoutMs"`   // default 10000
}

type VpnGate204Result struct {
	Key   string `json:"key"`
	RttMs int64  `json:"rttMs"` // >0 = passed Google 204, -1 = failed/timeout
	Error string `json:"error,omitempty"`
}

type VpnGateTestProgress struct {
	Testing   bool               `json:"testing"`
	Tested    int                `json:"tested"`
	Total     int                `json:"total"`
	Passed    int                `json:"passed"`
	Phase     string             `json:"phase"`
	RouteDesc string             `json:"routeDesc,omitempty"`
	Error     string             `json:"error,omitempty"`
	Results   []VpnGate204Result `json:"results"`
}

var (
	vgTestMu     sync.Mutex
	vgTestCancel context.CancelFunc
	vgTestState  = VpnGateTestProgress{Results: []VpnGate204Result{}}
)

func CancelVpnGateTest() {
	vgTestMu.Lock()
	if vgTestCancel != nil {
		vgTestCancel()
		vgTestCancel = nil
	}
	vgTestState.Testing = false
	vgTestMu.Unlock()
}

func GetVpnGateTestProgressJSON() string {
	vgTestMu.Lock()
	snap := vgTestState
	snap.Results = append([]VpnGate204Result(nil), vgTestState.Results...)
	vgTestMu.Unlock()
	b, _ := json.Marshal(snap)
	return string(b)
}

func RunVpnGate204Tests(reqJSON string) string {
	var req VpnGateTestRequest
	if err := json.Unmarshal([]byte(reqJSON), &req); err != nil {
		b, _ := json.Marshal(VpnGateTestProgress{Error: "invalid request: " + err.Error()})
		return string(b)
	}

	CancelVpnGateTest()

	if len(req.Nodes) == 0 {
		b, _ := json.Marshal(VpnGateTestProgress{Error: "没有可测试的 VPNGate 节点"})
		return string(b)
	}
	if req.Concurrency <= 0 {
		req.Concurrency = 20
	}
	if req.Concurrency > 30 {
		req.Concurrency = 30
	}
	if req.TimeoutMs <= 0 {
		req.TimeoutMs = 10000
	}

	ctx, cancel := context.WithCancel(context.Background())

	vgTestMu.Lock()
	vgTestCancel = cancel
	vgTestState = VpnGateTestProgress{
		Testing: true,
		Tested:  0,
		Total:   len(req.Nodes),
		Passed:  0,
		Phase:   "正在准备 WARP 测速通道…",
		Results: make([]VpnGate204Result, 0, len(req.Nodes)),
	}
	vgTestMu.Unlock()

	defer func() {
		cancel()
		vgTestMu.Lock()
		vgTestState.Testing = false
		if vgTestState.Error == "" {
			vgTestState.Phase = fmt.Sprintf("测试完成：%d/%d 通过 Google 204", vgTestState.Passed, vgTestState.Total)
		}
		vgTestMu.Unlock()
	}()

	var dialFn func(ctx context.Context, network, addr string) (net.Conn, error)
	var resolver *net.Resolver
	var cleanupWarp func()
	routeDesc := "直连网络"

	makeNetstackResolver := func(tnet *netstack.Net) *net.Resolver {
		return &net.Resolver{
			PreferGo: true,
			Dial: func(c context.Context, network, address string) (net.Conn, error) {
				proto := "udp"
				if strings.HasPrefix(network, "tcp") {
					proto = "tcp"
				}
				c1, e1 := tnet.DialContext(c, proto, "1.1.1.1:53")
				if e1 == nil {
					return c1, nil
				}
				return tnet.DialContext(c, proto, "8.8.8.8:53")
			},
		}
	}

	if req.PreferActiveTunnel {
		if activeNet, activeEp := globalEngine.getActiveWarpNet(); activeNet != nil {
			dialFn = activeNet.DialContext
			resolver = makeNetstackResolver(activeNet)
			routeDesc = "当前连接的 WARP (" + activeEp + ")"
		}
	}

	if dialFn == nil && req.UseWarp && req.WarpConfig.Endpoint != "" && req.WarpConfig.PrivateKey != "" {
		uapi, err := buildWireGuardUAPI(req.WarpConfig)
		if err != nil {
			vgTestMu.Lock()
			vgTestState.Error = "WARP 配置无效: " + err.Error()
			vgTestMu.Unlock()
			return GetVpnGateTestProgressJSON()
		}
		localV4 := req.WarpConfig.AddressV4
		if localV4 == "" {
			localV4 = "172.16.0.2"
		}
		localAddrs := []netip.Addr{netip.MustParseAddr(localV4)}
		if req.WarpConfig.AddressV6 != "" {
			if a6, err := netip.ParseAddr(req.WarpConfig.AddressV6); err == nil {
				localAddrs = append(localAddrs, a6)
			}
		}
		dnsAddrs := []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("1.0.0.1")}
		mtu := req.WarpConfig.MTU
		if mtu <= 0 {
			mtu = 1280
		}

		netTun, tnet, err := netstack.CreateNetTUN(localAddrs, dnsAddrs, mtu)
		if err != nil {
			vgTestMu.Lock()
			vgTestState.Error = "创建 WARP 测速网络栈失败: " + err.Error()
			vgTestMu.Unlock()
			return GetVpnGateTestProgressJSON()
		}
		bind := NewWarpBind(conn.NewDefaultBind(), req.WarpConfig.Reserved, req.WarpConfig.awgOptions())
		dev := device.NewDevice(netTun, bind, device.NewLogger(device.LogLevelSilent, ""))
		if err := dev.IpcSet(uapi); err != nil {
			dev.Close()
			vgTestMu.Lock()
			vgTestState.Error = "WARP 测速 IPC 失败: " + err.Error()
			vgTestMu.Unlock()
			return GetVpnGateTestProgressJSON()
		}
		if err := dev.Up(); err != nil {
			dev.Close()
			vgTestMu.Lock()
			vgTestState.Error = "WARP 测速隧道启动失败: " + err.Error()
			vgTestMu.Unlock()
			return GetVpnGateTestProgressJSON()
		}

		// Quick 5s verification that WARP Hop-1 is alive before launching 20 workers
		pCtx, pCancel := context.WithTimeout(ctx, 5*time.Second)
		pc, perr := tnet.DialContext(pCtx, "tcp", "1.1.1.1:80")
		pCancel()
		if perr != nil {
			go dev.Close()
			vgTestMu.Lock()
			vgTestState.Error = fmt.Sprintf("WARP 测速通道 (%s) 无法连通，请先扫描可用 WARP 节点", req.WarpConfig.Endpoint)
			vgTestMu.Unlock()
			return GetVpnGateTestProgressJSON()
		}
		_ = pc.Close()

		cleanupWarp = func() {
			go func() {
				dev.Close()
				if req.ReusedPrimaryKey {
					globalEngine.nudgeWireGuardKeepalive()
				}
			}()
		}
		defer cleanupWarp()

		dialFn = tnet.DialContext
		resolver = makeNetstackResolver(tnet)
		if req.PreferActiveTunnel {
			routeDesc = "当前连接的 WARP (" + req.WarpConfig.Endpoint + ")"
		} else {
			routeDesc = "WARP 隧道 (" + req.WarpConfig.Endpoint + ")"
		}
	}

	if dialFn == nil {
		d := &net.Dialer{Timeout: 5 * time.Second}
		dialFn = d.DialContext
		resolver = net.DefaultResolver
	}

	gstaticIP := resolveGstaticIPv4(ctx, resolver)

	vgTestMu.Lock()
	vgTestState.RouteDesc = routeDesc
	vgTestState.Phase = fmt.Sprintf("20 并发测试 Google 204 中 (0/%d)…", len(req.Nodes))
	vgTestMu.Unlock()

	jobs := make(chan VpnGateTestTarget, len(req.Nodes))
	for _, n := range req.Nodes {
		jobs <- n
	}
	close(jobs)

	perNodeTimeout := time.Duration(req.TimeoutMs) * time.Millisecond
	var wg sync.WaitGroup
	workers := req.Concurrency
	if workers > len(req.Nodes) {
		workers = len(req.Nodes)
	}

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for target := range jobs {
				if ctx.Err() != nil {
					return
				}
				rtt, errMsg := testSingleVpnGate204(ctx, dialFn, target.OvpnDecoded, gstaticIP, perNodeTimeout)
				vgTestMu.Lock()
				vgTestState.Tested++
				if rtt > 0 {
					vgTestState.Passed++
				}
				vgTestState.Results = append(vgTestState.Results, VpnGate204Result{
					Key:   target.Key,
					RttMs: rtt,
					Error: errMsg,
				})
				vgTestState.Phase = fmt.Sprintf(
					"20 并发测试 Google 204：%d/%d（已通过 %d 个）",
					vgTestState.Tested, vgTestState.Total, vgTestState.Passed,
				)
				vgTestMu.Unlock()
			}
		}()
	}
	wg.Wait()

	return GetVpnGateTestProgressJSON()
}

type simpleFuncDialer struct {
	connectTimeout time.Duration
	dialFn         func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (d *simpleFuncDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	cCtx := ctx
	var cancel context.CancelFunc
	if d.connectTimeout > 0 {
		cCtx, cancel = context.WithTimeout(ctx, d.connectTimeout)
		defer cancel()
	}
	return d.dialFn(cCtx, network, addr)
}

func testSingleVpnGate204(
	parentCtx context.Context,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	ovpnRaw string,
	gstaticIP string,
	totalTimeout time.Duration,
) (int64, string) {
	opts, err := ParseOpenVPNConfig(ovpnRaw)
	if err != nil {
		return -1, "配置无效"
	}

	nodeCtx, cancel := context.WithTimeout(parentCtx, totalTimeout)
	defer cancel()

	// Phase 1: OpenVPN handshake (cap at 60% of budget, e.g., 6s)
	hsTimeout := (totalTimeout * 6) / 10
	if hsTimeout < 4*time.Second {
		hsTimeout = 4 * time.Second
	}
	hsCtx, hsCancel := context.WithTimeout(nodeCtx, hsTimeout)
	dialer := &simpleFuncDialer{
		connectTimeout: 4 * time.Second,
		dialFn:         dialFn,
	}
	ovpnCfg := config.NewConfig(config.WithOpenVPNOptions(opts))
	ovpnTun, err := tunnel.Start(hsCtx, dialer, ovpnCfg)
	hsCancel()
	if err != nil {
		return -1, err.Error()
	}
	defer func() { go ovpnTun.Close() }()

	assignedIP := extractIPString(ovpnTun.LocalAddr())
	if assignedIP == "" {
		assignedIP = "10.211.1.2"
	}

	// Phase 2: Real HTTPS GET https://www.google.com/generate_204 inside the OpenVPN TUN
	pingCtx, pingCancel := context.WithTimeout(nodeCtx, 4500*time.Millisecond)
	rttMs, err := probeOpenVPNGoogle204(pingCtx, ovpnTun, assignedIP, gstaticIP)
	pingCancel()
	if err != nil {
		return -1, err.Error()
	}
	return rttMs, ""
}

// =========================================================================
// Single WARP Node Google 204 Connectivity Probe (for auto-failover connect)
// =========================================================================

type WarpGoogleProbeRequest struct {
	WarpConfig WireGuardConfig `json:"warpConfig"`
	TimeoutMs  int             `json:"timeoutMs"`
}

type WarpGoogleProbeResponse struct {
	OK    bool   `json:"ok"`
	RttMs int64  `json:"rttMs"`
	Error string `json:"error,omitempty"`
}

var warpProbeMu sync.Mutex
var warpProbeCancel context.CancelFunc

func CancelWarpGoogleProbe() {
	warpProbeMu.Lock()
	cancel := warpProbeCancel
	warpProbeCancel = nil
	warpProbeMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// ProbeWarpGoogle204 brings up a temporary userspace WARP netstack for one endpoint,
// executes a real HTTPS GET https://www.google.com/generate_204 inside the tunnel,
// and synchronously tears down the temporary WireGuard device before returning so
// the caller can immediately attach the real TUN (or fail over to the next node).
func ProbeWarpGoogle204(reqJSON string) string {
	var req WarpGoogleProbeRequest
	if err := json.Unmarshal([]byte(reqJSON), &req); err != nil {
		b, _ := json.Marshal(WarpGoogleProbeResponse{OK: false, RttMs: -1, Error: "invalid probe request: " + err.Error()})
		return string(b)
	}
	if req.WarpConfig.PrivateKey == "" || req.WarpConfig.Endpoint == "" {
		b, _ := json.Marshal(WarpGoogleProbeResponse{OK: false, RttMs: -1, Error: "missing WARP config"})
		return string(b)
	}
	if req.TimeoutMs <= 0 {
		req.TimeoutMs = 5000
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(req.TimeoutMs)*time.Millisecond)
	warpProbeMu.Lock()
	if warpProbeCancel != nil {
		warpProbeCancel()
	}
	warpProbeCancel = cancel
	warpProbeMu.Unlock()

	defer func() {
		cancel()
		warpProbeMu.Lock()
		warpProbeCancel = nil
		warpProbeMu.Unlock()
	}()

	cfg := req.WarpConfig
	if cfg.MTU <= 0 || cfg.MTU > 1280 {
		cfg.MTU = 1280
	}

	dev, tnet, err := startTempWarpNetstack(ctx, cfg)
	if err != nil {
		b, _ := json.Marshal(WarpGoogleProbeResponse{OK: false, RttMs: -1, Error: "WARP 握手初始化失败: " + err.Error()})
		return string(b)
	}
	// Close synchronously before returning so real StartWireGuard never collides on the same key
	defer dev.Close()

	resolver := makeNetstackDNSResolver(tnet)
	targetIP := resolveGstaticIPv4(ctx, resolver)

	start := time.Now()
	rawConn, err := tnet.DialContext(ctx, "tcp", net.JoinHostPort(targetIP, "443"))
	if err != nil {
		b, _ := json.Marshal(WarpGoogleProbeResponse{OK: false, RttMs: -1, Error: "无法连接 Google: " + err.Error()})
		return string(b)
	}
	defer rawConn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	} else {
		_ = rawConn.SetDeadline(time.Now().Add(4 * time.Second))
	}

	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         "www.google.com",
		InsecureSkipVerify: true, // Safe across Android 14+ APEX CA store quirks inside Go CGO
		MinVersion:         tls.VersionTLS12,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		b, _ := json.Marshal(WarpGoogleProbeResponse{OK: false, RttMs: -1, Error: "Google TLS 握手失败: " + err.Error()})
		return string(b)
	}
	defer tlsConn.Close()

	reqStr := "GET /generate_204 HTTP/1.1\r\nHost: www.google.com\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
	if _, err := tlsConn.Write([]byte(reqStr)); err != nil {
		b, _ := json.Marshal(WarpGoogleProbeResponse{OK: false, RttMs: -1, Error: "发送 Google 请求失败: " + err.Error()})
		return string(b)
	}

	br := bufio.NewReader(tlsConn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		b, _ := json.Marshal(WarpGoogleProbeResponse{OK: false, RttMs: -1, Error: "读取 Google 响应失败: " + err.Error()})
		return string(b)
	}
	statusLine = strings.TrimSpace(statusLine)
	if !strings.Contains(statusLine, "204") && !strings.Contains(statusLine, "200") {
		b, _ := json.Marshal(WarpGoogleProbeResponse{OK: false, RttMs: -1, Error: "Google 返回异常状态: " + statusLine})
		return string(b)
	}

	rttMs := time.Since(start).Milliseconds()
	if rttMs <= 0 {
		rttMs = 1
	}
	b, _ := json.Marshal(WarpGoogleProbeResponse{OK: true, RttMs: rttMs})
	return string(b)
}
