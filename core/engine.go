package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ooni/minivpn/pkg/config"
	"github.com/ooni/minivpn/pkg/tunnel"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type WireGuardConfig struct {
	PrivateKey    string `json:"privateKey"`    // base64
	PeerPublicKey string `json:"peerPublicKey"` // base64
	Endpoint      string `json:"endpoint"`      // ip:port or [ipv6]:port
	AddressV4     string `json:"addressV4"`     // e.g. 172.16.0.2
	AddressV6     string `json:"addressV6"`     // e.g. 2606:4700:...
	Reserved      []byte `json:"reserved"`      // 3 bytes from client_id
	MTU           int    `json:"mtu"`           // default 1280
	AwgEnabled    bool   `json:"awgEnabled,omitempty"`
	AwgJc         int    `json:"awgJc,omitempty"`
	AwgJmin       int    `json:"awgJmin,omitempty"`
	AwgJmax       int    `json:"awgJmax,omitempty"`
	AwgI1         string `json:"awgI1,omitempty"`
}

func (c WireGuardConfig) awgOptions() AwgOptions {
	return AwgOptions{
		Enabled: c.AwgEnabled,
		Jc:      c.AwgJc,
		Jmin:    c.AwgJmin,
		Jmax:    c.AwgJmax,
		I1:      c.AwgI1,
	}
}

type EngineStats struct {
	Running    bool   `json:"running"`
	Connecting bool   `json:"connecting"`
	Mode       string `json:"mode"` // "wireguard", "chain_warp_vpngate", "vpngate", "idle"
	Phase      string `json:"phase,omitempty"`
	Endpoint   string `json:"endpoint"`
	ExitNode   string `json:"exitNode"`
	AssignedIP string `json:"assignedIp"`
	RxBytes    int64  `json:"rxBytes"`
	TxBytes    int64  `json:"txBytes"`
	LastError  string `json:"lastError"`
}

type VpnEngine struct {
	mu sync.Mutex

	// attemptID increments on every Start/Prepare/Stop call so any in-flight
	// handshake immediately notices cancellation without holding e.mu across I/O.
	attemptID uint64

	running    bool
	connecting bool
	mode       string
	phase      string
	endpoint   string
	exitNode   string
	assignedIP string
	lastError  string

	cancel        context.CancelFunc
	connectCancel context.CancelFunc

	pendingDev    *device.Device
	pendingMasque *masqueSession
	pendingConn   net.Conn

	wgDevice     *device.Device
	masqueSess   *masqueSession
	protonDevice *device.Device
	wgNet        *netstack.Net
	ovpnTun      *tunnel.TUN
	tunFile      *os.File
	activeMux    *TunnelMux

	rxBytes atomic.Int64
	txBytes atomic.Int64
}

var globalEngine = &VpnEngine{mode: "idle"}

// getActiveWarpNet returns the live gVisor netstack.Net if a WARP netstack tunnel
// (chain mode) is currently running, along with its WARP endpoint.
func (e *VpnEngine) getActiveWarpNet() (*netstack.Net, string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.running && e.wgNet != nil {
		return e.wgNet, e.endpoint
	}
	return nil, ""
}

// nudgeWireGuardKeepalive asks the active direct WireGuard device to ensure its
// session remains alive (helpful if a fallback helper reused the same key).
func (e *VpnEngine) nudgeWireGuardKeepalive() {
	e.mu.Lock()
	dev := e.wgDevice
	running := e.running && e.mode == "wireguard"
	e.mu.Unlock()
	if running && dev != nil {
		_ = dev.Up()
	}
}

func (e *VpnEngine) setPhase(myID uint64, phase string) {
	e.mu.Lock()
	if e.attemptID == myID {
		e.phase = phase
	}
	e.mu.Unlock()
}

func (e *VpnEngine) isAborted(myID uint64) bool {
	e.mu.Lock()
	aborted := e.attemptID != myID
	e.mu.Unlock()
	return aborted
}

func base64ToHexKey(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return "", fmt.Errorf("invalid base64 key: %w", err)
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("invalid key length: got %d, want 32", len(raw))
	}
	return hex.EncodeToString(raw), nil
}

func buildWireGuardUAPI(cfg WireGuardConfig) (string, error) {
	privHex, err := base64ToHexKey(cfg.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("privateKey: %w", err)
	}
	peerPub := cfg.PeerPublicKey
	if peerPub == "" {
		peerPub = warpDefaultPeerPublicKey
	}
	pubHex, err := base64ToHexKey(peerPub)
	if err != nil {
		return "", fmt.Errorf("peerPublicKey: %w", err)
	}
	if cfg.Endpoint == "" {
		return "", errors.New("endpoint is required")
	}

	var sb strings.Builder
	sb.WriteString("private_key=" + privHex + "\n")
	sb.WriteString("public_key=" + pubHex + "\n")
	sb.WriteString("endpoint=" + cfg.Endpoint + "\n")
	sb.WriteString("allowed_ip=0.0.0.0/0\n")
	sb.WriteString("allowed_ip=::/0\n")
	sb.WriteString("persistent_keepalive_interval=25\n")
	return sb.String(), nil
}

// trackedDialer wraps an underlying DialContext with a strict per-dial connect
// timeout, phase update, and registration of the opened net.Conn on VpnEngine
// so Stop() can close it immediately to interrupt an in-flight OpenVPN handshake.
type trackedDialer struct {
	engine         *VpnEngine
	attemptID      uint64
	connectTimeout time.Duration
	onConnected    func()
	dialFn         func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (d *trackedDialer) DialContext(ctx context.Context, network, endpoint string) (net.Conn, error) {
	if d.engine.isAborted(d.attemptID) {
		return nil, context.Canceled
	}
	dCtx := ctx
	var cancel context.CancelFunc
	if d.connectTimeout > 0 {
		dCtx, cancel = context.WithTimeout(ctx, d.connectTimeout)
		defer cancel()
	}
	c, err := d.dialFn(dCtx, network, endpoint)
	if err != nil {
		return nil, err
	}
	d.engine.mu.Lock()
	if d.engine.attemptID != d.attemptID {
		d.engine.mu.Unlock()
		_ = c.Close()
		return nil, context.Canceled
	}
	d.engine.pendingConn = c
	d.engine.mu.Unlock()
	if d.onConnected != nil {
		d.onConnected()
	}
	return c, nil
}

// StartWireGuard starts direct Cloudflare WARP WireGuard directly on the Android VpnService TUN fd.
func (e *VpnEngine) StartWireGuard(tunFd int, cfg WireGuardConfig) error {
	e.Stop()

	e.mu.Lock()
	e.attemptID++
	myID := e.attemptID
	e.connecting = true
	e.mode = "wireguard"
	e.phase = "正在启动 WireGuard 内核…"
	e.lastError = ""
	e.mu.Unlock()

	uapi, err := buildWireGuardUAPI(cfg)
	if err != nil {
		e.setFailed(myID, err.Error())
		return err
	}

	tunDev, _, err := tun.CreateUnmonitoredTUNFromFD(tunFd)
	if err != nil {
		msg := fmt.Sprintf("create tun from fd %d: %v", tunFd, err)
		e.setFailed(myID, msg)
		return errors.New(msg)
	}

	mux, muxErr := NewTunnelMux(cfg.AddressV4, cfg.AddressV6, cfg.MTU)
	var wgTun tun.Device = tunDev
	if muxErr == nil && mux != nil {
		wgTun = WrapTunWithMux(tunDev, mux)
	}

	bind := NewWarpBind(conn.NewDefaultBind(), cfg.Reserved, cfg.awgOptions())
	logger := device.NewLogger(device.LogLevelError, "(vegsh-wg) ")
	dev := device.NewDevice(wgTun, bind, logger)

	if err := dev.IpcSet(uapi); err != nil {
		go dev.Close()
		msg := fmt.Sprintf("wg ipc set: %v", err)
		e.setFailed(myID, msg)
		return errors.New(msg)
	}
	if err := dev.Up(); err != nil {
		go dev.Close()
		msg := fmt.Sprintf("wg up: %v", err)
		e.setFailed(myID, msg)
		return errors.New(msg)
	}

	e.mu.Lock()
	if e.attemptID != myID {
		e.mu.Unlock()
		go dev.Close()
		return errors.New("连接已取消")
	}
	e.wgDevice = dev
	e.activeMux = mux
	e.running = true
	e.connecting = false
	e.mode = "wireguard"
	e.phase = ""
	e.endpoint = cfg.Endpoint
	e.exitNode = cfg.Endpoint
	e.assignedIP = cfg.AddressV4
	e.lastError = ""
	e.rxBytes.Store(0)
	e.txBytes.Store(0)
	e.mu.Unlock()
	return nil
}

// PrepareChainWarpVpnGate establishes a 2-hop chained tunnel WITHOUT holding e.mu
// across blocking network calls, so Stop() always aborts instantaneously:
//
//	Hop 1: Cloudflare WARP (WireGuard over gVisor userspace netstack)
//	Hop 2: VPNGate (OpenVPN via ooni/minivpn dialed THROUGH the WARP netstack)
func (e *VpnEngine) PrepareChainWarpVpnGate(wgCfg WireGuardConfig, ovpnRaw string) (string, error) {
	e.Stop()

	ovpnOpts, err := ParseOpenVPNConfig(ovpnRaw)
	if err != nil {
		return "", fmt.Errorf("解析 VPNGate 配置失败: %w", err)
	}
	uapi, err := buildWireGuardUAPI(wgCfg)
	if err != nil {
		return "", fmt.Errorf("WARP 配置无效: %w", err)
	}

	localV4 := wgCfg.AddressV4
	if localV4 == "" {
		localV4 = "172.16.0.2"
	}
	localAddrs := []netip.Addr{netip.MustParseAddr(localV4)}
	if wgCfg.AddressV6 != "" {
		if a6, err := netip.ParseAddr(wgCfg.AddressV6); err == nil {
			localAddrs = append(localAddrs, a6)
		}
	}
	dnsAddrs := []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("1.0.0.1"),
	}
	mtu := wgCfg.MTU
	if mtu <= 0 {
		mtu = 1280
	}

	rootCtx, rootCancel := context.WithCancel(context.Background())
	dialCtx, dialCancel := context.WithTimeout(rootCtx, 20*time.Second)

	e.mu.Lock()
	e.attemptID++
	myID := e.attemptID
	e.connecting = true
	e.mode = "chain_warp_vpngate"
	e.endpoint = wgCfg.Endpoint
	e.exitNode = ovpnOpts.Remote + ":" + ovpnOpts.Port
	e.phase = fmt.Sprintf("链式第1跳：正在建立 WARP 隧道 (%s)…", wgCfg.Endpoint)
	e.lastError = ""
	e.connectCancel = func() {
		dialCancel()
		rootCancel()
	}
	e.mu.Unlock()

	cleanupPending := func(dev *device.Device) {
		dialCancel()
		rootCancel()
		if dev != nil {
			go dev.Close()
		}
		e.mu.Lock()
		if e.attemptID == myID {
			e.connecting = false
			e.connectCancel = nil
			e.pendingDev = nil
			e.pendingConn = nil
		}
		e.mu.Unlock()
	}

	netTun, tnet, err := netstack.CreateNetTUN(localAddrs, dnsAddrs, mtu)
	if err != nil {
		cleanupPending(nil)
		msg := "创建 WARP 网络栈失败: " + err.Error()
		e.setFailed(myID, msg)
		return "", errors.New(msg)
	}

	bind := NewWarpBind(conn.NewDefaultBind(), wgCfg.Reserved, wgCfg.awgOptions())
	logger := device.NewLogger(device.LogLevelError, "(vegsh-chain-wg) ")
	dev := device.NewDevice(netTun, bind, logger)

	e.mu.Lock()
	if e.attemptID != myID {
		e.mu.Unlock()
		cleanupPending(dev)
		return "", errors.New("连接已取消")
	}
	e.pendingDev = dev
	e.mu.Unlock()

	if err := dev.IpcSet(uapi); err != nil {
		cleanupPending(dev)
		msg := "WARP IPC 初始化失败: " + err.Error()
		e.setFailed(myID, msg)
		return "", errors.New(msg)
	}
	if err := dev.Up(); err != nil {
		cleanupPending(dev)
		msg := "WARP 隧道启动失败: " + err.Error()
		e.setFailed(myID, msg)
		return "", errors.New(msg)
	}

	// Phase 1: Fast pre-check (5s) that WARP Hop-1 actually completes WireGuard handshake!
	// Prevents hanging 25s on a dead WARP endpoint.
	e.setPhase(myID, fmt.Sprintf("链式第1跳：验证 WARP 连通性 (%s)…", wgCfg.Endpoint))
	probeCtx, probeCancel := context.WithTimeout(dialCtx, 5*time.Second)
	probeConn, probeErr := tnet.DialContext(probeCtx, "tcp", "1.1.1.1:80")
	probeCancel()
	if probeErr != nil {
		if e.isAborted(myID) || errors.Is(dialCtx.Err(), context.Canceled) {
			cleanupPending(dev)
			return "", errors.New("连接已取消")
		}
		cleanupPending(dev)
		msg := fmt.Sprintf("第1跳 WARP 节点 (%s) 无法建立隧道，请在 WARP 节点页重新扫描或切换节点", wgCfg.Endpoint)
		e.setFailed(myID, msg)
		return "", errors.New(msg)
	}
	_ = probeConn.Close()

	if e.isAborted(myID) {
		cleanupPending(dev)
		return "", errors.New("连接已取消")
	}

	// Phase 2: Dial Hop-2 VPNGate OpenVPN through WARP netstack with tracked conn & fast connect timeout.
	e.setPhase(myID, fmt.Sprintf("链式第2跳：通过 WARP 连接 VPNGate (%s:%s %s)…", ovpnOpts.Remote, ovpnOpts.Port, ovpnOpts.Proto))
	ovpnDialer := &trackedDialer{
		engine:         e,
		attemptID:      myID,
		connectTimeout: 8 * time.Second,
		onConnected: func() {
			e.setPhase(myID, fmt.Sprintf("链式第2跳：正在与 VPNGate (%s:%s) 进行 OpenVPN TLS 握手…", ovpnOpts.Remote, ovpnOpts.Port))
		},
		dialFn: func(c context.Context, network, addr string) (net.Conn, error) {
			return tnet.DialContext(c, network, addr)
		},
	}

	ovpnCfg := config.NewConfig(config.WithOpenVPNOptions(ovpnOpts))
	ovpnTun, err := tunnel.Start(dialCtx, ovpnDialer, ovpnCfg)
	dialCancel()
	if err != nil {
		if e.isAborted(myID) || errors.Is(rootCtx.Err(), context.Canceled) {
			cleanupPending(dev)
			return "", errors.New("连接已取消")
		}
		cleanupPending(dev)
		msg := fmt.Sprintf("第2跳 VPNGate (%s:%s) 握手失败 (%v)，建议换一个延迟较低的 VPNGate 节点重试", ovpnOpts.Remote, ovpnOpts.Port, err)
		e.setFailed(myID, msg)
		return "", errors.New(msg)
	}

	assigned := extractIPString(ovpnTun.LocalAddr())
	if assigned == "" {
		assigned = "10.211.1.2"
	}

	e.mu.Lock()
	if e.attemptID != myID {
		e.mu.Unlock()
		rootCancel()
		go func() {
			_ = ovpnTun.Close()
			dev.Close()
		}()
		return "", errors.New("连接已取消")
	}
	e.wgDevice = dev
	e.wgNet = tnet
	e.ovpnTun = ovpnTun
	e.cancel = rootCancel
	e.connectCancel = nil
	e.pendingDev = nil
	e.pendingConn = nil
	e.running = true
	e.connecting = false
	e.mode = "chain_warp_vpngate"
	e.phase = ""
	e.endpoint = wgCfg.Endpoint
	e.exitNode = ovpnOpts.Remote + ":" + ovpnOpts.Port
	e.assignedIP = assigned
	e.lastError = ""
	e.rxBytes.Store(0)
	e.txBytes.Store(0)
	e.mu.Unlock()
	return assigned, nil
}

type ChainVpnGateCandidate struct {
	HostName    string `json:"hostName"`
	IP          string `json:"ip"`
	RemoteHost  string `json:"remoteHost"`
	RemotePort  int    `json:"remotePort"`
	IspLabel    string `json:"ispLabel"`
	CountryLong string `json:"countryLong"`
	OvpnDecoded string `json:"ovpnDecoded"`
}

type ChainConnectRequest struct {
	WarpConfig    WireGuardConfig         `json:"warpConfig"`
	UseMasque     bool                    `json:"useMasque,omitempty"`
	MasqueConfig  MasqueConfig            `json:"masqueConfig,omitempty"`
	Candidates    []ChainVpnGateCandidate `json:"candidates"`
	PingTimeoutMs int                     `json:"pingTimeoutMs"` // default 5000ms for Google 204
}

type ChainConnectResponse struct {
	OK            bool   `json:"ok"`
	AssignedIP    string `json:"assignedIp,omitempty"`
	SelectedIndex int    `json:"selectedIndex"`
	SelectedIP    string `json:"selectedIp,omitempty"`
	SelectedPort  int    `json:"selectedPort,omitempty"`
	SelectedLabel string `json:"selectedLabel,omitempty"`
	Google204Ms   int64  `json:"google204Ms"`
	TriedCount    int    `json:"triedCount"`
	Error         string `json:"error,omitempty"`
}

func marshalChainResp(r ChainConnectResponse) string {
	b, _ := json.Marshal(r)
	return string(b)
}

// PrepareChainWarpVpnGateAuto establishes Hop-1 WARP once, then tries each VPNGate
// candidate in order: connects OpenVPN through WARP and pings Google's generate_204
// endpoint INSIDE the tunnel. If handshake fails OR Google 204 times out, it
// automatically switches to the next VPNGate candidate until one passes Google 204!
func (e *VpnEngine) PrepareChainWarpVpnGateAuto(reqJSON string) string {
	var req ChainConnectRequest
	if err := json.Unmarshal([]byte(reqJSON), &req); err != nil {
		return marshalChainResp(ChainConnectResponse{Error: "链式请求解析失败: " + err.Error()})
	}
	if len(req.Candidates) == 0 {
		return marshalChainResp(ChainConnectResponse{Error: "没有可用的 VPNGate 候选节点"})
	}
	if req.PingTimeoutMs <= 0 {
		req.PingTimeoutMs = 5000
	}

	e.Stop()

	hop1Endpoint := req.WarpConfig.Endpoint
	if req.UseMasque {
		hop1Endpoint = req.MasqueConfig.Endpoint
		if hop1Endpoint == "" {
			hop1Endpoint = net.JoinHostPort(masqueDefaultEndpointV4, "443")
		}
	}

	rootCtx, rootCancel := context.WithCancel(context.Background())

	e.mu.Lock()
	e.attemptID++
	myID := e.attemptID
	e.connecting = true
	e.mode = "chain_warp_vpngate"
	e.endpoint = hop1Endpoint
	if req.UseMasque {
		e.phase = fmt.Sprintf("链式第1跳：正在建立 WARP MASQUE 隧道 (%s)…", hop1Endpoint)
	} else {
		e.phase = fmt.Sprintf("链式第1跳：正在建立 WARP 隧道 (%s)…", hop1Endpoint)
	}
	e.lastError = ""
	e.connectCancel = rootCancel
	e.mu.Unlock()

	var dev *device.Device
	var mSess *masqueSession
	var tnet *netstack.Net

	cleanupPending := func(_ *device.Device) {
		rootCancel()
		if dev != nil {
			d := dev
			go d.Close()
		}
		if mSess != nil {
			ms := mSess
			go ms.Close()
		}
		e.mu.Lock()
		if e.attemptID == myID {
			e.connecting = false
			e.connectCancel = nil
			e.pendingDev = nil
			e.pendingMasque = nil
			e.pendingConn = nil
		}
		e.mu.Unlock()
	}

	if req.UseMasque {
		dialCtx, dialCancel := context.WithTimeout(rootCtx, 14*time.Second)
		ms, netObj, merr := startMasqueNetstack(dialCtx, req.MasqueConfig)
		dialCancel()
		if merr != nil {
			cleanupPending(nil)
			if e.isAborted(myID) {
				return marshalChainResp(ChainConnectResponse{Error: "连接已取消"})
			}
			msg := "第1跳 MASQUE 建链失败: " + merr.Error()
			e.setFailed(myID, msg)
			return marshalChainResp(ChainConnectResponse{Error: msg})
		}
		mSess = ms
		tnet = netObj
		e.mu.Lock()
		if e.attemptID != myID {
			e.mu.Unlock()
			cleanupPending(nil)
			return marshalChainResp(ChainConnectResponse{Error: "连接已取消"})
		}
		e.pendingMasque = mSess
		e.mu.Unlock()
	} else {
		uapi, err := buildWireGuardUAPI(req.WarpConfig)
		if err != nil {
			cleanupPending(nil)
			return marshalChainResp(ChainConnectResponse{Error: "WARP 配置无效: " + err.Error()})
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
		dnsAddrs := []netip.Addr{
			netip.MustParseAddr("1.1.1.1"),
			netip.MustParseAddr("1.0.0.1"),
		}
		mtu := req.WarpConfig.MTU
		if mtu <= 0 {
			mtu = 1280
		}

		netTun, netObj, err := netstack.CreateNetTUN(localAddrs, dnsAddrs, mtu)
		if err != nil {
			cleanupPending(nil)
			msg := "创建 WARP 网络栈失败: " + err.Error()
			e.setFailed(myID, msg)
			return marshalChainResp(ChainConnectResponse{Error: msg})
		}
		tnet = netObj

		bind := NewWarpBind(conn.NewDefaultBind(), req.WarpConfig.Reserved, req.WarpConfig.awgOptions())
		logger := device.NewLogger(device.LogLevelError, "(vegsh-chain-wg) ")
		dev = device.NewDevice(netTun, bind, logger)

		e.mu.Lock()
		if e.attemptID != myID {
			e.mu.Unlock()
			cleanupPending(dev)
			return marshalChainResp(ChainConnectResponse{Error: "连接已取消"})
		}
		e.pendingDev = dev
		e.mu.Unlock()

		if err := dev.IpcSet(uapi); err != nil {
			cleanupPending(dev)
			msg := "WARP IPC 初始化失败: " + err.Error()
			e.setFailed(myID, msg)
			return marshalChainResp(ChainConnectResponse{Error: msg})
		}
		if err := dev.Up(); err != nil {
			cleanupPending(dev)
			msg := "WARP 隧道启动失败: " + err.Error()
			e.setFailed(myID, msg)
			return marshalChainResp(ChainConnectResponse{Error: msg})
		}
	}

	// Phase 1: Verify WARP Hop-1 is alive (5s fast check)
	e.setPhase(myID, fmt.Sprintf("链式第1跳：验证 WARP 连通性 (%s)…", hop1Endpoint))
	probeCtx, probeCancel := context.WithTimeout(rootCtx, 5*time.Second)
	probeConn, probeErr := tnet.DialContext(probeCtx, "tcp", "1.1.1.1:80")
	probeCancel()
	if probeErr != nil {
		if e.isAborted(myID) || errors.Is(rootCtx.Err(), context.Canceled) {
			cleanupPending(dev)
			return marshalChainResp(ChainConnectResponse{Error: "连接已取消"})
		}
		cleanupPending(dev)
		msg := fmt.Sprintf("第1跳 WARP 节点 (%s) 无法建立隧道，请检查网络或切换节点", hop1Endpoint)
		e.setFailed(myID, msg)
		return marshalChainResp(ChainConnectResponse{Error: msg})
	}
	_ = probeConn.Close()

	// Resolve www.google.com IPv4 once through WARP 1.1.1.1:53
	warpResolver := &net.Resolver{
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
	gstaticIP := resolveGstaticIPv4(rootCtx, warpResolver)

	// Phase 2: Try candidates one by one until OpenVPN connects AND Google 204 passes!
	total := len(req.Candidates)
	pingTimeout := time.Duration(req.PingTimeoutMs) * time.Millisecond
	var lastErrMsg string

	for idx, cand := range req.Candidates {
		if e.isAborted(myID) || rootCtx.Err() != nil {
			cleanupPending(dev)
			return marshalChainResp(ChainConnectResponse{Error: "连接已取消", TriedCount: idx})
		}

		ovpnOpts, perr := ParseOpenVPNConfig(cand.OvpnDecoded)
		if perr != nil {
			lastErrMsg = perr.Error()
			continue
		}

		label := cand.IspLabel
		if label == "" {
			label = cand.CountryLong
		}
		if label == "" {
			label = cand.HostName
		}
		epStr := fmt.Sprintf("%s:%s", ovpnOpts.Remote, ovpnOpts.Port)

		e.setPhase(myID, fmt.Sprintf("链式第2跳 [%d/%d]：连接 %s (%s)…", idx+1, total, label, epStr))

		hopCtx, hopCancel := context.WithTimeout(rootCtx, 10*time.Second)
		ovpnDialer := &trackedDialer{
			engine:         e,
			attemptID:      myID,
			connectTimeout: 5 * time.Second,
			onConnected: func() {
				e.setPhase(myID, fmt.Sprintf("链式第2跳 [%d/%d]：与 %s (%s) OpenVPN 握手中…", idx+1, total, label, epStr))
			},
			dialFn: func(c context.Context, network, addr string) (net.Conn, error) {
				return tnet.DialContext(c, network, addr)
			},
		}

		ovpnCfg := config.NewConfig(config.WithOpenVPNOptions(ovpnOpts))
		ovpnTun, herr := tunnel.Start(hopCtx, ovpnDialer, ovpnCfg)
		hopCancel()
		if herr != nil {
			if e.isAborted(myID) || rootCtx.Err() != nil {
				cleanupPending(dev)
				return marshalChainResp(ChainConnectResponse{Error: "连接已取消", TriedCount: idx + 1})
			}
			lastErrMsg = fmt.Sprintf("%s (%s): %v", label, epStr, herr)
			e.setPhase(myID, fmt.Sprintf("[%d/%d] %s 握手失败，自动切换下一个节点…", idx+1, total, label))
			continue
		}

		assigned := extractIPString(ovpnTun.LocalAddr())
		if assigned == "" {
			assigned = "10.211.1.2"
		}

		// Ping Google 204 INSIDE this OpenVPN tunnel!
		e.setPhase(myID, fmt.Sprintf("链式第2跳 [%d/%d]：已连接 %s，正在测试 Google 204…", idx+1, total, label))
		pingCtx, pingCancel := context.WithTimeout(rootCtx, pingTimeout)
		rttMs, pingErr := probeOpenVPNGoogle204(pingCtx, ovpnTun, assigned, gstaticIP)
		pingCancel()

		if pingErr != nil {
			go ovpnTun.Close()
			e.mu.Lock()
			if e.attemptID == myID {
				e.pendingConn = nil
			}
			e.mu.Unlock()
			if e.isAborted(myID) || rootCtx.Err() != nil {
				cleanupPending(dev)
				return marshalChainResp(ChainConnectResponse{Error: "连接已取消", TriedCount: idx + 1})
			}
			lastErrMsg = fmt.Sprintf("%s (%s) Google 204 超时/失败: %v", label, epStr, pingErr)
			e.setPhase(myID, fmt.Sprintf("[%d/%d] %s Google 204 超时，自动切换下一个节点…", idx+1, total, label))
			continue
		}

		// Google 204 PASSED! Commit this verified tunnel!
		e.mu.Lock()
		if e.attemptID != myID {
			e.mu.Unlock()
			rootCancel()
			go func() {
				_ = ovpnTun.Close()
				if dev != nil {
					dev.Close()
				}
				if mSess != nil {
					mSess.Close()
				}
			}()
			return marshalChainResp(ChainConnectResponse{Error: "连接已取消", TriedCount: idx + 1})
		}
		e.wgDevice = dev
		e.masqueSess = mSess
		e.wgNet = tnet
		e.ovpnTun = ovpnTun
		e.cancel = rootCancel
		e.connectCancel = nil
		e.pendingDev = nil
		e.pendingMasque = nil
		e.pendingConn = nil
		e.running = true
		e.connecting = false
		e.mode = "chain_warp_vpngate"
		e.phase = ""
		e.endpoint = hop1Endpoint
		e.exitNode = epStr
		e.assignedIP = assigned
		e.lastError = ""
		e.rxBytes.Store(0)
		e.txBytes.Store(0)
		e.mu.Unlock()

		portInt, _ := strconv.Atoi(ovpnOpts.Port)
		return marshalChainResp(ChainConnectResponse{
			OK:            true,
			AssignedIP:    assigned,
			SelectedIndex: idx,
			SelectedIP:    cand.IP,
			SelectedPort:  portInt,
			SelectedLabel: label,
			Google204Ms:   rttMs,
			TriedCount:    idx + 1,
		})
	}

	cleanupPending(dev)
	msg := fmt.Sprintf("已连续尝试 %d 个 VPNGate 节点，均未通过 Google 204 连通性测试（最后原因: %s）。建议先在「VPNGate」页点击「延迟测试」筛选可用节点。", total, lastErrMsg)
	e.setFailed(myID, msg)
	return marshalChainResp(ChainConnectResponse{Error: msg, TriedCount: total})
}

// PrepareDirectVpnGate establishes a direct VPNGate OpenVPN tunnel without holding e.mu across I/O.
func (e *VpnEngine) PrepareDirectVpnGate(ovpnRaw string) (string, error) {
	e.Stop()

	ovpnOpts, err := ParseOpenVPNConfig(ovpnRaw)
	if err != nil {
		return "", fmt.Errorf("解析 VPNGate 配置失败: %w", err)
	}

	rootCtx, rootCancel := context.WithCancel(context.Background())
	dialCtx, dialCancel := context.WithTimeout(rootCtx, 18*time.Second)

	e.mu.Lock()
	e.attemptID++
	myID := e.attemptID
	e.connecting = true
	e.mode = "vpngate"
	e.endpoint = ovpnOpts.Remote + ":" + ovpnOpts.Port
	e.exitNode = ovpnOpts.Remote + ":" + ovpnOpts.Port
	e.phase = fmt.Sprintf("正在直连 VPNGate (%s:%s)…", ovpnOpts.Remote, ovpnOpts.Port)
	e.lastError = ""
	e.connectCancel = func() {
		dialCancel()
		rootCancel()
	}
	e.mu.Unlock()

	cleanupPending := func() {
		dialCancel()
		rootCancel()
		e.mu.Lock()
		if e.attemptID == myID {
			e.connecting = false
			e.connectCancel = nil
			e.pendingConn = nil
		}
		e.mu.Unlock()
	}

	rawDialer := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}
	ovpnDialer := &trackedDialer{
		engine:         e,
		attemptID:      myID,
		connectTimeout: 8 * time.Second,
		onConnected: func() {
			e.setPhase(myID, fmt.Sprintf("正在与 VPNGate (%s:%s) 进行 OpenVPN TLS 握手…", ovpnOpts.Remote, ovpnOpts.Port))
		},
		dialFn: rawDialer.DialContext,
	}

	ovpnCfg := config.NewConfig(config.WithOpenVPNOptions(ovpnOpts))
	ovpnTun, err := tunnel.Start(dialCtx, ovpnDialer, ovpnCfg)
	dialCancel()
	if err != nil {
		if e.isAborted(myID) || errors.Is(rootCtx.Err(), context.Canceled) {
			cleanupPending()
			return "", errors.New("连接已取消")
		}
		cleanupPending()
		msg := fmt.Sprintf("VPNGate 直连握手失败 (%v)，建议使用链式代理或更换节点", err)
		e.setFailed(myID, msg)
		return "", errors.New(msg)
	}

	assigned := extractIPString(ovpnTun.LocalAddr())
	if assigned == "" {
		assigned = "10.211.1.2"
	}

	e.mu.Lock()
	if e.attemptID != myID {
		e.mu.Unlock()
		rootCancel()
		go func() { _ = ovpnTun.Close() }()
		return "", errors.New("连接已取消")
	}
	e.ovpnTun = ovpnTun
	e.cancel = rootCancel
	e.connectCancel = nil
	e.pendingConn = nil
	e.running = true
	e.connecting = false
	e.mode = "vpngate"
	e.phase = ""
	e.endpoint = ovpnOpts.Remote + ":" + ovpnOpts.Port
	e.exitNode = ovpnOpts.Remote + ":" + ovpnOpts.Port
	e.assignedIP = assigned
	e.lastError = ""
	e.rxBytes.Store(0)
	e.txBytes.Store(0)
	e.mu.Unlock()
	return assigned, nil
}

// AttachTunToOpenVPN bridges raw Layer-3 IP packets between the Android VpnService
// TUN file descriptor and the active minivpn OpenVPN tunnel.
func (e *VpnEngine) AttachTunToOpenVPN(tunFd int) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.ovpnTun == nil {
		return errors.New("no active OpenVPN tunnel prepared")
	}

	// Keep non-blocking so Go's netpoller immediately wakes Read() when tunFile.Close() is called.
	_ = syscall.SetNonblock(tunFd, true)
	tunFile := os.NewFile(uintptr(tunFd), "vegsh-tun")
	if tunFile == nil {
		return fmt.Errorf("invalid tun fd %d", tunFd)
	}
	e.tunFile = tunFile
	ovpnTun := e.ovpnTun
	myAttemptID := e.attemptID
	assignedIP := e.assignedIP
	if assignedIP == "" {
		assignedIP = "10.211.1.2"
	}

	mux, muxErr := NewTunnelMux(assignedIP, "", 1380)
	if muxErr == nil && mux != nil {
		e.activeMux = mux
	}

	var ovpnWriteMu sync.Mutex
	writeOvpn := func(pkt []byte) (int, error) {
		ovpnWriteMu.Lock()
		defer ovpnWriteMu.Unlock()
		return ovpnTun.Write(pkt)
	}

	if mux != nil {
		mux.StartPacketUplinkBridge(func(pkt []byte) error {
			if len(pkt) == 0 || (pkt[0]>>4) != 4 {
				return nil
			}
			written, err := writeOvpn(pkt)
			if err == nil {
				e.txBytes.Add(int64(written))
			}
			return err
		})
	}

	// TUN -> OpenVPN (uplink)
	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := tunFile.Read(buf)
			if err != nil {
				if !errors.Is(err, io.EOF) && !errors.Is(err, os.ErrClosed) {
					e.handleTunnelDrop(myAttemptID, "tun read: "+err.Error())
				} else {
					e.handleTunnelDrop(myAttemptID, "")
				}
				return
			}
			if n <= 0 {
				continue
			}
			// Forward IPv4 packets into OpenVPN tunnel (copy slice since TUN.Write sends on channel)
			if (buf[0] >> 4) != 4 {
				continue
			}
			// DNS 拦截：OpenVPN 不走 WrapTunWithMux，tun 上行只有这一处 Read，
			// 因此在这里单独挂一次（与 MASQUE 同样的处理方式）。
			// 国外解析走 mux.tnet 注入 netstack，由 StartPacketUplinkBridge 送进 OpenVPN 隧道。
			if dnsEnabled() {
				if off, isDns := isDnsQueryPacket(buf[:n]); isDns {
					dnsIntercepted.Add(1)
					pktCopy := make([]byte, n)
					copy(pktCopy, buf[:n])
					go func(q []byte, o int) {
						resp := HandleDnsQuery(mux, q, o)
						if resp == nil {
							// 不接管就原样送进隧道
							if written, werr := writeOvpn(q); werr == nil {
								e.txBytes.Add(int64(written))
							} else {
								dnsLog("OpenVPN 上行转发 DNS 包失败：%v", werr)
							}
							return
						}
						if written, werr := tunFile.Write(resp); werr == nil {
							e.rxBytes.Add(int64(written))
						}
					}(pktCopy, off)
					continue
				}
			}
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			written, err := writeOvpn(pkt)
			if err != nil {
				e.handleTunnelDrop(myAttemptID, "ovpn write: "+err.Error())
				return
			}
			e.txBytes.Add(int64(written))
		}
	}()

	// OpenVPN -> TUN (downlink)
	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := ovpnTun.Read(buf)
			if err != nil {
				if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
					e.handleTunnelDrop(myAttemptID, "ovpn read: "+err.Error())
				} else {
					e.handleTunnelDrop(myAttemptID, "远端 OpenVPN 隧道已断开")
				}
				return
			}
			if n <= 0 {
				continue
			}
			if mux != nil && mux.TryDeliverDownlink(buf[:n]) {
				e.rxBytes.Add(int64(n))
				continue
			}
			written, err := tunFile.Write(buf[:n])
			if err != nil {
				if !errors.Is(err, os.ErrClosed) {
					e.handleTunnelDrop(myAttemptID, "tun write: "+err.Error())
				} else {
					e.handleTunnelDrop(myAttemptID, "")
				}
				return
			}
			e.rxBytes.Add(int64(written))
		}
	}()

	return nil
}

// handleTunnelDrop cleanly tears down the active tunnel when either TUN or OpenVPN
// fails unexpectedly in the background, preventing zombie goroutines and CPU burn.
func (e *VpnEngine) handleTunnelDrop(myID uint64, reason string) {
	e.mu.Lock()
	if e.attemptID != myID || !e.running {
		e.mu.Unlock()
		return
	}
	e.running = false
	e.mode = "idle"
	if reason != "" && e.lastError == "" {
		e.lastError = reason
	}
	cancel := e.cancel
	tunFile := e.tunFile
	ovpnTun := e.ovpnTun
	wgDevice := e.wgDevice
	masqueSess := e.masqueSess
	activeMux := e.activeMux
	e.cancel = nil
	e.tunFile = nil
	e.ovpnTun = nil
	e.wgDevice = nil
	e.masqueSess = nil
	e.activeMux = nil
	e.wgNet = nil
	e.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	go func() {
		if activeMux != nil {
			activeMux.Close()
		}
		if tunFile != nil {
			_ = tunFile.Close()
		}
		if ovpnTun != nil {
			_ = ovpnTun.Close()
		}
		if wgDevice != nil {
			wgDevice.Close()
		}
		if masqueSess != nil {
			masqueSess.Close()
		}
	}()
}

func (e *VpnEngine) setFailed(myID uint64, msg string) {
	e.mu.Lock()
	if e.attemptID == myID {
		e.connecting = false
		e.running = false
		e.phase = ""
		e.lastError = msg
	}
	e.mu.Unlock()
}

func (e *VpnEngine) setLastError(msg string) {
	e.mu.Lock()
	if e.running && e.lastError == "" {
		e.lastError = msg
	}
	e.mu.Unlock()
}

// Stop aborts any in-flight handshake AND tears down any active tunnel.
// Guaranteed non-blocking (<5ms): releases e.mu before closing network handles
// and runs slow device/tunnel teardown asynchronously.
func (e *VpnEngine) Stop() error {
	e.mu.Lock()
	e.attemptID++
	connectCancel := e.connectCancel
	cancel := e.cancel
	pendingConn := e.pendingConn
	pendingDev := e.pendingDev
	pendingMasque := e.pendingMasque
	tunFile := e.tunFile
	ovpnTun := e.ovpnTun
	wgDevice := e.wgDevice
	masqueSess := e.masqueSess
	protonDevice := e.protonDevice
	activeMux := e.activeMux

	e.connectCancel = nil
	e.cancel = nil
	e.pendingConn = nil
	e.pendingDev = nil
	e.pendingMasque = nil
	e.tunFile = nil
	e.ovpnTun = nil
	e.wgDevice = nil
	e.masqueSess = nil
	e.protonDevice = nil
	e.activeMux = nil
	e.wgNet = nil
	e.running = false
	e.connecting = false
	e.mode = "idle"
	e.phase = ""
	e.endpoint = ""
	e.exitNode = ""
	e.assignedIP = ""
	e.mu.Unlock()

	// Cancel any in-flight handshake, probe, or scan immediately
	CancelWarpScan()
	CancelWarpGoogleProbe()
	if connectCancel != nil {
		connectCancel()
	}
	if cancel != nil {
		cancel()
	}
	// Closing pendingConn synchronously immediately interrupts any blocked read/TLS handshake
	if pendingConn != nil {
		_ = pendingConn.Close()
	}

	// Tear down heavier resources asynchronously so Stop() NEVER blocks the caller
	if activeMux != nil || tunFile != nil || ovpnTun != nil || pendingDev != nil || pendingMasque != nil || protonDevice != nil || wgDevice != nil || masqueSess != nil {
		go func() {
			if activeMux != nil {
				activeMux.Close()
			}
			if tunFile != nil {
				_ = tunFile.Close()
			}
			if ovpnTun != nil {
				_ = ovpnTun.Close()
			}
			if protonDevice != nil {
				protonDevice.Close()
			}
			if pendingDev != nil && pendingDev != wgDevice {
				pendingDev.Close()
			}
			if wgDevice != nil {
				wgDevice.Close()
			}
			if pendingMasque != nil && pendingMasque != masqueSess {
				pendingMasque.Close()
			}
			if masqueSess != nil {
				masqueSess.Close()
			}
		}()
	}

	return nil
}

func (e *VpnEngine) GetStats() EngineStats {
	e.mu.Lock()
	running := e.running
	connecting := e.connecting
	mode := e.mode
	phase := e.phase
	endpoint := e.endpoint
	exitNode := e.exitNode
	assignedIP := e.assignedIP
	lastError := e.lastError
	dev := e.wgDevice
	protonDev := e.protonDevice
	e.mu.Unlock()

	rx := e.rxBytes.Load()
	tx := e.txBytes.Load()

	// For WireGuard / Chain-WARP-Proton modes, query exact counters via WireGuard UAPI outside e.mu
	statsDev := dev
	if mode == "chain_warp_proton" && protonDev != nil {
		statsDev = protonDev
	}
	if running && (mode == "wireguard" || mode == "chain_warp_proton") && statsDev != nil {
		if ipc, err := statsDev.IpcGet(); err == nil {
			for _, line := range strings.Split(ipc, "\n") {
				if strings.HasPrefix(line, "rx_bytes=") {
					if v, err := strconv.ParseInt(strings.TrimPrefix(line, "rx_bytes="), 10, 64); err == nil {
						rx = v
					}
				} else if strings.HasPrefix(line, "tx_bytes=") {
					if v, err := strconv.ParseInt(strings.TrimPrefix(line, "tx_bytes="), 10, 64); err == nil {
						tx = v
					}
				}
			}
		}
	}

	return EngineStats{
		Running:    running,
		Connecting: connecting,
		Mode:       mode,
		Phase:      phase,
		Endpoint:   endpoint,
		ExitNode:   exitNode,
		AssignedIP: assignedIP,
		RxBytes:    rx,
		TxBytes:    tx,
		LastError:  lastError,
	}
}

func extractIPString(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	s := addr.String()
	if idx := strings.IndexByte(s, '/'); idx > 0 {
		s = s[:idx]
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	if ip := net.ParseIP(s); ip != nil && ip.To4() != nil {
		return ip.To4().String()
	}
	return ""
}

// GetStatsJSON returns JSON-encoded EngineStats.
func GetStatsJSON() string {
	b, _ := json.Marshal(globalEngine.GetStats())
	return string(b)
}
