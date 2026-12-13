package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type muxFlowKey struct {
	proto      uint8
	remoteIP   [16]byte
	remotePort uint16
	localPort  uint16
}

// extractMuxFlowKey extracts the 4-tuple (proto, remoteIP, remotePort, localPort)
// for IPv4/IPv6 TCP & UDP packets so internal netstack traffic (LAN proxy &
// active-tunnel Google 204 health checks) can safely share the active VPN tunnel
// alongside Android's system TUN with zero port/key collisions.
func extractMuxFlowKey(pkt []byte, uplink bool) (muxFlowKey, bool) {
	if len(pkt) < 20 {
		return muxFlowKey{}, false
	}
	ver := pkt[0] >> 4
	switch ver {
	case 4:
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl+4 {
			return muxFlowKey{}, false
		}
		proto := pkt[9]
		if proto != 6 && proto != 17 {
			return muxFlowKey{}, false
		}
		srcPort := binary.BigEndian.Uint16(pkt[ihl : ihl+2])
		dstPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
		var k muxFlowKey
		k.proto = proto
		if uplink {
			copy(k.remoteIP[12:], pkt[16:20])
			k.remotePort = dstPort
			k.localPort = srcPort
		} else {
			copy(k.remoteIP[12:], pkt[12:16])
			k.remotePort = srcPort
			k.localPort = dstPort
		}
		return k, true

	case 6:
		if len(pkt) < 44 {
			return muxFlowKey{}, false
		}
		proto := pkt[6]
		if proto != 6 && proto != 17 {
			return muxFlowKey{}, false
		}
		srcPort := binary.BigEndian.Uint16(pkt[40:42])
		dstPort := binary.BigEndian.Uint16(pkt[42:44])
		var k muxFlowKey
		k.proto = proto
		if uplink {
			copy(k.remoteIP[:], pkt[24:40])
			k.remotePort = dstPort
			k.localPort = srcPort
		} else {
			copy(k.remoteIP[:], pkt[8:24])
			k.remotePort = srcPort
			k.localPort = dstPort
		}
		return k, true

	default:
		return muxFlowKey{}, false
	}
}

// TunnelMux multiplexes an internal gVisor netstack onto the active VPN tunnel
// (WireGuard, AWG, MASQUE, OpenVPN, or Proton) so both LAN proxy clients and
// live active-tunnel Google 204 health checks route directly through the active VPN.
type TunnelMux struct {
	netTun   tun.Device
	tnet     *netstack.Net
	resolver *net.Resolver

	flows      sync.Map // muxFlowKey -> int64 (last active Unix sec)
	downlinkCh chan []byte
	// dnsReplyCh 承载被拦截并构造好的 DNS 应答包。
	//
	// 不能直接写 netTun（那是内部 netstack），也不能直接写 real（会被
	// TryDeliverDownlink 误判成内部流）。这里交给 WrapTunWithMux 里
	// 的写回 goroutine，从 uplinkCh 的同侧注入，走 wireguard-go 的正常下行路径。
	dnsReplyCh  chan []byte
	closed      atomic.Bool
	closeOnce   sync.Once
	closeSignal chan struct{}
}

func NewTunnelMux(ipv4Str, ipv6Str string, mtu int) (*TunnelMux, error) {
	if mtu <= 0 || mtu > 1420 {
		mtu = 1280
	}
	v4 := strings.TrimSpace(ipv4Str)
	if v4 == "" {
		v4 = "172.16.0.2"
	}
	a4, err := netip.ParseAddr(v4)
	if err != nil {
		a4 = netip.MustParseAddr("172.16.0.2")
	}
	localAddrs := []netip.Addr{a4}
	if v6 := strings.TrimSpace(ipv6Str); v6 != "" {
		if a6, err := netip.ParseAddr(v6); err == nil {
			localAddrs = append(localAddrs, a6)
		}
	}
	dnsAddrs := []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("8.8.8.8"),
	}

	netTun, tnet, err := netstack.CreateNetTUN(localAddrs, dnsAddrs, mtu)
	if err != nil {
		return nil, fmt.Errorf("create tunnel mux netstack: %w", err)
	}

	m := &TunnelMux{
		netTun:      netTun,
		tnet:        tnet,
		resolver:    makeNetstackDNSResolver(tnet),
		downlinkCh:  make(chan []byte, 256),
		dnsReplyCh:  make(chan []byte, 256),
		closeSignal: make(chan struct{}),
	}

	// Dedicated downlink injector avoids gVisor lock re-entrancy / deadlock
	go func() {
		for {
			select {
			case <-m.closeSignal:
				return
			case pkt := <-m.downlinkCh:
				if m.closed.Load() {
					return
				}
				_, _ = m.netTun.Write([][]byte{pkt}, 0)
			}
		}
	}()

	// Periodic stale flow table sweeper (TTL 180s)
	go func() {
		ticker := time.NewTicker(45 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-m.closeSignal:
				return
			case <-ticker.C:
				cutoff := time.Now().Unix() - 180
				m.flows.Range(func(k, v any) bool {
					if ts, ok := v.(int64); ok && ts < cutoff {
						m.flows.Delete(k)
					}
					return true
				})
			}
		}
	}()

	return m, nil
}

func (m *TunnelMux) RecordUplinkPacket(pkt []byte) {
	if k, ok := extractMuxFlowKey(pkt, true); ok {
		m.flows.Store(k, time.Now().Unix())
	}
}

// TryDeliverDownlink returns true if the packet belongs to an internal netstack
// flow (LAN proxy / active health ping) and queues it for delivery into netstack.
func (m *TunnelMux) TryDeliverDownlink(pkt []byte) bool {
	if m == nil || m.closed.Load() {
		return false
	}
	k, ok := extractMuxFlowKey(pkt, false)
	if !ok {
		return false
	}
	if _, exists := m.flows.Load(k); !exists {
		return false
	}
	m.flows.Store(k, time.Now().Unix())
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case m.downlinkCh <- cp:
	default:
		// Drop only if internal queue is completely saturated
	}
	return true
}

// StartPacketUplinkBridge reads packets emitted by the internal netstack and
// forwards them through sendUplink (used by MASQUE and OpenVPN bridges).
func (m *TunnelMux) StartPacketUplinkBridge(sendUplink func(pkt []byte) error) {
	go func() {
		bufs := [][]byte{make([]byte, 65535)}
		sizes := []int{0}
		for !m.closed.Load() {
			n, err := m.netTun.Read(bufs, sizes, 0)
			if err != nil || n <= 0 {
				return
			}
			sz := sizes[0]
			if sz <= 0 {
				continue
			}
			pkt := make([]byte, sz)
			copy(pkt, bufs[0][:sz])
			m.RecordUplinkPacket(pkt)
			if werr := sendUplink(pkt); werr != nil && m.closed.Load() {
				return
			}
		}
	}()
}

// DialContext dials a TCP/UDP address through the active VPN tunnel, resolving
// domain names via 1.1.1.1 inside the tunnel to prevent DNS leaks.
func (m *TunnelMux) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if m == nil || m.closed.Load() {
		return nil, errors.New("VPN 隧道未就绪")
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return m.tnet.DialContext(ctx, network, address)
	}
	if net.ParseIP(host) == nil {
		rCtx, rCancel := context.WithTimeout(ctx, 6*time.Second)
		ips, rerr := m.resolver.LookupHost(rCtx, host)
		rCancel()
		if rerr != nil || len(ips) == 0 {
			return nil, fmt.Errorf("DNS 解析失败 (%s): %v", host, rerr)
		}
		chosen := ips[0]
		for _, ipStr := range ips {
			if p := net.ParseIP(ipStr); p != nil && p.To4() != nil {
				chosen = p.To4().String()
				break
			}
		}
		address = net.JoinHostPort(chosen, port)
	}
	return m.tnet.DialContext(ctx, network, address)
}

func (m *TunnelMux) Close() {
	if m == nil {
		return
	}
	m.closeOnce.Do(func() {
		m.closed.Store(true)
		close(m.closeSignal)
		if m.netTun != nil {
			_ = m.netTun.Close()
		}
	})
}

// muxTunDevice wraps a real Android tun.Device (used by wireguard-go for
// WireGuard, AWG, and Proton Hop-2) so TunnelMux shares the same WireGuard device.
type muxTunDevice struct {
	real      tun.Device
	mux       *TunnelMux
	uplinkCh  chan []byte
	closeOnce sync.Once
	closedCh  chan struct{}
}

func WrapTunWithMux(real tun.Device, mux *TunnelMux) tun.Device {
	d := &muxTunDevice{
		real:     real,
		mux:      mux,
		uplinkCh: make(chan []byte, 256),
		closedCh: make(chan struct{}),
	}

	// Reader 1: Android system TUN -> WireGuard device
	go func() {
		batch := real.BatchSize()
		if batch < 1 {
			batch = 1
		}
		bufs := make([][]byte, batch)
		sizes := make([]int, batch)
		const hdrOffset = 16
		for i := range bufs {
			bufs[i] = make([]byte, 65535)
		}
		for {
			n, err := real.Read(bufs, sizes, hdrOffset)
			if err != nil {
				d.Close()
				return
			}
			for i := 0; i < n; i++ {
				sz := sizes[i]
				if sz <= 0 {
					continue
				}
				pkt := make([]byte, sz)
				copy(pkt, bufs[i][hdrOffset:hdrOffset+sz])

				// DNS 拦截：在 tun 的上行咽喉截获「UDP 目的端口 53」的包，
				// 就地解析后把应答塞回下行队列，不再让它进隧道。
				//
				// 放在这里而不是 muxTunDevice.Read 的原因：
				// Read 被 wireguard-go 直接消费，若在其中做同步网络 IO（解析 DNS 可能要
				// 上百毫秒），会把整条隧道的收发全部阻塞。这里在独立 goroutine 里处理。
				if dnsEnabled() {
					if off, ok := isDnsQueryPacket(pkt); ok {
						dnsIntercepted.Add(1)
						go func(q []byte, o int) {
							resp := HandleDnsQuery(mux, q, o)
							if resp == nil {
								// 不接管就原样放行，避免把包吞掉
								select {
								case d.uplinkCh <- q:
								case <-d.closedCh:
								}
								return
							}
							select {
							case mux.dnsReplyCh <- resp:
							case <-d.closedCh:
							}
						}(pkt, off)
						continue
					}
				}

				select {
				case d.uplinkCh <- pkt:
				case <-d.closedCh:
					return
				}
			}
		}
	}()

	// Reader 2: Internal netstack (LAN proxy & active 204 ping) -> WireGuard device
	go func() {
		bufs := [][]byte{make([]byte, 65535)}
		sizes := []int{0}
		for {
			n, err := mux.netTun.Read(bufs, sizes, 0)
			if err != nil || n <= 0 {
				return
			}
			sz := sizes[0]
			if sz <= 0 {
				continue
			}
			pkt := make([]byte, sz)
			copy(pkt, bufs[0][:sz])
			mux.RecordUplinkPacket(pkt)
			select {
			case d.uplinkCh <- pkt:
			case <-d.closedCh:
				return
			}
		}
	}()

	// Writer: DNS 应答 -> 真 tun（下行方向）
	//
	// 必须走 real.Write 而不是 uplinkCh：应答是发往设备的包，
	// 方向与上行相反，混进 uplinkCh 会被当成待发送数据再送进隧道。
	// 也不能走 mux.downlinkCh，那是内部 netstack 的注入通道。
	go func() {
		for {
			select {
			case <-d.closedCh:
				return
			case <-mux.closeSignal:
				return
			case pkt := <-mux.dnsReplyCh:
				if len(pkt) == 0 {
					continue
				}
				_, _ = real.Write([][]byte{pkt}, 0)
			}
		}
	}()

	return d
}

func (d *muxTunDevice) File() *os.File {
	return d.real.File()
}

func (d *muxTunDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	var first []byte
	select {
	case pkt := <-d.uplinkCh:
		first = pkt
	case <-d.closedCh:
		return 0, os.ErrClosed
	}

	count := 0
	put := func(pkt []byte) {
		if offset+len(pkt) > len(bufs[count]) {
			return
		}
		copy(bufs[count][offset:], pkt)
		sizes[count] = len(pkt)
		count++
	}
	put(first)

	// Drain additional ready packets into the same batch for high throughput
	for count < len(bufs) {
		select {
		case pkt := <-d.uplinkCh:
			put(pkt)
		default:
			return count, nil
		}
	}
	return count, nil
}

func (d *muxTunDevice) Write(bufs [][]byte, offset int) (int, error) {
	forward := make([][]byte, 0, len(bufs))
	intercepted := 0
	for _, b := range bufs {
		if len(b) <= offset {
			continue
		}
		pkt := b[offset:]
		if d.mux.TryDeliverDownlink(pkt) {
			intercepted++
			continue
		}
		forward = append(forward, b)
	}
	if len(forward) == 0 {
		return intercepted, nil
	}
	n, err := d.real.Write(forward, offset)
	return n + intercepted, err
}

func (d *muxTunDevice) MTU() (int, error) {
	return d.real.MTU()
}

func (d *muxTunDevice) Name() (string, error) {
	return d.real.Name()
}

func (d *muxTunDevice) Events() <-chan tun.Event {
	return d.real.Events()
}

func (d *muxTunDevice) Close() error {
	var err error
	d.closeOnce.Do(func() {
		close(d.closedCh)
		d.mux.Close()
		err = d.real.Close()
	})
	return err
}

func (d *muxTunDevice) BatchSize() int {
	bs := d.real.BatchSize()
	if bs < 1 {
		return 1
	}
	return bs
}

// DialActiveTunnel dials through the currently running VPN tunnel's TunnelMux.
func (e *VpnEngine) DialActiveTunnel(ctx context.Context, network, address string) (net.Conn, error) {
	e.mu.Lock()
	running := e.running
	mux := e.activeMux
	e.mu.Unlock()
	if !running || mux == nil {
		return nil, errors.New("当前未连接 VPN")
	}
	return mux.DialContext(ctx, network, address)
}

type ActivePingResponse struct {
	OK    bool   `json:"ok"`
	RttMs int64  `json:"rttMs"`
	Error string `json:"error,omitempty"`
}

// PingActiveTunnelGoogle204 executes a real HTTPS GET https://www.google.com/generate_204
// inside the currently active VPN tunnel (Zero extra tunnel / Zero key collision).
func (e *VpnEngine) PingActiveTunnelGoogle204(timeoutMs int) string {
	if timeoutMs <= 0 {
		timeoutMs = 4500
	}
	e.mu.Lock()
	running := e.running
	mux := e.activeMux
	e.mu.Unlock()

	if !running || mux == nil {
		b, _ := json.Marshal(ActivePingResponse{OK: false, RttMs: -1, Error: "VPN 未连接"})
		return string(b)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()

	targetIP := resolveGstaticIPv4(ctx, mux.resolver)
	start := time.Now()
	rawConn, err := mux.tnet.DialContext(ctx, "tcp", net.JoinHostPort(targetIP, "443"))
	if err != nil {
		b, _ := json.Marshal(ActivePingResponse{OK: false, RttMs: -1, Error: err.Error()})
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
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		b, _ := json.Marshal(ActivePingResponse{OK: false, RttMs: -1, Error: "TLS: " + err.Error()})
		return string(b)
	}
	defer tlsConn.Close()

	reqStr := "GET /generate_204 HTTP/1.1\r\nHost: www.google.com\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
	if _, err := tlsConn.Write([]byte(reqStr)); err != nil {
		b, _ := json.Marshal(ActivePingResponse{OK: false, RttMs: -1, Error: err.Error()})
		return string(b)
	}

	br := bufio.NewReader(tlsConn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		b, _ := json.Marshal(ActivePingResponse{OK: false, RttMs: -1, Error: err.Error()})
		return string(b)
	}
	statusLine = strings.TrimSpace(statusLine)
	if !strings.Contains(statusLine, "204") && !strings.Contains(statusLine, "200") {
		b, _ := json.Marshal(ActivePingResponse{OK: false, RttMs: -1, Error: statusLine})
		return string(b)
	}

	rtt := time.Since(start).Milliseconds()
	if rtt <= 0 {
		rtt = 1
	}
	b, _ := json.Marshal(ActivePingResponse{OK: true, RttMs: rtt})
	return string(b)
}
