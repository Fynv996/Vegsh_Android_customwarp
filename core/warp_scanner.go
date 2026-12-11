package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	mathrand "math/rand"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	warpDefaultPeerPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
	wgConstruction           = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	wgIdentifier             = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	wgLabelMAC1              = "mac1----"
)

// High-success WARP UDP ports tried first (especially effective on mobile 4G/5G NATs)
var warpFastPorts = []int{
	2408, 500, 1701, 4500, 854, 894, 908, 928, 1002, 2371, 3138, 4233, 7156, 8854,
}

// Full Cloudflare WARP WireGuard UDP port list
var warpDefaultPorts = []int{
	2408, 500, 1701, 4500, 854, 859, 864, 878, 880, 890,
	891, 894, 903, 908, 928, 934, 939, 942, 943, 945,
	946, 955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070,
	1074, 1180, 1387, 1843, 2371, 2506, 3138, 3476, 3581, 3854,
	4177, 4198, 4233, 5279, 5956, 7103, 7152, 7156, 7281, 7559,
	8319, 8742, 8854, 8886,
}

// Verified active Cloudflare WARP 8.x.x.x subnets (AS13335)
var warp8xCIDRs = []string{
	"8.6.112.0/24",
	"8.34.70.0/24",
	"8.34.146.0/24",
	"8.35.211.0/24",
	"8.39.125.0/24",
	"8.39.204.0/24",
	"8.39.214.0/24",
	"8.47.69.0/24",
}

// Classic Cloudflare WARP 162.159.x / 188.114.x subnets (100% verified active for consumer WARP;
// note: 162.159.193.0/24 is Zero Trust only and does not reply to consumer WARP handshakes)
var warpClassicCIDRs = []string{
	"162.159.192.0/24",
	"162.159.195.0/24",
	"188.114.96.0/24",
	"188.114.97.0/24",
	"188.114.98.0/24",
	"188.114.99.0/24",
}

// Default IPv4 scan includes ALL 14 globally verified active consumer WARP /24 subnets
// (8x 8.x.x.x subnets + 2x 162.159.x subnets + 4x 188.114.x subnets)
var warpDefaultCIDRs = append(append([]string{}, warp8xCIDRs...), warpClassicCIDRs...)

// Cloudflare IATA airport code -> friendly Chinese city/region name
var coloNames = map[string]string{
	"SIN": "新加坡",
	"HKG": "香港",
	"TPE": "台北",
	"KHH": "高雄",
	"NRT": "东京",
	"HND": "东京",
	"KIX": "大阪",
	"FUK": "福冈",
	"OKA": "冲绳",
	"ICN": "首尔",
	"LAX": "洛杉矶",
	"SJC": "圣何塞",
	"SFO": "旧金山",
	"SEA": "西雅图",
	"DFW": "达拉斯",
	"ORD": "芝加哥",
	"IAD": "阿什本",
	"EWR": "纽约",
	"JFK": "纽约",
	"MIA": "迈阿密",
	"ATL": "亚特兰大",
	"FRA": "法兰克福",
	"AMS": "阿姆斯特丹",
	"LHR": "伦敦",
	"CDG": "巴黎",
	"ZRH": "苏黎世",
	"SYD": "悉尼",
	"MEL": "墨尔本",
	"BKK": "曼谷",
	"KUL": "吉隆坡",
	"MNL": "马尼拉",
	"BOM": "孟买",
	"DEL": "德里",
	"YVR": "温哥华",
	"YYZ": "多伦多",
}

type WarpScanRequest struct {
	PrivateKey        string   `json:"privateKey"`
	PeerPublicKey     string   `json:"peerPublicKey"`
	AddressV4         string   `json:"addressV4"`
	Reserved          []byte   `json:"reserved"`
	CIDRs             []string `json:"cidrs"`
	Scope             string   `json:"scope"` // "all" (default), "only_8x", "classic", "ipv6", "dual"
	Ports             []int    `json:"ports"`
	FastPorts         bool     `json:"fastPorts"`
	ProbeColo         bool     `json:"probeColo"`
	VerifyGoogle      bool     `json:"verifyGoogle"`
	VerifyConcurrency int      `json:"verifyConcurrency"`
	VerifyTimeoutMs   int      `json:"verifyTimeoutMs"`
	Concurrency       int      `json:"concurrency"`
	TimeoutMs         int      `json:"timeoutMs"`
	MaxIPs            int      `json:"maxIps"` // 0 = all IPs in CIDRs
}

type WarpNodeResult struct {
	IP          string `json:"ip"`
	Port        int    `json:"port"`
	RttMs       int64  `json:"rttMs"`
	GoogleRttMs int64  `json:"googleRttMs,omitempty"`
	Colo        string `json:"colo,omitempty"`
	Region      string `json:"region,omitempty"`
}

type WarpScanProgress struct {
	Scanning       bool             `json:"scanning"`
	Scanned        int64            `json:"scanned"`
	Total          int64            `json:"total"`
	Found          int64            `json:"found"`
	HandshakeFound int64            `json:"handshakeFound"`
	GoogleFailed   int64            `json:"googleFailed"`
	Phase          string           `json:"phase,omitempty"`
	Nodes          []WarpNodeResult `json:"nodes"`
}

var (
	scanMu             sync.Mutex
	scanCancel         context.CancelFunc
	scanActive         atomic.Bool
	scanTotal          atomic.Int64
	scanDone           atomic.Int64
	scanFoundCount     atomic.Int64
	scanHandshakeCount atomic.Int64
	scanGoogleFailCnt  atomic.Int64
	scanPhaseMu        sync.Mutex
	scanPhase          string
	scanFoundMu        sync.Mutex
	scanFoundList      []WarpNodeResult
)

func setScanPhase(p string) {
	scanPhaseMu.Lock()
	scanPhase = p
	scanPhaseMu.Unlock()
}

func getScanPhase() string {
	scanPhaseMu.Lock()
	defer scanPhaseMu.Unlock()
	return scanPhase
}

func CancelWarpScan() {
	scanMu.Lock()
	if scanCancel != nil {
		scanCancel()
	}
	scanMu.Unlock()
}

func GetWarpScanProgressJSON() string {
	scanFoundMu.Lock()
	nodesCopy := make([]WarpNodeResult, len(scanFoundList))
	copy(nodesCopy, scanFoundList)
	scanFoundMu.Unlock()

	sort.Slice(nodesCopy, func(i, j int) bool {
		if nodesCopy[i].RttMs != nodesCopy[j].RttMs {
			return nodesCopy[i].RttMs < nodesCopy[j].RttMs
		}
		return nodesCopy[i].IP < nodesCopy[j].IP
	})

	prog := WarpScanProgress{
		Scanning:       scanActive.Load(),
		Scanned:        scanDone.Load(),
		Total:          scanTotal.Load(),
		Found:          scanFoundCount.Load(),
		HandshakeFound: scanHandshakeCount.Load(),
		GoogleFailed:   scanGoogleFailCnt.Load(),
		Phase:          getScanPhase(),
		Nodes:          nodesCopy,
	}
	b, _ := json.Marshal(prog)
	return string(b)
}

// buildWireGuardHandshakeInitiation constructs a real 148-byte Noise_IKpsk2
// WireGuard Handshake Initiation packet with valid TAI64N timestamp and MAC1.
func buildWireGuardHandshakeInitiation(localPriv, peerPub [32]byte, reserved []byte) ([]byte, uint32, error) {
	var localPub [32]byte
	curve25519.ScalarBaseMult(&localPub, &localPriv)

	var ephPriv, ephPub [32]byte
	if _, err := rand.Read(ephPriv[:]); err != nil {
		return nil, 0, err
	}
	ephPriv[0] &= 248
	ephPriv[31] = (ephPriv[31] & 127) | 64
	curve25519.ScalarBaseMult(&ephPub, &ephPriv)

	chainKey := blake2s.Sum256([]byte(wgConstruction))
	h := blake2sSum(chainKey[:], []byte(wgIdentifier))
	h = blake2sSum(h[:], peerPub[:])

	chainKey = kdf1(chainKey, ephPub[:])
	h = blake2sSum(h[:], ephPub[:])

	ss1, err := curve25519.X25519(ephPriv[:], peerPub[:])
	if err != nil {
		return nil, 0, err
	}
	var key [32]byte
	chainKey, key = kdf2(chainKey, ss1)

	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, 0, err
	}
	var zeroNonce [12]byte
	encStatic := aead.Seal(nil, zeroNonce[:], localPub[:], h[:])
	h = blake2sSum(h[:], encStatic)

	ss2, err := curve25519.X25519(localPriv[:], peerPub[:])
	if err != nil {
		return nil, 0, err
	}
	chainKey, key = kdf2(chainKey, ss2)

	var ts [12]byte
	now := time.Now().UTC()
	taiSecs := uint64(now.Unix()) + 4611686018427387914
	binary.BigEndian.PutUint64(ts[0:8], taiSecs)
	binary.BigEndian.PutUint32(ts[8:12], uint32(now.Nanosecond()))

	aead2, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, 0, err
	}
	encTimestamp := aead2.Seal(nil, zeroNonce[:], ts[:], h[:])

	// Bytes [1..3] MUST be zero while computing MAC1; WARP reserved header is written AFTER MAC1.
	pkt := make([]byte, 148)
	pkt[0] = 1

	var senderIdxBytes [4]byte
	_, _ = rand.Read(senderIdxBytes[:])
	senderIdx := binary.LittleEndian.Uint32(senderIdxBytes[:])
	binary.LittleEndian.PutUint32(pkt[4:8], senderIdx)

	copy(pkt[8:40], ephPub[:])
	copy(pkt[40:88], encStatic)
	copy(pkt[88:116], encTimestamp)

	mac1Key := blake2sSum([]byte(wgLabelMAC1), peerPub[:])
	mac1Hash, err := blake2s.New128(mac1Key[:])
	if err != nil {
		return nil, 0, err
	}
	mac1Hash.Write(pkt[0:116])
	copy(pkt[116:132], mac1Hash.Sum(nil))

	if len(reserved) == 3 {
		pkt[1] = reserved[0]
		pkt[2] = reserved[1]
		pkt[3] = reserved[2]
	}

	return pkt, senderIdx, nil
}

func blake2sSum(parts ...[]byte) [32]byte {
	h, _ := blake2s.New256(nil)
	for _, p := range parts {
		h.Write(p)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func hmacBlake2s(key, data []byte) [32]byte {
	var ipad, opad [64]byte
	var k [32]byte
	if len(key) > 64 {
		k = blake2s.Sum256(key)
		copy(ipad[:], k[:])
		copy(opad[:], k[:])
	} else {
		copy(ipad[:], key)
		copy(opad[:], key)
	}
	for i := 0; i < 64; i++ {
		ipad[i] ^= 0x36
		opad[i] ^= 0x5c
	}
	h1, _ := blake2s.New256(nil)
	h1.Write(ipad[:])
	h1.Write(data)
	inner := h1.Sum(nil)

	h2, _ := blake2s.New256(nil)
	h2.Write(opad[:])
	h2.Write(inner)
	var out [32]byte
	copy(out[:], h2.Sum(nil))
	return out
}

func kdf1(key [32]byte, input []byte) [32]byte {
	prk := hmacBlake2s(key[:], input)
	return hmacBlake2s(prk[:], []byte{0x01})
}

func kdf2(key [32]byte, input []byte) ([32]byte, [32]byte) {
	prk := hmacBlake2s(key[:], input)
	t1 := hmacBlake2s(prk[:], []byte{0x01})
	buf := make([]byte, 33)
	copy(buf[:32], t1[:])
	buf[32] = 0x02
	t2 := hmacBlake2s(prk[:], buf)
	return t1, t2
}

// probeWarpEndpoint sends a genuine WireGuard Handshake Initiation packet over UDP
// (supporting both IPv4 and IPv6) and verifies a 92-byte Handshake Response (type 2)
// matching our sender index.
func probeWarpEndpoint(ctx context.Context, ip string, port int, localPriv, peerPub [32]byte, reserved []byte, timeout time.Duration) (int64, bool) {
	pkt, senderIdx, err := buildWireGuardHandshakeInitiation(localPriv, peerPub, reserved)
	if err != nil {
		return 0, false
	}

	network := "udp4"
	if strings.Contains(ip, ":") {
		network = "udp6"
	}
	dialer := net.Dialer{Timeout: timeout}
	c, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return 0, false
	}
	defer c.Close()

	_ = c.SetDeadline(time.Now().Add(timeout))
	start := time.Now()
	if _, err := c.Write(pkt); err != nil {
		return 0, false
	}

	resp := make([]byte, 256)
	n, err := c.Read(resp)
	if err != nil {
		return 0, false
	}
	rtt := time.Since(start).Milliseconds()
	if rtt < 1 {
		rtt = 1
	}

	if n == 92 && resp[0] == 2 {
		recvIdx := binary.LittleEndian.Uint32(resp[8:12])
		if recvIdx == senderIdx {
			return rtt, true
		}
	}
	if n == 64 && resp[0] == 3 {
		recvIdx := binary.LittleEndian.Uint32(resp[4:8])
		if recvIdx == senderIdx {
			return rtt, true
		}
	}
	return 0, false
}

// probeEndpointColo opens a short-lived userspace WireGuard tunnel to the endpoint
// and queries http://1.1.1.1/cdn-cgi/trace to discover the real Cloudflare PoP (colo)
// and confirm end-to-end data plane usability.
func probeEndpointColo(ctx context.Context, cfg WireGuardConfig) (string, string) {
	if ctx.Err() != nil {
		return "", ""
	}
	uapi, err := buildWireGuardUAPI(cfg)
	if err != nil {
		return "", ""
	}
	localV4 := cfg.AddressV4
	if localV4 == "" {
		localV4 = "172.16.0.2"
	}
	addr, err := netip.ParseAddr(localV4)
	if err != nil {
		addr = netip.MustParseAddr("172.16.0.2")
	}
	netTun, tnet, err := netstack.CreateNetTUN(
		[]netip.Addr{addr},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		1280,
	)
	if err != nil {
		return "", ""
	}
	dev := device.NewDevice(netTun, NewWarpBind(conn.NewDefaultBind(), cfg.Reserved, cfg.awgOptions()), device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()

	if err := dev.IpcSet(uapi); err != nil {
		return "", ""
	}
	if err := dev.Up(); err != nil {
		return "", ""
	}

	reqCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()

	hc := &http.Client{
		Timeout: 2500 * time.Millisecond,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(c context.Context, network, address string) (net.Conn, error) {
				return tnet.DialContext(c, network, address)
			},
		},
	}
	req, err := http.NewRequestWithContext(reqCtx, "GET", "http://1.1.1.1/cdn-cgi/trace", nil)
	if err != nil {
		return "", ""
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", ""
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", ""
	}
	for _, line := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(line, "colo=") {
			colo := strings.TrimSpace(strings.TrimPrefix(line, "colo="))
			region := coloNames[colo]
			if region == "" {
				region = colo
			}
			return colo, region
		}
	}
	return "", ""
}

func expandCIDRs(cidrs []string) []string {
	seen := make(map[string]struct{})
	var ips []string
	for _, c := range cidrs {
		ip, ipnet, err := net.ParseCIDR(c)
		if err != nil {
			continue
		}
		ip4 := ip.To4()
		if ip4 == nil {
			continue
		}
		start := binary.BigEndian.Uint32(ip4)
		ones, bits := ipnet.Mask.Size()
		if bits != 32 || ones < 16 {
			continue
		}
		count := uint32(1) << uint(32-ones)
		for i := uint32(1); i < count-1; i++ {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], start+i)
			s := net.IP(b[:]).String()
			if _, ok := seen[s]; !ok {
				seen[s] = struct{}{}
				ips = append(ips, s)
			}
		}
	}
	return ips
}

// sampleFreshIPsPerCIDR randomly shuffles IPs inside each CIDR block and interleaves
// them round-robin so every scan discovers fresh random endpoints from ALL subnets
// (especially ensuring 8.x.x.x subnets are freshly sampled on every refresh!).
func sampleFreshIPsPerCIDR(cidrs []string, maxIPs int) []string {
	rng := mathrand.New(mathrand.NewSource(time.Now().UnixNano()))
	perBlock := make([][]string, 0, len(cidrs))
	totalAvailable := 0
	for _, c := range cidrs {
		block := expandCIDRs([]string{c})
		if len(block) == 0 {
			continue
		}
		rng.Shuffle(len(block), func(i, j int) {
			block[i], block[j] = block[j], block[i]
		})
		perBlock = append(perBlock, block)
		totalAvailable += len(block)
	}
	if len(perBlock) == 0 {
		return nil
	}
	target := totalAvailable
	if maxIPs > 0 && maxIPs < target {
		target = maxIPs
	}

	result := make([]string, 0, target)
	seen := make(map[string]struct{}, target)
	for idx := 0; len(result) < target; idx++ {
		progressed := false
		for _, blk := range perBlock {
			if idx < len(blk) {
				ip := blk[idx]
				if _, ok := seen[ip]; !ok {
					seen[ip] = struct{}{}
					result = append(result, ip)
					if len(result) >= target {
						break
					}
				}
				progressed = true
			}
		}
		if !progressed {
			break
		}
	}
	return result
}

// sampleFreshIPv6Warp generates fresh randomized Cloudflare WARP IPv6 endpoints
// across 2606:4700:d0::/48 and 2606:4700:d1::/48 (following Cloudflare's real
// IPv4-embedded WARP v6 ingress pattern such as 2606:4700:d0::a29f:c001).
func sampleFreshIPv6Warp(count int) []string {
	if count <= 0 {
		count = 160
	}
	rng := mathrand.New(mathrand.NewSource(time.Now().UnixNano()))
	prefixes := []string{"2606:4700:d0::", "2606:4700:d1::"}
	// Official embedded-v4 high 16-bit + 3rd octet blocks matching active WARP IPv4 ranges:
	// 162.159.192/195 -> a29f:c0/c3, 188.114.96..99 -> bc72:60..63
	embeddedBases := [][2]uint16{
		{0xa29f, 0xc000},
		{0xa29f, 0xc300},
		{0xbc72, 0x6000},
		{0xbc72, 0x6100},
		{0xbc72, 0x6200},
		{0xbc72, 0x6300},
	}

	seen := make(map[string]struct{}, count)
	out := make([]string, 0, count)

	// Always include the canonical engage.cloudflareclient.com AAAA seed first
	seeds := []string{
		"2606:4700:d0::a29f:c001",
		"2606:4700:d0::a29f:c301",
		"2606:4700:d1::a29f:c001",
		"2606:4700:d1::a29f:c301",
	}
	for _, s := range seeds {
		if len(out) < count {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}

	for attempts := 0; len(out) < count && attempts < count*6; attempts++ {
		pfx := prefixes[rng.Intn(len(prefixes))]
		var ip string
		if attempts%3 != 2 {
			// IPv4-embedded canonical pattern (highest live hit rate on China 4G/5G IPv6)
			base := embeddedBases[rng.Intn(len(embeddedBases))]
			host := uint16(1 + rng.Intn(254))
			ip = fmt.Sprintf("%s%x:%x", pfx, base[0], base[1]|host)
		} else {
			// General /48 random host inside 2606:4700:d0::/48 or d1::/48
			hi := uint16(rng.Intn(65536))
			lo := uint16(1 + rng.Intn(65534))
			ip = fmt.Sprintf("%s%x:%x", pfx, hi, lo)
		}
		if _, ok := seen[ip]; !ok {
			seen[ip] = struct{}{}
			out = append(out, ip)
		}
	}
	return out
}

// probeEndpointGoogleAndColo brings up one short-lived userspace WireGuard tunnel to
// a candidate WARP endpoint, executes a real HTTPS GET https://www.google.com/generate_204
// inside the tunnel, and (only if Google 204 succeeds and probeColo is true) reuses the
// already-established tunnel to read http://1.1.1.1/cdn-cgi/trace for the PoP region.
func probeEndpointGoogleAndColo(
	ctx context.Context,
	cfg WireGuardConfig,
	timeout time.Duration,
	probeColo bool,
	getCachedGoogleIP func() string,
	setCachedGoogleIP func(string),
) (ok bool, googleRttMs int64, colo string, region string) {
	if ctx.Err() != nil {
		return false, -1, "", ""
	}
	if cfg.MTU <= 0 || cfg.MTU > 1280 {
		cfg.MTU = 1280
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dev, tnet, err := startTempWarpNetstack(probeCtx, cfg)
	if err != nil {
		return false, -1, "", ""
	}
	defer dev.Close()

	targetIP := ""
	if getCachedGoogleIP != nil {
		targetIP = getCachedGoogleIP()
	}
	if targetIP == "" {
		resolver := makeNetstackDNSResolver(tnet)
		resolved := resolveGstaticIPv4(probeCtx, resolver)
		targetIP = resolved
		if setCachedGoogleIP != nil && resolved != "" && resolved != defaultGoogle204FallbackIP {
			setCachedGoogleIP(resolved)
		}
	}

	start := time.Now()
	rawConn, err := tnet.DialContext(probeCtx, "tcp", net.JoinHostPort(targetIP, "443"))
	if err != nil {
		return false, -1, "", ""
	}
	defer rawConn.Close()

	if dl, hasDl := probeCtx.Deadline(); hasDl {
		_ = rawConn.SetDeadline(dl)
	} else {
		_ = rawConn.SetDeadline(time.Now().Add(timeout))
	}

	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         "www.google.com",
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	})
	if err := tlsConn.HandshakeContext(probeCtx); err != nil {
		return false, -1, "", ""
	}
	defer tlsConn.Close()

	reqStr := "GET /generate_204 HTTP/1.1\r\nHost: www.google.com\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
	if _, err := tlsConn.Write([]byte(reqStr)); err != nil {
		return false, -1, "", ""
	}

	br := bufio.NewReaderSize(tlsConn, 512)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		return false, -1, "", ""
	}
	statusLine = strings.TrimSpace(statusLine)
	if !strings.Contains(statusLine, " 204") && !strings.Contains(statusLine, " 200") {
		return false, -1, "", ""
	}

	rtt := time.Since(start).Milliseconds()
	if rtt < 1 {
		rtt = 1
	}

	// Reuse the already-handshaked tunnel for a fast colo lookup (zero extra WG handshake!)
	if probeColo && ctx.Err() == nil {
		coloCtx, coloCancel := context.WithTimeout(ctx, 1200*time.Millisecond)
		hc := &http.Client{
			Timeout: 1200 * time.Millisecond,
			Transport: &http.Transport{
				DisableKeepAlives: true,
				DialContext: func(c context.Context, network, address string) (net.Conn, error) {
					return tnet.DialContext(c, network, address)
				},
			},
		}
		if req, err := http.NewRequestWithContext(coloCtx, "GET", "http://1.1.1.1/cdn-cgi/trace", nil); err == nil {
			if resp, err := hc.Do(req); err == nil {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				for _, line := range strings.Split(string(body), "\n") {
					if strings.HasPrefix(line, "colo=") {
						colo = strings.TrimSpace(strings.TrimPrefix(line, "colo="))
						region = coloNames[colo]
						if region == "" {
							region = colo
						}
						break
					}
				}
			}
		}
		coloCancel()
	}

	return true, rtt, colo, region
}

// RunWarpScan scans Cloudflare WARP IP ranges (supporting all 14 verified active IPv4
// /24 subnets including all 8 8.x.x.x blocks, plus IPv6 2606:4700:d0/d1::). For each
// unique IP, it stops immediately once ONE reachable port responds, guaranteeing at
// most ONE reachable port per unique IP. When VerifyGoogle is enabled, each discovered
// endpoint is concurrently verified against https://www.google.com/generate_204 through
// a live WARP tunnel BEFORE being added to scanFoundList for real-time display.
func RunWarpScan(reqJSON string) string {
	var req WarpScanRequest
	if err := json.Unmarshal([]byte(reqJSON), &req); err != nil {
		return `{"error":"invalid scan request"}`
	}

	if req.PeerPublicKey == "" {
		req.PeerPublicKey = warpDefaultPeerPublicKey
	}
	if len(req.CIDRs) == 0 {
		switch req.Scope {
		case "only_8x":
			req.CIDRs = warp8xCIDRs
		case "classic":
			req.CIDRs = warpClassicCIDRs
		case "ipv6":
			req.CIDRs = nil
		default:
			req.CIDRs = warpDefaultCIDRs
		}
	}
	if len(req.Ports) == 0 {
		if req.FastPorts {
			req.Ports = warpFastPorts
		} else {
			req.Ports = warpDefaultPorts
		}
	}
	// Keep mobile-friendly concurrency so 4G/5G carrier NATs don't drop UDP bursts
	if req.Concurrency <= 0 || req.Concurrency > 96 {
		req.Concurrency = 32
	}
	if req.TimeoutMs <= 0 {
		req.TimeoutMs = 1150
	}
	if req.VerifyConcurrency <= 0 {
		req.VerifyConcurrency = 16
	}
	if req.VerifyConcurrency > 24 {
		req.VerifyConcurrency = 24
	}
	if req.VerifyTimeoutMs <= 0 {
		req.VerifyTimeoutMs = 3800
	}

	var localPriv, peerPub [32]byte
	privRaw, err := base64.StdEncoding.DecodeString(req.PrivateKey)
	if err != nil || len(privRaw) != 32 {
		_, _ = rand.Read(localPriv[:])
		localPriv[0] &= 248
		localPriv[31] = (localPriv[31] & 127) | 64
	} else {
		copy(localPriv[:], privRaw)
	}

	peerRaw, err := base64.StdEncoding.DecodeString(req.PeerPublicKey)
	if err != nil || len(peerRaw) != 32 {
		return `{"error":"invalid peer public key"}`
	}
	copy(peerPub[:], peerRaw)

	var ips []string
	switch req.Scope {
	case "ipv6":
		n := req.MaxIPs
		if n <= 0 {
			n = 240
		}
		ips = sampleFreshIPv6Warp(n)
	case "dual":
		v4Max := req.MaxIPs
		v6Count := 80
		if v4Max > 0 {
			v6Count = v4Max / 3
			if v6Count < 40 {
				v6Count = 40
			}
			v4Max = v4Max - v6Count
		}
		v4IPs := sampleFreshIPsPerCIDR(req.CIDRs, v4Max)
		v6IPs := sampleFreshIPv6Warp(v6Count)
		// Interleave v4 and v6 so both show up quickly during scan progress
		maxLen := len(v4IPs)
		if len(v6IPs) > maxLen {
			maxLen = len(v6IPs)
		}
		ips = make([]string, 0, len(v4IPs)+len(v6IPs))
		for i := 0; i < maxLen; i++ {
			if i < len(v4IPs) {
				ips = append(ips, v4IPs[i])
			}
			if i < len(v6IPs) {
				ips = append(ips, v6IPs[i])
			}
		}
	default:
		ips = sampleFreshIPsPerCIDR(req.CIDRs, req.MaxIPs)
	}

	CancelWarpScan()
	ctx, cancel := context.WithCancel(context.Background())
	scanMu.Lock()
	scanCancel = cancel
	scanMu.Unlock()

	scanActive.Store(true)
	scanTotal.Store(int64(len(ips)))
	scanDone.Store(0)
	scanFoundCount.Store(0)
	scanHandshakeCount.Store(0)
	scanGoogleFailCnt.Store(0)
	setScanPhase("probing")
	scanFoundMu.Lock()
	scanFoundList = nil
	scanFoundMu.Unlock()

	defer func() {
		scanActive.Store(false)
		setScanPhase("done")
		cancel()
	}()

	// Optional Stage-2 concurrent Google 204 verification worker pool
	var verifyCh chan WarpNodeResult
	var verifyWg sync.WaitGroup
	if req.VerifyGoogle {
		verifyCh = make(chan WarpNodeResult, 256)
		verifyTimeout := time.Duration(req.VerifyTimeoutMs) * time.Millisecond

		var cachedGoogleIPMu sync.RWMutex
		cachedGoogleIP := ""
		getCachedGoogleIP := func() string {
			cachedGoogleIPMu.RLock()
			ip := cachedGoogleIP
			cachedGoogleIPMu.RUnlock()
			return ip
		}
		setCachedGoogleIP := func(ip string) {
			cachedGoogleIPMu.Lock()
			if cachedGoogleIP == "" {
				cachedGoogleIP = ip
			}
			cachedGoogleIPMu.Unlock()
		}

		for w := 0; w < req.VerifyConcurrency; w++ {
			verifyWg.Add(1)
			go func() {
				defer verifyWg.Done()
				for cand := range verifyCh {
					if ctx.Err() != nil {
						return
					}
					ok, gRtt, colo, region := probeEndpointGoogleAndColo(
						ctx,
						WireGuardConfig{
							PrivateKey:    req.PrivateKey,
							PeerPublicKey: req.PeerPublicKey,
							Endpoint:      net.JoinHostPort(cand.IP, strconv.Itoa(cand.Port)),
							AddressV4:     req.AddressV4,
							Reserved:      req.Reserved,
							MTU:           1280,
						},
						verifyTimeout,
						req.ProbeColo,
						getCachedGoogleIP,
						setCachedGoogleIP,
					)
					if ctx.Err() != nil {
						return
					}
					if ok {
						cand.GoogleRttMs = gRtt
						cand.Colo = colo
						cand.Region = region
						scanFoundMu.Lock()
						scanFoundList = append(scanFoundList, cand)
						scanFoundMu.Unlock()
						scanFoundCount.Add(1)
					} else {
						scanGoogleFailCnt.Add(1)
					}
				}
			}()
		}
	}

	ipCh := make(chan string, req.Concurrency*2)
	timeout := time.Duration(req.TimeoutMs) * time.Millisecond

	var wg sync.WaitGroup
	for i := 0; i < req.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range ipCh {
				if ctx.Err() != nil {
					return
				}
				// Test ports for this IP until ONE reachable port is found (strictly 1 port per IP!)
				for _, port := range req.Ports {
					if ctx.Err() != nil {
						break
					}
					rtt, ok := probeWarpEndpoint(ctx, ip, port, localPriv, peerPub, req.Reserved, timeout)
					if ok {
						// Quick second probe for steady RTT measurement
						if rtt2, ok2 := probeWarpEndpoint(ctx, ip, port, localPriv, peerPub, req.Reserved, timeout); ok2 && rtt2 < rtt {
							rtt = rtt2
						}
						scanHandshakeCount.Add(1)
						node := WarpNodeResult{
							IP:    ip,
							Port:  port,
							RttMs: rtt,
						}
						if req.VerifyGoogle {
							// Do NOT expose node yet — send into concurrent Google 204 verification pool
							select {
							case <-ctx.Done():
							case verifyCh <- node:
							}
						} else {
							scanFoundMu.Lock()
							scanFoundList = append(scanFoundList, node)
							scanFoundMu.Unlock()
							scanFoundCount.Add(1)
						}
						break // Strictly 1 reachable port per unique IP!
					}
				}
				scanDone.Add(1)
			}
		}()
	}

	for _, ip := range ips {
		select {
		case <-ctx.Done():
		case ipCh <- ip:
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(ipCh)
	wg.Wait()

	if req.VerifyGoogle {
		if ctx.Err() == nil {
			setScanPhase("verifying_google")
		}
		close(verifyCh)
		verifyWg.Wait()
	}

	// Only run the separate colo-detection pass when VerifyGoogle is disabled
	// (when VerifyGoogle is enabled, colo is already fetched inside the same verified tunnel!)
	if !req.VerifyGoogle && req.ProbeColo && ctx.Err() == nil {
		setScanPhase("detecting_region")
		scanFoundMu.Lock()
		sort.Slice(scanFoundList, func(i, j int) bool {
			if scanFoundList[i].RttMs != scanFoundList[j].RttMs {
				return scanFoundList[i].RttMs < scanFoundList[j].RttMs
			}
			return scanFoundList[i].IP < scanFoundList[j].IP
		})
		limit := len(scanFoundList)
		if limit > 24 {
			limit = 24
		}
		targets := make([]int, 0, limit)
		for i := 0; i < limit; i++ {
			targets = append(targets, i)
		}
		// Also include up to 8 additional 8.x nodes if they weren't in top 24
		extra8x := 0
		for i := limit; i < len(scanFoundList) && extra8x < 8; i++ {
			if strings.HasPrefix(scanFoundList[i].IP, "8.") {
				targets = append(targets, i)
				extra8x++
			}
		}
		scanFoundMu.Unlock()

		sem := make(chan struct{}, 6)
		var coloWg sync.WaitGroup
		for _, idx := range targets {
			if ctx.Err() != nil {
				break
			}
			i := idx
			coloWg.Add(1)
			go func() {
				defer coloWg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				scanFoundMu.Lock()
				node := scanFoundList[i]
				scanFoundMu.Unlock()

				colo, region := probeEndpointColo(ctx, WireGuardConfig{
					PrivateKey:    req.PrivateKey,
					PeerPublicKey: req.PeerPublicKey,
					Endpoint:      net.JoinHostPort(node.IP, strconv.Itoa(node.Port)),
					AddressV4:     req.AddressV4,
					Reserved:      req.Reserved,
					MTU:           1280,
				})
				if colo != "" {
					scanFoundMu.Lock()
					scanFoundList[i].Colo = colo
					scanFoundList[i].Region = region
					scanFoundMu.Unlock()
				}
			}()
		}
		coloWg.Wait()
	}

	scanActive.Store(false)
	setScanPhase("done")
	return GetWarpScanProgressJSON()
}

// GenerateWireGuardKeyPairJSON generates a genuine X25519 WireGuard private & public key pair.
func GenerateWireGuardKeyPairJSON() string {
	var priv, pub [32]byte
	_, _ = rand.Read(priv[:])
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	curve25519.ScalarBaseMult(&pub, &priv)
	out := map[string]string{
		"privateKey": base64.StdEncoding.EncodeToString(priv[:]),
		"publicKey":  base64.StdEncoding.EncodeToString(pub[:]),
	}
	b, _ := json.Marshal(out)
	return string(b)
}
