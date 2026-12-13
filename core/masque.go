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
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/http2"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	masqueDefaultSNI        = "consumer-masque.cloudflareclient.com"
	masqueDefaultConnectURI = "https://cloudflareaccess.com"
	masqueDefaultEndpointV4 = "162.159.198.1"
	masqueDefaultMTU        = 1240
)

var masqueDefaultPorts = []int{443, 4443, 8443, 500, 1701, 4500, 8095}

var masqueRegBaseURLs = []string{
	"https://api.cloudflareclient.com/v0a4471/reg",
	"https://api.cloudflareclient.com/v0a5641/reg",
	"https://api.cloudflareclient.com/v0a2158/reg",
}

type MasqueConfig struct {
	PrivateKey        string `json:"privateKey"`        // base64(SEC1 ECPrivateKey DER, P-256)
	EndpointPublicKey string `json:"endpointPublicKey"` // PEM or base64(PKIX SPKI DER)
	Endpoint          string `json:"endpoint"`          // e.g. "162.159.198.1:443"
	AddressV4         string `json:"addressV4"`         // e.g. "172.16.0.2"
	AddressV6         string `json:"addressV6"`         // e.g. "2606:4700:..."
	SNI               string `json:"sni,omitempty"`
	ConnectURI        string `json:"connectUri,omitempty"`
	UseHTTP2          bool   `json:"useHttp2,omitempty"`
	MTU               int    `json:"mtu,omitempty"`
}

type MasqueRegisterResponse struct {
	OK                bool   `json:"ok"`
	DeviceID          string `json:"deviceId,omitempty"`
	Token             string `json:"token,omitempty"`
	PrivateKey        string `json:"privateKey,omitempty"`        // base64 SEC1 DER
	PublicKey         string `json:"publicKey,omitempty"`         // base64 PKIX SPKI DER
	EndpointPublicKey string `json:"endpointPublicKey,omitempty"` // PEM EC pubkey
	EndpointV4        string `json:"endpointV4,omitempty"`
	EndpointV6        string `json:"endpointV6,omitempty"`
	Ports             []int  `json:"ports,omitempty"`
	AddressV4         string `json:"addressV4,omitempty"`
	AddressV6         string `json:"addressV6,omitempty"`
	Error             string `json:"error,omitempty"`
}

type MasqueProbeRequest struct {
	MasqueConfig MasqueConfig `json:"masqueConfig"`
	TimeoutMs    int          `json:"timeoutMs"`
}

type MasqueProbeResponse struct {
	OK        bool   `json:"ok"`
	RttMs     int64  `json:"rttMs"`
	Transport string `json:"transport,omitempty"` // "H3/QUIC" or "H2/TCP"
	Error     string `json:"error,omitempty"`
}

// masqueSession encapsulates an active RFC 9484 CONNECT-IP tunnel over either
// HTTP/3 (QUIC) or HTTP/2 (TCP/TLS) plus optional netstack bridge teardown.
type masqueSession struct {
	ipConn      *connectip.Conn
	h3Transport *http3.Transport
	quicConn    *quic.Conn
	quicTr      *quic.Transport
	udpConn     *net.UDPConn
	h2Transport *http2.Transport
	transport   string // "H3/QUIC" or "H2/TCP"

	netTun     tun.Device
	bridgeStop atomic.Bool
	closeOnce  sync.Once
}

func (s *masqueSession) Close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		s.bridgeStop.Store(true)
		if s.netTun != nil {
			_ = s.netTun.Close()
		}
		if s.ipConn != nil {
			_ = s.ipConn.Close()
		}
		if s.h3Transport != nil {
			_ = s.h3Transport.Close()
		}
		if s.quicConn != nil {
			_ = s.quicConn.CloseWithError(0, "closed")
		}
		if s.quicTr != nil {
			_ = s.quicTr.Close()
		}
		if s.udpConn != nil {
			_ = s.udpConn.Close()
		}
		if s.h2Transport != nil {
			s.h2Transport.CloseIdleConnections()
		}
	})
}

func generateMasqueECKeyPair() (*ecdsa.PrivateKey, string, string, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", "", err
	}
	privDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, "", "", err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, "", "", err
	}
	return priv, base64.StdEncoding.EncodeToString(privDER), base64.StdEncoding.EncodeToString(pubDER), nil
}

func parseMasquePrivateKey(raw string) (*ecdsa.PrivateKey, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("empty MASQUE privateKey")
	}
	var der []byte
	if strings.Contains(s, "-----BEGIN") {
		block, _ := pem.Decode([]byte(s))
		if block == nil {
			return nil, errors.New("invalid PEM privateKey")
		}
		der = block.Bytes
	} else {
		var err error
		der, err = base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("decode privateKey: %w", err)
		}
	}
	if key, err := x509.ParseECPrivateKey(der); err == nil {
		return key, nil
	}
	pkcs8, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse EC privateKey: %w", err)
	}
	ecKey, ok := pkcs8.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("privateKey is not ECDSA")
	}
	return ecKey, nil
}

func parseMasquePublicKey(raw string) (*ecdsa.PublicKey, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("empty MASQUE endpointPublicKey")
	}
	var der []byte
	if strings.Contains(s, "-----BEGIN") {
		block, _ := pem.Decode([]byte(s))
		if block == nil {
			return nil, errors.New("invalid PEM endpointPublicKey")
		}
		der = block.Bytes
	} else {
		var err error
		der, err = base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("decode endpointPublicKey: %w", err)
		}
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse PKIX endpointPublicKey: %w", err)
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("endpointPublicKey is not ECDSA")
	}
	return ecPub, nil
}

func generateMasqueSelfSignedCert(priv *ecdsa.PrivateKey) ([][]byte, error) {
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0),
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(24 * time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, &x509.Certificate{}, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	return [][]byte{certDER}, nil
}

func prepareMasqueTLSConfig(priv *ecdsa.PrivateKey, peerPub *ecdsa.PublicKey, sni string) (*tls.Config, error) {
	certDER, err := generateMasqueSelfSignedCert(priv)
	if err != nil {
		return nil, fmt.Errorf("generate MASQUE client cert: %w", err)
	}
	if sni == "" {
		sni = masqueDefaultSNI
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{
			{
				Certificate: certDER,
				PrivateKey:  priv,
			},
		},
		ServerName:         sni,
		NextProtos:         []string{http3.NextProtoH3},
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
	}
	if peerPub != nil {
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("empty server certificate")
			}
			c, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			srvPub, ok := c.PublicKey.(*ecdsa.PublicKey)
			if !ok {
				return x509.ErrUnsupportedAlgorithm
			}
			if !srvPub.Equal(peerPub) {
				return errors.New("MASQUE endpoint public key mismatch")
			}
			return nil
		}
	}
	return tlsCfg, nil
}

func stripHostPortIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(s, "[]")
}

// RegisterMasqueAccountJSON performs the official 2-step Cloudflare WARP MASQUE
// anonymous device registration:
//  1. POST /reg with throwaway Curve25519 key -> id + Bearer token
//  2. PATCH /reg/{id} with ECDSA P-256 PKIX key, key_type="secp256r1", tunnel_type="masque"
func RegisterMasqueAccountJSON() string {
	res := registerMasqueAccount(context.Background())
	b, _ := json.Marshal(res)
	return string(b)
}

func registerMasqueAccount(ctx context.Context) MasqueRegisterResponse {
	hc := &http.Client{Timeout: 18 * time.Second}

	_, privB64, pubB64, err := generateMasqueECKeyPair()
	if err != nil {
		return MasqueRegisterResponse{Error: "生成 ECDSA P-256 密钥对失败: " + err.Error()}
	}

	// Throwaway Curve25519 public key for Step 1 registration
	wgPubRaw := make([]byte, 32)
	_, _ = rand.Read(wgPubRaw)
	wgPubB64 := base64.StdEncoding.EncodeToString(wgPubRaw)
	tos := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")

	step1Body, _ := json.Marshal(map[string]any{
		"key":        wgPubB64,
		"install_id": "",
		"fcm_token":  "",
		"tos":        tos,
		"model":      "Android",
		"type":       "Android",
		"locale":     "en_US",
	})

	step2Body, _ := json.Marshal(map[string]any{
		"key":          pubB64,
		"key_type":     "secp256r1",
		"tunnel_type":  "masque",
		"warp_enabled": true,
	})

	var lastErr string
	for _, baseURL := range masqueRegBaseURLs {
		req1, err := http.NewRequestWithContext(ctx, "POST", baseURL, bytes.NewReader(step1Body))
		if err != nil {
			lastErr = err.Error()
			continue
		}
		req1.Header.Set("Content-Type", "application/json; charset=UTF-8")
		req1.Header.Set("User-Agent", "WARP for Android")
		req1.Header.Set("CF-Client-Version", "a-6.35-4471")

		resp1, err := hc.Do(req1)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		b1, _ := io.ReadAll(io.LimitReader(resp1.Body, 1<<20))
		resp1.Body.Close()
		if resp1.StatusCode < 200 || resp1.StatusCode >= 300 {
			lastErr = fmt.Sprintf("Step1 HTTP %d: %s", resp1.StatusCode, strings.TrimSpace(string(b1)))
			continue
		}

		var reg1 struct {
			ID    string `json:"id"`
			Token string `json:"token"`
		}
		if err := json.Unmarshal(b1, &reg1); err != nil || reg1.ID == "" || reg1.Token == "" {
			lastErr = "Step1 响应缺少 id/token"
			continue
		}

		// Step 2: PATCH device to MASQUE with ECDSA P-256 public key
		req2, err := http.NewRequestWithContext(ctx, "PATCH", baseURL+"/"+reg1.ID, bytes.NewReader(step2Body))
		if err != nil {
			lastErr = err.Error()
			continue
		}
		req2.Header.Set("Content-Type", "application/json; charset=UTF-8")
		req2.Header.Set("Authorization", "Bearer "+reg1.Token)
		req2.Header.Set("User-Agent", "WARP for Android")
		req2.Header.Set("CF-Client-Version", "a-6.35-4471")

		resp2, err := hc.Do(req2)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		b2, _ := io.ReadAll(io.LimitReader(resp2.Body, 1<<20))
		resp2.Body.Close()
		if resp2.StatusCode < 200 || resp2.StatusCode >= 300 {
			lastErr = fmt.Sprintf("Step2 HTTP %d: %s", resp2.StatusCode, strings.TrimSpace(string(b2)))
			continue
		}

		var reg2 struct {
			Config struct {
				Interface struct {
					Addresses struct {
						V4 string `json:"v4"`
						V6 string `json:"v6"`
					} `json:"addresses"`
				} `json:"interface"`
				Peers []struct {
					PublicKey string `json:"public_key"`
					Endpoint  struct {
						V4    string `json:"v4"`
						V6    string `json:"v6"`
						Ports []int  `json:"ports"`
					} `json:"endpoint"`
				} `json:"peers"`
			} `json:"config"`
		}
		if err := json.Unmarshal(b2, &reg2); err != nil || len(reg2.Config.Peers) == 0 {
			lastErr = "Step2 响应缺少 MASQUE peer 配置"
			continue
		}

		peer := reg2.Config.Peers[0]
		epV4 := stripHostPortIP(peer.Endpoint.V4)
		if epV4 == "" {
			epV4 = masqueDefaultEndpointV4
		}
		epV6 := stripHostPortIP(peer.Endpoint.V6)
		ports := peer.Endpoint.Ports
		if len(ports) == 0 {
			ports = append([]int(nil), masqueDefaultPorts...)
		}
		addrV4 := strings.TrimSpace(reg2.Config.Interface.Addresses.V4)
		if addrV4 == "" {
			addrV4 = "172.16.0.2"
		}
		addrV6 := strings.TrimSpace(reg2.Config.Interface.Addresses.V6)

		// Best-effort ensure warp_enabled=true via PATCH if needed
		if peer.PublicKey == "" {
			lastErr = "Step2 缺少 endpoint public_key"
			continue
		}

		return MasqueRegisterResponse{
			OK:                true,
			DeviceID:          reg1.ID,
			Token:             reg1.Token,
			PrivateKey:        privB64,
			PublicKey:         pubB64,
			EndpointPublicKey: strings.TrimSpace(peer.PublicKey),
			EndpointV4:        epV4,
			EndpointV6:        epV6,
			Ports:             ports,
			AddressV4:         addrV4,
			AddressV6:         addrV6,
		}
	}

	if lastErr == "" {
		lastErr = "MASQUE 注册失败"
	}
	return MasqueRegisterResponse{OK: false, Error: lastErr}
}

func dialMasqueHTTP3(
	ctx context.Context,
	tlsCfg *tls.Config,
	connectURI string,
	endpointAddr string,
) (*masqueSession, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", endpointAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve UDP endpoint %s: %w", endpointAddr, err)
	}
	var udpNet string
	var bindAddr *net.UDPAddr
	if udpAddr.IP.To4() == nil {
		udpNet = "udp6"
		bindAddr = &net.UDPAddr{IP: net.IPv6zero, Port: 0}
	} else {
		udpNet = "udp4"
		bindAddr = &net.UDPAddr{IP: net.IPv4zero, Port: 0}
	}

	template := uritemplate.MustNew(connectURI)
	headers := http.Header{
		"User-Agent": []string{""},
	}

	quicCfg := &quic.Config{
		EnableDatagrams:         true,
		KeepAlivePeriod:         20 * time.Second,
		MaxIdleTimeout:          45 * time.Second,
		InitialPacketSize:       1350,
		DisablePathMTUDiscovery: true,
	}

	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		udpConn, err := net.ListenUDP(udpNet, bindAddr)
		if err != nil {
			return nil, fmt.Errorf("listen UDP: %w", err)
		}
		// ConnectionIDLength=20 avoids Cloudflare edge PROTOCOL_VIOLATION
		qtr := &quic.Transport{Conn: udpConn, ConnectionIDLength: 20}
		qConn, err := qtr.Dial(ctx, udpAddr, tlsCfg.Clone(), quicCfg)
		if err != nil {
			_ = qtr.Close()
			_ = udpConn.Close()
			lastErr = err
			if !strings.Contains(err.Error(), "PROTOCOL_VIOLATION") {
				break
			}
			continue
		}

		h3Tr := &http3.Transport{
			EnableDatagrams: true,
			AdditionalSettings: map[uint64]uint64{
				// SETTINGS_H3_DATAGRAM_00 = 0x276 (still sent by official WARP client)
				0x276: 1,
			},
			DisableCompression: true,
		}
		h3Conn := h3Tr.NewClientConn(qConn)
		ipConn, rsp, err := connectip.Dial(ctx, h3Conn, template, "cf-connect-ip", headers, true)
		if err != nil {
			_ = h3Tr.Close()
			_ = qConn.CloseWithError(0, "dial failed")
			_ = qtr.Close()
			_ = udpConn.Close()
			lastErr = err
			if strings.Contains(err.Error(), "tls: access denied") {
				return nil, errors.New("MASQUE 凭据被拒绝 (tls: access denied)，请重新注册 MASQUE 设备")
			}
			if strings.Contains(err.Error(), "PROTOCOL_VIOLATION") {
				continue
			}
			break
		}
		if rsp != nil && rsp.StatusCode != http.StatusOK {
			_ = ipConn.Close()
			_ = h3Tr.Close()
			_ = qConn.CloseWithError(0, "bad status")
			_ = qtr.Close()
			_ = udpConn.Close()
			return nil, fmt.Errorf("MASQUE HTTP/3 返回异常状态 %d", rsp.StatusCode)
		}
		return &masqueSession{
			ipConn:      ipConn,
			h3Transport: h3Tr,
			quicConn:    qConn,
			quicTr:      qtr,
			udpConn:     udpConn,
			transport:   "H3/QUIC",
		}, nil
	}
	return nil, fmt.Errorf("MASQUE HTTP/3 连接失败: %w", lastErr)
}

func dialMasqueHTTP2(
	ctx context.Context,
	baseTLSCfg *tls.Config,
	connectURI string,
	endpointAddr string,
) (*masqueSession, error) {
	host, port, err := net.SplitHostPort(endpointAddr)
	if err != nil {
		host = strings.Trim(endpointAddr, "[]")
		port = "443"
	}
	if port == "" {
		port = "443"
	}
	// Cloudflare MASQUE H2 primarily listens on TCP/443 (fallback to 443 if UDP-only port given)
	tcpTarget := net.JoinHostPort(host, port)

	h2TLS := baseTLSCfg.Clone()
	h2TLS.NextProtos = []string{"h2"}

	h2Tr := &http2.Transport{
		DialTLSContext: func(c context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			d := &net.Dialer{Timeout: 6 * time.Second, KeepAlive: 25 * time.Second}
			rawConn, derr := d.DialContext(c, "tcp", tcpTarget)
			if derr != nil {
				return nil, derr
			}
			tlsConn := tls.Client(rawConn, h2TLS)
			if herr := tlsConn.HandshakeContext(c); herr != nil {
				_ = rawConn.Close()
				return nil, herr
			}
			return tlsConn, nil
		},
	}

	h2Client := &http.Client{Transport: h2Tr}
	template := uritemplate.MustNew(connectURI)
	headers := http.Header{
		"User-Agent":       []string{""},
		"cf-connect-proto": []string{"cf-connect-ip"},
		"pq-enabled":       []string{"false"},
	}

	ipConn, rsp, err := connectip.DialH2(ctx, h2Client, template, headers)
	if err != nil {
		h2Tr.CloseIdleConnections()
		if strings.Contains(err.Error(), "tls: access denied") {
			return nil, errors.New("MASQUE 凭据被拒绝 (tls: access denied)，请重新注册 MASQUE 设备")
		}
		return nil, fmt.Errorf("MASQUE HTTP/2 连接失败: %w", err)
	}
	if rsp != nil && rsp.StatusCode != http.StatusOK {
		_ = ipConn.Close()
		h2Tr.CloseIdleConnections()
		return nil, fmt.Errorf("MASQUE HTTP/2 返回异常状态 %d", rsp.StatusCode)
	}
	return &masqueSession{
		ipConn:      ipConn,
		h2Transport: h2Tr,
		transport:   "H2/TCP",
	}, nil
}

// dialMasqueSession dials Cloudflare WARP MASQUE over HTTP/3 (QUIC) first, and
// automatically falls back to HTTP/2 over TCP/443 if UDP/QUIC is blocked.
func dialMasqueSession(ctx context.Context, cfg MasqueConfig) (*masqueSession, error) {
	priv, err := parseMasquePrivateKey(cfg.PrivateKey)
	if err != nil {
		return nil, err
	}
	var peerPub *ecdsa.PublicKey
	if strings.TrimSpace(cfg.EndpointPublicKey) != "" {
		peerPub, err = parseMasquePublicKey(cfg.EndpointPublicKey)
		if err != nil {
			return nil, err
		}
	}
	sni := strings.TrimSpace(cfg.SNI)
	if sni == "" {
		sni = masqueDefaultSNI
	}
	connectURI := strings.TrimSpace(cfg.ConnectURI)
	if connectURI == "" {
		connectURI = masqueDefaultConnectURI
	}
	endpoint := strings.TrimSpace(cfg.Endpoint)
	if endpoint == "" {
		endpoint = net.JoinHostPort(masqueDefaultEndpointV4, "443")
	}

	tlsCfg, err := prepareMasqueTLSConfig(priv, peerPub, sni)
	if err != nil {
		return nil, err
	}

	if cfg.UseHTTP2 {
		return dialMasqueHTTP2(ctx, tlsCfg, connectURI, endpoint)
	}

	// Prefer HTTP/3 over QUIC (fast 6s dial budget), auto-fallback to HTTP/2 over TCP/443
	h3Ctx, h3Cancel := context.WithTimeout(ctx, 6*time.Second)
	sess, h3Err := dialMasqueHTTP3(h3Ctx, tlsCfg, connectURI, endpoint)
	h3Cancel()
	if h3Err == nil {
		return sess, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	// If credentials themselves were rejected, no point falling back
	if strings.Contains(h3Err.Error(), "tls: access denied") {
		return nil, h3Err
	}

	// Fallback to HTTP/2 over TCP/443 on the same host
	host := stripHostPortIP(endpoint)
	if host == "" {
		host = masqueDefaultEndpointV4
	}
	h2Endpoint := net.JoinHostPort(host, "443")
	h2Ctx, h2Cancel := context.WithTimeout(ctx, 6*time.Second)
	sess2, h2Err := dialMasqueHTTP2(h2Ctx, tlsCfg, connectURI, h2Endpoint)
	h2Cancel()
	if h2Err == nil {
		return sess2, nil
	}
	return nil, fmt.Errorf("%v；HTTP/2 回退失败: %v", h3Err, h2Err)
}

// startMasqueNetstack connects a MASQUE session and bridges it to a userspace
// gVisor netstack.Net so Google 204 probes and Chain modes (MASQUE->VPNGate /
// MASQUE->Proton) can dial arbitrary TCP/UDP through MASQUE seamlessly.
func startMasqueNetstack(ctx context.Context, cfg MasqueConfig) (*masqueSession, *netstack.Net, error) {
	sess, err := dialMasqueSession(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}

	localV4 := strings.TrimSpace(cfg.AddressV4)
	if localV4 == "" {
		localV4 = "172.16.0.2"
	}
	localAddrs := []netip.Addr{netip.MustParseAddr(localV4)}
	if strings.TrimSpace(cfg.AddressV6) != "" {
		if a6, perr := netip.ParseAddr(strings.TrimSpace(cfg.AddressV6)); perr == nil {
			localAddrs = append(localAddrs, a6)
		}
	}
	dnsAddrs := []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("1.0.0.1"),
	}
	mtu := cfg.MTU
	if mtu <= 0 || mtu > masqueDefaultMTU {
		mtu = masqueDefaultMTU
	}

	netTun, tnet, err := netstack.CreateNetTUN(localAddrs, dnsAddrs, mtu)
	if err != nil {
		sess.Close()
		return nil, nil, fmt.Errorf("create MASQUE netstack: %w", err)
	}
	sess.netTun = netTun

	// Goroutine 1: netstack -> MASQUE ipConn (uplink)
	go func() {
		bufs := [][]byte{make([]byte, 65535)}
		sizes := []int{0}
		for !sess.bridgeStop.Load() {
			n, rerr := netTun.Read(bufs, sizes, 0)
			if rerr != nil || n <= 0 {
				return
			}
			sz := sizes[0]
			if sz <= 0 {
				continue
			}
			icmp, werr := sess.ipConn.WritePacket(bufs[0][:sz])
			if werr != nil {
				if sess.bridgeStop.Load() {
					return
				}
				continue
			}
			if len(icmp) > 0 {
				// Deliver ICMP asynchronously so we never deadlock netTun.Read vs netTun.Write!
				icmpCopy := append([]byte(nil), icmp...)
				go func() {
					if !sess.bridgeStop.Load() {
						_, _ = netTun.Write([][]byte{icmpCopy}, 0)
					}
				}()
			}
		}
	}()

	// Goroutine 2: MASQUE ipConn -> netstack (downlink)
	go func() {
		buf := make([]byte, 65535)
		for !sess.bridgeStop.Load() {
			n, rerr := sess.ipConn.ReadPacket(buf, true)
			if rerr != nil {
				return
			}
			if n <= 0 {
				continue
			}
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			_, _ = netTun.Write([][]byte{pkt}, 0)
		}
	}()

	return sess, tnet, nil
}

// ProbeMasqueGoogle204 establishes a temporary MASQUE tunnel to the endpoint,
// tests HTTPS GET https://www.google.com/generate_204 inside the tunnel, and
// synchronously closes the temporary session before returning.
func ProbeMasqueGoogle204(reqJSON string) string {
	var req MasqueProbeRequest
	if err := json.Unmarshal([]byte(reqJSON), &req); err != nil {
		b, _ := json.Marshal(MasqueProbeResponse{OK: false, RttMs: -1, Error: "invalid probe request: " + err.Error()})
		return string(b)
	}
	// Backwards-compatible fallback: also accept flat top-level MasqueConfig fields
	if req.MasqueConfig.PrivateKey == "" {
		var flat MasqueConfig
		if err := json.Unmarshal([]byte(reqJSON), &flat); err == nil && flat.PrivateKey != "" {
			req.MasqueConfig = flat
		}
	}
	if req.MasqueConfig.PrivateKey == "" {
		b, _ := json.Marshal(MasqueProbeResponse{OK: false, RttMs: -1, Error: "missing MASQUE privateKey"})
		return string(b)
	}
	if req.TimeoutMs <= 0 {
		req.TimeoutMs = 8000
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

	sess, tnet, err := startMasqueNetstack(ctx, req.MasqueConfig)
	if err != nil {
		b, _ := json.Marshal(MasqueProbeResponse{OK: false, RttMs: -1, Error: err.Error()})
		return string(b)
	}
	defer sess.Close()

	resolver := makeNetstackDNSResolver(tnet)
	targetIP := resolveGstaticIPv4(ctx, resolver)

	start := time.Now()
	rawConn, err := tnet.DialContext(ctx, "tcp", net.JoinHostPort(targetIP, "443"))
	if err != nil {
		b, _ := json.Marshal(MasqueProbeResponse{OK: false, RttMs: -1, Transport: sess.transport, Error: "无法连接 Google: " + err.Error()})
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
		b, _ := json.Marshal(MasqueProbeResponse{OK: false, RttMs: -1, Transport: sess.transport, Error: "Google TLS 握手失败: " + err.Error()})
		return string(b)
	}
	defer tlsConn.Close()

	reqStr := "GET /generate_204 HTTP/1.1\r\nHost: www.google.com\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
	if _, err := tlsConn.Write([]byte(reqStr)); err != nil {
		b, _ := json.Marshal(MasqueProbeResponse{OK: false, RttMs: -1, Transport: sess.transport, Error: "发送 Google 请求失败: " + err.Error()})
		return string(b)
	}

	br := bufio.NewReader(tlsConn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		b, _ := json.Marshal(MasqueProbeResponse{OK: false, RttMs: -1, Transport: sess.transport, Error: "读取 Google 响应失败: " + err.Error()})
		return string(b)
	}
	statusLine = strings.TrimSpace(statusLine)
	if !strings.Contains(statusLine, "204") && !strings.Contains(statusLine, "200") {
		b, _ := json.Marshal(MasqueProbeResponse{OK: false, RttMs: -1, Transport: sess.transport, Error: "Google 返回异常状态: " + statusLine})
		return string(b)
	}

	rttMs := time.Since(start).Milliseconds()
	if rttMs <= 0 {
		rttMs = 1
	}
	b, _ := json.Marshal(MasqueProbeResponse{
		OK:        true,
		RttMs:     rttMs,
		Transport: sess.transport,
	})
	return string(b)
}

// StartMasque starts a direct Cloudflare WARP MASQUE (RFC 9484 CONNECT-IP)
// tunnel attached directly to the Android VpnService TUN file descriptor.
func (e *VpnEngine) StartMasque(tunFd int, cfg MasqueConfig) (string, error) {
	e.Stop()

	if cfg.MTU <= 0 || cfg.MTU > 1280 {
		cfg.MTU = masqueDefaultMTU
	}
	if strings.TrimSpace(cfg.Endpoint) == "" {
		cfg.Endpoint = net.JoinHostPort(masqueDefaultEndpointV4, "443")
	}

	rootCtx, rootCancel := context.WithCancel(context.Background())
	dialCtx, dialCancel := context.WithTimeout(rootCtx, 14*time.Second)

	e.mu.Lock()
	e.attemptID++
	myID := e.attemptID
	e.connecting = true
	e.mode = "masque"
	e.endpoint = cfg.Endpoint
	e.exitNode = "Cloudflare MASQUE (" + cfg.Endpoint + ")"
	e.phase = "正在建立 MASQUE 隧道…"
	e.lastError = ""
	e.connectCancel = func() {
		dialCancel()
		rootCancel()
	}
	e.mu.Unlock()

	sess, err := dialMasqueSession(dialCtx, cfg)
	dialCancel()
	if err != nil {
		rootCancel()
		_ = syscall.Close(tunFd)
		if e.isAborted(myID) {
			return "", errors.New("连接已取消")
		}
		e.setFailed(myID, err.Error())
		return "", err
	}

	_ = syscall.SetNonblock(tunFd, true)
	tunFile := os.NewFile(uintptr(tunFd), "vegsh-masque-tun")
	if tunFile == nil {
		sess.Close()
		rootCancel()
		e.setFailed(myID, "无效的 TUN 文件描述符")
		return "", fmt.Errorf("invalid tun fd %d", tunFd)
	}

	assigned := strings.TrimSpace(cfg.AddressV4)
	if assigned == "" {
		assigned = "172.16.0.2"
	}

	mux, muxErr := NewTunnelMux(assigned, cfg.AddressV6, cfg.MTU)

	e.mu.Lock()
	if e.attemptID != myID {
		e.mu.Unlock()
		rootCancel()
		if mux != nil {
			mux.Close()
		}
		_ = tunFile.Close()
		sess.Close()
		return "", errors.New("连接已取消")
	}
	e.masqueSess = sess
	e.tunFile = tunFile
	if muxErr == nil && mux != nil {
		e.activeMux = mux
	}
	e.cancel = rootCancel
	e.connectCancel = nil
	e.running = true
	e.connecting = false
	e.mode = "masque"
	e.phase = ""
	e.endpoint = cfg.Endpoint
	e.exitNode = fmt.Sprintf("Cloudflare MASQUE %s (%s)", sess.transport, cfg.Endpoint)
	e.assignedIP = assigned
	e.lastError = ""
	e.rxBytes.Store(0)
	e.txBytes.Store(0)
	e.mu.Unlock()

	if muxErr == nil && mux != nil {
		mux.StartPacketUplinkBridge(func(pkt []byte) error {
			icmp, werr := sess.ipConn.WritePacket(pkt)
			if werr == nil {
				e.txBytes.Add(int64(len(pkt)))
			}
			if len(icmp) > 0 {
				mux.TryDeliverDownlink(icmp)
			}
			return werr
		})
	}

	// Uplink: Android TUN -> MASQUE CONNECT-IP
	go func() {
		buf := make([]byte, 65535)
		for {
			n, rerr := tunFile.Read(buf)
			if rerr != nil {
				if !errors.Is(rerr, io.EOF) && !errors.Is(rerr, os.ErrClosed) {
					e.handleTunnelDrop(myID, "tun read: "+rerr.Error())
				} else {
					e.handleTunnelDrop(myID, "")
				}
				return
			}
			if n <= 0 {
				continue
			}

			// DNS 拦截：与 WrapTunWithMux 同一套逻辑，但 MASQUE 直接读 tunFile，
			// 不经过 muxTunDevice，因此必须在这里单独挂一次。
			if dnsEnabled() {
				if off, isDns := isDnsQueryPacket(buf[:n]); isDns {
					dnsIntercepted.Add(1)
					pktCopy := make([]byte, n)
					copy(pktCopy, buf[:n])
					go func(q []byte, o int) {
						resp := HandleDnsQuery(mux, q, o)
						if resp == nil {
							// 不接管就原样送出
							if _, werr := sess.ipConn.WritePacket(q); werr == nil {
								e.txBytes.Add(int64(len(q)))
							}
							return
						}
						if _, werr := tunFile.Write(resp); werr == nil {
							e.rxBytes.Add(int64(len(resp)))
						}
					}(pktCopy, off)
					continue
				}
			}

			icmp, werr := sess.ipConn.WritePacket(buf[:n])
			if werr != nil {
				if errors.Is(werr, net.ErrClosed) || rootCtx.Err() != nil {
					e.handleTunnelDrop(myID, "")
					return
				}
				// Drop oversized/transient packet errors cleanly unless fatal
				if strings.Contains(werr.Error(), "closed") || strings.Contains(werr.Error(), "EOF") {
					e.handleTunnelDrop(myID, "MASQUE 发送中断: "+werr.Error())
					return
				}
				continue
			}
			e.txBytes.Add(int64(n))
			if len(icmp) > 0 {
				_, _ = tunFile.Write(icmp)
			}
		}
	}()

	// Downlink: MASQUE CONNECT-IP -> Android TUN / TunnelMux
	go func() {
		buf := make([]byte, 65535)
		for {
			n, rerr := sess.ipConn.ReadPacket(buf, true)
			if rerr != nil {
				if rootCtx.Err() == nil && !errors.Is(rerr, net.ErrClosed) {
					e.handleTunnelDrop(myID, "MASQUE 隧道已断开: "+rerr.Error())
				} else {
					e.handleTunnelDrop(myID, "")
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
			written, werr := tunFile.Write(buf[:n])
			if werr != nil {
				if !errors.Is(werr, os.ErrClosed) {
					e.handleTunnelDrop(myID, "tun write: "+werr.Error())
				} else {
					e.handleTunnelDrop(myID, "")
				}
				return
			}
			e.rxBytes.Add(int64(written))
		}
	}()

	return sess.transport, nil
}
