package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	protonAppVersion    = "android-vpn@5.21.57.0+play"
	protonUserAgent     = "ProtonVPN/5.21.57.0 (Android 14; Pixel 8)"
	protonDefaultWGPort = 51820
	protonTunnelIPv4    = "10.2.0.2"
	protonTunnelDNS     = "10.2.0.1"
)

var protonAPIBases = []string{
	"https://vpn-api.proton.me",
	"https://api.protonvpn.ch",
	"https://api.protonmail.ch",
}

type ProtonGuestAccount struct {
	UID                string `json:"uid"`
	UserID             string `json:"userId"`
	AccessToken        string `json:"accessToken"`
	RefreshToken       string `json:"refreshToken"`
	Ed25519SeedBase64  string `json:"ed25519SeedBase64"`
	WGPrivateKeyBase64 string `json:"wgPrivateKeyBase64"`
	CertSerial         string `json:"certSerial"`
	CertExpireAt       int64  `json:"certExpireAt"`
	CertRefreshAt      int64  `json:"certRefreshAt"`
	RegisteredAt       int64  `json:"registeredAt"`
}

type ProtonServerNode struct {
	Name            string  `json:"name"`
	ExitCountry     string  `json:"exitCountry"`
	City            string  `json:"city"`
	Load            int     `json:"load"`
	Score           float64 `json:"score"`
	EntryIP         string  `json:"entryIp"`
	ExitIP          string  `json:"exitIp"`
	Domain          string  `json:"domain"`
	X25519PublicKey string  `json:"x25519PublicKey"`
	Port            int     `json:"port"`
}

type ProtonHumanVerificationChallenge struct {
	Token        string   `json:"token"`
	Methods      []string `json:"methods"`
	WebURL       string   `json:"webUrl,omitempty"`
	PendingUID   string   `json:"pendingUid,omitempty"`
	PendingToken string   `json:"pendingToken,omitempty"`
	ErrorMessage string   `json:"errorMessage,omitempty"`
}

type ProtonGuestRequest struct {
	UseWarp                bool                `json:"useWarp"`
	PreferActiveTunnel     bool                `json:"preferActiveTunnel"`
	ReusedPrimaryKey       bool                `json:"reusedPrimaryKey"`
	WarpConfig             *WireGuardConfig    `json:"warpConfig,omitempty"`
	Account                *ProtonGuestAccount `json:"account,omitempty"`
	ForceNewAccount        bool                `json:"forceNewAccount"`
	ForceRefreshCert       bool                `json:"forceRefreshCert"`
	TimeoutSec             int                 `json:"timeoutSec"`
	HumanVerificationToken string              `json:"humanVerificationToken,omitempty"`
	HumanVerificationType  string              `json:"humanVerificationType,omitempty"`
	PendingSessionUID      string              `json:"pendingSessionUid,omitempty"`
	PendingSessionToken    string              `json:"pendingSessionToken,omitempty"`
}

type ProtonGuestResponse struct {
	OK                bool                              `json:"ok"`
	Account           *ProtonGuestAccount               `json:"account,omitempty"`
	Servers           []ProtonServerNode                `json:"servers,omitempty"`
	RouteDesc         string                            `json:"routeDesc,omitempty"`
	Error             string                            `json:"error,omitempty"`
	HumanVerification *ProtonHumanVerificationChallenge `json:"humanVerification,omitempty"`
}

type WarpWebProxyRequest struct {
	UseWarp          bool             `json:"useWarp"`
	ReusedPrimaryKey bool             `json:"reusedPrimaryKey,omitempty"`
	WarpConfig       *WireGuardConfig `json:"warpConfig,omitempty"`
}

type WarpWebProxyResponse struct {
	OK        bool   `json:"ok"`
	Port      int    `json:"port,omitempty"`
	RouteDesc string `json:"routeDesc,omitempty"`
	Error     string `json:"error,omitempty"`
}

type ChainProtonRequest struct {
	WarpConfig    WireGuardConfig    `json:"warpConfig"`
	UseMasque     bool               `json:"useMasque,omitempty"`
	MasqueConfig  MasqueConfig       `json:"masqueConfig,omitempty"`
	Account       ProtonGuestAccount `json:"account"`
	Candidates    []ProtonServerNode `json:"candidates"`
	PingTimeoutMs int                `json:"pingTimeoutMs"`
}

type ChainProtonResponse struct {
	OK             bool                `json:"ok"`
	AssignedIP     string              `json:"assignedIp"`
	SelectedIndex  int                 `json:"selectedIndex"`
	SelectedServer *ProtonServerNode   `json:"selectedServer,omitempty"`
	Google204Ms    int64               `json:"google204Ms"`
	TriedCount     int                 `json:"triedCount"`
	UpdatedAccount *ProtonGuestAccount `json:"updatedAccount,omitempty"`
	UpdatedServers []ProtonServerNode  `json:"updatedServers,omitempty"`
	Error          string              `json:"error,omitempty"`
}

type AttachProtonRequest struct {
	WGPrivateKeyBase64 string `json:"wgPrivateKeyBase64"`
	PeerPublicKey      string `json:"peerPublicKey"`
	EntryIP            string `json:"entryIp"`
	Port               int    `json:"port"`
	MTU                int    `json:"mtu"`
}

// =========================================================================
// Ed25519 -> X25519 key conversion (RFC 8032 / Proton WireGuard spec)
// =========================================================================

func generateProtonKeyPair() (seedB64 string, pubPEM string, wgPrivB64 string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", "", err
	}
	seed := priv.Seed()
	pubPEM, wgPrivB64, err = deriveProtonKeysFromSeed(seed)
	if err != nil {
		return "", "", "", err
	}
	_ = pub
	return base64.StdEncoding.EncodeToString(seed), pubPEM, wgPrivB64, nil
}

func deriveProtonKeysFromSeed(seed []byte) (pubPEM string, wgPrivB64 string, err error) {
	if len(seed) != ed25519.SeedSize {
		return "", "", fmt.Errorf("invalid ed25519 seed length: %d", len(seed))
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", "", err
	}
	pubPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))

	h := sha512.Sum512(seed)
	var xPriv [32]byte
	copy(xPriv[:], h[:32])
	xPriv[0] &= 248
	xPriv[31] &= 127
	xPriv[31] |= 64
	wgPrivB64 = base64.StdEncoding.EncodeToString(xPriv[:])
	return pubPEM, wgPrivB64, nil
}

// =========================================================================
// Proton API HTTP Client (works directly OR transparently through WARP)
// =========================================================================

type protonAPIClient struct {
	httpClient *http.Client
	hvToken    string
	hvType     string
}

type protonHVError struct {
	Challenge ProtonHumanVerificationChallenge
}

func (e *protonHVError) Error() string {
	if e.Challenge.ErrorMessage != "" {
		return "Proton 需要人机验证: " + e.Challenge.ErrorMessage
	}
	return "Proton 需要完成人机验证 (Code 9001)"
}

func sanitizeHVMethod(m string) string {
	m = strings.TrimSpace(m)
	if m == "" {
		return ""
	}
	for _, r := range m {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return ""
		}
	}
	return m
}

func buildProtonVerifyURL(token string, methods []string, rawWebURL string) string {
	cleanMethods := make([]string, 0, len(methods))
	for _, m := range methods {
		if cm := sanitizeHVMethod(m); cm != "" {
			cleanMethods = append(cleanMethods, cm)
		}
	}
	if len(cleanMethods) == 0 {
		cleanMethods = []string{"captcha"}
	}
	// If Proton returned an official verify.proton.me URL, preserve its query params and enforce embed=true
	if rawWebURL != "" {
		if u, err := url.Parse(rawWebURL); err == nil && u.Scheme == "https" && strings.EqualFold(u.Host, "verify.proton.me") {
			q := u.Query()
			if q.Get("token") == "" {
				q.Set("token", token)
			}
			if q.Get("methods") == "" {
				q.Set("methods", strings.Join(cleanMethods, ","))
			}
			q.Set("embed", "true")
			u.RawQuery = q.Encode()
			return u.String()
		}
	}
	q := url.Values{}
	q.Set("methods", strings.Join(cleanMethods, ","))
	q.Set("token", token)
	q.Set("embed", "true")
	return "https://verify.proton.me/?" + q.Encode()
}

func parseProtonHVChallenge(raw []byte, pendingUID, pendingToken string) *protonHVError {
	var env struct {
		Code    int    `json:"Code"`
		Error   string `json:"Error"`
		Details struct {
			HumanVerificationToken   string   `json:"HumanVerificationToken"`
			HumanVerificationMethods []string `json:"HumanVerificationMethods"`
			WebUrl                   string   `json:"WebUrl"`
		} `json:"Details"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil
	}
	if env.Code != 9001 || strings.TrimSpace(env.Details.HumanVerificationToken) == "" {
		return nil
	}
	methods := make([]string, 0, len(env.Details.HumanVerificationMethods))
	for _, m := range env.Details.HumanVerificationMethods {
		if cm := sanitizeHVMethod(m); cm != "" {
			methods = append(methods, cm)
		}
	}
	if len(methods) == 0 {
		methods = []string{"captcha"}
	}
	token := strings.TrimSpace(env.Details.HumanVerificationToken)
	return &protonHVError{
		Challenge: ProtonHumanVerificationChallenge{
			Token:        token,
			Methods:      methods,
			WebURL:       buildProtonVerifyURL(token, methods, env.Details.WebUrl),
			PendingUID:   pendingUID,
			PendingToken: pendingToken,
			ErrorMessage: strings.TrimSpace(env.Error),
		},
	}
}

func makeNetstackDNSResolver(tnet *netstack.Net) *net.Resolver {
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

func makeDirectDNSResolver() *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(c context.Context, network, address string) (net.Conn, error) {
			proto := "udp"
			if strings.HasPrefix(network, "tcp") {
				proto = "tcp"
			}
			d := &net.Dialer{Timeout: 4 * time.Second}
			c1, e1 := d.DialContext(c, proto, "1.1.1.1:53")
			if e1 == nil {
				return c1, nil
			}
			return d.DialContext(c, proto, "8.8.8.8:53")
		},
	}
}

func newProtonAPIClient(
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	resolver *net.Resolver,
) *protonAPIClient {
	baseDial := dialFn
	if baseDial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second}
		baseDial = d.DialContext
	}
	res := resolver
	if res == nil {
		res = makeDirectDNSResolver()
	}

	resolvedDial := func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return baseDial(ctx, network, address)
		}
		if net.ParseIP(host) == nil {
			rCtx, rCancel := context.WithTimeout(ctx, 8*time.Second)
			ips, rerr := res.LookupHost(rCtx, host)
			rCancel()
			if rerr == nil && len(ips) > 0 {
				// Prefer IPv4 first for reliable traversal over WARP netstack
				chosen := ips[0]
				for _, ipStr := range ips {
					if p := net.ParseIP(ipStr); p != nil && p.To4() != nil {
						chosen = p.To4().String()
						break
					}
				}
				return baseDial(ctx, network, net.JoinHostPort(chosen, port))
			}
			// Never fall through to Android's broken default resolver ([::1]:53) when not using netstack
			if dialFn == nil && rerr != nil {
				return nil, fmt.Errorf("DNS 解析 %s 失败: %w", host, rerr)
			}
		}
		return baseDial(ctx, network, address)
	}

	tr := &http.Transport{
		DialContext: resolvedDial,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // Safe across Android 14+ APEX CA store quirks inside Go CGO
			MinVersion:         tls.VersionTLS12,
		},
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     false,
		TLSHandshakeTimeout:   12 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
	}
	return &protonAPIClient{
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   25 * time.Second,
		},
	}
}

func (c *protonAPIClient) doJSON(
	ctx context.Context,
	method string,
	path string,
	body any,
	uid string,
	token string,
) (int, []byte, error) {
	var bodyBytes []byte
	if body != nil {
		var err error
		bodyBytes, err = json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
	}

	var lastErr error
	for _, base := range protonAPIBases {
		var r io.Reader
		if bodyBytes != nil {
			r = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequestWithContext(ctx, method, base+path, r)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", protonUserAgent)
		req.Header.Set("x-pm-appversion", protonAppVersion)
		req.Header.Set("x-pm-apiversion", "4")
		req.Header.Set("Accept", "application/vnd.protonmail.v1+json")
		if bodyBytes != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if uid != "" {
			req.Header.Set("x-pm-uid", uid)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if c.hvToken != "" && c.hvType != "" {
			req.Header.Set("x-pm-human-verification-token", c.hvToken)
			req.Header.Set("x-pm-human-verification-token-type", c.hvType)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		data, rerr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if rerr != nil {
			lastErr = rerr
			continue
		}
		return resp.StatusCode, data, nil
	}
	if lastErr == nil {
		lastErr = errors.New("all Proton API endpoints unreachable")
	}
	return 0, nil, lastErr
}

func (c *protonAPIClient) registerGuestAccount(ctx context.Context) (*ProtonGuestAccount, error) {
	return c.registerGuestAccountWithPending(ctx, "", "")
}

func (c *protonAPIClient) registerGuestAccountWithPending(
	ctx context.Context,
	pendingUID string,
	pendingToken string,
) (*ProtonGuestAccount, error) {
	s1UID := strings.TrimSpace(pendingUID)
	s1Token := strings.TrimSpace(pendingToken)

	// Step 1: Anonymous session (reuse existing anonymous session if resuming after HV CAPTCHA)
	if s1UID == "" || s1Token == "" {
		st, b1, err := c.doJSON(ctx, "POST", "/auth/v4/sessions", map[string]any{}, "", "")
		if err != nil {
			return nil, fmt.Errorf("创建匿名会话失败: %w", err)
		}
		if hvErr := parseProtonHVChallenge(b1, "", ""); hvErr != nil {
			return nil, hvErr
		}
		var s1 struct {
			Code        int    `json:"Code"`
			UID         string `json:"UID"`
			AccessToken string `json:"AccessToken"`
			Error       string `json:"Error"`
		}
		_ = json.Unmarshal(b1, &s1)
		if st != 200 || s1.UID == "" || s1.AccessToken == "" {
			return nil, fmt.Errorf("匿名会话被拒 (HTTP %d, Code %d): %s", st, s1.Code, s1.Error)
		}
		s1UID = s1.UID
		s1Token = s1.AccessToken
	}

	// Step 2: Upgrade to credentialless guest VPN session
	st, b2, err := c.doJSON(ctx, "POST", "/auth/v4/credentialless", map[string]any{"Payload": map[string]any{}}, s1UID, s1Token)
	if err != nil {
		return nil, fmt.Errorf("升级游客会话失败: %w", err)
	}
	if hvErr := parseProtonHVChallenge(b2, s1UID, s1Token); hvErr != nil {
		return nil, hvErr
	}
	var s2 struct {
		Code         int    `json:"Code"`
		UID          string `json:"UID"`
		UserID       string `json:"UserID"`
		AccessToken  string `json:"AccessToken"`
		RefreshToken string `json:"RefreshToken"`
		Error        string `json:"Error"`
	}
	_ = json.Unmarshal(b2, &s2)
	if st != 200 || s2.UID == "" || s2.AccessToken == "" {
		return nil, fmt.Errorf("注册游客账号失败 (HTTP %d, Code %d): %s", st, s2.Code, s2.Error)
	}

	// Clear consumed HV headers before follow-up certificate/server requests
	c.hvToken = ""
	c.hvType = ""

	// Step 3: Local Ed25519 -> X25519 key pair + certificate issuance
	seedB64, pubPEM, wgPrivB64, err := generateProtonKeyPair()
	if err != nil {
		return nil, fmt.Errorf("生成密钥失败: %w", err)
	}

	acc := &ProtonGuestAccount{
		UID:                s2.UID,
		UserID:             s2.UserID,
		AccessToken:        s2.AccessToken,
		RefreshToken:       s2.RefreshToken,
		Ed25519SeedBase64:  seedB64,
		WGPrivateKeyBase64: wgPrivB64,
		RegisteredAt:       time.Now().Unix(),
	}

	if err := c.issueCertificate(ctx, acc, pubPEM); err != nil {
		return nil, err
	}
	return acc, nil
}

func (c *protonAPIClient) refreshSessionToken(ctx context.Context, acc *ProtonGuestAccount) error {
	if acc.UID == "" || acc.RefreshToken == "" {
		return errors.New("missing refresh token")
	}
	body := map[string]any{
		"UID":          acc.UID,
		"RefreshToken": acc.RefreshToken,
		"ResponseType": "token",
		"GrantType":    "refresh_token",
		"RedirectURI":  "https://protonvpn.com",
	}
	st, raw, err := c.doJSON(ctx, "POST", "/auth/v4/refresh", body, acc.UID, "")
	if err != nil {
		return err
	}
	var resp struct {
		Code         int    `json:"Code"`
		AccessToken  string `json:"AccessToken"`
		RefreshToken string `json:"RefreshToken"`
		Error        string `json:"Error"`
	}
	_ = json.Unmarshal(raw, &resp)
	if st != 200 || resp.AccessToken == "" {
		return fmt.Errorf("refresh token rejected (HTTP %d, Code %d): %s", st, resp.Code, resp.Error)
	}
	acc.AccessToken = resp.AccessToken
	if resp.RefreshToken != "" {
		acc.RefreshToken = resp.RefreshToken
	}
	return nil
}

func (c *protonAPIClient) issueCertificate(ctx context.Context, acc *ProtonGuestAccount, pubPEM string) error {
	if pubPEM == "" {
		seed, err := base64.StdEncoding.DecodeString(acc.Ed25519SeedBase64)
		if err != nil || len(seed) != ed25519.SeedSize {
			seedB64, newPubPEM, wgPrivB64, genErr := generateProtonKeyPair()
			if genErr != nil {
				return genErr
			}
			acc.Ed25519SeedBase64 = seedB64
			acc.WGPrivateKeyBase64 = wgPrivB64
			pubPEM = newPubPEM
		} else {
			derivedPEM, wgPrivB64, derr := deriveProtonKeysFromSeed(seed)
			if derr != nil {
				return derr
			}
			pubPEM = derivedPEM
			acc.WGPrivateKeyBase64 = wgPrivB64
		}
	}

	certBody := map[string]any{
		"ClientPublicKey":     pubPEM,
		"ClientPublicKeyMode": "EC",
		"Mode":                "session",
		"DeviceName":          "vegsh-android",
		"Features": map[string]any{
			"NetShieldLevel": 0,
			"SplitTCP":       true,
			"SafeMode":       false,
			"RandomNAT":      false,
		},
	}

	st, raw, err := c.doJSON(ctx, "POST", "/vpn/v1/certificate", certBody, acc.UID, acc.AccessToken)
	if err != nil {
		return fmt.Errorf("申请 WireGuard 证书失败: %w", err)
	}
	if st == 401 {
		if rerr := c.refreshSessionToken(ctx, acc); rerr == nil {
			st, raw, err = c.doJSON(ctx, "POST", "/vpn/v1/certificate", certBody, acc.UID, acc.AccessToken)
			if err != nil {
				return fmt.Errorf("续期后申请证书失败: %w", err)
			}
		}
	}

	if hvErr := parseProtonHVChallenge(raw, acc.UID, acc.AccessToken); hvErr != nil {
		return hvErr
	}

	var resp struct {
		Code           int    `json:"Code"`
		SerialNumber   string `json:"SerialNumber"`
		ExpirationTime int64  `json:"ExpirationTime"`
		RefreshTime    int64  `json:"RefreshTime"`
		Error          string `json:"Error"`
	}
	_ = json.Unmarshal(raw, &resp)
	if st != 200 || resp.Code != 1000 {
		return fmt.Errorf("签发 WireGuard 证书被拒 (HTTP %d, Code %d): %s", st, resp.Code, resp.Error)
	}
	acc.CertSerial = resp.SerialNumber
	acc.CertExpireAt = resp.ExpirationTime
	acc.CertRefreshAt = resp.RefreshTime
	return nil
}

func (c *protonAPIClient) fetchFreeServers(ctx context.Context, acc *ProtonGuestAccount) ([]ProtonServerNode, int, error) {
	st, raw, err := c.doJSON(ctx, "GET", "/vpn/v1/logicals", nil, acc.UID, acc.AccessToken)
	if err != nil {
		return nil, st, fmt.Errorf("获取 Proton 节点列表失败: %w", err)
	}
	if st == 401 {
		if rerr := c.refreshSessionToken(ctx, acc); rerr == nil {
			st, raw, err = c.doJSON(ctx, "GET", "/vpn/v1/logicals", nil, acc.UID, acc.AccessToken)
			if err != nil {
				return nil, st, err
			}
		}
	}
	if hvErr := parseProtonHVChallenge(raw, acc.UID, acc.AccessToken); hvErr != nil {
		return nil, st, hvErr
	}
	if st != 200 {
		return nil, st, fmt.Errorf("Proton 节点列表返回 HTTP %d", st)
	}

	var resp struct {
		Code           int `json:"Code"`
		LogicalServers []struct {
			Name        string  `json:"Name"`
			ExitCountry string  `json:"ExitCountry"`
			City        string  `json:"City"`
			Tier        int     `json:"Tier"`
			Status      int     `json:"Status"`
			Load        int     `json:"Load"`
			Score       float64 `json:"Score"`
			Servers     []struct {
				EntryIP         string `json:"EntryIP"`
				ExitIP          string `json:"ExitIP"`
				Domain          string `json:"Domain"`
				X25519PublicKey string `json:"X25519PublicKey"`
				Status          int    `json:"Status"`
			} `json:"Servers"`
		} `json:"LogicalServers"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, st, fmt.Errorf("解析 Proton 节点列表失败: %w", err)
	}

	nodes := make([]ProtonServerNode, 0, 128)
	seen := make(map[string]struct{}, 128)
	for _, ls := range resp.LogicalServers {
		if ls.Tier != 0 || ls.Status != 1 {
			continue
		}
		for _, srv := range ls.Servers {
			if srv.Status != 1 || srv.EntryIP == "" || srv.X25519PublicKey == "" {
				continue
			}
			key := ls.Name + "|" + srv.EntryIP
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			nodes = append(nodes, ProtonServerNode{
				Name:            ls.Name,
				ExitCountry:     strings.ToUpper(strings.TrimSpace(ls.ExitCountry)),
				City:            strings.TrimSpace(ls.City),
				Load:            ls.Load,
				Score:           ls.Score,
				EntryIP:         strings.TrimSpace(srv.EntryIP),
				ExitIP:          strings.TrimSpace(srv.ExitIP),
				Domain:          strings.TrimSpace(srv.Domain),
				X25519PublicKey: strings.TrimSpace(srv.X25519PublicKey),
				Port:            protonDefaultWGPort,
			})
			break // one primary physical server per logical node
		}
	}

	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Score != nodes[j].Score {
			return nodes[i].Score < nodes[j].Score
		}
		if nodes[i].Load != nodes[j].Load {
			return nodes[i].Load < nodes[j].Load
		}
		return nodes[i].Name < nodes[j].Name
	})

	return nodes, st, nil
}

// =========================================================================
// Exported high-level Proton Guest Registration / Refresh via WARP or Direct
// =========================================================================

func RegisterOrRefreshProtonGuest(reqJSON string) string {
	var req ProtonGuestRequest
	if err := json.Unmarshal([]byte(reqJSON), &req); err != nil {
		b, _ := json.Marshal(ProtonGuestResponse{Error: "invalid request: " + err.Error()})
		return string(b)
	}
	if req.TimeoutSec <= 0 {
		req.TimeoutSec = 45
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(req.TimeoutSec)*time.Second)
	defer cancel()

	var dialFn func(ctx context.Context, network, addr string) (net.Conn, error)
	var resolver *net.Resolver
	var cleanup func()
	routeDesc := "直连网络"

	// 1) Fast path: reuse active chain WARP netstack if running (zero extra handshake!)
	if activeNet, activeEp := globalEngine.getActiveWarpNet(); activeNet != nil {
		dialFn = activeNet.DialContext
		resolver = makeNetstackDNSResolver(activeNet)
		routeDesc = "当前 WARP (" + activeEp + ")"
	} else if req.UseWarp && req.WarpConfig != nil && req.WarpConfig.PrivateKey != "" && req.WarpConfig.Endpoint != "" {
		// NOTE: vegsh itself bypasses Android's VpnService TUN via addDisallowedApplication()
		// to prevent routing loops! Therefore, even when direct WARP VPN is active on Android,
		// in-process Go sockets do NOT traverse the Android TUN — we MUST spin up an ephemeral
		// WARP netstack tunnel (just like vpngate_fetch.go) so Proton API works reliably in China!
		tempDev, tempNet, err := startTempWarpNetstack(ctx, *req.WarpConfig)
		if err != nil {
			b, _ := json.Marshal(ProtonGuestResponse{
				OK:        false,
				RouteDesc: "WARP (" + req.WarpConfig.Endpoint + ")",
				Error:     "建立 WARP 通道失败: " + err.Error(),
			})
			return string(b)
		}
		dialFn = tempNet.DialContext
		resolver = makeNetstackDNSResolver(tempNet)
		routeDesc = "WARP (" + req.WarpConfig.Endpoint + ")"
		cleanup = func() {
			go tempDev.Close()
			if req.ReusedPrimaryKey {
				globalEngine.nudgeWireGuardKeepalive()
			}
		}
	}
	if cleanup != nil {
		defer cleanup()
	}

	api := newProtonAPIClient(dialFn, resolver)
	api.hvToken = strings.TrimSpace(req.HumanVerificationToken)
	api.hvType = strings.TrimSpace(req.HumanVerificationType)

	runFlow := func(c *protonAPIClient) (*ProtonGuestAccount, []ProtonServerNode, error) {
		var acc *ProtonGuestAccount
		needNew := req.ForceNewAccount || req.Account == nil || req.Account.UID == "" || req.Account.AccessToken == ""
		if !needNew {
			copied := *req.Account
			acc = &copied
		}

		if needNew {
			var err error
			acc, err = c.registerGuestAccountWithPending(ctx, req.PendingSessionUID, req.PendingSessionToken)
			if err != nil {
				return nil, nil, err
			}
		} else {
			now := time.Now().Unix()
			if req.ForceRefreshCert || acc.WGPrivateKeyBase64 == "" || acc.CertExpireAt <= now+7200 {
				if err := c.issueCertificate(ctx, acc, ""); err != nil {
					var hvErr *protonHVError
					if errors.As(err, &hvErr) {
						return nil, nil, err
					}
					// Fallback to fresh guest registration if old session expired
					var regErr error
					acc, regErr = c.registerGuestAccountWithPending(ctx, req.PendingSessionUID, req.PendingSessionToken)
					if regErr != nil {
						return nil, nil, regErr
					}
				}
			}
		}

		servers, st, err := c.fetchFreeServers(ctx, acc)
		if err != nil && !needNew && (st == 401 || st == 403) {
			// Session revoked/expired: re-register transparently
			acc, err = c.registerGuestAccountWithPending(ctx, req.PendingSessionUID, req.PendingSessionToken)
			if err != nil {
				return nil, nil, err
			}
			servers, _, err = c.fetchFreeServers(ctx, acc)
			if err != nil {
				return nil, nil, err
			}
		} else if err != nil {
			return acc, nil, err
		}

		return acc, servers, nil
	}

	acc, servers, err := runFlow(api)
	if err != nil {
		resp := ProtonGuestResponse{OK: false, RouteDesc: routeDesc, Error: err.Error()}
		var hvErr *protonHVError
		if errors.As(err, &hvErr) {
			ch := hvErr.Challenge
			resp.HumanVerification = &ch
		}
		b, _ := json.Marshal(resp)
		return string(b)
	}

	b, _ := json.Marshal(ProtonGuestResponse{
		OK:        true,
		Account:   acc,
		Servers:   servers,
		RouteDesc: routeDesc,
	})
	return string(b)
}

func startTempWarpNetstack(ctx context.Context, cfg WireGuardConfig) (*device.Device, *netstack.Net, error) {
	uapi, err := buildWireGuardUAPI(cfg)
	if err != nil {
		return nil, nil, err
	}
	localV4 := netip.MustParseAddr("172.16.0.2")
	if cfg.AddressV4 != "" {
		if p, perr := netip.ParseAddr(strings.TrimSpace(cfg.AddressV4)); perr == nil {
			localV4 = p
		}
	}
	localAddrs := []netip.Addr{localV4}
	if cfg.AddressV6 != "" {
		if p6, perr := netip.ParseAddr(strings.TrimSpace(cfg.AddressV6)); perr == nil {
			localAddrs = append(localAddrs, p6)
		}
	}
	mtu := cfg.MTU
	if mtu <= 0 || mtu > 1280 {
		mtu = 1280
	}
	netTun, tnet, err := netstack.CreateNetTUN(
		localAddrs,
		[]netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("1.0.0.1")},
		mtu,
	)
	if err != nil {
		return nil, nil, err
	}
	bind := NewWarpBind(conn.NewDefaultBind(), cfg.Reserved, cfg.awgOptions())
	dev := device.NewDevice(netTun, bind, device.NewLogger(device.LogLevelSilent, ""))
	if err := dev.IpcSet(uapi); err != nil {
		go dev.Close()
		return nil, nil, err
	}
	if err := dev.Up(); err != nil {
		go dev.Close()
		return nil, nil, err
	}
	return dev, tnet, nil
}

// =========================================================================
// Custom conn.Bind over gVisor netstack.Net (for WARP -> Proton WireGuard)
// =========================================================================

type netstackWGEndpoint struct {
	addrPort netip.AddrPort
}

func (e *netstackWGEndpoint) ClearSrc()           {}
func (e *netstackWGEndpoint) SrcToString() string { return "" }
func (e *netstackWGEndpoint) DstToString() string { return e.addrPort.String() }
func (e *netstackWGEndpoint) DstToBytes() []byte {
	b, _ := e.addrPort.MarshalBinary()
	return b
}
func (e *netstackWGEndpoint) DstIP() netip.Addr { return e.addrPort.Addr() }
func (e *netstackWGEndpoint) SrcIP() netip.Addr { return netip.Addr{} }

type netstackUDPBind struct {
	tnet   *netstack.Net
	target netip.AddrPort

	mu      sync.Mutex
	udpConn net.Conn
	closed  atomic.Bool
}

func newNetstackUDPBind(tnet *netstack.Net, target netip.AddrPort) *netstackUDPBind {
	return &netstackUDPBind{
		tnet:   tnet,
		target: target,
	}
}

func (b *netstackUDPBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.udpConn != nil {
		_ = b.udpConn.Close()
		b.udpConn = nil
	}
	b.closed.Store(false)

	c, err := b.tnet.DialUDPAddrPort(netip.AddrPort{}, b.target)
	if err != nil {
		return nil, 0, fmt.Errorf("netstack dial udp %s: %w", b.target, err)
	}
	b.udpConn = c
	fixedEp := &netstackWGEndpoint{addrPort: b.target}

	recvFn := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		if b.closed.Load() {
			return 0, net.ErrClosed
		}
		n, rerr := c.Read(packets[0])
		if rerr != nil {
			if b.closed.Load() {
				return 0, net.ErrClosed
			}
			return 0, net.ErrClosed
		}
		sizes[0] = n
		eps[0] = fixedEp
		return 1, nil
	}

	var localPort uint16 = 51821
	if la, ok := c.LocalAddr().(*net.UDPAddr); ok && la != nil && la.Port > 0 {
		localPort = uint16(la.Port)
	}
	return []conn.ReceiveFunc{recvFn}, localPort, nil
}

func (b *netstackUDPBind) Close() error {
	b.closed.Store(true)
	b.mu.Lock()
	c := b.udpConn
	b.udpConn = nil
	b.mu.Unlock()
	if c != nil {
		return c.Close()
	}
	return nil
}

func (b *netstackUDPBind) SetMark(mark uint32) error { return nil }

func (b *netstackUDPBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if b.closed.Load() {
		return net.ErrClosed
	}
	b.mu.Lock()
	c := b.udpConn
	b.mu.Unlock()
	if c == nil {
		return net.ErrClosed
	}
	for _, pkt := range bufs {
		if _, err := c.Write(pkt); err != nil {
			return err
		}
	}
	return nil
}

func (b *netstackUDPBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	return &netstackWGEndpoint{addrPort: ap}, nil
}

func (b *netstackUDPBind) BatchSize() int { return 1 }

// =========================================================================
// Double-WireGuard Chain: WARP (Hop 1) -> Proton VPN (Hop 2)
// =========================================================================

func buildProtonUAPI(privKeyB64, peerPubKeyB64, entryIP string, port int) (string, error) {
	if port <= 0 {
		port = protonDefaultWGPort
	}
	privHex, err := base64ToHexKey(privKeyB64)
	if err != nil {
		return "", fmt.Errorf("proton privateKey: %w", err)
	}
	pubHex, err := base64ToHexKey(peerPubKeyB64)
	if err != nil {
		return "", fmt.Errorf("proton peerPublicKey: %w", err)
	}
	var sb strings.Builder
	sb.WriteString("private_key=" + privHex + "\n")
	sb.WriteString("public_key=" + pubHex + "\n")
	sb.WriteString(fmt.Sprintf("endpoint=%s:%d\n", strings.TrimSpace(entryIP), port))
	sb.WriteString("allowed_ip=0.0.0.0/0\n")
	sb.WriteString("persistent_keepalive_interval=25\n")
	return sb.String(), nil
}

func probeProtonThroughWarp(
	ctx context.Context,
	warpNet *netstack.Net,
	privKeyB64 string,
	node ProtonServerNode,
) (int64, error) {
	port := node.Port
	if port <= 0 {
		port = protonDefaultWGPort
	}
	ipAddr, err := netip.ParseAddr(strings.TrimSpace(node.EntryIP))
	if err != nil {
		return -1, fmt.Errorf("invalid proton ip %q: %w", node.EntryIP, err)
	}
	targetAP := netip.AddrPortFrom(ipAddr, uint16(port))

	uapi, err := buildProtonUAPI(privKeyB64, node.X25519PublicKey, node.EntryIP, port)
	if err != nil {
		return -1, err
	}

	innerTun, innerNet, err := netstack.CreateNetTUN(
		[]netip.Addr{netip.MustParseAddr(protonTunnelIPv4)},
		[]netip.Addr{netip.MustParseAddr(protonTunnelDNS), netip.MustParseAddr("1.1.1.1")},
		1280,
	)
	if err != nil {
		return -1, fmt.Errorf("create inner netstack: %w", err)
	}

	bind := newNetstackUDPBind(warpNet, targetAP)
	dev := device.NewDevice(innerTun, bind, device.NewLogger(device.LogLevelError, "(vegsh-proton-probe) "))
	defer dev.Close()

	if err := dev.IpcSet(uapi); err != nil {
		return -1, fmt.Errorf("proton probe ipc: %w", err)
	}
	if err := dev.Up(); err != nil {
		return -1, fmt.Errorf("proton probe up: %w", err)
	}

	innerResolver := makeNetstackDNSResolver(innerNet)
	tr := &http.Transport{
		DialContext: func(c context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err == nil && net.ParseIP(host) == nil {
				rCtx, rCancel := context.WithTimeout(c, 4*time.Second)
				ips, rerr := innerResolver.LookupHost(rCtx, host)
				rCancel()
				if rerr == nil && len(ips) > 0 {
					chosen := ips[0]
					for _, ipStr := range ips {
						if p := net.ParseIP(ipStr); p != nil && p.To4() != nil {
							chosen = p.To4().String()
							break
						}
					}
					return innerNet.DialContext(c, network, net.JoinHostPort(chosen, port))
				}
			}
			return innerNet.DialContext(c, network, address)
		},
		TLSClientConfig: &tls.Config{
			ServerName:         "www.google.com",
			InsecureSkipVerify: true,
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr}

	req, err := http.NewRequestWithContext(ctx, "GET", "https://www.google.com/generate_204", nil)
	if err != nil {
		return -1, err
	}
	start := time.Now()
	resp, err := hc.Do(req)
	if err != nil {
		return -1, fmt.Errorf("google 204 over proton failed: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 204 {
		return -1, fmt.Errorf("google 204 unexpected status %d", resp.StatusCode)
	}
	ms := time.Since(start).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	return ms, nil
}

// PrepareChainWarpProton establishes Hop-1 WARP netstack, ensures a valid Proton guest
// account & WireGuard certificate through WARP, verifies Hop-2 Proton connectivity with
// https://www.google.com/generate_204, and holds Hop-1 WARP ready for AttachTunToProton.
func (e *VpnEngine) PrepareChainWarpProton(reqJSON string) string {
	marshalResp := func(r ChainProtonResponse) string {
		b, _ := json.Marshal(r)
		return string(b)
	}

	var req ChainProtonRequest
	if err := json.Unmarshal([]byte(reqJSON), &req); err != nil {
		return marshalResp(ChainProtonResponse{Error: "invalid request: " + err.Error()})
	}
	if req.PingTimeoutMs <= 0 {
		req.PingTimeoutMs = 7000
	}

	e.Stop()

	rootCtx, rootCancel := context.WithTimeout(context.Background(), 90*time.Second)
	e.mu.Lock()
	e.attemptID++
	myID := e.attemptID
	e.connectCancel = rootCancel
	e.connecting = true
	e.mode = "chain_warp_proton"
	if req.UseMasque {
		e.phase = "链式第1跳：正在建立 WARP MASQUE 隧道…"
	} else {
		e.phase = "链式第1跳：正在建立 WARP WireGuard 隧道…"
	}
	e.lastError = ""
	e.mu.Unlock()

	var dev *device.Device
	var mSess *masqueSession
	var tnet *netstack.Net
	hop1Endpoint := req.WarpConfig.Endpoint
	if req.UseMasque {
		hop1Endpoint = req.MasqueConfig.Endpoint
		if hop1Endpoint == "" {
			hop1Endpoint = net.JoinHostPort(masqueDefaultEndpointV4, "443")
		}
	}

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
			e.pendingDev = nil
			e.pendingMasque = nil
			e.connectCancel = nil
			e.connecting = false
		}
		e.mu.Unlock()
	}

	// Phase 1: Establish Hop-1 WARP netstack (WireGuard or MASQUE)
	if req.UseMasque {
		mCfg := req.MasqueConfig
		if mCfg.MTU <= 0 || mCfg.MTU > 1280 {
			mCfg.MTU = masqueDefaultMTU
		}
		dialCtx, dialCancel := context.WithTimeout(rootCtx, 14*time.Second)
		ms, netObj, merr := startMasqueNetstack(dialCtx, mCfg)
		dialCancel()
		if merr != nil {
			cleanupPending(nil)
			msg := fmt.Sprintf("第1跳 MASQUE 启动失败: %v", merr)
			e.setFailed(myID, msg)
			return marshalResp(ChainProtonResponse{Error: msg})
		}
		mSess = ms
		tnet = netObj
		e.mu.Lock()
		if e.attemptID != myID {
			e.mu.Unlock()
			cleanupPending(nil)
			return marshalResp(ChainProtonResponse{Error: "连接已取消"})
		}
		e.pendingMasque = mSess
		e.mu.Unlock()
	} else {
		warpCfg := req.WarpConfig
		if warpCfg.MTU <= 0 || warpCfg.MTU > 1360 || warpCfg.MTU < 1340 {
			warpCfg.MTU = 1360
		}
		uapi, err := buildWireGuardUAPI(warpCfg)
		if err != nil {
			cleanupPending(nil)
			e.setFailed(myID, err.Error())
			return marshalResp(ChainProtonResponse{Error: err.Error()})
		}

		localV4 := netip.MustParseAddr("172.16.0.2")
		if warpCfg.AddressV4 != "" {
			if p, perr := netip.ParseAddr(strings.TrimSpace(warpCfg.AddressV4)); perr == nil {
				localV4 = p
			}
		}
		localAddrs := []netip.Addr{localV4}
		if warpCfg.AddressV6 != "" {
			if p6, perr := netip.ParseAddr(strings.TrimSpace(warpCfg.AddressV6)); perr == nil {
				localAddrs = append(localAddrs, p6)
			}
		}

		netTun, netObj, err := netstack.CreateNetTUN(
			localAddrs,
			[]netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")},
			warpCfg.MTU,
		)
		if err != nil {
			cleanupPending(nil)
			msg := fmt.Sprintf("创建 WARP netstack 失败: %v", err)
			e.setFailed(myID, msg)
			return marshalResp(ChainProtonResponse{Error: msg})
		}
		tnet = netObj

		bind := NewWarpBind(conn.NewDefaultBind(), warpCfg.Reserved, warpCfg.awgOptions())
		dev = device.NewDevice(netTun, bind, device.NewLogger(device.LogLevelError, "(vegsh-warp-hop1) "))
		e.mu.Lock()
		if e.attemptID != myID {
			e.mu.Unlock()
			cleanupPending(dev)
			return marshalResp(ChainProtonResponse{Error: "连接已取消"})
		}
		e.pendingDev = dev
		e.mu.Unlock()

		if err := dev.IpcSet(uapi); err != nil {
			cleanupPending(dev)
			msg := fmt.Sprintf("WARP 配置失败: %v", err)
			e.setFailed(myID, msg)
			return marshalResp(ChainProtonResponse{Error: msg})
		}
		if err := dev.Up(); err != nil {
			cleanupPending(dev)
			msg := fmt.Sprintf("WARP 启动失败: %v", err)
			e.setFailed(myID, msg)
			return marshalResp(ChainProtonResponse{Error: msg})
		}
	}

	e.setPhase(myID, fmt.Sprintf("链式第1跳：验证 WARP (%s) 连通性…", hop1Endpoint))
	probeCtx, probeCancel := context.WithTimeout(rootCtx, 5*time.Second)
	probeConn, probeErr := tnet.DialContext(probeCtx, "tcp", "1.1.1.1:443")
	probeCancel()
	if probeErr != nil {
		cleanupPending(dev)
		if e.isAborted(myID) || rootCtx.Err() != nil {
			return marshalResp(ChainProtonResponse{Error: "连接已取消"})
		}
		msg := fmt.Sprintf("第1跳 WARP (%s) 无响应，请检查网络或切换节点", hop1Endpoint)
		e.setFailed(myID, msg)
		return marshalResp(ChainProtonResponse{Error: msg})
	}
	_ = probeConn.Close()

	// Phase 2: Ensure Proton guest account & certificate are valid (through Hop-1 WARP!)
	acc := req.Account
	var updatedAcc *ProtonGuestAccount
	var updatedServers []ProtonServerNode
	candidates := append([]ProtonServerNode(nil), req.Candidates...)

	now := time.Now().Unix()
	needRegister := acc.UID == "" || acc.AccessToken == "" || acc.WGPrivateKeyBase64 == ""
	needCert := acc.CertExpireAt <= now+3600
	needServers := len(candidates) == 0

	if needRegister || needCert || needServers {
		api := newProtonAPIClient(tnet.DialContext, makeNetstackDNSResolver(tnet))
		if needRegister {
			e.setPhase(myID, "正在通过 WARP 注册 Proton VPN 游客账号…")
			newAcc, rerr := api.registerGuestAccount(rootCtx)
			if rerr != nil {
				cleanupPending(dev)
				e.setFailed(myID, rerr.Error())
				return marshalResp(ChainProtonResponse{Error: rerr.Error()})
			}
			acc = *newAcc
			copied := acc
			updatedAcc = &copied
		} else if needCert {
			e.setPhase(myID, "正在续签 Proton VPN WireGuard 证书…")
			if cerr := api.issueCertificate(rootCtx, &acc, ""); cerr != nil {
				newAcc, rerr := api.registerGuestAccount(rootCtx)
				if rerr != nil {
					cleanupPending(dev)
					e.setFailed(myID, rerr.Error())
					return marshalResp(ChainProtonResponse{Error: rerr.Error()})
				}
				acc = *newAcc
			}
			copied := acc
			updatedAcc = &copied
		}

		if needServers {
			e.setPhase(myID, "正在获取 Proton VPN 免费节点列表…")
			svs, _, serr := api.fetchFreeServers(rootCtx, &acc)
			if serr != nil {
				cleanupPending(dev)
				e.setFailed(myID, serr.Error())
				return marshalResp(ChainProtonResponse{Error: serr.Error()})
			}
			updatedServers = svs
			candidates = svs
		}
	}

	if len(candidates) == 0 {
		cleanupPending(dev)
		msg := "未获取到可用的 Proton VPN 免费节点"
		e.setFailed(myID, msg)
		return marshalResp(ChainProtonResponse{Error: msg})
	}

	// Cap trial candidates to 5 so connection remains fast
	maxTry := len(candidates)
	if maxTry > 5 {
		maxTry = 5
	}

	var lastErr string
	for idx := 0; idx < maxTry; idx++ {
		if e.isAborted(myID) || rootCtx.Err() != nil {
			cleanupPending(dev)
			return marshalResp(ChainProtonResponse{Error: "连接已取消", TriedCount: idx})
		}
		cand := candidates[idx]
		label := fmt.Sprintf("%s (%s)", cand.Name, cand.ExitCountry)
		e.setPhase(myID, fmt.Sprintf("链式第2跳 [%d/%d]：连接 Proton %s 并测试连通性…", idx+1, maxTry, label))

		pCtx, pCancel := context.WithTimeout(rootCtx, time.Duration(req.PingTimeoutMs)*time.Millisecond)
		rttMs, perr := probeProtonThroughWarp(pCtx, tnet, acc.WGPrivateKeyBase64, cand)
		pCancel()
		if perr != nil {
			lastErr = fmt.Sprintf("%s: %v", label, perr)
			continue
		}

		// Verified! Keep Hop-1 WARP ready for AttachTunToProton
		e.mu.Lock()
		if e.attemptID != myID {
			e.mu.Unlock()
			cleanupPending(dev)
			return marshalResp(ChainProtonResponse{Error: "连接已取消", TriedCount: idx + 1})
		}
		e.wgDevice = dev
		e.masqueSess = mSess
		e.wgNet = tnet
		e.pendingDev = nil
		e.pendingMasque = nil
		e.connectCancel = nil
		e.endpoint = hop1Endpoint
		e.exitNode = fmt.Sprintf("Proton %s (%s)", cand.Name, cand.EntryIP)
		e.assignedIP = protonTunnelIPv4
		e.phase = fmt.Sprintf("Proton %s 连通 (%dms)，正在绑定系统隧道…", cand.Name, rttMs)
		e.mu.Unlock()
		rootCancel()

		win := cand
		return marshalResp(ChainProtonResponse{
			OK:             true,
			AssignedIP:     protonTunnelIPv4,
			SelectedIndex:  idx,
			SelectedServer: &win,
			Google204Ms:    rttMs,
			TriedCount:     idx + 1,
			UpdatedAccount: updatedAcc,
			UpdatedServers: updatedServers,
		})
	}

	cleanupPending(dev)
	msg := fmt.Sprintf("尝试了 %d 个 Proton 免费节点均未能连通（%s）", maxTry, lastErr)
	e.setFailed(myID, msg)
	return marshalResp(ChainProtonResponse{Error: msg, TriedCount: maxTry})
}

// AttachTunToProton starts Hop-2 Proton WireGuard directly on the Android VpnService
// TUN fd, routing its encrypted WireGuard UDP packets over the prepared Hop-1 WARP netstack.
func (e *VpnEngine) AttachTunToProton(tunFd int, reqJSON string) error {
	var req AttachProtonRequest
	if err := json.Unmarshal([]byte(reqJSON), &req); err != nil {
		return fmt.Errorf("invalid attach proton request: %w", err)
	}
	if req.Port <= 0 {
		req.Port = protonDefaultWGPort
	}

	e.mu.Lock()
	myID := e.attemptID
	warpNet := e.wgNet
	warpDev := e.wgDevice
	masqueSess := e.masqueSess
	e.mu.Unlock()

	if warpNet == nil || (warpDev == nil && masqueSess == nil) {
		return errors.New("第1跳 WARP 未就绪，无法绑定 Proton 隧道")
	}

	ipAddr, err := netip.ParseAddr(strings.TrimSpace(req.EntryIP))
	if err != nil {
		return fmt.Errorf("invalid proton entryIp: %w", err)
	}
	targetAP := netip.AddrPortFrom(ipAddr, uint16(req.Port))

	uapi, err := buildProtonUAPI(req.WGPrivateKeyBase64, req.PeerPublicKey, req.EntryIP, req.Port)
	if err != nil {
		return err
	}

	tunDev, _, err := tun.CreateUnmonitoredTUNFromFD(tunFd)
	if err != nil {
		return fmt.Errorf("create proton tun from fd %d: %w", tunFd, err)
	}

	mux, muxErr := NewTunnelMux("10.2.0.2", "", 1280)
	var protonTun tun.Device = tunDev
	if muxErr == nil && mux != nil {
		protonTun = WrapTunWithMux(tunDev, mux)
	}

	bind := newNetstackUDPBind(warpNet, targetAP)
	protonDev := device.NewDevice(protonTun, bind, device.NewLogger(device.LogLevelError, "(vegsh-proton-hop2) "))
	if err := protonDev.IpcSet(uapi); err != nil {
		go protonDev.Close()
		return fmt.Errorf("proton wg ipc set: %w", err)
	}
	if err := protonDev.Up(); err != nil {
		go protonDev.Close()
		return fmt.Errorf("proton wg up: %w", err)
	}

	e.mu.Lock()
	if e.attemptID != myID {
		e.mu.Unlock()
		go protonDev.Close()
		return errors.New("连接已取消")
	}
	e.protonDevice = protonDev
	if muxErr == nil && mux != nil {
		e.activeMux = mux
	}
	e.running = true
	e.connecting = false
	e.mode = "chain_warp_proton"
	e.phase = ""
	e.lastError = ""
	e.rxBytes.Store(0)
	e.txBytes.Store(0)
	e.mu.Unlock()
	return nil
}

// =========================================================================
// Local Loopback HTTP/CONNECT Proxy via WARP netstack (for WebView CAPTCHA)
// =========================================================================

var warpWebProxyMu sync.Mutex
var warpWebProxyListener net.Listener
var warpWebProxyTempDev *device.Device
var warpWebProxyReusedPrimary bool

func StopWarpWebProxy() {
	warpWebProxyMu.Lock()
	ln := warpWebProxyListener
	dev := warpWebProxyTempDev
	reused := warpWebProxyReusedPrimary
	warpWebProxyListener = nil
	warpWebProxyTempDev = nil
	warpWebProxyReusedPrimary = false
	warpWebProxyMu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	if dev != nil {
		go dev.Close()
		if reused {
			globalEngine.nudgeWireGuardKeepalive()
		}
	}
}

func StartWarpWebProxy(reqJSON string) string {
	StopWarpWebProxy()

	var req WarpWebProxyRequest
	if err := json.Unmarshal([]byte(reqJSON), &req); err != nil {
		b, _ := json.Marshal(WarpWebProxyResponse{OK: false, Error: "invalid proxy request: " + err.Error()})
		return string(b)
	}

	var tnet *netstack.Net
	var tempDev *device.Device
	routeDesc := "当前 WARP"

	if activeNet, activeEp := globalEngine.getActiveWarpNet(); activeNet != nil {
		tnet = activeNet
		routeDesc = "当前 WARP (" + activeEp + ")"
	} else if req.UseWarp && req.WarpConfig != nil && req.WarpConfig.PrivateKey != "" && req.WarpConfig.Endpoint != "" {
		cfg := *req.WarpConfig
		if cfg.MTU <= 0 || cfg.MTU > 1280 {
			cfg.MTU = 1280
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		dev, netObj, err := startTempWarpNetstack(ctx, cfg)
		cancel()
		if err != nil {
			b, _ := json.Marshal(WarpWebProxyResponse{OK: false, Error: "启动 WARP 代理失败: " + err.Error()})
			return string(b)
		}
		tempDev = dev
		tnet = netObj
		routeDesc = "WARP (" + cfg.Endpoint + ")"
	} else {
		b, _ := json.Marshal(WarpWebProxyResponse{OK: false, Error: "缺少可用 WARP 配置"})
		return string(b)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		if tempDev != nil {
			go tempDev.Close()
		}
		b, _ := json.Marshal(WarpWebProxyResponse{OK: false, Error: "绑定本地代理端口失败: " + err.Error()})
		return string(b)
	}
	port := ln.Addr().(*net.TCPAddr).Port

	warpWebProxyMu.Lock()
	warpWebProxyListener = ln
	warpWebProxyTempDev = tempDev
	warpWebProxyReusedPrimary = req.ReusedPrimaryKey && tempDev != nil
	warpWebProxyMu.Unlock()

	resolver := makeNetstackDNSResolver(tnet)
	dialViaWarp := func(ctx context.Context, network, address string) (net.Conn, error) {
		host, p, splitErr := net.SplitHostPort(address)
		if splitErr != nil {
			return tnet.DialContext(ctx, network, address)
		}
		if net.ParseIP(host) == nil {
			rCtx, rCancel := context.WithTimeout(ctx, 8*time.Second)
			ips, rerr := resolver.LookupHost(rCtx, host)
			rCancel()
			if rerr == nil && len(ips) > 0 {
				chosen := ips[0]
				for _, ipStr := range ips {
					if ip := net.ParseIP(ipStr); ip != nil && ip.To4() != nil {
						chosen = ip.To4().String()
						break
					}
				}
				return tnet.DialContext(ctx, network, net.JoinHostPort(chosen, p))
			}
		}
		return tnet.DialContext(ctx, network, address)
	}

	plainTransport := &http.Transport{
		DialContext:           dialViaWarp,
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
	}

	go func() {
		for {
			clientConn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go handleWarpWebProxyConn(clientConn, dialViaWarp, plainTransport)
		}
	}()

	b, _ := json.Marshal(WarpWebProxyResponse{
		OK:        true,
		Port:      port,
		RouteDesc: routeDesc,
	})
	return string(b)
}

func handleWarpWebProxyConn(
	clientConn net.Conn,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	tr *http.Transport,
) {
	defer clientConn.Close()
	br := bufio.NewReader(clientConn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	if req.Method == http.MethodConnect {
		target := req.Host
		if !strings.Contains(target, ":") {
			target += ":443"
		}
		dCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		upstream, derr := dialFn(dCtx, "tcp", target)
		cancel()
		if derr != nil {
			_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		defer upstream.Close()
		_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(upstream, br)
			if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}()
		go func() {
			defer wg.Done()
			_, _ = io.Copy(clientConn, upstream)
			if cw, ok := clientConn.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}()
		wg.Wait()
		return
	}

	// Plain HTTP proxy request
	req.RequestURI = ""
	if req.URL.Scheme == "" {
		req.URL.Scheme = "http"
	}
	if req.URL.Host == "" {
		req.URL.Host = req.Host
	}
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authenticate")
	req.Header.Del("Proxy-Authorization")

	resp, rerr := tr.RoundTrip(req)
	if rerr != nil {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	defer resp.Body.Close()
	_ = resp.Write(clientConn)
}
