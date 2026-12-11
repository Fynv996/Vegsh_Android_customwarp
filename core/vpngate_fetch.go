package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type VpnGateFetchRequest struct {
	UseWarp            bool            `json:"useWarp"`
	PreferActiveTunnel bool            `json:"preferActiveTunnel"`
	ReusedPrimaryKey   bool            `json:"reusedPrimaryKey"`
	WarpConfig         WireGuardConfig `json:"warpConfig"`
	ProbeJpNodes       bool            `json:"probeJpNodes"`
	TimeoutSec         int             `json:"timeoutSec"`
}

type VpnGateNodeJSON struct {
	HostName           string `json:"hostName"`
	IP                 string `json:"ip"`
	Score              int64  `json:"score"`
	Ping               int    `json:"ping"`
	SpeedBps           int64  `json:"speedBps"`
	CountryLong        string `json:"countryLong"`
	CountryShort       string `json:"countryShort"`
	Sessions           int    `json:"sessions"`
	UptimeSec          int64  `json:"uptimeSec"`
	Operator           string `json:"operator"`
	OvpnBase64         string `json:"ovpnBase64"`
	OvpnDecoded        string `json:"ovpnDecoded"`
	RemoteHost         string `json:"remoteHost"`
	RemotePort         int    `json:"remotePort"`
	Protocol           string `json:"protocol"`
	Rdns               string `json:"rdns"`
	IspLabel           string `json:"ispLabel"`
	IsJapanResidential bool   `json:"isJapanResidential"`
	IsResidential      bool   `json:"isResidential"`
	LiveRttMs          int64  `json:"liveRttMs"`
}

type VpnGateFetchResponse struct {
	Nodes     []VpnGateNodeJSON `json:"nodes"`
	ViaWarp   bool              `json:"viaWarp"`
	WarpEp    string            `json:"warpEndpoint,omitempty"`
	RouteDesc string            `json:"routeDesc,omitempty"`
	Error     string            `json:"error,omitempty"`
}

var jpResPatterns = []struct {
	pattern string
	label   string
}{
	{"bbtec.net", "SoftBank BB 光宽带"},
	{"ap.nuro.jp", "NURO光 家庭宽带"},
	{"so-net.ne.jp", "So-net 光宽带"},
	{"eonet.ne.jp", "eo光 (关西家宽)"},
	{"dion.ne.jp", "KDDI au光 家宽"},
	{"au-net.ne.jp", "KDDI au光 家宽"},
	{"ocn.ne.jp", "NTT OCN 光宽带"},
	{"plala.or.jp", "NTT Plala 光宽带"},
	{"zaq.ne.jp", "J:COM 家庭宽带"},
	{"home.ne.jp", "J:COM 家庭宽带"},
	{"biglobe.ne.jp", "BIGLOBE 家宽"},
	{"mesh.ad.jp", "BIGLOBE 家宽"},
	{"nifty.com", "@nifty 家庭宽带"},
	{"infoweb.ne.jp", "@nifty 家庭宽带"},
	{"wakwak.ne.jp", "WAKWAK 家宽"},
	{"wakwak.com", "WAKWAK 家宽"},
	{"commufa.jp", "Commufa光 (中部家宽)"},
	{"asahi-net.or.jp", "Asahi Net 家宽"},
	{"vectant.ne.jp", "Vectant 光宽带"},
	{"ucom.ne.jp", "UCOM 光宽带"},
	{"enabler.ne.jp", "IPoE 光宽带 (v6+)"},
	{"v6connect.net", "IPoE 光宽带 (v6)"},
	{"transix.jp", "IPoE 光宽带 (transix)"},
	{"xpass.jp", "IPoE 光宽带 (Xpass)"},
	{"bbiq.jp", "BBIQ (九州家宽)"},
	{"megaegg.ne.jp", "MEGA EGG (中国家宽)"},
	{"pikara.ne.jp", "Pikara (四国家宽)"},
	{"dti.ne.jp", "DTI 家庭宽带"},
	{"hi-ho.ne.jp", "hi-ho 家庭宽带"},
	{"t-com.ne.jp", "@T COM 家庭宽带"},
	{"itscom.jp", "iTSCOM 家宽"},
	{"kibi.ne.jp", "吉备有线家宽"},
	{"katch.ne.jp", "KATCH 家宽"},
	{"cty-net.ne.jp", "CTY 有线家宽"},
	{"bai.ne.jp", "Baycom 家庭宽带"},
	{"tokai.or.jp", "TOKAI 光宽带"},
	{"tiki.ne.jp", "TikiTiki 家宽"},
	{"c-able.ne.jp", "有线电视家宽"},
	{"catv", "日本 CATV 家宽"},
	{"flets", "NTT FLET'S 光宽带"},
	{"dip0.", "日本住宅宽带"},
	{"ppp", "日本住宅宽带"},
	{"adsl", "日本住宅宽带"},
	{"ftth", "日本 FTTH 光宽带"},
}

var jpDatacenterKeywords = []string{
	"amazonaws", "googleusercontent", "compute", "azure", "cloud",
	"linode", "vultr", "digitalocean", "sakura.ne.jp", "conoha",
	"gmo", "idcf", "kagoya", "xserver", "hetzner", "ovh",
	"oracle", "alibaba", "aliyun", "tencent", "tsukuba", "ac.jp",
	"edu", "vps", "hosted", "datacenter", "server.", "colocation",
	"softether", "vpngate",
}

var jpAcademicOperators = []string{
	"daiyuu nobori", "academic", "university", "tsukuba", "research",
}

// FetchVpnGateNodes fetches the VPNGate server list, resolves Japanese PTR (rDNS)
// records via 1.1.1.1, and probes live reachability. When req.UseWarp is true,
// ALL DNS, HTTP, PTR, and TCP probe traffic runs through Cloudflare WARP via
// wireguard-go/tun/netstack so it works reliably even when vpngate.net is blocked
// locally or when vegsh itself bypasses the Android TUN.
func FetchVpnGateNodes(reqJSON string) string {
	var req VpnGateFetchRequest
	if err := json.Unmarshal([]byte(reqJSON), &req); err != nil {
		return marshalVpnGateResp(VpnGateFetchResponse{Error: "invalid request: " + err.Error()})
	}
	if req.TimeoutSec <= 0 {
		req.TimeoutSec = 45
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(req.TimeoutSec)*time.Second)
	defer cancel()

	var dialFn func(ctx context.Context, network, addr string) (net.Conn, error)
	var resolver *net.Resolver
	var cleanup func()
	usedWarp := false
	usedEndpoint := req.WarpConfig.Endpoint
	routeDesc := "直连网络"

	makeNetstackResolver := func(tnet *netstack.Net) *net.Resolver {
		return &net.Resolver{
			PreferGo: true,
			Dial: func(c context.Context, network, address string) (net.Conn, error) {
				proto := "udp"
				if strings.HasPrefix(network, "tcp") {
					proto = "tcp"
				}
				conn1, err1 := tnet.DialContext(c, proto, "1.1.1.1:53")
				if err1 == nil {
					return conn1, nil
				}
				return tnet.DialContext(c, proto, "8.8.8.8:53")
			},
		}
	}

	// Fast path: if a live WARP netstack tunnel is already active (chain mode),
	// reuse it directly with zero extra WireGuard handshake!
	if req.PreferActiveTunnel {
		if activeNet, activeEp := globalEngine.getActiveWarpNet(); activeNet != nil {
			dialFn = func(c context.Context, network, address string) (net.Conn, error) {
				return activeNet.DialContext(c, network, address)
			}
			resolver = makeNetstackResolver(activeNet)
			usedWarp = true
			if activeEp != "" {
				usedEndpoint = activeEp
			}
			routeDesc = "当前连接的 WARP 隧道 (" + usedEndpoint + ")"
		}
	}

	if dialFn == nil && req.UseWarp && req.WarpConfig.Endpoint != "" && req.WarpConfig.PrivateKey != "" {
		uapi, err := buildWireGuardUAPI(req.WarpConfig)
		if err != nil {
			return marshalVpnGateResp(VpnGateFetchResponse{Error: "WARP 配置无效: " + err.Error()})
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

		netTun, tnet, err := netstack.CreateNetTUN(localAddrs, dnsAddrs, mtu)
		if err != nil {
			return marshalVpnGateResp(VpnGateFetchResponse{Error: "创建 WARP 网络栈失败: " + err.Error()})
		}
		bind := NewWarpBind(conn.NewDefaultBind(), req.WarpConfig.Reserved, req.WarpConfig.awgOptions())
		dev := device.NewDevice(netTun, bind, device.NewLogger(device.LogLevelSilent, ""))
		if err := dev.IpcSet(uapi); err != nil {
			dev.Close()
			return marshalVpnGateResp(VpnGateFetchResponse{Error: "WARP IPC 初始化失败: " + err.Error()})
		}
		if err := dev.Up(); err != nil {
			dev.Close()
			return marshalVpnGateResp(VpnGateFetchResponse{Error: "WARP 隧道启动失败: " + err.Error()})
		}
		cleanup = func() {
			dev.Close()
			if req.ReusedPrimaryKey {
				globalEngine.nudgeWireGuardKeepalive()
			}
		}
		defer cleanup()

		dialFn = func(c context.Context, network, address string) (net.Conn, error) {
			return tnet.DialContext(c, network, address)
		}
		// Resolve ALL DNS & PTR lookups via 1.1.1.1 INSIDE the WARP tunnel (immune to local DNS poisoning!)
		resolver = makeNetstackResolver(tnet)
		usedWarp = true
		usedEndpoint = req.WarpConfig.Endpoint
		if req.PreferActiveTunnel {
			routeDesc = "当前连接的 WARP (" + usedEndpoint + ")"
		} else {
			routeDesc = "WARP 临时隧道 (" + usedEndpoint + ")"
		}
	}

	if dialFn == nil {
		d := &net.Dialer{Timeout: 12 * time.Second}
		dialFn = d.DialContext
		resolver = net.DefaultResolver
	}

	httpClient := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(c context.Context, network, address string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(address)
				if err != nil {
					return dialFn(c, network, address)
				}
				if net.ParseIP(host) == nil && resolver != nil {
					ips, rerr := resolver.LookupHost(c, host)
					if rerr == nil && len(ips) > 0 {
						chosen := ips[0]
						// Prefer IPv4 inside WARP netstack for maximum compatibility
						for _, ipStr := range ips {
							if p := net.ParseIP(ipStr); p != nil && p.To4() != nil {
								chosen = ipStr
								break
							}
						}
						address = net.JoinHostPort(chosen, port)
					}
				}
				return dialFn(c, network, address)
			},
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
		},
	}

	urls := []string{
		"https://www.vpngate.net/api/iphone/",
		"http://www.vpngate.net/api/iphone/",
		"https://vpngate.net/api/iphone/",
		"http://vpngate.net/api/iphone/",
	}

	var csvBody string
	var lastErr error
	for _, u := range urls {
		hreq, err := http.NewRequestWithContext(ctx, "GET", u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		hreq.Header.Set("User-Agent", "vegsh/1.3 Android")
		resp, err := httpClient.Do(hreq)
		if err != nil {
			lastErr = err
			continue
		}
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
		resp.Body.Close()
		if rerr != nil {
			lastErr = rerr
			continue
		}
		if resp.StatusCode == 200 && len(data) > 200 {
			csvBody = string(data)
			break
		}
		lastErr = fmt.Errorf("HTTP %d from %s", resp.StatusCode, u)
	}

	if csvBody == "" {
		msg := "无法拉取 VPNGate 列表"
		if lastErr != nil {
			msg += ": " + lastErr.Error()
		}
		return marshalVpnGateResp(VpnGateFetchResponse{
			ViaWarp:   usedWarp,
			WarpEp:    usedEndpoint,
			RouteDesc: routeDesc,
			Error:     msg,
		})
	}

	nodes := parseVpnGateCSV(csvBody)
	if len(nodes) == 0 {
		return marshalVpnGateResp(VpnGateFetchResponse{
			ViaWarp:   usedWarp,
			WarpEp:    usedEndpoint,
			RouteDesc: routeDesc,
			Error:     "VPNGate 返回节点列表为空",
		})
	}

	if req.ProbeJpNodes {
		enrichJapanNodesGo(ctx, nodes, resolver, dialFn)
	}

	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].IsJapanResidential != nodes[j].IsJapanResidential {
			return nodes[i].IsJapanResidential
		}
		ri := nodes[i].LiveRttMs
		if ri <= 0 {
			ri = 999999
		}
		rj := nodes[j].LiveRttMs
		if rj <= 0 {
			rj = 999999
		}
		if ri != rj {
			return ri < rj
		}
		return nodes[i].Score > nodes[j].Score
	})

	return marshalVpnGateResp(VpnGateFetchResponse{
		Nodes:     nodes,
		ViaWarp:   usedWarp,
		WarpEp:    usedEndpoint,
		RouteDesc: routeDesc,
	})
}

func marshalVpnGateResp(r VpnGateFetchResponse) string {
	b, _ := json.Marshal(r)
	return string(b)
}

func parseVpnGateCSV(csv string) []VpnGateNodeJSON {
	var out []VpnGateNodeJSON
	for _, rawLine := range strings.Split(csv, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "*") || strings.HasPrefix(line, "#") {
			continue
		}
		cols := splitCSVQuoteAware(line)
		if len(cols) < 15 {
			continue
		}
		hostName := strings.TrimSpace(cols[0])
		ip := strings.TrimSpace(cols[1])
		score, _ := strconv.ParseInt(strings.TrimSpace(cols[2]), 10, 64)
		ping, err := strconv.Atoi(strings.TrimSpace(cols[3]))
		if err != nil {
			ping = -1
		}
		speed, _ := strconv.ParseInt(strings.TrimSpace(cols[4]), 10, 64)
		countryLong := strings.TrimSpace(cols[5])
		countryShort := strings.ToUpper(strings.TrimSpace(cols[6]))
		sessions, _ := strconv.Atoi(strings.TrimSpace(cols[7]))
		uptime, _ := strconv.ParseInt(strings.TrimSpace(cols[8]), 10, 64)
		operator := strings.TrimSpace(cols[12])
		ovpnB64 := strings.TrimSpace(cols[len(cols)-1])
		if ip == "" || ovpnB64 == "" {
			continue
		}
		decodedBytes, err := base64.StdEncoding.DecodeString(ovpnB64)
		if err != nil || len(decodedBytes) < 50 {
			continue
		}
		ovpnDecoded := string(decodedBytes)
		remoteHost, remotePort, proto := parseOvpnRemoteInfo(ovpnDecoded, ip)
		if remotePort <= 0 {
			continue
		}
		out = append(out, VpnGateNodeJSON{
			HostName:     hostName,
			IP:           ip,
			Score:        score,
			Ping:         ping,
			SpeedBps:     speed,
			CountryLong:  countryLong,
			CountryShort: countryShort,
			Sessions:     sessions,
			UptimeSec:    uptime,
			Operator:     operator,
			OvpnBase64:   ovpnB64,
			OvpnDecoded:  ovpnDecoded,
			RemoteHost:   remoteHost,
			RemotePort:   remotePort,
			Protocol:     proto,
			LiveRttMs:    -1,
		})
	}
	return out
}

var globalResKeywords = []string{
	"comcast.net", "charter.com", "spectrum.com", "verizon.net", "fios",
	"sbcglobal.net", "att.net", "cox.net", "frontiernet.net", "rr.com",
	"shawcable.net", "rogers.com", "bell.ca", "telus.net",
	"hinet.net", "seed.net.tw", "so-net.net.tw", "tfn.net.tw",
	"kornet", "hanaro", "powercomm", "broadband", "residential",
	".res.", ".home.", ".dsl.", ".adsl.", ".vdsl.", ".fiber.", ".ftth.",
	".cable.", ".dynamic.", ".dyn.", ".dhcp.", ".pool.", ".dial.", ".ppp.",
	"t-ipconnect.de", "vodafone", "virginmedia", "btcentralplus", "skybroadband",
	"orange.fr", "proxad.net", "sfr.net", "telecomitalia", "fastwebnet",
	"singnet.com.sg", "starhub.com", "myrepublic", "tm.net.my", "3bb.co.th",
	"trueinternet", "totbb", "vnpt.vn", "fpt.vn", "viettel",
}

func enrichJapanNodesGo(
	ctx context.Context,
	nodes []VpnGateNodeJSON,
	resolver *net.Resolver,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
) {
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	nonJpChecked := 0
	for idx := range nodes {
		isJP := nodes[idx].CountryShort == "JP"
		if !isJP {
			if nonJpChecked >= 48 {
				continue
			}
			nonJpChecked++
		}
		i := idx
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			n := &nodes[i]
			hostLower := strings.ToLower(n.HostName)
			opLower := strings.ToLower(n.Operator)

			if !isJP {
				ptrCtx, ptrCancel := context.WithTimeout(ctx, 2000*time.Millisecond)
				names, err := resolver.LookupAddr(ptrCtx, n.IP)
				ptrCancel()
				rdns := ""
				if err == nil && len(names) > 0 {
					rdns = strings.TrimSuffix(strings.ToLower(names[0]), ".")
				}
				n.Rdns = rdns
				if rdns != "" {
					for _, kw := range jpDatacenterKeywords {
						if strings.Contains(rdns, kw) {
							n.IsResidential = false
							return
						}
					}
					for _, kw := range globalResKeywords {
						if strings.Contains(rdns, kw) {
							n.IsResidential = true
							return
						}
					}
				}
				if strings.Contains(opLower, "'s owner") ||
					strings.Contains(opLower, "desktop-") ||
					strings.Contains(opLower, "laptop-") ||
					strings.Contains(opLower, "home") {
					n.IsResidential = true
				}
				return
			}

			isAcademic := strings.HasPrefix(hostLower, "public-vpn-") ||
				strings.HasPrefix(n.IP, "219.100.37.")
			if !isAcademic {
				for _, kw := range jpAcademicOperators {
					if strings.Contains(opLower, kw) {
						isAcademic = true
						break
					}
				}
			}
			if isAcademic {
				n.IspLabel = "筑波大学学术中继"
				n.IsJapanResidential = false
				n.IsResidential = false
				return
			}

			// PTR lookup via 1.1.1.1 inside WARP tunnel!
			ptrCtx, ptrCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
			names, err := resolver.LookupAddr(ptrCtx, n.IP)
			ptrCancel()
			rdns := ""
			if err == nil && len(names) > 0 {
				rdns = strings.TrimSuffix(strings.ToLower(names[0]), ".")
			}
			n.Rdns = rdns

			if rdns != "" {
				for _, kw := range jpDatacenterKeywords {
					if strings.Contains(rdns, kw) {
						n.IspLabel = "日本机房/云节点"
						n.IsJapanResidential = false
						return
					}
				}
			}

			matchedIsp := ""
			if rdns != "" {
				for _, pat := range jpResPatterns {
					if strings.Contains(rdns, pat.pattern) {
						matchedIsp = pat.label
						break
					}
				}
			}

			looksPersonal := matchedIsp == "" &&
				(strings.Contains(opLower, "'s owner") ||
					strings.Contains(opLower, "desktop-") ||
					strings.Contains(opLower, "laptop-") ||
					strings.HasPrefix(hostLower, "vpn")) &&
				(strings.HasSuffix(rdns, ".jp") || strings.HasSuffix(rdns, ".net") || rdns == "")

			n.IsJapanResidential = matchedIsp != "" || looksPersonal
			n.IsResidential = n.IsJapanResidential
			if matchedIsp != "" {
				n.IspLabel = matchedIsp
			} else if n.IsJapanResidential {
				n.IspLabel = "日本家庭宽带"
			} else {
				n.IspLabel = "日本其他节点"
			}

			// Probe live TCP RTT through WARP (shows real hop-2 latency!)
			if n.IsJapanResidential && n.Protocol == "TCP" {
				targetHost := n.RemoteHost
				if targetHost == "" {
					targetHost = n.IP
				}
				pCtx, pCancel := context.WithTimeout(ctx, 2*time.Second)
				start := time.Now()
				c, derr := dialFn(pCtx, "tcp", net.JoinHostPort(targetHost, strconv.Itoa(n.RemotePort)))
				pCancel()
				if derr == nil && c != nil {
					_ = c.Close()
					ms := time.Since(start).Milliseconds()
					if ms < 1 {
						ms = 1
					}
					n.LiveRttMs = ms
				}
			}
		}()
	}
	wg.Wait()
}

func parseOvpnRemoteInfo(ovpn, fallbackIP string) (string, int, string) {
	host := fallbackIP
	port := 0
	proto := "TCP"
	for _, rawLine := range strings.Split(ovpn, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "proto":
			if len(fields) >= 2 && strings.HasPrefix(strings.ToLower(fields[1]), "udp") {
				proto = "UDP"
			}
		case "remote":
			if len(fields) >= 3 && port == 0 {
				host = fields[1]
				if p, err := strconv.Atoi(fields[2]); err == nil {
					port = p
				}
				if len(fields) >= 4 && strings.HasPrefix(strings.ToLower(fields[3]), "udp") {
					proto = "UDP"
				}
			}
		}
	}
	return host, port, proto
}

func splitCSVQuoteAware(line string) []string {
	var res []string
	var sb strings.Builder
	inQuotes := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		switch {
		case ch == '"':
			inQuotes = !inQuotes
		case ch == ',' && !inQuotes:
			res = append(res, sb.String())
			sb.Reset()
		default:
			sb.WriteByte(ch)
		}
	}
	res = append(res, sb.String())
	return res
}
