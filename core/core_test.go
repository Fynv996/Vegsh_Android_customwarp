package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"golang.org/x/crypto/curve25519"
)

func TestWarpScannerBuildPacketAndDeduplicate(t *testing.T) {
	var priv, pub [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		t.Fatal(err)
	}
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	curve25519.ScalarBaseMult(&pub, &priv)

	peerRaw, err := base64.StdEncoding.DecodeString(warpDefaultPeerPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	var peerPub [32]byte
	copy(peerPub[:], peerRaw)

	pkt, senderIdx, err := buildWireGuardHandshakeInitiation(priv, peerPub, []byte{1, 2, 3})
	if err != nil {
		t.Fatalf("buildWireGuardHandshakeInitiation failed: %v", err)
	}
	if len(pkt) != 148 || pkt[0] != 1 || pkt[1] != 1 || pkt[2] != 2 || pkt[3] != 3 {
		t.Fatalf("unexpected handshake initiation header: len=%d bytes=%v", len(pkt), pkt[:4])
	}
	t.Logf("Built valid 148-byte WireGuard Noise_IKpsk2 initiation packet, senderIdx=%d", senderIdx)

	// Quick live scan of 8 IPs across 2 ports
	req := WarpScanRequest{
		PrivateKey:    base64.StdEncoding.EncodeToString(priv[:]),
		PeerPublicKey: warpDefaultPeerPublicKey,
		CIDRs:         []string{"162.159.192.0/24"},
		Ports:         []int{2408, 500, 1701, 4500},
		Concurrency:   8,
		TimeoutMs:     800,
		MaxIPs:        8,
	}
	reqBytes, _ := json.Marshal(req)
	resJSON := RunWarpScan(string(reqBytes))

	var prog WarpScanProgress
	if err := json.Unmarshal([]byte(resJSON), &prog); err != nil {
		t.Fatalf("unmarshal scan result: %v", err)
	}
	seenIPs := map[string]bool{}
	for _, n := range prog.Nodes {
		if seenIPs[n.IP] {
			t.Fatalf("duplicate IP found in scan result: %s", n.IP)
		}
		seenIPs[n.IP] = true
	}
	t.Logf("Scan completed: scanned=%d/%d, found=%d unique IPs (sample: %+v)", prog.Scanned, prog.Total, prog.Found, prog.Nodes)
}

func TestParseOpenVPNConfig(t *testing.T) {
	sample := `
dev tun
proto tcp
remote 60.138.10.206 1239
cipher AES-128-CBC
data-ciphers AES-128-CBC
auth SHA1
client
<ca>
-----BEGIN CERTIFICATE-----
TESTCA
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
TESTCERT
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
TESTKEY
-----END PRIVATE KEY-----
</key>
`
	opts, err := ParseOpenVPNConfig(sample)
	if err != nil {
		t.Fatalf("ParseOpenVPNConfig failed: %v", err)
	}
	if opts.Remote != "60.138.10.206" || opts.Port != "1239" || opts.Cipher != "AES-128-CBC" || opts.Auth != "SHA1" {
		t.Fatalf("unexpected parsed options: %+v", opts)
	}
	if !opts.HasAuthInfo() {
		t.Fatal("expected HasAuthInfo() == true")
	}
	t.Logf("Parsed OpenVPN options successfully: %s:%s proto=%s cipher=%s auth=%s", opts.Remote, opts.Port, opts.Proto, opts.Cipher, opts.Auth)
}

func TestParseVpnGateCSV(t *testing.T) {
	ovpn := "client\ndev tun\nproto tcp\nremote 60.86.178.76 1752\ncipher AES-128-CBC\nauth SHA1\n<ca>TEST</ca>\n"
	ovpnB64 := base64.StdEncoding.EncodeToString([]byte(ovpn))
	csv := "*vpn_servers\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n" +
		"vpn355703068,60.86.178.76,123456,15,50000000,Japan,JP,20,360000,100,999999,2weeks,\"Home's owner\",," + ovpnB64 + "\n*\n"

	nodes := parseVpnGateCSV(csv)
	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(nodes))
	}
	n := nodes[0]
	if n.IP != "60.86.178.76" || n.RemotePort != 1752 || n.Protocol != "TCP" || n.CountryShort != "JP" {
		t.Fatalf("unexpected parsed node: %+v", n)
	}
}

func TestProtonKeyDerivationAndUAPI(t *testing.T) {
	seedB64, pubPEM, wgPrivB64, err := generateProtonKeyPair()
	if err != nil {
		t.Fatalf("generateProtonKeyPair failed: %v", err)
	}
	seed, err := base64.StdEncoding.DecodeString(seedB64)
	if err != nil || len(seed) != 32 {
		t.Fatalf("unexpected seed length: %d, err=%v", len(seed), err)
	}
	pubPEM2, wgPrivB64_2, err := deriveProtonKeysFromSeed(seed)
	if err != nil {
		t.Fatalf("deriveProtonKeysFromSeed failed: %v", err)
	}
	if pubPEM != pubPEM2 || wgPrivB64 != wgPrivB64_2 {
		t.Fatal("deterministic key derivation mismatch")
	}
	uapi, err := buildProtonUAPI(wgPrivB64, warpDefaultPeerPublicKey, "89.39.107.113", 51820)
	if err != nil {
		t.Fatalf("buildProtonUAPI failed: %v", err)
	}
	if len(uapi) < 100 {
		t.Fatalf("unexpected uapi: %s", uapi)
	}
}

func TestProtonHumanVerificationParsing(t *testing.T) {
	raw := []byte(`{
		"Code": 9001,
		"Error": "For security reasons, please complete CAPTCHA.",
		"Details": {
			"HumanVerificationToken": "abc123TOKEN",
			"HumanVerificationMethods": ["captcha"],
			"WebUrl": "https://verify.proton.me/?methods=captcha&token=abc123TOKEN"
		}
	}`)
	hv := parseProtonHVChallenge(raw, "uid-1", "tok-1")
	if hv == nil {
		t.Fatal("expected non-nil hv challenge")
	}
	if hv.Challenge.Token != "abc123TOKEN" || hv.Challenge.PendingUID != "uid-1" || hv.Challenge.PendingToken != "tok-1" {
		t.Fatalf("unexpected challenge: %+v", hv.Challenge)
	}
	if !strings.Contains(hv.Challenge.WebURL, "embed=true") || !strings.Contains(hv.Challenge.WebURL, "verify.proton.me") {
		t.Fatalf("expected embed=true verify url, got: %s", hv.Challenge.WebURL)
	}
}

func TestMasqueKeyAndTLSConfig(t *testing.T) {
	_, privB64, pubB64, err := generateMasqueECKeyPair()
	if err != nil {
		t.Fatalf("generateMasqueECKeyPair: %v", err)
	}
	priv, err := parseMasquePrivateKey(privB64)
	if err != nil {
		t.Fatalf("parseMasquePrivateKey: %v", err)
	}
	peerPub, err := parseMasquePublicKey(pubB64)
	if err != nil {
		t.Fatalf("parseMasquePublicKey: %v", err)
	}
	tlsCfg, err := prepareMasqueTLSConfig(priv, peerPub, "")
	if err != nil {
		t.Fatalf("prepareMasqueTLSConfig: %v", err)
	}
	if tlsCfg.ServerName != masqueDefaultSNI {
		t.Fatalf("unexpected SNI: %s", tlsCfg.ServerName)
	}
	if len(tlsCfg.Certificates) != 1 {
		t.Fatalf("expected 1 client cert, got %d", len(tlsCfg.Certificates))
	}
	if err := tlsCfg.VerifyPeerCertificate(tlsCfg.Certificates[0].Certificate, nil); err != nil {
		t.Fatalf("VerifyPeerCertificate failed on matching key: %v", err)
	}
}

func TestAwgCpsPacketBuilder(t *testing.T) {
	pkt := buildAwgCpsPacket(defaultAwgI1)
	if len(pkt) != 6+8+1+8+2+56 {
		t.Fatalf("unexpected default I1 length: %d", len(pkt))
	}
	if pkt[0] != 0xc0 {
		t.Fatalf("expected QUIC-like first byte 0xc0, got 0x%02x", pkt[0])
	}
	tsPkt := buildAwgCpsPacket("<b 0xabcd><rc 4><rd 4><t>")
	if len(tsPkt) != 2+4+4+4 {
		t.Fatalf("unexpected custom CPS length: %d", len(tsPkt))
	}
}

func TestTunnelMuxFlowKeySymmetry(t *testing.T) {
	// Synthetic IPv4 TCP packet: 172.16.0.2:51234 -> 1.1.1.1:443
	up := make([]byte, 40)
	up[0] = 0x45
	up[9] = 6 // TCP
	copy(up[12:16], []byte{172, 16, 0, 2})
	copy(up[16:20], []byte{1, 1, 1, 1})
	up[20], up[21] = 0xc8, 0x22 // 51234
	up[22], up[23] = 0x01, 0xbb // 443

	// Matching downlink reply: 1.1.1.1:443 -> 172.16.0.2:51234
	down := make([]byte, 40)
	down[0] = 0x45
	down[9] = 6
	copy(down[12:16], []byte{1, 1, 1, 1})
	copy(down[16:20], []byte{172, 16, 0, 2})
	down[20], down[21] = 0x01, 0xbb // 443
	down[22], down[23] = 0xc8, 0x22 // 51234

	ku, oku := extractMuxFlowKey(up, true)
	kd, okd := extractMuxFlowKey(down, false)
	if !oku || !okd || ku != kd {
		t.Fatalf("IPv4 flow key mismatch: up=(%+v,%v) down=(%+v,%v)", ku, oku, kd, okd)
	}

	// Verify TunnelMux creates and tears down cleanly
	mux, err := NewTunnelMux("172.16.0.2", "", 1280)
	if err != nil {
		t.Fatalf("NewTunnelMux: %v", err)
	}
	defer mux.Close()
	mux.RecordUplinkPacket(up)
	if !mux.TryDeliverDownlink(down) {
		t.Fatalf("expected matching downlink packet to be delivered to mux")
	}
	// Non-matching port must not be intercepted
	down[23] = 0x23
	if mux.TryDeliverDownlink(down) {
		t.Fatalf("expected non-matching downlink packet to bypass mux")
	}
}



