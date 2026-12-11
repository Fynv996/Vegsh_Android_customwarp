package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"
)

// WarpHandshakeProbeRequest 只做「节点 <-> 本机」这一跳的 WireGuard 握手探测，
// 不建立隧道、不发任何业务流量，因此可以在已连接状态下安全并发使用。
type WarpHandshakeProbeRequest struct {
	PrivateKey    string `json:"privateKey"`
	PeerPublicKey string `json:"peerPublicKey"`
	Endpoint      string `json:"endpoint"` // 裸 IP 或 [IPv6]
	Port          int    `json:"port"`
	Reserved      []int  `json:"reserved"`
	TimeoutMs     int    `json:"timeoutMs"`
	Attempts      int    `json:"attempts"`
}

type WarpHandshakeProbeResponse struct {
	OK        bool   `json:"ok"`
	RttMs     int64  `json:"rttMs"`
	BestRttMs int64  `json:"bestRttMs"`
	Samples   int    `json:"samples"`
	Error     string `json:"error,omitempty"`
}

// ProbeWarpHandshake 对单个 WARP 节点做 N 次真实握手，返回其中最低的 RTT。
// 语义与扫描时的 probeWarpEndpoint 完全一致，保证手动测速与扫描结果可比。
func ProbeWarpHandshake(reqJSON string) string {
	fail := func(msg string) string {
		b, _ := json.Marshal(WarpHandshakeProbeResponse{OK: false, RttMs: -1, BestRttMs: -1, Error: msg})
		return string(b)
	}

	var req WarpHandshakeProbeRequest
	if err := json.Unmarshal([]byte(reqJSON), &req); err != nil {
		return fail("invalid probe request: " + err.Error())
	}

	ip := strings.TrimSpace(req.Endpoint)
	ip = strings.TrimPrefix(ip, "[")
	ip = strings.TrimSuffix(ip, "]")
	if ip == "" {
		return fail("missing endpoint")
	}

	port := req.Port
	if port <= 0 || port > 65535 {
		port = 2408
	}
	if req.TimeoutMs <= 0 {
		req.TimeoutMs = 3000
	}
	if req.TimeoutMs > 15000 {
		req.TimeoutMs = 15000
	}
	attempts := req.Attempts
	if attempts <= 0 {
		attempts = 3
	}
	if attempts > 6 {
		attempts = 6
	}

	privRaw, err := base64.StdEncoding.DecodeString(req.PrivateKey)
	if err != nil || len(privRaw) != 32 {
		return fail("invalid private key")
	}
	peerRaw, err := base64.StdEncoding.DecodeString(req.PeerPublicKey)
	if err != nil || len(peerRaw) != 32 {
		return fail("invalid peer public key")
	}

	var localPriv, peerPub [32]byte
	copy(localPriv[:], privRaw)
	copy(peerPub[:], peerRaw)

	reserved := make([]byte, 0, 3)
	for _, v := range req.Reserved {
		reserved = append(reserved, byte(v))
	}

	timeout := time.Duration(req.TimeoutMs) * time.Millisecond
	total := time.Duration(req.TimeoutMs*attempts)*time.Millisecond + 2*time.Second
	ctx, cancel := context.WithTimeout(context.Background(), total)
	defer cancel()

	var best int64
	samples := 0
	for i := 0; i < attempts; i++ {
		if ctx.Err() != nil {
			break
		}
		rtt, ok := probeWarpEndpoint(ctx, ip, port, localPriv, peerPub, reserved, timeout)
		if ok {
			samples++
			if best == 0 || rtt < best {
				best = rtt
			}
		}
	}

	if best == 0 {
		return fail("节点握手无响应（可能已失效或被限速）")
	}

	b, _ := json.Marshal(WarpHandshakeProbeResponse{
		OK:        true,
		RttMs:     best,
		BestRttMs: best,
		Samples:   samples,
	})
	return string(b)
}
