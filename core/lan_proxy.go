package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// LanProxyServer exposes a single mixed HTTP + SOCKS5 proxy port on 0.0.0.0:<port>
// so devices on the same LAN/hotspot can share Vegsh's active VPN tunnel.
type LanProxyServer struct {
	mu       sync.Mutex
	listener net.Listener
	port     int
}

var globalLanProxy = &LanProxyServer{}

func (s *LanProxyServer) Start(port int) (int, error) {
	if port < 1024 || port > 65535 {
		port = 10808
	}

	s.mu.Lock()
	if s.listener != nil && s.port == port {
		s.mu.Unlock()
		return port, nil
	}
	old := s.listener
	s.listener = nil
	s.port = 0
	s.mu.Unlock()

	if old != nil {
		_ = old.Close()
	}

	ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return 0, fmt.Errorf("监听局域网代理端口 %d 失败: %w", port, err)
	}
	actualPort := ln.Addr().(*net.TCPAddr).Port

	s.mu.Lock()
	s.listener = ln
	s.port = actualPort
	s.mu.Unlock()

	go s.acceptLoop(ln)
	return actualPort, nil
}

func (s *LanProxyServer) Stop() {
	s.mu.Lock()
	ln := s.listener
	s.listener = nil
	s.port = 0
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
}

func (s *LanProxyServer) acceptLoop(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go handleLanProxyClient(c)
	}
}

func handleLanProxyClient(client net.Conn) {
	defer client.Close()
	if tc, ok := client.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}

	_ = client.SetReadDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReaderSize(client, 8192)
	firstByte, err := br.Peek(1)
	if err != nil || len(firstByte) == 0 {
		return
	}
	_ = client.SetReadDeadline(time.Time{})

	if firstByte[0] == 0x05 {
		handleSocks5Client(client, br)
	} else {
		handleHTTPProxyClient(client, br)
	}
}

// handleSocks5Client implements RFC 1928 SOCKS5 (no-auth, CONNECT TCP, IPv4/Domain/IPv6).
func handleSocks5Client(client net.Conn, br *bufio.Reader) {
	// Greeting: VER(1) NMETHODS(1) METHODS(N)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	nMethods := int(hdr[1])
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	noAuthSupported := false
	for _, m := range methods {
		if m == 0x00 {
			noAuthSupported = true
			break
		}
	}
	if !noAuthSupported {
		_, _ = client.Write([]byte{0x05, 0xFF})
		return
	}
	if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT(2)
	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(br, reqHdr); err != nil || reqHdr[0] != 0x05 {
		return
	}
	cmd := reqHdr[1]
	atyp := reqHdr[3]
	if cmd != 0x01 {
		// Only CONNECT supported
		_, _ = client.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch atyp {
	case 0x01: // IPv4
		ipBuf := make([]byte, 4)
		if _, err := io.ReadFull(br, ipBuf); err != nil {
			return
		}
		host = net.IP(ipBuf).String()
	case 0x03: // Domain
		lenByte, err := br.ReadByte()
		if err != nil || lenByte == 0 {
			return
		}
		domBuf := make([]byte, int(lenByte))
		if _, err := io.ReadFull(br, domBuf); err != nil {
			return
		}
		host = string(domBuf)
	case 0x04: // IPv6
		ipBuf := make([]byte, 16)
		if _, err := io.ReadFull(br, ipBuf); err != nil {
			return
		}
		host = net.IP(ipBuf).String()
	default:
		_, _ = client.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(br, portBuf); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf)
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))

	dialCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	upstream, err := globalEngine.DialActiveTunnel(dialCtx, "tcp", target)
	cancel()
	if err != nil {
		_, _ = client.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()

	// Success reply
	if _, err := client.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}

	relayBidirectional(client, br, upstream)
}

// handleHTTPProxyClient supports both HTTPS CONNECT tunneling and plain HTTP forwarding.
func handleHTTPProxyClient(client net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	if req.Method == http.MethodConnect {
		target := req.Host
		if !strings.Contains(target, ":") {
			target += ":443"
		}
		dialCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		upstream, derr := globalEngine.DialActiveTunnel(dialCtx, "tcp", target)
		cancel()
		if derr != nil {
			_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		defer upstream.Close()
		if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		relayBidirectional(client, br, upstream)
		return
	}

	// Plain HTTP proxy request
	if req.URL.Scheme == "" {
		req.URL.Scheme = "http"
	}
	if req.URL.Host == "" {
		req.URL.Host = req.Host
	}
	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authenticate")
	req.Header.Del("Proxy-Authorization")

	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return globalEngine.DialActiveTunnel(ctx, network, addr)
		},
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: 25 * time.Second,
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	defer resp.Body.Close()
	_ = resp.Write(client)
}

func relayBidirectional(client net.Conn, clientReader io.Reader, upstream net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, clientReader)
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, upstream)
		if cw, ok := client.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()
}
