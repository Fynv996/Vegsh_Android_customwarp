package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

const (
	// Default AmneziaWG WARP-safe obfuscation profile:
	// - S1..S4 = 0, H1..H4 = 1..4 (required by Cloudflare's stock WireGuard edge)
	// - I1 mimics a QUIC v1 Initial / UDP protocol header to disguise the 5-tuple flow
	// - Jc = 4 random-length junk UDP datagrams in [40, 120] bytes before each handshake
	defaultAwgJc   = 3
	defaultAwgJmin = 64
	defaultAwgJmax = 128
	defaultAwgI1   = "<b 0xc00000000108><r 8><b 0x08><r 8><b 0x0040><r 56>"
)

// AwgOptions configures client-side AmneziaWG (AWG) DPI-evasion obfuscation
// compatible with Cloudflare WARP WireGuard endpoints.
type AwgOptions struct {
	Enabled bool
	Jc      int
	Jmin    int
	Jmax    int
	I1      string
}

func (o AwgOptions) normalized() AwgOptions {
	if !o.Enabled {
		return o
	}
	if o.Jc <= 0 {
		o.Jc = defaultAwgJc
	}
	if o.Jc > 20 {
		o.Jc = 20
	}
	if o.Jmin <= 0 {
		o.Jmin = defaultAwgJmin
	}
	if o.Jmax < o.Jmin {
		o.Jmax = defaultAwgJmax
		if o.Jmax < o.Jmin {
			o.Jmax = o.Jmin + 40
		}
	}
	if o.Jmax > 1100 {
		o.Jmax = 1100
	}
	if strings.TrimSpace(o.I1) == "" {
		o.I1 = defaultAwgI1
	}
	return o
}

// ReservedBind wraps a wireguard-go conn.Bind to:
//  1. Inject Cloudflare WARP's 3-byte client_id ("reserved") into bytes [1..3]
//     of outgoing WireGuard packets and clear them on incoming packets.
//  2. When AmneziaWG (AWG) is enabled, emit CPS signature camouflage packet (I1)
//     and Jc random-length junk UDP packets on the exact same 5-tuple before
//     every WireGuard Handshake Initiation (Type 0x01, 148 bytes), defeating
//     WireGuard DPI fingerprinting while staying 100% compatible with Cloudflare WARP.
type ReservedBind struct {
	inner    conn.Bind
	reserved [3]byte
	hasRes   bool
	awg      AwgOptions
}

func NewReservedBind(inner conn.Bind, reserved []byte) conn.Bind {
	return NewWarpBind(inner, reserved, AwgOptions{})
}

func NewWarpBind(inner conn.Bind, reserved []byte, awg AwgOptions) conn.Bind {
	rb := &ReservedBind{
		inner: inner,
		awg:   awg.normalized(),
	}
	if len(reserved) == 3 && (reserved[0] != 0 || reserved[1] != 0 || reserved[2] != 0) {
		copy(rb.reserved[:], reserved[:3])
		rb.hasRes = true
	}
	return rb
}

func (b *ReservedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actualPort, err := b.inner.Open(port)
	if err != nil || !b.hasRes {
		return fns, actualPort, err
	}
	wrapped := make([]conn.ReceiveFunc, len(fns))
	for i, fn := range fns {
		orig := fn
		wrapped[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, err := orig(packets, sizes, eps)
			for j := 0; j < n; j++ {
				if sizes[j] >= 4 {
					packets[j][1] = 0
					packets[j][2] = 0
					packets[j][3] = 0
				}
			}
			return n, err
		}
	}
	return wrapped, actualPort, nil
}

func (b *ReservedBind) Close() error {
	return b.inner.Close()
}

func (b *ReservedBind) SetMark(mark uint32) error {
	return b.inner.SetMark(mark)
}

func (b *ReservedBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	isHandshakeInit := false
	for _, pkt := range bufs {
		if len(pkt) == 148 && pkt[0] == 1 {
			isHandshakeInit = true
		}
		if b.hasRes && len(pkt) >= 4 {
			pkt[1] = b.reserved[0]
			pkt[2] = b.reserved[1]
			pkt[3] = b.reserved[2]
		}
	}

	if b.awg.Enabled && isHandshakeInit {
		b.sendAwgDecoyBurst(ep)
	}

	return b.inner.Send(bufs, ep)
}

func (b *ReservedBind) sendAwgDecoyBurst(ep conn.Endpoint) {
	var decoys [][]byte

	// 1. CPS protocol signature disguise packet (I1)
	if cps := buildAwgCpsPacket(b.awg.I1); len(cps) > 0 {
		decoys = append(decoys, cps)
	}

	// 2. Jc random-length junk UDP packets in [Jmin, Jmax]
	for i := 0; i < b.awg.Jc; i++ {
		sz := awgRandIntRange(b.awg.Jmin, b.awg.Jmax)
		// Avoid exact WireGuard control packet lengths (148, 92, 64)
		if sz == 148 || sz == 92 || sz == 64 {
			sz++
		}
		junk := make([]byte, sz)
		_, _ = rand.Read(junk)
		// Ensure first byte is not a valid WireGuard message type (1..4)
		// so Cloudflare silently ignores the decoy without disturbing state
		if junk[0] <= 4 {
			junk[0] = 0x80 | (junk[0] + 0x10)
		}
		decoys = append(decoys, junk)
	}

	if len(decoys) == 0 {
		return
	}
	// Send each decoy packet cleanly; ignore transient errors so real handshake proceeds
	for _, pkt := range decoys {
		_ = b.inner.Send([][]byte{pkt}, ep)
	}
}

// buildAwgCpsPacket evaluates an AmneziaWG Custom Protocol Signature (CPS)
// template containing standard tags:
//   - <b 0xHEX> : literal hex bytes
//   - <r N>     : N cryptographically random bytes
//   - <rc N>    : N random ASCII alphanumeric characters
//   - <rd N>    : N random ASCII decimal digits
//   - <t>       : 4-byte big-endian Unix timestamp
func buildAwgCpsPacket(spec string) []byte {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil
	}
	var out []byte
	i := 0
	for i < len(spec) {
		lt := strings.IndexByte(spec[i:], '<')
		if lt < 0 {
			break
		}
		i += lt + 1
		gt := strings.IndexByte(spec[i:], '>')
		if gt < 0 {
			break
		}
		token := strings.TrimSpace(spec[i : i+gt])
		i += gt + 1

		parts := strings.Fields(token)
		if len(parts) == 0 {
			continue
		}
		switch strings.ToLower(parts[0]) {
		case "b":
			if len(parts) < 2 {
				continue
			}
			hexStr := strings.TrimPrefix(strings.TrimPrefix(parts[1], "0x"), "0X")
			if len(hexStr)%2 == 1 {
				hexStr = "0" + hexStr
			}
			if decoded, err := hex.DecodeString(hexStr); err == nil {
				out = append(out, decoded...)
			}
		case "r":
			if len(parts) < 2 {
				continue
			}
			if n, err := strconv.Atoi(parts[1]); err == nil && n > 0 && n <= 1024 {
				buf := make([]byte, n)
				_, _ = rand.Read(buf)
				out = append(out, buf...)
			}
		case "rc":
			if len(parts) < 2 {
				continue
			}
			const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
			if n, err := strconv.Atoi(parts[1]); err == nil && n > 0 && n <= 1024 {
				buf := make([]byte, n)
				for k := 0; k < n; k++ {
					buf[k] = alphabet[awgRandIntRange(0, len(alphabet)-1)]
				}
				out = append(out, buf...)
			}
		case "rd":
			if len(parts) < 2 {
				continue
			}
			if n, err := strconv.Atoi(parts[1]); err == nil && n > 0 && n <= 1024 {
				buf := make([]byte, n)
				for k := 0; k < n; k++ {
					buf[k] = byte('0' + awgRandIntRange(0, 9))
				}
				out = append(out, buf...)
			}
		case "t":
			var ts [4]byte
			binary.BigEndian.PutUint32(ts[:], uint32(time.Now().Unix()))
			out = append(out, ts[:]...)
		}
	}
	if len(out) > 0 && out[0] <= 4 {
		out[0] = 0xc0 | out[0]
	}
	return out
}

func awgRandIntRange(minVal, maxVal int) int {
	if maxVal <= minVal {
		return minVal
	}
	span := int64(maxVal - minVal + 1)
	n, err := rand.Int(rand.Reader, big.NewInt(span))
	if err != nil {
		return minVal
	}
	return minVal + int(n.Int64())
}

func (b *ReservedBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	return b.inner.ParseEndpoint(s)
}

func (b *ReservedBind) BatchSize() int {
	return b.inner.BatchSize()
}
