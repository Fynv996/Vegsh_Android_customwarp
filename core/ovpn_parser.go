package main

import (
	"bufio"
	"fmt"
	"strings"

	"github.com/ooni/minivpn/pkg/config"
)

// ParseOpenVPNConfig parses an OpenVPN (.ovpn) configuration string (such as those
// provided by VPNGate's API) directly into minivpn OpenVPNOptions in memory.
func ParseOpenVPNConfig(raw string) (*config.OpenVPNOptions, error) {
	opts := &config.OpenVPNOptions{
		Proto:  config.ProtoTCP,
		Cipher: "AES-128-CBC",
		Auth:   "SHA1",
	}

	scanner := bufio.NewScanner(strings.NewReader(raw))
	// Support long PEM lines safely
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var inBlock string
	var blockBuf strings.Builder

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if inBlock != "" {
			endTag := "</" + inBlock + ">"
			if strings.EqualFold(line, endTag) {
				content := []byte(strings.TrimSpace(blockBuf.String()) + "\n")
				switch inBlock {
				case "ca":
					opts.CA = content
				case "cert":
					opts.Cert = content
				case "key":
					opts.Key = content
				}
				inBlock = ""
				blockBuf.Reset()
			} else {
				blockBuf.WriteString(line)
				blockBuf.WriteByte('\n')
			}
			continue
		}

		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}

		lower := strings.ToLower(line)
		switch lower {
		case "<ca>":
			inBlock = "ca"
			blockBuf.Reset()
			continue
		case "<cert>":
			inBlock = "cert"
			blockBuf.Reset()
			continue
		case "<key>":
			inBlock = "key"
			blockBuf.Reset()
			continue
		}

		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		key := strings.ToLower(fields[0])
		args := fields[1:]

		switch key {
		case "proto":
			if len(args) >= 1 {
				p := strings.ToLower(args[0])
				if strings.HasPrefix(p, "udp") {
					opts.Proto = config.ProtoUDP
				} else if strings.HasPrefix(p, "tcp") {
					opts.Proto = config.ProtoTCP
				}
			}
		case "remote":
			if len(args) >= 2 && opts.Remote == "" {
				opts.Remote = args[0]
				opts.Port = args[1]
				if len(args) >= 3 {
					p := strings.ToLower(args[2])
					if strings.HasPrefix(p, "udp") {
						opts.Proto = config.ProtoUDP
					} else if strings.HasPrefix(p, "tcp") {
						opts.Proto = config.ProtoTCP
					}
				}
			}
		case "cipher":
			if len(args) >= 1 {
				c := strings.ToUpper(args[0])
				if isSupportedCipher(c) {
					opts.Cipher = c
				}
			}
		case "data-ciphers", "ncp-ciphers":
			if len(args) >= 1 {
				for _, part := range strings.Split(args[0], ":") {
					c := strings.ToUpper(strings.TrimSpace(part))
					if isSupportedCipher(c) {
						opts.Cipher = c
						break
					}
				}
			}
		case "auth":
			if len(args) >= 1 {
				a := strings.ToUpper(args[0])
				if isSupportedAuth(a) {
					opts.Auth = a
				}
			}
		case "auth-user-pass":
			if opts.Username == "" {
				opts.Username = "vpn"
				opts.Password = "vpn"
			}
		case "compress":
			if len(args) == 0 {
				opts.Compress = config.CompressionEmpty
			} else if strings.EqualFold(args[0], "stub") || strings.EqualFold(args[0], "stub-v2") {
				opts.Compress = config.CompressionStub
			}
		case "comp-lzo":
			if len(args) >= 1 && strings.EqualFold(args[0], "no") {
				opts.Compress = config.CompressionLZONo
			}
		}
	}

	if opts.Remote == "" || opts.Port == "" {
		return nil, fmt.Errorf("ovpn config missing remote host/port")
	}
	if !opts.HasAuthInfo() {
		return nil, fmt.Errorf("ovpn config missing CA/cert/key credentials")
	}
	return opts, nil
}

func isSupportedCipher(c string) bool {
	for _, s := range config.SupportedCiphers {
		if s == c {
			return true
		}
	}
	return false
}

func isSupportedAuth(a string) bool {
	for _, s := range config.SupportedAuth {
		if s == a {
			return true
		}
	}
	return false
}
