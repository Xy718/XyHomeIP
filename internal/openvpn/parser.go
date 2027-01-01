package openvpn

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"xy-home-ip/internal/model"
)

// ParsedOVPN holds validated metadata and sanitized configuration extracted from an .ovpn file.
type ParsedOVPN struct {
	SanitizedContent    string
	Server              string
	RemoteHosts         []string
	Port                int
	Proto               string // "udp" | "tcp"
	HasDataCiphers      bool
	DataCiphers         string
	DataCiphersFallback string
	HasProviders        bool
	Cipher              string
	NeedsUserPass       bool
	NeedsKeyPass        bool
}

// PushedTunnelOptions holds tunnel addressing, routes, and Split-DNS parsed from an OpenVPN PUSH_REPLY frame.
type PushedTunnelOptions struct {
	VirtualIP          string
	GatewayIP          string
	SubnetCIDR         string
	Routes             []string
	DNSServers         []string
	DNSDomains         []string
	HasRedirectGateway bool
}

var blockedOVPNDirectives = map[string]bool{
	"script-security":            true,
	"up":                         true,
	"down":                       true,
	"route-up":                   true,
	"route-pre-down":             true,
	"ipchange":                   true,
	"client-connect":             true,
	"client-disconnect":          true,
	"learn-address":              true,
	"tls-verify":                 true,
	"auth-user-pass-verify":      true,
	"plugin":                     true,
	"management":                 true,
	"management-hold":            true,
	"management-query-passwords": true,
	"management-client":          true,
	"log":                        true,
	"log-append":                 true,
	"status":                     true,
	"writepid":                   true,
	"chroot":                     true,
	"daemon":                     true,
	"cd":                         true,
	"user":                       true,
	"group":                      true,
	"service":                    true,
	"msg-channel":                true,
	"windows-driver":             true,
	"dev-node":                   true,
	"askpass":                    true,
}

var inlineBlockTags = map[string]bool{
	"ca":           true,
	"cert":         true,
	"key":          true,
	"tls-auth":     true,
	"tls-crypt":    true,
	"tls-crypt-v2": true,
	"pkcs12":       true,
	"extra-certs":  true,
	"http-proxy-user-pass": true,
	"connection":   true,
}

func splitOVPNTokens(line string) []string {
	var tokens []string
	var cur strings.Builder
	inQuote := rune(0)
	escaped := false

	for _, r := range line {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' && inQuote != '\'' {
			escaped = true
			continue
		}
		if inQuote != 0 {
			if r == inQuote {
				inQuote = 0
			} else {
				cur.WriteRune(r)
			}
			continue
		}
		if r == '"' || r == '\'' {
			inQuote = r
			continue
		}
		if r == '#' || r == ';' {
			break
		}
		if r == ' ' || r == '\t' {
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteRune(r)
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func readBoundedInlineFile(baseDir, relPath string) (string, error) {
	if strings.TrimSpace(baseDir) == "" {
		return "", fmt.Errorf("配置文件引用了外部证书/密钥文件 %q，请直接从本地文件导入或使用内联格式的 .ovpn 文件", relPath)
	}
	cleanBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", err
	}
	if evalBase, eErr := filepath.EvalSymlinks(cleanBase); eErr == nil {
		cleanBase = evalBase
	}
	cand := relPath
	if !filepath.IsAbs(cand) {
		cand = filepath.Join(cleanBase, cand)
	}
	absCand, err := filepath.Abs(cand)
	if err != nil {
		return "", err
	}
	evalCand, err := filepath.EvalSymlinks(absCand)
	if err != nil {
		return "", fmt.Errorf("未找到配置文件引用的外部证书/密钥 %q", relPath)
	}
	relCheck, err := filepath.Rel(cleanBase, evalCand)
	if err != nil || strings.HasPrefix(relCheck, "..") || filepath.IsAbs(relCheck) {
		return "", fmt.Errorf("拒绝读取配置目录之外的外部文件 %q", relPath)
	}
	st, err := os.Stat(evalCand)
	if err != nil || st.IsDir() || st.Size() > 512*1024 {
		return "", fmt.Errorf("外部证书/密钥文件 %q 无效或体积过大", relPath)
	}
	b, err := os.ReadFile(evalCand)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func inspectKeyBlockEncrypted(block string) bool {
	upper := strings.ToUpper(block)
	return strings.Contains(upper, "BEGIN ENCRYPTED PRIVATE KEY") ||
		(strings.Contains(upper, "PROC-TYPE:") && strings.Contains(upper, "ENCRYPTED"))
}

// ParseAndSanitizeOVPN validates an OpenVPN client profile, strips unsafe script/exec directives,
// optionally inlines same-directory external certificates/keys, and extracts server & credential metadata.
func ParseAndSanitizeOVPN(rawContent, sourceFileDir string) (ParsedOVPN, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(rawContent, "\ufeff"))
	if trimmed == "" {
		return ParsedOVPN{}, errors.New(".ovpn 配置内容不能为空")
	}
	if len(trimmed) > 2*1024*1024 {
		return ParsedOVPN{}, errors.New(".ovpn 配置文件体积超出限制")
	}

	var outLines []string
	var parsed ParsedOVPN
	parsed.Port = 1194
	parsed.Proto = "udp"

	remoteSeen := map[string]bool{}
	hasRemote := false
	hasCertOrAuth := false
	inBlockTag := ""
	var blockBuf strings.Builder

	lines := strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n")
	for _, rawLine := range lines {
		lineTrim := strings.TrimSpace(rawLine)

		if inBlockTag != "" {
			closeTag := "</" + inBlockTag + ">"
			if strings.EqualFold(lineTrim, closeTag) {
				blockContent := blockBuf.String()
				if inBlockTag == "key" && inspectKeyBlockEncrypted(blockContent) {
					parsed.NeedsKeyPass = true
				}
				if inBlockTag == "ca" || inBlockTag == "cert" || inBlockTag == "pkcs12" {
					hasCertOrAuth = true
				}
				outLines = append(outLines, "<"+inBlockTag+">")
				outLines = append(outLines, strings.TrimRight(blockContent, "\r\n"))
				outLines = append(outLines, "</"+inBlockTag+">")
				inBlockTag = ""
				blockBuf.Reset()
				continue
			}
			blockBuf.WriteString(rawLine)
			blockBuf.WriteByte('\n')
			continue
		}

		if lineTrim == "" || strings.HasPrefix(lineTrim, "#") || strings.HasPrefix(lineTrim, ";") {
			continue
		}

		if strings.HasPrefix(lineTrim, "<") && strings.HasSuffix(lineTrim, ">") && !strings.HasPrefix(lineTrim, "</") {
			tag := strings.ToLower(strings.TrimSpace(lineTrim[1 : len(lineTrim)-1]))
			if inlineBlockTags[tag] {
				inBlockTag = tag
				blockBuf.Reset()
				continue
			}
		}

		toks := splitOVPNTokens(lineTrim)
		if len(toks) == 0 {
			continue
		}
		dir := strings.ToLower(strings.TrimPrefix(toks[0], "--"))
		if blockedOVPNDirectives[dir] {
			continue
		}

		switch dir {
		case "dev":
			if len(toks) >= 2 {
				devName := strings.ToLower(toks[1])
				if strings.HasPrefix(devName, "tap") {
					return ParsedOVPN{}, errors.New("暂不支持二层桥接 dev tap 配置，请使用标准三层隧道 dev tun 的 .ovpn 文件")
				}
			}
			// Omit raw `dev` line here; Manager injects explicit platform `--dev` / `--dev-node` arguments.
			continue

		case "dev-type":
			if len(toks) >= 2 && strings.EqualFold(toks[1], "tap") {
				return ParsedOVPN{}, errors.New("暂不支持二层桥接 dev-type tap 配置，请使用标准三层隧道 dev tun 的 .ovpn 文件")
			}
			outLines = append(outLines, lineTrim)

		case "proto":
			if len(toks) >= 2 {
				p := strings.ToLower(toks[1])
				if strings.HasPrefix(p, "tcp") {
					parsed.Proto = "tcp"
				} else {
					parsed.Proto = "udp"
				}
			}
			outLines = append(outLines, lineTrim)

		case "remote":
			if len(toks) >= 2 {
				host := strings.Trim(toks[1], "[]")
				if host != "" {
					hasRemote = true
					if parsed.Server == "" {
						parsed.Server = host
					}
					if !remoteSeen[host] {
						remoteSeen[host] = true
						parsed.RemoteHosts = append(parsed.RemoteHosts, host)
					}
				}
				if len(toks) >= 3 {
					if p, err := strconv.Atoi(toks[2]); err == nil && p > 0 && p <= 65535 && parsed.Server == host {
						parsed.Port = p
					}
				}
				if len(toks) >= 4 {
					p := strings.ToLower(toks[3])
					if strings.HasPrefix(p, "tcp") {
						parsed.Proto = "tcp"
					} else if strings.HasPrefix(p, "udp") {
						parsed.Proto = "udp"
					}
				}
			}
			outLines = append(outLines, lineTrim)

		case "port":
			if len(toks) >= 2 {
				if p, err := strconv.Atoi(toks[1]); err == nil && p > 0 && p <= 65535 {
					parsed.Port = p
				}
			}
			outLines = append(outLines, lineTrim)

		case "data-ciphers":
			parsed.HasDataCiphers = true
			if len(toks) >= 2 {
				parsed.DataCiphers = strings.TrimSpace(toks[1])
			}
			// Omit raw line here; Manager emits OpenSSL 3 compatible data-ciphers directives cleanly.
			continue

		case "data-ciphers-fallback":
			if len(toks) >= 2 {
				parsed.DataCiphersFallback = strings.ToUpper(strings.TrimSpace(toks[1]))
			}
			// Omit raw line here; Manager emits data-ciphers-fallback only when supported by the active OpenSSL provider.
			continue

		case "providers":
			parsed.HasProviders = true
			outLines = append(outLines, lineTrim)

		case "cipher":
			if len(toks) >= 2 {
				parsed.Cipher = strings.ToUpper(strings.TrimSpace(toks[1]))
			}
			outLines = append(outLines, lineTrim)

		case "auth-user-pass":
			parsed.NeedsUserPass = true
			hasCertOrAuth = true
			// Strip any external credential filename; Manager supplies managed 0600 credentials cleanly.
			continue

		case "ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "pkcs12", "extra-certs":
			if len(toks) >= 2 && !strings.EqualFold(toks[1], "[inline]") {
				inlined, err := readBoundedInlineFile(sourceFileDir, toks[1])
				if err != nil {
					return ParsedOVPN{}, err
				}
				if dir == "key" && inspectKeyBlockEncrypted(inlined) {
					parsed.NeedsKeyPass = true
				}
				if dir == "ca" || dir == "cert" || dir == "pkcs12" {
					hasCertOrAuth = true
				}
				if dir == "tls-auth" && len(toks) >= 3 && (toks[2] == "0" || toks[2] == "1") {
					outLines = append(outLines, "key-direction "+toks[2])
				}
				outLines = append(outLines, "<"+dir+">")
				outLines = append(outLines, inlined)
				outLines = append(outLines, "</"+dir+">")
				continue
			}
			outLines = append(outLines, lineTrim)

		default:
			outLines = append(outLines, lineTrim)
		}
	}

	if inBlockTag != "" {
		return ParsedOVPN{}, fmt.Errorf(".ovpn 配置格式错误：未闭合的 <%s> 标签", inBlockTag)
	}
	if !hasRemote {
		return ParsedOVPN{}, errors.New(".ovpn 配置文件缺少有效的 remote 服务端地址")
	}
	if !hasCertOrAuth {
		return ParsedOVPN{}, errors.New(".ovpn 配置文件缺少证书 <ca>/<cert> 或认证配置")
	}

	parsed.SanitizedContent = strings.Join(outLines, "\n") + "\n"
	return parsed, nil
}

func maskToCIDR(networkStr, maskStr string) (string, bool) {
	ip := net.ParseIP(strings.TrimSpace(networkStr)).To4()
	if ip == nil {
		return "", false
	}
	if strings.TrimSpace(maskStr) == "" {
		return ip.String() + "/32", true
	}
	mIP := net.ParseIP(strings.TrimSpace(maskStr)).To4()
	if mIP == nil {
		return "", false
	}
	mask := net.IPv4Mask(mIP[0], mIP[1], mIP[2], mIP[3])
	ones, bits := mask.Size()
	if bits != 32 || ones < 0 || ones > 32 {
		return "", false
	}
	return (&net.IPNet{IP: ip.Mask(mask), Mask: mask}).String(), true
}

// IsDefaultGatewayHijackCIDR reports whether cidr represents a full or split default-route hijack
// (0.0.0.0/0, 0.0.0.0/1, or 128.0.0.0/1).
func IsDefaultGatewayHijackCIDR(cidr string) bool {
	switch strings.TrimSpace(cidr) {
	case "0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1":
		return true
	default:
		return false
	}
}

// CIDRToNetworkAndMask converts an IPv4 CIDR (e.g. "10.99.0.0/16") into ("10.99.0.0", "255.255.0.0")
// suitable for an OpenVPN `route <network> <netmask>` directive.
func CIDRToNetworkAndMask(cidr string) (string, string, bool) {
	ip, ipNet, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil || ipNet == nil || ip.To4() == nil {
		return "", "", false
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 || ones < 1 || ones > 32 {
		return "", "", false
	}
	netIP := ip.To4().Mask(ipNet.Mask).String()
	maskIP := net.IP(ipNet.Mask).To4().String()
	return netIP, maskIP, true
}

// ParsePushReplyOptions extracts virtual IP, gateway, routes, and Split-DNS from a raw OpenVPN PUSH_REPLY string.
func ParsePushReplyOptions(raw string) PushedTunnelOptions {
	idx := strings.Index(raw, "PUSH_REPLY")
	if idx < 0 {
		return PushedTunnelOptions{}
	}
	body := raw[idx:]
	if qIdx := strings.IndexAny(body, "'\r\n"); qIdx > 0 {
		body = body[:qIdx]
	}

	parts := strings.Split(body, ",")
	var res PushedTunnelOptions
	topology := "net30"
	var ifconfigArg1, ifconfigArg2 string
	routeSeen := map[string]bool{}
	dnsSeen := map[string]bool{}
	domSeen := map[string]bool{}

	addRoute := func(cidr string) {
		if cidr == "" {
			return
		}
		if IsDefaultGatewayHijackCIDR(cidr) {
			res.HasRedirectGateway = true
			return
		}
		if !routeSeen[cidr] {
			routeSeen[cidr] = true
			res.Routes = append(res.Routes, cidr)
		}
	}
	addDNS := func(ipStr string) {
		ip := net.ParseIP(strings.TrimSpace(ipStr)).To4()
		if ip == nil {
			return
		}
		s := ip.String()
		if !dnsSeen[s] {
			dnsSeen[s] = true
			res.DNSServers = append(res.DNSServers, s)
		}
	}
	addDomain := func(domRaw string) {
		d := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(domRaw, "*."), "."))
		if d == "" || strings.EqualFold(d, "local") || strings.HasSuffix(strings.ToLower(d), ".arpa") {
			return
		}
		_, ascii, ok := model.NormalizeIDNDomain(d, false)
		if !ok || ascii == "" {
			return
		}
		if !domSeen[ascii] {
			domSeen[ascii] = true
			res.DNSDomains = append(res.DNSDomains, ascii)
		}
	}

	for _, part := range parts[1:] {
		toks := splitOVPNTokens(strings.TrimSpace(part))
		if len(toks) == 0 {
			continue
		}
		cmd := strings.ToLower(toks[0])
		switch cmd {
		case "topology":
			if len(toks) >= 2 {
				topology = strings.ToLower(toks[1])
			}
		case "route-gateway":
			if len(toks) >= 2 {
				if ip := net.ParseIP(toks[1]).To4(); ip != nil {
					res.GatewayIP = ip.String()
				}
			}
		case "ifconfig":
			if len(toks) >= 3 {
				ifconfigArg1 = toks[1]
				ifconfigArg2 = toks[2]
			}
		case "redirect-gateway", "redirect-private":
			for _, t := range toks[1:] {
				tl := strings.ToLower(t)
				if tl == "def1" || tl == " local" || tl == "autolocal" || tl == " ipv6" {
					res.HasRedirectGateway = true
				}
			}
			if cmd == "redirect-gateway" {
				res.HasRedirectGateway = true
			}
		case "route":
			if len(toks) >= 2 {
				netStr := toks[1]
				maskStr := "255.255.255.255"
				gwStr := ""
				if len(toks) >= 3 && !strings.EqualFold(toks[2], "vpn_gateway") && !strings.EqualFold(toks[2], "net_gateway") && !strings.EqualFold(toks[2], "default") {
					maskStr = toks[2]
					if len(toks) >= 4 {
						gwStr = toks[3]
					}
				} else if len(toks) >= 3 {
					gwStr = toks[2]
				}
				// Skip routes explicitly bound to physical net_gateway (those bypass the VPN tunnel)
				if strings.EqualFold(gwStr, "net_gateway") {
					continue
				}
				if cidr, ok := maskToCIDR(netStr, maskStr); ok {
					addRoute(cidr)
				}
			}
		case "dhcp-option":
			if len(toks) >= 3 {
				optType := strings.ToUpper(toks[1])
				switch optType {
				case "DNS":
					addDNS(toks[2])
				case "DOMAIN", "DOMAIN-ROUTE", "DOMAIN-SEARCH":
					for _, dv := range toks[2:] {
						addDomain(dv)
					}
				}
			}
		case "dns":
			// OpenVPN 2.6 `--dns server <id> address <ip>` / `--dns server <id> resolve-domains <d1> ...`
			if len(toks) >= 5 && strings.EqualFold(toks[1], "server") {
				sub := strings.ToLower(toks[3])
				switch sub {
				case "address":
					for _, addr := range toks[4:] {
						host := addr
						if h, _, err := net.SplitHostPort(addr); err == nil {
							host = h
						}
						addDNS(host)
					}
				case "resolve-domains":
					for _, dv := range toks[4:] {
						addDomain(dv)
					}
				}
			}
		}
	}

	if ip1 := net.ParseIP(ifconfigArg1).To4(); ip1 != nil {
		res.VirtualIP = ip1.String()
		if topology == "subnet" || strings.HasPrefix(ifconfigArg2, "255.") {
			if cidr, ok := maskToCIDR(ifconfigArg1, ifconfigArg2); ok {
				res.SubnetCIDR = cidr
				// Prepend tunnel subnet ahead of pushed routes
				if !routeSeen[cidr] {
					routeSeen[cidr] = true
					res.Routes = append([]string{cidr}, res.Routes...)
				}
			}
		} else if ip2 := net.ParseIP(ifconfigArg2).To4(); ip2 != nil {
			if res.GatewayIP == "" {
				res.GatewayIP = ip2.String()
			}
			peerCIDR := ip2.String() + "/32"
			if !routeSeen[peerCIDR] {
				routeSeen[peerCIDR] = true
				res.Routes = append([]string{peerCIDR}, res.Routes...)
			}
		}
	}

	// Ensure pushed internal DNS server IPs themselves are always included in VPN tunnel routes
	for _, dnsIP := range res.DNSServers {
		covered := false
		ip := net.ParseIP(dnsIP).To4()
		if ip == nil {
			continue
		}
		for _, r := range res.Routes {
			if _, n, err := net.ParseCIDR(r); err == nil && n.Contains(ip) {
				covered = true
				break
			}
		}
		if !covered {
			addRoute(dnsIP + "/32")
		}
	}

	return res
}

func extractFriendlyProfileCommentName(raw string, fallbackPath string) string {
	sc := bufio.NewScanner(strings.NewReader(raw))
	linesRead := 0
	for sc.Scan() && linesRead < 40 {
		linesRead++
		ln := strings.TrimSpace(sc.Text())
		for _, prefix := range []string{
			"# OVPN_ACCESS_SERVER_FRIENDLY_NAME=",
			"# OVPN_ACCESS_SERVER_PROFILE=",
			"# PROFILE_NAME=",
		} {
			if strings.HasPrefix(ln, prefix) {
				val := strings.TrimSpace(strings.TrimPrefix(ln, prefix))
				if val != "" {
					return val
				}
			}
		}
	}
	base := filepath.Base(fallbackPath)
	ext := filepath.Ext(base)
	stem := strings.TrimSpace(strings.TrimSuffix(base, ext))
	return stem
}

// DiscoverLocalOVPNFiles scans standard OpenVPN client profile folders and user Downloads/Desktop
// for existing .ovpn files so users can migrate from OpenVPN Connect in one click.
func DiscoverLocalOVPNFiles(userHome string) []model.DiscoveredLocalOVPN {
	type scanSource struct {
		dir    string
		source string
		maxDep int
	}
	var sources []scanSource
	ovpnConnectNameByFile := map[string]string{}

	if userHome != "" {
		macConnectDir := filepath.Join(userHome, "Library", "Application Support", "OpenVPN Connect")
		winConnectDir := filepath.Join(userHome, "AppData", "Roaming", "OpenVPN Connect")
		for _, cDir := range []string{macConnectDir, winConnectDir} {
			if b, err := os.ReadFile(filepath.Join(cDir, "config.json")); err == nil {
				var meta map[string]any
				if json.Unmarshal(b, &meta) == nil {
					if profs, ok := meta["profiles"].(map[string]any); ok {
						for k, v := range profs {
							if m, okM := v.(map[string]any); okM {
								if n, _ := m["name"].(string); strings.TrimSpace(n) != "" {
									ovpnConnectNameByFile[filepath.Base(k)] = strings.TrimSpace(n)
								}
							}
						}
					}
				}
			}
			sources = append(sources, scanSource{
				dir:    filepath.Join(cDir, "profiles"),
				source: "OpenVPN Connect",
				maxDep: 1,
			})
		}
		sources = append(sources,
			scanSource{
				dir:    filepath.Join(userHome, "Library", "Application Support", "Tunnelblick", "Configurations"),
				source: "Tunnelblick",
				maxDep: 2,
			},
			scanSource{
				dir:    filepath.Join(userHome, "OpenVPN", "config"),
				source: "OpenVPN GUI",
				maxDep: 2,
			},
			scanSource{
				dir:    filepath.Join(userHome, "Downloads"),
				source: "下载目录",
				maxDep: 0,
			},
			scanSource{
				dir:    filepath.Join(userHome, "Desktop"),
				source: "桌面",
				maxDep: 0,
			},
		)
	}

	seenPath := map[string]bool{}
	var out []model.DiscoveredLocalOVPN

	var walkDir func(dir, source string, depthLeft int)
	walkDir = func(dir, source string, depthLeft int) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			full := filepath.Join(dir, e.Name())
			if e.IsDir() {
				if depthLeft > 0 && !strings.HasPrefix(e.Name(), ".") {
					walkDir(full, source, depthLeft-1)
				}
				continue
			}
			if !strings.EqualFold(filepath.Ext(e.Name()), ".ovpn") {
				continue
			}
			clean := filepath.Clean(full)
			if seenPath[clean] {
				continue
			}
			info, iErr := e.Info()
			if iErr != nil || info.Size() <= 32 || info.Size() > 1024*1024 {
				continue
			}
			b, rErr := os.ReadFile(clean)
			if rErr != nil {
				continue
			}
			parsed, pErr := ParseAndSanitizeOVPN(string(b), filepath.Dir(clean))
			if pErr != nil {
				continue
			}
			seenPath[clean] = true
			dispName := ovpnConnectNameByFile[e.Name()]
			if dispName == "" {
				dispName = extractFriendlyProfileCommentName(string(b), clean)
			}
			// If OpenVPN Connect stored a numeric timestamp filename like "1700000000000.ovpn" without metadata, label cleanly with server
			if isAllDigits(dispName) && parsed.Server != "" {
				dispName = "OpenVPN " + parsed.Server
			}
			out = append(out, model.DiscoveredLocalOVPN{
				Name:   dispName,
				Type:   model.IntranetProtocolOpenVPN,
				Path:   clean,
				Source: source,
				Server: parsed.Server,
				Port:   parsed.Port,
				Proto:  parsed.Proto,
			})
			if len(out) >= 24 {
				return
			}
		}
	}

	for _, src := range sources {
		if len(out) >= 24 {
			break
		}
		walkDir(src.dir, src.source, src.maxDep)
	}
	for _, wgItem := range discoverLocalWireGuardFiles(userHome) {
		if len(out) >= 28 {
			break
		}
		if !seenPath[wgItem.Path] {
			seenPath[wgItem.Path] = true
			out = append(out, wgItem)
		}
	}
	return out
}

func isAllDigits(s string) bool {
	if len(s) < 6 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
