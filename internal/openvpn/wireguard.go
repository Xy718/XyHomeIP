package openvpn

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"xy-home-ip/internal/model"
)

// ParsedWireGuardPeer describes a validated [Peer] block from a WireGuard configuration.
type ParsedWireGuardPeer struct {
	PublicKeyBase64 string
	PublicKeyHex    string
	PresharedKeyB64 string
	PresharedKeyHex string
	EndpointHost    string
	EndpointPort    int
	AllowedIPs      []string
	Keepalive       int
}

// ParsedWireGuard holds validated metadata and sanitized INI text from a WireGuard .conf file.
type ParsedWireGuard struct {
	SanitizedContent string
	PrimaryIPv4      string
	AddressDisplay   string
	Addresses        []netip.Prefix
	InterfaceSubnets []string
	PrivateKeyHex    string
	DNSServers       []string
	DNSDomains       []string
	MTU              int
	Server           string
	Port             int
	PublicKeyBase64  string
	AllowedIPs       []string
	SplitRoutes      []string
	Keepalive        int
	HasDefaultRoute  bool
	Peers            []ParsedWireGuardPeer
}

// DetectIntranetConfigFormat inspects raw configuration text and returns "wireguard"
// when INI [Interface] / [Peer] sections are present, or "openvpn" otherwise.
func DetectIntranetConfigFormat(raw string) string {
	trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	hasInterface := false
	hasPeer := false
	sc := bufio.NewScanner(strings.NewReader(trimmed))
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, ";") {
			continue
		}
		if idx := strings.IndexAny(ln, "#;"); idx >= 0 {
			ln = strings.TrimSpace(ln[:idx])
		}
		switch strings.ToLower(ln) {
		case "[interface]":
			hasInterface = true
		case "[peer]":
			hasPeer = true
		}
		if hasInterface && hasPeer {
			return model.IntranetProtocolWireGuard
		}
	}
	return model.IntranetProtocolOpenVPN
}

func decodeWireGuardKey32(rawB64 string) (cleanB64, hexKey string, err error) {
	s := strings.TrimSpace(rawB64)
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return "", "", errors.New("WireGuard 密钥长度或 Base64 编码无效")
	}
	return base64.StdEncoding.EncodeToString(b), hex.EncodeToString(b), nil
}

// ParseAndSanitizeWireGuard validates a WireGuard .conf profile, strips unsafe PreUp/PostUp/PreDown/PostDown
// shell hooks, extracts tunnel addresses, DNS, peer endpoints, and AllowedIPs, and returns canonical INI text.
func ParseAndSanitizeWireGuard(rawContent string) (ParsedWireGuard, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(rawContent, "\ufeff"))
	if trimmed == "" {
		return ParsedWireGuard{}, errors.New("WireGuard 配置内容不能为空")
	}
	if len(trimmed) > 512*1024 {
		return ParsedWireGuard{}, errors.New("WireGuard 配置文件体积超出限制")
	}

	var parsed ParsedWireGuard
	parsed.MTU = 1420

	section := ""
	var privKeyB64 string
	var addrStrings []string
	var curPeer *ParsedWireGuardPeer
	var peers []ParsedWireGuardPeer

	flushPeer := func() {
		if curPeer != nil {
			peers = append(peers, *curPeer)
			curPeer = nil
		}
	}

	dnsSeen := map[string]bool{}
	domSeen := map[string]bool{}
	ifaceSubnetSeen := map[string]bool{}

	lines := strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n")
	for lineNo, rawLine := range lines {
		ln := strings.TrimSpace(rawLine)
		if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, ";") {
			continue
		}
		if strings.HasPrefix(ln, "[") {
			if cIdx := strings.IndexByte(ln, ']'); cIdx > 0 {
				secName := strings.ToLower(strings.TrimSpace(ln[1:cIdx]))
				switch secName {
				case "interface":
					flushPeer()
					section = "interface"
				case "peer":
					flushPeer()
					section = "peer"
					curPeer = &ParsedWireGuardPeer{}
				default:
					flushPeer()
					section = secName
				}
				continue
			}
		}

		// Strip trailing inline comment outside base64 `=` padding
		if hashIdx := strings.IndexByte(ln, '#'); hashIdx >= 0 {
			ln = strings.TrimSpace(ln[:hashIdx])
		}
		if ln == "" {
			continue
		}

		kRaw, vRaw, ok := strings.Cut(ln, "=")
		if !ok {
			return ParsedWireGuard{}, fmt.Errorf("WireGuard 配置第 %d 行格式无效", lineNo+1)
		}
		key := strings.ToLower(strings.TrimSpace(kRaw))
		val := strings.TrimSpace(vRaw)

		switch section {
		case "interface":
			switch key {
			case "privatekey":
				b64, hx, kErr := decodeWireGuardKey32(val)
				if kErr != nil {
					return ParsedWireGuard{}, fmt.Errorf("Interface PrivateKey 无效: %w", kErr)
				}
				privKeyB64 = b64
				parsed.PrivateKeyHex = hx

			case "address":
				for _, part := range strings.Split(val, ",") {
					tok := strings.TrimSpace(part)
					if tok == "" {
						continue
					}
					var pfx netip.Prefix
					if strings.Contains(tok, "/") {
						p, pErr := netip.ParsePrefix(tok)
						if pErr != nil {
							return ParsedWireGuard{}, fmt.Errorf("Interface Address %q 无效", tok)
						}
						pfx = p
					} else {
						a, aErr := netip.ParseAddr(tok)
						if aErr != nil {
							return ParsedWireGuard{}, fmt.Errorf("Interface Address %q 无效", tok)
						}
						bits := 32
						if a.Is6() {
							bits = 128
						}
						pfx = netip.PrefixFrom(a, bits)
					}
					parsed.Addresses = append(parsed.Addresses, pfx)
					addrStrings = append(addrStrings, pfx.String())
					if pfx.Addr().Is4() {
						if parsed.PrimaryIPv4 == "" {
							parsed.PrimaryIPv4 = pfx.Addr().String()
							parsed.AddressDisplay = pfx.String()
						}
						if pfx.Bits() >= 8 && pfx.Bits() < 32 {
							masked := pfx.Masked().String()
							if !ifaceSubnetSeen[masked] {
								ifaceSubnetSeen[masked] = true
								parsed.InterfaceSubnets = append(parsed.InterfaceSubnets, masked)
							}
						}
					}
				}

			case "dns":
				for _, part := range strings.Split(val, ",") {
					tok := strings.TrimSpace(part)
					if tok == "" {
						continue
					}
					if a, aErr := netip.ParseAddr(tok); aErr == nil {
						if a.Is4() {
							s := a.String()
							if !dnsSeen[s] {
								dnsSeen[s] = true
								parsed.DNSServers = append(parsed.DNSServers, s)
							}
						}
						continue
					}
					// Non-IP entries in WireGuard DNS= are Split-DNS search domains (wg-quick convention)
					d := strings.TrimPrefix(strings.TrimSuffix(tok, "."), "*.")
					if disp, ascii, okD := model.NormalizeIDNDomain(d, false); okD && ascii != "" && !domSeen[ascii] {
						domSeen[ascii] = true
						parsed.DNSDomains = append(parsed.DNSDomains, disp)
					}
				}

			case "mtu":
				if m, mErr := strconv.Atoi(val); mErr == nil && m >= 1280 && m <= 1500 {
					parsed.MTU = m
				}

			case "preup", "postup", "predown", "postdown", "saveconfig", "table", "listenport", "fwmark":
				// Explicitly ignore shell hooks and host kernel table mutations for security & userspace isolation.
				continue
			}

		case "peer":
			if curPeer == nil {
				continue
			}
			switch key {
			case "publickey":
				b64, hx, kErr := decodeWireGuardKey32(val)
				if kErr != nil {
					return ParsedWireGuard{}, fmt.Errorf("Peer PublicKey 无效: %w", kErr)
				}
				curPeer.PublicKeyBase64 = b64
				curPeer.PublicKeyHex = hx

			case "presharedkey":
				b64, hx, kErr := decodeWireGuardKey32(val)
				if kErr != nil {
					return ParsedWireGuard{}, fmt.Errorf("Peer PresharedKey 无效: %w", kErr)
				}
				curPeer.PresharedKeyB64 = b64
				curPeer.PresharedKeyHex = hx

			case "endpoint":
				h, pStr, sErr := net.SplitHostPort(val)
				if sErr != nil {
					return ParsedWireGuard{}, fmt.Errorf("Peer Endpoint %q 格式无效，需为 host:port", val)
				}
				port, pErr := strconv.Atoi(pStr)
				if pErr != nil || port <= 0 || port > 65535 {
					return ParsedWireGuard{}, fmt.Errorf("Peer Endpoint 端口 %q 无效", pStr)
				}
				curPeer.EndpointHost = strings.Trim(strings.TrimSpace(h), "[]")
				curPeer.EndpointPort = port

			case "allowedips":
				for _, part := range strings.Split(val, ",") {
					tok := strings.TrimSpace(part)
					if tok == "" {
						continue
					}
					var pfx netip.Prefix
					if strings.Contains(tok, "/") {
						p, pErr := netip.ParsePrefix(tok)
						if pErr != nil {
							return ParsedWireGuard{}, fmt.Errorf("Peer AllowedIPs %q 无效", tok)
						}
						pfx = p.Masked()
					} else {
						a, aErr := netip.ParseAddr(tok)
						if aErr != nil {
							return ParsedWireGuard{}, fmt.Errorf("Peer AllowedIPs %q 无效", tok)
						}
						bits := 32
						if a.Is6() {
							bits = 128
						}
						pfx = netip.PrefixFrom(a, bits)
					}
					curPeer.AllowedIPs = append(curPeer.AllowedIPs, pfx.String())
				}

			case "persistentkeepalive":
				if ka, kErr := strconv.Atoi(val); kErr == nil && ka >= 0 && ka <= 3600 {
					curPeer.Keepalive = ka
				}
			}
		}
	}
	flushPeer()

	if parsed.PrivateKeyHex == "" {
		return ParsedWireGuard{}, errors.New("WireGuard 配置缺少 [Interface] PrivateKey")
	}
	if len(parsed.Addresses) == 0 {
		return ParsedWireGuard{}, errors.New("WireGuard 配置缺少 [Interface] Address 隧道地址")
	}
	if parsed.AddressDisplay == "" {
		parsed.AddressDisplay = parsed.Addresses[0].String()
		parsed.PrimaryIPv4 = parsed.Addresses[0].Addr().String()
	}

	var validPeers []ParsedWireGuardPeer
	for _, p := range peers {
		if p.PublicKeyHex == "" {
			return ParsedWireGuard{}, errors.New("WireGuard 配置存在缺少 PublicKey 的 [Peer]")
		}
		if p.EndpointHost == "" || p.EndpointPort <= 0 {
			continue
		}
		if len(p.AllowedIPs) == 0 {
			p.AllowedIPs = []string{"0.0.0.0/0"}
		}
		validPeers = append(validPeers, p)
	}
	if len(validPeers) == 0 {
		return ParsedWireGuard{}, errors.New("WireGuard 配置缺少包含有效 Endpoint 的 [Peer] 节点")
	}
	parsed.Peers = validPeers
	parsed.Server = validPeers[0].EndpointHost
	parsed.Port = validPeers[0].EndpointPort
	parsed.PublicKeyBase64 = validPeers[0].PublicKeyBase64
	parsed.Keepalive = validPeers[0].Keepalive

	allowedSeen := map[string]bool{}
	splitSeen := map[string]bool{}
	addSplit := func(cidr string) {
		if cidr == "" || splitSeen[cidr] {
			return
		}
		splitSeen[cidr] = true
		parsed.SplitRoutes = append(parsed.SplitRoutes, cidr)
	}
	for _, sub := range parsed.InterfaceSubnets {
		addSplit(sub)
	}
	for _, p := range validPeers {
		for _, cidr := range p.AllowedIPs {
			if !allowedSeen[cidr] {
				allowedSeen[cidr] = true
				parsed.AllowedIPs = append(parsed.AllowedIPs, cidr)
			}
			pfx, err := netip.ParsePrefix(cidr)
			if err != nil || !pfx.Addr().Is4() {
				if cidr == "::/0" {
					parsed.HasDefaultRoute = true
				}
				continue
			}
			if IsDefaultGatewayHijackCIDR(cidr) {
				parsed.HasDefaultRoute = true
				continue
			}
			if pfx.Bits() >= 1 && pfx.Bits() <= 32 {
				addSplit(pfx.Masked().String())
			}
		}
	}
	for _, dnsIP := range parsed.DNSServers {
		ip := net.ParseIP(dnsIP).To4()
		if ip == nil {
			continue
		}
		covered := false
		for _, r := range parsed.SplitRoutes {
			if _, ipNet, err := net.ParseCIDR(r); err == nil && ipNet != nil && ipNet.Contains(ip) {
				covered = true
				break
			}
		}
		if !covered {
			addSplit(ip.String() + "/32")
		}
	}

	var out strings.Builder
	out.WriteString("[Interface]\n")
	out.WriteString("PrivateKey = " + privKeyB64 + "\n")
	out.WriteString("Address = " + strings.Join(addrStrings, ", ") + "\n")
	if len(parsed.DNSServers) > 0 || len(parsed.DNSDomains) > 0 {
		dnsParts := append([]string(nil), parsed.DNSServers...)
		dnsParts = append(dnsParts, parsed.DNSDomains...)
		out.WriteString("DNS = " + strings.Join(dnsParts, ", ") + "\n")
	}
	if parsed.MTU > 0 {
		out.WriteString(fmt.Sprintf("MTU = %d\n", parsed.MTU))
	}
	for _, p := range validPeers {
		out.WriteString("\n[Peer]\n")
		out.WriteString("PublicKey = " + p.PublicKeyBase64 + "\n")
		if p.PresharedKeyB64 != "" {
			out.WriteString("PresharedKey = " + p.PresharedKeyB64 + "\n")
		}
		out.WriteString(fmt.Sprintf("Endpoint = %s\n", net.JoinHostPort(p.EndpointHost, strconv.Itoa(p.EndpointPort))))
		out.WriteString("AllowedIPs = " + strings.Join(p.AllowedIPs, ", ") + "\n")
		if p.Keepalive > 0 {
			out.WriteString(fmt.Sprintf("PersistentKeepalive = %d\n", p.Keepalive))
		}
	}
	parsed.SanitizedContent = out.String()
	return parsed, nil
}

// discoverLocalWireGuardFiles scans user Downloads, Desktop, and standard WireGuard folders
// for valid WireGuard .conf files so users can import them in one click.
func discoverLocalWireGuardFiles(userHome string) []model.DiscoveredLocalOVPN {
	type scanSource struct {
		dir    string
		source string
		maxDep int
	}
	var sources []scanSource
	if userHome != "" {
		sources = append(sources,
			scanSource{dir: filepath.Join(userHome, "WireGuard"), source: "WireGuard", maxDep: 1},
			scanSource{dir: filepath.Join(userHome, "Downloads"), source: "下载目录", maxDep: 0},
			scanSource{dir: filepath.Join(userHome, "Desktop"), source: "桌面", maxDep: 0},
		)
	}
	sources = append(sources, scanSource{dir: "/etc/wireguard", source: "WireGuard", maxDep: 0})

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
			if !strings.EqualFold(filepath.Ext(e.Name()), ".conf") {
				continue
			}
			clean := filepath.Clean(full)
			if seenPath[clean] {
				continue
			}
			info, iErr := e.Info()
			if iErr != nil || info.Size() <= 32 || info.Size() > 256*1024 {
				continue
			}
			b, rErr := os.ReadFile(clean)
			if rErr != nil {
				continue
			}
			raw := string(b)
			if DetectIntranetConfigFormat(raw) != model.IntranetProtocolWireGuard {
				continue
			}
			parsed, pErr := ParseAndSanitizeWireGuard(raw)
			if pErr != nil {
				continue
			}
			seenPath[clean] = true
			dispName := strings.TrimSpace(strings.TrimSuffix(e.Name(), filepath.Ext(e.Name())))
			if dispName == "" {
				dispName = "WireGuard " + parsed.Server
			}
			out = append(out, model.DiscoveredLocalOVPN{
				Name:   dispName,
				Type:   model.IntranetProtocolWireGuard,
				Path:   clean,
				Source: source,
				Server: parsed.Server,
				Port:   parsed.Port,
				Proto:  "udp",
			})
			if len(out) >= 12 {
				return
			}
		}
	}

	for _, src := range sources {
		if len(out) >= 12 {
			break
		}
		walkDir(src.dir, src.source, src.maxDep)
	}
	return out
}

// wgLocalDNSBridge forwards UDP DNS queries received on 127.0.0.1:<port> through the userspace
// WireGuard netstack tunnel to the configured internal WireGuard DNS servers (with TCP :53 fallback).
type wgLocalDNSBridge struct {
	pc         net.PacketConn
	port       int
	tnet       *netstack.Net
	dnsServers []string
	stopCh     chan struct{}
	closeOnce  sync.Once
	wg         sync.WaitGroup
}

func startWGLocalDNSBridge(tnet *netstack.Net, dnsServers []string) (*wgLocalDNSBridge, error) {
	if tnet == nil || len(dnsServers) == 0 {
		return nil, nil
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	uAddr, _ := pc.LocalAddr().(*net.UDPAddr)
	if uAddr == nil || uAddr.Port <= 0 {
		_ = pc.Close()
		return nil, errors.New("无法分配本地专网 DNS 桥接端口")
	}
	b := &wgLocalDNSBridge{
		pc:         pc,
		port:       uAddr.Port,
		tnet:       tnet,
		dnsServers: append([]string(nil), dnsServers...),
		stopCh:     make(chan struct{}),
	}
	b.wg.Add(1)
	go b.serveLoop()
	return b, nil
}

func (b *wgLocalDNSBridge) Port() int {
	if b == nil {
		return 0
	}
	return b.port
}

func (b *wgLocalDNSBridge) Close() {
	if b == nil {
		return
	}
	b.closeOnce.Do(func() {
		close(b.stopCh)
		_ = b.pc.Close()
		b.wg.Wait()
	})
}

func (b *wgLocalDNSBridge) serveLoop() {
	defer b.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, clientAddr, err := b.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		query := append([]byte(nil), buf[:n]...)
		go b.handleQuery(clientAddr, query)
	}
}

func (b *wgLocalDNSBridge) handleQuery(clientAddr net.Addr, query []byte) {
	for _, ns := range b.dnsServers {
		target := net.JoinHostPort(ns, "53")
		if resp, ok := b.queryUDP(target, query); ok {
			// Check DNS truncated flag (TC bit: byte 2 bit 1 = 0x02); upgrade to TCP if truncated
			if len(resp) >= 4 && (resp[2]&0x02) != 0 {
				if tcpResp, okTCP := b.queryTCP(target, query); okTCP {
					_, _ = b.pc.WriteTo(tcpResp, clientAddr)
					return
				}
			}
			_, _ = b.pc.WriteTo(resp, clientAddr)
			return
		}
		if tcpResp, okTCP := b.queryTCP(target, query); okTCP {
			_, _ = b.pc.WriteTo(tcpResp, clientAddr)
			return
		}
	}
}

func (b *wgLocalDNSBridge) queryUDP(target string, query []byte) ([]byte, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 2200*time.Millisecond)
	defer cancel()
	c, err := b.tnet.DialContext(ctx, "udp", target)
	if err != nil {
		return nil, false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2200 * time.Millisecond))
	if _, err := c.Write(query); err != nil {
		return nil, false
	}
	resp := make([]byte, 4096)
	n, err := c.Read(resp)
	if err != nil || n < 12 {
		return nil, false
	}
	return resp[:n], true
}

func (b *wgLocalDNSBridge) queryTCP(target string, query []byte) ([]byte, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	c, err := b.tnet.DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := c.Write(frame); err != nil {
		return nil, false
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
		return nil, false
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 || respLen > 65535 {
		return nil, false
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(c, resp); err != nil {
		return nil, false
	}
	return resp, true
}

// wgSession manages an active pure-Go userspace WireGuard netstack device, local SOCKS5 proxy,
// local DNS bridge, and live UAPI byte/handshake telemetry polling.
type wgSession struct {
	dev       *device.Device
	tnet      *netstack.Net
	socksSrv  *localSOCKS5Server
	dnsBridge *wgLocalDNSBridge
	stopCh    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func resolveWireGuardEndpoint(host string, port int) (resolvedHostPort, ipv4Str string, err error) {
	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	if ip := net.ParseIP(cleanHost); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return net.JoinHostPort(ip4.String(), strconv.Itoa(port)), ip4.String(), nil
		}
		return net.JoinHostPort(ip.String(), strconv.Itoa(port)), "", nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, cleanHost)
	if err != nil || len(addrs) == 0 {
		if err != nil {
			return "", "", fmt.Errorf("解析 WireGuard 节点地址 %s 失败: %w", cleanHost, err)
		}
		return "", "", fmt.Errorf("解析 WireGuard 节点地址 %s 无结果", cleanHost)
	}
	for _, a := range addrs {
		if ip4 := a.IP.To4(); ip4 != nil {
			return net.JoinHostPort(ip4.String(), strconv.Itoa(port)), ip4.String(), nil
		}
	}
	ip := addrs[0].IP.String()
	return net.JoinHostPort(ip, strconv.Itoa(port)), "", nil
}

func startWireGuardSession(
	parsed ParsedWireGuard,
	onTelemetry func(txBytes, rxBytes int64, handshakeUnix int64),
) (*wgSession, []string, error) {
	var localAddrs []netip.Addr
	for _, pfx := range parsed.Addresses {
		localAddrs = append(localAddrs, pfx.Addr())
	}
	var dnsAddrs []netip.Addr
	for _, s := range parsed.DNSServers {
		if a, err := netip.ParseAddr(s); err == nil {
			dnsAddrs = append(dnsAddrs, a)
		}
	}
	mtu := parsed.MTU
	if mtu < 1280 || mtu > 1500 {
		mtu = 1420
	}

	var resolvedEndpoints []string
	var remoteIPv4s []string
	for _, peer := range parsed.Peers {
		epAddr, ip4, err := resolveWireGuardEndpoint(peer.EndpointHost, peer.EndpointPort)
		if err != nil {
			return nil, nil, err
		}
		resolvedEndpoints = append(resolvedEndpoints, epAddr)
		if ip4 != "" {
			remoteIPv4s = append(remoteIPv4s, ip4)
		}
	}

	tunDev, tnet, err := netstack.CreateNetTUN(localAddrs, dnsAddrs, mtu)
	if err != nil {
		return nil, nil, fmt.Errorf("初始化 WireGuard 用户态网络栈失败: %w", err)
	}

	logger := &device.Logger{
		Verbosef: func(string, ...any) {},
		Errorf:   func(string, ...any) {},
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), logger)

	var uapi strings.Builder
	uapi.WriteString("private_key=" + parsed.PrivateKeyHex + "\n")
	singlePeer := len(parsed.Peers) == 1
	for idx, peer := range parsed.Peers {
		uapi.WriteString("public_key=" + peer.PublicKeyHex + "\n")
		if peer.PresharedKeyHex != "" {
			uapi.WriteString("preshared_key=" + peer.PresharedKeyHex + "\n")
		}
		uapi.WriteString("endpoint=" + resolvedEndpoints[idx] + "\n")
		ka := peer.Keepalive
		if ka <= 0 {
			ka = 25
		}
		uapi.WriteString(fmt.Sprintf("persistent_keepalive_interval=%d\n", ka))
		uapi.WriteString("replace_allowed_ips=true\n")
		if singlePeer {
			// Single-peer client tunnel: permit any IPv4/IPv6 destination inside isolated netstack
			// so user-added ExtraCIDRs and internal DNS servers always pass cryptokey routing.
			uapi.WriteString("allowed_ip=0.0.0.0/0\n")
			uapi.WriteString("allowed_ip=::/0\n")
		} else {
			for _, cidr := range peer.AllowedIPs {
				uapi.WriteString("allowed_ip=" + cidr + "\n")
			}
		}
	}

	if err := dev.IpcSet(uapi.String()); err != nil {
		dev.Close()
		return nil, nil, fmt.Errorf("加载 WireGuard 隧道参数失败: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, nil, fmt.Errorf("启动 WireGuard 隧道失败: %w", err)
	}
	dev.SendKeepalivesToPeersWithCurrentKeypair()

	dialFn := func(ctx context.Context, network, address string) (net.Conn, error) {
		host, portStr, sErr := net.SplitHostPort(address)
		if sErr != nil {
			return nil, sErr
		}
		if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
			return tnet.DialContext(ctx, network, address)
		}
		// Resolve domain names via WireGuard internal DNS servers configured on netstack
		if len(dnsAddrs) > 0 {
			ips, lErr := tnet.LookupContextHost(ctx, host)
			if lErr != nil || len(ips) == 0 {
				if lErr != nil {
					return nil, lErr
				}
				return nil, fmt.Errorf("专网 DNS 未解析到域名 %s", host)
			}
			var lastErr error
			for _, candIP := range ips {
				c, dErr := tnet.DialContext(ctx, network, net.JoinHostPort(candIP, portStr))
				if dErr == nil {
					return c, nil
				}
				lastErr = dErr
			}
			return nil, lastErr
		}
		// Fallback to host system DNS if WireGuard profile has no internal DNS server, then dial IP over WireGuard
		addrs, rErr := net.DefaultResolver.LookupIPAddr(ctx, host)
		if rErr != nil || len(addrs) == 0 {
			if rErr != nil {
				return nil, rErr
			}
			return nil, fmt.Errorf("未解析到域名 %s", host)
		}
		var lastErr error
		for _, a := range addrs {
			if ip4 := a.IP.To4(); ip4 != nil {
				c, dErr := tnet.DialContext(ctx, network, net.JoinHostPort(ip4.String(), portStr))
				if dErr == nil {
					return c, nil
				}
				lastErr = dErr
			}
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return tnet.DialContext(ctx, network, net.JoinHostPort(addrs[0].IP.String(), portStr))
	}

	socksSrv, err := startLocalSOCKS5Server(dialFn)
	if err != nil {
		dev.Close()
		return nil, nil, err
	}

	dnsBridge, _ := startWGLocalDNSBridge(tnet, parsed.DNSServers)

	sess := &wgSession{
		dev:       dev,
		tnet:      tnet,
		socksSrv:  socksSrv,
		dnsBridge: dnsBridge,
		stopCh:    make(chan struct{}),
	}
	sess.wg.Add(1)
	go sess.telemetryLoop(onTelemetry)
	return sess, remoteIPv4s, nil
}

func (s *wgSession) SOCKSPort() int {
	if s == nil || s.socksSrv == nil {
		return 0
	}
	return s.socksSrv.Port()
}

func (s *wgSession) DNSPort() int {
	if s == nil || s.dnsBridge == nil {
		return 0
	}
	return s.dnsBridge.Port()
}

func (s *wgSession) TriggerKeepalive() {
	if s == nil || s.dev == nil {
		return
	}
	_ = s.dev.BindUpdate()
	s.dev.SendKeepalivesToPeersWithCurrentKeypair()
}

func (s *wgSession) Close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		close(s.stopCh)
		if s.dnsBridge != nil {
			s.dnsBridge.Close()
		}
		if s.socksSrv != nil {
			s.socksSrv.Close()
		}
		if s.dev != nil {
			s.dev.Close()
		}
		s.wg.Wait()
	})
}

func parseWGUAPITelemetry(ipc string) (txBytes, rxBytes, latestHandshake int64) {
	sc := bufio.NewScanner(strings.NewReader(ipc))
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok {
			continue
		}
		switch k {
		case "tx_bytes":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
				txBytes += n
			}
		case "rx_bytes":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
				rxBytes += n
			}
		case "last_handshake_time_sec":
			if sec, err := strconv.ParseInt(v, 10, 64); err == nil && sec > latestHandshake {
				latestHandshake = sec
			}
		}
	}
	return txBytes, rxBytes, latestHandshake
}

func (s *wgSession) telemetryLoop(onTelemetry func(txBytes, rxBytes int64, handshakeUnix int64)) {
	defer s.wg.Done()
	sample := func() {
		if onTelemetry == nil || s.dev == nil {
			return
		}
		ipc, err := s.dev.IpcGet()
		if err != nil {
			return
		}
		tx, rx, hs := parseWGUAPITelemetry(ipc)
		if s.socksSrv != nil {
			sUp, sDown := s.socksSrv.Bytes()
			if sUp > tx {
				tx = sUp
			}
			if sDown > rx {
				rx = sDown
			}
		}
		onTelemetry(tx, rx, hs)
	}

	// Quick initial polls so fast LAN/local handshakes reflect within ~100ms
	for _, d := range []time.Duration{80 * time.Millisecond, 250 * time.Millisecond} {
		select {
		case <-s.stopCh:
			return
		case <-time.After(d):
			sample()
		}
	}

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			sample()
		}
	}
}
