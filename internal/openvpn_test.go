package internal_test

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xy-home-ip/internal/daemon"
	"xy-home-ip/internal/intercept"
	"xy-home-ip/internal/model"
	"xy-home-ip/internal/netenv"
	"xy-home-ip/internal/openvpn"
	"xy-home-ip/internal/procmap"
	"xy-home-ip/internal/singbox"
)

const syntheticInlineOVPN = `# PROFILE_NAME=研发专网测试
client
dev tun
proto udp
remote 198.51.100.200 1194
resolv-retry infinite
nobind
persist-key
persist-tun
auth SHA512
script-security 2
up "/tmp/should-never-run.sh"
plugin /tmp/evil.so
log /tmp/evil.log
<ca>
-----BEGIN CERTIFICATE-----
MIIBszCCAVmgAwIBAgIU SyntheticTestCAOnlyNotReal0001
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
MIIBszCCAVmgAwIBAgIU SyntheticTestClientCert000001
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgSyntheticKey0000
-----END PRIVATE KEY-----
</key>
<tls-crypt>
-----BEGIN OpenVPN Static key V1-----
00112233445566778899aabbccddeeff
-----END OpenVPN Static key V1-----
</tls-crypt>
`

func TestParseAndSanitizeOVPN_SecurityAndInlining(t *testing.T) {
	parsed, err := openvpn.ParseAndSanitizeOVPN(syntheticInlineOVPN, "")
	if err != nil {
		t.Fatalf("ParseAndSanitizeOVPN failed: %v", err)
	}
	if parsed.Server != "198.51.100.200" || parsed.Port != 1194 || parsed.Proto != "udp" {
		t.Fatalf("unexpected server/port/proto: %+v", parsed)
	}
	if parsed.NeedsUserPass || parsed.NeedsKeyPass {
		t.Fatalf("unencrypted mTLS profile should not require user/pass or keypass: %+v", parsed)
	}
	for _, forbidden := range []string{"script-security", "should-never-run", "evil.so", "evil.log", "\ndev tun"} {
		if strings.Contains(parsed.SanitizedContent, forbidden) {
			t.Fatalf("sanitized content still contains forbidden directive %q:\n%s", forbidden, parsed.SanitizedContent)
		}
	}

	// Reject dev tap
	if _, tapErr := openvpn.ParseAndSanitizeOVPN("client\ndev tap\nremote 198.51.100.10 1194\n<ca>\nCERT\n</ca>\n", ""); tapErr == nil {
		t.Fatalf("expected dev tap to be rejected")
	}

	// Reject directory traversal for external certificate reference
	dir := t.TempDir()
	outsideFile := filepath.Join(filepath.Dir(dir), "xyhomeip-outside-test.crt")
	_ = os.WriteFile(outsideFile, []byte("OUTSIDE"), 0o600)
	defer os.Remove(outsideFile)

	traversalOVPN := "client\ndev tun\nremote 198.51.100.10 1194\nca ../xyhomeip-outside-test.crt\n"
	if _, trErr := openvpn.ParseAndSanitizeOVPN(traversalOVPN, dir); trErr == nil {
		t.Fatalf("expected directory traversal external file reference to be rejected")
	}

	// Inline same-directory external certs + detect encrypted key & auth-user-pass
	_ = os.WriteFile(filepath.Join(dir, "ca.crt"), []byte("-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "client.key"), []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----\nENC\n-----END ENCRYPTED PRIVATE KEY-----"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "ta.key"), []byte("-----BEGIN OpenVPN Static key V1-----\nTA\n-----END OpenVPN Static key V1-----"), 0o600)
	extOVPN := "client\ndev tun\nproto tcp-client\nremote vpn.example.test 8443\nauth-user-pass secret.txt\nca ca.crt\nkey client.key\ntls-auth ta.key 1\n"
	pExt, extErr := openvpn.ParseAndSanitizeOVPN(extOVPN, dir)
	if extErr != nil {
		t.Fatalf("external cert inline failed: %v", extErr)
	}
	if !pExt.NeedsUserPass || !pExt.NeedsKeyPass || pExt.Proto != "tcp" || pExt.Port != 8443 {
		t.Fatalf("unexpected parsed external metadata: %+v", pExt)
	}
	if !strings.Contains(pExt.SanitizedContent, "<ca>") ||
		!strings.Contains(pExt.SanitizedContent, "<key>") ||
		!strings.Contains(pExt.SanitizedContent, "key-direction 1") ||
		strings.Contains(pExt.SanitizedContent, "secret.txt") {
		t.Fatalf("unexpected sanitized external content:\n%s", pExt.SanitizedContent)
	}
}

func TestParsePushReplyOptions_SplitTunnelAndPublicWhitelists(t *testing.T) {
	rawLog := "PUSH: Received control message: 'PUSH_REPLY,route-gateway 10.8.0.1,topology subnet,ping 10,ping-restart 120,route 10.0.0.0 255.240.0.0,route 172.31.0.0 255.255.0.0,route 198.51.100.77 255.255.255.255 10.8.0.1,route 203.0.113.5 255.255.255.255 net_gateway,dhcp-option DNS 100.96.0.2,dhcp-option DNS 100.96.0.3,dhcp-option DOMAIN intranet.example.test,ifconfig 10.8.0.26 255.255.255.0,peer-id 0,cipher AES-256-GCM'"
	pushed := openvpn.ParsePushReplyOptions(rawLog)

	if pushed.VirtualIP != "10.8.0.26" || pushed.GatewayIP != "10.8.0.1" || pushed.SubnetCIDR != "10.8.0.0/24" {
		t.Fatalf("unexpected tunnel addressing: %+v", pushed)
	}
	if pushed.HasRedirectGateway {
		t.Fatalf("expected HasRedirectGateway=false for split-tunnel push")
	}
	routeSet := map[string]bool{}
	for _, r := range pushed.Routes {
		routeSet[r] = true
	}
	for _, want := range []string{"10.8.0.0/24", "10.0.0.0/12", "172.31.0.0/16", "198.51.100.77/32", "100.96.0.2/32", "100.96.0.3/32"} {
		if !routeSet[want] {
			t.Fatalf("missing expected pushed route %s in %v", want, pushed.Routes)
		}
	}
	if routeSet["203.0.113.5/32"] {
		t.Fatalf("net_gateway bypass route 203.0.113.5/32 should not be in VPN tunnel routes: %v", pushed.Routes)
	}
	if len(pushed.DNSServers) != 2 || pushed.DNSServers[0] != "100.96.0.2" || len(pushed.DNSDomains) != 1 || pushed.DNSDomains[0] != "intranet.example.test" {
		t.Fatalf("unexpected DNS options: %+v", pushed)
	}

	fullLog := "PUSH_REPLY,redirect-gateway def1 bypass-dhcp,ifconfig 10.9.0.2 255.255.255.0,topology subnet"
	if full := openvpn.ParsePushReplyOptions(fullLog); !full.HasRedirectGateway {
		t.Fatalf("expected HasRedirectGateway=true when redirect-gateway def1 is pushed")
	}
}

func TestSingBoxGenerator_OpenVPNPriorityZeroAndWinTunSafety(t *testing.T) {
	// Ensure CleanupStaleXyHomeIPWinTunAdapters never classifies XyCorpVPN as a sing-tun XyHomeIP adapter
	if singbox.IsXyHomeIPWinTunDevice(`SWD\WINTUN\{5879436F-7270-5650-4E00-202607180001}`, "Wintun", "XyCorpVPN", "Wintun Userspace Tunnel") {
		t.Fatalf("XyCorpVPN must NEVER be classified as a disposable sing-tun XyHomeIP adapter")
	}
	if !procmap.IsInternalEngineProcess("/Applications/XyHomeIP.app/Contents/MacOS/xyhomeip-openvpn") ||
		!procmap.IsInternalEngineProcess(`C:\Program Files\XyHomeIP\xyhomeip-openvpn.exe`) {
		t.Fatalf("xyhomeip-openvpn must be recognized as an internal engine process")
	}

	cfg := model.DefaultConfig()
	cfg.Enabled = true
	cfg.TunEnabled = true
	cfg.ResidentialMode = model.ResidentialModeGlobal
	cfg.GlobalResidentialProxyID = "res-us"
	cfg.Proxies = []model.ResidentialProxy{
		{ID: "res-us", Name: "美国住宅", Protocol: "socks5", Server: "198.51.100.50", Port: 1080, LocalPort: 22901},
	}
	cfg.Clash.Enabled = true
	cfg.Clash.Mode = "rule"
	cfg.Clash.Nodes = []model.ClashNode{
		{ID: "cnode-1", Name: "香港专线", Protocol: "ss", Server: "198.51.100.60", Port: 8388, Outbound: map[string]any{"type": "shadowsocks", "server": "198.51.100.60", "server_port": 8388, "method": "aes-128-gcm", "password": "test"}},
	}

	env := netenv.EnvironmentSnapshot{
		PhysicalInterface: "en0",
		LocalSubnets:      []string{"127.0.0.0/8", "192.168.1.0/24", "198.51.100.200/32"},
		VPNTunnels: []netenv.VPNTunnelInfo{
			{
				Interface:  "utun7",
				OwnerName:  "内网专网 研发网",
				Routes:     []string{"10.8.0.0/24", "10.0.0.0/12", "203.0.113.88/32"},
				DNSServers: []string{"100.96.0.2"},
				DNSDomains: []string{"corp.example.test"},
			},
		},
	}

	sbGlobal, err := singbox.BuildConfig(cfg, env, true, 0)
	if err != nil {
		t.Fatalf("BuildConfig (Global Residential + OpenVPN) failed: %v", err)
	}
	rawGlobal, _ := json.Marshal(sbGlobal)
	jsonGlobal := string(rawGlobal)

	for _, must := range []string{
		`"tag":"direct-vpn-utun7"`,
		`"bind_interface":"utun7"`,
		`"tag":"dns-vpn-utun7"`,
		`"server":"100.96.0.2"`,
		`"xyhomeip-openvpn"`,
		`"203.0.113.88/32"`,
	} {
		if !strings.Contains(jsonGlobal, must) {
			t.Fatalf("generated config missing %s:\n%s", must, jsonGlobal)
		}
	}

	// Verify DNS rule index 0 protects xyhomeip-openvpn from FakeIP (198.18.0.0/15)
	dnsObj := sbGlobal["dns"].(map[string]any)
	dnsRules := dnsObj["rules"].([]map[string]any)
	firstDNSJSON, _ := json.Marshal(dnsRules[0])
	if !strings.Contains(string(firstDNSJSON), "xyhomeip-openvpn") || !strings.Contains(string(firstDNSJSON), "dns-direct") {
		t.Fatalf("dnsRules[0] must route xyhomeip-openvpn to dns-direct ahead of FakeIP, got: %s", string(firstDNSJSON))
	}

	// Verify Clash rule mode resolves CN domains before direct-nic when public /32 VPN whitelist routes exist
	cfg.Enabled = false
	sbRule, err := singbox.BuildConfig(cfg, env, true, 0)
	if err != nil {
		t.Fatalf("BuildConfig (Clash rule + OpenVPN public /32) failed: %v", err)
	}
	rawRule, _ := json.Marshal(sbRule["route"])
	routeStr := string(rawRule)
	resIdx := strings.Index(routeStr, `"action":"resolve"`)
	pubVpnIdx := strings.LastIndex(routeStr, `"203.0.113.88/32"`)
	if resIdx < 0 || pubVpnIdx < resIdx {
		t.Fatalf("expected post-resolve check for public /32 VPN route 203.0.113.88/32 in Clash rule mode")
	}
}

func TestDispatcher_OpenVPNPriorityZeroOverGlobalResidential(t *testing.T) {
	// Target HTTP server standing in for both corporate intranet and whitelisted cloud endpoint
	intranetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Origin", "vpn-direct")
		_, _ = io.WriteString(w, "VPN_OK:"+r.Host)
	}))
	defer intranetSrv.Close()
	uIntra, _ := url.Parse(intranetSrv.URL)
	_, intraPort, _ := net.SplitHostPort(uIntra.Host)

	// Mock residential HTTP proxy standing in for Global Residential exit
	resProxyLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer resProxyLn.Close()
	resProxyPort := resProxyLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, aErr := resProxyLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, rErr := http.ReadRequest(br)
				if rErr != nil {
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nGLOBAL_RES")
				_ = req
			}(c)
		}
	}()

	disp := intercept.NewDispatcher()
	dispPort := singbox.PickFreeLoopbackPort(0, map[int]bool{})
	if err := disp.Start(dispPort); err != nil {
		t.Fatalf("Dispatcher.Start failed: %v", err)
	}
	defer disp.Stop()

	disp.SetVPNDNSResolverForTest(func(host string) []net.IP {
		switch host {
		case "whitelist.vendor.cn":
			return []net.IP{net.IPv4(203, 0, 113, 88)}
		default:
			return []net.IP{net.IPv4(93, 184, 216, 34)}
		}
	})
	disp.SetVPNTunnels([]netenv.VPNTunnelInfo{
		{
			Interface:  "utun8",
			OwnerName:  "内网专网 研发网",
			Routes:     []string{"10.8.0.0/24", "203.0.113.88/32"},
			DNSDomains: []string{"corp.example.test"},
		},
	})
	disp.SetGlobalResidential(true, "res-1", "", model.SeriesFailModeStrict)
	disp.UpdateRouting(nil, nil, []model.ResidentialProxy{
		{ID: "res-1", Name: "美国全局家宽", LocalPort: resProxyPort},
	}, 0, 0, false)

	// Custom transport that sends proxy requests to Dispatcher, while rewriting test domains in target URL to 127.0.0.1:<intraPort>
	// Wait: for HTTP proxy requests, Dispatcher dials req.URL.Host! So let's test:
	// 1) Split-DNS domain match (git.corp.example.test -> Dispatcher attempts direct dial, proving it did NOT send to resProxyLn which always returns "GLOBAL_RES"!)
	// 2) Public /32 domain match (whitelist.vendor.cn -> Dispatcher attempts direct dial, NOT "GLOBAL_RES"!)
	// 3) Normal external domain (public.example.org -> Dispatcher sends to Global Residential resProxyLn -> returns "GLOBAL_RES"!)
	// 4) Direct IP in VPN route (127.0.0.1 is loopback, so add 127.0.0.1/32 to VPN routes to verify full end-to-end 200 VPN_OK response!)
	disp.SetVPNTunnels([]netenv.VPNTunnelInfo{
		{
			Interface:  "utun8",
			OwnerName:  "内网专网 研发网",
			Routes:     []string{"10.8.0.0/24", "203.0.113.88/32", "127.0.0.1/32"},
			DNSDomains: []string{"corp.example.test"},
		},
	})

	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", dispPort))
	cl := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		Timeout:   3 * time.Second,
	}

	// Case 1: Public domain NOT in VPN rules -> MUST hit Global Residential proxy ("GLOBAL_RES")
	respPub, err := cl.Get("http://public.example.org:" + intraPort + "/check")
	if err != nil {
		t.Fatalf("public domain via Global Residential failed: %v", err)
	}
	bodyPub, _ := io.ReadAll(respPub.Body)
	_ = respPub.Body.Close()
	if string(bodyPub) != "GLOBAL_RES" {
		t.Fatalf("expected GLOBAL_RES for non-VPN domain, got %q", string(bodyPub))
	}

	// Case 2: VPN route IP (127.0.0.1/32) -> MUST bypass Global Residential and hit intranetSrv ("VPN_OK:...")
	respVPNIP, err := cl.Get("http://127.0.0.1:" + intraPort + "/intra")
	if err != nil {
		t.Fatalf("VPN route IP request failed: %v", err)
	}
	bodyVPNIP, _ := io.ReadAll(respVPNIP.Body)
	_ = respVPNIP.Body.Close()
	if !strings.HasPrefix(string(bodyVPNIP), "VPN_OK:") {
		t.Fatalf("expected VPN_OK for VPN route IP, got %q", string(bodyVPNIP))
	}

	// Case 3: Split-DNS domain (git.corp.example.test:1) -> MUST NOT return GLOBAL_RES (proves Priority-0 VPN branch intercepted it!)
	respDom, err := cl.Get("http://git.corp.example.test:1/")
	if err == nil {
		bDom, _ := io.ReadAll(respDom.Body)
		_ = respDom.Body.Close()
		if string(bDom) == "GLOBAL_RES" {
			t.Fatalf("Split-DNS domain git.corp.example.test leaked into Global Residential proxy!")
		}
	}

	// Case 4: Domain resolving to server-pushed /32 public whitelist IP (whitelist.vendor.cn:1 -> 203.0.113.88) -> MUST NOT return GLOBAL_RES!
	respWL, err := cl.Get("http://whitelist.vendor.cn:1/")
	if err == nil {
		bWL, _ := io.ReadAll(respWL.Body)
		_ = respWL.Body.Close()
		if string(bWL) == "GLOBAL_RES" {
			t.Fatalf("Public /32 whitelisted domain whitelist.vendor.cn leaked into Global Residential proxy!")
		}
	}

	stats := disp.Stats()
	foundOvpnHit := false
	for _, ev := range stats.GeneralEvents {
		if ev.SeriesName == "内网专网" && strings.Contains(ev.ProxyName, "内网专网") {
			foundOvpnHit = true
			break
		}
	}
	if !foundOvpnHit {
		t.Fatalf("expected Dispatcher stats to record 内网专网 hit, got: %+v", stats.GeneralEvents)
	}
}

func TestOpenVPNManagerAndAPIEndToEnd_MockManagementSocket(t *testing.T) {
	t.Setenv("XYHOMEIP_NO_SYSPROXY", "1")
	tmpDir := t.TempDir()

	// Create a mock xyhomeip-openvpn Python script that speaks the real OpenVPN Management TCP protocol
	mockBin := filepath.Join(tmpDir, "mock-openvpn.py")
	mockScript := `#!/usr/bin/env python3
import re, socket, sys, threading, time

cfg_path = sys.argv[sys.argv.index("--config") + 1]
with open(cfg_path, "r", encoding="utf-8") as f:
    cfg = f.read()

m = re.search(r'^management\s+127\.0\.0\.1\s+(\d+)\s+"([^"]+)"', cfg, re.M)
if not m:
    sys.exit(2)
port = int(m.group(1))
pw_file = m.group(2)
with open(pw_file, "r", encoding="utf-8") as pf:
    secret = pf.read().strip()

stop_ev = threading.Event()
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(2)
srv.settimeout(0.5)

def handle_client(conn):
    conn.sendall(b"ENTER PASSWORD:")
    buf = b""
    authed = False
    while not stop_ev.is_set():
        try:
            chunk = conn.recv(1024)
        except Exception:
            break
        if not chunk:
            break
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            cmd = line.decode("utf-8", "replace").strip()
            if not authed:
                if cmd != secret:
                    conn.sendall(b"ERROR: bad password\r\n")
                    conn.close()
                    return
                authed = True
                conn.sendall(b"SUCCESS: password is correct\r\n")
                conn.sendall(b">INFO:OpenVPN Management Interface Version 5 -- type 'help' for more info\r\n")
                continue
            if cmd.startswith("log on"):
                conn.sendall(b"SUCCESS: real-time log notification set to ON\r\n")
                conn.sendall(b">LOG:1700000001,I,Opened utun device utun8\r\n")
                push = (
                    ">LOG:1700000001,I,PUSH: Received control message: "
                    "'PUSH_REPLY,route-gateway 10.8.0.1,topology subnet,"
                    "route 10.0.0.0 255.240.0.0,route 198.51.100.99 255.255.255.255 10.8.0.1,"
                    "redirect-gateway def1,dhcp-option DNS 100.96.0.2,"
                    "dhcp-option DOMAIN corp.example.test,ifconfig 10.8.0.42 255.255.255.0'\r\n"
                )
                conn.sendall(push.encode("utf-8"))
            elif cmd.startswith("state on"):
                conn.sendall(b"SUCCESS: real-time state notification set to ON\r\n")
                conn.sendall(b">STATE:1700000002,CONNECTED,SUCCESS,10.8.0.42,198.51.100.200,1194\r\n")
            elif cmd.startswith("bytecount"):
                conn.sendall(b"SUCCESS: bytecount interval changed\r\n")
                conn.sendall(b">BYTECOUNT:8192,4096\r\n")
            elif "SIGTERM" in cmd:
                conn.sendall(b"SUCCESS: signal SIGTERM thrown\r\n")
                stop_ev.set()
                return

deadline = time.time() + 15
while not stop_ev.is_set() and time.time() < deadline:
    try:
        c, _ = srv.accept()
        t = threading.Thread(target=handle_client, args=(c,), daemon=True)
        t.start()
    except socket.timeout:
        continue
srv.close()
`
	if err := os.WriteFile(mockBin, []byte(mockScript), 0o755); err != nil {
		t.Fatal(err)
	}

	store, err := model.NewStore(filepath.Join(tmpDir, "cfg"))
	if err != nil {
		t.Fatal(err)
	}
	dispPort := singbox.PickFreeLoopbackPort(0, map[int]bool{})
	_, _ = store.Update(func(c *model.AppConfig) error {
		c.DispatcherPort = dispPort
		c.Clash.SetSystemProxy = false
		c.Enabled = true
		c.ResidentialMode = model.ResidentialModeGlobal
		c.GlobalResidentialProxyID = "res-1"
		c.Proxies = []model.ResidentialProxy{
			{ID: "res-1", Name: "美国家宽", Protocol: "socks5", Server: "198.51.100.11", Port: 1080, LocalPort: singbox.PickFreeLoopbackPort(0, map[int]bool{dispPort: true})},
		}
		return nil
	})

	srv := daemon.NewServer(store, "/nonexistent-kernel-for-ovpn-test", tmpDir)
	srv.SetDisableSystemProxy(true)
	srv.OpenVPNManager().SetAllowUnprivilegedForTest(true)
	srv.OpenVPNManager().SetCustomBinaryForTest(mockBin)
	defer srv.Shutdown()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	noProxyClient := &http.Client{
		Transport: &http.Transport{Proxy: nil},
		Timeout:   5 * time.Second,
	}
	doAPI := func(method, path string, body any) (int, map[string]any) {
		t.Helper()
		var rdr io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, ts.URL+path, rdr)
		req.Header.Set("X-XyHomeIP-Token", store.Token())
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := noProxyClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}

	// 1. Import & connect .ovpn profile via POST /api/openvpn
	code, importRes := doAPI(http.MethodPost, "/api/openvpn", map[string]any{
		"raw_ovpn":      syntheticInlineOVPN,
		"enabled":       true,
		"extra_domains": []string{"extra.internal.test"},
		"extra_cidrs":   []string{"10.99.0.0/16"},
	})
	if code != http.StatusOK {
		t.Fatalf("POST /api/openvpn failed (%d): %v", code, importRes)
	}
	profID, _ := importRes["profile_id"].(string)
	if !strings.HasPrefix(profID, "ovpn-") {
		t.Fatalf("unexpected profile_id: %q", profID)
	}

	// 2. Poll GET /api/status until mock OpenVPN reports CONNECTED
	var ovpnStatus map[string]any
	var fullStatus map[string]any
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, fullStatus = doAPI(http.MethodGet, "/api/status", nil)
		ovpnStatus, _ = fullStatus["openvpn_status"].(map[string]any)
		if ovpnStatus != nil && ovpnStatus["state"] == "connected" && ovpnStatus["down_bytes"] == float64(8192) {
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	if ovpnStatus == nil || ovpnStatus["state"] != "connected" {
		t.Fatalf("OpenVPN failed to reach connected state, got: %+v", ovpnStatus)
	}
	if ovpnStatus["virtual_ip"] != "10.8.0.42" || ovpnStatus["interface"] != "utun8" || ovpnStatus["ignored_redirect_gateway"] != true {
		t.Fatalf("unexpected OpenVPN runtime telemetry: %+v", ovpnStatus)
	}

	// 3. Verify private key & certs never leak in /api/status or config.json
	rawStatusJSON, _ := json.Marshal(fullStatus)
	if strings.Contains(string(rawStatusJSON), "BEGIN PRIVATE KEY") || strings.Contains(string(rawStatusJSON), "SyntheticKey0000") {
		t.Fatalf("SECURITY FAILURE: private key leaked into /api/status response!")
	}
	cfgBytes, _ := os.ReadFile(filepath.Join(tmpDir, "cfg", "config.json"))
	if strings.Contains(string(cfgBytes), "BEGIN PRIVATE KEY") || strings.Contains(string(cfgBytes), "SyntheticKey0000") {
		t.Fatalf("SECURITY FAILURE: private key stored in config.json instead of isolated 0600 openvpn/<id>.ovpn!")
	}

	// 4. Verify /api/simulate routes Split-DNS domains, extra domains, pushed subnets, extra subnets, and /32 public whitelists
	// to Category=="vpn" at Priority 0 even while Global Residential Mode is enabled!
	for _, target := range []string{"git.corp.example.test", "wiki.extra.internal.test", "10.0.12.5", "10.99.1.8", "198.51.100.99"} {
		sCode, simRes := doAPI(http.MethodPost, "/api/simulate", map[string]any{"target": target})
		if sCode != http.StatusOK || simRes["category"] != "vpn" {
			t.Fatalf("expected /api/simulate for %q to match Priority-0 vpn, got (%d): %+v", target, sCode, simRes)
		}
	}
	// Whereas a normal external site still hits Global Residential Mode!
	_, pubSim := doAPI(http.MethodPost, "/api/simulate", map[string]any{"target": "openai.com"})
	if pubSim["category"] != "residential" {
		t.Fatalf("expected openai.com to match Global Residential Mode, got: %+v", pubSim)
	}

	// 5. Delete profile and verify process stops & 0600 payload file is wiped
	dCode, _ := doAPI(http.MethodDelete, "/api/openvpn?id="+profID, nil)
	if dCode != http.StatusOK {
		t.Fatalf("DELETE /api/openvpn failed (%d)", dCode)
	}
	if p, pErr := store.OpenVPNProfilePath(profID); pErr == nil {
		if _, stErr := os.Stat(p); !os.IsNotExist(stErr) {
			t.Fatalf("expected stored .ovpn payload file %s to be deleted", p)
		}
	}
}

func generateSelfSignedTestOVPN(t *testing.T, host string, port int, extraDirectives string, corruptCert bool) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1001),
		Subject:               pkix.Name{CommonName: "xyhomeip-ovpn-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	clientCertPEM := certPEM
	if corruptCert {
		clientCertPEM = "-----BEGIN CERTIFICATE-----\nNOT_VALID_BASE64_CERT_PAYLOAD\n-----END CERTIFICATE-----\n"
	}
	return fmt.Sprintf(`client
dev tun
proto udp
remote %s %d
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
auth SHA512
%s
<ca>
%s</ca>
<cert>
%s</cert>
<key>
%s</key>
`, host, port, extraDirectives, certPEM, clientCertPEM, keyPEM)
}

func TestBuildRuntimeCipherDirectives_OpenSSL3AndLegacyCompatibility(t *testing.T) {
	openSSL3DefaultSet := map[string]bool{
		"AES-256-GCM":       true,
		"AES-128-GCM":       true,
		"CHACHA20-POLY1305": true,
		"AES-256-CBC":       true,
		"AES-192-CBC":       true,
		"AES-128-CBC":       true,
	}

	// 1. Standard modern .ovpn without --cipher or --data-ciphers must never inject mandatory BF-CBC
	pModern, err := openvpn.ParseAndSanitizeOVPN(syntheticInlineOVPN, "")
	if err != nil {
		t.Fatal(err)
	}
	dirsModern := openvpn.BuildRuntimeCipherDirectivesWithEnv(pModern, openSSL3DefaultSet, false)
	joinedModern := strings.Join(dirsModern, "\n")
	if strings.Contains(joinedModern, "BF-CBC") {
		t.Fatalf("modern profile without BF-CBC must not inject BF-CBC into data-ciphers, got:\n%s", joinedModern)
	}
	if !strings.Contains(joinedModern, "data-ciphers AES-256-GCM:AES-128-GCM:?CHACHA20-POLY1305:AES-256-CBC:AES-192-CBC:AES-128-CBC") {
		t.Fatalf("unexpected modern data-ciphers output:\n%s", joinedModern)
	}

	// 2. Legacy .ovpn with `cipher BF-CBC` on static OpenSSL 3 without legacy module (macOS):
	// BF-CBC must be marked optional (?BF-CBC) and data-ciphers-fallback BF-CBC must NOT be emitted.
	pLegacyBF, err := openvpn.ParseAndSanitizeOVPN(syntheticInlineOVPN+"\ncipher BF-CBC\n", "")
	if err != nil {
		t.Fatal(err)
	}
	dirsMacBF := openvpn.BuildRuntimeCipherDirectivesWithEnv(pLegacyBF, openSSL3DefaultSet, false)
	joinedMacBF := strings.Join(dirsMacBF, "\n")
	if !strings.Contains(joinedMacBF, ":?BF-CBC") || strings.Contains(joinedMacBF, "data-ciphers-fallback BF-CBC") {
		t.Fatalf("macOS static OpenSSL 3 must mark ?BF-CBC optional and omit unsupported fallback, got:\n%s", joinedMacBF)
	}

	// 3. Same legacy .ovpn with `cipher BF-CBC` on Windows where legacy.dll is bundled:
	// must load `providers legacy default` and allow `data-ciphers-fallback BF-CBC`.
	dirsWinBF := openvpn.BuildRuntimeCipherDirectivesWithEnv(pLegacyBF, openSSL3DefaultSet, true)
	joinedWinBF := strings.Join(dirsWinBF, "\n")
	if !strings.Contains(joinedWinBF, "providers legacy default") ||
		!strings.Contains(joinedWinBF, ":BF-CBC") ||
		!strings.Contains(joinedWinBF, "data-ciphers-fallback BF-CBC") {
		t.Fatalf("Windows with legacy.dll should enable providers legacy default + BF-CBC fallback, got:\n%s", joinedWinBF)
	}

	// 4. Transitional OpenVPN 2.5 .ovpn explicitly listing `data-ciphers AES-256-GCM:AES-128-GCM:BF-CBC`
	pExplicitDC, err := openvpn.ParseAndSanitizeOVPN(syntheticInlineOVPN+"\ndata-ciphers AES-256-GCM:AES-128-GCM:BF-CBC\n", "")
	if err != nil {
		t.Fatal(err)
	}
	dirsExplicitMac := openvpn.BuildRuntimeCipherDirectivesWithEnv(pExplicitDC, openSSL3DefaultSet, false)
	if strings.Join(dirsExplicitMac, "\n") != "data-ciphers AES-256-GCM:AES-128-GCM:?BF-CBC" {
		t.Fatalf("expected unsupported BF-CBC in explicit data-ciphers to become optional ?BF-CBC, got: %v", dirsExplicitMac)
	}
}

func TestSanitizeDynamicUIErrorText_NoParenAndNoInterpunct(t *testing.T) {
	rawLog := "2027-01-02 02:35:23 Opening utun10 failed (connect(AF_SYS_CONTROL)): Operation not permitted (errno=1) · retry（测试）"
	clean := openvpn.SanitizeDynamicUIErrorText(rawLog)
	if strings.ContainsAny(clean, "()（）\u00b7") {
		t.Fatalf("sanitized UI error text still contains forbidden paren or interpunct characters: %q", clean)
	}
	st, msg := openvpn.ExtractFatalOpenVPNError("2027-01-02 02:35:10 Unsupported cipher in --data-ciphers: BF-CBC\nOptions error: --data-ciphers list contains unsupported ciphers or is too long.\nExiting due to fatal error\n")
	if st != openvpn.StateError || !strings.Contains(msg, "BF-CBC") || strings.ContainsAny(msg, "()（）\u00b7") {
		t.Fatalf("unexpected extracted cipher error: state=%q msg=%q", st, msg)
	}
}

func TestOpenVPNManager_RealBundledBinaryAcceptsRuntimeConfigAndCapturesErrors(t *testing.T) {
	realBin := openvpn.FindBinary("")
	if realBin == "" {
		t.Skip("bundled xyhomeip-openvpn binary not present in test environment")
	}

	ciphers := openvpn.ProbeSupportedCiphers(realBin)
	if !ciphers["AES-256-GCM"] || !ciphers["AES-256-CBC"] {
		t.Fatalf("expected ProbeSupportedCiphers(%s) to report AES-256-GCM and AES-256-CBC, got %d ciphers", realBin, len(ciphers))
	}

	// Dummy UDP sink on loopback so xyhomeip-openvpn stays in CONNECTING handshake without touching external network
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	udpPort := udpConn.LocalAddr().(*net.UDPAddr).Port

	tmpDir := t.TempDir()
	store, err := model.NewStore(filepath.Join(tmpDir, "cfg"))
	if err != nil {
		t.Fatal(err)
	}
	mgr := openvpn.NewManager(store, realBin, false, nil)
	mgr.SetAllowUnprivilegedForTest(true)
	defer mgr.Stop()

	// Part A: Valid modern profile (no data-ciphers, no cipher, matching user's OpenVPN Connect profile)
	validOVPN := generateSelfSignedTestOVPN(t, "127.0.0.1", udpPort, "", false)
	parsedValid, err := openvpn.ParseAndSanitizeOVPN(validOVPN, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveOpenVPNPayload("ovpn-real-ok", parsedValid.SanitizedContent); err != nil {
		t.Fatal(err)
	}
	cfgValid, err := store.Update(func(c *model.AppConfig) error {
		c.OpenVPN = model.OpenVPNConfig{
			Enabled:         true,
			ActiveProfileID: "ovpn-real-ok",
			Profiles: []model.OpenVPNProfile{
				{
					ID:          "ovpn-real-ok",
					Name:        "OpenVPN Real Engine Check",
					Type:        model.IntranetProtocolOpenVPN,
					Server:      "127.0.0.1",
					Port:        udpPort,
					Proto:       "udp",
					RoutePolicy: model.OpenVPNRoutePolicySplit,
				},
			},
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.Apply(cfgValid); err != nil {
		t.Fatalf("mgr.Apply valid profile failed: %v", err)
	}

	// Wait 450ms to confirm xyhomeip-openvpn does NOT crash at startup with exit status 1
	time.Sleep(450 * time.Millisecond)
	st := mgr.Status(cfgValid)
	if st.State != openvpn.StateConnecting {
		t.Fatalf("expected real xyhomeip-openvpn to enter connecting state cleanly, got state=%q last_error=%q", st.State, st.LastError)
	}
	mgr.Stop()

	// Part B: Corrupted inline certificate causing pre-management startup exit -> must surface specific OpenSSL/cert error, not bare "exit status 1"
	badOVPN := generateSelfSignedTestOVPN(t, "127.0.0.1", udpPort, "", true)
	parsedBad, err := openvpn.ParseAndSanitizeOVPN(badOVPN, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveOpenVPNPayload("ovpn-real-bad", parsedBad.SanitizedContent); err != nil {
		t.Fatal(err)
	}
	cfgBad, err := store.Update(func(c *model.AppConfig) error {
		c.OpenVPN = model.OpenVPNConfig{
			Enabled:         true,
			ActiveProfileID: "ovpn-real-bad",
			Profiles: []model.OpenVPNProfile{
				{
					ID:          "ovpn-real-bad",
					Name:        "OpenVPN Broken Cert Check",
					Type:        model.IntranetProtocolOpenVPN,
					Server:      "127.0.0.1",
					Port:        udpPort,
					Proto:       "udp",
					RoutePolicy: model.OpenVPNRoutePolicySplit,
				},
			},
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr.ResetFailureLatch()
	if err := mgr.Apply(cfgBad); err != nil {
		t.Fatalf("mgr.Apply bad profile failed: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	var badSt model.OpenVPNRuntimeStatus
	for time.Now().Before(deadline) {
		badSt = mgr.Status(cfgBad)
		if badSt.State == openvpn.StateError && badSt.LastError != "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if badSt.State != openvpn.StateError {
		t.Fatalf("expected broken cert profile to transition to StateError, got: %+v", badSt)
	}
	if strings.Contains(badSt.LastError, "exit status 1") || strings.ContainsAny(badSt.LastError, "()（）\u00b7") {
		t.Fatalf("expected actionable paren-free OpenVPN diagnostic instead of raw exit status 1, got: %q", badSt.LastError)
	}
}

func TestOpenVPNManager_RealTimeSpeedHistoryAndTelemetryEndpoint(t *testing.T) {
	t.Setenv("XYHOMEIP_NO_SYSPROXY", "1")
	tmpDir := t.TempDir()

	// Mock OpenVPN process that streams 3 seconds of realistic >BYTECOUNT:<in>,<out> traffic
	mockBin := filepath.Join(tmpDir, "mock-openvpn-speed.py")
	mockScript := `#!/usr/bin/env python3
import re, socket, sys, threading, time

cfg_path = sys.argv[sys.argv.index("--config") + 1]
with open(cfg_path, "r", encoding="utf-8") as f:
    cfg = f.read()

m = re.search(r'^management\s+127\.0\.0\.1\s+(\d+)\s+"([^"]+)"', cfg, re.M)
if not m:
    sys.exit(2)
port = int(m.group(1))
with open(m.group(2), "r", encoding="utf-8") as pf:
    secret = pf.read().strip()

stop_ev = threading.Event()
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(2)
srv.settimeout(0.3)

def handle(conn):
    conn.sendall(b"ENTER PASSWORD:")
    buf = b""
    authed = False
    while not stop_ev.is_set():
        try:
            chunk = conn.recv(1024)
        except Exception:
            break
        if not chunk:
            break
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            cmd = line.decode("utf-8", "replace").strip()
            if not authed:
                if cmd != secret:
                    conn.close()
                    return
                authed = True
                conn.sendall(b"SUCCESS: password is correct\r\n")
                continue
            if cmd.startswith("log on"):
                conn.sendall(b">LOG:1700000001,I,Opened utun device utun8\r\n")
            elif cmd.startswith("state on"):
                conn.sendall(b">STATE:1700000002,CONNECTED,SUCCESS,10.8.0.42,198.51.100.200,1194\r\n")
            elif cmd == "bytecount 1":
                def stream_bytes():
                    samples = [(0, 0), (524288, 131072), (1835008, 393216)]
                    for rx, tx in samples:
                        if stop_ev.is_set():
                            return
                        try:
                            conn.sendall(f">BYTECOUNT:{rx},{tx}\r\n".encode("utf-8"))
                        except Exception:
                            return
                        time.sleep(0.35)
                threading.Thread(target=stream_bytes, daemon=True).start()
            elif "SIGTERM" in cmd:
                stop_ev.set()
                return

deadline = time.time() + 12
while not stop_ev.is_set() and time.time() < deadline:
    try:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()
    except socket.timeout:
        continue
srv.close()
`
	if err := os.WriteFile(mockBin, []byte(mockScript), 0o755); err != nil {
		t.Fatal(err)
	}

	store, err := model.NewStore(filepath.Join(tmpDir, "cfg"))
	if err != nil {
		t.Fatal(err)
	}
	dispPort := singbox.PickFreeLoopbackPort(0, map[int]bool{})
	_, _ = store.Update(func(c *model.AppConfig) error {
		c.DispatcherPort = dispPort
		c.Clash.SetSystemProxy = false
		return nil
	})

	srv := daemon.NewServer(store, "/nonexistent-kernel-for-speed-test", tmpDir)
	srv.SetDisableSystemProxy(true)
	srv.OpenVPNManager().SetAllowUnprivilegedForTest(true)
	srv.OpenVPNManager().SetCustomBinaryForTest(mockBin)
	defer srv.Shutdown()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	cl := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 4 * time.Second}

	bReq, _ := json.Marshal(map[string]any{
		"raw_ovpn": syntheticInlineOVPN,
		"enabled":  true,
	})
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/openvpn", bytes.NewReader(bReq))
	req.Header.Set("X-XyHomeIP-Token", store.Token())
	req.Header.Set("Content-Type", "application/json")
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	// Wait until /api/openvpn?telemetry=1 reports non-zero speed and at least 1 history point
	var gotDownBps, gotUpBps float64
	var gotHistLen int
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/openvpn?telemetry=1", nil)
		tReq.Header.Set("X-XyHomeIP-Token", store.Token())
		tResp, tErr := cl.Do(tReq)
		if tErr == nil {
			var payload map[string]any
			_ = json.NewDecoder(tResp.Body).Decode(&payload)
			_ = tResp.Body.Close()
			if _, hasDiscovered := payload["discovered"]; hasDiscovered {
				t.Fatalf("expected ?telemetry=1 fast path to omit heavy discovered filesystem scan")
			}
			if st, ok := payload["openvpn_status"].(map[string]any); ok {
				d, _ := st["down_bps"].(float64)
				u, _ := st["up_bps"].(float64)
				if d > 0 {
					gotDownBps = d
				}
				if u > 0 {
					gotUpBps = u
				}
				if h, okH := st["history"].([]any); okH && len(h) > gotHistLen {
					gotHistLen = len(h)
				}
				if gotDownBps > 100000 && gotUpBps > 20000 && gotHistLen >= 1 {
					break
				}
			}
		}
		time.Sleep(120 * time.Millisecond)
	}
	if gotDownBps <= 100000 || gotUpBps <= 20000 || gotHistLen < 1 {
		t.Fatalf("expected live speed telemetry & history points, got down_bps=%.0f up_bps=%.0f histLen=%d", gotDownBps, gotUpBps, gotHistLen)
	}
}
