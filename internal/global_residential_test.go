package internal

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"xy-home-ip/internal/daemon"
	"xy-home-ip/internal/model"
	"xy-home-ip/internal/netenv"
	"xy-home-ip/internal/singbox"
)

func startTaggedMixedResidentialMock(t *testing.T, tag string) (port int, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
				br := bufio.NewReader(conn)
				b, pErr := br.Peek(1)
				if pErr != nil || len(b) == 0 {
					return
				}
				if b[0] == 0x05 {
					var hdr [2]byte
					if _, err := io.ReadFull(br, hdr[:]); err != nil {
						return
					}
					methods := make([]byte, hdr[1])
					if _, err := io.ReadFull(br, methods); err != nil {
						return
					}
					_, _ = conn.Write([]byte{0x05, 0x00})
					var req [4]byte
					if _, err := io.ReadFull(br, req[:]); err != nil || req[1] != 0x01 {
						return
					}
					var host string
					switch req[3] {
					case 0x01:
						var ip4 [4]byte
						if _, err := io.ReadFull(br, ip4[:]); err != nil {
							return
						}
						host = net.IP(ip4[:]).String()
					case 0x03:
						dl, err := br.ReadByte()
						if err != nil {
							return
						}
						dom := make([]byte, int(dl))
						if _, err := io.ReadFull(br, dom); err != nil {
							return
						}
						host = string(dom)
					default:
						return
					}
					var pb [2]byte
					if _, err := io.ReadFull(br, pb[:]); err != nil {
						return
					}
					_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
					// Read inner HTTP request and reply directly with proxy tag + target host
					httpReq, rErr := http.ReadRequest(br)
					if rErr != nil {
						return
					}
					body := fmt.Sprintf("VIA=%s|HOST=%s|REQHOST=%s", tag, host, httpReq.Host)
					resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
					_, _ = io.WriteString(conn, resp)
					return
				}

				httpReq, rErr := http.ReadRequest(br)
				if rErr != nil {
					return
				}
				body := fmt.Sprintf("VIA=%s|METHOD=%s|HOST=%s", tag, httpReq.Method, httpReq.Host)
				resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
				_, _ = io.WriteString(conn, resp)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

func TestGlobalResidentialModelAndProxyDeletion(t *testing.T) {
	def := model.DefaultConfig()
	if got := model.EffectiveResidentialMode(def); got != model.ResidentialModeSeries {
		t.Fatalf("expected default mode=%q, got %q", model.ResidentialModeSeries, got)
	}
	if m, ok := model.ParseResidentialMode("GLOBAL"); !ok || m != model.ResidentialModeGlobal {
		t.Fatalf("ParseResidentialMode(GLOBAL) = (%q, %v)", m, ok)
	}
	if m, ok := model.ParseResidentialMode("series"); !ok || m != model.ResidentialModeSeries {
		t.Fatalf("ParseResidentialMode(series) = (%q, %v)", m, ok)
	}
	if _, ok := model.ParseResidentialMode("invalid-mode"); ok {
		t.Fatal("expected ParseResidentialMode(invalid-mode) to return false")
	}

	store, err := model.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	updated, err := store.Update(func(c *model.AppConfig) error {
		c.Enabled = true
		c.ResidentialMode = model.ResidentialModeGlobal
		c.Proxies = []model.ResidentialProxy{
			{ID: "res-p1", Name: "US Primary", Protocol: "socks5", Server: "198.51.100.11", Port: 1080},
			{ID: "res-p2", Name: "US Backup", Protocol: "socks5", Server: "198.51.100.12", Port: 1080},
		}
		c.GlobalBackupProxyID = "res-p2"
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if updated.GlobalResidentialProxyID != "res-p1" || updated.GlobalBackupProxyID != "res-p2" {
		t.Fatalf("unexpected normalized global selection: pri=%q bak=%q", updated.GlobalResidentialProxyID, updated.GlobalBackupProxyID)
	}
	if !model.IsGlobalResidentialActive(updated) || !model.HasActiveRouting(updated) {
		t.Fatal("expected Global Residential Mode to report active routing even with 0 Series templates")
	}

	// Deleting primary must automatically promote backup to primary and clear backup
	afterDelPrimary, err := store.Update(func(c *model.AppConfig) error {
		c.Proxies = c.Proxies[1:]
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if afterDelPrimary.GlobalResidentialProxyID != "res-p2" || afterDelPrimary.GlobalBackupProxyID != "" {
		t.Fatalf("expected backup promoted after primary deletion, got pri=%q bak=%q", afterDelPrimary.GlobalResidentialProxyID, afterDelPrimary.GlobalBackupProxyID)
	}
}

func TestGlobalResidentialConfigGenerationAndDualKernelCheck(t *testing.T) {
	cfg := model.DefaultConfig()
	cfg.Enabled = true
	cfg.ResidentialMode = model.ResidentialModeGlobal
	cfg.GlobalResidentialProxyID = "res-us1"
	cfg.GlobalBackupProxyID = "res-us2"
	cfg.GlobalFailMode = model.SeriesFailModeStrict
	cfg.TunEnabled = true
	cfg.Clash.Enabled = false // Only Residential ON, General Clash OFF!
	cfg.Proxies = []model.ResidentialProxy{
		{
			ID:          "res-us1",
			Name:        "US Home 1",
			Protocol:    "socks5",
			Server:      "198.51.100.21",
			Port:        10800,
			LocalPort:   24951,
			TransitMode: model.TransitModeDirect,
		},
		{
			ID:          "res-us2",
			Name:        "US Home 2",
			Protocol:    "http",
			Server:      "198.51.100.22",
			Port:        10801,
			LocalPort:   24952,
			TransitMode: model.TransitModeCustom,
			TransitURI:  "socks5://198.51.100.99:1080#Transit",
		},
	}
	// Even if a Series template exists in config, Global Residential Mode must take over 100% uniformly
	cfg.Series = []model.Series{
		{
			ID:      "ser-1",
			Name:    "Claude",
			ProxyID: "res-us2",
			Enabled: true,
			Domains: []string{"claude.ai"},
		},
	}

	env := netenv.EnvironmentSnapshot{
		PhysicalInterface: "en0",
		LocalSubnets:      []string{"127.0.0.0/8", "10.0.0.0/8", "192.168.0.0/16"},
	}
	if runtime.GOOS == "windows" {
		env.PhysicalInterface = "Ethernet"
	}

	workDir := t.TempDir()
	sbMap, err := singbox.BuildConfigWithWorkDir(cfg, env, true, 24950, 24953, "sec-global", "utun99|198.51.100.1/30", workDir)
	if err != nil {
		t.Fatalf("BuildConfigWithWorkDir failed: %v", err)
	}

	// 1. TUN inbound must be active even when Clash.Enabled == false
	inbounds := sbMap["inbounds"].([]map[string]any)
	if len(inbounds) == 0 || inbounds[0]["type"] != "tun" {
		t.Fatalf("expected tun inbound first in Global Residential Mode with Clash OFF, got %+v", inbounds)
	}
	if inbounds[0]["strict_route"] != (runtime.GOOS == "windows") {
		t.Fatalf("unexpected strict_route=%v on %s", inbounds[0]["strict_route"], runtime.GOOS)
	}

	// 2. route.final and dns.final must both point to the Global Residential selector (zero fallback to direct-nic / dns-direct)
	routeObj := sbMap["route"].(map[string]any)
	if routeObj["final"] != "out-ser-__global__" {
		t.Fatalf("expected route.final=out-ser-__global__, got %v", routeObj["final"])
	}
	dnsObj := sbMap["dns"].(map[string]any)
	if dnsObj["final"] != "dns-ser-__global__" {
		t.Fatalf("expected dns.final=dns-ser-__global__, got %v", dnsObj["final"])
	}
	if _, hasRuleSets := routeObj["rule_set"]; hasRuleSets {
		t.Fatalf("expected no CN geosite/geoip rule_set in Global Residential Mode, got %v", routeObj["rule_set"])
	}

	// 3. Public FakeIP-filter domains must query dns-ser-__global__ (never dns-direct) to prevent public DNS leaks
	dnsRules := dnsObj["rules"].([]map[string]any)
	foundPublicFakeIPViaRes := false
	for _, dr := range dnsRules {
		doms, _ := dr["domain"].([]string)
		for _, d := range doms {
			if d == "captive.apple.com" {
				if dr["server"] != "dns-ser-__global__" {
					t.Fatalf("expected captive.apple.com FakeIP filter to resolve via dns-ser-__global__, got %v", dr["server"])
				}
				foundPublicFakeIPViaRes = true
			}
		}
	}
	if !foundPublicFakeIPViaRes {
		t.Fatal("expected public FakeIP-filter rule routed via dns-ser-__global__")
	}

	// 4. TUN QUIC (udp:443) reject rule must be present so HTTP/3 falls back cleanly to TCP over residential HTTP/SOCKS5
	routeRules := routeObj["rules"].([]map[string]any)
	foundQUICReject := false
	for _, rr := range routeRules {
		inbs, _ := rr["inbound"].([]string)
		nets, _ := rr["network"].([]string)
		ports, _ := rr["port"].([]int)
		if rr["action"] == "reject" && len(inbs) == 1 && inbs[0] == "tun-xyhomeip" &&
			len(nets) == 1 && nets[0] == "udp" && len(ports) == 1 && ports[0] == 443 {
			foundQUICReject = true
			break
		}
	}
	if !foundQUICReject {
		t.Fatal("expected tun-xyhomeip udp:443 reject rule in Global Residential Mode")
	}

	// 5. Validate generated runtime JSON against every available kernel binary (traffic-box & sing-box)
	rawBytes, err := json.MarshalIndent(sbMap, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(workDir, "global-res-check.json")
	if err := os.WriteFile(cfgPath, rawBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	checkedAny := false
	for _, bin := range []string{
		locateTrafficBoxForTest(),
		singbox.FindKernelBinary(model.EngineCoreSingBox, ""),
	} {
		if bin == "" {
			continue
		}
		checkedAny = true
		if out, cErr := exec.Command(bin, "--disable-color", "check", "-c", cfgPath).CombinedOutput(); cErr != nil {
			t.Fatalf("kernel check failed for %s: %s (%v)", filepath.Base(bin), strings.TrimSpace(string(out)), cErr)
		}
	}
	if !checkedAny {
		t.Log("no local kernel binary found for CLI check; structural assertions passed")
	}
}

func dialSOCKS5HTTPGet(proxyAddr, targetHost string, targetPort uint16) (int, string, error) {
	conn, err := net.DialTimeout("tcp4", proxyAddr, 3*time.Second)
	if err != nil {
		return 0, "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return 0, "", err
	}
	br := bufio.NewReader(conn)
	var mRep [2]byte
	if _, err := io.ReadFull(br, mRep[:]); err != nil || mRep[0] != 0x05 || mRep[1] != 0x00 {
		return 0, "", fmt.Errorf("socks5 auth failed: %v", mRep)
	}

	var req bytes.Buffer
	req.Write([]byte{0x05, 0x01, 0x00})
	if ip := net.ParseIP(targetHost); ip != nil && ip.To4() != nil {
		req.WriteByte(0x01)
		req.Write(ip.To4())
	} else {
		req.WriteByte(0x03)
		req.WriteByte(byte(len(targetHost)))
		req.WriteString(targetHost)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], targetPort)
	req.Write(pb[:])
	if _, err := conn.Write(req.Bytes()); err != nil {
		return 0, "", err
	}

	var rep [4]byte
	if _, err := io.ReadFull(br, rep[:]); err != nil {
		return 0, "", err
	}
	switch rep[3] {
	case 0x01:
		_, _ = io.CopyN(io.Discard, br, 6)
	case 0x03:
		dl, _ := br.ReadByte()
		_, _ = io.CopyN(io.Discard, br, int64(dl)+2)
	case 0x04:
		_, _ = io.CopyN(io.Discard, br, 18)
	}
	if rep[1] != 0x00 {
		return int(rep[1]), "", fmt.Errorf("socks5 connect refused with code 0x%02x", rep[1])
	}

	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", targetHost); err != nil {
		return 0, "", err
	}
	httpResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		return 0, "", err
	}
	defer httpResp.Body.Close()
	b, _ := io.ReadAll(httpResp.Body)
	return httpResp.StatusCode, string(b), nil
}

func TestGlobalResidentialDispatcherSimulateAndFailoverE2E(t *testing.T) {
	priPort, closePri := startTaggedMixedResidentialMock(t, "RES_PRIMARY")
	defer closePri()
	bakPort, closeBak := startTaggedMixedResidentialMock(t, "RES_BACKUP")
	defer closeBak()

	localDirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("DIRECT_LOCAL_OK"))
	}))
	defer localDirectSrv.Close()

	dispLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dispPort := dispLn.Addr().(*net.TCPAddr).Port
	_ = dispLn.Close()

	store, err := model.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Update(func(c *model.AppConfig) error {
		c.Enabled = true
		c.TunEnabled = false
		c.DispatcherPort = dispPort
		c.Clash.Enabled = false // General Clash completely OFF
		c.Clash.SetSystemProxy = false
		c.BypassApps = []model.SeriesApp{
			{AppName: "DirectGame", AppPath: "directgame.exe"},
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := daemon.NewServer(store, "/nonexistent-bin-not-needed-when-mocking-ports", t.TempDir())
	srv.SetDisableSystemProxy(true)
	defer srv.Shutdown()

	apiSrv := httptest.NewServer(srv.Handler())
	defer apiSrv.Close()
	tok := store.Token()

	doAPI := func(method, path string, payload any) (*http.Response, []byte) {
		t.Helper()
		var body io.Reader
		if payload != nil {
			raw, _ := json.Marshal(payload)
			body = bytes.NewReader(raw)
		}
		req, err := http.NewRequest(method, apiSrv.URL+path, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-XyHomeIP-Token", tok)
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, b
	}

	// 1. Switching to global mode when 0 proxies exist must be rejected cleanly with HTTP 400
	respEmpty, bodyEmpty := doAPI(http.MethodPost, "/api/toggle", map[string]any{
		"residential_mode": "global",
	})
	if respEmpty.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when enabling global mode without proxies, got %d (%s)", respEmpty.StatusCode, string(bodyEmpty))
	}

	// 2. Configure two residential proxies pointing their LocalPort to our mock residential listeners
	_, err = store.Update(func(c *model.AppConfig) error {
		c.Proxies = []model.ResidentialProxy{
			{
				ID:          "res-pri",
				Name:        "US Home Primary",
				Protocol:    "socks5",
				Server:      "198.51.100.31",
				Port:        10800,
				LocalPort:   priPort,
				TransitMode: model.TransitModeDirect,
				LastCountry: "US",
				LastExitIP:  "198.51.100.31",
			},
			{
				ID:          "res-bak",
				Name:        "US Home Backup",
				Protocol:    "socks5",
				Server:      "198.51.100.32",
				Port:        10800,
				LocalPort:   bakPort,
				TransitMode: model.TransitModeDirect,
				LastCountry: "US",
				LastExitIP:  "198.51.100.32",
			},
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Wire Dispatcher directly for live proxy traffic verification without spawning external sing-box binary
	if err := srv.StartDispatcherOnlyForTest(); err != nil {
		t.Fatal(err)
	}

	// Switch to Global Residential Mode via /api/toggle (note: Reconcile will fail finding "/nonexistent-bin", so update via store + sync helper)
	_, err = store.Update(func(c *model.AppConfig) error {
		c.Enabled = true
		c.ResidentialMode = model.ResidentialModeGlobal
		c.GlobalResidentialProxyID = "res-pri"
		c.GlobalBackupProxyID = "res-bak"
		c.GlobalFailMode = model.SeriesFailModeStrict
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.SyncDispatcherForTest()

	// 3. Verify /api/tray-state reflects Global Residential Mode accurately
	trayResp, trayBytes := doAPI(http.MethodGet, "/api/tray-state", nil)
	if trayResp.StatusCode != http.StatusOK {
		t.Fatalf("tray-state failed: %d %s", trayResp.StatusCode, string(trayBytes))
	}
	var trayMap map[string]any
	if err := json.Unmarshal(trayBytes, &trayMap); err != nil {
		t.Fatal(err)
	}
	if trayMap["res_mode"] != "global" || trayMap["res_global_proxy_name"] != "US Home Primary" {
		t.Fatalf("unexpected tray-state: %+v", trayMap)
	}

	// 4. Verify Route Simulator (/api/simulate) covers 100% of CN domains, overseas domains, and raw public IPs,
	// while preserving Priority 0 LAN & BypassApps direct exemptions.
	checkSim := func(target, app, wantCat string) {
		t.Helper()
		sResp, sBytes := doAPI(http.MethodPost, "/api/simulate", map[string]any{
			"target":   target,
			"app_path": app,
		})
		if sResp.StatusCode != http.StatusOK {
			t.Fatalf("simulate(%s) HTTP %d: %s", target, sResp.StatusCode, string(sBytes))
		}
		var sim daemon.RouteSimulateResponse
		if err := json.Unmarshal(sBytes, &sim); err != nil {
			t.Fatal(err)
		}
		if sim.Category != wantCat {
			t.Fatalf("simulate(%q, app=%q): expected category=%q, got %q (stage=%q rule=%q)",
				target, app, wantCat, sim.Category, sim.MatchedStage, sim.MatchedRule)
		}
	}
	checkSim("https://www.baidu.com", "/Applications/Google Chrome.app", "residential")
	checkSim("https://api.openai.com", "", "residential")
	checkSim("https://1.1.1.1:443", "", "residential")
	checkSim("http://192.168.1.1", "", "direct")
	checkSim("https://www.google.com", "directgame.exe", "direct")

	// 5. Verify live HTTP & SOCKS5 traffic through Dispatcher (:dispPort):
	//    - Mainland China domain (www.baidu.com) MUST go through RES_PRIMARY (NOT direct!)
	//    - Raw public IP (1.1.1.1) MUST go through RES_PRIMARY (NOT direct!)
	//    - Localhost (127.0.0.1) MUST bypass residential and reach localDirectSrv directly!
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", dispPort))
	httpClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		Timeout:   4 * time.Second,
	}

	respCN, err := httpClient.Get("http://www.baidu.com/test")
	if err != nil {
		t.Fatalf("HTTP GET www.baidu.com via Dispatcher failed: %v", err)
	}
	cnBody, _ := io.ReadAll(respCN.Body)
	_ = respCN.Body.Close()
	if !strings.Contains(string(cnBody), "VIA=RES_PRIMARY") {
		t.Fatalf("expected www.baidu.com routed via RES_PRIMARY in Global Mode, got %q", string(cnBody))
	}

	codeRawIP, socksBody, err := dialSOCKS5HTTPGet(fmt.Sprintf("127.0.0.1:%d", dispPort), "1.1.1.1", 80)
	if err != nil || codeRawIP != 200 || !strings.Contains(socksBody, "VIA=RES_PRIMARY") {
		t.Fatalf("expected raw IP 1.1.1.1 SOCKS5 routed via RES_PRIMARY, got code=%d body=%q err=%v", codeRawIP, socksBody, err)
	}

	respLocal, err := httpClient.Get(localDirectSrv.URL)
	if err != nil {
		t.Fatalf("HTTP GET localhost via Dispatcher failed: %v", err)
	}
	localBody, _ := io.ReadAll(respLocal.Body)
	_ = respLocal.Body.Close()
	if string(localBody) != "DIRECT_LOCAL_OK" {
		t.Fatalf("expected 127.0.0.1 bypassed to localDirectSrv, got %q", string(localBody))
	}

	// 6. Kill Primary residential mock -> verify automatic failover to RES_BACKUP!
	closePri()
	respFailover, err := httpClient.Get("http://www.qq.com/check")
	if err != nil {
		t.Fatalf("HTTP GET after primary failure failed: %v", err)
	}
	foBody, _ := io.ReadAll(respFailover.Body)
	_ = respFailover.Body.Close()
	if !strings.Contains(string(foBody), "VIA=RES_BACKUP") {
		t.Fatalf("expected automatic failover to RES_BACKUP, got %q", string(foBody))
	}

	// 7. Kill Backup residential mock too -> verify strict Kill-Switch (502 Bad Gateway & SOCKS5 refusal, ZERO direct leak!)
	closeBak()
	respBlocked, err := httpClient.Get("http://www.baidu.com/leak-check")
	if err != nil {
		t.Fatalf("expected HTTP 502 response on strict kill-switch, got transport error: %v", err)
	}
	_ = respBlocked.Body.Close()
	if respBlocked.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected strict kill-switch HTTP 502, got %d", respBlocked.StatusCode)
	}
	if _, _, sErr := dialSOCKS5HTTPGet(fmt.Sprintf("127.0.0.1:%d", dispPort), "8.8.8.8", 80); sErr == nil {
		t.Fatal("expected strict kill-switch SOCKS5 refusal when all residential nodes are down")
	}
}
