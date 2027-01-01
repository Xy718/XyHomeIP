package openvpn

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"xy-home-ip/internal/model"
	"xy-home-ip/internal/netenv"
)

const (
	StateDisconnected = "disconnected"
	StateConnecting   = "connecting"
	StateConnected    = "connected"
	StateReconnecting = "reconnecting"
	StateAuthFailed   = "auth_failed"
	StateError        = "error"

	maxSpeedHistoryPoints = 60
)

var (
	ovpnVerMu       sync.Mutex
	ovpnVerCache    = map[string]string{}
	ovpnCipherCache = map[string]map[string]bool{}
)

// BinaryName returns the platform executable name of XyHomeIP's bundled OpenVPN engine.
func BinaryName() string {
	if runtime.GOOS == "windows" {
		return "xyhomeip-openvpn.exe"
	}
	return "xyhomeip-openvpn"
}

func isValidExecutable(p string) bool {
	clean := strings.TrimSpace(p)
	if clean == "" {
		return false
	}
	st, err := os.Stat(clean)
	if err != nil || st.IsDir() {
		return false
	}
	if runtime.GOOS == "windows" {
		return true
	}
	return (st.Mode() & 0o111) != 0
}

// FindBinary locates the bundled xyhomeip-openvpn executable next to the daemon/kernel binary
// (or in local build cache during development and unit tests).
func FindBinary(hintPath string) string {
	if envBin := strings.TrimSpace(os.Getenv("XYHOMEIP_OPENVPN_BIN")); isValidExecutable(envBin) {
		return envBin
	}
	binName := BinaryName()
	var candidates []string

	if hint := strings.TrimSpace(hintPath); hint != "" {
		if strings.EqualFold(filepath.Base(hint), binName) {
			candidates = append(candidates, hint)
		}
		if dir := filepath.Dir(hint); dir != "" && dir != "." {
			candidates = append(candidates, filepath.Join(dir, binName))
		}
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		if resolved, rErr := filepath.EvalSymlinks(exe); rErr == nil && resolved != "" {
			exe = resolved
		}
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), binName))
	}
	if runtime.GOOS == "darwin" {
		candidates = append(candidates, filepath.Join("/Applications/XyHomeIP.app/Contents/MacOS", binName))
		if wd, err := os.Getwd(); err == nil && wd != "" {
			for cur := wd; cur != "/" && cur != "."; cur = filepath.Dir(cur) {
				cand := filepath.Join(cur, ".cache", "openvpn-macos-2.6.12", binName)
				candidates = append(candidates, cand)
				if _, sErr := os.Stat(filepath.Join(cur, "go.mod")); sErr == nil {
					break
				}
			}
		}
	} else if runtime.GOOS == "windows" {
		candidates = append(candidates, binName)
	}

	for _, c := range candidates {
		if isValidExecutable(c) {
			return c
		}
	}
	if p, err := exec.LookPath(binName); err == nil && isValidExecutable(p) {
		return p
	}
	return ""
}

// ProbeVersion extracts the OpenVPN semantic version (e.g. "2.6.12") from `<binPath> --version`.
// Note: OpenVPN 2.x intentionally exits with status code 1 on `--version`, so output is parsed regardless of exit code.
func ProbeVersion(binPath string) string {
	clean := strings.TrimSpace(binPath)
	if !isValidExecutable(clean) {
		return ""
	}
	st, err := os.Stat(clean)
	if err != nil {
		return ""
	}
	cacheKey := fmt.Sprintf("%s|%d|%d", clean, st.Size(), st.ModTime().UnixNano())
	ovpnVerMu.Lock()
	if cached, ok := ovpnVerCache[cacheKey]; ok {
		ovpnVerMu.Unlock()
		return cached
	}
	ovpnVerMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, clean, "--version")
	netenv.HideSubprocessWindow(cmd)
	out, _ := cmd.CombinedOutput()
	ver := ""
	if len(out) > 0 {
		firstLine := strings.TrimSpace(strings.Split(string(out), "\n")[0])
		fields := strings.Fields(firstLine)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "OpenVPN") {
			ver = strings.TrimPrefix(strings.TrimSpace(fields[1]), "v")
		}
	}
	if ver != "" {
		ovpnVerMu.Lock()
		ovpnVerCache[cacheKey] = ver
		ovpnVerMu.Unlock()
	}
	return ver
}

func isLikelyCipherToken(tok string) bool {
	if len(tok) < 4 || !strings.Contains(tok, "-") {
		return false
	}
	for i := 0; i < len(tok); i++ {
		ch := tok[i]
		if !((ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-') {
			return false
		}
	}
	return true
}

// ProbeSupportedCiphers queries `<binPath> --show-ciphers` and caches the uppercase cipher set
// supported by the active OpenSSL default provider of this OpenVPN executable.
func ProbeSupportedCiphers(binPath string) map[string]bool {
	clean := strings.TrimSpace(binPath)
	if !isValidExecutable(clean) {
		return nil
	}
	st, err := os.Stat(clean)
	if err != nil {
		return nil
	}
	cacheKey := fmt.Sprintf("%s|%d|%d", clean, st.Size(), st.ModTime().UnixNano())
	ovpnVerMu.Lock()
	if cached, ok := ovpnCipherCache[cacheKey]; ok {
		cp := make(map[string]bool, len(cached))
		for k, v := range cached {
			cp[k] = v
		}
		ovpnVerMu.Unlock()
		return cp
	}
	ovpnVerMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, clean, "--show-ciphers")
	netenv.HideSubprocessWindow(cmd)
	if runtime.GOOS == "windows" {
		cmd.Env = append(os.Environ(), "OPENSSL_MODULES="+filepath.Dir(clean))
	}
	out, _ := cmd.CombinedOutput()
	ciphers := map[string]bool{}
	if len(out) > 0 {
		for _, rawLine := range strings.Split(string(out), "\n") {
			fields := strings.Fields(strings.TrimSpace(rawLine))
			if len(fields) >= 2 && strings.HasPrefix(fields[1], "(") {
				cand := strings.ToUpper(fields[0])
				if isLikelyCipherToken(cand) {
					ciphers[cand] = true
				}
			}
		}
	}
	if len(ciphers) > 0 {
		ovpnVerMu.Lock()
		cp := make(map[string]bool, len(ciphers))
		for k, v := range ciphers {
			cp[k] = v
		}
		ovpnCipherCache[cacheKey] = cp
		ovpnVerMu.Unlock()
	}
	return ciphers
}

func isOpenSSL3LegacyCipher(cipherName string) bool {
	c := strings.ToUpper(strings.TrimPrefix(strings.TrimSpace(cipherName), "?"))
	for _, pfx := range []string{"BF-", "CAST5-", "RC2-", "IDEA-", "SEED-", "DES-CBC", "DESX-"} {
		if strings.HasPrefix(c, pfx) || c == pfx {
			return true
		}
	}
	return false
}

func hasWindowsLegacyProviderDLL(binPath string) bool {
	clean := strings.TrimSpace(binPath)
	if clean == "" {
		return false
	}
	st, err := os.Stat(filepath.Join(filepath.Dir(clean), "legacy.dll"))
	return err == nil && !st.IsDir() && st.Size() > 0
}

// BuildRuntimeCipherDirectives emits OpenVPN 2.6 + OpenSSL 3 compatible cipher negotiation lines (`providers`,
// `data-ciphers`, and `data-ciphers-fallback`), avoiding fatal startup failures on unsupported legacy ciphers
// such as non-optional `BF-CBC` when OpenSSL 3 runs with its default provider.
func BuildRuntimeCipherDirectives(binPath string, parsed ParsedOVPN) []string {
	supported := ProbeSupportedCiphers(binPath)
	winLegacy := runtime.GOOS == "windows" && hasWindowsLegacyProviderDLL(binPath)
	return BuildRuntimeCipherDirectivesWithEnv(parsed, supported, winLegacy)
}

// BuildRuntimeCipherDirectivesWithEnv computes OpenVPN 2.6 cipher directives for a given OpenSSL provider capability set.
func BuildRuntimeCipherDirectivesWithEnv(parsed ParsedOVPN, supported map[string]bool, hasLegacyProviderModule bool) []string {
	checkCipher := func(name string) (ok bool, requiresLegacyModule bool) {
		clean := strings.ToUpper(strings.TrimPrefix(strings.TrimSpace(name), "?"))
		if clean == "" || clean == "NONE" {
			return clean == "NONE", false
		}
		if len(supported) > 0 {
			if supported[clean] {
				return true, false
			}
			if hasLegacyProviderModule && isOpenSSL3LegacyCipher(clean) {
				return true, true
			}
			return false, false
		}
		if isOpenSSL3LegacyCipher(clean) {
			if hasLegacyProviderModule {
				return true, true
			}
			return false, false
		}
		return true, false
	}

	wantLegacyProvider := false
	seen := map[string]bool{}
	var cipherItems []string
	appendCipher := func(raw string, explicitOptional bool) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return
		}
		wasOpt := explicitOptional || strings.HasPrefix(trimmed, "?")
		bare := strings.ToUpper(strings.TrimPrefix(trimmed, "?"))
		if bare == "" || seen[bare] {
			return
		}
		ok, needLegacy := checkCipher(bare)
		if needLegacy {
			wantLegacyProvider = true
		}
		seen[bare] = true
		if wasOpt || !ok {
			cipherItems = append(cipherItems, "?"+bare)
		} else {
			cipherItems = append(cipherItems, bare)
		}
	}

	if parsed.HasDataCiphers && strings.TrimSpace(parsed.DataCiphers) != "" {
		for _, part := range strings.Split(parsed.DataCiphers, ":") {
			appendCipher(part, false)
		}
	} else {
		for _, def := range []string{
			"AES-256-GCM",
			"AES-128-GCM",
			"?CHACHA20-POLY1305",
			"AES-256-CBC",
			"AES-192-CBC",
			"AES-128-CBC",
		} {
			appendCipher(def, strings.HasPrefix(def, "?"))
		}
		if parsed.Cipher != "" {
			appendCipher(parsed.Cipher, false)
		}
	}

	fallback := strings.ToUpper(strings.TrimPrefix(strings.TrimSpace(parsed.DataCiphersFallback), "?"))
	if fallback == "" {
		fallback = strings.ToUpper(strings.TrimPrefix(strings.TrimSpace(parsed.Cipher), "?"))
	}
	emitFallback := false
	if fallback != "" {
		fbOK, fbNeedLegacy := checkCipher(fallback)
		if fbOK {
			if fbNeedLegacy {
				wantLegacyProvider = true
			}
			appendCipher(fallback, false)
			emitFallback = true
		} else {
			appendCipher(fallback, true)
		}
	}

	var directives []string
	if wantLegacyProvider && !parsed.HasProviders {
		directives = append(directives, "providers legacy default")
	}
	if len(cipherItems) > 0 {
		directives = append(directives, "data-ciphers "+strings.Join(cipherItems, ":"))
	}
	if emitFallback {
		directives = append(directives, "data-ciphers-fallback "+fallback)
	}
	return directives
}

type Manager struct {
	mu                       sync.Mutex
	stateMu                  sync.RWMutex
	store                    *model.Store
	hintBinPath              string
	customBinForTest         string
	workDir                  string
	privileged               bool
	allowUnprivilegedForTest bool
	onStateChanged           func()

	proc           *platformProcess
	wgSess         *wgSession
	sshSess        *sshSession
	speedStopCh    chan struct{}
	sessionSeq     uint64
	mgmtPort       int
	mgmtSecret     string
	mgmtConn       net.Conn
	stopIntent     bool
	lastSpecHash   string
	failedSpecHash string

	rateSeeded        bool
	lastByteSampleAt  time.Time
	prevSampleUp      int64
	prevSampleDown    int64
	liveUpBps         int64
	liveDownBps       int64
	lastRateUpdatedAt time.Time

	status          model.OpenVPNRuntimeStatus
	remoteServerIPs []string
}

func NewManager(store *model.Store, hintBinPath string, privileged bool, onStateChanged func()) *Manager {
	workDir := filepath.Join(store.Dir(), "openvpn-runtime")
	m := &Manager{
		store:          store,
		hintBinPath:    hintBinPath,
		workDir:        workDir,
		privileged:     privileged,
		onStateChanged: onStateChanged,
		status: model.OpenVPNRuntimeStatus{
			State: StateDisconnected,
		},
	}
	if privileged {
		CleanupPlatformSplitDNS(true)
	}
	if bin := FindBinary(hintBinPath); bin != "" {
		reapOrphanedPlatformOpenVPN(bin, workDir)
	}
	return m
}

// SetAllowUnprivilegedForTest permits spawning a mock OpenVPN process in unprivileged unit tests.
func (m *Manager) SetAllowUnprivilegedForTest(allow bool) {
	m.mu.Lock()
	m.allowUnprivilegedForTest = allow
	m.mu.Unlock()
}

// SetCustomBinaryForTest overrides the OpenVPN executable path (e.g. pointing to a mock script in unit tests).
func (m *Manager) SetCustomBinaryForTest(binPath string) {
	m.mu.Lock()
	m.customBinForTest = strings.TrimSpace(binPath)
	m.mu.Unlock()
}

func (m *Manager) resolveBinary() string {
	m.mu.Lock()
	custom := m.customBinForTest
	hint := m.hintBinPath
	m.mu.Unlock()
	if custom != "" && isValidExecutable(custom) {
		return custom
	}
	return FindBinary(hint)
}

func (m *Manager) resolveBinaryLocked() string {
	if m.customBinForTest != "" && isValidExecutable(m.customBinForTest) {
		return m.customBinForTest
	}
	return FindBinary(m.hintBinPath)
}

// ResetFailureLatch clears any auth/fatal error latch so an explicit user retry or toggle reconnects immediately.
func (m *Manager) ResetFailureLatch() {
	m.mu.Lock()
	m.failedSpecHash = ""
	m.mu.Unlock()
}

func (m *Manager) notifyStateChanged() {
	fn := m.onStateChanged
	if fn != nil {
		go fn()
	}
}

func (m *Manager) resetSpeedBaselineLocked() {
	m.rateSeeded = false
	m.lastByteSampleAt = time.Time{}
	m.prevSampleUp = 0
	m.prevSampleDown = 0
	m.liveUpBps = 0
	m.liveDownBps = 0
	m.lastRateUpdatedAt = time.Time{}
}

// RecordByteSampleForTest feeds cumulative uplink/downlink byte counters into the throughput estimator for unit tests.
func (m *Manager) RecordByteSampleForTest(upBytes, downBytes int64) {
	m.recordByteCounterSample(upBytes, downBytes)
}

func (m *Manager) recordByteCounterSample(upBytes, downBytes int64) {
	now := time.Now()
	m.stateMu.Lock()
	defer m.stateMu.Unlock()

	m.status.UpBytes = upBytes
	m.status.DownBytes = downBytes

	if !m.rateSeeded || upBytes < m.prevSampleUp || downBytes < m.prevSampleDown {
		m.liveUpBps = 0
		m.liveDownBps = 0
		if !m.rateSeeded && m.status.ConnectedSinceUnix > 0 && (upBytes > 0 || downBytes > 0) {
			elapsedMs := now.Sub(time.Unix(m.status.ConnectedSinceUnix, 0)).Milliseconds()
			if elapsedMs < 500 {
				elapsedMs = 500
			} else if elapsedMs > 5000 {
				elapsedMs = 5000
			}
			m.liveUpBps = (upBytes * 1000) / elapsedMs
			m.liveDownBps = (downBytes * 1000) / elapsedMs
		}
		m.rateSeeded = true
		m.prevSampleUp = upBytes
		m.prevSampleDown = downBytes
		m.lastByteSampleAt = now
		m.lastRateUpdatedAt = now
	} else {
		dtMs := now.Sub(m.lastByteSampleAt).Milliseconds()
		if dtMs >= 200 {
			dUp := upBytes - m.prevSampleUp
			dDown := downBytes - m.prevSampleDown
			m.liveUpBps = (dUp * 1000) / dtMs
			m.liveDownBps = (dDown * 1000) / dtMs
			m.prevSampleUp = upBytes
			m.prevSampleDown = downBytes
			m.lastByteSampleAt = now
			m.lastRateUpdatedAt = now
		}
	}
	m.status.UpBps = m.liveUpBps
	m.status.DownBps = m.liveDownBps
}

func (m *Manager) stopSpeedSamplerLocked() {
	if m.speedStopCh != nil {
		close(m.speedStopCh)
		m.speedStopCh = nil
	}
}

func (m *Manager) startSpeedSamplerLocked(seq uint64) {
	m.stopSpeedSamplerLocked()
	stopCh := make(chan struct{})
	m.speedStopCh = stopCh
	go m.runSpeedSampler(seq, stopCh)
}

func (m *Manager) runSpeedSampler(seq uint64, stopCh <-chan struct{}) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			m.mu.Lock()
			active := m.sessionSeq == seq && !m.stopIntent
			m.mu.Unlock()
			if !active {
				return
			}

			m.stateMu.Lock()
			if m.status.State != StateConnected && m.status.State != StateReconnecting {
				m.stateMu.Unlock()
				continue
			}
			upRate := m.liveUpBps
			downRate := m.liveDownBps
			if m.lastRateUpdatedAt.IsZero() || now.Sub(m.lastRateUpdatedAt) > 1800*time.Millisecond {
				upRate = 0
				downRate = 0
				m.liveUpBps = 0
				m.liveDownBps = 0
			}
			m.status.UpBps = upRate
			m.status.DownBps = downRate
			pt := model.IntranetSpeedPoint{
				Time:    now.Format("15:04:05"),
				UpBps:   upRate,
				DownBps: downRate,
			}
			if len(m.status.History) >= maxSpeedHistoryPoints {
				copy(m.status.History, m.status.History[1:])
				m.status.History[len(m.status.History)-1] = pt
			} else {
				m.status.History = append(m.status.History, pt)
			}
			m.stateMu.Unlock()
		}
	}
}

func (m *Manager) Status(cfg model.AppConfig) model.OpenVPNRuntimeStatus {
	bin := m.resolveBinary()
	ver := ""
	if bin != "" {
		ver = ProbeVersion(bin)
	}
	activeProf, hasProf := model.ResolveActiveOpenVPNProfile(cfg.OpenVPN)
	profProto := model.IntranetProtocolOpenVPN
	if hasProf {
		profProto = model.EffectiveIntranetProtocol(activeProf.Type)
	}

	m.stateMu.RLock()
	st := m.status
	if len(st.History) > 0 {
		st.History = append([]model.IntranetSpeedPoint(nil), st.History...)
	}
	m.stateMu.RUnlock()

	if st.Protocol == "" {
		st.Protocol = profProto
	}
	if st.Protocol == model.IntranetProtocolWireGuard || st.Protocol == model.IntranetProtocolSSH {
		st.Available = true
	} else {
		st.Available = bin != ""
	}
	st.Version = ver
	st.Enabled = cfg.OpenVPN.Enabled && hasProf
	if st.ActiveProfileID == "" && hasProf {
		st.ActiveProfileID = activeProf.ID
		st.ActiveProfileName = activeProf.Name
		st.Protocol = profProto
	}
	if st.State == "" {
		st.State = StateDisconnected
	}
	return st
}

// ActiveVPNTunnelInfo returns a netenv.VPNTunnelInfo and any remote server /32 CIDRs
// when the managed intranet tunnel (OpenVPN, WireGuard, or SSH Bastion) is actively connected.
func (m *Manager) ActiveVPNTunnelInfo() (vt netenv.VPNTunnelInfo, serverCIDRs []string, ok bool) {
	m.stateMu.RLock()
	st := m.status
	remotes := append([]string(nil), m.remoteServerIPs...)
	m.stateMu.RUnlock()

	if st.State != StateConnected || strings.TrimSpace(st.Interface) == "" {
		return netenv.VPNTunnelInfo{}, nil, false
	}
	proto := model.EffectiveIntranetProtocol(st.Protocol)
	owner := "内网专网"
	if strings.TrimSpace(st.ActiveProfileName) != "" {
		owner = "内网专网 " + strings.TrimSpace(st.ActiveProfileName)
	}
	ownerPath := ""
	if proto == model.IntranetProtocolOpenVPN {
		ownerPath = m.resolveBinary()
	}
	vt = netenv.VPNTunnelInfo{
		Interface:      st.Interface,
		Protocol:       proto,
		OwnerName:      owner,
		OwnerPath:      ownerPath,
		LocalSOCKSPort: st.LocalProxyPort,
		LocalDNSPort:   st.LocalDNSPort,
		Routes:         append([]string(nil), st.EffectiveRoutes...),
		DNSServers:     append([]string(nil), st.DNSServers...),
		DNSDomains:     append([]string(nil), st.DNSDomains...),
	}
	seenCIDR := map[string]bool{}
	for _, rawIP := range remotes {
		if ip := net.ParseIP(strings.TrimSpace(rawIP)).To4(); ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
			c := ip.String() + "/32"
			if !seenCIDR[c] {
				seenCIDR[c] = true
				serverCIDRs = append(serverCIDRs, c)
			}
		}
	}
	if host := extractIPv4FromServerAddr(st.ServerAddr); host != "" {
		if ip := net.ParseIP(host).To4(); ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
			c := ip.String() + "/32"
			if !seenCIDR[c] {
				seenCIDR[c] = true
				serverCIDRs = append(serverCIDRs, c)
			}
		}
	}
	return vt, serverCIDRs, true
}

func extractIPv4FromServerAddr(addr string) string {
	s := strings.TrimSpace(addr)
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	if ip := net.ParseIP(strings.Trim(s, "[]")).To4(); ip != nil {
		return ip.String()
	}
	return ""
}

func pickFreeMgmtPort() (int, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	addr, _ := ln.Addr().(*net.TCPAddr)
	port := 0
	if addr != nil {
		port = addr.Port
	}
	_ = ln.Close()
	if port <= 0 {
		return 0, fmt.Errorf("无法分配本地管理端口")
	}
	return port, nil
}

func quoteOVPNPath(p string) string {
	slashed := filepath.ToSlash(p)
	escaped := strings.ReplaceAll(slashed, `"`, `\"`)
	return `"` + escaped + `"`
}

func computeSpecHash(binPath string, prof model.OpenVPNProfile, sanitized string) string {
	h := sha256.New()
	_, _ = io.WriteString(h, binPath+"\x00"+prof.ID+"\x00"+sanitized+"\x00")
	_, _ = io.WriteString(h, model.EffectiveOpenVPNRoutePolicy(prof.RoutePolicy)+"\x00")
	_, _ = io.WriteString(h, strings.Join(prof.ExtraCIDRs, ",")+"\x00")
	_, _ = io.WriteString(h, strings.Join(prof.ExtraDomains, ",")+"\x00")
	_, _ = io.WriteString(h, prof.Username+"\x00"+prof.Password+"\x00"+prof.KeyPassphrase)
	return hex.EncodeToString(h.Sum(nil))
}

func mergeUniqueStrings(slices ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, sl := range slices {
		for _, v := range sl {
			t := strings.TrimSpace(v)
			if t == "" {
				continue
			}
			key := strings.ToLower(t)
			if !seen[key] {
				seen[key] = true
				out = append(out, t)
			}
		}
	}
	return out
}

// Apply reconciles the running intranet tunnel (OpenVPN, WireGuard, or SSH Bastion) with cfg.OpenVPN.
func (m *Manager) Apply(cfg model.AppConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	model.NormalizeOpenVPNConfig(&cfg.OpenVPN)
	prof, hasProf := model.ResolveActiveOpenVPNProfile(cfg.OpenVPN)
	if !cfg.OpenVPN.Enabled || !hasProf {
		m.stopLocked()
		m.failedSpecHash = ""
		m.stateMu.Lock()
		m.status = model.OpenVPNRuntimeStatus{
			Enabled: false,
			State:   StateDisconnected,
		}
		if hasProf {
			m.status.Protocol = model.EffectiveIntranetProtocol(prof.Type)
			m.status.ActiveProfileID = prof.ID
			m.status.ActiveProfileName = prof.Name
		}
		m.remoteServerIPs = nil
		m.stateMu.Unlock()
		return nil
	}

	switch model.EffectiveIntranetProtocol(prof.Type) {
	case model.IntranetProtocolWireGuard:
		return m.applyWireGuardLocked(prof)
	case model.IntranetProtocolSSH:
		return m.applySSHLocked(prof)
	default:
		return m.applyOpenVPNLocked(prof)
	}
}

func (m *Manager) applyWireGuardLocked(prof model.OpenVPNProfile) error {
	rawPayload, err := m.store.ReadWireGuardPayload(prof.ID)
	if err != nil {
		m.stopLocked()
		m.stateMu.Lock()
		m.status = model.OpenVPNRuntimeStatus{
			Protocol:          model.IntranetProtocolWireGuard,
			Enabled:           true,
			State:             StateError,
			ActiveProfileID:   prof.ID,
			ActiveProfileName: prof.Name,
			LastError:         "读取 WireGuard 配置文件失败: " + err.Error(),
		}
		m.stateMu.Unlock()
		return nil
	}

	parsed, err := ParseAndSanitizeWireGuard(rawPayload)
	if err != nil {
		m.stopLocked()
		m.stateMu.Lock()
		m.status = model.OpenVPNRuntimeStatus{
			Protocol:          model.IntranetProtocolWireGuard,
			Enabled:           true,
			State:             StateError,
			ActiveProfileID:   prof.ID,
			ActiveProfileName: prof.Name,
			LastError:         err.Error(),
		}
		m.stateMu.Unlock()
		return nil
	}

	specHash := computeSpecHash("wireguard", prof, parsed.SanitizedContent)
	if m.wgSess != nil && m.lastSpecHash == specHash {
		m.stateMu.RLock()
		curState := m.status.State
		m.stateMu.RUnlock()
		if curState == StateConnected || curState == StateConnecting {
			return nil
		}
	}
	if m.failedSpecHash != "" && m.failedSpecHash == specHash {
		return nil
	}

	m.stopLocked()
	m.sessionSeq++
	seq := m.sessionSeq

	routePolicy := model.EffectiveOpenVPNRoutePolicy(prof.RoutePolicy)
	effRoutes := append([]string(nil), parsed.SplitRoutes...)
	if routePolicy == model.OpenVPNRoutePolicyFull && parsed.HasDefaultRoute {
		effRoutes = mergeUniqueStrings(effRoutes, []string{"0.0.0.0/1", "128.0.0.0/1"}, prof.ExtraCIDRs)
	} else {
		effRoutes = mergeUniqueStrings(effRoutes, prof.ExtraCIDRs)
	}
	effDomains := mergeUniqueStrings(model.ToASCIIDomainSlice(parsed.DNSDomains), model.ToASCIIDomainSlice(prof.ExtraDomains))

	sess, remoteIPs, startErr := startWireGuardSession(parsed, func(txBytes, rxBytes, hsUnix int64) {
		m.mu.Lock()
		current := m.sessionSeq == seq
		m.mu.Unlock()
		if !current {
			return
		}
		if hsUnix > 0 {
			m.stateMu.Lock()
			m.status.HandshakeAt = time.Unix(hsUnix, 0).Format("15:04:05")
			m.stateMu.Unlock()
		}
		m.recordByteCounterSample(txBytes, rxBytes)
	})
	if startErr != nil {
		m.failedSpecHash = specHash
		m.stateMu.Lock()
		m.status = model.OpenVPNRuntimeStatus{
			Protocol:          model.IntranetProtocolWireGuard,
			Enabled:           true,
			State:             StateError,
			ActiveProfileID:   prof.ID,
			ActiveProfileName: prof.Name,
			LastError:         startErr.Error(),
		}
		m.stateMu.Unlock()
		return nil
	}

	now := time.Now()
	m.wgSess = sess
	m.stopIntent = false
	m.lastSpecHash = specHash

	m.stateMu.Lock()
	m.resetSpeedBaselineLocked()
	m.status = model.OpenVPNRuntimeStatus{
		Available:              true,
		Protocol:               model.IntranetProtocolWireGuard,
		Enabled:                true,
		State:                  StateConnected,
		ActiveProfileID:        prof.ID,
		ActiveProfileName:      prof.Name,
		Interface:              "wg0",
		LocalProxyPort:         sess.SOCKSPort(),
		LocalDNSPort:           sess.DNSPort(),
		VirtualIP:              parsed.PrimaryIPv4,
		ServerAddr:             net.JoinHostPort(parsed.Server, strconv.Itoa(parsed.Port)),
		ConnectedSinceUnix:     now.Unix(),
		ConnectedAt:            now.Format("15:04:05"),
		PushedRoutes:           parsed.SplitRoutes,
		EffectiveRoutes:        effRoutes,
		DNSServers:             parsed.DNSServers,
		DNSDomains:             effDomains,
		IgnoredRedirectGateway: parsed.HasDefaultRoute && routePolicy == model.OpenVPNRoutePolicySplit,
	}
	m.remoteServerIPs = remoteIPs
	m.stateMu.Unlock()
	m.startSpeedSamplerLocked(seq)
	return nil
}

func (m *Manager) applySSHLocked(prof model.OpenVPNProfile) error {
	authType := model.EffectiveSSHAuthType(prof.SSHAuthType)
	var rawKey string
	if authType == model.SSHAuthTypeKey {
		b, err := m.store.ReadSSHKeyPayload(prof.ID)
		if err != nil {
			m.stopLocked()
			m.stateMu.Lock()
			m.status = model.OpenVPNRuntimeStatus{
				Protocol:          model.IntranetProtocolSSH,
				Enabled:           true,
				State:             StateAuthFailed,
				ActiveProfileID:   prof.ID,
				ActiveProfileName: prof.Name,
				LastError:         "未找到已保存的 SSH 私钥，请重新上传或粘贴私钥",
			}
			m.stateMu.Unlock()
			return nil
		}
		rawKey = b
	}

	specSeed := fmt.Sprintf("ssh\x00%s\x00%s\x00%d", authType, prof.Server, prof.Port)
	specHash := computeSpecHash(specSeed, prof, rawKey)
	if m.sshSess != nil && m.lastSpecHash == specHash {
		m.stateMu.RLock()
		curState := m.status.State
		m.stateMu.RUnlock()
		if curState != StateAuthFailed && curState != StateError && curState != StateDisconnected {
			return nil
		}
	}
	if m.failedSpecHash != "" && m.failedSpecHash == specHash {
		return nil
	}

	m.stopLocked()
	m.sessionSeq++
	seq := m.sessionSeq

	routePolicy := model.EffectiveOpenVPNRoutePolicy(prof.RoutePolicy)
	var effRoutes []string
	if routePolicy == model.OpenVPNRoutePolicyFull {
		effRoutes = mergeUniqueStrings([]string{"0.0.0.0/1", "128.0.0.0/1"}, prof.ExtraCIDRs)
	} else {
		effRoutes = append([]string(nil), prof.ExtraCIDRs...)
	}
	effDomains := model.ToASCIIDomainSlice(prof.ExtraDomains)
	srvAddr := net.JoinHostPort(strings.Trim(strings.TrimSpace(prof.Server), "[]"), strconv.Itoa(prof.Port))

	cb := sshSessionCallbacks{
		onConnecting: func() {
			m.mu.Lock()
			if m.sessionSeq != seq {
				m.mu.Unlock()
				return
			}
			m.mu.Unlock()
			m.stateMu.Lock()
			if m.status.State != StateConnected && m.status.State != StateReconnecting {
				m.status.State = StateConnecting
			}
			m.stateMu.Unlock()
		},
		onConnected: func(remoteIPv4, hostFingerprint string) {
			m.mu.Lock()
			if m.sessionSeq != seq {
				m.mu.Unlock()
				return
			}
			m.failedSpecHash = ""
			sess := m.sshSess
			m.mu.Unlock()

			now := time.Now()
			proxyPort := 0
			if sess != nil {
				proxyPort = sess.SOCKSPort()
			}
			m.stateMu.Lock()
			wasConnected := m.status.State == StateConnected
			m.status.State = StateConnected
			m.status.Interface = "ssh0"
			m.status.LocalProxyPort = proxyPort
			m.status.SSHFingerprint = hostFingerprint
			m.status.LastError = ""
			if !wasConnected {
				m.status.ConnectedSinceUnix = now.Unix()
				m.status.ConnectedAt = now.Format("15:04:05")
			}
			if remoteIPv4 != "" {
				already := false
				for _, ip := range m.remoteServerIPs {
					if ip == remoteIPv4 {
						already = true
						break
					}
				}
				if !already {
					m.remoteServerIPs = append(m.remoteServerIPs, remoteIPv4)
				}
			}
			m.stateMu.Unlock()
			m.notifyStateChanged()
		},
		onReconnect: func(lastErr string) {
			m.mu.Lock()
			if m.sessionSeq != seq {
				m.mu.Unlock()
				return
			}
			m.mu.Unlock()
			var wasConn bool
			m.stateMu.Lock()
			wasConn = m.status.State == StateConnected
			m.status.State = StateReconnecting
			m.status.LastError = lastErr
			m.stateMu.Unlock()
			if wasConn {
				m.notifyStateChanged()
			}
		},
		onAuthFailed: func(errMsg string) {
			m.mu.Lock()
			if m.sessionSeq != seq {
				m.mu.Unlock()
				return
			}
			m.failedSpecHash = specHash
			m.mu.Unlock()
			var wasConn bool
			m.stateMu.Lock()
			wasConn = m.status.State == StateConnected
			m.status.State = StateAuthFailed
			m.status.LastError = errMsg
			m.stateMu.Unlock()
			if wasConn {
				m.notifyStateChanged()
			}
		},
		onFatalError: func(errMsg string) {
			m.mu.Lock()
			if m.sessionSeq != seq {
				m.mu.Unlock()
				return
			}
			m.failedSpecHash = specHash
			m.mu.Unlock()
			var wasConn bool
			m.stateMu.Lock()
			wasConn = m.status.State == StateConnected
			m.status.State = StateError
			m.status.LastError = errMsg
			m.stateMu.Unlock()
			if wasConn {
				m.notifyStateChanged()
			}
		},
		onTelemetry: func(upBytes, downBytes int64) {
			m.mu.Lock()
			if m.sessionSeq != seq {
				m.mu.Unlock()
				return
			}
			m.mu.Unlock()
			m.recordByteCounterSample(upBytes, downBytes)
		},
	}

	sess, startErr := startSSHSession(prof, rawKey, cb)
	if startErr != nil {
		state := StateError
		if isSSHCredError(startErr) {
			state = StateAuthFailed
		}
		m.failedSpecHash = specHash
		m.stateMu.Lock()
		m.status = model.OpenVPNRuntimeStatus{
			Available:         true,
			Protocol:          model.IntranetProtocolSSH,
			Enabled:           true,
			State:             state,
			ActiveProfileID:   prof.ID,
			ActiveProfileName: prof.Name,
			ServerAddr:        srvAddr,
			LastError:         startErr.Error(),
		}
		m.stateMu.Unlock()
		return nil
	}

	m.sshSess = sess
	m.stopIntent = false
	m.lastSpecHash = specHash

	m.stateMu.Lock()
	m.resetSpeedBaselineLocked()
	// Preserve StateConnected if fast loopback SSH handshake already completed before stateMu was acquired
	if m.status.ActiveProfileID != prof.ID || (m.status.State != StateConnected && m.status.State != StateAuthFailed && m.status.State != StateError) {
		m.status = model.OpenVPNRuntimeStatus{
			Available:         true,
			Protocol:          model.IntranetProtocolSSH,
			Enabled:           true,
			State:             StateConnecting,
			ActiveProfileID:   prof.ID,
			ActiveProfileName: prof.Name,
			Interface:         "ssh0",
			LocalProxyPort:    sess.SOCKSPort(),
			ServerAddr:        srvAddr,
			EffectiveRoutes:   effRoutes,
			DNSDomains:        effDomains,
		}
		m.remoteServerIPs = nil
	} else {
		m.status.Protocol = model.IntranetProtocolSSH
		m.status.EffectiveRoutes = effRoutes
		m.status.DNSDomains = effDomains
		m.status.LocalProxyPort = sess.SOCKSPort()
	}
	m.stateMu.Unlock()
	m.startSpeedSamplerLocked(seq)
	return nil
}

func (m *Manager) applyOpenVPNLocked(prof model.OpenVPNProfile) error {
	binPath := m.resolveBinaryLocked()
	if binPath == "" {
		m.stopLocked()
		m.stateMu.Lock()
		m.status = model.OpenVPNRuntimeStatus{
			Enabled:           true,
			State:             StateError,
			ActiveProfileID:   prof.ID,
			ActiveProfileName: prof.Name,
			LastError:         "未找到内置 OpenVPN 引擎组件: xyhomeip-openvpn",
		}
		m.stateMu.Unlock()
		return nil
	}

	if !m.privileged && !m.allowUnprivilegedForTest && !netenv.IsPrivileged() {
		m.stopLocked()
		m.stateMu.Lock()
		m.status = model.OpenVPNRuntimeStatus{
			Enabled:           true,
			State:             StateError,
			ActiveProfileID:   prof.ID,
			ActiveProfileName: prof.Name,
			LastError:         "开启内网专网需要先完成系统授权，以创建虚拟网卡与专网路由",
		}
		m.stateMu.Unlock()
		return nil
	}

	rawPayload, err := m.store.ReadOpenVPNPayload(prof.ID)
	if err != nil {
		m.stopLocked()
		m.stateMu.Lock()
		m.status = model.OpenVPNRuntimeStatus{
			Enabled:           true,
			State:             StateError,
			ActiveProfileID:   prof.ID,
			ActiveProfileName: prof.Name,
			LastError:         "读取专网配置文件失败: " + err.Error(),
		}
		m.stateMu.Unlock()
		return nil
	}

	parsed, err := ParseAndSanitizeOVPN(rawPayload, "")
	if err != nil {
		m.stopLocked()
		m.stateMu.Lock()
		m.status = model.OpenVPNRuntimeStatus{
			Enabled:           true,
			State:             StateError,
			ActiveProfileID:   prof.ID,
			ActiveProfileName: prof.Name,
			LastError:         err.Error(),
		}
		m.stateMu.Unlock()
		return nil
	}

	if parsed.NeedsUserPass && strings.TrimSpace(prof.Username) == "" {
		m.stopLocked()
		m.stateMu.Lock()
		m.status = model.OpenVPNRuntimeStatus{
			Enabled:           true,
			State:             StateAuthFailed,
			ActiveProfileID:   prof.ID,
			ActiveProfileName: prof.Name,
			LastError:         "该专网配置需要输入账号与密码",
		}
		m.stateMu.Unlock()
		return nil
	}
	if parsed.NeedsKeyPass && strings.TrimSpace(prof.KeyPassphrase) == "" {
		m.stopLocked()
		m.stateMu.Lock()
		m.status = model.OpenVPNRuntimeStatus{
			Enabled:           true,
			State:             StateAuthFailed,
			ActiveProfileID:   prof.ID,
			ActiveProfileName: prof.Name,
			LastError:         "该专网私钥已加密，请输入私钥解密口令",
		}
		m.stateMu.Unlock()
		return nil
	}

	specPayload := parsed.SanitizedContent + "\x00" + parsed.DataCiphers + "\x00" + parsed.DataCiphersFallback
	specHash := computeSpecHash(binPath, prof, specPayload)
	if m.proc != nil && m.lastSpecHash == specHash {
		m.stateMu.RLock()
		curState := m.status.State
		m.stateMu.RUnlock()
		if curState != StateAuthFailed && curState != StateError && curState != StateDisconnected {
			return nil
		}
	}
	if m.failedSpecHash != "" && m.failedSpecHash == specHash {
		// Prevent 3-second background Reconcile loop from hammering VPN server after a fatal/auth error
		return nil
	}

	m.stopLocked()

	if err := os.MkdirAll(m.workDir, 0o700); err != nil {
		return err
	}
	m.cleanupCredentialFilesLocked()

	mgmtPort, err := pickFreeMgmtPort()
	if err != nil {
		return err
	}
	secBytes := make([]byte, 16)
	_, _ = rand.Read(secBytes)
	mgmtSecret := hex.EncodeToString(secBytes)
	mgmtPwPath := filepath.Join(m.workDir, "mgmt-pw.txt")
	if err := os.WriteFile(mgmtPwPath, []byte(mgmtSecret+"\n"), 0o600); err != nil {
		return err
	}

	routePolicy := model.EffectiveOpenVPNRoutePolicy(prof.RoutePolicy)
	var runtimeCfg strings.Builder
	runtimeCfg.WriteString(strings.TrimSpace(parsed.SanitizedContent))
	runtimeCfg.WriteByte('\n')

	for _, d := range platformDeviceDirectives() {
		runtimeCfg.WriteString(d)
		runtimeCfg.WriteByte('\n')
	}

	for _, cd := range BuildRuntimeCipherDirectives(binPath, parsed) {
		runtimeCfg.WriteString(cd + "\n")
	}

	runtimeCfg.WriteString("pull-filter ignore \"ifconfig-ipv6\"\n")
	runtimeCfg.WriteString("pull-filter ignore \"route-ipv6\"\n")
	runtimeCfg.WriteString("pull-filter ignore \"block-outside-dns\"\n")
	if routePolicy == model.OpenVPNRoutePolicySplit {
		runtimeCfg.WriteString("pull-filter ignore \"redirect-gateway\"\n")
		runtimeCfg.WriteString("pull-filter ignore \"redirect-private\"\n")
	}

	for _, cidr := range prof.ExtraCIDRs {
		if netIP, maskIP, ok := CIDRToNetworkAndMask(cidr); ok {
			runtimeCfg.WriteString(fmt.Sprintf("route %s %s vpn_gateway\n", netIP, maskIP))
		}
	}

	if parsed.NeedsUserPass {
		authPath := filepath.Join(m.workDir, "auth.txt")
		authContent := strings.TrimSpace(prof.Username) + "\n" + prof.Password + "\n"
		if err := os.WriteFile(authPath, []byte(authContent), 0o600); err != nil {
			return err
		}
		runtimeCfg.WriteString("auth-user-pass " + quoteOVPNPath(authPath) + "\n")
		runtimeCfg.WriteString("auth-nocache\n")
	}
	if parsed.NeedsKeyPass {
		askPath := filepath.Join(m.workDir, "askpass.txt")
		if err := os.WriteFile(askPath, []byte(prof.KeyPassphrase+"\n"), 0o600); err != nil {
			return err
		}
		runtimeCfg.WriteString("askpass " + quoteOVPNPath(askPath) + "\n")
	}

	runtimeCfg.WriteString(fmt.Sprintf("management 127.0.0.1 %d %s\n", mgmtPort, quoteOVPNPath(mgmtPwPath)))
	runtimeCfg.WriteString("management-log-cache 200\n")
	runtimeCfg.WriteString("verb 3\n")

	activeCfgPath := filepath.Join(m.workDir, "active.ovpn")
	if err := os.WriteFile(activeCfgPath, []byte(runtimeCfg.String()), 0o600); err != nil {
		return err
	}

	var preResolvedRemotes []string
	for _, rh := range parsed.RemoteHosts {
		if ip := net.ParseIP(rh).To4(); ip != nil {
			preResolvedRemotes = append(preResolvedRemotes, ip.String())
		}
	}

	proc, startErr := startPlatformOpenVPN(binPath, activeCfgPath, m.workDir)
	if startErr != nil {
		m.cleanupCredentialFilesLocked()
		m.failedSpecHash = specHash
		m.stateMu.Lock()
		m.status = model.OpenVPNRuntimeStatus{
			Enabled:           true,
			State:             StateError,
			ActiveProfileID:   prof.ID,
			ActiveProfileName: prof.Name,
			LastError:         "启动专网引擎失败: " + startErr.Error(),
		}
		m.stateMu.Unlock()
		return nil
	}

	m.sessionSeq++
	seq := m.sessionSeq
	m.proc = proc
	m.mgmtPort = mgmtPort
	m.mgmtSecret = mgmtSecret
	m.stopIntent = false
	m.lastSpecHash = specHash

	initIface := defaultPlatformAdapterName()
	initDomains := model.ToASCIIDomainSlice(prof.ExtraDomains)
	initRoutes := append([]string(nil), prof.ExtraCIDRs...)
	m.stateMu.Lock()
	m.resetSpeedBaselineLocked()
	m.status = model.OpenVPNRuntimeStatus{
		Protocol:          model.IntranetProtocolOpenVPN,
		Enabled:           true,
		State:             StateConnecting,
		ActiveProfileID:   prof.ID,
		ActiveProfileName: prof.Name,
		Interface:         initIface,
		ServerAddr:        fmt.Sprintf("%s:%d", parsed.Server, parsed.Port),
		EffectiveRoutes:   initRoutes,
		DNSDomains:        initDomains,
	}
	m.remoteServerIPs = preResolvedRemotes
	m.stateMu.Unlock()
	m.startSpeedSamplerLocked(seq)

	mgmtDone := make(chan struct{})
	go m.watchProcessLifecycle(seq, proc, specHash, mgmtDone)
	go m.runManagementLoop(seq, mgmtPort, mgmtSecret, prof, routePolicy, specHash, mgmtDone)
	return nil
}

// TriggerReconnect signals a running intranet tunnel to re-establish transport after a physical Wi-Fi/NIC switch.
func (m *Manager) TriggerReconnect() {
	m.mu.Lock()
	conn := m.mgmtConn
	wgS := m.wgSess
	sshS := m.sshSess
	m.mu.Unlock()
	if conn != nil {
		_ = conn.SetWriteDeadline(time.Now().Add(800 * time.Millisecond))
		_, _ = io.WriteString(conn, "signal SIGUSR1\r\n")
		_ = conn.SetWriteDeadline(time.Time{})
	}
	if wgS != nil {
		wgS.TriggerKeepalive()
	}
	if sshS != nil {
		sshS.TriggerReconnect()
	}
}

// Stop terminates any managed intranet tunnel and cleans up OS Split-DNS and virtual adapter handles.
func (m *Manager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked()
	m.lastSpecHash = ""
	m.stateMu.Lock()
	m.resetSpeedBaselineLocked()
	m.status.Enabled = false
	m.status.State = StateDisconnected
	m.status.LocalProxyPort = 0
	m.status.LocalDNSPort = 0
	m.status.UpBytes = 0
	m.status.DownBytes = 0
	m.status.UpBps = 0
	m.status.DownBps = 0
	m.status.History = nil
	m.remoteServerIPs = nil
	m.stateMu.Unlock()
}

func (m *Manager) cleanupCredentialFilesLocked() {
	for _, name := range []string{"auth.txt", "askpass.txt", "mgmt-pw.txt", "active.ovpn", "openvpn-runtime.log"} {
		_ = os.Remove(filepath.Join(m.workDir, name))
	}
}

func (m *Manager) stopLocked() {
	m.stopIntent = true
	m.stopSpeedSamplerLocked()
	conn := m.mgmtConn
	m.mgmtConn = nil
	proc := m.proc
	m.proc = nil
	wgS := m.wgSess
	m.wgSess = nil
	sshS := m.sshSess
	m.sshSess = nil

	if conn != nil {
		_ = conn.SetWriteDeadline(time.Now().Add(400 * time.Millisecond))
		_, _ = io.WriteString(conn, "signal SIGTERM\r\n")
		_ = conn.Close()
	}
	if proc != nil {
		proc.StopGracefully(1600 * time.Millisecond)
	}
	if wgS != nil {
		wgS.Close()
	}
	if sshS != nil {
		sshS.Close()
	}
	if m.privileged {
		CleanupPlatformSplitDNS(true)
	}
	m.cleanupCredentialFilesLocked()
}

func (m *Manager) watchProcessLifecycle(seq uint64, proc *platformProcess, specHash string, mgmtDone <-chan struct{}) {
	err := proc.Wait()

	m.mu.Lock()
	intentional := m.stopIntent
	m.mu.Unlock()

	if !intentional && mgmtDone != nil {
		select {
		case <-mgmtDone:
		case <-time.After(180 * time.Millisecond):
		}
	}

	rawOutput := proc.Output()
	proc.KillAndCleanup()

	m.mu.Lock()
	isCurrent := m.sessionSeq == seq
	intentional = m.stopIntent
	if isCurrent {
		m.stopSpeedSamplerLocked()
		m.proc = nil
		if m.mgmtConn != nil {
			_ = m.mgmtConn.Close()
			m.mgmtConn = nil
		}
		if m.privileged {
			CleanupPlatformSplitDNS(true)
		}
		m.cleanupCredentialFilesLocked()
	}
	m.mu.Unlock()

	if !isCurrent {
		return
	}

	diagState, diagMsg := ExtractFatalOpenVPNError(rawOutput)

	needNotify := false
	m.stateMu.Lock()
	wasConnected := m.status.State == StateConnected
	m.status.UpBps = 0
	m.status.DownBps = 0
	if intentional {
		m.status.State = StateDisconnected
	} else {
		if m.status.State != StateAuthFailed && m.status.State != StateError {
			if diagState == StateAuthFailed {
				m.status.State = StateAuthFailed
			} else {
				m.status.State = StateError
			}
			m.mu.Lock()
			m.failedSpecHash = specHash
			m.mu.Unlock()
		}
		if m.status.LastError == "" {
			if diagMsg != "" {
				m.status.LastError = diagMsg
				if diagState == StateAuthFailed {
					m.status.State = StateAuthFailed
				}
			} else if err != nil {
				m.status.LastError = "专网连接进程已退出: " + SanitizeDynamicUIErrorText(err.Error())
			} else {
				m.status.LastError = "专网连接已断开"
			}
		}
	}
	if wasConnected {
		needNotify = true
	}
	m.stateMu.Unlock()

	if needNotify {
		m.notifyStateChanged()
	}
}

func (m *Manager) runManagementLoop(
	seq uint64,
	port int,
	secret string,
	prof model.OpenVPNProfile,
	routePolicy string,
	specHash string,
	mgmtDone chan<- struct{},
) {
	defer close(mgmtDone)
	var conn net.Conn
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		aborted := m.sessionSeq != seq || m.stopIntent
		m.mu.Unlock()
		if aborted {
			return
		}
		c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 350*time.Millisecond)
		if err == nil {
			conn = c
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if conn == nil {
		return
	}

	m.mu.Lock()
	if m.sessionSeq != seq || m.stopIntent {
		m.mu.Unlock()
		_ = conn.Close()
		return
	}
	m.mgmtConn = conn
	m.mu.Unlock()

	defer func() {
		_ = conn.Close()
		m.mu.Lock()
		if m.mgmtConn == conn {
			m.mgmtConn = nil
		}
		m.mu.Unlock()
	}()

	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if secret != "" {
		_, _ = io.WriteString(conn, secret+"\r\n")
	}
	_, _ = io.WriteString(conn, "log on all\r\nstate on all\r\nbytecount 1\r\n")
	_ = conn.SetWriteDeadline(time.Time{})

	extraDomainsASCII := model.ToASCIIDomainSlice(prof.ExtraDomains)
	extraCIDRs := append([]string(nil), prof.ExtraCIDRs...)

	reader := bufio.NewReaderSize(conn, 32*1024)
	for {
		lineRaw, err := reader.ReadString('\n')
		if len(lineRaw) > 0 {
			line := strings.TrimRight(lineRaw, "\r\n")
			// Strip optional initial "ENTER PASSWORD:" prompt prefix emitted without newline
			if strings.HasPrefix(line, "ENTER PASSWORD:") {
				line = strings.TrimPrefix(line, "ENTER PASSWORD:")
			}
			m.handleManagementLine(seq, conn, line, routePolicy, extraCIDRs, extraDomainsASCII, specHash)
		}
		if err != nil {
			return
		}
	}
}

func (m *Manager) handleManagementLine(
	seq uint64,
	conn net.Conn,
	line string,
	routePolicy string,
	extraCIDRs []string,
	extraDomains []string,
	specHash string,
) {
	m.mu.Lock()
	if m.sessionSeq != seq {
		m.mu.Unlock()
		return
	}
	priv := m.privileged
	m.mu.Unlock()

	switch {
	case strings.HasPrefix(line, ">BYTECOUNT:"):
		rest := strings.TrimPrefix(line, ">BYTECOUNT:")
		inStr, outStr, ok := strings.Cut(rest, ",")
		if !ok {
			return
		}
		inB, err1 := strconv.ParseInt(strings.TrimSpace(inStr), 10, 64)
		outB, err2 := strconv.ParseInt(strings.TrimSpace(outStr), 10, 64)
		if err1 == nil && err2 == nil {
			m.recordByteCounterSample(outB, inB)
		}

	case strings.HasPrefix(line, ">LOG:"):
		// Format: >LOG:<unix>,<flags>,<message>
		rest := strings.TrimPrefix(line, ">LOG:")
		_, after1, ok1 := strings.Cut(rest, ",")
		if !ok1 {
			return
		}
		_, msg, ok2 := strings.Cut(after1, ",")
		if !ok2 {
			return
		}
		m.handleLogMessage(conn, msg, routePolicy, extraCIDRs, extraDomains, specHash, priv)

	case strings.HasPrefix(line, ">STATE:"):
		// Format: >STATE:<unix>,<name>,<desc>,<vip>,<remoteAddr>,<remotePort>,...
		rest := strings.TrimPrefix(line, ">STATE:")
		parts := strings.Split(rest, ",")
		if len(parts) < 2 {
			return
		}
		stateName := strings.ToUpper(strings.TrimSpace(parts[1]))
		var vip, remoteIP, remotePort string
		if len(parts) >= 4 {
			vip = strings.TrimSpace(parts[3])
		}
		if len(parts) >= 5 {
			remoteIP = strings.TrimSpace(parts[4])
		}
		if len(parts) >= 6 {
			remotePort = strings.TrimSpace(parts[5])
		}
		m.handleStateTransition(stateName, vip, remoteIP, remotePort, priv)
	}
}

func (m *Manager) handleLogMessage(
	conn net.Conn,
	msg string,
	routePolicy string,
	extraCIDRs []string,
	extraDomains []string,
	specHash string,
	privileged bool,
) {
	trimmed := strings.TrimSpace(msg)
	if trimmed == "" {
		return
	}

	if idx := strings.Index(trimmed, "Opened utun device "); idx >= 0 {
		fields := strings.Fields(trimmed[idx+len("Opened utun device "):])
		if len(fields) > 0 && strings.HasPrefix(fields[0], "utun") {
			m.stateMu.Lock()
			m.status.Interface = fields[0]
			wasConn := m.status.State == StateConnected
			m.stateMu.Unlock()
			if wasConn {
				m.notifyStateChanged()
			}
		}
		return
	}

	if strings.Contains(trimmed, "PUSH_REPLY") {
		pushed := ParsePushReplyOptions(trimmed)
		effRoutes := append([]string(nil), pushed.Routes...)
		if routePolicy == model.OpenVPNRoutePolicyFull && pushed.HasRedirectGateway {
			effRoutes = mergeUniqueStrings(effRoutes, []string{"0.0.0.0/1", "128.0.0.0/1"}, extraCIDRs)
		} else {
			effRoutes = mergeUniqueStrings(effRoutes, extraCIDRs)
		}
		effDomains := mergeUniqueStrings(pushed.DNSDomains, extraDomains)

		var syncIface string
		var syncDNS []string
		shouldSync := false

		m.stateMu.Lock()
		if pushed.VirtualIP != "" {
			m.status.VirtualIP = pushed.VirtualIP
		}
		if pushed.GatewayIP != "" {
			m.status.GatewayIP = pushed.GatewayIP
		}
		m.status.PushedRoutes = pushed.Routes
		m.status.EffectiveRoutes = effRoutes
		m.status.DNSServers = pushed.DNSServers
		m.status.DNSDomains = effDomains
		m.status.IgnoredRedirectGateway = pushed.HasRedirectGateway && routePolicy == model.OpenVPNRoutePolicySplit
		if m.status.State == StateConnected {
			shouldSync = true
			syncIface = m.status.Interface
			syncDNS = append([]string(nil), m.status.DNSServers...)
		}
		m.stateMu.Unlock()

		if shouldSync {
			if privileged {
				SyncPlatformSplitDNS(true, syncIface, effDomains, syncDNS)
			}
			m.notifyStateChanged()
		}
		return
	}

	if strings.Contains(trimmed, "AUTH_FAILED") {
		m.mu.Lock()
		m.failedSpecHash = specHash
		m.mu.Unlock()

		m.stateMu.Lock()
		m.status.State = StateAuthFailed
		m.status.LastError = "服务端拒绝认证: AUTH_FAILED，请检查专网账号密码或客户端证书"
		m.stateMu.Unlock()

		_ = conn.SetWriteDeadline(time.Now().Add(400 * time.Millisecond))
		_, _ = io.WriteString(conn, "signal SIGTERM\r\n")
		return
	}

	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "private key password verification failed") ||
		strings.Contains(lower, "cannot load private key") ||
		strings.Contains(lower, "bad decrypt") {
		m.mu.Lock()
		m.failedSpecHash = specHash
		m.mu.Unlock()

		m.stateMu.Lock()
		m.status.State = StateAuthFailed
		m.status.LastError = "客户端私钥解密失败，请核对私钥口令"
		m.stateMu.Unlock()

		_ = conn.SetWriteDeadline(time.Now().Add(400 * time.Millisecond))
		_, _ = io.WriteString(conn, "signal SIGTERM\r\n")
		return
	}

	if strings.Contains(trimmed, "Options error:") ||
		strings.Contains(trimmed, "VERIFY ERROR:") ||
		strings.Contains(trimmed, "TLS Error:") ||
		strings.Contains(trimmed, "OpenSSL: error:") ||
		strings.Contains(trimmed, "Cannot open TUN/TAP dev") ||
		strings.Contains(trimmed, "Cannot allocate TUN/TAP dev") ||
		strings.Contains(trimmed, "Failed to open utun device") ||
		strings.Contains(lower, "cannot resolve host address") ||
		(strings.Contains(lower, "cipher ") && strings.Contains(lower, "not supported")) ||
		strings.Contains(trimmed, "All wintun adapters on this system are currently in use") {
		_, extracted := ExtractFatalOpenVPNError(trimmed)
		if extracted == "" {
			extracted = SanitizeDynamicUIErrorText(trimmed)
		}
		m.stateMu.Lock()
		m.status.LastError = extracted
		m.stateMu.Unlock()
	}
}

func (m *Manager) handleStateTransition(stateName, vip, remoteIP, remotePort string, privileged bool) {
	now := time.Now()
	var notify bool
	var syncSplit bool
	var syncIface string
	var syncDomains, syncDNS []string

	m.stateMu.Lock()
	if vip != "" && net.ParseIP(vip) != nil {
		m.status.VirtualIP = vip
	}
	if remoteIP != "" && net.ParseIP(remoteIP) != nil {
		if remotePort != "" {
			m.status.ServerAddr = net.JoinHostPort(remoteIP, remotePort)
		} else {
			m.status.ServerAddr = remoteIP
		}
		already := false
		for _, existing := range m.remoteServerIPs {
			if existing == remoteIP {
				already = true
				break
			}
		}
		if !already {
			m.remoteServerIPs = append(m.remoteServerIPs, remoteIP)
		}
	}

	switch stateName {
	case "CONNECTING", "WAIT", "AUTH", "GET_CONFIG", "ASSIGN_IP", "ADD_ROUTES":
		if m.status.State != StateConnected && m.status.State != StateReconnecting && m.status.State != StateAuthFailed {
			m.status.State = StateConnecting
		}
	case "CONNECTED":
		if m.status.Interface == "" {
			if defIf := defaultPlatformAdapterName(); defIf != "" {
				m.status.Interface = defIf
			}
		}
		wasConnected := m.status.State == StateConnected
		m.status.State = StateConnected
		m.status.LastError = ""
		if !wasConnected {
			m.status.ConnectedSinceUnix = now.Unix()
			m.status.ConnectedAt = now.Format("15:04:05")
			notify = true
		}
		syncSplit = true
		syncIface = m.status.Interface
		syncDomains = append([]string(nil), m.status.DNSDomains...)
		syncDNS = append([]string(nil), m.status.DNSServers...)
	case "RECONNECTING":
		if m.status.State != StateAuthFailed {
			wasConnected := m.status.State == StateConnected
			m.status.State = StateReconnecting
			if wasConnected {
				notify = true
			}
		}
	case "EXITING":
		if m.status.State == StateConnected {
			notify = true
		}
	}
	m.stateMu.Unlock()

	if stateName == "CONNECTED" {
		m.mu.Lock()
		m.failedSpecHash = ""
		m.mu.Unlock()
	}
	if syncSplit && privileged {
		SyncPlatformSplitDNS(true, syncIface, syncDomains, syncDNS)
	}
	if notify {
		m.notifyStateChanged()
	}
}
