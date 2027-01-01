//go:build darwin

package openvpn

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"xy-home-ip/internal/netenv"
)

const (
	macResolverDir    = "/etc/resolver"
	macResolverHeader = "# Managed by XyHomeIP OpenVPN"
)

func defaultPlatformAdapterName() string {
	return ""
}

func platformDeviceDirectives() []string {
	return []string{"dev tun"}
}

type platformProcess struct {
	cmd  *exec.Cmd
	out  *processOutputBuffer
	done chan error
	once sync.Once
	err  error
}

func startPlatformOpenVPN(binPath, cfgPath, workDir string) (*platformProcess, error) {
	outBuf := newProcessOutputBuffer(defaultProcessOutputMaxBytes)
	cmd := exec.Command(binPath, "--config", cfgPath)
	cmd.Dir = workDir
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &platformProcess{
		cmd:  cmd,
		out:  outBuf,
		done: make(chan error, 1),
	}
	go func() {
		p.done <- cmd.Wait()
		close(p.done)
	}()
	return p, nil
}

func (p *platformProcess) Output() string {
	if p == nil || p.out == nil {
		return ""
	}
	return p.out.String()
}

func (p *platformProcess) PID() int {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

func (p *platformProcess) Wait() error {
	if p == nil {
		return nil
	}
	p.once.Do(func() {
		p.err = <-p.done
	})
	return p.err
}

func (p *platformProcess) StopGracefully(maxWait time.Duration) {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return
	}
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-p.done:
		p.once.Do(func() { p.err = err })
		return
	case <-time.After(maxWait):
	}
	p.KillAndCleanup()
}

func (p *platformProcess) KillAndCleanup() {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return
	}
	_ = p.cmd.Process.Kill()
	select {
	case err := <-p.done:
		p.once.Do(func() { p.err = err })
	case <-time.After(500 * time.Millisecond):
	}
}

func reapOrphanedPlatformOpenVPN(binPath, workDir string) {
	if os.Geteuid() != 0 {
		return
	}
	cleanWork := strings.TrimSpace(workDir)
	if cleanWork == "" {
		return
	}
	// Match only our own active.ovpn runtime path so third-party OpenVPN instances are never touched.
	activeCfg := filepath.Join(cleanWork, "active.ovpn")
	_ = exec.Command("/usr/bin/pkill", "-TERM", "-f", activeCfg).Run()
	_ = binPath
}

func isSafeResolverDomain(d string) bool {
	if len(d) == 0 || len(d) > 253 || strings.Contains(d, "/") || strings.Contains(d, "..") || strings.HasPrefix(d, ".") {
		return false
	}
	for i := 0; i < len(d); i++ {
		ch := d[i]
		if !((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '.') {
			return false
		}
	}
	return true
}

func isManagedResolverFile(filePath string) bool {
	b, err := os.ReadFile(filePath)
	if err != nil {
		return false
	}
	return strings.HasPrefix(strings.TrimSpace(string(b)), macResolverHeader)
}

// SyncPlatformSplitDNS installs macOS /etc/resolver/<domain> Split-DNS entries for server-pushed
// and user-configured internal domains, without modifying physical interface global DNS or clobbering user files.
func SyncPlatformSplitDNS(privileged bool, _ string, domains, dnsServers []string) {
	if !privileged || os.Geteuid() != 0 {
		return
	}
	var validDNS []string
	for _, s := range dnsServers {
		if ip := net.ParseIP(strings.TrimSpace(s)).To4(); ip != nil {
			validDNS = append(validDNS, ip.String())
		}
	}
	if len(validDNS) == 0 || len(domains) == 0 {
		CleanupPlatformSplitDNS(true)
		return
	}

	if err := os.MkdirAll(macResolverDir, 0o755); err != nil {
		return
	}

	wanted := map[string]bool{}
	changed := false
	for _, rawDom := range domains {
		dom := strings.ToLower(strings.TrimSpace(strings.Trim(rawDom, ".")))
		if !isSafeResolverDomain(dom) {
			continue
		}
		targetPath := filepath.Join(macResolverDir, dom)
		if _, sErr := os.Stat(targetPath); sErr == nil && !isManagedResolverFile(targetPath) {
			// Respect pre-existing user/third-party /etc/resolver/<domain> files
			continue
		}
		wanted[dom] = true

		var sb strings.Builder
		sb.WriteString(macResolverHeader + "\n")
		sb.WriteString("domain " + dom + "\n")
		for _, ns := range validDNS {
			sb.WriteString("nameserver " + ns + "\n")
		}
		sb.WriteString("timeout 3\n")
		content := sb.String()

		if prev, rErr := os.ReadFile(targetPath); rErr == nil && string(prev) == content {
			continue
		}
		tmp := fmt.Sprintf("%s.tmp.%d", targetPath, os.Getpid())
		if wErr := os.WriteFile(tmp, []byte(content), 0o644); wErr == nil {
			if os.Rename(tmp, targetPath) == nil {
				changed = true
			} else {
				_ = os.Remove(tmp)
			}
		}
	}

	if entries, err := os.ReadDir(macResolverDir); err == nil {
		for _, e := range entries {
			if e.IsDir() || wanted[e.Name()] {
				continue
			}
			full := filepath.Join(macResolverDir, e.Name())
			if isManagedResolverFile(full) {
				if os.Remove(full) == nil {
					changed = true
				}
			}
		}
	}

	if changed {
		netenv.FlushSystemDNSCache()
	}
}

// CleanupPlatformSplitDNS removes all /etc/resolver/* files managed by XyHomeIP OpenVPN.
func CleanupPlatformSplitDNS(privileged bool) {
	if !privileged || os.Geteuid() != 0 {
		return
	}
	entries, err := os.ReadDir(macResolverDir)
	if err != nil {
		return
	}
	removed := false
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		full := filepath.Join(macResolverDir, e.Name())
		if isManagedResolverFile(full) {
			if os.Remove(full) == nil {
				removed = true
			}
		}
	}
	if removed {
		netenv.FlushSystemDNSCache()
	}
}
