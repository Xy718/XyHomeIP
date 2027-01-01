//go:build !darwin && !windows

package openvpn

import (
	"os/exec"
	"sync"
	"syscall"
	"time"
)

func defaultPlatformAdapterName() string {
	return "tun0"
}

func platformDeviceDirectives() []string {
	return []string{"dev tun"}
}

type platformProcess struct {
	cmd  *exec.Cmd
	done chan error
	once sync.Once
	err  error
}

func startPlatformOpenVPN(binPath, cfgPath, workDir string) (*platformProcess, error) {
	cmd := exec.Command(binPath, "--config", cfgPath)
	cmd.Dir = workDir
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &platformProcess{
		cmd:  cmd,
		done: make(chan error, 1),
	}
	go func() {
		p.done <- cmd.Wait()
		close(p.done)
	}()
	return p, nil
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

func reapOrphanedPlatformOpenVPN(_, _ string) {}

func SyncPlatformSplitDNS(_ bool, _ string, _, _ []string) {}

func CleanupPlatformSplitDNS(_ bool) {}
