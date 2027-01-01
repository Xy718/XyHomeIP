//go:build !windows

package singbox

import (
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

const MinRecommendedOpenFiles uint64 = 65536

var openFileLimitOnce sync.Once

// EnsureOpenFileLimit raises RLIMIT_NOFILE soft limit to at least 65536 (clamped by hard limit)
// and explicitly invokes syscall.Setrlimit so Go's os/exec does not restore launchd's default
// 256-FD soft limit when spawning non-Go child processes such as Rust traffic-box or OpenVPN.
func EnsureOpenFileLimit() (uint64, error) {
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil {
		return 0, err
	}

	var candidates []uint64
	if rl.Cur >= MinRecommendedOpenFiles {
		candidates = []uint64{
			rl.Cur,
			MinRecommendedOpenFiles,
			32768,
			16384,
			10240,
		}
	} else {
		candidates = []uint64{
			MinRecommendedOpenFiles,
			32768,
			16384,
			10240,
			rl.Cur,
		}
	}

	var lastErr error
	for _, want := range candidates {
		cur := want
		if rl.Max > 0 && cur > rl.Max {
			cur = rl.Max
		}
		if cur == 0 {
			continue
		}
		target := syscall.Rlimit{Cur: cur, Max: rl.Max}
		if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &target); err == nil {
			var verify syscall.Rlimit
			if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &verify) == nil && verify.Cur > 0 {
				return verify.Cur, nil
			}
			return cur, nil
		} else {
			lastErr = err
		}
	}
	return rl.Cur, lastErr
}

func configureSingBoxCmdPlatform(_ *exec.Cmd) {
	openFileLimitOnce.Do(func() {
		_, _ = EnsureOpenFileLimit()
	})
}

func bindProcessToDaemonJob(_ *os.Process) {}

func CleanupStaleXyHomeIPWinTunAdapters() int {
	return 0
}

func ReapOrphanedSingBox(_ string, _ int) int {
	return 0
}

func ReapOtherSameDirDaemons(_ string) int {
	return 0
}

func gracefulStopProcess(p *os.Process, done <-chan struct{}) {
	if p == nil {
		return
	}
	_ = p.Signal(syscall.SIGTERM)
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		_ = p.Kill()
	}
}
