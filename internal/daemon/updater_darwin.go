//go:build !windows

package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func buildGHCommand(ctx context.Context, ghBin, userHome string, uid int, extraEnv []string, stripAuthEnv bool, args ...string) *exec.Cmd {
	if os.Geteuid() == 0 && uid > 0 {
		// Switch into the console user's macOS bootstrap/keychain namespace so gh reads/writes Login Keychain
		cmdArgs := []string{
			"asuser",
			strconv.Itoa(uid),
			"/usr/bin/sudo",
			"-u",
			"#" + strconv.Itoa(uid),
			"/usr/bin/env",
		}
		if userHome != "" {
			cmdArgs = append(cmdArgs, "HOME="+userHome)
		}
		cmdArgs = append(cmdArgs, "NO_COLOR=1", "GH_PROMPT_DISABLED=1")
		cmdArgs = append(cmdArgs, extraEnv...)
		cmdArgs = append(cmdArgs, ghBin)
		cmdArgs = append(cmdArgs, args...)
		return exec.CommandContext(ctx, "/bin/launchctl", cmdArgs...)
	}
	cmd := exec.CommandContext(ctx, ghBin, args...)
	cmd.Env = filterAndMergeGHEnv(os.Environ(), userHome, extraEnv, stripAuthEnv)
	return cmd
}

func runGHAuthToken(ctx context.Context, ghBin, userHome string, uid int) string {
	cmd := buildGHCommand(ctx, ghBin, userHome, uid, nil, false, "auth", "token", "--hostname", "github.com")
	if out, err := cmd.Output(); err == nil {
		if tok := strings.TrimSpace(string(out)); tok != "" {
			return tok
		}
	}
	return ""
}

func (u *Updater) installVerifiedZip(ctx context.Context, tmpDir, zipPath string, skipRestart bool) error {
	extractDir := filepath.Join(tmpDir, "extracted")
	if err := os.MkdirAll(extractDir, 0o755); err != nil {
		return u.setPipelineError(err)
	}
	if out, err := exec.CommandContext(ctx, "/usr/bin/ditto", "-x", "-k", zipPath, extractDir).CombinedOutput(); err != nil {
		return u.setPipelineError(fmt.Errorf("解压安装包失败: %s (%v)", strings.TrimSpace(string(out)), err))
	}

	newAppSrc := filepath.Join(extractDir, "XyHomeIP.app")
	newDaemonBin := filepath.Join(newAppSrc, "Contents/MacOS/xyhomeipd")
	newUIBin := filepath.Join(newAppSrc, "Contents/MacOS/XyHomeIP")
	if st, err := os.Stat(newDaemonBin); err != nil || st.IsDir() {
		return u.setPipelineError(errors.New("更新包结构无效：缺少 Contents/MacOS/xyhomeipd"))
	}
	if st, err := os.Stat(newUIBin); err != nil || st.IsDir() {
		return u.setPipelineError(errors.New("更新包结构无效：缺少 Contents/MacOS/XyHomeIP"))
	}

	// Strip quarantine xattrs so Gatekeeper never blocks relaunch
	_ = exec.CommandContext(ctx, "/usr/bin/xattr", "-cr", newAppSrc).Run()

	u.mu.Lock()
	u.status.Phase = "installing"
	if u.status.ProgressPct < 94 {
		u.status.ProgressPct = 94
	}
	u.status.Message = "正在原子替换 /Applications/XyHomeIP.app..."
	u.bumpStateSeqLocked()
	u.mu.Unlock()

	targetApp := u.resolveTargetAppBundlePath()
	parentDir := filepath.Dir(targetApp)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return u.setPipelineError(fmt.Errorf("目标应用目录不可写: %w", err))
	}

	stageApp := filepath.Join(parentDir, ".XyHomeIP.app.update-staging")
	backupApp := filepath.Join(parentDir, ".XyHomeIP.app.update-backup")
	_ = os.RemoveAll(stageApp)
	_ = os.RemoveAll(backupApp)

	if out, err := exec.CommandContext(ctx, "/usr/bin/ditto", newAppSrc, stageApp).CombinedOutput(); err != nil {
		_ = os.RemoveAll(stageApp)
		return u.setPipelineError(fmt.Errorf("写入目标目录失败（权限不足）: %s (%v)", strings.TrimSpace(string(out)), err))
	}
	_ = exec.CommandContext(ctx, "/usr/bin/xattr", "-cr", stageApp).Run()

	uid, gid := u.srv.store.Owner()
	if os.Geteuid() == 0 && uid > 0 {
		if gid <= 0 {
			gid = 20
		}
		_ = exec.CommandContext(ctx, "/usr/sbin/chown", "-R", fmt.Sprintf("%d:%d", uid, gid), stageApp).Run()
	}

	hadExisting := false
	if _, err := os.Stat(targetApp); err == nil {
		hadExisting = true
		if err := os.Rename(targetApp, backupApp); err != nil {
			_ = os.RemoveAll(stageApp)
			return u.setPipelineError(fmt.Errorf("备份旧版本应用失败: %w", err))
		}
	}

	if err := os.Rename(stageApp, targetApp); err != nil {
		if hadExisting {
			_ = os.Rename(backupApp, targetApp)
		}
		_ = os.RemoveAll(stageApp)
		return u.setPipelineError(fmt.Errorf("替换新版本应用失败，已自动回滚旧版: %w", err))
	}
	_ = os.RemoveAll(backupApp)

	u.mu.Lock()
	if skipRestart {
		u.status.Phase = "done"
		u.status.ProgressPct = 100
		u.status.HasUpdate = false
		u.status.Message = "更新安装完成"
		u.bumpStateSeqLocked()
		u.mu.Unlock()
		return nil
	}
	u.status.Phase = "restarting"
	u.status.ProgressPct = 100
	u.status.Message = "更新已完成，正在重启新版本服务与窗口..."
	u.bumpStateSeqLocked()
	u.mu.Unlock()

	go func() {
		time.Sleep(450 * time.Millisecond)
		if os.Geteuid() == 0 {
			_ = exec.Command("/usr/bin/killall", "XyHomeIP").Run()
			time.Sleep(200 * time.Millisecond)
			var reopenScript string
			if uid > 0 {
				reopenScript = fmt.Sprintf(
					"sleep 0.7; /bin/launchctl asuser %d /usr/bin/open -a %q >/dev/null 2>&1 || true",
					uid,
					targetApp,
				)
			} else {
				reopenScript = fmt.Sprintf(
					"sleep 0.7; /usr/bin/open -a %q >/dev/null 2>&1 || true",
					targetApp,
				)
			}
			reopenCmd := exec.Command("/bin/sh", "-c", reopenScript)
			reopenCmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			_ = reopenCmd.Start()
			u.srv.Shutdown()
			os.Exit(0)
		}

		reopenScript := fmt.Sprintf(
			"sleep 0.5; /usr/bin/killall XyHomeIP >/dev/null 2>&1 || true; sleep 0.4; /usr/bin/open -a %q >/dev/null 2>&1 || true",
			targetApp,
		)
		reopenCmd := exec.Command("/bin/sh", "-c", reopenScript)
		reopenCmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		_ = reopenCmd.Start()
		time.Sleep(200 * time.Millisecond)
		u.srv.Shutdown()
		os.Exit(0)
	}()
	return nil
}
