package main

import "strings"

const (
	envUpdateRestart   = "XYHOMEIP_UPDATE_RESTART"
	envRestartedForVer = "XYHOMEIP_RESTARTED_FOR_VER"
)

// shouldSelfRestartTrayForDaemonVersion determines whether a running tray shell should
// self-restart (or reload its WebView once if already restarted for this daemon version)
// when /api/ping reports a daemon version different from the tray binary's appVersion.
func shouldSelfRestartTrayForDaemonVersion(appVer, daemonVer, restartedForEnv string) (restart bool, reloadOnly bool) {
	cleanApp := strings.TrimSpace(appVer)
	cleanDaemon := strings.TrimSpace(daemonVer)
	if cleanApp == "" || cleanDaemon == "" || cleanApp == cleanDaemon {
		return false, false
	}
	if strings.TrimSpace(restartedForEnv) == cleanDaemon {
		return false, true
	}
	return true, false
}

// buildTrayRestartEnv produces a clean environment slice for the replacement XyHomeIP.exe
// process with XYHOMEIP_UPDATE_RESTART=1 and optional XYHOMEIP_RESTARTED_FOR_VER loop guard.
func buildTrayRestartEnv(base []string, targetVer string) []string {
	cleanTarget := strings.TrimSpace(targetVer)
	out := make([]string, 0, len(base)+2)
	for _, kv := range base {
		upper := strings.ToUpper(kv)
		if strings.HasPrefix(upper, envUpdateRestart+"=") || strings.HasPrefix(upper, envRestartedForVer+"=") {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, envUpdateRestart+"=1")
	if cleanTarget != "" {
		out = append(out, envRestartedForVer+"="+cleanTarget)
	}
	return out
}
