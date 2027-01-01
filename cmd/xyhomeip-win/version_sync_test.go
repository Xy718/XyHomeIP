package main

import (
	"strings"
	"testing"
)

func TestShouldSelfRestartTrayForDaemonVersion(t *testing.T) {
	if restart, reload := shouldSelfRestartTrayForDaemonVersion("1.0.10", "1.0.10", ""); restart || reload {
		t.Fatalf("expected matching versions to neither restart nor reload, got restart=%v reload=%v", restart, reload)
	}
	if restart, reload := shouldSelfRestartTrayForDaemonVersion("1.0.10", "", ""); restart || reload {
		t.Fatalf("expected empty daemon version to be ignored, got restart=%v reload=%v", restart, reload)
	}

	// Missed WM_APP+13 after daemon upgraded from 1.0.6 -> 1.0.10: tray must trigger self-restart.
	if restart, reload := shouldSelfRestartTrayForDaemonVersion("1.0.6", "1.0.10", ""); !restart || reload {
		t.Fatalf("expected missed update notification to trigger tray self-restart, got restart=%v reload=%v", restart, reload)
	}

	// Loop guard: if replacement binary on disk still reported 1.0.6 after restarting once for 1.0.10,
	// it must NOT enter a restart loop and should only reload WebView once.
	if restart, reload := shouldSelfRestartTrayForDaemonVersion("1.0.6", "1.0.10", "1.0.10"); restart || !reload {
		t.Fatalf("expected loop guard to prevent repeated restart and request single reload, got restart=%v reload=%v", restart, reload)
	}

	// Subsequent upgrade to 1.0.11 after an earlier 1.0.10 restart must still trigger self-restart cleanly.
	if restart, reload := shouldSelfRestartTrayForDaemonVersion("1.0.10", "1.0.11", "1.0.10"); !restart || reload {
		t.Fatalf("expected newer target version 1.0.11 to trigger self-restart, got restart=%v reload=%v", restart, reload)
	}
}

func TestBuildTrayRestartEnvReplacesStaleMarkers(t *testing.T) {
	env := buildTrayRestartEnv([]string{
		"PATH=C:\\Windows\\System32",
		"XYHOMEIP_UPDATE_RESTART=0",
		"XYHOMEIP_RESTARTED_FOR_VER=1.0.9",
	}, "1.0.10")
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "XYHOMEIP_UPDATE_RESTART=0") || strings.Contains(joined, "XYHOMEIP_RESTARTED_FOR_VER=1.0.9") {
		t.Fatalf("expected stale restart env vars replaced, got:\n%s", joined)
	}
	if !strings.Contains(joined, "XYHOMEIP_UPDATE_RESTART=1") || !strings.Contains(joined, "XYHOMEIP_RESTARTED_FOR_VER=1.0.10") {
		t.Fatalf("expected fresh restart markers present, got:\n%s", joined)
	}
}
