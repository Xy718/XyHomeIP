//go:build !windows

package singbox

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestHelperChildOpenFileLimit(t *testing.T) {
	if os.Getenv("XYHOMEIP_TEST_RLIMIT_HELPER") != "1" {
		return
	}
	got, err := EnsureOpenFileLimit()
	if err != nil {
		t.Fatalf("EnsureOpenFileLimit failed: %v", err)
	}
	out, err := exec.Command("/bin/sh", "-c", "ulimit -Sn").CombinedOutput()
	if err != nil {
		t.Fatalf("child ulimit -Sn failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	fmt.Printf("HELPER_PARENT_LIMIT=%d\nHELPER_CHILD_ULIMIT=%s\n", got, strings.TrimSpace(string(out)))
}

func TestEnsureOpenFileLimitPreventsChildRestoreTo256(t *testing.T) {
	testBin, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable failed: %v", err)
	}

	// Simulate macOS launchd's default SoftResourceLimits (ulimit -Sn 256) before Go process startup,
	// verifying EnsureOpenFileLimit commits syscall.Setrlimit so non-Go children (such as Rust traffic-box)
	// inherit >= 65536 open file descriptors instead of having Go restore 256 on fork/exec.
	shellCmd := fmt.Sprintf("ulimit -Sn 256 && exec %q -test.run=^TestHelperChildOpenFileLimit$", testBin)
	cmd := exec.Command("/bin/sh", "-c", shellCmd)
	cmd.Env = append(os.Environ(), "XYHOMEIP_TEST_RLIMIT_HELPER=1")
	outBytes, err := cmd.CombinedOutput()
	out := string(outBytes)
	if err != nil {
		t.Fatalf("helper subprocess under ulimit -Sn 256 failed: %v\noutput:\n%s", err, out)
	}

	var childLimit uint64
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "HELPER_CHILD_ULIMIT=") {
			valStr := strings.TrimPrefix(line, "HELPER_CHILD_ULIMIT=")
			if valStr == "unlimited" {
				childLimit = MinRecommendedOpenFiles
			} else {
				parsed, pErr := strconv.ParseUint(valStr, 10, 64)
				if pErr != nil {
					t.Fatalf("failed to parse HELPER_CHILD_ULIMIT=%q: %v", valStr, pErr)
				}
				childLimit = parsed
			}
		}
	}

	if childLimit < MinRecommendedOpenFiles {
		t.Fatalf("expected child process inherited RLIMIT_NOFILE >= %d (not launchd's 256), got %d\nfull output:\n%s",
			MinRecommendedOpenFiles, childLimit, out)
	}
}

func TestPrivilegeCtlLaunchDaemonPlistIncludesNumberOfFilesLimit(t *testing.T) {
	scriptPath := filepath.Join("..", "..", "scripts", "privilege-ctl.sh")
	rawBytes, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("failed to read %s: %v", scriptPath, err)
	}
	raw := string(rawBytes)

	startIdx := strings.Index(raw, "<?xml version=\"1.0\"")
	endTag := "</plist>"
	endIdx := strings.Index(raw, endTag)
	if startIdx < 0 || endIdx <= startIdx {
		t.Fatalf("failed to locate LaunchDaemon plist XML template in %s", scriptPath)
	}
	plistTemplate := raw[startIdx : endIdx+len(endTag)]

	for _, required := range []string{
		"<key>SoftResourceLimits</key>",
		"<key>HardResourceLimits</key>",
		"<key>NumberOfFiles</key>",
		"<integer>65536</integer>",
	} {
		if !strings.Contains(plistTemplate, required) {
			t.Fatalf("expected LaunchDaemon plist template to contain %q", required)
		}
	}

	if runtime.GOOS == "darwin" {
		rendered := strings.NewReplacer(
			"$XYHOMEIPD_BIN", "/Applications/XyHomeIP.app/Contents/MacOS/xyhomeipd",
			"$CONFIG_DIR", "/Users/test/Library/Application Support/XyHomeIP",
			"$USER_HOME", "/Users/test",
			"$SINGBOX_BIN", "/Applications/XyHomeIP.app/Contents/MacOS/sing-box",
			"$CONSOLE_UID", "501",
			"$CONSOLE_GID", "20",
			"$LOG_OUT", "/var/log/xyhomeip-daemon.log",
		).Replace(plistTemplate)

		plistFile := filepath.Join(t.TempDir(), "com.xyhomeip.daemon.plist")
		if err := os.WriteFile(plistFile, []byte(rendered), 0o644); err != nil {
			t.Fatalf("write rendered plist failed: %v", err)
		}
		if out, err := exec.Command("/usr/bin/plutil", "-lint", plistFile).CombinedOutput(); err != nil {
			t.Fatalf("plutil -lint rejected rendered LaunchDaemon plist: %v (%s)", err, strings.TrimSpace(string(out)))
		}
	}
}

func TestParseOutboundErrorIgnoresLocalTooManyOpenFiles(t *testing.T) {
	fdLine := `2027-01-01T08:08:58.153165Z ERROR outbound/vless[cnode-6b10f9ad8dad]: dial failed: using outbound/vless[cnode-6b10f9ad8dad]: Too many open files (os error 24)`
	if ev, ok := ParseSingBoxOutboundErrorLine(fdLine); ok {
		t.Fatalf("expected local Too many open files error to be ignored for node quarantine, got %+v", ev)
	}
}
