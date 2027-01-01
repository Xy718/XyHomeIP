//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/jchv/go-webview2/pkg/edge"

	"xy-home-ip/internal/model"
	"xy-home-ip/internal/netenv"
	"xy-home-ip/internal/procmap"
)

var appVersion = "1.0.11"

const (
	wmDestroy        = 0x0002
	wmMove           = 0x0003
	wmSize           = 0x0005
	wmActivate       = 0x0006
	wmClose          = 0x0010
	wmGetMinMaxInfo  = 0x0024
	wmSetIcon        = 0x0080
	wmNCCalcSize     = 0x0083
	wmNCHitTest      = 0x0084
	wmNCLButtonDown  = 0x00A1
	wmCommand        = 0x0111
	wmMoving         = 0x0216
	wmDpiChanged     = 0x02E0
	wmNull           = 0x0000
	wmLButtonUp      = 0x0202
	wmLButtonDblClk  = 0x0203
	wmRButtonUp      = 0x0205
	wmTrayCallback      = 0x8000 + 1  // WM_APP + 1
	wmOpenPanelMsg      = 0x8000 + 10 // WM_APP + 10
	wmReloadPanelMsg    = 0x8000 + 11 // WM_APP + 11
	wmPickedAppMsg      = 0x8000 + 12 // WM_APP + 12
	wmUpdateRestartMsg  = 0x8000 + 13 // WM_APP + 13
	wmPrivResultMsg     = 0x8000 + 14 // WM_APP + 14
	wmOpenConfigDirMsg  = 0x8000 + 15 // WM_APP + 15

	htClient      = 1
	htCaption     = 2
	htLeft        = 10
	htRight       = 11
	htTop         = 12
	htTopLeft     = 13
	htTopRight    = 14
	htBottom      = 15
	htBottomLeft  = 16
	htBottomRight = 17
	waInactive    = 0

	monitorDefaultToNearest = 2

	swHide       = 0
	swShowNormal = 1
	swMaximize   = 3
	swMinimize   = 6
	swRestore    = 9

	wsOverlappedWindow = 0x00CF0000
	wsPopup            = 0x80000000
	wsExToolWindow     = 0x00000080

	smCxScreen       = 0
	smCyScreen       = 1
	smCxIcon         = 11
	smCyIcon         = 12
	smCxSizeFrame    = 32
	smCySizeFrame    = 33
	smCxSmIcon       = 49
	smCySmIcon       = 50
	smCxPaddedBorder = 92

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	mfString    = 0x00000000
	mfGrayed    = 0x00000003
	mfChecked   = 0x00000008
	mfPopup     = 0x00000010
	mfSeparator = 0x00000800

	tpmRightButton = 0x0002
	tpmBottomAlign = 0x0020

	cmdOpenPanel      = 1001
	cmdTogglePriv     = 1002
	cmdAutoStart      = 1003
	cmdQuitApp        = 1004
	cmdToggleSysProxy = 1005
	cmdToggleTUN      = 1006
	cmdToggleClash    = 1007
	cmdModeRule       = 1008
	cmdModeGlobal     = 1009
	cmdModeDirect     = 1010
	cmdToggleRes      = 1011
	cmdCopyProxyCmd   = 1012
	cmdCoreTrafficBox = 1013
	cmdCoreSingBox    = 1014
	cmdResModeSeries  = 1015
	cmdResModeGlobal  = 1016
	cmdToggleOpenVPN  = 1017
	cmdOvpnProfBase   = 1100 // 1100..1131 dynamic OpenVPN profile selection IDs

	seeMaskNoCloseProcess = 0x00000040
	winErrorAccessDenied  = 5
	winErrorCancelled     = 1223

	hkcuHandle = syscall.Handle(0x80000001)
)

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	advapi32 = syscall.NewLazyDLL("advapi32.dll")
	dwmapi   = syscall.NewLazyDLL("dwmapi.dll")
	comdlg32 = syscall.NewLazyDLL("comdlg32.dll")

	procGetOpenFileNameW             = comdlg32.NewProc("GetOpenFileNameW")

	procCreateMutexW                 = kernel32.NewProc("CreateMutexW")
	procCloseHandle                  = kernel32.NewProc("CloseHandle")
	procWaitForSingleObject          = kernel32.NewProc("WaitForSingleObject")
	procGetModuleHandleW             = kernel32.NewProc("GetModuleHandleW")
	procGetCurrentThreadId           = kernel32.NewProc("GetCurrentThreadId")
	procRegisterClassExW             = user32.NewProc("RegisterClassExW")
	procCreateWindowExW              = user32.NewProc("CreateWindowExW")
	procDestroyWindow                = user32.NewProc("DestroyWindow")
	procDefWindowProcW               = user32.NewProc("DefWindowProcW")
	procShowWindow                   = user32.NewProc("ShowWindow")
	procUpdateWindow                 = user32.NewProc("UpdateWindow")
	procIsWindowVisible              = user32.NewProc("IsWindowVisible")
	procIsIconic                     = user32.NewProc("IsIconic")
	procIsZoomed                     = user32.NewProc("IsZoomed")
	procReleaseCapture               = user32.NewProc("ReleaseCapture")
	procSetFocus                     = user32.NewProc("SetFocus")
	procSetActiveWindow              = user32.NewProc("SetActiveWindow")
	procBringWindowToTop             = user32.NewProc("BringWindowToTop")
	procSetWindowPos                 = user32.NewProc("SetWindowPos")
	procGetWindowRect                = user32.NewProc("GetWindowRect")
	procMonitorFromWindow            = user32.NewProc("MonitorFromWindow")
	procGetMonitorInfoW              = user32.NewProc("GetMonitorInfoW")
	procAttachThreadInput            = user32.NewProc("AttachThreadInput")
	procGetWindowThreadProcessId     = user32.NewProc("GetWindowThreadProcessId")
	procGetClassNameW                = user32.NewProc("GetClassNameW")
	procFlashWindowEx                = user32.NewProc("FlashWindowEx")
	procGetSystemMetrics             = user32.NewProc("GetSystemMetrics")
	procGetSystemMetricsForDpi       = user32.NewProc("GetSystemMetricsForDpi")
	procDwmExtendFrameIntoClientArea = dwmapi.NewProc("DwmExtendFrameIntoClientArea")
	procDwmSetWindowAttribute        = dwmapi.NewProc("DwmSetWindowAttribute")
	procGetDpiForSystem     = user32.NewProc("GetDpiForSystem")
	procGetDpiForWindow     = user32.NewProc("GetDpiForWindow")
	procSendMessageW        = user32.NewProc("SendMessageW")
	procGetMessageW         = user32.NewProc("GetMessageW")
	procTranslateMessage    = user32.NewProc("TranslateMessage")
	procDispatchMessageW    = user32.NewProc("DispatchMessageW")
	procPostQuitMessage              = user32.NewProc("PostQuitMessage")
	procPostMessageW                 = user32.NewProc("PostMessageW")
	procChangeWindowMessageFilterEx  = user32.NewProc("ChangeWindowMessageFilterEx")
	procFindWindowW                  = user32.NewProc("FindWindowW")
	procLoadIconW           = user32.NewProc("LoadIconW")
	procLoadImageW          = user32.NewProc("LoadImageW")
	procLoadCursorW         = user32.NewProc("LoadCursorW")
	procCreatePopupMenu     = user32.NewProc("CreatePopupMenu")
	procAppendMenuW         = user32.NewProc("AppendMenuW")
	procDestroyMenu         = user32.NewProc("DestroyMenu")
	procOpenClipboard       = user32.NewProc("OpenClipboard")
	procEmptyClipboard      = user32.NewProc("EmptyClipboard")
	procSetClipboardData    = user32.NewProc("SetClipboardData")
	procCloseClipboard      = user32.NewProc("CloseClipboard")
	procGlobalAlloc         = kernel32.NewProc("GlobalAlloc")
	procGlobalLock          = kernel32.NewProc("GlobalLock")
	procGlobalUnlock        = kernel32.NewProc("GlobalUnlock")
	procGetCursorPos        = user32.NewProc("GetCursorPos")
	procGetForegroundWindow = user32.NewProc("GetForegroundWindow")
	procSetForegroundWindow = user32.NewProc("SetForegroundWindow")
	procTrackPopupMenu      = user32.NewProc("TrackPopupMenu")
	procShellNotifyIconW    = shell32.NewProc("Shell_NotifyIconW")
	procShellExecuteW       = shell32.NewProc("ShellExecuteW")
	procShellExecuteExW     = shell32.NewProc("ShellExecuteExW")

	procRegOpenKeyExW    = advapi32.NewProc("RegOpenKeyExW")
	procRegCreateKeyExW  = advapi32.NewProc("RegCreateKeyExW")
	procRegQueryValueExW = advapi32.NewProc("RegQueryValueExW")
	procRegSetValueExW   = advapi32.NewProc("RegSetValueExW")
	procRegDeleteValueW  = advapi32.NewProc("RegDeleteValueW")
	procRegCloseKey      = advapi32.NewProc("RegCloseKey")
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type winPoint struct {
	x int32
	y int32
}

type winRect struct {
	left   int32
	top    int32
	right  int32
	bottom int32
}

type winMonitorInfo struct {
	cbSize    uint32
	rcMonitor winRect
	rcWork    winRect
	dwFlags   uint32
}

// Compile-time ABI check: Win32/Win64 MONITORINFO must be exactly 40 bytes.
var _ [40]byte = [unsafe.Sizeof(winMonitorInfo{})]byte{}

type winMinMaxInfo struct {
	ptReserved     winPoint
	ptMaxSize      winPoint
	ptMaxPosition  winPoint
	ptMinTrackSize winPoint
	ptMaxTrackSize winPoint
}

type winMsg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      winPoint
}

type winGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

type notifyIconDataW struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         winGUID
	hBalloonIcon     uintptr
}

type dwmMargins struct {
	cxLeftWidth    int32
	cxRightWidth   int32
	cyTopHeight    int32
	cyBottomHeight int32
}

type flashWInfo struct {
	cbSize    uint32
	hwnd      uintptr
	dwFlags   uint32
	uCount    uint32
	dwTimeout uint32
}

type shellExecuteInfoW struct {
	cbSize       uint32
	fMask        uint32
	hwnd         uintptr
	lpVerb       *uint16
	lpFile       *uint16
	lpParameters *uint16
	lpDirectory  *uint16
	nShow        int32
	hInstApp     uintptr
	lpIDList     uintptr
	lpClass      *uint16
	hkeyClass    uintptr
	dwHotKey     uint32
	hIcon        uintptr
	hProcess     syscall.Handle
}

// Compile-time ABI check: Win64 SHELLEXECUTEINFOW must be exactly 112 bytes.
var _ [112]byte = [unsafe.Sizeof(shellExecuteInfoW{})]byte{}

type trayAppState struct {
	hwnd              uintptr
	trayHwnd          uintptr
	hMutex            uintptr
	hIconBig          uintptr
	hIconSm           uintptr
	chromium          *edge.Chromium
	webviewReady      bool
	exePath           string
	exeDir            string
	configDir         string
	userHome          string
	listenAddr        string
	lastLoadedToken   string
	deactivatedToTray bool
	lastDeactivatedMs int64
	lastTrayClickMs   int64
	lastMaximized     bool
	quitting          atomic.Bool
	switchingPriv     atomic.Bool
	daemonPrivileged  atomic.Bool
	showingRecovery   atomic.Bool
	pickingApp        atomic.Bool
	pickMu            sync.Mutex
	pickedAppPath     string
	pickedAppName     string
	privMu            sync.Mutex
	privResOK         bool
	privResMsg        string
	privResToken      string
	restartMu         sync.Mutex
	restartTargetVer  string
	ovpnMenuIDs       []string
}

func (st *trayAppState) setRestartTargetVersion(ver string) {
	st.restartMu.Lock()
	st.restartTargetVer = strings.TrimSpace(ver)
	st.restartMu.Unlock()
}

func (st *trayAppState) getRestartTargetVersion() string {
	st.restartMu.Lock()
	defer st.restartMu.Unlock()
	return st.restartTargetVer
}

func allowTrayUIPIMessages(hwnd uintptr) {
	if hwnd == 0 || procChangeWindowMessageFilterEx.Find() != nil {
		return
	}
	const msgfltAllow = 1
	for _, msg := range []uint32{
		wmOpenPanelMsg,
		wmReloadPanelMsg,
		wmUpdateRestartMsg,
		wmOpenConfigDirMsg,
	} {
		procChangeWindowMessageFilterEx.Call(hwnd, uintptr(msg), msgfltAllow, 0)
	}
}

type winOpenFileNameW struct {
	lStructSize       uint32
	hwndOwner         uintptr
	hInstance         uintptr
	lpstrFilter       *uint16
	lpstrCustomFilter *uint16
	nMaxCustFilter    uint32
	nFilterIndex      uint32
	lpstrFile         *uint16
	nMaxFile          uint32
	lpstrFileTitle    *uint16
	nMaxFileTitle     uint32
	lpstrInitialDir   *uint16
	lpstrTitle        *uint16
	flags             uint32
	nFileOffset       uint16
	nFileExtension    uint16
	lpstrDefExt       *uint16
	lCustData         uintptr
	lpfnHook          uintptr
	lpTemplateName    *uint16
	pvReserved        uintptr
	dwReserved        uint32
	flagsEx           uint32
}

func encodeFilterUTF16(s string) []uint16 {
	var out []uint16
	for _, r := range s {
		if r == 0 {
			out = append(out, 0)
		} else {
			u := syscall.StringToUTF16(string(r))
			if len(u) > 0 {
				out = append(out, u[:len(u)-1]...)
			}
		}
	}
	out = append(out, 0)
	return out
}

var app *trayAppState

func cleanupOrRecoverOldFiles(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		lower := strings.ToLower(name)
		oldIdx := strings.Index(lower, ".exe.old")
		extLen := 4
		if oldIdx <= 0 {
			oldIdx = strings.Index(lower, ".dll.old")
		}
		if oldIdx <= 0 {
			continue
		}
		baseExe := name[:oldIdx+extLen] // e.g. "xyhomeipd.exe" or "wintun.dll"
		basePath := filepath.Join(dir, baseExe)
		oldPath := filepath.Join(dir, name)
		if st, sErr := os.Stat(basePath); sErr != nil || st.IsDir() || st.Size() == 0 {
			// Primary executable was missing after an interrupted/quarantined update -> self-heal from .old backup!
			_ = os.Rename(oldPath, basePath)
			continue
		}
		_ = os.Remove(oldPath)
	}
}

func readTokenAndAddr(configDir string) (token, listenAddr string) {
	listenAddr = model.DefaultListenAddr
	if b, err := os.ReadFile(filepath.Join(configDir, "config.json")); err == nil {
		var cfg struct {
			ListenAddr string `json:"listen_addr"`
		}
		if json.Unmarshal(b, &cfg) == nil {
			listenAddr = model.NormalizeListenAddr(cfg.ListenAddr)
		}
	}
	if b, err := os.ReadFile(filepath.Join(configDir, "api.token")); err == nil {
		token = strings.TrimSpace(string(b))
	}
	return token, listenAddr
}

func pingDaemon(listenAddr string) (ok bool, priv bool, ver string) {
	cl := &http.Client{
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		Timeout:   650 * time.Millisecond,
	}
	resp, err := cl.Get("http://" + listenAddr + "/api/ping")
	if err != nil {
		return false, false, ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, false, ""
	}
	var res struct {
		OK         bool   `json:"ok"`
		App        string `json:"app"`
		Privileged bool   `json:"privileged"`
		Version    string `json:"version"`
	}
	if json.NewDecoder(resp.Body).Decode(&res) != nil {
		return false, false, ""
	}
	if !res.OK || res.App != "xyhomeip" {
		return false, false, ""
	}
	return true, res.Privileged, strings.TrimSpace(res.Version)
}

// shutdownLegacyPortDaemonIfOwned asks an older XyHomeIP v1.0.0/v1.0.1 daemon still bound to
// 127.0.0.1:21899 to shut down cleanly using XyHomeIP's own API token. Any other local service
// rejects X-XyHomeIP-Token with 401 and remains completely untouched.
func shutdownLegacyPortDaemonIfOwned(tok string) {
	if strings.TrimSpace(tok) == "" {
		return
	}
	req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:21899/api/daemon/shutdown", nil)
	if err != nil {
		return
	}
	req.Header.Set("X-XyHomeIP-Token", tok)
	cl := &http.Client{
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		Timeout:   450 * time.Millisecond,
	}
	if resp, dErr := cl.Do(req); dErr == nil {
		ok := resp.StatusCode == http.StatusOK
		_ = resp.Body.Close()
		if ok {
			time.Sleep(250 * time.Millisecond)
		}
	}
}

func readLastDaemonLogLine(configDir string) string {
	if configDir == "" {
		return ""
	}
	b, err := os.ReadFile(filepath.Join(configDir, "xyhomeipd.log"))
	if err != nil || len(b) == 0 {
		return ""
	}
	if len(b) > 2048 {
		b = b[len(b)-2048:]
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		ln := strings.TrimSpace(lines[i])
		if ln != "" {
			if len(ln) > 180 {
				ln = ln[:180] + "..."
			}
			return ln
		}
	}
	return ""
}

func (st *trayAppState) ensureDaemonRunning() bool {
	return st.ensureDaemonRunningMode(false, true)
}

func (st *trayAppState) ensureDaemonRunningAllowSwitch(allowDuringSwitch bool) bool {
	return st.ensureDaemonRunningMode(allowDuringSwitch, true)
}

func (st *trayAppState) ensureDaemonRunningMode(allowDuringSwitch bool, preferElevatedTask bool) bool {
	if st.quitting.Load() || (!allowDuringSwitch && st.switchingPriv.Load()) {
		return false
	}
	cleanupOrRecoverOldFiles(st.exeDir)
	var tok string
	tok, st.listenAddr = readTokenAndAddr(st.configDir)
	if ok, priv, _ := pingDaemon(st.listenAddr); ok {
		st.daemonPrivileged.Store(priv)
		return true
	}
	if st.quitting.Load() || (!allowDuringSwitch && st.switchingPriv.Load()) {
		return false
	}
	shutdownLegacyPortDaemonIfOwned(tok)

	daemonExe := filepath.Join(st.exeDir, "xyhomeipd.exe")
	if _, err := os.Stat(daemonExe); err != nil {
		return false
	}

	// If the user previously authorized Administrator mode, silently trigger the persisted
	// Windows Scheduled Task so xyhomeipd.exe starts elevated with zero UAC prompts.
	if preferElevatedTask && netenv.IsWindowsElevatedDaemonTaskRegistered(daemonExe) {
		if err := netenv.RunWindowsElevatedDaemonTask(); err == nil {
			elevDeadline := time.Now().Add(5500 * time.Millisecond)
			for time.Now().Before(elevDeadline) {
				_, curAddr := readTokenAndAddr(st.configDir)
				if curAddr != "" {
					st.listenAddr = curAddr
				}
				if ok, priv, _ := pingDaemon(st.listenAddr); ok {
					st.daemonPrivileged.Store(priv)
					return true
				}
				time.Sleep(150 * time.Millisecond)
			}
		}
	}

	// Fallback: spawn unprivileged xyhomeipd.exe directly in background (CREATE_NO_WINDOW)
	args := []string{"--config-dir", st.configDir}
	if st.userHome != "" {
		args = append(args, "--user-home", st.userHome)
	}
	singboxExe := filepath.Join(st.exeDir, "sing-box.exe")
	if _, err := os.Stat(singboxExe); err == nil {
		args = append(args, "--singbox-bin", singboxExe)
	} else if tbExe := filepath.Join(st.exeDir, "traffic-box.exe"); func() bool { _, e := os.Stat(tbExe); return e == nil }() {
		args = append(args, "--singbox-bin", tbExe)
	}
	cmd := exec.Command(daemonExe, args...)
	netenv.HideSubprocessWindow(cmd)
	_ = cmd.Start()

	deadline := time.Now().Add(4500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if ok, priv, _ := pingDaemon(st.listenAddr); ok {
			st.daemonPrivileged.Store(priv)
			return true
		}
		time.Sleep(150 * time.Millisecond)
	}
	return false
}

func (st *trayAppState) buildPanelURL() (urlStr, tok string) {
	tok, addr := readTokenAndAddr(st.configDir)
	urlStr = "http://" + addr + "/"
	if tok != "" {
		urlStr += "?token=" + tok
	}
	return urlStr, tok
}

func (st *trayAppState) openFallbackBrowser(panelURL string) {
	var candidates []string
	for _, envName := range []string{"ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"} {
		base := os.Getenv(envName)
		if base == "" {
			continue
		}
		candidates = append(candidates,
			filepath.Join(base, "Microsoft", "Edge", "Application", "msedge.exe"),
			filepath.Join(base, "Google", "Chrome", "Application", "chrome.exe"),
		)
	}
	for _, browserExe := range candidates {
		if fi, err := os.Stat(browserExe); err == nil && !fi.IsDir() {
			profileDir := filepath.Join(os.Getenv("LOCALAPPDATA"), "XyHomeIP", "FallbackBrowserProfile")
			if os.Getenv("LOCALAPPDATA") == "" {
				profileDir = filepath.Join(st.configDir, "FallbackBrowserProfile")
			}
			_ = os.MkdirAll(profileDir, 0o700)
			cmd := exec.Command(
				browserExe,
				"--app="+panelURL,
				"--window-size=1060,700",
				"--user-data-dir="+profileDir,
				"--bwsi",
				"--disable-sync",
				"--no-first-run",
				"--no-default-browser-check",
				"--disable-features=msImplicitSignin,msEdgeAccountConsistency,msWelcomePage",
			)
			netenv.HideSubprocessWindow(cmd)
			if cmd.Start() == nil {
				return
			}
		}
	}
	verbPtr, _ := syscall.UTF16PtrFromString("open")
	urlPtr, _ := syscall.UTF16PtrFromString(panelURL)
	procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verbPtr)), uintptr(unsafe.Pointer(urlPtr)), 0, 0, 1)
}

func buildWinShellInitScript(tok string) string {
	return fmt.Sprintf(`window.__XYHOMEIP_TOKEN__ = %q;
window.__XYHOMEIP_WIN_SHELL__ = true;
(function(){
  if (window.__xyhomeipWinDragInstalled) return;
  window.__xyhomeipWinDragInstalled = true;
  var INTERACTIVE = 'button, a, input, select, textarea, label, [role="button"], [role="switch"], [role="combobox"], [role="menuitem"], [role="option"], [data-no-drag]';
  var dragging = false, sx = 0, sy = 0;
  var winMaximized = false, lastResizeCursor = '';
  window.__xySetMaximizedState = function(m) {
    winMaximized = !!m;
    if (winMaximized && lastResizeCursor) {
      lastResizeCursor = '';
      if (document.documentElement) document.documentElement.style.cursor = '';
    }
  };
  var EDGE = 5, CORNER = 10;
  var CURSOR_MAP = {
    l: 'ew-resize', r: 'ew-resize',
    t: 'ns-resize', b: 'ns-resize',
    tl: 'nwse-resize', br: 'nwse-resize',
    tr: 'nesw-resize', bl: 'nesw-resize'
  };
  function hitResizeDir(x, y) {
    if (winMaximized) return '';
    var w = window.innerWidth, h = window.innerHeight;
    if (w <= 0 || h <= 0) return '';
    var onL = x >= 0 && x < EDGE;
    var onR = x <= w && x > w - EDGE;
    var onT = y >= 0 && y < EDGE;
    var onB = y <= h && y > h - EDGE;
    if (!onL && !onR && !onT && !onB) return '';
    var cL = x < CORNER, cR = x > w - CORNER, cT = y < CORNER, cB = y > h - CORNER;
    if ((onT && cL) || (onL && cT)) return 'tl';
    if ((onT && cR) || (onR && cT)) return 'tr';
    if ((onB && cL) || (onL && cB)) return 'bl';
    if ((onB && cR) || (onR && cB)) return 'br';
    if (onL) return 'l';
    if (onR) return 'r';
    if (onT) return 't';
    if (onB) return 'b';
    return '';
  }
  function setEdgeCursor(cur) {
    if (cur === lastResizeCursor) return;
    lastResizeCursor = cur;
    if (document.documentElement) document.documentElement.style.cursor = cur;
  }
  window.addEventListener('mousedown', function(e) {
    dragging = false;
    if (e.button !== 0 || e.ctrlKey) return;
    var rDir = hitResizeDir(e.clientX, e.clientY);
    if (rDir && window.chrome && window.chrome.webview) {
      e.preventDefault();
      e.stopPropagation();
      window.chrome.webview.postMessage(JSON.stringify({ action: 'startResize', dir: rDir }));
      return;
    }
    var el = e.target instanceof Element ? e.target : null;
    if (el && el.closest(INTERACTIVE)) return;
    if (!el || !el.closest('[data-drag-region]')) return;
    dragging = true;
    sx = e.screenX;
    sy = e.screenY;
  }, true);
  window.addEventListener('mousemove', function(e) {
    if (!dragging && (e.buttons & 1) === 0) {
      var rDir = hitResizeDir(e.clientX, e.clientY);
      setEdgeCursor(rDir ? (CURSOR_MAP[rDir] || '') : '');
    }
    if (!dragging) return;
    if ((e.buttons & 1) === 0) { dragging = false; return; }
    var dx = e.screenX - sx, dy = e.screenY - sy;
    if (dx * dx + dy * dy >= 9) {
      dragging = false;
      if (window.chrome && window.chrome.webview) {
        window.chrome.webview.postMessage('{"action":"startDrag"}');
      }
    }
  }, true);
  window.addEventListener('mouseup', function() { dragging = false; }, true);
  document.addEventListener('mouseleave', function() { setEdgeCursor(''); }, true);
  window.addEventListener('dblclick', function(e) {
    if (e.button !== 0) return;
    if (hitResizeDir(e.clientX, e.clientY)) return;
    var el = e.target instanceof Element ? e.target : null;
    if (el && el.closest(INTERACTIVE)) return;
    if (!el || !el.closest('[data-drag-region]')) return;
    if (window.chrome && window.chrome.webview) {
      window.chrome.webview.postMessage('{"action":"toggleMaximize"}');
    }
  }, true);
})();`, tok)
}

func applyFramelessDWMChrome(hwnd uintptr, dark bool) {
	if hwnd == 0 {
		return
	}
	if procDwmExtendFrameIntoClientArea.Find() == nil {
		margins := dwmMargins{cxLeftWidth: 0, cxRightWidth: 0, cyTopHeight: 1, cyBottomHeight: 0}
		procDwmExtendFrameIntoClientArea.Call(hwnd, uintptr(unsafe.Pointer(&margins)))
	}
	if procDwmSetWindowAttribute.Find() == nil {
		var darkInt int32
		if dark {
			darkInt = 1
		}
		// DWMWA_USE_IMMERSIVE_DARK_MODE = 20 (Win10 2004+ / Win11), fallback 19 (Win10 1809)
		r, _, _ := procDwmSetWindowAttribute.Call(hwnd, 20, uintptr(unsafe.Pointer(&darkInt)), 4)
		if r != 0 {
			procDwmSetWindowAttribute.Call(hwnd, 19, uintptr(unsafe.Pointer(&darkInt)), 4)
		}
		// DWMWA_WINDOW_CORNER_PREFERENCE = 33, DWMWCP_ROUND = 2 (Win11 rounded corners; ignored on Win10)
		var cornerRound int32 = 2
		procDwmSetWindowAttribute.Call(hwnd, 33, uintptr(unsafe.Pointer(&cornerRound)), 4)
	}
	const (
		swpNoSize       = 0x0001
		swpNoMove       = 0x0002
		swpNoZOrder     = 0x0004
		swpNoActivate   = 0x0010
		swpFrameChanged = 0x0020
	)
	procSetWindowPos.Call(hwnd, 0, 0, 0, 0, 0, swpNoMove|swpNoSize|swpNoZOrder|swpNoActivate|swpFrameChanged)
}

func maximizedTopInset(dpi int) int32 {
	if procGetSystemMetricsForDpi.Find() == nil && dpi > 0 {
		cyFrame, _, _ := procGetSystemMetricsForDpi.Call(smCySizeFrame, uintptr(dpi))
		cxPad, _, _ := procGetSystemMetricsForDpi.Call(smCxPaddedBorder, uintptr(dpi))
		if cyFrame > 0 {
			return int32(cyFrame + cxPad)
		}
	}
	cyFrame, _, _ := procGetSystemMetrics.Call(smCySizeFrame)
	cxPad, _, _ := procGetSystemMetrics.Call(smCxPaddedBorder)
	if cyFrame > 0 {
		return int32(cyFrame + cxPad)
	}
	return int32(8 * dpi / 96)
}

func maximizedSideInset(dpi int) int32 {
	if procGetSystemMetricsForDpi.Find() == nil && dpi > 0 {
		cxFrame, _, _ := procGetSystemMetricsForDpi.Call(smCxSizeFrame, uintptr(dpi))
		cxPad, _, _ := procGetSystemMetricsForDpi.Call(smCxPaddedBorder, uintptr(dpi))
		if cxFrame > 0 {
			return int32(cxFrame + cxPad)
		}
	}
	cxFrame, _, _ := procGetSystemMetrics.Call(smCxSizeFrame)
	cxPad, _, _ := procGetSystemMetrics.Call(smCxPaddedBorder)
	if cxFrame > 0 {
		return int32(cxFrame + cxPad)
	}
	return int32(8 * dpi / 96)
}

func cursorScreenLParam() uintptr {
	var pt winPoint
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	return uintptr(uint16(pt.x)) | (uintptr(uint16(pt.y)) << 16)
}

func (st *trayAppState) handleWebMessage(raw string) {
	if st == nil || st.hwnd == 0 {
		return
	}
	var msg struct {
		Action string `json:"action"`
		Dir    string `json:"dir"`
		Dark   bool   `json:"dark"`
		Enable bool   `json:"enable"`
		Title  string `json:"title"`
		URL    string `json:"url"`
	}
	if json.Unmarshal([]byte(raw), &msg) != nil {
		return
	}
	switch msg.Action {
	case "startDrag":
		lp := cursorScreenLParam()
		procReleaseCapture.Call()
		procPostMessageW.Call(st.hwnd, wmNCLButtonDown, htCaption, lp)
	case "startResize":
		if zoomed, _, _ := procIsZoomed.Call(st.hwnd); zoomed != 0 {
			return
		}
		var ht uintptr
		switch msg.Dir {
		case "l":
			ht = htLeft
		case "r":
			ht = htRight
		case "t":
			ht = htTop
		case "b":
			ht = htBottom
		case "tl":
			ht = htTopLeft
		case "tr":
			ht = htTopRight
		case "bl":
			ht = htBottomLeft
		case "br":
			ht = htBottomRight
		}
		if ht != 0 {
			lp := cursorScreenLParam()
			procReleaseCapture.Call()
			procPostMessageW.Call(st.hwnd, wmNCLButtonDown, ht, lp)
		}
	case "minimize":
		procShowWindow.Call(st.hwnd, swMinimize)
	case "toggleMaximize":
		if zoomed, _, _ := procIsZoomed.Call(st.hwnd); zoomed != 0 {
			procShowWindow.Call(st.hwnd, swRestore)
		} else {
			procShowWindow.Call(st.hwnd, swMaximize)
		}
	case "close":
		st.hideNativeWindowOnUIThread()
	case "setTheme":
		applyFramelessDWMChrome(st.hwnd, msg.Dark)
	case "pickApp":
		st.openNativeAppPickerAsync(msg.Title)
	case "setPrivilege":
		st.setDaemonPrivilege(msg.Enable, true)
	case "setAutoStart":
		setAutoStartEnabled(msg.Enable, st.exePath)
	case "retryDaemon":
		go func() {
			if st.ensureDaemonRunning() && st.hwnd != 0 {
				procPostMessageW.Call(st.hwnd, wmReloadPanelMsg, 0, 0)
			}
		}()
	case "openInstallDir":
		verbPtr, _ := syscall.UTF16PtrFromString("open")
		dirPtr, _ := syscall.UTF16PtrFromString(st.exeDir)
		procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verbPtr)), uintptr(unsafe.Pointer(dirPtr)), 0, 0, 1)
	case "openConfigDir":
		_ = os.MkdirAll(st.configDir, 0o700)
		verbPtr, _ := syscall.UTF16PtrFromString("open")
		dirPtr, _ := syscall.UTF16PtrFromString(st.configDir)
		procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verbPtr)), uintptr(unsafe.Pointer(dirPtr)), 0, 0, 1)
	case "openReleases":
		verbPtr, _ := syscall.UTF16PtrFromString("open")
		urlPtr, _ := syscall.UTF16PtrFromString("https://github.com/Xy718/XyHomeIP/releases/latest")
		procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verbPtr)), uintptr(unsafe.Pointer(urlPtr)), 0, 0, 1)
	case "openExternalURL":
		target := strings.TrimSpace(msg.URL)
		if strings.HasPrefix(target, "https://") {
			verbPtr, _ := syscall.UTF16PtrFromString("open")
			urlPtr, _ := syscall.UTF16PtrFromString(target)
			procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verbPtr)), uintptr(unsafe.Pointer(urlPtr)), 0, 0, 1)
		}
	}
}

func htmlEscapeText(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
	return r.Replace(s)
}

func (st *trayAppState) buildOfflineRecoveryHTML() string {
	daemonPath := filepath.Join(st.exeDir, "xyhomeipd.exe")
	_, statErr := os.Stat(daemonPath)
	missingDaemon := statErr != nil
	reasonTitle := "本地后台服务未能启动"
	reasonDesc := "本地守护服务 (127.0.0.1:22899) 暂未响应，您可以点击下方按钮重新尝试拉起服务。"
	if missingDaemon {
		reasonTitle = "未找到后台核心程序 xyhomeipd.exe"
		reasonDesc = "该文件可能在刚才更新时被火绒或其他安全软件误判拦截并移入隔离区。请先将下方安装目录加入火绒「信任区」（并在火绒隔离区恢复文件，或直接重新运行最新 setup.exe 安装包覆盖修复，原有订阅与节点配置均完好保留）。"
	}
	return fmt.Sprintf(`<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>XyHomeIP</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; user-select: none; }
  body {
    font-family: "Segoe UI Variable Text", "Segoe UI", "Microsoft YaHei UI", sans-serif;
    background: #fafafa; color: #18181b; height: 100vh; display: flex; flex-direction: column; overflow: hidden;
  }
  header {
    height: 48px; display: flex; align-items: center; justify-content: space-between;
    border-bottom: 1px solid #e4e4e7; background: #ffffff; padding-left: 18px; flex-shrink: 0;
  }
  .brand { font-size: 13px; font-weight: 600; display: flex; align-items: center; gap: 8px; }
  .win-btns { display: flex; height: 100%%; align-items: stretch; }
  .win-btn {
    width: 46px; border: none; background: transparent; color: #52525b; cursor: pointer;
    display: flex; align-items: center; justify-content: center; font-size: 14px; transition: background .12s, color .12s;
  }
  .win-btn:hover { background: #f4f4f5; color: #18181b; }
  .win-btn.close:hover { background: #e81123; color: #ffffff; }
  main { flex: 1; display: flex; align-items: center; justify-content: center; padding: 24px; }
  .card {
    max-width: 540px; width: 100%%; background: #ffffff; border: 1px solid #e4e4e7;
    border-radius: 14px; padding: 24px; box-shadow: 0 4px 20px rgba(0,0,0,0.04);
  }
  h2 { font-size: 16px; font-weight: 600; color: #18181b; margin-bottom: 8px; }
  p { font-size: 12.5px; line-height: 1.65; color: #52525b; margin-bottom: 14px; }
  .path-box {
    font-family: Consolas, monospace; font-size: 11.5px; background: #f4f4f5; border: 1px solid #e4e4e7;
    border-radius: 8px; padding: 9px 12px; color: #27272a; word-break: break-all; user-select: text; margin-bottom: 18px;
  }
  .actions { display: flex; flex-wrap: wrap; gap: 10px; }
  .btn {
    height: 34px; padding: 0 14px; border-radius: 8px; font-size: 12.5px; font-weight: 500;
    cursor: pointer; border: 1px solid #e4e4e7; background: #ffffff; color: #18181b; transition: background .12s;
  }
  .btn:hover { background: #f4f4f5; }
  .btn.primary { background: #18181b; color: #ffffff; border-color: #18181b; }
  .btn.primary:hover { background: #27272a; }
</style>
</head>
<body>
  <header data-drag-region="true">
    <div class="brand">XyHomeIP 服务恢复向导</div>
    <div class="win-btns" data-no-drag="true">
      <button class="win-btn" title="最小化" onclick="sendAct('minimize')">&#8212;</button>
      <button class="win-btn" title="最大化 / 还原" onclick="sendAct('toggleMaximize')">&#9633;</button>
      <button class="win-btn close" title="隐藏到系统托盘" onclick="sendAct('close')">&#10005;</button>
    </div>
  </header>
  <main>
    <div class="card">
      <h2>%s</h2>
      <p>%s</p>
      <div class="path-box">%s</div>
      <div class="actions">
        <button class="btn primary" onclick="retryNow(this)">重新检测并启动服务</button>
        <button class="btn" onclick="sendAct('openInstallDir')">打开程序安装目录</button>
        <button class="btn" onclick="sendAct('openReleases')">下载最新安装包修复</button>
      </div>
    </div>
  </main>
  <script>
    function sendAct(action) {
      if (window.chrome && window.chrome.webview) {
        window.chrome.webview.postMessage(JSON.stringify({ action: action }));
      }
    }
    function retryNow(btn) {
      var orig = btn.textContent;
      btn.textContent = "正在尝试启动...";
      btn.disabled = true;
      sendAct("retryDaemon");
      setTimeout(function() { btn.textContent = orig; btn.disabled = false; }, 2200);
    }
  </script>
</body>
</html>`, htmlEscapeText(reasonTitle), htmlEscapeText(reasonDesc), htmlEscapeText(st.exeDir))
}

func (st *trayAppState) openNativeAppPickerAsync(customTitle string) {
	if st == nil || st.hwnd == 0 {
		return
	}
	if !st.pickingApp.CompareAndSwap(false, true) {
		return
	}
	ownerHwnd := st.hwnd
	titleText := strings.TrimSpace(customTitle)
	if titleText == "" {
		titleText = "选择要关联的 Windows 应用程序 (.exe)"
	}
	go func() {
		defer st.pickingApp.Store(false)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		fileBuf := make([]uint16, 4096)
		filter := encodeFilterUTF16("应用程序 (*.exe;*.lnk)\x00*.exe;*.lnk\x00所有文件 (*.*)\x00*.*\x00")
		titlePtr, _ := syscall.UTF16PtrFromString(titleText)
		var initDirPtr *uint16
		if pf := os.Getenv("ProgramFiles"); pf != "" {
			initDirPtr, _ = syscall.UTF16PtrFromString(pf)
		}
		const (
			ofnPathMustExist = 0x00000800
			ofnFileMustExist = 0x00001000
			ofnNoChangeDir   = 0x00000008
			ofnExplorer      = 0x00080000
		)
		ofn := winOpenFileNameW{
			lStructSize:     uint32(unsafe.Sizeof(winOpenFileNameW{})),
			hwndOwner:       ownerHwnd,
			lpstrFilter:     &filter[0],
			nFilterIndex:    1,
			lpstrFile:       &fileBuf[0],
			nMaxFile:        uint32(len(fileBuf)),
			lpstrInitialDir: initDirPtr,
			lpstrTitle:      titlePtr,
			flags:           ofnPathMustExist | ofnFileMustExist | ofnNoChangeDir | ofnExplorer,
		}
		ret, _, _ := procGetOpenFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
		if ret == 0 {
			return
		}
		selected := strings.TrimSpace(syscall.UTF16ToString(fileBuf))
		if selected == "" {
			return
		}
		if strings.HasSuffix(strings.ToLower(selected), ".lnk") {
			if raw, rErr := os.ReadFile(selected); rErr == nil {
				if resolved := strings.TrimSpace(netenv.ParseWindowsLnkTarget(raw)); resolved != "" {
					selected = resolved
				}
			}
		}
		_, dispName := procmap.ExtractOuterAppBundle(selected)
		if dispName == "" {
			dispName = strings.TrimSuffix(filepath.Base(selected), filepath.Ext(selected))
		}
		st.pickMu.Lock()
		st.pickedAppPath = selected
		st.pickedAppName = dispName
		st.pickMu.Unlock()
		procPostMessageW.Call(ownerHwnd, wmPickedAppMsg, 0, 0)
	}()
}

func isTrayOrShellWindow(h uintptr) bool {
	if h == 0 {
		return false
	}
	if app != nil && h == app.trayHwnd {
		return true
	}
	var buf [128]uint16
	n, _, _ := procGetClassNameW.Call(h, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 {
		return false
	}
	cls := strings.ToLower(syscall.UTF16ToString(buf[:n]))
	return strings.Contains(cls, "tray") ||
		strings.Contains(cls, "notifyicon") ||
		strings.Contains(cls, "overflowxamlisland")
}

func forceForegroundWindow(hwnd uintptr) {
	if hwnd == 0 {
		return
	}
	fgHwnd, _, _ := procGetForegroundWindow.Call()
	curTid, _, _ := procGetCurrentThreadId.Call()
	var fgTid uintptr
	if fgHwnd != 0 {
		fgTid, _, _ = procGetWindowThreadProcessId.Call(fgHwnd, 0)
	}
	attached := false
	if fgTid != 0 && curTid != 0 && fgTid != curTid {
		r, _, _ := procAttachThreadInput.Call(curTid, fgTid, 1)
		attached = r != 0
	}

	if iconic, _, _ := procIsIconic.Call(hwnd); iconic != 0 {
		procShowWindow.Call(hwnd, swRestore)
	} else if vis, _, _ := procIsWindowVisible.Call(hwnd); vis == 0 {
		procShowWindow.Call(hwnd, swShowNormal)
	}

	const (
		swpNoSize     = 0x0001
		swpNoMove     = 0x0002
		swpShowWindow = 0x0040
	)
	hwndTopMost := ^uintptr(0)   // HWND_TOPMOST (-1)
	hwndNoTopMost := ^uintptr(1) // HWND_NOTOPMOST (-2)
	procSetWindowPos.Call(hwnd, hwndTopMost, 0, 0, 0, 0, swpNoMove|swpNoSize|swpShowWindow)
	procSetWindowPos.Call(hwnd, hwndNoTopMost, 0, 0, 0, 0, swpNoMove|swpNoSize|swpShowWindow)
	procUpdateWindow.Call(hwnd)
	procBringWindowToTop.Call(hwnd)
	procSetForegroundWindow.Call(hwnd)
	procSetActiveWindow.Call(hwnd)
	procSetFocus.Call(hwnd)

	if attached {
		procAttachThreadInput.Call(curTid, fgTid, 0)
	}

	// Cancel any pending Windows taskbar flash caused by ForegroundLockTimeout
	fwi := flashWInfo{
		cbSize:  uint32(unsafe.Sizeof(flashWInfo{})),
		hwnd:    hwnd,
		dwFlags: 0, // FLASHW_STOP
	}
	procFlashWindowEx.Call(uintptr(unsafe.Pointer(&fwi)))
}

func (st *trayAppState) showNativeWindowOnUIThread() {
	if !st.webviewReady || st.hwnd == 0 {
		go func() {
			st.ensureDaemonRunning()
			u, _ := st.buildPanelURL()
			st.openFallbackBrowser(u)
		}()
		return
	}

	panelURL, tok := st.buildPanelURL()
	if ok, _, _ := pingDaemon(st.listenAddr); !ok {
		if !st.ensureDaemonRunning() {
			st.showingRecovery.Store(true)
			st.chromium.NavigateToString(st.buildOfflineRecoveryHTML())
		} else {
			st.showingRecovery.Store(false)
			panelURL, tok = st.buildPanelURL()
			if tok != "" {
				st.lastLoadedToken = tok
				st.chromium.Init(buildWinShellInitScript(tok))
			}
			st.chromium.Navigate(panelURL)
		}
	} else if st.showingRecovery.Swap(false) || (tok != "" && tok != st.lastLoadedToken) {
		st.lastLoadedToken = tok
		st.chromium.Init(buildWinShellInitScript(tok))
		st.chromium.Navigate(panelURL)
	}

	st.deactivatedToTray = false
	forceForegroundWindow(st.hwnd)
	_ = st.chromium.Show()
	st.chromium.Resize()
	st.chromium.Focus()
}

func (st *trayAppState) hideNativeWindowOnUIThread() {
	if st.hwnd == 0 {
		return
	}
	st.deactivatedToTray = false
	if st.webviewReady && st.chromium != nil {
		_ = st.chromium.Hide()
	}
	procShowWindow.Call(st.hwnd, swHide)
}

func (st *trayAppState) toggleWindowOnTrayClick() {
	nowMs := time.Now().UnixMilli()
	if nowMs-st.lastTrayClickMs < 220 {
		return
	}
	st.lastTrayClickMs = nowMs

	if !st.webviewReady || st.hwnd == 0 {
		st.showNativeWindowOnUIThread()
		return
	}
	vis, _, _ := procIsWindowVisible.Call(st.hwnd)
	iconic, _, _ := procIsIconic.Call(st.hwnd)
	wasRecentlyActive := st.deactivatedToTray || (nowMs-st.lastDeactivatedMs < 450)
	if vis != 0 && iconic == 0 && wasRecentlyActive {
		st.hideNativeWindowOnUIThread()
	} else {
		st.showNativeWindowOnUIThread()
	}
}

func isAutoStartEnabled() bool {
	subKey, _ := syscall.UTF16PtrFromString(`Software\Microsoft\Windows\CurrentVersion\Run`)
	valName, _ := syscall.UTF16PtrFromString("XyHomeIP")
	var hKey syscall.Handle
	const keyRead = 0x20019
	r, _, _ := procRegOpenKeyExW.Call(
		uintptr(hkcuHandle),
		uintptr(unsafe.Pointer(subKey)),
		0,
		keyRead,
		uintptr(unsafe.Pointer(&hKey)),
	)
	if r != 0 {
		return false
	}
	defer procRegCloseKey.Call(uintptr(hKey))

	var dataLen uint32
	r, _, _ = procRegQueryValueExW.Call(
		uintptr(hKey),
		uintptr(unsafe.Pointer(valName)),
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&dataLen)),
	)
	return r == 0 && dataLen > 2
}

func setAutoStartEnabled(enable bool, exePath string) {
	subKey, _ := syscall.UTF16PtrFromString(`Software\Microsoft\Windows\CurrentVersion\Run`)
	valName, _ := syscall.UTF16PtrFromString("XyHomeIP")
	var hKey syscall.Handle
	const keyWrite = 0x20006
	var disp uint32
	r, _, _ := procRegCreateKeyExW.Call(
		uintptr(hkcuHandle),
		uintptr(unsafe.Pointer(subKey)),
		0,
		0,
		0,
		keyWrite,
		0,
		uintptr(unsafe.Pointer(&hKey)),
		uintptr(unsafe.Pointer(&disp)),
	)
	if r != 0 {
		return
	}
	defer procRegCloseKey.Call(uintptr(hKey))

	if !enable {
		procRegDeleteValueW.Call(uintptr(hKey), uintptr(unsafe.Pointer(valName)))
		return
	}
	cmdStr := syscall.EscapeArg(exePath) + " --silent"
	utf16Val, err := syscall.UTF16FromString(cmdStr)
	if err != nil {
		return
	}
	const regSZ = 1
	procRegSetValueExW.Call(
		uintptr(hKey),
		uintptr(unsafe.Pointer(valName)),
		0,
		regSZ,
		uintptr(unsafe.Pointer(&utf16Val[0])),
		uintptr(len(utf16Val)*2),
	)
}

func (st *trayAppState) postPrivResultToWeb(ok bool, msg, tok string) {
	if st == nil || st.hwnd == 0 {
		return
	}
	st.privMu.Lock()
	st.privResOK = ok
	st.privResMsg = msg
	st.privResToken = tok
	st.privMu.Unlock()
	procPostMessageW.Call(st.hwnd, wmPrivResultMsg, 0, 0)
}

func (st *trayAppState) setDaemonPrivilege(wantEnable bool, notifyWeb bool) {
	go func() {
		if !st.switchingPriv.CompareAndSwap(false, true) {
			return
		}
		defer func() {
			time.Sleep(800 * time.Millisecond)
			st.switchingPriv.Store(false)
		}()

		tok, addr := readTokenAndAddr(st.configDir)
		if wantEnable {
			if st.daemonPrivileged.Load() {
				if notifyWeb {
					st.postPrivResultToWeb(true, "当前已处于管理员权限模式", tok)
				}
				return
			}
			cleanupOrRecoverOldFiles(st.exeDir)
			daemonExe := filepath.Join(st.exeDir, "xyhomeipd.exe")
			if _, statErr := os.Stat(daemonExe); statErr != nil {
				if notifyWeb {
					st.postPrivResultToWeb(false, "未找到 xyhomeipd.exe，请检查安装目录是否被安全软件隔离", tok)
				}
				return
			}

			// Fast-path: if the elevated scheduled task is already registered for this binary,
			// hand off silently via Task Scheduler without prompting UAC again.
			if netenv.IsWindowsElevatedDaemonTaskRegistered(daemonExe) {
				if tok != "" {
					req, reqErr := http.NewRequest(http.MethodPost, "http://"+addr+"/api/daemon/shutdown", nil)
					if reqErr == nil {
						req.Header.Set("X-XyHomeIP-Token", tok)
						cl := &http.Client{
							Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
							Timeout:   1200 * time.Millisecond,
						}
						if resp, dErr := cl.Do(req); dErr == nil {
							_ = resp.Body.Close()
						}
					}
					waitFree := time.Now().Add(2500 * time.Millisecond)
					for time.Now().Before(waitFree) {
						if ok, _, _ := pingDaemon(addr); !ok {
							break
						}
						time.Sleep(120 * time.Millisecond)
					}
				}
				if netenv.RunWindowsElevatedDaemonTask() == nil {
					taskDeadline := time.Now().Add(5500 * time.Millisecond)
					for time.Now().Before(taskDeadline) {
						_, curAddr := readTokenAndAddr(st.configDir)
						if ok, priv, _ := pingDaemon(curAddr); ok && priv {
							st.daemonPrivileged.Store(true)
							st.updateTrayTip()
							newTok, _ := readTokenAndAddr(st.configDir)
							if notifyWeb {
								st.postPrivResultToWeb(true, "已启用管理员权限（支持 TUN 模式）", newTok)
							} else if st.hwnd != 0 {
								procPostMessageW.Call(st.hwnd, wmReloadPanelMsg, 0, 0)
							}
							return
						}
						time.Sleep(150 * time.Millisecond)
					}
				}
			}

			argParts := []string{
				"--elevate-handoff",
				"--wait-port-handoff",
				"--config-dir", syscall.EscapeArg(st.configDir),
			}
			if st.userHome != "" {
				argParts = append(argParts, "--user-home", syscall.EscapeArg(st.userHome))
			}
			singboxExe := filepath.Join(st.exeDir, "sing-box.exe")
			if _, sErr := os.Stat(singboxExe); sErr == nil {
				argParts = append(argParts, "--singbox-bin", syscall.EscapeArg(singboxExe))
			} else if tbExe := filepath.Join(st.exeDir, "traffic-box.exe"); func() bool { _, e := os.Stat(tbExe); return e == nil }() {
				argParts = append(argParts, "--singbox-bin", syscall.EscapeArg(tbExe))
			}
			paramStr := strings.Join(argParts, " ")

			verbPtr, _ := syscall.UTF16PtrFromString("runas")
			exePtr, _ := syscall.UTF16PtrFromString(daemonExe)
			paramPtr, _ := syscall.UTF16PtrFromString(paramStr)
			dirPtr, _ := syscall.UTF16PtrFromString(st.exeDir)

			var sei shellExecuteInfoW
			sei.cbSize = uint32(unsafe.Sizeof(sei))
			sei.fMask = seeMaskNoCloseProcess
			sei.hwnd = st.hwnd
			sei.lpVerb = verbPtr
			sei.lpFile = exePtr
			sei.lpParameters = paramPtr
			sei.lpDirectory = dirPtr
			sei.nShow = swHide

			r, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&sei)))
			if r == 0 {
				var errno syscall.Errno
				if e, ok := callErr.(syscall.Errno); ok {
					errno = e
				}
				if errno == winErrorCancelled || errno == winErrorAccessDenied {
					// User cancelled UAC dialog
					if notifyWeb {
						st.postPrivResultToWeb(false, "", "")
					}
					return
				}
				if notifyWeb {
					st.postPrivResultToWeb(false, fmt.Sprintf("启动管理员服务失败（错误码 %d），请检查安全软件拦截设置", int(errno)), tok)
				}
				return
			}
			if sei.hProcess != 0 {
				defer procCloseHandle.Call(uintptr(sei.hProcess))
			}

			// Proactively ask the current unprivileged daemon (using desktop user's exact token) to release :22899 immediately
			if tok != "" {
				go func(oldAddr, oldTok string) {
					req, reqErr := http.NewRequest(http.MethodPost, "http://"+oldAddr+"/api/daemon/shutdown", nil)
					if reqErr == nil {
						req.Header.Set("X-XyHomeIP-Token", oldTok)
						cl := &http.Client{
							Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
							Timeout:   900 * time.Millisecond,
						}
						if resp, dErr := cl.Do(req); dErr == nil {
							_ = resp.Body.Close()
						}
					}
				}(addr, tok)
			}

			deadline := time.Now().Add(15 * time.Second)
			succeeded := false
			exitedEarly := false
			for time.Now().Before(deadline) {
				_, curAddr := readTokenAndAddr(st.configDir)
				if ok, priv, _ := pingDaemon(curAddr); ok && priv {
					st.daemonPrivileged.Store(true)
					st.updateTrayTip()
					succeeded = true
					break
				}
				if sei.hProcess != 0 {
					waitRet, _, _ := procWaitForSingleObject.Call(uintptr(sei.hProcess), 0)
					if waitRet == 0 { // WAIT_OBJECT_0: elevated xyhomeipd.exe exited prematurely
						time.Sleep(120 * time.Millisecond)
						_, curAddr2 := readTokenAndAddr(st.configDir)
						if ok, priv, _ := pingDaemon(curAddr2); ok && priv {
							st.daemonPrivileged.Store(true)
							st.updateTrayTip()
							succeeded = true
						} else {
							exitedEarly = true
						}
						break
					}
				}
				time.Sleep(150 * time.Millisecond)
			}
			newTok, _ := readTokenAndAddr(st.configDir)
			if succeeded {
				if notifyWeb {
					st.postPrivResultToWeb(true, "已启用管理员权限（支持 TUN 模式）", newTok)
				} else if st.hwnd != 0 {
					procPostMessageW.Call(st.hwnd, wmReloadPanelMsg, 0, 0)
				}
				return
			}

			// If elevated daemon failed to start or exited early, recover unprivileged daemon so panel stays usable
			st.ensureDaemonRunningAllowSwitch(true)
			newTok, _ = readTokenAndAddr(st.configDir)
			if notifyWeb {
				errMsg := "启用管理员权限未能完成，请重试"
				if exitedEarly {
					if logTail := readLastDaemonLogLine(st.configDir); logTail != "" {
						errMsg = "管理员守护服务启动失败：" + logTail
					} else {
						errMsg = "管理员守护服务启动后异常退出，请检查安全软件是否拦截了 xyhomeipd.exe"
					}
				}
				st.postPrivResultToWeb(false, errMsg, newTok)
			}
			return
		}

		// Drop back to standard user mode: ask elevated daemon to unregister persistent scheduled task,
		// shut down cleanly, and respawn unelevated from tray.
		if tok != "" {
			req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/api/daemon/shutdown?drop_privilege=1", nil)
			if err == nil {
				req.Header.Set("X-XyHomeIP-Token", tok)
				cl := &http.Client{Timeout: 2500 * time.Millisecond}
				if resp, dErr := cl.Do(req); dErr == nil {
					_ = resp.Body.Close()
				}
			}
		}
		waitClose := time.Now().Add(3 * time.Second)
		for time.Now().Before(waitClose) {
			if ok, _, _ := pingDaemon(addr); !ok {
				break
			}
			time.Sleep(150 * time.Millisecond)
		}
		ok := st.ensureDaemonRunningMode(true, false)
		st.updateTrayTip()
		newTok, _ := readTokenAndAddr(st.configDir)
		if ok {
			if notifyWeb {
				st.postPrivResultToWeb(true, "已切换回普通用户模式", newTok)
			} else if st.hwnd != 0 {
				procPostMessageW.Call(st.hwnd, wmReloadPanelMsg, 0, 0)
			}
		} else if notifyWeb {
			st.postPrivResultToWeb(false, "重启普通用户服务失败，请重试", newTok)
		}
	}()
}

func (st *trayAppState) toggleDaemonPrivilege() {
	wantEnable := !st.daemonPrivileged.Load()
	st.setDaemonPrivilege(wantEnable, false)
}

func (st *trayAppState) quitAll() {
	st.quitting.Store(true)
	st.removeTrayIcon()

	tok, addr := readTokenAndAddr(st.configDir)
	if tok != "" {
		req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/api/daemon/shutdown", nil)
		if err == nil {
			req.Header.Set("X-XyHomeIP-Token", tok)
			cl := &http.Client{Timeout: 1500 * time.Millisecond}
			if resp, dErr := cl.Do(req); dErr == nil {
				_ = resp.Body.Close()
			}
		}
	}
	if st.hwnd != 0 {
		procDestroyWindow.Call(st.hwnd)
	}
	if st.trayHwnd != 0 {
		procDestroyWindow.Call(st.trayHwnd)
	}
	procPostQuitMessage.Call(0)
}

func (st *trayAppState) notifyOwnerHwnd() uintptr {
	if st.trayHwnd != 0 {
		return st.trayHwnd
	}
	return st.hwnd
}

func (st *trayAppState) buildNotifyIconData(flags uint32) notifyIconDataW {
	icon := st.hIconSm
	if icon == 0 {
		icon = st.hIconBig
	}
	nid := notifyIconDataW{
		cbSize:           uint32(unsafe.Sizeof(notifyIconDataW{})),
		hWnd:             st.notifyOwnerHwnd(),
		uID:              1,
		uFlags:           flags,
		uCallbackMessage: wmTrayCallback,
		hIcon:            icon,
	}
	tip := fmt.Sprintf("XyHomeIP v%s", appVersion)
	if st.daemonPrivileged.Load() {
		tip += " (管理员模式)"
	}
	u16, _ := syscall.UTF16FromString(tip)
	copy(nid.szTip[:], u16)
	return nid
}

func (st *trayAppState) addTrayIcon() {
	nid := st.buildNotifyIconData(nifMessage | nifIcon | nifTip)
	procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
}

func (st *trayAppState) updateTrayTip() {
	if st.notifyOwnerHwnd() == 0 {
		return
	}
	nid := st.buildNotifyIconData(nifTip)
	procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func (st *trayAppState) removeTrayIcon() {
	if st.notifyOwnerHwnd() == 0 {
		return
	}
	nid := st.buildNotifyIconData(0)
	procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
}

type trayOvpnProfileItem struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Server string `json:"server"`
}

type trayLiveState struct {
	OK                  bool                  `json:"ok"`
	Privileged          bool                  `json:"privileged"`
	DispatcherPort      int                   `json:"dispatcher_port"`
	EngineCore          string                `json:"engine_core"`
	TrafficBoxVersion   string                `json:"traffic_box_version"`
	SingBoxVersion      string                `json:"sing_box_version"`
	TrafficBoxAvailable bool                  `json:"traffic_box_available"`
	SingBoxAvailable    bool                  `json:"sing_box_available"`
	ResEnabled          bool                  `json:"res_enabled"`
	ResMode             string                `json:"res_mode"`
	ResGlobalProxyName  string                `json:"res_global_proxy_name"`
	ResProxyCount       int                   `json:"res_proxy_count"`
	EnabledSeriesCount  int                   `json:"enabled_series_count"`
	TunEnabled          bool                  `json:"tun_enabled"`
	TunActive           bool                  `json:"tun_active"`
	ClashEnabled        bool                  `json:"clash_enabled"`
	ClashMode           string                `json:"clash_mode"`
	ClashActiveNode     string                `json:"clash_active_node"`
	SetSystemProxy      bool                  `json:"set_system_proxy"`
	OvpnEnabled         bool                  `json:"ovpn_enabled"`
	OvpnProtocol        string                `json:"ovpn_protocol"`
	OvpnState           string                `json:"ovpn_state"`
	OvpnActiveID        string                `json:"ovpn_active_id"`
	OvpnActiveName      string                `json:"ovpn_active_name"`
	OvpnVirtualIP       string                `json:"ovpn_virtual_ip"`
	OvpnProfileCount    int                   `json:"ovpn_profile_count"`
	OvpnProfiles        []trayOvpnProfileItem `json:"ovpn_profiles"`
}

func (st *trayAppState) fetchTrayStateFast() (trayLiveState, bool) {
	tok, addr := readTokenAndAddr(st.configDir)
	if tok == "" || addr == "" {
		return trayLiveState{DispatcherPort: model.DefaultDispatcherPort, ClashMode: "rule", SetSystemProxy: true}, false
	}
	req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/api/tray-state", nil)
	if err != nil {
		return trayLiveState{DispatcherPort: model.DefaultDispatcherPort, ClashMode: "rule", SetSystemProxy: true}, false
	}
	req.Header.Set("X-XyHomeIP-Token", tok)
	cl := &http.Client{Timeout: 350 * time.Millisecond}
	resp, err := cl.Do(req)
	if err != nil {
		return trayLiveState{DispatcherPort: model.DefaultDispatcherPort, ClashMode: "rule", SetSystemProxy: true}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return trayLiveState{DispatcherPort: model.DefaultDispatcherPort, ClashMode: "rule", SetSystemProxy: true}, false
	}
	var out trayLiveState
	if json.NewDecoder(resp.Body).Decode(&out) != nil || !out.OK {
		return trayLiveState{DispatcherPort: model.DefaultDispatcherPort, ClashMode: "rule", SetSystemProxy: true}, false
	}
	if out.DispatcherPort <= 0 {
		out.DispatcherPort = model.DefaultDispatcherPort
	}
	if out.ClashMode == "" {
		out.ClashMode = "rule"
	}
	if out.ResMode == "" {
		out.ResMode = "series"
	}
	st.daemonPrivileged.Store(out.Privileged)
	return out, true
}

func (st *trayAppState) postDaemonActionAsync(apiPath string, payload map[string]any) {
	go func() {
		tok, addr := readTokenAndAddr(st.configDir)
		if tok == "" || addr == "" {
			return
		}
		body, _ := json.Marshal(payload)
		req, err := http.NewRequest(http.MethodPost, "http://"+addr+apiPath, bytes.NewReader(body))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-XyHomeIP-Token", tok)
			cl := &http.Client{Timeout: 4 * time.Second}
			if resp, dErr := cl.Do(req); dErr == nil {
				_ = resp.Body.Close()
			}
		}
		if st.hwnd != 0 && st.webviewReady && st.chromium != nil {
			st.chromium.Eval("window.dispatchEvent(new Event('focus'));")
		}
	}()
}

func copyWinClipboardText(hwnd uintptr, text string) {
	u16, err := syscall.UTF16FromString(text)
	if err != nil || len(u16) == 0 {
		return
	}
	r, _, _ := procOpenClipboard.Call(hwnd)
	if r == 0 {
		return
	}
	defer procCloseClipboard.Call()
	procEmptyClipboard.Call()

	const gmemMoveable = 0x0002
	const cfUnicodeText = 13
	byteLen := uintptr(len(u16) * 2)
	hMem, _, _ := procGlobalAlloc.Call(gmemMoveable, byteLen)
	if hMem == 0 {
		return
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		return
	}
	dst := unsafe.Slice((*uint16)(unsafe.Pointer(ptr)), len(u16))
	copy(dst, u16)
	procGlobalUnlock.Call(hMem)
	procSetClipboardData.Call(cfUnicodeText, hMem)
}

func (st *trayAppState) showContextMenu() {
	owner := st.notifyOwnerHwnd()
	if owner == 0 {
		return
	}
	live, hasLive := st.fetchTrayStateFast()

	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	appendTo := func(menu uintptr, flags uint32, id uintptr, label string) {
		var ptr uintptr
		if label != "" {
			u16, _ := syscall.UTF16PtrFromString(label)
			ptr = uintptr(unsafe.Pointer(u16))
		}
		procAppendMenuW.Call(menu, uintptr(flags), id, ptr)
	}

	appendTo(hMenu, mfString, cmdOpenPanel, "打开 XyHomeIP 控制面板")
	if hasLive {
		modeZh := "规则"
		if live.ClashMode == "global" {
			modeZh = "全局"
		} else if live.ClashMode == "direct" {
			modeZh = "直连"
		}
		clashLine := "常规代理: 已关闭"
		if live.ClashEnabled {
			if live.ClashActiveNode != "" {
				clashLine = fmt.Sprintf("常规代理: %s / %s", modeZh, live.ClashActiveNode)
			} else {
				clashLine = fmt.Sprintf("常规代理: %s", modeZh)
			}
		}
		resLine := "家宽锁定: 已关闭"
		if live.ResEnabled {
			if live.ResMode == "global" {
				if live.ResGlobalProxyName != "" {
					resLine = fmt.Sprintf("家宽锁定: 全局 / %s", live.ResGlobalProxyName)
				} else {
					resLine = "家宽锁定: 全局模式"
				}
			} else {
				resLine = fmt.Sprintf("家宽锁定: 模板分流 / %d 个生效", live.EnabledSeriesCount)
			}
		}
		appendTo(hMenu, mfString|mfGrayed, 0, clashLine)
		appendTo(hMenu, mfString|mfGrayed, 0, resLine)
		if live.OvpnProfileCount > 0 || live.OvpnEnabled {
			protoZh := "OpenVPN"
			switch strings.ToLower(strings.TrimSpace(live.OvpnProtocol)) {
			case "wireguard":
				protoZh = "WireGuard"
			case "ssh":
				protoZh = "SSH 跳板"
			}
			ovpnLine := "内网专网: 已关闭"
			if live.OvpnEnabled {
				switch live.OvpnState {
				case "connected":
					if live.OvpnVirtualIP != "" {
						ovpnLine = fmt.Sprintf("内网专网: %s / %s", protoZh, live.OvpnVirtualIP)
					} else if live.OvpnActiveName != "" {
						ovpnLine = fmt.Sprintf("内网专网: %s / %s", protoZh, live.OvpnActiveName)
					} else {
						ovpnLine = fmt.Sprintf("内网专网: %s / 已连接", protoZh)
					}
				case "connecting", "reconnecting":
					ovpnLine = fmt.Sprintf("内网专网: %s / 连接中", protoZh)
				case "auth_failed", "error":
					ovpnLine = fmt.Sprintf("内网专网: %s / 连接异常", protoZh)
				}
			}
			appendTo(hMenu, mfString|mfGrayed, 0, ovpnLine)
		}
	}
	appendTo(hMenu, mfSeparator, 0, "")

	baseFlag := uint32(mfString)
	if !hasLive {
		baseFlag |= mfGrayed
	}

	sysFlags := baseFlag
	if live.SetSystemProxy {
		sysFlags |= mfChecked
	}
	appendTo(hMenu, sysFlags, cmdToggleSysProxy, "系统代理接管")

	tunFlags := baseFlag
	tunLabel := "TUN 虚拟网卡"
	if !st.daemonPrivileged.Load() {
		tunLabel = "TUN 虚拟网卡 (需管理员权限)"
	} else if live.TunActive || live.TunEnabled {
		tunFlags |= mfChecked
	}
	appendTo(hMenu, tunFlags, cmdToggleTUN, tunLabel)

	appendTo(hMenu, mfSeparator, 0, "")

	clashFlags := baseFlag
	if live.ClashEnabled {
		clashFlags |= mfChecked
	}
	appendTo(hMenu, clashFlags, cmdToggleClash, "常规代理总开关")

	hModeSub, _, _ := procCreatePopupMenu.Call()
	if hModeSub != 0 {
		for _, item := range []struct {
			key   string
			id    uintptr
			label string
		}{
			{"rule", cmdModeRule, "规则模式"},
			{"global", cmdModeGlobal, "全局模式"},
			{"direct", cmdModeDirect, "直连模式"},
		} {
			f := baseFlag
			if live.ClashMode == item.key {
				f |= mfChecked
			}
			appendTo(hModeSub, f, item.id, item.label)
		}
		appendTo(hMenu, mfString|mfPopup, hModeSub, "常规分流模式")
	}

	resFlags := baseFlag
	if live.ResEnabled {
		resFlags |= mfChecked
	}
	appendTo(hMenu, resFlags, cmdToggleRes, "家宽锁定总开关")

	hResModeSub, _, _ := procCreatePopupMenu.Call()
	if hResModeSub != 0 {
		curResMode := live.ResMode
		if curResMode == "" {
			curResMode = "series"
		}
		serFlag := baseFlag
		if curResMode == "series" {
			serFlag |= mfChecked
		}
		appendTo(hResModeSub, serFlag, cmdResModeSeries, "按模板分流")

		glbFlag := baseFlag
		if hasLive && live.ResProxyCount == 0 {
			glbFlag |= mfGrayed
		}
		if curResMode == "global" {
			glbFlag |= mfChecked
		}
		appendTo(hResModeSub, glbFlag, cmdResModeGlobal, "全局家宽模式")
		appendTo(hMenu, mfString|mfPopup, hResModeSub, "家宽分流模式")
	}

	ovpnNeedsPriv := strings.EqualFold(live.OvpnProtocol, "openvpn") || strings.TrimSpace(live.OvpnProtocol) == ""
	ovpnFlags := baseFlag
	ovpnLabel := "内网专网连接"
	if live.OvpnProfileCount == 0 {
		ovpnLabel = "内网专网连接 / 待添加"
	} else if ovpnNeedsPriv && !st.daemonPrivileged.Load() {
		ovpnLabel = "内网专网连接 / 需管理员权限"
	} else if live.OvpnEnabled {
		ovpnFlags |= mfChecked
	}
	appendTo(hMenu, ovpnFlags, cmdToggleOpenVPN, ovpnLabel)

	st.ovpnMenuIDs = nil
	if len(live.OvpnProfiles) > 1 {
		hOvpnSub, _, _ := procCreatePopupMenu.Call()
		if hOvpnSub != 0 {
			for idx, p := range live.OvpnProfiles {
				if idx >= 32 || p.ID == "" {
					break
				}
				st.ovpnMenuIDs = append(st.ovpnMenuIDs, p.ID)
				pf := baseFlag
				itemNeedsPriv := strings.EqualFold(p.Type, "openvpn") || strings.TrimSpace(p.Type) == ""
				if itemNeedsPriv && !st.daemonPrivileged.Load() {
					pf |= mfGrayed
				}
				if p.ID == live.OvpnActiveID {
					pf |= mfChecked
				}
				pTag := "OpenVPN"
				if strings.EqualFold(p.Type, "wireguard") {
					pTag = "WireGuard"
				} else if strings.EqualFold(p.Type, "ssh") {
					pTag = "SSH"
				}
				name := p.Name
				if name == "" {
					name = p.ID
				}
				lbl := fmt.Sprintf("%s / %s", pTag, name)
				appendTo(hOvpnSub, pf, uintptr(cmdOvpnProfBase+idx), lbl)
			}
			appendTo(hMenu, mfString|mfPopup, hOvpnSub, "切换专网配置")
		}
	}

	hCoreSub, _, _ := procCreatePopupMenu.Call()
	if hCoreSub != 0 {
		curCore := live.EngineCore
		if curCore == "" {
			curCore = "traffic-box"
		}
		tbFlag := baseFlag
		if hasLive && !live.TrafficBoxAvailable && live.SingBoxAvailable {
			tbFlag |= mfGrayed
		}
		if curCore == "traffic-box" {
			tbFlag |= mfChecked
		}
		tbLabel := "traffic-box"
		if live.TrafficBoxVersion != "" {
			tbLabel = "traffic-box v" + live.TrafficBoxVersion
		}
		appendTo(hCoreSub, tbFlag, cmdCoreTrafficBox, tbLabel)

		sbFlag := baseFlag
		if hasLive && !live.SingBoxAvailable && live.TrafficBoxAvailable {
			sbFlag |= mfGrayed
		}
		if curCore == "sing-box" {
			sbFlag |= mfChecked
		}
		sbLabel := "sing-box"
		if live.SingBoxVersion != "" {
			sbLabel = "sing-box v" + live.SingBoxVersion
		}
		appendTo(hCoreSub, sbFlag, cmdCoreSingBox, sbLabel)
		appendTo(hMenu, mfString|mfPopup, hCoreSub, "代理内核")
	}

	appendTo(hMenu, mfSeparator, 0, "")

	appendTo(hMenu, mfString, cmdCopyProxyCmd, "复制终端代理命令 (PowerShell)")

	privFlags := uint32(mfString)
	if st.daemonPrivileged.Load() {
		privFlags |= mfChecked
	}
	appendTo(hMenu, privFlags, cmdTogglePriv, "管理员权限")

	autoFlags := uint32(mfString)
	if isAutoStartEnabled() {
		autoFlags |= mfChecked
	}
	appendTo(hMenu, autoFlags, cmdAutoStart, "开机自动启动")

	appendTo(hMenu, mfSeparator, 0, "")
	appendTo(hMenu, mfString, cmdQuitApp, "退出 XyHomeIP")

	var pt winPoint
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	// Activate hidden WS_EX_TOOLWINDOW trayHwnd (never flashes taskbar!) so TrackPopupMenu dismisses properly
	procSetForegroundWindow.Call(owner)
	procTrackPopupMenu.Call(
		hMenu,
		tpmRightButton|tpmBottomAlign,
		uintptr(pt.x),
		uintptr(pt.y),
		0,
		owner,
		0,
	)
	procPostMessageW.Call(owner, wmNull, 0, 0)
}

func windowDPI(hwnd uintptr) int {
	if hwnd != 0 && procGetDpiForWindow.Find() == nil {
		if dpi, _, _ := procGetDpiForWindow.Call(hwnd); dpi >= 96 && dpi <= 480 {
			return int(dpi)
		}
	}
	if procGetDpiForSystem.Find() == nil {
		if dpi, _, _ := procGetDpiForSystem.Call(); dpi >= 96 && dpi <= 480 {
			return int(dpi)
		}
	}
	return 96
}

func wndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmNCCalcSize:
		if app != nil && hwnd == app.hwnd && lParam != 0 {
			if wParam != 0 {
				if zoomed, _, _ := procIsZoomed.Call(hwnd); zoomed != 0 {
					rc := (*winRect)(unsafe.Pointer(lParam))
					appliedMonitorWork := false
					if hMon, _, _ := procMonitorFromWindow.Call(hwnd, monitorDefaultToNearest); hMon != 0 {
						var mi winMonitorInfo
						mi.cbSize = uint32(unsafe.Sizeof(mi))
						if ok, _, _ := procGetMonitorInfoW.Call(hMon, uintptr(unsafe.Pointer(&mi))); ok != 0 {
							*rc = mi.rcWork
							if mi.rcWork == mi.rcMonitor && rc.bottom > rc.top+1 {
								rc.bottom--
							}
							appliedMonitorWork = true
						}
					}
					if !appliedMonitorWork {
						dpi := windowDPI(hwnd)
						fx := maximizedSideInset(dpi)
						fy := maximizedTopInset(dpi)
						rc.left += fx
						rc.top += fy
						rc.right -= fx
						rc.bottom -= fy
					}
				}
			}
			// Return 0 WITHOUT calling DefWindowProcW so non-maximized client area spans 100%
			// of the window rect (eliminating the Win32 WS_THICKFRAME non-client borders on Right, Left, and Bottom).
			return 0
		}

	case wmNCHitTest:
		if app != nil && hwnd == app.hwnd {
			if zoomed, _, _ := procIsZoomed.Call(hwnd); zoomed == 0 {
				x := int32(int16(uint16(lParam & 0xFFFF)))
				y := int32(int16(uint16((lParam >> 16) & 0xFFFF)))
				var wr winRect
				if ok, _, _ := procGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&wr))); ok != 0 {
					dpi := windowDPI(hwnd)
					edge := int32(6 * dpi / 96)
					corner := int32(12 * dpi / 96)
					onL := x >= wr.left && x < wr.left+edge
					onR := x < wr.right && x >= wr.right-edge
					onT := y >= wr.top && y < wr.top+edge
					onB := y < wr.bottom && y >= wr.bottom-edge
					if onL || onR || onT || onB {
						cL := x < wr.left+corner
						cR := x >= wr.right-corner
						cT := y < wr.top+corner
						cB := y >= wr.bottom-corner
						switch {
						case (onT && cL) || (onL && cT):
							return htTopLeft
						case (onT && cR) || (onR && cT):
							return htTopRight
						case (onB && cL) || (onL && cB):
							return htBottomLeft
						case (onB && cR) || (onR && cB):
							return htBottomRight
						case onL:
							return htLeft
						case onR:
							return htRight
						case onT:
							return htTop
						case onB:
							return htBottom
						}
					}
				}
			}
			return htClient
		}

	case wmMove, wmMoving:
		if app != nil && hwnd == app.hwnd && app.webviewReady && app.chromium != nil {
			_ = app.chromium.NotifyParentWindowPositionChanged()
		}
		return 0

	case wmNCLButtonDown:
		procSetFocus.Call(hwnd)
		ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
		return ret

	case wmSize:
		if app != nil && hwnd == app.hwnd && app.webviewReady && app.chromium != nil {
			app.chromium.Resize()
			zoomed, _, _ := procIsZoomed.Call(hwnd)
			isMax := zoomed != 0
			if isMax != app.lastMaximized {
				app.lastMaximized = isMax
				app.chromium.Eval(fmt.Sprintf("window.__xySetMaximizedState && window.__xySetMaximizedState(%v); window.__onWinMaximized && window.__onWinMaximized(%v);", isMax, isMax))
			}
		}
		return 0

	case wmDpiChanged:
		if app != nil && hwnd == app.hwnd && lParam != 0 {
			rc := (*winRect)(unsafe.Pointer(lParam))
			const swpNoZOrder = 0x0004
			const swpNoActivate = 0x0010
			procSetWindowPos.Call(
				hwnd,
				0,
				uintptr(rc.left),
				uintptr(rc.top),
				uintptr(rc.right-rc.left),
				uintptr(rc.bottom-rc.top),
				swpNoZOrder|swpNoActivate,
			)
			if app.webviewReady && app.chromium != nil {
				app.chromium.Resize()
			}
		}
		return 0

	case wmActivate:
		if app != nil && hwnd == app.hwnd {
			if uint16(wParam&0xFFFF) == waInactive {
				app.lastDeactivatedMs = time.Now().UnixMilli()
				app.deactivatedToTray = isTrayOrShellWindow(lParam)
			} else {
				app.deactivatedToTray = false
				if app.webviewReady && app.chromium != nil {
					app.chromium.Focus()
				}
			}
		}
		return 0

	case wmGetMinMaxInfo:
		if app != nil && hwnd == app.hwnd && lParam != 0 {
			dpi := windowDPI(hwnd)
			mmi := (*winMinMaxInfo)(unsafe.Pointer(lParam))
			mmi.ptMinTrackSize.x = int32(840 * dpi / 96)
			mmi.ptMinTrackSize.y = int32(560 * dpi / 96)
		}
		return 0

	case wmClose:
		if app != nil && hwnd == app.hwnd && !app.quitting.Load() {
			app.hideNativeWindowOnUIThread()
			return 0
		}
		procDestroyWindow.Call(hwnd)
		return 0

	case wmTrayCallback:
		switch uint32(lParam & 0xFFFF) {
		case wmLButtonUp:
			app.toggleWindowOnTrayClick()
			return 0
		case wmRButtonUp:
			app.showContextMenu()
			return 0
		}

	case wmOpenPanelMsg:
		app.showNativeWindowOnUIThread()
		return 0

	case wmOpenConfigDirMsg:
		if app != nil && app.configDir != "" {
			_ = os.MkdirAll(app.configDir, 0o700)
			verbPtr, _ := syscall.UTF16PtrFromString("open")
			dirPtr, _ := syscall.UTF16PtrFromString(app.configDir)
			procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verbPtr)), uintptr(unsafe.Pointer(dirPtr)), 0, 0, 1)
		}
		return 0

	case wmReloadPanelMsg:
		if app != nil && app.webviewReady && app.chromium != nil {
			app.showingRecovery.Store(false)
			panelURL, tok := app.buildPanelURL()
			if tok != "" {
				app.lastLoadedToken = tok
				app.chromium.Init(buildWinShellInitScript(tok))
			}
			app.chromium.Navigate(panelURL)
		}
		return 0

	case wmPickedAppMsg:
		if app != nil && app.webviewReady && app.chromium != nil {
			app.pickMu.Lock()
			pPath := app.pickedAppPath
			pName := app.pickedAppName
			app.pickMu.Unlock()
			if pPath != "" {
				bPath, _ := json.Marshal(pPath)
				bName, _ := json.Marshal(pName)
				app.chromium.Eval(fmt.Sprintf("window.__onPickedApp && window.__onPickedApp(%s, %s);", string(bPath), string(bName)))
			}
		}
		return 0

	case wmPrivResultMsg:
		if app != nil && app.webviewReady && app.chromium != nil {
			app.privMu.Lock()
			ok := app.privResOK
			msg := app.privResMsg
			tok := app.privResToken
			app.privMu.Unlock()
			if tok != "" && tok != app.lastLoadedToken {
				app.lastLoadedToken = tok
				app.chromium.Init(buildWinShellInitScript(tok))
			}
			bMsg, _ := json.Marshal(msg)
			bTok, _ := json.Marshal(tok)
			app.chromium.Eval(fmt.Sprintf("window.__onPrivilegeResult && window.__onPrivilegeResult(%v, %s, %s);", ok, string(bMsg), string(bTok)))
		}
		return 0

	case wmUpdateRestartMsg:
		if app != nil && app.quitting.CompareAndSwap(false, true) {
			wasVis := false
			if app.hwnd != 0 {
				vis, _, _ := procIsWindowVisible.Call(app.hwnd)
				wasVis = vis != 0
			}
			app.removeTrayIcon()
			if app.hwnd != 0 {
				procDestroyWindow.Call(app.hwnd)
				app.hwnd = 0
			}
			if app.trayHwnd != 0 {
				procDestroyWindow.Call(app.trayHwnd)
				app.trayHwnd = 0
			}
			if app.hMutex != 0 {
				procCloseHandle.Call(app.hMutex)
				app.hMutex = 0
			}
			cleanupOrRecoverOldFiles(app.exeDir)
			nextExe := filepath.Join(app.exeDir, "XyHomeIP.exe")
			var uiCmd *exec.Cmd
			if wasVis {
				uiCmd = exec.Command(nextExe)
			} else {
				uiCmd = exec.Command(nextExe, "--silent")
			}
			uiCmd.Env = buildTrayRestartEnv(os.Environ(), app.getRestartTargetVersion())
			_ = uiCmd.Start()
			procPostQuitMessage.Call(0)
		}
		return 0

	case wmCommand:
		switch int(wParam & 0xFFFF) {
		case cmdOpenPanel:
			app.showNativeWindowOnUIThread()
		case cmdTogglePriv:
			app.toggleDaemonPrivilege()
		case cmdToggleSysProxy:
			if live, ok := app.fetchTrayStateFast(); ok {
				app.postDaemonActionAsync("/api/settings", map[string]any{"set_system_proxy": !live.SetSystemProxy})
			}
		case cmdToggleTUN:
			if !app.daemonPrivileged.Load() {
				app.setDaemonPrivilege(true, true)
			} else if live, ok := app.fetchTrayStateFast(); ok {
				app.postDaemonActionAsync("/api/toggle", map[string]any{"tun_enabled": !live.TunEnabled})
			}
		case cmdToggleClash:
			if live, ok := app.fetchTrayStateFast(); ok {
				app.postDaemonActionAsync("/api/clash/toggle", map[string]any{"enabled": !live.ClashEnabled})
			}
		case cmdModeRule:
			app.postDaemonActionAsync("/api/clash/toggle", map[string]any{"mode": "rule"})
		case cmdModeGlobal:
			app.postDaemonActionAsync("/api/clash/toggle", map[string]any{"mode": "global"})
		case cmdModeDirect:
			app.postDaemonActionAsync("/api/clash/toggle", map[string]any{"mode": "direct"})
		case cmdToggleRes:
			if live, ok := app.fetchTrayStateFast(); ok {
				app.postDaemonActionAsync("/api/toggle", map[string]any{"enabled": !live.ResEnabled})
			}
		case cmdResModeSeries:
			app.postDaemonActionAsync("/api/toggle", map[string]any{"residential_mode": "series"})
		case cmdResModeGlobal:
			app.postDaemonActionAsync("/api/toggle", map[string]any{"residential_mode": "global"})
		case cmdToggleOpenVPN:
			if live, ok := app.fetchTrayStateFast(); ok {
				needsPriv := strings.EqualFold(live.OvpnProtocol, "openvpn") || strings.TrimSpace(live.OvpnProtocol) == ""
				if !live.OvpnEnabled && live.OvpnProfileCount == 0 {
					app.showNativeWindowOnUIThread()
				} else if !live.OvpnEnabled && needsPriv && !app.daemonPrivileged.Load() {
					app.setDaemonPrivilege(true, false)
				} else {
					app.postDaemonActionAsync("/api/openvpn", map[string]any{"enabled": !live.OvpnEnabled})
				}
			}
		case cmdCoreTrafficBox:
			app.postDaemonActionAsync("/api/settings", map[string]any{"engine_core": "traffic-box"})
		case cmdCoreSingBox:
			app.postDaemonActionAsync("/api/settings", map[string]any{"engine_core": "sing-box"})
		case cmdCopyProxyCmd:
			port := model.DefaultDispatcherPort
			if live, ok := app.fetchTrayStateFast(); ok && live.DispatcherPort > 0 {
				port = live.DispatcherPort
			}
			psCmd := fmt.Sprintf(`$env:HTTPS_PROXY="http://127.0.0.1:%d"; $env:HTTP_PROXY="http://127.0.0.1:%d"; $env:ALL_PROXY="socks5://127.0.0.1:%d"`, port, port, port)
			copyWinClipboardText(app.notifyOwnerHwnd(), psCmd)
		case cmdAutoStart:
			nextAuto := !isAutoStartEnabled()
			setAutoStartEnabled(nextAuto, app.exePath)
			app.postDaemonActionAsync("/api/settings", map[string]any{"auto_start": nextAuto})
		case cmdQuitApp:
			app.quitAll()
		default:
			cmdID := int(wParam & 0xFFFF)
			if cmdID >= cmdOvpnProfBase && cmdID < cmdOvpnProfBase+len(app.ovpnMenuIDs) {
				pid := app.ovpnMenuIDs[cmdID-cmdOvpnProfBase]
				if pid != "" {
					app.postDaemonActionAsync("/api/openvpn", map[string]any{"active_profile_id": pid, "enabled": true})
				}
			}
		}
		return 0

	case wmDestroy:
		if app != nil && (hwnd == app.trayHwnd || app.trayHwnd == 0) {
			app.removeTrayIcon()
			procPostQuitMessage.Call(0)
		}
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return ret
}

func loadAppIcons(hInstance uintptr, exeDir string) (hBig, hSm uintptr) {
	const (
		imageIcon      = 1
		lrDefaultSize  = 0x00000040
		lrLoadFromFile = 0x00000010
		lrShared       = 0x00008000
	)
	cxBig, _, _ := procGetSystemMetrics.Call(smCxIcon)
	cyBig, _, _ := procGetSystemMetrics.Call(smCyIcon)
	cxSm, _, _ := procGetSystemMetrics.Call(smCxSmIcon)
	cySm, _, _ := procGetSystemMetrics.Call(smCySmIcon)
	if cxBig == 0 {
		cxBig, cyBig = 32, 32
	}
	if cxSm == 0 {
		cxSm, cySm = 16, 16
	}

	// 1. Embedded RT_GROUP_ICON ID = 1 from .syso resource
	hBig, _, _ = procLoadImageW.Call(hInstance, 1, imageIcon, cxBig, cyBig, lrShared)
	hSm, _, _ = procLoadImageW.Call(hInstance, 1, imageIcon, cxSm, cySm, lrShared)
	if hBig == 0 {
		hBig, _, _ = procLoadImageW.Call(hInstance, 1, imageIcon, 0, 0, lrDefaultSize|lrShared)
	}

	// 2. Fallback to external AppIcon.ico next to XyHomeIP.exe
	if hBig == 0 || hSm == 0 {
		icoPath := filepath.Join(exeDir, "AppIcon.ico")
		if icoPtr, err := syscall.UTF16PtrFromString(icoPath); err == nil {
			if hBig == 0 {
				hBig, _, _ = procLoadImageW.Call(0, uintptr(unsafe.Pointer(icoPtr)), imageIcon, cxBig, cyBig, lrLoadFromFile)
			}
			if hSm == 0 {
				hSm, _, _ = procLoadImageW.Call(0, uintptr(unsafe.Pointer(icoPtr)), imageIcon, cxSm, cySm, lrLoadFromFile)
			}
		}
	}

	// 3. Fallback to IDI_APPLICATION (32512)
	if hBig == 0 {
		hBig, _, _ = procLoadIconW.Call(0, 32512)
	}
	if hSm == 0 {
		hSm = hBig
	}
	return hBig, hSm
}

func runUninstall(exePath, exeDir, stage2Dir string) {
	const (
		mbYesNo        = 0x00000004
		mbIconQuestion = 0x00000020
		mbIconInfo     = 0x00000040
		idYes          = 6
	)
	procMessageBoxW := user32.NewProc("MessageBoxW")

	if stage2Dir == "" {
		msgPtr, _ := syscall.UTF16PtrFromString("确定要卸载 XyHomeIP 吗？（将自动恢复系统代理并清理快捷方式，保留配置数据或按需手动删除）")
		capPtr, _ := syscall.UTF16PtrFromString("卸载 XyHomeIP")
		ret, _, _ := procMessageBoxW.Call(0, uintptr(unsafe.Pointer(msgPtr)), uintptr(unsafe.Pointer(capPtr)), mbYesNo|mbIconQuestion)
		if ret != idYes {
			return
		}
		tmpExe := filepath.Join(os.TempDir(), "XyHomeIP-uninstall-helper.exe")
		if b, err := os.ReadFile(exePath); err == nil {
			_ = os.WriteFile(tmpExe, b, 0o755)
			cmd := exec.Command(tmpExe, "--uninstall-stage2", exeDir)
			netenv.HideSubprocessWindow(cmd)
			if cmd.Start() == nil {
				return
			}
		}
		stage2Dir = exeDir
	}

	time.Sleep(400 * time.Millisecond)
	userHome, _ := os.UserHomeDir()
	cfgDir := netenv.DefaultConfigDir(userHome)
	tok, addr := readTokenAndAddr(cfgDir)
	if tok != "" {
		req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/api/daemon/shutdown?drop_privilege=1", nil)
		if err == nil {
			req.Header.Set("X-XyHomeIP-Token", tok)
			cl := &http.Client{Timeout: 1800 * time.Millisecond}
			if resp, dErr := cl.Do(req); dErr == nil {
				_ = resp.Body.Close()
			}
		}
	}
	_ = netenv.UnregisterWindowsElevatedDaemonTask()
	for _, img := range []string{"XyHomeIP.exe", "xyhomeipd.exe", "sing-box.exe", "traffic-box.exe", "xyhomeip-openvpn.exe"} {
		k := exec.Command("taskkill.exe", "/IM", img, "/F")
		netenv.HideSubprocessWindow(k)
		_ = k.Run()
	}
	setAutoStartEnabled(false, "")

	delKeyCmd := exec.Command("reg.exe", "delete", `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\XyHomeIP`, "/f")
	netenv.HideSubprocessWindow(delKeyCmd)
	_ = delKeyCmd.Run()

	if userHome != "" {
		_ = os.Remove(filepath.Join(userHome, "Desktop", "XyHomeIP.lnk"))
	}
	if appData := os.Getenv("APPDATA"); appData != "" {
		_ = os.Remove(filepath.Join(appData, "Microsoft", "Windows", "Start Menu", "Programs", "XyHomeIP.lnk"))
	}
	time.Sleep(350 * time.Millisecond)
	if stage2Dir != "" {
		_ = os.RemoveAll(stage2Dir)
	}
	donePtr, _ := syscall.UTF16PtrFromString("XyHomeIP 已成功卸载。")
	capPtr, _ := syscall.UTF16PtrFromString("XyHomeIP")
	procMessageBoxW.Call(0, uintptr(unsafe.Pointer(donePtr)), uintptr(unsafe.Pointer(capPtr)), mbIconInfo)
}

func main() {
	silent := flag.Bool("silent", false, "Start in system tray without opening main window immediately")
	spawnElevatedDaemon := flag.Bool("spawn-elevated-daemon", false, "Internal UAC helper to start elevated daemon without console window")
	customConfigDir := flag.String("config-dir", "", "Explicit config directory")
	customUserHome := flag.String("user-home", "", "Explicit console user home directory")
	uninstall := flag.Bool("uninstall", false, "Uninstall XyHomeIP")
	uninstallStage2 := flag.String("uninstall-stage2", "", "Internal stage-2 uninstall target dir")
	flag.Parse()

	if exePath, err := os.Executable(); err == nil {
		if resolved, rErr := filepath.EvalSymlinks(exePath); rErr == nil {
			exePath = resolved
		}
		if *spawnElevatedDaemon {
			exeDir := filepath.Dir(exePath)
			cleanupOrRecoverOldFiles(exeDir)
			userHome := strings.TrimSpace(*customUserHome)
			if userHome == "" {
				userHome, _ = os.UserHomeDir()
			}
			cfgDir := strings.TrimSpace(*customConfigDir)
			if cfgDir == "" {
				cfgDir = netenv.DefaultConfigDir(userHome)
			}
			daemonExe := filepath.Join(exeDir, "xyhomeipd.exe")
			args := []string{"--wait-port-handoff", "--config-dir", cfgDir}
			if userHome != "" {
				args = append(args, "--user-home", userHome)
			}
			singboxExe := filepath.Join(exeDir, "sing-box.exe")
			if _, sErr := os.Stat(singboxExe); sErr == nil {
				args = append(args, "--singbox-bin", singboxExe)
			} else if tbExe := filepath.Join(exeDir, "traffic-box.exe"); func() bool { _, e := os.Stat(tbExe); return e == nil }() {
				args = append(args, "--singbox-bin", tbExe)
			}
			cmd := exec.Command(daemonExe, args...)
			netenv.HideSubprocessWindow(cmd)
			_ = cmd.Start()
			return
		}
		if *uninstall || *uninstallStage2 != "" {
			runUninstall(exePath, filepath.Dir(exePath), *uninstallStage2)
			return
		}
	}

	trayClassPtr, _ := syscall.UTF16PtrFromString("XyHomeIPTrayHostClass")
	mainClassPtr, _ := syscall.UTF16PtrFromString("XyHomeIPMainWndClass")
	wndTitlePtr, _ := syscall.UTF16PtrFromString("XyHomeIP")
	mutexNamePtr, _ := syscall.UTF16PtrFromString(`Local\XyHomeIP_TrayApp_Mutex`)

	waitPrevExit := strings.TrimSpace(os.Getenv(envUpdateRestart)) == "1"
	var hMutex uintptr
	alreadyRunning := false
	mutexDeadline := time.Now().Add(3 * time.Second)
	for {
		var mutexErr error
		hMutex, _, mutexErr = procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(mutexNamePtr)))
		if hMutex != 0 {
			if errno, ok := mutexErr.(syscall.Errno); ok && errno == 183 { // ERROR_ALREADY_EXISTS
				if waitPrevExit && time.Now().Before(mutexDeadline) {
					procCloseHandle.Call(hMutex)
					hMutex = 0
					time.Sleep(80 * time.Millisecond)
					continue
				}
				alreadyRunning = true
			}
		}
		break
	}
	if alreadyRunning {
		if !*silent {
			existingHwnd, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(trayClassPtr)), 0)
			if existingHwnd == 0 {
				existingHwnd, _, _ = procFindWindowW.Call(uintptr(unsafe.Pointer(mainClassPtr)), 0)
			}
			if existingHwnd != 0 {
				procPostMessageW.Call(existingHwnd, wmOpenPanelMsg, 0, 0)
			}
		}
		return
	}

	exePath, err := os.Executable()
	if err != nil {
		return
	}
	if resolved, rErr := filepath.EvalSymlinks(exePath); rErr == nil {
		exePath = resolved
	}
	exeDir := filepath.Dir(exePath)
	cleanupOrRecoverOldFiles(exeDir)

	userHome, _ := os.UserHomeDir()
	configDir := netenv.DefaultConfigDir(userHome)

	app = &trayAppState{
		hMutex:     hMutex,
		exePath:    exePath,
		exeDir:     exeDir,
		configDir:  configDir,
		userHome:   userHome,
		listenAddr: model.DefaultListenAddr,
	}

	daemonReady := app.ensureDaemonRunning()
	if daemonReady {
		go func() {
			tok, addr := readTokenAndAddr(app.configDir)
			if tok == "" {
				return
			}
			body, _ := json.Marshal(map[string]any{"auto_start": isAutoStartEnabled()})
			req, rErr := http.NewRequest(http.MethodPost, "http://"+addr+"/api/settings", bytes.NewReader(body))
			if rErr == nil {
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-XyHomeIP-Token", tok)
				cl := &http.Client{Timeout: 2 * time.Second}
				if resp, dErr := cl.Do(req); dErr == nil {
					_ = resp.Body.Close()
				}
			}
		}()
	}

	// Background supervisor keeps daemon status synced, self-heals missed update restarts when
	// /api/ping reports a newer/switched daemon version, and recovers after 2 consecutive missed pings.
	go func() {
		missedPings := 0
		reloadedMismatchVer := ""
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			if app.quitting.Load() || app.switchingPriv.Load() {
				missedPings = 0
				continue
			}
			_, addr := readTokenAndAddr(app.configDir)
			if ok, priv, ver := pingDaemon(addr); ok {
				missedPings = 0
				prev := app.daemonPrivileged.Swap(priv)
				if prev != priv {
					app.updateTrayTip()
				}
				wantRestart, reloadOnly := shouldSelfRestartTrayForDaemonVersion(
					appVersion,
					ver,
					os.Getenv(envRestartedForVer),
				)
				if wantRestart && !app.quitting.Load() && !app.switchingPriv.Load() {
					cleanupOrRecoverOldFiles(app.exeDir)
					nextExe := filepath.Join(app.exeDir, "XyHomeIP.exe")
					if st, sErr := os.Stat(nextExe); sErr == nil && !st.IsDir() && st.Size() > 0 {
						app.setRestartTargetVersion(ver)
						if targetHwnd := app.notifyOwnerHwnd(); targetHwnd != 0 {
							procPostMessageW.Call(targetHwnd, wmUpdateRestartMsg, 0, 0)
							continue
						}
					}
				} else if reloadOnly && reloadedMismatchVer != ver && app.hwnd != 0 {
					reloadedMismatchVer = ver
					procPostMessageW.Call(app.hwnd, wmReloadPanelMsg, 0, 0)
				}
				if app.showingRecovery.Load() && app.hwnd != 0 {
					procPostMessageW.Call(app.hwnd, wmReloadPanelMsg, 0, 0)
				}
			} else {
				missedPings++
				if missedPings >= 2 {
					missedPings = 0
					app.ensureDaemonRunning()
					app.updateTrayTip()
				}
			}
		}
	}()

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hInstance, _, _ := procGetModuleHandleW.Call(0)
	app.hIconBig, app.hIconSm = loadAppIcons(hInstance, exeDir)
	hCursor, _, _ := procLoadCursorW.Call(0, 32512) // IDC_ARROW

	wndProcCb := syscall.NewCallback(wndProc)

	trayWC := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   wndProcCb,
		hInstance:     hInstance,
		lpszClassName: trayClassPtr,
	}
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&trayWC)))

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   wndProcCb,
		hInstance:     hInstance,
		hIcon:         app.hIconBig,
		hCursor:       hCursor,
		hbrBackground: 6, // COLOR_WINDOW + 1
		lpszClassName: mainClassPtr,
		hIconSm:       app.hIconSm,
	}
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	// Dedicated invisible WS_EX_TOOLWINDOW host for Shell_NotifyIconW & popup menus (never appears or flashes on taskbar)
	trayHwnd, _, _ := procCreateWindowExW.Call(
		wsExToolWindow,
		uintptr(unsafe.Pointer(trayClassPtr)),
		uintptr(unsafe.Pointer(wndTitlePtr)),
		wsPopup,
		0, 0, 0, 0,
		0, 0, hInstance, 0,
	)
	app.trayHwnd = trayHwnd
	allowTrayUIPIMessages(trayHwnd)

	dpi := windowDPI(0)
	winW := 1040 * dpi / 96
	winH := 680 * dpi / 96
	scrW, _, _ := procGetSystemMetrics.Call(smCxScreen)
	scrH, _, _ := procGetSystemMetrics.Call(smCyScreen)
	if scrW > 0 && winW > int(scrW)*92/100 {
		winW = int(scrW) * 92 / 100
	}
	if scrH > 0 && winH > int(scrH)*90/100 {
		winH = int(scrH) * 90 / 100
	}
	posX := 100
	posY := 80
	if int(scrW) > winW {
		posX = (int(scrW) - winW) / 2
	}
	if int(scrH) > winH {
		posY = (int(scrH) - winH) / 2
	}

	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(mainClassPtr)),
		uintptr(unsafe.Pointer(wndTitlePtr)),
		wsOverlappedWindow,
		uintptr(posX),
		uintptr(posY),
		uintptr(winW),
		uintptr(winH),
		0,
		0,
		hInstance,
		0,
	)
	if hwnd == 0 {
		return
	}
	app.hwnd = hwnd
	allowTrayUIPIMessages(hwnd)
	procSendMessageW.Call(hwnd, wmSetIcon, 1, app.hIconBig) // ICON_BIG
	procSendMessageW.Call(hwnd, wmSetIcon, 0, app.hIconSm)  // ICON_SMALL
	applyFramelessDWMChrome(hwnd, false)

	app.addTrayIcon()
	defer app.removeTrayIcon()

	// Clean up legacy Edge --app profile dir from v2.2.14 if present
	if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
		_ = os.RemoveAll(filepath.Join(localAppData, "XyHomeIP", "AppWindowProfile"))
	}

	// Initialize embedded native WebView2 inside our Win32 HWND
	wvDataDir := filepath.Join(os.Getenv("LOCALAPPDATA"), "XyHomeIP", "WebView2Data")
	if os.Getenv("LOCALAPPDATA") == "" {
		wvDataDir = filepath.Join(configDir, "WebView2Data")
	}
	purgeMarker := filepath.Join(filepath.Dir(wvDataDir), ".purge_webview_cache")
	if _, err := os.Stat(purgeMarker); err == nil {
		_ = os.Remove(purgeMarker)
		eb := filepath.Join(wvDataDir, "EBWebView")
		def := filepath.Join(eb, "Default")
		for _, sub := range []string{
			filepath.Join(def, "Cache"),
			filepath.Join(def, "Code Cache"),
			filepath.Join(def, "GPUCache"),
			filepath.Join(def, "DawnCache"),
			filepath.Join(def, "DawnGraphiteCache"),
			filepath.Join(def, "DawnWebGPUCache"),
			filepath.Join(def, "Service Worker", "CacheStorage"),
			filepath.Join(eb, "GrShaderCache"),
			filepath.Join(eb, "ShaderCache"),
			filepath.Join(eb, "GraphiteDawnCache"),
		} {
			_ = os.RemoveAll(sub)
		}
	}
	_ = os.MkdirAll(wvDataDir, 0o700)

	chromium := edge.NewChromium()
	chromium.DataPath = wvDataDir
	chromium.MessageCallback = app.handleWebMessage
	chromium.SetPermission(edge.CoreWebView2PermissionKindClipboardRead, edge.CoreWebView2PermissionStateAllow)
	if chromium.Embed(hwnd) {
		app.chromium = chromium
		app.webviewReady = true
		if settings, sErr := chromium.GetSettings(); sErr == nil && settings != nil {
			_ = settings.PutIsStatusBarEnabled(false)
			_ = settings.PutAreDefaultContextMenusEnabled(false)
			_ = settings.PutAreDevToolsEnabled(false)
			_ = settings.PutIsSwipeNavigationEnabled(false)
			_ = settings.PutIsZoomControlEnabled(false)
			_ = settings.PutIsPinchZoomEnabled(false)
		}
		panelURL, tok := app.buildPanelURL()
		chromium.Init(buildWinShellInitScript(tok))
		if tok != "" {
			app.lastLoadedToken = tok
		}
		if daemonReady {
			chromium.Navigate(panelURL)
		} else {
			app.showingRecovery.Store(true)
			chromium.NavigateToString(app.buildOfflineRecoveryHTML())
		}
		if *silent {
			_ = chromium.Hide()
			procShowWindow.Call(hwnd, swHide)
		} else {
			forceForegroundWindow(hwnd)
			_ = chromium.Show()
			chromium.Resize()
			chromium.Focus()
		}
	} else if !*silent {
		u, _ := app.buildPanelURL()
		app.openFallbackBrowser(u)
	}

	var msg winMsg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
}
