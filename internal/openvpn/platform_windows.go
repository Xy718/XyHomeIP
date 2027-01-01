//go:build windows

package openvpn

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"xy-home-ip/internal/netenv"
)

const (
	xyCorpVPNAdapterName = "XyCorpVPN"
	nrptBaseSubKey       = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
	nrptRuleKeyName      = "XyHomeIP_OpenVPN_SplitDNS"

	hkeyLocalMachine = syscall.Handle(0x80000002)
	keyWrite         = 0x20006
	regOptionNonVol  = 0x00000000
	regSz            = 1
	regDword         = 4
	regMultiSz       = 7

	processTerminate               = 0x0001
	processSetQuota                = 0x0100
	processQueryInformation        = 0x0400
	processQueryLimitedInformation = 0x1000
	processSynchronize             = 0x00100000

	tokenAssignPrimary    = 0x0001
	tokenDuplicate        = 0x0002
	tokenQuery            = 0x0008
	tokenAdjustPrivileges = 0x0020
	sePrivilegeEnabled    = 0x00000002
	maximumAllowed        = 0x02000000
	securityImpersonation = 2
	tokenPrimary          = 1

	createNoWindow           = 0x08000000
	createNewProcessGroup    = 0x00000200
	createUnicodeEnvironment = 0x00000400
	startfUseShowWindow      = 0x00000001
	swHide                   = 0

	jobObjectExtendedLimitInformation = 9
	jobObjectLimitBreakawayOK         = 0x00000800
	jobObjectLimitKillOnJobClose      = 0x00002000
	handleFlagInherit                 = 0x00000001
)

type winGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

// Deterministic GUID dedicated exclusively to XyHomeIP's managed OpenVPN Wintun adapter ("XyCorpVPN").
// Distinct from all sing-tun XyHomeIP* hashes so CleanupStaleXyHomeIPWinTunAdapters never touches it.
var xyCorpVPNGUID = winGUID{
	Data1: 0x5879436f,
	Data2: 0x7270,
	Data3: 0x5650,
	Data4: [8]byte{0x4e, 0x00, 0x20, 0x26, 0x07, 0x18, 0x00, 0x01},
}

type luid struct {
	LowPart  uint32
	HighPart int32
}

type luidAndAttributes struct {
	Luid       luid
	Attributes uint32
}

type tokenPrivileges struct {
	PrivilegeCount uint32
	Privileges     [1]luidAndAttributes
}

type jobObjectBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type jobObjectIOCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectExtendedLimitInfo struct {
	BasicLimitInformation jobObjectBasicLimitInformation
	IoInfo                jobObjectIOCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

var (
	modKernel32                    = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW           = modKernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject    = modKernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject   = modKernel32.NewProc("AssignProcessToJobObject")
	procSetHandleInformation       = modKernel32.NewProc("SetHandleInformation")
	procQueryFullProcessImageNameW = modKernel32.NewProc("QueryFullProcessImageNameW")
	procGetExitCodeProcess         = modKernel32.NewProc("GetExitCodeProcess")

	modAdvapi32                   = syscall.NewLazyDLL("advapi32.dll")
	procLookupPrivilegeValueW     = modAdvapi32.NewProc("LookupPrivilegeValueW")
	procAdjustTokenPrivileges     = modAdvapi32.NewProc("AdjustTokenPrivileges")
	procDuplicateTokenEx          = modAdvapi32.NewProc("DuplicateTokenEx")
	procCreateProcessWithTokenW   = modAdvapi32.NewProc("CreateProcessWithTokenW")
	procCreateProcessAsUserW      = modAdvapi32.NewProc("CreateProcessAsUserW")
	procRegCreateKeyExW           = modAdvapi32.NewProc("RegCreateKeyExW")
	procRegSetValueExW            = modAdvapi32.NewProc("RegSetValueExW")
	procRegDeleteKeyW             = modAdvapi32.NewProc("RegDeleteKeyW")
	procRegCloseKey               = modAdvapi32.NewProc("RegCloseKey")

	ovpnJobOnce   sync.Once
	ovpnJobHandle syscall.Handle
)

func defaultPlatformAdapterName() string {
	return xyCorpVPNAdapterName
}

func platformDeviceDirectives() []string {
	return []string{
		"windows-driver wintun",
		"dev tun",
		"dev-node " + xyCorpVPNAdapterName,
	}
}

func ensureOVPNJobObject() syscall.Handle {
	ovpnJobOnce.Do(func() {
		h, _, _ := procCreateJobObjectW.Call(0, 0)
		if h == 0 {
			return
		}
		_, _, _ = procSetHandleInformation.Call(h, handleFlagInherit, 0)
		var info jobObjectExtendedLimitInfo
		info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose | jobObjectLimitBreakawayOK
		r, _, _ := procSetInformationJobObject.Call(
			h,
			jobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&info)),
			unsafe.Sizeof(info),
		)
		if r == 0 {
			_ = syscall.CloseHandle(syscall.Handle(h))
			return
		}
		ovpnJobHandle = syscall.Handle(h)
	})
	return ovpnJobHandle
}

func bindHandleToOVPNJob(hProc syscall.Handle) {
	if hProc == 0 {
		return
	}
	if hJob := ensureOVPNJobObject(); hJob != 0 {
		_, _, _ = procAssignProcessToJobObject.Call(uintptr(hJob), uintptr(hProc))
	}
}

type wintunAdapterSession struct {
	dll           *syscall.LazyDLL
	procClose     *syscall.LazyProc
	adapterHandle uintptr
	closeOnce     sync.Once
}

func openOrCreateWintunAdapter(binPath string) (*wintunAdapterSession, error) {
	binDir := filepath.Dir(binPath)
	candidates := []string{
		filepath.Join(binDir, "wintun.dll"),
	}
	if selfExe, err := os.Executable(); err == nil && selfExe != "" {
		candidates = append(candidates, filepath.Join(filepath.Dir(selfExe), "wintun.dll"))
	}
	candidates = append(candidates, "wintun.dll")

	var dllPath string
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			dllPath = c
			break
		}
	}
	if dllPath == "" {
		dllPath = "wintun.dll"
	}

	dll := syscall.NewLazyDLL(dllPath)
	if err := dll.Load(); err != nil {
		return nil, fmt.Errorf("无法加载 wintun.dll: %w", err)
	}
	procOpen := dll.NewProc("WintunOpenAdapter")
	procCreate := dll.NewProc("WintunCreateAdapter")
	procClose := dll.NewProc("WintunCloseAdapter")
	if err := procCreate.Find(); err != nil {
		return nil, fmt.Errorf("wintun.dll 导出符号缺失: %w", err)
	}

	nameU16, _ := syscall.UTF16PtrFromString(xyCorpVPNAdapterName)
	typeU16, _ := syscall.UTF16PtrFromString("Wintun")

	var handle uintptr
	if procOpen.Find() == nil {
		handle, _, _ = procOpen.Call(uintptr(unsafe.Pointer(nameU16)))
	}
	if handle == 0 {
		var lErr error
		handle, _, lErr = procCreate.Call(
			uintptr(unsafe.Pointer(nameU16)),
			uintptr(unsafe.Pointer(typeU16)),
			uintptr(unsafe.Pointer(&xyCorpVPNGUID)),
		)
		if handle == 0 {
			return nil, fmt.Errorf("创建专网 Wintun 虚拟网卡失败: %v", lErr)
		}
	}

	return &wintunAdapterSession{
		dll:           dll,
		procClose:     procClose,
		adapterHandle: handle,
	}, nil
}

func (w *wintunAdapterSession) Close() {
	if w == nil {
		return
	}
	w.closeOnce.Do(func() {
		if w.adapterHandle != 0 && w.procClose != nil && w.procClose.Find() == nil {
			_, _, _ = w.procClose.Call(w.adapterHandle)
			w.adapterHandle = 0
		}
	})
}

func enableProcessPrivilege(hTok syscall.Token, privName string) {
	namePtr, err := syscall.UTF16PtrFromString(privName)
	if err != nil {
		return
	}
	var privLUID luid
	r, _, _ := procLookupPrivilegeValueW.Call(0, uintptr(unsafe.Pointer(namePtr)), uintptr(unsafe.Pointer(&privLUID)))
	if r == 0 {
		return
	}
	tp := tokenPrivileges{
		PrivilegeCount: 1,
		Privileges: [1]luidAndAttributes{
			{Luid: privLUID, Attributes: sePrivilegeEnabled},
		},
	}
	_, _, _ = procAdjustTokenPrivileges.Call(
		uintptr(hTok),
		0,
		uintptr(unsafe.Pointer(&tp)),
		unsafe.Sizeof(tp),
		0,
		0,
	)
}

func isCurrentProcessLocalSystem() bool {
	var tok syscall.Token
	self, err := syscall.GetCurrentProcess()
	if err != nil {
		return false
	}
	if err := syscall.OpenProcessToken(self, syscall.TOKEN_QUERY, &tok); err != nil {
		return false
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return false
	}
	sidStr, err := tu.User.Sid.String()
	return err == nil && sidStr == "S-1-5-18"
}

func duplicateLocalSystemPrimaryToken() (syscall.Token, error) {
	self, err := syscall.GetCurrentProcess()
	if err == nil {
		var selfTok syscall.Token
		if syscall.OpenProcessToken(self, tokenAdjustPrivileges|tokenQuery, &selfTok) == nil {
			enableProcessPrivilege(selfTok, "SeDebugPrivilege")
			enableProcessPrivilege(selfTok, "SeIncreaseQuotaPrivilege")
			enableProcessPrivilege(selfTok, "SeAssignPrimaryTokenPrivilege")
			_ = selfTok.Close()
		}
	}

	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil || snap == syscall.InvalidHandle {
		return 0, fmt.Errorf("CreateToolhelp32Snapshot failed: %w", err)
	}
	defer syscall.CloseHandle(snap)

	var pe syscall.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := syscall.Process32First(snap, &pe); err != nil {
		return 0, err
	}

	for {
		exeName := strings.ToLower(syscall.UTF16ToString(pe.ExeFile[:]))
		if exeName == "winlogon.exe" || exeName == "services.exe" || exeName == "lsass.exe" {
			hProc, oErr := syscall.OpenProcess(processQueryLimitedInformation, false, pe.ProcessID)
			if oErr != nil {
				hProc, oErr = syscall.OpenProcess(processQueryInformation, false, pe.ProcessID)
			}
			if oErr == nil && hProc != 0 {
				var pTok syscall.Token
				tErr := syscall.OpenProcessToken(hProc, tokenDuplicate|tokenAssignPrimary|tokenQuery, &pTok)
				if tErr != nil {
					tErr = syscall.OpenProcessToken(hProc, tokenDuplicate|tokenQuery, &pTok)
				}
				_ = syscall.CloseHandle(hProc)
				if tErr == nil && pTok != 0 {
					var dupTok syscall.Token
					r, _, _ := procDuplicateTokenEx.Call(
						uintptr(pTok),
						maximumAllowed,
						0,
						securityImpersonation,
						tokenPrimary,
						uintptr(unsafe.Pointer(&dupTok)),
					)
					_ = pTok.Close()
					if r != 0 && dupTok != 0 {
						return dupTok, nil
					}
				}
			}
		}
		if err := syscall.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return 0, errors.New("无法获取 SYSTEM 令牌用于注册 Wintun 内核环形缓冲区")
}

func buildUTF16EnvironmentBlock(extraKV ...string) []uint16 {
	envMap := map[string]string{}
	order := []string{}
	for _, kv := range os.Environ() {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			continue
		}
		uk := strings.ToUpper(k)
		if _, seen := envMap[uk]; !seen {
			order = append(order, uk)
		}
		envMap[uk] = kv
	}
	for _, kv := range extraKV {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			continue
		}
		uk := strings.ToUpper(k)
		if _, seen := envMap[uk]; !seen {
			order = append(order, uk)
		}
		envMap[uk] = kv
	}
	var block []uint16
	for _, uk := range order {
		u16 := utf16.Encode([]rune(envMap[uk]))
		block = append(block, u16...)
		block = append(block, 0)
	}
	block = append(block, 0)
	return block
}

type platformProcess struct {
	cmd       *exec.Cmd
	hProcess  syscall.Handle
	pid       int
	wintun    *wintunAdapterSession
	out       *processOutputBuffer
	logPath   string
	done      chan error
	once      sync.Once
	cleanOnce sync.Once
	err       error
}

func startPlatformOpenVPN(binPath, cfgPath, workDir string) (*platformProcess, error) {
	binDir := filepath.Dir(binPath)
	outBuf := newProcessOutputBuffer(defaultProcessOutputMaxBytes)
	var wt *wintunAdapterSession
	if netenv.IsPrivileged() {
		var wErr error
		wt, wErr = openOrCreateWintunAdapter(binPath)
		if wErr != nil {
			return nil, wErr
		}
	}

	// OpenVPN 2.6's Wintun backend calls DeviceIoControl(TUN_IOCTL_REGISTER_RINGS) directly on wintun.sys,
	// which requires NT AUTHORITY\SYSTEM (S-1-5-18). If xyhomeipd.exe is running as elevated Administrator
	// rather than SYSTEM, launch xyhomeip-openvpn.exe under a duplicated SYSTEM token.
	if netenv.IsPrivileged() && !isCurrentProcessLocalSystem() {
		if sysTok, tErr := duplicateLocalSystemPrimaryToken(); tErr == nil && sysTok != 0 {
			defer sysTok.Close()
			bootLogPath := filepath.Join(workDir, "openvpn-runtime.log")
			_ = os.Remove(bootLogPath)
			appPtr, _ := syscall.UTF16PtrFromString(binPath)
			cmdLineStr := fmt.Sprintf(`"%s" --log "%s" --config "%s"`, binPath, bootLogPath, cfgPath)
			cmdLineUTF16, _ := syscall.UTF16FromString(cmdLineStr)
			dirPtr, _ := syscall.UTF16PtrFromString(workDir)
			envBlock := buildUTF16EnvironmentBlock("OPENSSL_MODULES=" + binDir)

			var si syscall.StartupInfo
			si.Cb = uint32(unsafe.Sizeof(si))
			si.Flags = startfUseShowWindow
			si.ShowWindow = swHide
			var pi syscall.ProcessInformation

			flags := uintptr(createNoWindow | createNewProcessGroup | createUnicodeEnvironment)
			r, _, _ := procCreateProcessWithTokenW.Call(
				uintptr(sysTok),
				0,
				uintptr(unsafe.Pointer(appPtr)),
				uintptr(unsafe.Pointer(&cmdLineUTF16[0])),
				flags,
				uintptr(unsafe.Pointer(&envBlock[0])),
				uintptr(unsafe.Pointer(dirPtr)),
				uintptr(unsafe.Pointer(&si)),
				uintptr(unsafe.Pointer(&pi)),
			)
			if r == 0 {
				r, _, _ = procCreateProcessAsUserW.Call(
					uintptr(sysTok),
					uintptr(unsafe.Pointer(appPtr)),
					uintptr(unsafe.Pointer(&cmdLineUTF16[0])),
					0,
					0,
					0,
					flags,
					uintptr(unsafe.Pointer(&envBlock[0])),
					uintptr(unsafe.Pointer(dirPtr)),
					uintptr(unsafe.Pointer(&si)),
					uintptr(unsafe.Pointer(&pi)),
				)
			}
			if r != 0 && pi.Process != 0 {
				_ = syscall.CloseHandle(pi.Thread)
				bindHandleToOVPNJob(pi.Process)
				p := &platformProcess{
					hProcess: pi.Process,
					pid:      int(pi.ProcessId),
					wintun:   wt,
					out:      outBuf,
					logPath:  bootLogPath,
					done:     make(chan error, 1),
				}
				go func() {
					_, _ = syscall.WaitForSingleObject(pi.Process, syscall.INFINITE)
					if b, rErr := os.ReadFile(bootLogPath); rErr == nil && len(b) > 0 {
						_, _ = outBuf.Write(b)
					}
					var exitCode uint32
					_, _, _ = procGetExitCodeProcess.Call(uintptr(pi.Process), uintptr(unsafe.Pointer(&exitCode)))
					if exitCode != 0 {
						p.done <- fmt.Errorf("exit status %d", exitCode)
					} else {
						p.done <- nil
					}
					close(p.done)
				}()
				return p, nil
			}
		}
	}

	cmd := exec.Command(binPath, "--config", cfgPath)
	cmd.Dir = workDir
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf
	cmd.Env = append(os.Environ(), "OPENSSL_MODULES="+binDir)
	netenv.HideSubprocessWindow(cmd)
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= createNewProcessGroup

	if err := cmd.Start(); err != nil {
		if wt != nil {
			wt.Close()
		}
		return nil, err
	}
	if hProc, err := syscall.OpenProcess(processSetQuota|processTerminate, false, uint32(cmd.Process.Pid)); err == nil && hProc != 0 {
		bindHandleToOVPNJob(hProc)
		_ = syscall.CloseHandle(hProc)
	}
	p := &platformProcess{
		cmd:    cmd,
		pid:    cmd.Process.Pid,
		wintun: wt,
		out:    outBuf,
		done:   make(chan error, 1),
	}
	go func() {
		p.done <- cmd.Wait()
		close(p.done)
	}()
	return p, nil
}

func (p *platformProcess) Output() string {
	if p == nil {
		return ""
	}
	if p.out != nil {
		if s := p.out.String(); s != "" {
			return s
		}
	}
	if p.logPath != "" {
		if b, err := os.ReadFile(p.logPath); err == nil && len(b) > 0 {
			if len(b) > defaultProcessOutputMaxBytes {
				b = b[len(b)-defaultProcessOutputMaxBytes:]
			}
			return string(b)
		}
	}
	return ""
}

func (p *platformProcess) PID() int {
	if p == nil {
		return 0
	}
	return p.pid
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
	if p == nil {
		return
	}
	select {
	case err := <-p.done:
		p.once.Do(func() { p.err = err })
		p.KillAndCleanup()
		return
	case <-time.After(maxWait):
	}
	p.KillAndCleanup()
}

func (p *platformProcess) KillAndCleanup() {
	if p == nil {
		return
	}
	p.cleanOnce.Do(func() {
		if p.cmd != nil && p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		} else if p.hProcess != 0 {
			_ = syscall.TerminateProcess(p.hProcess, 1)
		}
		select {
		case err := <-p.done:
			p.once.Do(func() { p.err = err })
		case <-time.After(900 * time.Millisecond):
		}
		if p.hProcess != 0 {
			_ = syscall.CloseHandle(p.hProcess)
			p.hProcess = 0
		}
		if p.wintun != nil {
			p.wintun.Close()
		}
	})
}

func queryWinProcessPath(hProc syscall.Handle) string {
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r, _, _ := procQueryFullProcessImageNameW.Call(
		uintptr(hProc),
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r == 0 || size == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:size])
}

func reapOrphanedPlatformOpenVPN(binPath, _ string) {
	cleanBin := strings.TrimSpace(binPath)
	if cleanBin == "" {
		return
	}
	targetDir := strings.ToLower(filepath.Clean(filepath.Dir(cleanBin)))
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil || snap == syscall.InvalidHandle {
		return
	}
	defer syscall.CloseHandle(snap)

	var pe syscall.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if syscall.Process32First(snap, &pe) != nil {
		return
	}
	selfPID := os.Getpid()
	for {
		pid := int(pe.ProcessID)
		if pid > 4 && pid != selfPID {
			exeShort := strings.ToLower(syscall.UTF16ToString(pe.ExeFile[:]))
			if strings.Contains(exeShort, "xyhomeip-openvpn") {
				hProc, oErr := syscall.OpenProcess(processQueryLimitedInformation|processTerminate|processSynchronize, false, pe.ProcessID)
				if oErr == nil && hProc != 0 {
					full := strings.ToLower(filepath.Clean(queryWinProcessPath(hProc)))
					if full != "" && strings.EqualFold(filepath.Dir(full), targetDir) {
						_ = syscall.TerminateProcess(hProc, 1)
						_, _ = syscall.WaitForSingleObject(hProc, 1200)
					}
					_ = syscall.CloseHandle(hProc)
				}
			}
		}
		if syscall.Process32Next(snap, &pe) != nil {
			break
		}
	}
}

func encodeMultiSZ(items []string) []byte {
	var u16 []uint16
	for _, s := range items {
		u16 = append(u16, utf16.Encode([]rune(s))...)
		u16 = append(u16, 0)
	}
	u16 = append(u16, 0)
	out := make([]byte, len(u16)*2)
	for i, v := range u16 {
		out[i*2] = byte(v)
		out[i*2+1] = byte(v >> 8)
	}
	return out
}

func regSetDword(hKey syscall.Handle, name string, val uint32) {
	namePtr, _ := syscall.UTF16PtrFromString(name)
	_, _, _ = procRegSetValueExW.Call(
		uintptr(hKey),
		uintptr(unsafe.Pointer(namePtr)),
		0,
		regDword,
		uintptr(unsafe.Pointer(&val)),
		4,
	)
}

func regSetSZ(hKey syscall.Handle, name, val string) {
	namePtr, _ := syscall.UTF16PtrFromString(name)
	valU16, _ := syscall.UTF16FromString(val)
	_, _, _ = procRegSetValueExW.Call(
		uintptr(hKey),
		uintptr(unsafe.Pointer(namePtr)),
		0,
		regSz,
		uintptr(unsafe.Pointer(&valU16[0])),
		uintptr(len(valU16)*2),
	)
}

func regSetMultiSZ(hKey syscall.Handle, name string, vals []string) {
	namePtr, _ := syscall.UTF16PtrFromString(name)
	raw := encodeMultiSZ(vals)
	_, _, _ = procRegSetValueExW.Call(
		uintptr(hKey),
		uintptr(unsafe.Pointer(namePtr)),
		0,
		regMultiSz,
		uintptr(unsafe.Pointer(&raw[0])),
		uintptr(len(raw)),
	)
}

// SyncPlatformSplitDNS configures a Windows Name Resolution Policy Table (NRPT) Split-DNS rule
// under Dnscache\Parameters\DnsPolicyConfig so internal domain queries resolve directly against
// the VPN's internal DNS servers without leaking or overriding physical NIC DNS.
func SyncPlatformSplitDNS(privileged bool, _ string, domains, dnsServers []string) {
	if !privileged || !netenv.IsPrivileged() {
		return
	}
	var validDNS []string
	for _, s := range dnsServers {
		if ip := net.ParseIP(strings.TrimSpace(s)).To4(); ip != nil {
			validDNS = append(validDNS, ip.String())
		}
	}
	var suffixes []string
	for _, rawDom := range domains {
		dom := strings.ToLower(strings.TrimSpace(strings.Trim(rawDom, ".")))
		if dom == "" {
			continue
		}
		suffixes = append(suffixes, "."+dom)
		suffixes = append(suffixes, dom)
	}
	if len(validDNS) == 0 || len(suffixes) == 0 {
		CleanupPlatformSplitDNS(true)
		return
	}

	fullSubKey := nrptBaseSubKey + `\` + nrptRuleKeyName
	subKeyPtr, _ := syscall.UTF16PtrFromString(fullSubKey)
	var hKey syscall.Handle
	var disp uint32
	rc, _, _ := procRegCreateKeyExW.Call(
		uintptr(hkeyLocalMachine),
		uintptr(unsafe.Pointer(subKeyPtr)),
		0,
		0,
		regOptionNonVol,
		keyWrite,
		0,
		uintptr(unsafe.Pointer(&hKey)),
		uintptr(unsafe.Pointer(&disp)),
	)
	if rc != 0 || hKey == 0 {
		return
	}
	regSetDword(hKey, "Version", 2)
	regSetDword(hKey, "ConfigOptions", 8) // DnsPolicyGenericDNS
	regSetMultiSZ(hKey, "Name", suffixes)
	regSetSZ(hKey, "GenericDNSServers", strings.Join(validDNS, ";"))
	regSetSZ(hKey, "IPSECCARestriction", "")
	_, _, _ = procRegCloseKey.Call(uintptr(hKey))
	netenv.FlushSystemDNSCache()
}

// CleanupPlatformSplitDNS removes the XyHomeIP OpenVPN NRPT Split-DNS policy from Windows Dnscache.
func CleanupPlatformSplitDNS(privileged bool) {
	if !privileged || !netenv.IsPrivileged() {
		return
	}
	fullSubKey := nrptBaseSubKey + `\` + nrptRuleKeyName
	subKeyPtr, _ := syscall.UTF16PtrFromString(fullSubKey)
	rc, _, _ := procRegDeleteKeyW.Call(
		uintptr(hkeyLocalMachine),
		uintptr(unsafe.Pointer(subKeyPtr)),
	)
	if rc == 0 {
		netenv.FlushSystemDNSCache()
	}
}
