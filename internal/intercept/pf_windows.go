//go:build windows

package intercept

// PFManager is a no-op on Windows because XyHomeIP directly manages Windows Internet Settings
// System Proxy (127.0.0.1:22900) and sing-box WinTun ("XyHomeIP" virtual adapter).
type PFManager struct{}

func NewPFManager() *PFManager {
	return &PFManager{}
}

func (p *PFManager) Active() bool {
	return false
}

func (p *PFManager) Sync(enable bool, dispatcherPort int, sysHTTPPort, sysSOCKSPort int) error {
	return nil
}

func (p *PFManager) Teardown() {}
