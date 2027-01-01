package model

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	OpenVPNRoutePolicySplit = "split" // Default: apply internal subnets, /32 whitelist IPs & Split-DNS, ignore default-gateway hijack
	OpenVPNRoutePolicyFull  = "full"  // Allow tunnel default gateway (full tunnel via intranet endpoint)

	IntranetProtocolOpenVPN   = "openvpn"
	IntranetProtocolWireGuard = "wireguard"
	IntranetProtocolSSH       = "ssh"

	SSHAuthTypeKey      = "key"
	SSHAuthTypePassword = "password"
)

// OpenVPNProfile stores metadata, optional credentials, and user route extensions for a managed intranet profile
// (OpenVPN .ovpn, WireGuard .conf, or SSH Bastion jump tunnel).
// Secret payloads (.ovpn, .wg.conf, .ssh.key) are stored separately under <configDir>/openvpn/ (0600).
type OpenVPNProfile struct {
	ID                    string   `json:"id"`
	Name                  string   `json:"name"`
	Type                  string   `json:"type,omitempty"` // "openvpn" (default) | "wireguard" | "ssh"
	Server                string   `json:"server"`
	Port                  int      `json:"port"`
	Proto                 string   `json:"proto"` // "udp" | "tcp"
	NeedsUserPass         bool     `json:"needs_user_pass,omitempty"`
	NeedsKeyPass          bool     `json:"needs_key_pass,omitempty"`
	Username              string   `json:"username,omitempty"`
	Password              string   `json:"password,omitempty"`
	KeyPassphrase         string   `json:"key_passphrase,omitempty"`
	WGAddress             string   `json:"wg_address,omitempty"`
	WGDNS                 []string `json:"wg_dns,omitempty"`
	WGAllowedIPs          []string `json:"wg_allowed_ips,omitempty"`
	WGPublicKey           string   `json:"wg_public_key,omitempty"`
	WGMTU                 int      `json:"wg_mtu,omitempty"`
	WGPersistentKeepalive int      `json:"wg_persistent_keepalive,omitempty"`
	SSHAuthType           string   `json:"ssh_auth_type,omitempty"` // "key" | "password"
	HasSSHPrivateKey      bool     `json:"has_ssh_private_key,omitempty"`
	RoutePolicy           string   `json:"route_policy,omitempty"` // "split" (default) | "full"
	ExtraDomains          []string `json:"extra_domains,omitempty"`
	ExtraCIDRs            []string `json:"extra_cidrs,omitempty"`
	UpdatedAt             string   `json:"updated_at,omitempty"`
}

// OpenVPNConfig holds persisted intranet tunnel settings and imported/created profiles.
type OpenVPNConfig struct {
	Enabled         bool             `json:"enabled"`
	ActiveProfileID string           `json:"active_profile_id,omitempty"`
	Profiles        []OpenVPNProfile `json:"profiles"`
}

// IntranetSpeedPoint records a 1-second throughput sample (bytes/sec) for the active intranet tunnel.
type IntranetSpeedPoint struct {
	Time    string `json:"time"`
	UpBps   int64  `json:"up_bps"`
	DownBps int64  `json:"down_bps"`
}

// OpenVPNRuntimeStatus describes live connection telemetry from the managed intranet tunnel engine
// (OpenVPN, WireGuard userspace netstack, or SSH Bastion tunnel).
type OpenVPNRuntimeStatus struct {
	Available              bool                 `json:"available"`
	Protocol               string               `json:"protocol,omitempty"` // "openvpn" | "wireguard" | "ssh"
	Version                string               `json:"version,omitempty"`
	Enabled                bool                 `json:"enabled"`
	State                  string               `json:"state"` // "disconnected" | "connecting" | "connected" | "reconnecting" | "auth_failed" | "error"
	ActiveProfileID        string               `json:"active_profile_id,omitempty"`
	ActiveProfileName      string               `json:"active_profile_name,omitempty"`
	Interface              string               `json:"interface,omitempty"`
	LocalProxyPort         int                  `json:"local_proxy_port,omitempty"`
	LocalDNSPort           int                  `json:"local_dns_port,omitempty"`
	VirtualIP              string               `json:"virtual_ip,omitempty"`
	GatewayIP              string               `json:"gateway_ip,omitempty"`
	ServerAddr             string               `json:"server_addr,omitempty"`
	HandshakeAt            string               `json:"handshake_at,omitempty"`
	SSHFingerprint         string               `json:"ssh_fingerprint,omitempty"`
	ConnectedSinceUnix     int64                `json:"connected_since_unix,omitempty"`
	ConnectedAt            string               `json:"connected_at,omitempty"`
	UpBytes                int64                `json:"up_bytes"`
	DownBytes              int64                `json:"down_bytes"`
	UpBps                  int64                `json:"up_bps"`
	DownBps                int64                `json:"down_bps"`
	History                []IntranetSpeedPoint `json:"history,omitempty"`
	PushedRoutes           []string             `json:"pushed_routes,omitempty"`
	EffectiveRoutes        []string             `json:"effective_routes,omitempty"`
	DNSServers             []string             `json:"dns_servers,omitempty"`
	DNSDomains             []string             `json:"dns_domains,omitempty"`
	IgnoredRedirectGateway bool                 `json:"ignored_redirect_gateway,omitempty"`
	LastError              string               `json:"last_error,omitempty"`
}

// DiscoveredLocalOVPN describes an existing .ovpn or WireGuard .conf file discovered on the local machine for one-click import.
type DiscoveredLocalOVPN struct {
	Name   string `json:"name"`
	Type   string `json:"type,omitempty"` // "openvpn" | "wireguard"
	Path   string `json:"path"`
	Source string `json:"source"`
	Server string `json:"server,omitempty"`
	Port   int    `json:"port,omitempty"`
	Proto  string `json:"proto,omitempty"`
}

func DefaultOpenVPNConfig() OpenVPNConfig {
	return OpenVPNConfig{
		Enabled:  false,
		Profiles: []OpenVPNProfile{},
	}
}

// EffectiveOpenVPNRoutePolicy normalizes route_policy ("split" by default, or "full").
func EffectiveOpenVPNRoutePolicy(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), OpenVPNRoutePolicyFull) {
		return OpenVPNRoutePolicyFull
	}
	return OpenVPNRoutePolicySplit
}

// ParseOpenVPNRoutePolicy validates a user-supplied route_policy value.
func ParseOpenVPNRoutePolicy(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", OpenVPNRoutePolicySplit:
		return OpenVPNRoutePolicySplit, true
	case OpenVPNRoutePolicyFull:
		return OpenVPNRoutePolicyFull, true
	default:
		return "", false
	}
}

// NormalizeOpenVPNExtraDomains normalizes user-supplied additional internal domain suffixes for Split-DNS & VPN routing.
func NormalizeOpenVPNExtraDomains(raw []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, chunk := range raw {
		for _, tok := range strings.FieldsFunc(chunk, func(r rune) bool {
			return r == '\n' || r == '\r' || r == ',' || r == ';' || r == '，' || r == '；' || r == ' ' || r == '\t'
		}) {
			t := strings.TrimSpace(tok)
			if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") {
				continue
			}
			t = strings.TrimPrefix(t, "*.")
			t = strings.TrimPrefix(t, ".")
			disp, ascii, ok := NormalizeIDNDomain(t, false)
			if !ok || ascii == "" {
				continue
			}
			if !seen[ascii] {
				seen[ascii] = true
				out = append(out, disp)
			}
		}
	}
	return out
}

// NormalizeOpenVPNExtraCIDRs normalizes user-supplied additional IPv4 addresses or CIDRs routed via OpenVPN.
func NormalizeOpenVPNExtraCIDRs(raw []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, chunk := range raw {
		for _, tok := range strings.FieldsFunc(chunk, func(r rune) bool {
			return r == '\n' || r == '\r' || r == ',' || r == ';' || r == '，' || r == '；' || r == ' ' || r == '\t'
		}) {
			t := strings.TrimSpace(tok)
			if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") {
				continue
			}
			if _, ipNet, err := net.ParseCIDR(t); err == nil && ipNet != nil && ipNet.IP.To4() != nil {
				ones, bits := ipNet.Mask.Size()
				if bits == 32 && ones >= 1 && ones <= 32 {
					norm := (&net.IPNet{IP: ipNet.IP.To4().Mask(ipNet.Mask), Mask: ipNet.Mask}).String()
					if !seen[norm] {
						seen[norm] = true
						out = append(out, norm)
					}
				}
				continue
			}
			if ip := net.ParseIP(t); ip != nil && ip.To4() != nil {
				ip4 := ip.To4()
				if ip4.IsLoopback() || ip4.IsUnspecified() || ip4.IsMulticast() {
					continue
				}
				norm := ip4.String() + "/32"
				if !seen[norm] {
					seen[norm] = true
					out = append(out, norm)
				}
			}
		}
	}
	return out
}

// EffectiveIntranetProtocol normalizes profile protocol ("openvpn" by default, "wireguard", or "ssh").
func EffectiveIntranetProtocol(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case IntranetProtocolWireGuard, "wg":
		return IntranetProtocolWireGuard
	case IntranetProtocolSSH:
		return IntranetProtocolSSH
	default:
		return IntranetProtocolOpenVPN
	}
}

// EffectiveSSHAuthType normalizes ssh_auth_type ("key" by default, or "password").
func EffectiveSSHAuthType(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), SSHAuthTypePassword) {
		return SSHAuthTypePassword
	}
	return SSHAuthTypeKey
}

// NormalizeOpenVPNConfig ensures OpenVPNConfig profiles and active selection remain consistent.
func NormalizeOpenVPNConfig(c *OpenVPNConfig) {
	if c == nil {
		return
	}
	if c.Profiles == nil {
		c.Profiles = []OpenVPNProfile{}
	}
	hasActive := false
	for i := range c.Profiles {
		p := &c.Profiles[i]
		p.Type = EffectiveIntranetProtocol(p.Type)
		p.Name = strings.TrimSpace(p.Name)
		if p.Name == "" {
			if p.Server != "" {
				p.Name = p.Server
			} else {
				p.Name = fmt.Sprintf("专网配置 %d", i+1)
			}
		}
		switch p.Type {
		case IntranetProtocolWireGuard:
			if p.Port <= 0 || p.Port > 65535 {
				p.Port = 51820
			}
			p.Proto = "udp"
		case IntranetProtocolSSH:
			if p.Port <= 0 || p.Port > 65535 {
				p.Port = 22
			}
			p.Proto = "tcp"
			p.SSHAuthType = EffectiveSSHAuthType(p.SSHAuthType)
		default:
			if p.Port <= 0 || p.Port > 65535 {
				p.Port = 1194
			}
			proto := strings.ToLower(strings.TrimSpace(p.Proto))
			if strings.HasPrefix(proto, "tcp") {
				p.Proto = "tcp"
			} else {
				p.Proto = "udp"
			}
		}
		p.RoutePolicy = EffectiveOpenVPNRoutePolicy(p.RoutePolicy)
		p.ExtraDomains = NormalizeOpenVPNExtraDomains(p.ExtraDomains)
		p.ExtraCIDRs = NormalizeOpenVPNExtraCIDRs(p.ExtraCIDRs)
		if p.ID != "" && p.ID == c.ActiveProfileID {
			hasActive = true
		}
	}
	if !hasActive {
		if len(c.Profiles) > 0 {
			c.ActiveProfileID = c.Profiles[0].ID
		} else {
			c.ActiveProfileID = ""
			c.Enabled = false
		}
	}
}

// ResolveActiveOpenVPNProfile returns the currently selected OpenVPNProfile if one exists.
func ResolveActiveOpenVPNProfile(c OpenVPNConfig) (OpenVPNProfile, bool) {
	if len(c.Profiles) == 0 {
		return OpenVPNProfile{}, false
	}
	if c.ActiveProfileID != "" {
		for _, p := range c.Profiles {
			if p.ID == c.ActiveProfileID {
				return p, true
			}
		}
	}
	return c.Profiles[0], true
}

// OpenVPNProfileDir returns the 0700 directory storing sanitized secret payloads (.ovpn, .wg.conf, .ssh.key).
func (s *Store) OpenVPNProfileDir() string {
	return filepath.Join(s.dir, "openvpn")
}

func isValidOpenVPNProfileID(id string) bool {
	if len(id) < 4 || len(id) > 64 {
		return false
	}
	var rest string
	for _, pfx := range []string{"ovpn-", "wg-", "ssh-", "vpn-"} {
		if strings.HasPrefix(id, pfx) {
			rest = id[len(pfx):]
			break
		}
	}
	if len(rest) == 0 {
		return false
	}
	for i := 0; i < len(rest); i++ {
		ch := rest[i]
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '-' || ch == '_') {
			return false
		}
	}
	return true
}

func (s *Store) secretPayloadPath(profileID, ext string) (string, error) {
	id := strings.TrimSpace(profileID)
	if !isValidOpenVPNProfileID(id) {
		return "", errors.New("无效的专网配置 ID")
	}
	return filepath.Join(s.OpenVPNProfileDir(), id+ext), nil
}

// OpenVPNProfilePath returns the validated filesystem path for a stored .ovpn payload.
func (s *Store) OpenVPNProfilePath(profileID string) (string, error) {
	return s.secretPayloadPath(profileID, ".ovpn")
}

// WireGuardProfilePath returns the validated filesystem path for a stored .wg.conf payload.
func (s *Store) WireGuardProfilePath(profileID string) (string, error) {
	return s.secretPayloadPath(profileID, ".wg.conf")
}

// SSHKeyProfilePath returns the validated filesystem path for a stored .ssh.key private key PEM.
func (s *Store) SSHKeyProfilePath(profileID string) (string, error) {
	return s.secretPayloadPath(profileID, ".ssh.key")
}

func (s *Store) saveSecretFileAtomic(targetPath, content string) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	s.fixOwner(dir)
	tmp := targetPath + ".tmp." + strconv.Itoa(os.Getpid())
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		return err
	}
	s.fixOwner(tmp)
	if err := os.Rename(tmp, targetPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	s.fixOwner(targetPath)
	return nil
}

// SaveOpenVPNPayload persists a sanitized .ovpn payload with 0600 permissions.
func (s *Store) SaveOpenVPNPayload(profileID, content string) error {
	p, err := s.OpenVPNProfilePath(profileID)
	if err != nil {
		return err
	}
	return s.saveSecretFileAtomic(p, content)
}

// ReadOpenVPNPayload loads a stored .ovpn payload from disk.
func (s *Store) ReadOpenVPNPayload(profileID string) (string, error) {
	p, err := s.OpenVPNProfilePath(profileID)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// SaveWireGuardPayload persists a sanitized WireGuard .conf payload with 0600 permissions.
func (s *Store) SaveWireGuardPayload(profileID, content string) error {
	p, err := s.WireGuardProfilePath(profileID)
	if err != nil {
		return err
	}
	return s.saveSecretFileAtomic(p, content)
}

// ReadWireGuardPayload loads a stored WireGuard .conf payload from disk.
func (s *Store) ReadWireGuardPayload(profileID string) (string, error) {
	p, err := s.WireGuardProfilePath(profileID)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// SaveSSHKeyPayload persists an SSH private key PEM with 0600 permissions.
func (s *Store) SaveSSHKeyPayload(profileID, content string) error {
	p, err := s.SSHKeyProfilePath(profileID)
	if err != nil {
		return err
	}
	return s.saveSecretFileAtomic(p, content)
}

// ReadSSHKeyPayload loads a stored SSH private key PEM from disk.
func (s *Store) ReadSSHKeyPayload(profileID string) (string, error) {
	p, err := s.SSHKeyProfilePath(profileID)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// HasSSHKeyPayload reports whether an SSH private key PEM exists on disk for profileID.
func (s *Store) HasSSHKeyPayload(profileID string) bool {
	p, err := s.SSHKeyProfilePath(profileID)
	if err != nil {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && !st.IsDir() && st.Size() > 0
}

// DeleteOpenVPNPayload removes all stored secret payload files (.ovpn, .wg.conf, .ssh.key) for profileID.
func (s *Store) DeleteOpenVPNPayload(profileID string) {
	for _, ext := range []string{".ovpn", ".wg.conf", ".ssh.key"} {
		if p, err := s.secretPayloadPath(profileID, ext); err == nil {
			_ = os.Remove(p)
		}
	}
}
