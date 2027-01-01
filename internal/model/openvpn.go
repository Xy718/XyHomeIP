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
	OpenVPNRoutePolicySplit = "split" // Default: apply server-pushed internal subnets, /32 whitelist IPs & Split-DNS, ignore redirect-gateway
	OpenVPNRoutePolicyFull  = "full"  // Allow server-pushed default gateway (full tunnel via OpenVPN)
)

// OpenVPNProfile stores metadata, optional credentials, and user route extensions for an imported .ovpn profile.
// The sanitized .ovpn payload (including certificates/keys) is stored separately under <configDir>/openvpn/<id>.ovpn (0600).
type OpenVPNProfile struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Server        string   `json:"server"`
	Port          int      `json:"port"`
	Proto         string   `json:"proto"` // "udp" | "tcp"
	NeedsUserPass bool     `json:"needs_user_pass,omitempty"`
	NeedsKeyPass  bool     `json:"needs_key_pass,omitempty"`
	Username      string   `json:"username,omitempty"`
	Password      string   `json:"password,omitempty"`
	KeyPassphrase string   `json:"key_passphrase,omitempty"`
	RoutePolicy   string   `json:"route_policy,omitempty"` // "split" (default) | "full"
	ExtraDomains  []string `json:"extra_domains,omitempty"`
	ExtraCIDRs    []string `json:"extra_cidrs,omitempty"`
	UpdatedAt     string   `json:"updated_at,omitempty"`
}

// OpenVPNConfig holds persisted OpenVPN settings and imported profiles.
type OpenVPNConfig struct {
	Enabled         bool             `json:"enabled"`
	ActiveProfileID string           `json:"active_profile_id,omitempty"`
	Profiles        []OpenVPNProfile `json:"profiles"`
}

// OpenVPNRuntimeStatus describes live connection telemetry from the managed OpenVPN engine.
type OpenVPNRuntimeStatus struct {
	Available              bool     `json:"available"`
	Version                string   `json:"version,omitempty"`
	Enabled                bool     `json:"enabled"`
	State                  string   `json:"state"` // "disconnected" | "connecting" | "connected" | "reconnecting" | "auth_failed" | "error"
	ActiveProfileID        string   `json:"active_profile_id,omitempty"`
	ActiveProfileName      string   `json:"active_profile_name,omitempty"`
	Interface              string   `json:"interface,omitempty"`
	VirtualIP              string   `json:"virtual_ip,omitempty"`
	GatewayIP              string   `json:"gateway_ip,omitempty"`
	ServerAddr             string   `json:"server_addr,omitempty"`
	ConnectedSinceUnix     int64    `json:"connected_since_unix,omitempty"`
	ConnectedAt            string   `json:"connected_at,omitempty"`
	UpBytes                int64    `json:"up_bytes"`
	DownBytes              int64    `json:"down_bytes"`
	PushedRoutes           []string `json:"pushed_routes,omitempty"`
	EffectiveRoutes        []string `json:"effective_routes,omitempty"`
	DNSServers             []string `json:"dns_servers,omitempty"`
	DNSDomains             []string `json:"dns_domains,omitempty"`
	IgnoredRedirectGateway bool     `json:"ignored_redirect_gateway,omitempty"`
	LastError              string   `json:"last_error,omitempty"`
}

// DiscoveredLocalOVPN describes an existing .ovpn file discovered on the local machine for one-click import.
type DiscoveredLocalOVPN struct {
	Name   string `json:"name"`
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
		p.Name = strings.TrimSpace(p.Name)
		if p.Name == "" {
			if p.Server != "" {
				p.Name = p.Server
			} else {
				p.Name = fmt.Sprintf("专网配置 %d", i+1)
			}
		}
		if p.Port <= 0 || p.Port > 65535 {
			p.Port = 1194
		}
		proto := strings.ToLower(strings.TrimSpace(p.Proto))
		if strings.HasPrefix(proto, "tcp") {
			p.Proto = "tcp"
		} else {
			p.Proto = "udp"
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

// OpenVPNProfileDir returns the 0700 directory storing sanitized .ovpn payloads.
func (s *Store) OpenVPNProfileDir() string {
	return filepath.Join(s.dir, "openvpn")
}

func isValidOpenVPNProfileID(id string) bool {
	if len(id) < 6 || len(id) > 64 || !strings.HasPrefix(id, "ovpn-") {
		return false
	}
	for i := 5; i < len(id); i++ {
		ch := id[i]
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '-' || ch == '_') {
			return false
		}
	}
	return true
}

// OpenVPNProfilePath returns the validated filesystem path for a stored .ovpn payload.
func (s *Store) OpenVPNProfilePath(profileID string) (string, error) {
	id := strings.TrimSpace(profileID)
	if !isValidOpenVPNProfileID(id) {
		return "", errors.New("无效的 OpenVPN 配置 ID")
	}
	return filepath.Join(s.OpenVPNProfileDir(), id+".ovpn"), nil
}

// SaveOpenVPNPayload persists a sanitized .ovpn payload with 0600 permissions.
func (s *Store) SaveOpenVPNPayload(profileID, content string) error {
	p, err := s.OpenVPNProfilePath(profileID)
	if err != nil {
		return err
	}
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	s.fixOwner(dir)
	tmp := p + ".tmp." + strconv.Itoa(os.Getpid())
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		return err
	}
	s.fixOwner(tmp)
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	s.fixOwner(p)
	return nil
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

// DeleteOpenVPNPayload removes a stored .ovpn payload file from disk.
func (s *Store) DeleteOpenVPNPayload(profileID string) {
	if p, err := s.OpenVPNProfilePath(profileID); err == nil {
		_ = os.Remove(p)
	}
}
