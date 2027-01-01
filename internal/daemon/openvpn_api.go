package daemon

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"xy-home-ip/internal/model"
	"xy-home-ip/internal/netenv"
	"xy-home-ip/internal/openvpn"
)

// OpenVPNManager exposes the Server's managed OpenVPN controller (used by status/routing and unit tests).
func (s *Server) OpenVPNManager() *openvpn.Manager {
	return s.ovpn
}

func (s *Server) isManagedOpenVPNInterface(iface string, cfg model.AppConfig) bool {
	if s.ovpn == nil || strings.TrimSpace(iface) == "" {
		return false
	}
	st := s.ovpn.Status(cfg)
	return st.Interface != "" && strings.EqualFold(strings.TrimSpace(st.Interface), strings.TrimSpace(iface))
}

// detectEnvWithManagedOpenVPN inspects the host network environment and merges active managed OpenVPN
// tunnel routes, Split-DNS domains, and server /32 exclusions at Priority 0.
func (s *Server) detectEnvWithManagedOpenVPN() netenv.EnvironmentSnapshot {
	env := netenv.Detect(model.OwnPortMin, model.OwnPortMax, s.userHome)
	if s.ovpn == nil {
		return env
	}
	vt, serverCIDRs, ok := s.ovpn.ActiveVPNTunnelInfo()
	if !ok {
		return env
	}

	mergedTunnels := make([]netenv.VPNTunnelInfo, 0, len(env.VPNTunnels)+1)
	mergedTunnels = append(mergedTunnels, vt)
	for _, existing := range env.VPNTunnels {
		if strings.EqualFold(strings.TrimSpace(existing.Interface), strings.TrimSpace(vt.Interface)) {
			continue
		}
		mergedTunnels = append(mergedTunnels, existing)
	}
	env.VPNTunnels = mergedTunnels

	if strings.TrimSpace(vt.OwnerPath) != "" {
		hasPath := false
		for _, p := range env.TunnelProcessPaths {
			if strings.EqualFold(p, vt.OwnerPath) {
				hasPath = true
				break
			}
		}
		if !hasPath {
			env.TunnelProcessPaths = append(env.TunnelProcessPaths, vt.OwnerPath)
		}
	}

	if len(serverCIDRs) > 0 {
		seenSub := make(map[string]bool, len(env.LocalSubnets)+len(serverCIDRs))
		for _, sub := range env.LocalSubnets {
			seenSub[sub] = true
		}
		for _, c := range serverCIDRs {
			if c != "" && !seenSub[c] {
				seenSub[c] = true
				env.LocalSubnets = append(env.LocalSubnets, c)
			}
		}
	}
	return env
}

func deriveImportedOVPNProfileName(explicitName, fileName, localPath, rawText, fallbackServer string) string {
	if n := strings.TrimSpace(explicitName); n != "" {
		return n
	}
	for _, rawLine := range strings.Split(strings.ReplaceAll(rawText, "\r\n", "\n"), "\n") {
		ln := strings.TrimSpace(rawLine)
		for _, pfx := range []string{
			"# OVPN_ACCESS_SERVER_FRIENDLY_NAME=",
			"# OVPN_ACCESS_SERVER_PROFILE=",
			"# PROFILE_NAME=",
		} {
			if strings.HasPrefix(ln, pfx) {
				if v := strings.TrimSpace(strings.TrimPrefix(ln, pfx)); v != "" {
					return v
				}
			}
		}
	}
	for _, fn := range []string{strings.TrimSpace(fileName), filepath.Base(strings.TrimSpace(localPath))} {
		if fn == "" || fn == "." || fn == "/" {
			continue
		}
		stem := strings.TrimSpace(strings.TrimSuffix(fn, filepath.Ext(fn)))
		if stem != "" {
			return stem
		}
	}
	if strings.TrimSpace(fallbackServer) != "" {
		return strings.TrimSpace(fallbackServer)
	}
	return "内网专网"
}

func (s *Server) handleOpenVPN(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg := s.store.Snapshot()
		scrubbed := scrubConfigPasswords(cfg)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":             true,
			"openvpn":        scrubbed.OpenVPN,
			"openvpn_status": s.ovpn.Status(cfg),
			"discovered":     openvpn.DiscoverLocalOVPNFiles(s.userHome),
		})

	case http.MethodPost:
		var req struct {
			ID              string    `json:"id"`
			Name            string    `json:"name"`
			FileName        string    `json:"file_name"`
			RawOVPN         string    `json:"raw_ovpn"`
			LocalPath       string    `json:"local_path"`
			Enabled         *bool     `json:"enabled"`
			ActiveProfileID *string   `json:"active_profile_id"`
			Reconnect       bool      `json:"reconnect"`
			AutoConnect     *bool     `json:"auto_connect"`
			RoutePolicy     *string   `json:"route_policy"`
			ExtraDomains    *[]string `json:"extra_domains"`
			ExtraCIDRs      *[]string `json:"extra_cidrs"`
			Username        *string   `json:"username"`
			Password        *string   `json:"password"`
			KeyPassphrase   *string   `json:"key_passphrase"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}

		if req.RoutePolicy != nil {
			if _, ok := model.ParseOpenVPNRoutePolicy(*req.RoutePolicy); !ok {
				writeErr(w, http.StatusBadRequest, errors.New("无效的专网分流策略"))
				return
			}
		}

		rawOVPN := strings.TrimSpace(req.RawOVPN)
		localPath := strings.TrimSpace(req.LocalPath)
		var savedProfileID string

		if rawOVPN != "" || localPath != "" {
			sourceDir := ""
			rawContent := rawOVPN
			if localPath != "" {
				cleanLocal := filepath.Clean(localPath)
				if !strings.EqualFold(filepath.Ext(cleanLocal), ".ovpn") {
					writeErr(w, http.StatusBadRequest, errors.New("仅支持导入 .ovpn 格式配置文件"))
					return
				}
				st, sErr := os.Stat(cleanLocal)
				if sErr != nil || st.IsDir() {
					writeErr(w, http.StatusBadRequest, errors.New("未找到指定的本地 .ovpn 文件"))
					return
				}
				if st.Size() > 2*1024*1024 {
					writeErr(w, http.StatusBadRequest, errors.New(".ovpn 文件体积超出限制"))
					return
				}
				b, rErr := os.ReadFile(cleanLocal)
				if rErr != nil {
					writeErr(w, http.StatusBadRequest, rErr)
					return
				}
				rawContent = string(b)
				sourceDir = filepath.Dir(cleanLocal)
			}

			parsed, pErr := openvpn.ParseAndSanitizeOVPN(rawContent, sourceDir)
			if pErr != nil {
				writeErr(w, http.StatusBadRequest, pErr)
				return
			}

			profName := deriveImportedOVPNProfileName(req.Name, req.FileName, localPath, rawContent, parsed.Server)
			routePol := model.OpenVPNRoutePolicySplit
			if req.RoutePolicy != nil {
				routePol, _ = model.ParseOpenVPNRoutePolicy(*req.RoutePolicy)
			}
			var extraDomains, extraCIDRs []string
			if req.ExtraDomains != nil {
				extraDomains = model.NormalizeOpenVPNExtraDomains(*req.ExtraDomains)
			}
			if req.ExtraCIDRs != nil {
				extraCIDRs = model.NormalizeOpenVPNExtraCIDRs(*req.ExtraCIDRs)
			}

			targetID := strings.TrimSpace(req.ID)
			snap := s.store.Snapshot()
			existingIdx := -1
			if targetID != "" {
				for i, p := range snap.OpenVPN.Profiles {
					if p.ID == targetID {
						existingIdx = i
						break
					}
				}
			}
			if existingIdx < 0 {
				targetID = model.NewID("ovpn")
			}
			if err := s.store.SaveOpenVPNPayload(targetID, parsed.SanitizedContent); err != nil {
				writeErr(w, http.StatusInternalServerError, err)
				return
			}

			nowStr := time.Now().Format("2006-01-02 15:04")
			_, uErr := s.store.Update(func(cfg *model.AppConfig) error {
				item := model.OpenVPNProfile{
					ID:            targetID,
					Name:          profName,
					Server:        parsed.Server,
					Port:          parsed.Port,
					Proto:         parsed.Proto,
					NeedsUserPass: parsed.NeedsUserPass,
					NeedsKeyPass:  parsed.NeedsKeyPass,
					RoutePolicy:   routePol,
					ExtraDomains:  extraDomains,
					ExtraCIDRs:    extraCIDRs,
					UpdatedAt:     nowStr,
				}
				if existingIdx >= 0 && existingIdx < len(cfg.OpenVPN.Profiles) {
					prev := cfg.OpenVPN.Profiles[existingIdx]
					item.Username = prev.Username
					item.Password = prev.Password
					item.KeyPassphrase = prev.KeyPassphrase
					if req.RoutePolicy == nil {
						item.RoutePolicy = prev.RoutePolicy
					}
					if req.ExtraDomains == nil {
						item.ExtraDomains = prev.ExtraDomains
					}
					if req.ExtraCIDRs == nil {
						item.ExtraCIDRs = prev.ExtraCIDRs
					}
				}
				if req.Username != nil {
					item.Username = strings.TrimSpace(*req.Username)
				}
				if req.Password != nil && *req.Password != "••••••••" {
					item.Password = *req.Password
				}
				if req.KeyPassphrase != nil && *req.KeyPassphrase != "••••••••" {
					item.KeyPassphrase = *req.KeyPassphrase
				}

				replaced := false
				for i := range cfg.OpenVPN.Profiles {
					if cfg.OpenVPN.Profiles[i].ID == targetID {
						cfg.OpenVPN.Profiles[i] = item
						replaced = true
						break
					}
				}
				if !replaced {
					cfg.OpenVPN.Profiles = append(cfg.OpenVPN.Profiles, item)
				}
				cfg.OpenVPN.ActiveProfileID = targetID
				if req.Enabled != nil {
					cfg.OpenVPN.Enabled = *req.Enabled
				} else if req.AutoConnect != nil && *req.AutoConnect {
					canAuto := (!item.NeedsUserPass || item.Username != "") && (!item.NeedsKeyPass || item.KeyPassphrase != "")
					if canAuto {
						cfg.OpenVPN.Enabled = true
					}
				}
				model.NormalizeOpenVPNConfig(&cfg.OpenVPN)
				return nil
			})
			if uErr != nil {
				writeErr(w, http.StatusInternalServerError, uErr)
				return
			}
			savedProfileID = targetID
		} else if strings.TrimSpace(req.ID) != "" {
			targetID := strings.TrimSpace(req.ID)
			nowStr := time.Now().Format("2006-01-02 15:04")
			_, uErr := s.store.Update(func(cfg *model.AppConfig) error {
				found := false
				for i := range cfg.OpenVPN.Profiles {
					p := &cfg.OpenVPN.Profiles[i]
					if p.ID != targetID {
						continue
					}
					found = true
					if strings.TrimSpace(req.Name) != "" {
						p.Name = strings.TrimSpace(req.Name)
					}
					if req.RoutePolicy != nil {
						pol, _ := model.ParseOpenVPNRoutePolicy(*req.RoutePolicy)
						p.RoutePolicy = pol
					}
					if req.ExtraDomains != nil {
						p.ExtraDomains = model.NormalizeOpenVPNExtraDomains(*req.ExtraDomains)
					}
					if req.ExtraCIDRs != nil {
						p.ExtraCIDRs = model.NormalizeOpenVPNExtraCIDRs(*req.ExtraCIDRs)
					}
					if req.Username != nil {
						p.Username = strings.TrimSpace(*req.Username)
					}
					if req.Password != nil && *req.Password != "••••••••" {
						p.Password = *req.Password
					}
					if req.KeyPassphrase != nil && *req.KeyPassphrase != "••••••••" {
						p.KeyPassphrase = *req.KeyPassphrase
					}
					p.UpdatedAt = nowStr
					break
				}
				if !found {
					return errors.New("未找到指定的专网配置")
				}
				if req.ActiveProfileID != nil {
					cfg.OpenVPN.ActiveProfileID = strings.TrimSpace(*req.ActiveProfileID)
				}
				if req.Enabled != nil {
					cfg.OpenVPN.Enabled = *req.Enabled
				}
				model.NormalizeOpenVPNConfig(&cfg.OpenVPN)
				return nil
			})
			if uErr != nil {
				writeErr(w, http.StatusBadRequest, uErr)
				return
			}
			savedProfileID = targetID
		} else {
			_, uErr := s.store.Update(func(cfg *model.AppConfig) error {
				if req.ActiveProfileID != nil {
					wantID := strings.TrimSpace(*req.ActiveProfileID)
					valid := false
					for _, p := range cfg.OpenVPN.Profiles {
						if p.ID == wantID {
							valid = true
							break
						}
					}
					if wantID != "" && !valid {
						return errors.New("所选专网配置不存在")
					}
					cfg.OpenVPN.ActiveProfileID = wantID
				}
				if req.Enabled != nil {
					if *req.Enabled && len(cfg.OpenVPN.Profiles) == 0 {
						return errors.New("请先导入 .ovpn 专网配置文件")
					}
					cfg.OpenVPN.Enabled = *req.Enabled
				}
				model.NormalizeOpenVPNConfig(&cfg.OpenVPN)
				return nil
			})
			if uErr != nil {
				writeErr(w, http.StatusBadRequest, uErr)
				return
			}
		}

		if s.ovpn != nil {
			s.ovpn.ResetFailureLatch()
			if req.Reconnect {
				s.ovpn.Stop()
			}
		}
		if err := s.Reconcile(); err != nil {
			var tunErr interface{ Unwrap() error }
			_ = tunErr
			s.setLastError(err.Error())
		}
		s.disp.ClosePassthroughConnections()

		updatedCfg := s.store.Snapshot()
		scrubbed := scrubConfigPasswords(updatedCfg)
		if savedProfileID == "" {
			savedProfileID = scrubbed.OpenVPN.ActiveProfileID
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":             true,
			"profile_id":     savedProfileID,
			"openvpn":        scrubbed.OpenVPN,
			"openvpn_status": s.ovpn.Status(updatedCfg),
		})

	case http.MethodDelete:
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			writeErr(w, http.StatusBadRequest, errors.New("缺少要删除的专网配置 id"))
			return
		}
		_, err := s.store.Update(func(cfg *model.AppConfig) error {
			next := cfg.OpenVPN.Profiles[:0]
			found := false
			for _, p := range cfg.OpenVPN.Profiles {
				if p.ID == id {
					found = true
					continue
				}
				next = append(next, p)
			}
			if !found {
				return errors.New("未找到指定的专网配置")
			}
			cfg.OpenVPN.Profiles = next
			model.NormalizeOpenVPNConfig(&cfg.OpenVPN)
			return nil
		})
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		s.store.DeleteOpenVPNPayload(id)
		if s.ovpn != nil {
			s.ovpn.ResetFailureLatch()
		}
		_ = s.Reconcile()
		s.disp.ClosePassthroughConnections()

		updatedCfg := s.store.Snapshot()
		scrubbed := scrubConfigPasswords(updatedCfg)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":             true,
			"openvpn":        scrubbed.OpenVPN,
			"openvpn_status": s.ovpn.Status(updatedCfg),
		})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
