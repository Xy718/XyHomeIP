package singbox

import (
	"encoding/binary"
	"net/netip"
	"strings"

	"xy-home-ip/internal/netenv"
)

func hasActiveLocalProxyVPNTunnel(env netenv.EnvironmentSnapshot) bool {
	for _, vt := range env.VPNTunnels {
		if vt.LocalSOCKSPort > 0 && (len(vt.Routes) > 0 || len(vt.DNSDomains) > 0) {
			return true
		}
	}
	return false
}

var genericPrivateSupernets = map[string]bool{
	"10.0.0.0/8":     true,
	"100.64.0.0/10":  true,
	"172.16.0.0/12":  true,
	"192.168.0.0/16": true,
}

func subtractSingleIPv4Prefix(base, hole netip.Prefix) []netip.Prefix {
	base = base.Masked()
	hole = hole.Masked()
	if !base.Overlaps(hole) {
		return []netip.Prefix{base}
	}
	if hole.Bits() <= base.Bits() {
		return nil
	}
	b4 := base.Addr().As4()
	baseU32 := binary.BigEndian.Uint32(b4[:])
	nextBits := base.Bits() + 1
	rightBit := uint32(1) << uint(32-nextBits)

	var leftArr, rightArr [4]byte
	binary.BigEndian.PutUint32(leftArr[:], baseU32)
	binary.BigEndian.PutUint32(rightArr[:], baseU32|rightBit)

	left := netip.PrefixFrom(netip.AddrFrom4(leftArr), nextBits)
	right := netip.PrefixFrom(netip.AddrFrom4(rightArr), nextBits)

	var out []netip.Prefix
	out = append(out, subtractSingleIPv4Prefix(left, hole)...)
	out = append(out, subtractSingleIPv4Prefix(right, hole)...)
	return out
}

// computeTUNExcludeSubnets carves active userspace WireGuard / SSH Bastion IPv4 routes out of the
// four generic RFC1918/CGNAT supernet exclusions (10.0.0.0/8, 100.64.0.0/10, 172.16.0.0/12, 192.168.0.0/16)
// so OS-wide L3 traffic destined for those intranet subnets enters tun-xyhomeip while physical LAN subnets,
// loopback, link-local, external VPN routes, and VPN server /32 endpoints remain excluded on physical NICs.
func computeTUNExcludeSubnets(localSubnets, localProxyVPNRoutes []string) []string {
	if len(localProxyVPNRoutes) == 0 {
		return localSubnets
	}
	var holes []netip.Prefix
	for _, raw := range localProxyVPNRoutes {
		if pfx, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil && pfx.Addr().Is4() && pfx.Bits() >= 1 && pfx.Bits() <= 32 {
			holes = append(holes, pfx.Masked())
		}
	}
	if len(holes) == 0 {
		return localSubnets
	}

	seen := map[string]bool{}
	out := make([]string, 0, len(localSubnets)+16)
	emit := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}

	for _, raw := range localSubnets {
		trimmed := strings.TrimSpace(raw)
		if !genericPrivateSupernets[trimmed] {
			emit(trimmed)
			continue
		}
		superPfx, err := netip.ParsePrefix(trimmed)
		if err != nil {
			emit(trimmed)
			continue
		}
		remaining := []netip.Prefix{superPfx.Masked()}
		for _, hole := range holes {
			var next []netip.Prefix
			for _, cur := range remaining {
				next = append(next, subtractSingleIPv4Prefix(cur, hole)...)
			}
			remaining = next
			if len(remaining) == 0 {
				break
			}
		}
		for _, r := range remaining {
			emit(r.String())
		}
	}
	return out
}
