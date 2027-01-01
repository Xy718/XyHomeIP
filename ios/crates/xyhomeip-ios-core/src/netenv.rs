use std::collections::HashSet;
use std::ffi::CStr;
use std::fs;
use std::net::Ipv4Addr;

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};

use crate::model::AppConfig;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VPNTunnelInfo {
    pub interface: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner_path: String,
    pub routes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_servers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_domains: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemProxySnapshot {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub http_host: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub http_port: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub socks_host: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub socks_port: u16,
}

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EnvironmentSnapshot {
    pub physical_interface: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub physical_ipv4: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub physical_dns: Vec<String>,
    #[serde(default)]
    pub direct_doh_unreachable: bool,
    pub local_subnets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vpn_tunnels: Vec<VPNTunnelInfo>,
    pub system_proxy: SystemProxySnapshot,
}

/// Inspects active Darwin/iOS interfaces via `getifaddrs`:
/// - Prefers Wi-Fi (`en0`, `en1`, ...) first, then Cellular (`pdp_ip0`, `pdp_ip1`, ...),
/// - Excludes loopback (`lo*`) and VPN/tunnel virtual adapters (`utun*`, `ipsec*`, `ppp*`, `tun*`, `tap*`),
/// - Collects connected LAN subnets + configured OpenVPN intranet routes so split-tunnel routes never hijack LAN/intranet.
pub fn detect_environment(cfg: &AppConfig) -> EnvironmentSnapshot {
    let mut candidates: Vec<(i32, String, Ipv4Addr, u8)> = Vec::new();
    let mut local_subnets: Vec<String> = vec![
        "127.0.0.0/8".to_string(),
        "10.0.0.0/8".to_string(),
        "172.16.0.0/12".to_string(),
        "192.168.0.0/16".to_string(),
        "100.64.0.0/10".to_string(),
        "169.254.0.0/16".to_string(),
        "224.0.0.0/4".to_string(),
    ];
    let mut seen_sub: HashSet<String> = local_subnets.iter().cloned().collect();

    #[cfg(unix)]
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) == 0 && !ifap.is_null() {
            let mut cur = ifap;
            while !cur.is_null() {
                let ifa = &*cur;
                cur = ifa.ifa_next;
                if ifa.ifa_name.is_null() || ifa.ifa_addr.is_null() {
                    continue;
                }
                let flags = ifa.ifa_flags as i32;
                if (flags & libc::IFF_UP) == 0 || (flags & libc::IFF_LOOPBACK) != 0 {
                    continue;
                }
                if (*ifa.ifa_addr).sa_family as i32 != libc::AF_INET {
                    continue;
                }
                let name = CStr::from_ptr(ifa.ifa_name).to_string_lossy().into_owned();
                if is_virtual_or_tunnel_if(&name) {
                    continue;
                }
                let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                if ip.is_loopback()
                    || ip.is_unspecified()
                    || ip.is_link_local()
                    || (ip.octets()[0] == 198 && ip.octets()[1] == 51 && ip.octets()[2] == 100)
                {
                    continue;
                }
                let prefix = if !ifa.ifa_netmask.is_null()
                    && (*ifa.ifa_netmask).sa_family as i32 == libc::AF_INET
                {
                    let mask_sin = &*(ifa.ifa_netmask as *const libc::sockaddr_in);
                    u32::from_be(mask_sin.sin_addr.s_addr).leading_ones() as u8
                } else {
                    24
                };
                if (8..=30).contains(&prefix) {
                    if let Ok(net) = Ipv4Net::new(ip, prefix) {
                        let s = net.trunc().to_string();
                        if seen_sub.insert(s.clone()) {
                            local_subnets.push(s);
                        }
                    }
                }
                let prio = score_physical_interface(&name);
                candidates.push((prio, name, ip, prefix));
            }
            libc::freeifaddrs(ifap);
        }
    }

    candidates.sort_by_key(|c| c.0);
    let (phys_if, phys_ip) = candidates
        .first()
        .map(|(_, n, ip, _)| (n.clone(), ip.to_string()))
        .unwrap_or_else(|| ("en0".to_string(), String::new()));

    // Merge user-imported OpenVPN intranet CIDR/domain exclusions so iOS PacketTunnel excludedRoutes protects intranet!
    let mut vpn_tunnels = Vec::new();
    if cfg.openvpn.enabled {
        if let Some(prof) = cfg
            .openvpn
            .profiles
            .iter()
            .find(|p| p.id == cfg.openvpn.active_profile_id)
            .or_else(|| cfg.openvpn.profiles.first())
        {
            let mut routes = prof.static_routes.clone();
            for c in &prof.extra_cidrs {
                if !routes.contains(c) {
                    routes.push(c.clone());
                }
            }
            for r in &routes {
                if seen_sub.insert(r.clone()) {
                    local_subnets.push(r.clone());
                }
            }
            let mut doms = prof.static_dns_domains.clone();
            for d in &prof.extra_domains {
                if !doms.contains(d) {
                    doms.push(d.clone());
                }
            }
            if !routes.is_empty() || !doms.is_empty() {
                vpn_tunnels.push(VPNTunnelInfo {
                    interface: phys_if.clone(),
                    owner_name: format!("内网旁路保护 {}", prof.name),
                    owner_path: String::new(),
                    routes,
                    dns_servers: Vec::new(),
                    dns_domains: doms,
                });
            }
        }
    }

    let physical_dns = read_system_dns_ipv4();

    EnvironmentSnapshot {
        physical_interface: phys_if,
        physical_ipv4: phys_ip,
        physical_dns,
        direct_doh_unreachable: false,
        local_subnets,
        vpn_tunnels,
        system_proxy: SystemProxySnapshot::default(),
    }
}

pub fn is_virtual_or_tunnel_if(name: &str) -> bool {
    let lower = name.to_lowercase();
    for pfx in [
        "lo", "utun", "tun", "tap", "ipsec", "ppp", "gif", "stf", "awdl", "llw", "anpi", "bridge",
        "vmenet", "feth",
    ] {
        if lower.starts_with(pfx) {
            return true;
        }
    }
    false
}

fn score_physical_interface(name: &str) -> i32 {
    if name == "en0" {
        0
    } else if name.starts_with("en") {
        1
    } else if name == "pdp_ip0" {
        2
    } else if name.starts_with("pdp_ip") {
        3
    } else {
        10
    }
}

pub fn sanitize_physical_dns(list: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for s in list {
        let Ok(ip) = s.trim().parse::<Ipv4Addr>() else {
            continue;
        };
        let oct = ip.octets();
        if ip.is_loopback()
            || ip.is_unspecified()
            || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19))
            || (oct[0] == 198 && oct[1] == 51 && oct[2] == 100)
        {
            continue;
        }
        if !out.contains(&ip.to_string()) {
            out.push(ip.to_string());
        }
    }
    out
}

fn read_system_dns_ipv4() -> Vec<String> {
    let Ok(raw) = fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    let mut list = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("nameserver") {
            let ip_str = rest.trim();
            if ip_str.parse::<Ipv4Addr>().is_ok() {
                list.push(ip_str.to_string());
            }
        }
    }
    sanitize_physical_dns(&list)
}
