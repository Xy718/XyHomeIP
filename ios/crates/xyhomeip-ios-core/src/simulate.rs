use std::net::{IpAddr, Ipv4Addr};

use anyhow::{bail, Result};
use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Serialize};

use crate::clash_parser::match_clash_host_rule;
use crate::cn_domains::{
    canonical_host_fast, match_cn_domain, BUILTIN_DIRECT_SERVICE_DOMAINS,
};
use crate::generator::{
    cached_geoip_cn, cached_geosite_cn, cached_geosite_noncn, resolve_active_clash_node,
};
use crate::model::{
    effective_bypass_entries, effective_cn_domains, effective_direct_dns_mode,
    effective_domain_rules, effective_residential_mode, effective_series_fail_mode,
    effective_transit_mode, match_domain, resolve_global_residential_selection,
    split_bypass_domains_and_cidrs, AppConfig, ResidentialProxy, DIRECT_DNS_MODE_DOH,
    DIRECT_DNS_MODE_SYSTEM, RESIDENTIAL_MODE_GLOBAL, SERIES_FAIL_MODE_FALLBACK_PROXY,
    SERIES_FAIL_MODE_STRICT, TRANSIT_MODE_AUTO, TRANSIT_MODE_CUSTOM, TRANSIT_MODE_DIRECT,
};
use crate::netenv::EnvironmentSnapshot;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteSimulateResponse {
    pub ok: bool,
    pub target_input: String,
    pub parsed_host: String,
    pub parsed_port: u16,
    pub app_label: String,
    pub category: String,
    pub matched_stage: String,
    pub matched_rule: String,
    pub dns_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub transit_hop: String,
    pub exit_hop: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fail_policy: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_ips: Vec<String>,
    pub chain: Vec<String>,
}

pub fn parse_simulate_target(raw: &str) -> Result<(String, u16)> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("请输入要测试分流走向的域名、URL 或 IP 地址");
    }
    if s.contains("://") {
        let u = url::Url::parse(s)
            .map_err(|_| anyhow::anyhow!("URL 格式无效，请输入有效的域名、URL 或 IP"))?;
        let host = u
            .host_str()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_lowercase();
        if host.is_empty() {
            bail!("URL 格式无效，请输入有效的域名、URL 或 IP");
        }
        let port = u
            .port()
            .unwrap_or(if u.scheme().eq_ignore_ascii_case("http") { 80 } else { 443 });
        return Ok((host, port));
    }
    let trimmed = if let Some(idx) = s.find(['/', '?', '#']) {
        &s[..idx]
    } else {
        s
    };
    if let Some((h, p_str)) = trimmed.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(p) = p_str.parse::<u16>() {
                if p > 0 {
                    let host = h.trim_matches(['[', ']']).trim_end_matches('.').to_lowercase();
                    if host.is_empty() {
                        bail!("目标主机不能为空");
                    }
                    return Ok((host, p));
                }
            }
        }
    }
    let host = trimmed
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_lowercase();
    if host.is_empty() {
        bail!("目标主机不能为空");
    }
    Ok((host, 443))
}

fn describe_direct_dns(cfg: &AppConfig, phys_nic: &str) -> String {
    match effective_direct_dns_mode(cfg) {
        DIRECT_DNS_MODE_DOH => format!("加密 DoH 直连 / https://223.5.5.5/dns-query / {phys_nic}"),
        DIRECT_DNS_MODE_SYSTEM => format!("物理网卡系统 DNS / {phys_nic}"),
        _ => format!("智能直连 DNS / 加密 DoH 223.5.5.5 优先 / {phys_nic}"),
    }
}

fn describe_residential_transit_hop(
    p: &ResidentialProxy,
    cfg: &AppConfig,
    active_clash_name: &str,
    phys_nic: &str,
) -> String {
    match effective_transit_mode(p) {
        TRANSIT_MODE_DIRECT => format!("物理网卡直连 / {phys_nic}"),
        TRANSIT_MODE_CUSTOM => {
            if let Ok(u) = url::Url::parse(p.transit_uri.trim()) {
                if let Some(h) = u.host_str() {
                    return format!("独立前置节点 / {}://{h}", u.scheme().to_lowercase());
                }
            }
            "独立前置节点".to_string()
        }
        TRANSIT_MODE_AUTO => {
            if !p.auto_transit_node_name.is_empty() {
                if p.auto_transit_latency_ms > 0 {
                    format!(
                        "智能优选前置: {} / 双跳 {}ms",
                        p.auto_transit_node_name, p.auto_transit_latency_ms
                    )
                } else {
                    format!("智能优选前置: {}", p.auto_transit_node_name)
                }
            } else if !cfg.clash.nodes.is_empty() && !active_clash_name.is_empty() {
                format!("智能优选前置: {active_clash_name}")
            } else {
                format!("智能优选前置 / 未导入订阅，回退 {phys_nic}")
            }
        }
        _ => {
            if !cfg.clash.nodes.is_empty() && !active_clash_name.is_empty() {
                format!("跟随常规代理: {active_clash_name}")
            } else {
                format!("无可用订阅前置 / 回退 {phys_nic}")
            }
        }
    }
}

pub fn simulate_route(
    cfg: &AppConfig,
    env: &EnvironmentSnapshot,
    raw_target: &str,
) -> Result<RouteSimulateResponse> {
    let (host, port) = parse_simulate_target(raw_target)?;
    let phys_nic = if env.physical_interface.trim().is_empty() {
        "en0"
    } else {
        env.physical_interface.trim()
    };
    let app_label = "本机全部应用 / 全局隧道".to_string();
    let direct_dns = describe_direct_dns(cfg, phys_nic);
    let direct_exit = format!("物理网卡直连 / {phys_nic}");
    let active_clash_name = resolve_active_clash_node(cfg)
        .map(|n| n.name.clone())
        .unwrap_or_default();
    let clash_exit_label = if active_clash_name.is_empty() {
        "常规代理节点".to_string()
    } else {
        format!("常规代理: {active_clash_name}")
    };
    let dst_endpoint = format!("{host}:{port}");
    let target_ip: Option<IpAddr> = host.parse().ok();

    let build_chain = |hops: &[&str]| -> Vec<String> {
        hops.iter()
            .map(|h| h.trim())
            .filter(|h| !h.is_empty())
            .map(|h| h.to_string())
            .collect()
    };

    // Priority 0: Intranet / OpenVPN Bypass Protection & LAN Bypass
    for vt in &env.vpn_tunnels {
        if target_ip.is_none()
            && vt.dns_domains.iter().any(|d| {
                let ad = canonical_host_fast(d);
                let ah = canonical_host_fast(&host);
                !ad.is_empty() && (ah == ad || ah.ends_with(&format!(".{ad}")))
            })
        {
            return Ok(RouteSimulateResponse {
                ok: true,
                target_input: raw_target.to_string(),
                parsed_host: host,
                parsed_port: port,
                app_label: app_label.clone(),
                category: "vpn".to_string(),
                matched_stage: "内网专网旁路保护 — Priority 0".to_string(),
                matched_rule: "专网域名直通排除".to_string(),
                dns_path: direct_dns.clone(),
                transit_hop: String::new(),
                exit_hop: direct_exit.clone(),
                fail_policy: String::new(),
                resolved_ips: Vec::new(),
                chain: build_chain(&[&app_label, &direct_dns, &direct_exit, &dst_endpoint]),
            });
        }
        if let Some(IpAddr::V4(ip4)) = target_ip {
            for r in &vt.routes {
                if let Ok(net) = r.parse::<Ipv4Net>() {
                    if net.contains(&ip4) {
                        return Ok(RouteSimulateResponse {
                            ok: true,
                            target_input: raw_target.to_string(),
                            parsed_host: host,
                            parsed_port: port,
                            app_label: app_label.clone(),
                            category: "vpn".to_string(),
                            matched_stage: "内网专网旁路保护 — Priority 0".to_string(),
                            matched_rule: format!("专网网段排除 {net}"),
                            dns_path: "无需 DNS 解析".to_string(),
                            transit_hop: String::new(),
                            exit_hop: direct_exit.clone(),
                            fail_policy: String::new(),
                            resolved_ips: Vec::new(),
                            chain: build_chain(&[&app_label, &direct_exit, &dst_endpoint]),
                        });
                    }
                }
            }
        }
    }

    let (bypass_domains, bypass_cidrs) =
        split_bypass_domains_and_cidrs(&effective_bypass_entries(cfg));
    if let Some(ip) = target_ip {
        let is_priv = match ip {
            IpAddr::V4(v4) => {
                v4.is_private()
                    || v4.is_loopback()
                    || (v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
            }
            IpAddr::V6(v6) => v6.is_loopback(),
        };
        if is_priv
            || bypass_cidrs.iter().any(|c| {
                c.parse::<IpNet>()
                    .map(|n| n.contains(&ip))
                    .unwrap_or(false)
            })
        {
            return Ok(RouteSimulateResponse {
                ok: true,
                target_input: raw_target.to_string(),
                parsed_host: host,
                parsed_port: port,
                app_label: app_label.clone(),
                category: "direct".to_string(),
                matched_stage: "局域网与保留网段直通 — Priority 0".to_string(),
                matched_rule: "局域网 / 免代理池直连".to_string(),
                dns_path: "无需 DNS 解析".to_string(),
                transit_hop: String::new(),
                exit_hop: direct_exit.clone(),
                fail_policy: String::new(),
                resolved_ips: Vec::new(),
                chain: build_chain(&[&app_label, &direct_exit, &dst_endpoint]),
            });
        }
    } else {
        let ah = canonical_host_fast(&host);
        if bypass_domains
            .iter()
            .any(|d| ah == *d || ah.ends_with(&format!(".{d}")))
        {
            return Ok(RouteSimulateResponse {
                ok: true,
                target_input: raw_target.to_string(),
                parsed_host: host,
                parsed_port: port,
                app_label: app_label.clone(),
                category: "direct".to_string(),
                matched_stage: "免代理直连池 — Priority 0".to_string(),
                matched_rule: "免代理域名直连".to_string(),
                dns_path: direct_dns.clone(),
                transit_hop: String::new(),
                exit_hop: direct_exit.clone(),
                fail_policy: String::new(),
                resolved_ips: Vec::new(),
                chain: build_chain(&[&app_label, &direct_dns, &direct_exit, &dst_endpoint]),
            });
        }
    }

    // Priority 1: Residential Routing (Series Domain Match or Global Residential Mode)
    let format_res_response =
        |stage: &str, rule: &str, pri_id: &str, bak_id: &str, fail_mode: &str| -> RouteSimulateResponse {
            let pri = cfg.proxies.iter().find(|p| p.id == pri_id);
            let bak = cfg
                .proxies
                .iter()
                .find(|p| !bak_id.is_empty() && p.id == bak_id);
            let eff_fail = effective_series_fail_mode(fail_mode);
            let fail_policy = if eff_fail == SERIES_FAIL_MODE_FALLBACK_PROXY {
                if let Some(b) = bak {
                    format!("主备切换 {}，全故障回退常规代理", b.name)
                } else {
                    "故障回退常规代理".to_string()
                }
            } else if let Some(b) = bak {
                format!("主备切换 {}，严格防泄漏熔断", b.name)
            } else {
                "严格防泄漏熔断 — 不可达时阻断".to_string()
            };

            if let Some(p) = pri.or(bak) {
                let transit = describe_residential_transit_hop(p, cfg, &active_clash_name, phys_nic);
                let exit = if p.last_exit_ip.is_empty() {
                    format!("家宽出口: {}", p.name)
                } else {
                    format!("家宽出口: {} / {}", p.name, p.last_exit_ip)
                };
                let dns_path = format!("远端无污染 DNS / 1.1.1.1 经 {}", p.name);
                RouteSimulateResponse {
                    ok: true,
                    target_input: raw_target.to_string(),
                    parsed_host: host.clone(),
                    parsed_port: port,
                    app_label: app_label.clone(),
                    category: "residential".to_string(),
                    matched_stage: stage.to_string(),
                    matched_rule: rule.to_string(),
                    dns_path: dns_path.clone(),
                    transit_hop: transit.clone(),
                    exit_hop: exit.clone(),
                    fail_policy,
                    resolved_ips: Vec::new(),
                    chain: build_chain(&[&app_label, &dns_path, &transit, &exit, &dst_endpoint]),
                }
            } else if eff_fail == SERIES_FAIL_MODE_STRICT {
                RouteSimulateResponse {
                    ok: true,
                    target_input: raw_target.to_string(),
                    parsed_host: host.clone(),
                    parsed_port: port,
                    app_label: app_label.clone(),
                    category: "reject".to_string(),
                    matched_stage: stage.to_string(),
                    matched_rule: rule.to_string(),
                    dns_path: "严格防泄漏拦截 REFUSED".to_string(),
                    transit_hop: String::new(),
                    exit_hop: "阻断防泄漏".to_string(),
                    fail_policy,
                    resolved_ips: Vec::new(),
                    chain: build_chain(&[&app_label, "阻断防泄漏"]),
                }
            } else {
                RouteSimulateResponse {
                    ok: true,
                    target_input: raw_target.to_string(),
                    parsed_host: host.clone(),
                    parsed_port: port,
                    app_label: app_label.clone(),
                    category: "proxy".to_string(),
                    matched_stage: stage.to_string(),
                    matched_rule: rule.to_string(),
                    dns_path: "远端代理 DNS / 1.1.1.1".to_string(),
                    transit_hop: String::new(),
                    exit_hop: clash_exit_label.clone(),
                    fail_policy,
                    resolved_ips: Vec::new(),
                    chain: build_chain(&[&app_label, &clash_exit_label, &dst_endpoint]),
                }
            }
        };

    if cfg.enabled {
        if effective_residential_mode(cfg) == RESIDENTIAL_MODE_GLOBAL {
            let (pri, bak, fm, ok) = resolve_global_residential_selection(cfg);
            if ok {
                return Ok(format_res_response(
                    "全局家宽锁定 — Priority 1",
                    "全局家宽模式接管全机流量",
                    &pri,
                    &bak,
                    &fm,
                ));
            }
        } else if target_ip.is_none() {
            let dom_groups = effective_domain_rules(cfg);
            if let Some(grp) = match_domain(&host, &dom_groups) {
                return Ok(format_res_response(
                    "家宽模板域名锁定 — Priority 1",
                    &format!("命中模板「{}」域名集合", grp.series_name),
                    &grp.proxy_id,
                    &grp.backup_proxy_id,
                    &grp.fail_mode,
                ));
            }
        }
    }

    // Priority 2: Clash Engine
    let clash_active = cfg.clash.enabled && !cfg.clash.nodes.is_empty();
    if !clash_active || cfg.clash.mode == "direct" {
        return Ok(RouteSimulateResponse {
            ok: true,
            target_input: raw_target.to_string(),
            parsed_host: host,
            parsed_port: port,
            app_label: app_label.clone(),
            category: "direct".to_string(),
            matched_stage: "直连模式".to_string(),
            matched_rule: "常规代理未开启或处于直连模式".to_string(),
            dns_path: direct_dns.clone(),
            transit_hop: String::new(),
            exit_hop: direct_exit.clone(),
            fail_policy: String::new(),
            resolved_ips: Vec::new(),
            chain: build_chain(&[&app_label, &direct_dns, &direct_exit, &dst_endpoint]),
        });
    }

    if cfg.clash.mode == "global" {
        let proxy_dns = "加密代理 DNS / 1.1.1.1 经代理隧道";
        return Ok(RouteSimulateResponse {
            ok: true,
            target_input: raw_target.to_string(),
            parsed_host: host,
            parsed_port: port,
            app_label: app_label.clone(),
            category: "proxy".to_string(),
            matched_stage: "常规代理全局模式 — Priority 2".to_string(),
            matched_rule: "GLOBAL -> PROXY".to_string(),
            dns_path: proxy_dns.to_string(),
            transit_hop: String::new(),
            exit_hop: clash_exit_label.clone(),
            fail_policy: String::new(),
            resolved_ips: Vec::new(),
            chain: build_chain(&[&app_label, proxy_dns, &clash_exit_label, &dst_endpoint]),
        });
    }

    // Clash Rule mode
    if target_ip.is_none() {
        if let Some((act, is_custom, rule_desc)) = match_clash_host_rule(&host, &cfg.clash) {
            let stage = if is_custom {
                "自定义分流规则 — Priority 2"
            } else {
                "订阅分流规则 — Priority 2b"
            };
            return match act.as_str() {
                "direct" => Ok(RouteSimulateResponse {
                    ok: true,
                    target_input: raw_target.to_string(),
                    parsed_host: host,
                    parsed_port: port,
                    app_label: app_label.clone(),
                    category: "direct".to_string(),
                    matched_stage: stage.to_string(),
                    matched_rule: rule_desc,
                    dns_path: direct_dns.clone(),
                    transit_hop: String::new(),
                    exit_hop: direct_exit.clone(),
                    fail_policy: String::new(),
                    resolved_ips: Vec::new(),
                    chain: build_chain(&[&app_label, &direct_dns, &direct_exit, &dst_endpoint]),
                }),
                "reject" => Ok(RouteSimulateResponse {
                    ok: true,
                    target_input: raw_target.to_string(),
                    parsed_host: host,
                    parsed_port: port,
                    app_label: app_label.clone(),
                    category: "reject".to_string(),
                    matched_stage: stage.to_string(),
                    matched_rule: rule_desc,
                    dns_path: "规则拦截 REFUSED".to_string(),
                    transit_hop: String::new(),
                    exit_hop: "REJECT 拦截".to_string(),
                    fail_policy: String::new(),
                    resolved_ips: Vec::new(),
                    chain: build_chain(&[&app_label, "REJECT 拦截"]),
                }),
                _ => {
                    let proxy_dns = "远端代理 DNS / 1.1.1.1 经代理隧道";
                    Ok(RouteSimulateResponse {
                        ok: true,
                        target_input: raw_target.to_string(),
                        parsed_host: host,
                        parsed_port: port,
                        app_label: app_label.clone(),
                        category: "proxy".to_string(),
                        matched_stage: stage.to_string(),
                        matched_rule: rule_desc,
                        dns_path: proxy_dns.to_string(),
                        transit_hop: String::new(),
                        exit_hop: clash_exit_label.clone(),
                        fail_policy: String::new(),
                        resolved_ips: Vec::new(),
                        chain: build_chain(&[
                            &app_label,
                            proxy_dns,
                            &clash_exit_label,
                            &dst_endpoint,
                        ]),
                    })
                }
            };
        }

        let ah = canonical_host_fast(&host);
        if BUILTIN_DIRECT_SERVICE_DOMAINS
            .iter()
            .any(|d| ah == *d || ah.ends_with(&format!(".{d}")))
        {
            return Ok(RouteSimulateResponse {
                ok: true,
                target_input: raw_target.to_string(),
                parsed_host: host,
                parsed_port: port,
                app_label: app_label.clone(),
                category: "direct".to_string(),
                matched_stage: "内置低延迟直连服务 — Priority 2a".to_string(),
                matched_rule: "DOMAIN-SUFFIX -> DIRECT".to_string(),
                dns_path: direct_dns.clone(),
                transit_hop: String::new(),
                exit_hop: direct_exit.clone(),
                fail_policy: String::new(),
                resolved_ips: Vec::new(),
                chain: build_chain(&[&app_label, &direct_dns, &direct_exit, &dst_endpoint]),
            });
        }

        let cn_list = effective_cn_domains(&cfg.clash);
        if match_cn_domain(&host, &cn_list)
            || (!cfg.clash.cn_domains_customized && cached_geosite_cn().matches_domain(&host))
        {
            return Ok(RouteSimulateResponse {
                ok: true,
                target_input: raw_target.to_string(),
                parsed_host: host,
                parsed_port: port,
                app_label: app_label.clone(),
                category: "direct".to_string(),
                matched_stage: "大陆域名库兜底 — Priority 2d".to_string(),
                matched_rule: "GeoSite-CN -> DIRECT".to_string(),
                dns_path: direct_dns.clone(),
                transit_hop: String::new(),
                exit_hop: direct_exit.clone(),
                fail_policy: String::new(),
                resolved_ips: Vec::new(),
                chain: build_chain(&[&app_label, &direct_dns, &direct_exit, &dst_endpoint]),
            });
        }

        if cached_geosite_noncn().matches_domain(&host) {
            let proxy_dns = "远端代理 DNS / 1.1.1.1 经代理隧道";
            return Ok(RouteSimulateResponse {
                ok: true,
                target_input: raw_target.to_string(),
                parsed_host: host,
                parsed_port: port,
                app_label: app_label.clone(),
                category: "proxy".to_string(),
                matched_stage: "海外域名库分流 — Priority 2d".to_string(),
                matched_rule: "GeoSite-NonCN -> PROXY".to_string(),
                dns_path: proxy_dns.to_string(),
                transit_hop: String::new(),
                exit_hop: clash_exit_label.clone(),
                fail_policy: String::new(),
                resolved_ips: Vec::new(),
                chain: build_chain(&[&app_label, proxy_dns, &clash_exit_label, &dst_endpoint]),
            });
        }
    }

    if let Some(IpAddr::V4(ip4)) = target_ip {
        if is_cn_ip(ip4) {
            return Ok(RouteSimulateResponse {
                ok: true,
                target_input: raw_target.to_string(),
                parsed_host: host,
                parsed_port: port,
                app_label: app_label.clone(),
                category: "direct".to_string(),
                matched_stage: "大陆 IP 库兜底 — Priority 2d".to_string(),
                matched_rule: "GEOIP,CN -> DIRECT".to_string(),
                dns_path: "无需 DNS 解析".to_string(),
                transit_hop: String::new(),
                exit_hop: direct_exit.clone(),
                fail_policy: String::new(),
                resolved_ips: Vec::new(),
                chain: build_chain(&[&app_label, &direct_exit, &dst_endpoint]),
            });
        }
    }

    let proxy_dns = "远端代理 DNS / 1.1.1.1 经代理隧道";
    Ok(RouteSimulateResponse {
        ok: true,
        target_input: raw_target.to_string(),
        parsed_host: host,
        parsed_port: port,
        app_label: app_label.clone(),
        category: "proxy".to_string(),
        matched_stage: "兜底代理规则 — MATCH".to_string(),
        matched_rule: "MATCH -> PROXY".to_string(),
        dns_path: proxy_dns.to_string(),
        transit_hop: String::new(),
        exit_hop: clash_exit_label.clone(),
        fail_policy: String::new(),
        resolved_ips: Vec::new(),
        chain: build_chain(&[&app_label, proxy_dns, &clash_exit_label, &dst_endpoint]),
    })
}

fn is_cn_ip(ip: Ipv4Addr) -> bool {
    cached_geoip_cn().matches_ip(IpAddr::V4(ip))
}
