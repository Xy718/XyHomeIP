use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use anyhow::Result;
use serde_json::{json, Value};
use tb_config::KernelConfig;
use tb_srs::CompiledRuleSet;

use crate::clash_parser::{build_transit_outbound, normalize_clash_rule_position};
use crate::cn_domains::{
    canonical_host_fast, contains_chinese_hanzi, expand_keyword_for_wire, to_ascii_domain_slice,
    BUILTIN_DIRECT_SERVICE_DOMAINS, CHINESE_HANZI_PUNYCODE_REGEX,
};
use crate::model::{
    build_clash_node_outbound, effective_bypass_entries, effective_cn_domains,
    effective_direct_dns_mode, effective_domain_rules, effective_residential_mode,
    effective_series_fail_mode, effective_transit_mode, is_clash_auto_selected,
    is_clash_info_banner_node, match_domain, resolve_global_residential_selection,
    split_bypass_domains_and_cidrs, AppConfig, ClashCustomRule, ClashRuleChunk, DomainRuleGroup,
    DIRECT_DNS_MODE_AUTO, DIRECT_DNS_MODE_SYSTEM, RESIDENTIAL_MODE_GLOBAL,
    SERIES_FAIL_MODE_FALLBACK_PROXY, SERIES_FAIL_MODE_STRICT, TRANSIT_MODE_AUTO,
    TRANSIT_MODE_CLASH, TRANSIT_MODE_CUSTOM,
};
use crate::netenv::{sanitize_physical_dns, EnvironmentSnapshot};

pub const GEOIP_CN_SRS_BYTES: &[u8] =
    include_bytes!("../../../../internal/singbox/rulesets/geoip-cn.srs");
pub const GEOSITE_CN_SRS_BYTES: &[u8] =
    include_bytes!("../../../../internal/singbox/rulesets/geosite-cn.srs");
pub const GEOSITE_NONCN_SRS_BYTES: &[u8] =
    include_bytes!("../../../../internal/singbox/rulesets/geosite-noncn.srs");

pub const HIGH_PRIORITY_TUN_ROUTES: &[&str] = &[
    "1.0.0.0/9",
    "1.128.0.0/9",
    "2.0.0.0/8",
    "3.0.0.0/8",
    "4.0.0.0/7",
    "6.0.0.0/7",
    "8.0.0.0/6",
    "12.0.0.0/6",
    "16.0.0.0/5",
    "24.0.0.0/5",
    "32.0.0.0/4",
    "48.0.0.0/4",
    "64.0.0.0/3",
    "96.0.0.0/3",
    "128.0.0.0/2",
    "192.0.0.0/2",
];

const FAKEIP_FILTER_LOCAL_SUFFIXES: &[&str] = &[
    "lan",
    "localdomain",
    "example",
    "invalid",
    "localhost",
    "test",
    "local",
    "home.arpa",
    "routerlogin.net",
    "tplogin.cn",
    "miwifi.com",
];

const FAKEIP_FILTER_PUBLIC_SUFFIXES: &[&str] = &[
    "msftconnecttest.com",
    "msftncsi.com",
    "srv.nintendo.net",
    "stun.playstation.net",
    "xboxlive.com",
    "battlenet.com.cn",
    "pool.ntp.org",
];

const FAKEIP_FILTER_LOCAL_DOMAINS: &[&str] = &[
    "localhost.ptlogin2.qq.com",
    "localhost.sec.qq.com",
];

const FAKEIP_FILTER_PUBLIC_DOMAINS: &[&str] = &[
    "time.windows.com",
    "time.apple.com",
    "time.asia.apple.com",
    "ntp.aliyun.com",
    "ntp1.aliyun.com",
    "ntp.tencent.com",
    "ntp1.tencent.com",
    "captive.apple.com",
];

pub struct EmbeddedRuleSetPaths {
    pub geoip_cn: PathBuf,
    pub geosite_cn: PathBuf,
    pub geosite_noncn: PathBuf,
}

pub fn ensure_embedded_rulesets(work_dir: &Path) -> Result<EmbeddedRuleSetPaths> {
    let dir = work_dir.join("rulesets");
    fs::create_dir_all(&dir)?;
    let geoip_cn = dir.join("geoip-cn.srs");
    let geosite_cn = dir.join("geosite-cn.srs");
    let geosite_noncn = dir.join("geosite-noncn.srs");

    write_if_len_differs(&geoip_cn, GEOIP_CN_SRS_BYTES)?;
    write_if_len_differs(&geosite_cn, GEOSITE_CN_SRS_BYTES)?;
    write_if_len_differs(&geosite_noncn, GEOSITE_NONCN_SRS_BYTES)?;

    Ok(EmbeddedRuleSetPaths {
        geoip_cn,
        geosite_cn,
        geosite_noncn,
    })
}

fn write_if_len_differs(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Ok(meta) = fs::metadata(path) {
        if meta.len() == bytes.len() as u64 {
            return Ok(());
        }
    }
    fs::write(path, bytes)?;
    Ok(())
}

pub fn cached_geoip_cn() -> &'static CompiledRuleSet {
    static GEOIP: OnceLock<CompiledRuleSet> = OnceLock::new();
    GEOIP.get_or_init(|| CompiledRuleSet::from_bytes(GEOIP_CN_SRS_BYTES).expect("geoip-cn.srs"))
}

pub fn cached_geosite_cn() -> &'static CompiledRuleSet {
    static GEOSITE_CN: OnceLock<CompiledRuleSet> = OnceLock::new();
    GEOSITE_CN
        .get_or_init(|| CompiledRuleSet::from_bytes(GEOSITE_CN_SRS_BYTES).expect("geosite-cn.srs"))
}

pub fn cached_geosite_noncn() -> &'static CompiledRuleSet {
    static GEOSITE_NONCN: OnceLock<CompiledRuleSet> = OnceLock::new();
    GEOSITE_NONCN.get_or_init(|| {
        CompiledRuleSet::from_bytes(GEOSITE_NONCN_SRS_BYTES).expect("geosite-noncn.srs")
    })
}

pub fn clash_node_tag(node_id: &str) -> String {
    if node_id.starts_with("cnode-") {
        node_id.to_string()
    } else {
        format!("cnode-{node_id}")
    }
}

pub fn resolve_direct_dns_server(cfg: &AppConfig, env: &EnvironmentSnapshot) -> (Value, String) {
    let mode = effective_direct_dns_mode(cfg);
    let use_system = mode == DIRECT_DNS_MODE_SYSTEM
        || (mode == DIRECT_DNS_MODE_AUTO && env.direct_doh_unreachable);
    if use_system {
        let clean = sanitize_physical_dns(&env.physical_dns);
        let (target, suffix) = if let Some(first) = clean.first() {
            (first.as_str(), "系统")
        } else {
            ("223.5.5.5", "UDP")
        };
        (
            json!({
                "type": "udp",
                "tag": "dns-direct",
                "server": target,
                "server_port": 53,
                "detour": "direct-nic"
            }),
            format!("{target} / {suffix}"),
        )
    } else {
        (
            json!({
                "type": "https",
                "tag": "dns-direct",
                "server": "223.5.5.5",
                "server_port": 443,
                "path": "/dns-query",
                "detour": "direct-nic"
            }),
            "223.5.5.5 / DoH".to_string(),
        )
    }
}

pub fn resolve_active_clash_node<'a>(cfg: &'a AppConfig) -> Option<&'a crate::model::ClashNode> {
    if cfg.clash.nodes.is_empty() {
        return None;
    }
    if !is_clash_auto_selected(&cfg.clash) {
        if let Some(n) = cfg
            .clash
            .nodes
            .iter()
            .find(|n| n.id == cfg.clash.selected_node_id)
        {
            return Some(n);
        }
    }
    if !cfg.clash.auto_node_id.is_empty() {
        if let Some(n) = cfg
            .clash
            .nodes
            .iter()
            .find(|n| n.id == cfg.clash.auto_node_id)
        {
            return Some(n);
        }
    }
    cfg.clash
        .nodes
        .iter()
        .find(|n| !is_clash_info_banner_node(&n.name))
        .or_else(|| cfg.clash.nodes.first())
}

#[derive(Debug, Clone)]
pub struct GeneratorOptions {
    pub include_tun_inbound: bool,
    pub bind_local_inbounds: bool,
    pub tun_subnet: String,
    pub mtu: u32,
}

impl Default for GeneratorOptions {
    fn default() -> Self {
        Self {
            include_tun_inbound: true,
            bind_local_inbounds: false,
            tun_subnet: "198.51.100.1/30".to_string(),
            mtu: 1400,
        }
    }
}

/// Compiles `AppConfig` into a full `traffic-box` `KernelConfig` (supporting both iOS PacketTunnel
/// memory-efficient mode and desktop/QA loopback listener mode).
pub fn generate_kernel_config(
    cfg: &AppConfig,
    env: &EnvironmentSnapshot,
    work_dir: &Path,
    opts: &GeneratorOptions,
) -> Result<KernelConfig> {
    let root = generate_kernel_config_json(cfg, env, work_dir, opts)?;
    let raw = serde_json::to_string(&root)?;
    KernelConfig::from_json_str(&raw)
}

pub fn generate_kernel_config_json(
    cfg: &AppConfig,
    env: &EnvironmentSnapshot,
    work_dir: &Path,
    opts: &GeneratorOptions,
) -> Result<Value> {
    let phys_nic = if env.physical_interface.trim().is_empty() {
        "en0"
    } else {
        env.physical_interface.trim()
    };

    let mut inbounds: Vec<Value> = Vec::new();
    let mut outbounds: Vec<Value> = Vec::new();
    let mut dns_servers: Vec<Value> = Vec::new();
    let mut dns_rules: Vec<Value> = Vec::new();
    let mut route_rules: Vec<Value> = Vec::new();

    // 1. Base physical NIC direct outbound & direct DNS
    let mut direct_ob = serde_json::Map::new();
    direct_ob.insert("type".to_string(), json!("direct"));
    direct_ob.insert("tag".to_string(), json!("direct-nic"));
    if !phys_nic.is_empty() {
        direct_ob.insert("bind_interface".to_string(), json!(phys_nic));
    }
    outbounds.push(Value::Object(direct_ob));
    outbounds.push(json!({"type": "block", "tag": "block-out"}));

    let (direct_dns_srv, _) = resolve_direct_dns_server(cfg, env);
    dns_servers.push(direct_dns_srv);

    // 2. Clash node outbounds & `clash-select` selector
    let mut clash_tags: Vec<String> = Vec::new();
    let mut clash_tag_set: HashSet<String> = HashSet::new();
    for n in &cfg.clash.nodes {
        if is_clash_info_banner_node(&n.name) {
            continue;
        }
        let tag = clash_node_tag(&n.id);
        if let Ok(ob_map) = build_clash_node_outbound(n, &tag, phys_nic) {
            if clash_tag_set.insert(tag.clone()) {
                clash_tags.push(tag);
                outbounds.push(serde_json::to_value(ob_map)?);
            }
        }
    }
    let has_clash_nodes = !clash_tags.is_empty();
    if has_clash_nodes {
        let default_clash_tag = resolve_active_clash_node(cfg)
            .map(|n| clash_node_tag(&n.id))
            .filter(|t| clash_tag_set.contains(t))
            .unwrap_or_else(|| clash_tags[0].clone());
        outbounds.push(json!({
            "type": "selector",
            "tag": "clash-select",
            "outbounds": clash_tags,
            "default": default_clash_tag
        }));
        if opts.bind_local_inbounds && cfg.clash.listen_port > 0 {
            inbounds.push(json!({
                "type": "mixed",
                "tag": "in-clash",
                "listen": "127.0.0.1",
                "listen_port": cfg.clash.listen_port,
                "sniff": true
            }));
        }
    }

    if opts.bind_local_inbounds && cfg.dispatcher_port > 0 {
        inbounds.push(json!({
            "type": "mixed",
            "tag": "in-system",
            "listen": "127.0.0.1",
            "listen_port": cfg.dispatcher_port,
            "sniff": true
        }));
    }

    // 3. Residential proxy outbounds (`out-<id>`) with 2-hop transit `detour` + remote DNS (`dns-<id>`)
    let mut valid_res_ids: HashSet<String> = HashSet::new();
    for p in &cfg.proxies {
        if p.id.is_empty() || p.server.trim().is_empty() || p.port == 0 {
            continue;
        }
        let eff_transit = effective_transit_mode(p);
        let mut detour_tag: Option<String> = None;

        match eff_transit {
            TRANSIT_MODE_CUSTOM => {
                let transit_tag = format!("transit-{}", p.id);
                if let Ok(Some(tob)) = build_transit_outbound(&p.transit_uri, &transit_tag, phys_nic)
                {
                    outbounds.push(serde_json::to_value(tob)?);
                    detour_tag = Some(transit_tag);
                }
            }
            TRANSIT_MODE_AUTO => {
                if !p.auto_transit_node_id.is_empty() {
                    let cand = clash_node_tag(&p.auto_transit_node_id);
                    if clash_tag_set.contains(&cand) {
                        detour_tag = Some(cand);
                    }
                }
                if detour_tag.is_none() && has_clash_nodes {
                    detour_tag = Some("clash-select".to_string());
                }
            }
            TRANSIT_MODE_CLASH => {
                if has_clash_nodes {
                    detour_tag = Some("clash-select".to_string());
                }
            }
            _ => {}
        }

        let out_tag = format!("out-{}", p.id);
        let proto = p.protocol.trim().to_lowercase();
        let mut rob = serde_json::Map::new();
        if proto == "http" || proto == "https" {
            rob.insert("type".to_string(), json!("http"));
            if proto == "https" {
                rob.insert(
                    "tls".to_string(),
                    json!({"enabled": true, "server_name": p.server.trim()}),
                );
            }
        } else {
            rob.insert("type".to_string(), json!("socks"));
            rob.insert("version".to_string(), json!("5"));
        }
        rob.insert("tag".to_string(), json!(out_tag));
        rob.insert("server".to_string(), json!(p.server.trim()));
        rob.insert("server_port".to_string(), json!(p.port));
        if !p.username.is_empty() {
            rob.insert("username".to_string(), json!(p.username));
            rob.insert("password".to_string(), json!(p.password));
        }
        if let Some(dt) = detour_tag {
            rob.insert("detour".to_string(), json!(dt));
        } else if !phys_nic.is_empty() {
            rob.insert("bind_interface".to_string(), json!(phys_nic));
        }
        outbounds.push(Value::Object(rob));

        let dns_tag = format!("dns-{}", p.id);
        dns_servers.push(json!({
            "type": "tcp",
            "tag": dns_tag,
            "server": "1.1.1.1",
            "detour": format!("out-{}", p.id)
        }));

        if opts.bind_local_inbounds && p.local_port > 0 {
            let in_tag = format!("in-res-{}", p.id);
            inbounds.push(json!({
                "type": "mixed",
                "tag": in_tag,
                "listen": "127.0.0.1",
                "listen_port": p.local_port,
                "sniff": true
            }));
            route_rules.push(json!({
                "inbound": [in_tag],
                "outbound": format!("out-{}", p.id)
            }));
        }

        valid_res_ids.insert(p.id.clone());
    }

    let proxy_err_by_id: HashMap<&str, &str> = cfg
        .proxies
        .iter()
        .map(|p| (p.id.as_str(), p.last_error.as_str()))
        .collect();

    // Bypass domains & CIDRs (including OpenVPN intranet domains/CIDRs on iOS)
    let (mut bypass_domains, mut bypass_cidrs) =
        split_bypass_domains_and_cidrs(&effective_bypass_entries(cfg));
    for vt in &env.vpn_tunnels {
        for d in &vt.dns_domains {
            let ad = canonical_host_fast(d);
            if !ad.is_empty() && !bypass_domains.contains(&ad) {
                bypass_domains.push(ad);
            }
        }
        for r in &vt.routes {
            if !bypass_cidrs.contains(r) {
                bypass_cidrs.push(r.clone());
            }
        }
    }

    if !bypass_domains.is_empty() {
        dns_rules.push(json!({
            "domain_suffix": bypass_domains,
            "server": "dns-direct"
        }));
    }

    // 4. Evaluate Residential Routing (Global Mode vs Series Templates)
    let global_res_mode = cfg.enabled && effective_residential_mode(cfg) == RESIDENTIAL_MODE_GLOBAL;
    let (global_pri_id, global_bak_id, global_fail_mode, has_global_target) =
        resolve_global_residential_selection(cfg);
    let dom_groups: Vec<DomainRuleGroup> = if cfg.enabled && !global_res_mode {
        effective_domain_rules(cfg)
    } else {
        Vec::new()
    };

    let mut added_series_selectors: HashSet<String> = HashSet::new();
    let mut ensure_series_target = |series_id: &str,
                                    pri_id: &str,
                                    bak_id: &str,
                                    fail_mode: &str,
                                    outbounds_vec: &mut Vec<Value>,
                                    dns_servers_vec: &mut Vec<Value>|
     -> Option<(String, String)> {
        let ok_pri = valid_res_ids.contains(pri_id);
        let ok_bak = !bak_id.is_empty() && bak_id != pri_id && valid_res_ids.contains(bak_id);
        if !ok_pri && !ok_bak {
            return None;
        }
        let (eff_pri, eff_bak) = if ok_pri {
            (pri_id, ok_bak.then_some(bak_id))
        } else {
            (bak_id, None)
        };
        let eff_fail = effective_series_fail_mode(fail_mode);
        let need_sel = !series_id.is_empty()
            && (eff_bak.is_some()
                || (eff_fail == SERIES_FAIL_MODE_FALLBACK_PROXY && has_clash_nodes));
        if !need_sel {
            return Some((format!("out-{eff_pri}"), format!("dns-{eff_pri}")));
        }

        let sel_out = format!("out-ser-{series_id}");
        let sel_dns = format!("dns-ser-{series_id}");
        if added_series_selectors.insert(series_id.to_string()) {
            let mut candidates = vec![format!("out-{eff_pri}")];
            let mut def_tag = format!("out-{eff_pri}");
            if let Some(b) = eff_bak {
                candidates.push(format!("out-{b}"));
                let pri_failed = !proxy_err_by_id.get(eff_pri).copied().unwrap_or("").is_empty();
                let bak_ok = proxy_err_by_id.get(b).copied().unwrap_or("").is_empty();
                if pri_failed && bak_ok {
                    def_tag = format!("out-{b}");
                }
            }
            if eff_fail == SERIES_FAIL_MODE_FALLBACK_PROXY && has_clash_nodes {
                candidates.push("clash-select".to_string());
            }
            outbounds_vec.push(json!({
                "type": "selector",
                "tag": sel_out,
                "outbounds": candidates,
                "default": def_tag
            }));
            dns_servers_vec.push(json!({
                "type": "tcp",
                "tag": sel_dns,
                "server": "1.1.1.1",
                "detour": format!("out-ser-{series_id}")
            }));
        }
        Some((sel_out, sel_dns))
    };

    let mut global_out_tag = String::new();
    let mut global_dns_tag = String::new();
    let mut global_res_active = false;
    if global_res_mode && has_global_target {
        if let Some((ot, dt)) = ensure_series_target(
            "__global__",
            &global_pri_id,
            &global_bak_id,
            &global_fail_mode,
            &mut outbounds,
            &mut dns_servers,
        ) {
            global_out_tag = ot;
            global_dns_tag = dt;
            global_res_active = true;
        }
    }

    let clash_active = cfg.clash.enabled && has_clash_nodes;
    let res_need_tun = cfg.enabled && cfg.tun_enabled && (global_res_active || !dom_groups.is_empty());
    let clash_need_tun = clash_active && cfg.tun_enabled;
    let want_tun = opts.include_tun_inbound && (res_need_tun || clash_need_tun);
    let use_fakeip = want_tun
        && (global_res_active
            || (clash_need_tun && cfg.clash.mode != "direct")
            || !dom_groups.is_empty());

    if use_fakeip {
        dns_servers.push(json!({
            "type": "fakeip",
            "tag": "dns-fakeip",
            "inet4_range": "198.18.0.0/15"
        }));

        let mut tun_fakeip_rules: Vec<Value> = Vec::new();
        if global_res_active && !global_dns_tag.is_empty() {
            tun_fakeip_rules.push(json!({
                "domain": FAKEIP_FILTER_LOCAL_DOMAINS,
                "domain_suffix": FAKEIP_FILTER_LOCAL_SUFFIXES,
                "server": "dns-direct"
            }));
            tun_fakeip_rules.push(json!({
                "domain": FAKEIP_FILTER_PUBLIC_DOMAINS,
                "domain_suffix": FAKEIP_FILTER_PUBLIC_SUFFIXES,
                "server": global_dns_tag
            }));
        } else {
            let mut all_suffixes: Vec<String> = FAKEIP_FILTER_LOCAL_SUFFIXES
                .iter()
                .chain(FAKEIP_FILTER_PUBLIC_SUFFIXES.iter())
                .map(|s| (*s).to_string())
                .collect();
            all_suffixes = exclude_series_matched(&all_suffixes, &dom_groups);
            let mut all_doms: Vec<String> = FAKEIP_FILTER_PUBLIC_DOMAINS
                .iter()
                .chain(FAKEIP_FILTER_LOCAL_DOMAINS.iter())
                .map(|s| (*s).to_string())
                .collect();
            all_doms = exclude_series_matched(&all_doms, &dom_groups);
            if !all_doms.is_empty() || !all_suffixes.is_empty() {
                tun_fakeip_rules.push(json!({
                    "domain": all_doms,
                    "domain_suffix": all_suffixes,
                    "server": "dns-direct"
                }));
            }
        }
        tun_fakeip_rules.push(json!({
            "inbound": ["tun-xyhomeip"],
            "query_type": ["HTTPS", "SVCB"],
            "action": "predefined",
            "rcode": "NOERROR"
        }));
        tun_fakeip_rules.push(json!({
            "inbound": ["tun-xyhomeip"],
            "query_type": ["A", "AAAA"],
            "server": "dns-fakeip"
        }));

        dns_rules.extend(tun_fakeip_rules);
    }

    if want_tun {
        route_rules.push(json!({
            "inbound": ["tun-xyhomeip"],
            "port": [53],
            "action": "hijack-dns"
        }));
        if use_fakeip {
            route_rules.push(json!({
                "inbound": ["tun-xyhomeip"],
                "port": [853],
                "action": "reject"
            }));
        }
    }

    route_rules.push(json!({
        "ip_is_private": true,
        "outbound": "direct-nic"
    }));
    if !bypass_domains.is_empty() {
        route_rules.push(json!({
            "domain_suffix": bypass_domains,
            "outbound": "direct-nic"
        }));
    }
    if !bypass_cidrs.is_empty() {
        route_rules.push(json!({
            "ip_cidr": bypass_cidrs,
            "outbound": "direct-nic"
        }));
    }

    if want_tun {
        route_rules.push(json!({
            "inbound": ["tun-xyhomeip"],
            "network": ["tcp", "udp"],
            "port": [80, 443],
            "action": "sniff"
        }));
    }

    let safe_cn_suffixes = exclude_series_matched(
        &to_ascii_domain_slice(&effective_cn_domains(&cfg.clash)),
        &dom_groups,
    );

    // Priority 1: Series domain rules (ahead of Clash rules!)
    for grp in &dom_groups {
        let target_opt = ensure_series_target(
            &grp.series_id,
            &grp.proxy_id,
            &grp.backup_proxy_id,
            &grp.fail_mode,
            &mut outbounds,
            &mut dns_servers,
        );
        let Some((out_tag, dns_tag)) = target_opt else {
            if effective_series_fail_mode(&grp.fail_mode) == SERIES_FAIL_MODE_STRICT {
                let mut dns_rej = serde_json::Map::new();
                dns_rej.insert("action".to_string(), json!("predefined"));
                dns_rej.insert("rcode".to_string(), json!("REFUSED"));
                add_domain_matchers_to_rule(&mut dns_rej, grp);
                dns_rules.push(Value::Object(dns_rej));

                let mut route_rej = serde_json::Map::new();
                route_rej.insert("action".to_string(), json!("reject"));
                add_domain_matchers_to_rule(&mut route_rej, grp);
                route_rules.push(Value::Object(route_rej));
            }
            continue;
        };

        let mut d_rule = serde_json::Map::new();
        d_rule.insert("server".to_string(), json!(dns_tag));
        add_domain_matchers_to_rule(&mut d_rule, grp);
        dns_rules.push(Value::Object(d_rule));

        // Force HTTP/3 QUIC onto TCP TLS over residential SOCKS5/HTTP exits
        let mut quic_rule = serde_json::Map::new();
        quic_rule.insert("network".to_string(), json!(["udp"]));
        quic_rule.insert("port".to_string(), json!([443]));
        quic_rule.insert("action".to_string(), json!("reject"));
        add_domain_matchers_to_rule(&mut quic_rule, grp);
        route_rules.push(Value::Object(quic_rule));

        let mut r_rule = serde_json::Map::new();
        r_rule.insert("outbound".to_string(), json!(out_tag));
        add_domain_matchers_to_rule(&mut r_rule, grp);
        route_rules.push(Value::Object(r_rule));
    }

    let mut final_outbound = "direct-nic".to_string();
    let mut dns_final = "dns-direct".to_string();
    let mut route_rule_sets: Vec<Value> = Vec::new();

    if global_res_active {
        dns_final = global_dns_tag;
        final_outbound = global_out_tag;
        if want_tun {
            route_rules.push(json!({
                "inbound": ["tun-xyhomeip"],
                "network": ["udp"],
                "port": [443],
                "action": "reject"
            }));
        }
    } else if clash_active {
        match cfg.clash.mode.as_str() {
            "direct" => {
                final_outbound = "direct-nic".to_string();
                dns_final = "dns-direct".to_string();
            }
            "global" => {
                dns_servers.push(json!({
                    "type": "tcp",
                    "tag": "dns-clash",
                    "server": "1.1.1.1",
                    "detour": "clash-select"
                }));
                dns_final = "dns-clash".to_string();
                final_outbound = "clash-select".to_string();
            }
            _ => {
                dns_servers.push(json!({
                    "type": "tcp",
                    "tag": "dns-clash",
                    "server": "1.1.1.1",
                    "detour": "clash-select"
                }));
                dns_final = "dns-direct".to_string();

                let rs_paths = ensure_embedded_rulesets(work_dir).ok();
                let use_geosite_cn = rs_paths.is_some()
                    && !cfg.clash.cn_domains_customized
                    && !safe_cn_suffixes.is_empty();
                let use_geosite_noncn = rs_paths.is_some();
                let use_geoip_cn = rs_paths.is_some();

                if let Some(paths) = &rs_paths {
                    if use_geosite_cn {
                        route_rule_sets.push(json!({
                            "type": "local",
                            "tag": "geosite-cn",
                            "format": "binary",
                            "path": paths.geosite_cn.to_string_lossy()
                        }));
                    }
                    if use_geosite_noncn {
                        route_rule_sets.push(json!({
                            "type": "local",
                            "tag": "geosite-noncn",
                            "format": "binary",
                            "path": paths.geosite_noncn.to_string_lossy()
                        }));
                    }
                    if use_geoip_cn {
                        route_rule_sets.push(json!({
                            "type": "local",
                            "tag": "geoip-cn",
                            "format": "binary",
                            "path": paths.geoip_cn.to_string_lossy()
                        }));
                    }
                }

                let mut prepend_rules = Vec::new();
                let mut append_rules = Vec::new();
                for cr in &cfg.clash.custom_rules {
                    if normalize_clash_rule_position(&cr.position) == "append" {
                        append_rules.push(cr.clone());
                    } else {
                        prepend_rules.push(cr.clone());
                    }
                }

                // Priority 2a: Prepend Custom Rules
                append_clash_custom_rules(&mut dns_rules, &mut route_rules, &prepend_rules);

                // Built-in direct services
                let builtin_direct: Vec<String> = BUILTIN_DIRECT_SERVICE_DOMAINS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect();
                let builtin_direct = exclude_custom_non_direct(
                    &exclude_series_matched(&builtin_direct, &dom_groups),
                    &cfg.clash.custom_rules,
                );
                if !builtin_direct.is_empty() {
                    dns_rules.push(json!({
                        "domain_suffix": builtin_direct,
                        "server": "dns-direct"
                    }));
                    route_rules.push(json!({
                        "domain_suffix": builtin_direct,
                        "outbound": "direct-nic"
                    }));
                }

                // Priority 2b: Subscription rules
                for chunk in &cfg.clash.rule_chunks {
                    if let Some(d_map) = clash_chunk_to_dns_rule(chunk) {
                        dns_rules.push(d_map);
                    }
                    if let Some(r_map) = clash_chunk_to_route_rule(chunk) {
                        route_rules.push(r_map);
                    }
                }

                // Priority 2c: Append Custom Rules
                append_clash_custom_rules(&mut dns_rules, &mut route_rules, &append_rules);

                // Priority 2d: CN Domains + GeoSite-CN -> Direct, GeoSite-NonCN -> Proxy, Resolve + GeoIP-CN -> Direct, Final -> Proxy
                if !safe_cn_suffixes.is_empty() {
                    dns_rules.push(json!({
                        "domain_suffix": safe_cn_suffixes,
                        "server": "dns-direct"
                    }));
                    if !has_non_direct_hanzi_rule(&dom_groups, &cfg.clash.custom_rules) {
                        dns_rules.push(json!({
                            "domain_regex": [CHINESE_HANZI_PUNYCODE_REGEX],
                            "server": "dns-direct"
                        }));
                    }
                    route_rules.push(json!({
                        "domain_suffix": safe_cn_suffixes,
                        "outbound": "direct-nic"
                    }));
                    if !has_non_direct_hanzi_rule(&dom_groups, &cfg.clash.custom_rules) {
                        route_rules.push(json!({
                            "domain_regex": [CHINESE_HANZI_PUNYCODE_REGEX],
                            "outbound": "direct-nic"
                        }));
                    }
                }
                if use_geosite_cn {
                    dns_rules.push(json!({
                        "rule_set": ["geosite-cn"],
                        "server": "dns-direct"
                    }));
                    route_rules.push(json!({
                        "rule_set": ["geosite-cn"],
                        "outbound": "direct-nic"
                    }));
                }
                if use_geosite_noncn {
                    dns_rules.push(json!({
                        "rule_set": ["geosite-noncn"],
                        "server": "dns-clash"
                    }));
                    route_rules.push(json!({
                        "rule_set": ["geosite-noncn"],
                        "outbound": "clash-select"
                    }));
                }

                route_rules.push(json!({
                    "action": "resolve",
                    "server": "dns-direct",
                    "strategy": "ipv4_only"
                }));
                if use_geoip_cn {
                    route_rules.push(json!({
                        "rule_set": ["geoip-cn"],
                        "outbound": "direct-nic"
                    }));
                }
                final_outbound = "clash-select".to_string();
            }
        }
    }

    if want_tun {
        inbounds.insert(
            0,
            json!({
                "type": "tun",
                "tag": "tun-xyhomeip",
                "interface_name": "utun-ios",
                "address": [opts.tun_subnet],
                "mtu": opts.mtu,
                "auto_route": true,
                "strict_route": false,
                "stack": "mixed",
                "route_address": HIGH_PRIORITY_TUN_ROUTES,
                "route_exclude_address": env.local_subnets,
                "sniff": true
            }),
        );
    }

    let mut route_obj = serde_json::Map::new();
    route_obj.insert("rules".to_string(), Value::Array(route_rules));
    route_obj.insert("final".to_string(), json!(final_outbound));
    route_obj.insert("default_domain_resolver".to_string(), json!("dns-direct"));
    if !route_rule_sets.is_empty() {
        route_obj.insert("rule_set".to_string(), Value::Array(route_rule_sets));
    }

    let mut root = serde_json::Map::new();
    root.insert(
        "log".to_string(),
        json!({"level": "warn", "timestamp": true}),
    );
    root.insert(
        "dns".to_string(),
        json!({
            "strategy": "ipv4_only",
            "servers": dns_servers,
            "rules": dns_rules,
            "final": dns_final
        }),
    );
    root.insert("inbounds".to_string(), Value::Array(inbounds));
    root.insert("outbounds".to_string(), Value::Array(outbounds));
    root.insert("route".to_string(), Value::Object(route_obj));

    if use_fakeip {
        let cache_path = work_dir.join("fakeip-cache.tb.json");
        root.insert(
            "experimental".to_string(),
            json!({
                "cache_file": {
                    "enabled": true,
                    "store_fakeip": true,
                    "path": cache_path.to_string_lossy()
                }
            }),
        );
    }

    Ok(Value::Object(root))
}

fn add_domain_matchers_to_rule(rule: &mut serde_json::Map<String, Value>, grp: &DomainRuleGroup) {
    if !grp.full.is_empty() {
        rule.insert("domain".to_string(), json!(grp.full));
    }
    if !grp.suffix.is_empty() {
        rule.insert("domain_suffix".to_string(), json!(grp.suffix));
    }
    if !grp.keyword.is_empty() {
        rule.insert("domain_keyword".to_string(), json!(grp.keyword));
    }
}

fn exclude_series_matched(list: &[String], groups: &[DomainRuleGroup]) -> Vec<String> {
    if groups.is_empty() {
        return list.to_vec();
    }
    list.iter()
        .filter(|item| match_domain(item, groups).is_none())
        .cloned()
        .collect()
}

fn exclude_custom_non_direct(list: &[String], custom_rules: &[ClashCustomRule]) -> Vec<String> {
    if custom_rules.is_empty() {
        return list.to_vec();
    }
    list.iter()
        .filter(|raw| {
            let item = canonical_host_fast(raw);
            !custom_rules.iter().any(|cr| {
                if !cr.enabled || cr.action == "direct" {
                    return false;
                }
                match cr.rule_type.as_str() {
                    "DOMAIN" => item == canonical_host_fast(&cr.value),
                    "DOMAIN-SUFFIX" => {
                        let cv = canonical_host_fast(&cr.value);
                        item == cv || item.ends_with(&format!(".{cv}"))
                    }
                    "DOMAIN-KEYWORD" => expand_keyword_for_wire(&cr.value)
                        .iter()
                        .any(|kw| item.contains(kw)),
                    _ => false,
                }
            })
        })
        .cloned()
        .collect()
}

fn has_non_direct_hanzi_rule(
    dom_groups: &[DomainRuleGroup],
    custom_rules: &[ClashCustomRule],
) -> bool {
    dom_groups.iter().any(|g| {
        g.full.iter().any(|d| contains_chinese_hanzi(d))
            || g.suffix.iter().any(|d| contains_chinese_hanzi(d))
            || g.keyword.iter().any(|d| contains_chinese_hanzi(d))
    }) || custom_rules
        .iter()
        .any(|cr| cr.enabled && cr.action != "direct" && contains_chinese_hanzi(&cr.value))
}

fn append_clash_custom_rules(
    dns_rules: &mut Vec<Value>,
    route_rules: &mut Vec<Value>,
    custom_rules: &[ClashCustomRule],
) {
    for cr in custom_rules {
        if !cr.enabled || cr.value.is_empty() {
            continue;
        }
        let mut r_map = serde_json::Map::new();
        let mut dns_key = "";
        let mut dns_vals: Vec<String> = Vec::new();

        match cr.rule_type.as_str() {
            "DOMAIN" => {
                dns_vals = vec![canonical_host_fast(&cr.value)];
                r_map.insert("domain".to_string(), json!(dns_vals));
                dns_key = "domain";
            }
            "DOMAIN-SUFFIX" => {
                dns_vals = vec![canonical_host_fast(&cr.value)];
                r_map.insert("domain_suffix".to_string(), json!(dns_vals));
                dns_key = "domain_suffix";
            }
            "DOMAIN-KEYWORD" => {
                dns_vals = expand_keyword_for_wire(&cr.value);
                r_map.insert("domain_keyword".to_string(), json!(dns_vals));
                dns_key = "domain_keyword";
            }
            "IP-CIDR" => {
                r_map.insert("ip_cidr".to_string(), json!([cr.value]));
            }
            "DST-PORT" => {
                if let Ok(p) = cr.value.parse::<u16>() {
                    r_map.insert("port".to_string(), json!([p]));
                } else {
                    r_map.insert(
                        "port_range".to_string(),
                        json!([cr.value.replace('-', ":")]),
                    );
                }
            }
            "PROCESS-NAME" => {
                r_map.insert("process_name".to_string(), json!([cr.value]));
            }
            _ => continue,
        }

        match cr.action.as_str() {
            "direct" => {
                r_map.insert("outbound".to_string(), json!("direct-nic"));
                if !dns_key.is_empty() {
                    let mut dm = serde_json::Map::new();
                    dm.insert(dns_key.to_string(), json!(dns_vals));
                    dm.insert("server".to_string(), json!("dns-direct"));
                    dns_rules.push(Value::Object(dm));
                }
            }
            "reject" => {
                r_map.insert("action".to_string(), json!("reject"));
                if !dns_key.is_empty() {
                    let mut dm = serde_json::Map::new();
                    dm.insert(dns_key.to_string(), json!(dns_vals));
                    dm.insert("action".to_string(), json!("predefined"));
                    dm.insert("rcode".to_string(), json!("REFUSED"));
                    dns_rules.push(Value::Object(dm));
                }
            }
            _ => {
                r_map.insert("outbound".to_string(), json!("clash-select"));
                if !dns_key.is_empty() {
                    let mut dm = serde_json::Map::new();
                    dm.insert(dns_key.to_string(), json!(dns_vals));
                    dm.insert("server".to_string(), json!("dns-clash"));
                    dns_rules.push(Value::Object(dm));
                }
            }
        }
        route_rules.push(Value::Object(r_map));
    }
}

fn clash_chunk_to_dns_rule(chunk: &ClashRuleChunk) -> Option<Value> {
    if chunk.domain.is_empty() && chunk.domain_suffix.is_empty() && chunk.domain_keyword.is_empty()
    {
        return None;
    }
    let mut m = serde_json::Map::new();
    if !chunk.domain.is_empty() {
        m.insert(
            "domain".to_string(),
            json!(to_ascii_domain_slice(&chunk.domain)),
        );
    }
    if !chunk.domain_suffix.is_empty() {
        m.insert(
            "domain_suffix".to_string(),
            json!(to_ascii_domain_slice(&chunk.domain_suffix)),
        );
    }
    if !chunk.domain_keyword.is_empty() {
        let kws: Vec<String> = chunk
            .domain_keyword
            .iter()
            .flat_map(|k| expand_keyword_for_wire(k))
            .collect();
        m.insert("domain_keyword".to_string(), json!(kws));
    }
    match chunk.action.as_str() {
        "direct" => {
            m.insert("server".to_string(), json!("dns-direct"));
        }
        "reject" => {
            m.insert("action".to_string(), json!("predefined"));
            m.insert("rcode".to_string(), json!("REFUSED"));
        }
        _ => {
            m.insert("server".to_string(), json!("dns-clash"));
        }
    }
    Some(Value::Object(m))
}

fn clash_chunk_to_route_rule(chunk: &ClashRuleChunk) -> Option<Value> {
    if chunk.domain.is_empty()
        && chunk.domain_suffix.is_empty()
        && chunk.domain_keyword.is_empty()
        && chunk.ip_cidr.is_empty()
    {
        return None;
    }
    let mut m = serde_json::Map::new();
    if !chunk.domain.is_empty() {
        m.insert(
            "domain".to_string(),
            json!(to_ascii_domain_slice(&chunk.domain)),
        );
    }
    if !chunk.domain_suffix.is_empty() {
        m.insert(
            "domain_suffix".to_string(),
            json!(to_ascii_domain_slice(&chunk.domain_suffix)),
        );
    }
    if !chunk.domain_keyword.is_empty() {
        let kws: Vec<String> = chunk
            .domain_keyword
            .iter()
            .flat_map(|k| expand_keyword_for_wire(k))
            .collect();
        m.insert("domain_keyword".to_string(), json!(kws));
    }
    if !chunk.ip_cidr.is_empty() {
        m.insert("ip_cidr".to_string(), json!(chunk.ip_cidr));
    }
    match chunk.action.as_str() {
        "direct" => {
            m.insert("outbound".to_string(), json!("direct-nic"));
        }
        "reject" => {
            m.insert("action".to_string(), json!("reject"));
        }
        _ => {
            m.insert("outbound".to_string(), json!("clash-select"));
        }
    }
    Some(Value::Object(m))
}
