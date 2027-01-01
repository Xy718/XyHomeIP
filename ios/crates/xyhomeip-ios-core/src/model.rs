use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use ipnet::IpNet;
use parking_lot::RwLock;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::clash_parser::{build_transit_outbound, sanitize_singbox_outbound};
use crate::cn_domains::{
    canonical_host_fast, domain_to_ascii, expand_keyword_for_wire, normalize_cn_domain_text,
    normalize_idn_domain, DEFAULT_CN_DOMAIN_SUFFIXES,
};

pub const APP_VERSION: &str = "1.0.10";
pub const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:22899";
pub const DEFAULT_CONTROL_PORT: u16 = 22899;
pub const DEFAULT_DISPATCHER_PORT: u16 = 22900;
pub const DEFAULT_CLASH_LISTEN_PORT: u16 = 22902;
pub const DEFAULT_NEXT_LOCAL_PORT: u16 = 22911;
pub const CLASH_AUTO_NODE_ID: &str = "__auto__";
pub const DEFAULT_UPDATE_REPO: &str = "Xy718/XyHomeIP";

pub const TRANSIT_MODE_AUTO: &str = "auto";
pub const TRANSIT_MODE_CLASH: &str = "clash";
pub const TRANSIT_MODE_DIRECT: &str = "direct";
pub const TRANSIT_MODE_CUSTOM: &str = "custom";

pub const DIRECT_DNS_MODE_AUTO: &str = "auto";
pub const DIRECT_DNS_MODE_DOH: &str = "doh";
pub const DIRECT_DNS_MODE_SYSTEM: &str = "system";

pub const RESIDENTIAL_MODE_SERIES: &str = "series";
pub const RESIDENTIAL_MODE_GLOBAL: &str = "global";

pub const SERIES_FAIL_MODE_STRICT: &str = "strict";
pub const SERIES_FAIL_MODE_FALLBACK_PROXY: &str = "fallback_proxy";

pub const DEFAULT_BYPASS_ENTRIES: &[&str] = &[
    "127.0.0.1",
    "localhost",
    "*.local",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResidentialProxy {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub transit_mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub transit_uri: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auto_transit_node_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auto_transit_node_name: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub auto_transit_latency_ms: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auto_transit_checked_at: String,
    #[serde(default)]
    pub local_port: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_exit_ip: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_country: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_colo: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub last_latency_ms: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_error: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_checked_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_asn: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_isp: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_ip_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_purity_grade: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_dns_country: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_dns_consistent: Option<bool>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_purity_summary: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_audited_at: String,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}
fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeriesApp {
    #[serde(default)]
    pub app_name: String,
    #[serde(default)]
    pub app_path: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppRule {
    pub id: String,
    pub app_name: String,
    pub app_path: String,
    pub proxy_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub backup_proxy_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fail_mode: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Series {
    pub id: String,
    pub name: String,
    pub proxy_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub backup_proxy_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fail_mode: String,
    pub enabled: bool,
    #[serde(default)]
    pub apps: Vec<SeriesApp>,
    #[serde(default)]
    pub domains: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct DomainRuleGroup {
    pub series_id: String,
    pub series_name: String,
    pub proxy_id: String,
    pub backup_proxy_id: String,
    pub fail_mode: String,
    pub full: Vec<String>,
    pub suffix: Vec<String>,
    pub keyword: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClashCustomRule {
    pub id: String,
    #[serde(rename = "type")]
    pub rule_type: String,
    pub value: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub position: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClashRuleItem {
    #[serde(rename = "type")]
    pub rule_type: String,
    pub payload: String,
    pub target: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub custom_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClashRuleChunk {
    pub action: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain_suffix: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain_keyword: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_cidr: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClashNode {
    pub id: String,
    pub sub_id: String,
    pub name: String,
    pub protocol: String,
    pub server: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound: Option<HashMap<String, Value>>,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub latency_ms: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_checked_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClashSubscription {
    pub id: String,
    pub name: String,
    pub url: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub upload_bytes: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub download_bytes: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub total_bytes: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remaining_text: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expire_text: String,
    pub node_count: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub selected_node_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auto_node_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auto_node_name: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub auto_latency_ms: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auto_checked_at: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<ClashNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_chunks: Vec<ClashRuleChunk>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClashConfig {
    pub enabled: bool,
    pub mode: String,
    pub listen_port: u16,
    pub set_system_proxy: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub active_sub_id: String,
    pub selected_node_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auto_node_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auto_node_name: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub auto_latency_ms: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auto_checked_at: String,
    #[serde(default)]
    pub subscriptions: Vec<ClashSubscription>,
    #[serde(default)]
    pub nodes: Vec<ClashNode>,
    #[serde(default)]
    pub custom_rules: Vec<ClashCustomRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_chunks: Vec<ClashRuleChunk>,
    #[serde(default)]
    pub cn_domains_customized: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cn_domains: Vec<String>,
}

impl Default for ClashConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: "rule".to_string(),
            listen_port: DEFAULT_CLASH_LISTEN_PORT,
            set_system_proxy: false,
            active_sub_id: String::new(),
            selected_node_id: CLASH_AUTO_NODE_ID.to_string(),
            auto_node_id: String::new(),
            auto_node_name: String::new(),
            auto_latency_ms: 0,
            auto_checked_at: String::new(),
            subscriptions: Vec::new(),
            nodes: Vec::new(),
            custom_rules: Vec::new(),
            rule_chunks: Vec::new(),
            cn_domains_customized: false,
            cn_domains: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OpenVPNProfile {
    pub id: String,
    pub name: String,
    pub server: String,
    pub port: u16,
    pub proto: String,
    #[serde(default)]
    pub needs_user_pass: bool,
    #[serde(default)]
    pub needs_key_pass: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key_passphrase: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub route_policy: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_cidrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub static_routes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub static_dns_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OpenVPNConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub active_profile_id: String,
    #[serde(default)]
    pub profiles: Vec<OpenVPNProfile>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OpenVPNRuntimeStatus {
    pub available: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
    pub enabled: bool,
    pub state: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub active_profile_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub active_profile_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub interface: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server_addr: String,
    pub up_bytes: u64,
    pub down_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub effective_routes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_error: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateConfig {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub repo: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub github_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub enabled: bool,
    #[serde(default)]
    pub residential_mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub global_residential_proxy_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub global_backup_proxy_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub global_fail_mode: String,
    #[serde(default)]
    pub auto_start: bool,
    pub tun_enabled: bool,
    pub listen_addr: String,
    pub dispatcher_port: u16,
    pub next_local_port: u16,
    #[serde(default)]
    pub engine_core: String,
    #[serde(default)]
    pub direct_dns_mode: String,
    #[serde(default)]
    pub residential_transit_mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub residential_transit_uri: String,
    #[serde(default)]
    pub auto_transit_interval_min: u32,
    #[serde(default)]
    pub bypass_entries: Vec<String>,
    #[serde(default)]
    pub bypass_customized: bool,
    #[serde(default)]
    pub bypass_apps: Vec<SeriesApp>,
    #[serde(default)]
    pub proxies: Vec<ResidentialProxy>,
    #[serde(default)]
    pub rules: Vec<AppRule>,
    #[serde(default)]
    pub series: Vec<Series>,
    #[serde(default)]
    pub clash: ClashConfig,
    #[serde(default)]
    pub openvpn: OpenVPNConfig,
    #[serde(default)]
    pub update: UpdateConfig,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            residential_mode: RESIDENTIAL_MODE_SERIES.to_string(),
            global_residential_proxy_id: String::new(),
            global_backup_proxy_id: String::new(),
            global_fail_mode: SERIES_FAIL_MODE_STRICT.to_string(),
            auto_start: false,
            tun_enabled: true,
            listen_addr: DEFAULT_LISTEN_ADDR.to_string(),
            dispatcher_port: DEFAULT_DISPATCHER_PORT,
            next_local_port: DEFAULT_NEXT_LOCAL_PORT,
            engine_core: "traffic-box".to_string(),
            direct_dns_mode: DIRECT_DNS_MODE_AUTO.to_string(),
            residential_transit_mode: TRANSIT_MODE_CLASH.to_string(),
            residential_transit_uri: String::new(),
            auto_transit_interval_min: 10,
            bypass_entries: DEFAULT_BYPASS_ENTRIES.iter().map(|s| (*s).to_string()).collect(),
            bypass_customized: false,
            bypass_apps: Vec::new(),
            proxies: Vec::new(),
            rules: Vec::new(),
            series: Vec::new(),
            clash: ClashConfig::default(),
            openvpn: OpenVPNConfig::default(),
            update: UpdateConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthWarning {
    pub id: String,
    pub level: String,
    pub scope: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub proxy_id: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub action: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RecentEvent {
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub seq: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub category: String,
    pub time: String,
    pub match_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub series_id: String,
    pub series_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_app: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_icon: String,
    pub target: String,
    pub proxy_name: String,
    pub pid: i32,
}

pub fn new_id(prefix: &str) -> String {
    let mut b = [0u8; 6];
    rand::thread_rng().fill_bytes(&mut b);
    format!("{prefix}-{}", hex::encode(b))
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn now_hhmmss() -> String {
    unsafe {
        let t = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut tm);
        format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
    }
}

pub fn now_mmdd_hhmm() -> String {
    unsafe {
        let t = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut tm);
        format!(
            "{:02}-{:02} {:02}:{:02}",
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min
        )
    }
}

pub fn now_ymd_hm() -> String {
    unsafe {
        let t = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut tm);
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min
        )
    }
}

pub fn format_unix_ymd(ts: i64) -> String {
    unsafe {
        let t = ts as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut tm);
        format!("{:04}-{:02}-{:02}", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday)
    }
}

pub fn format_byte_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * KB;
    const GB: f64 = 1024.0 * MB;
    const TB: f64 = 1024.0 * GB;
    let fb = bytes as f64;
    if fb >= TB {
        format!("{:.2} TB", fb / TB)
    } else if fb >= GB {
        format!("{:.1} GB", fb / GB)
    } else if fb >= MB {
        format!("{:.0} MB", fb / MB)
    } else {
        format!("{} KB", bytes / 1024)
    }
}

pub fn effective_transit_mode(p: &ResidentialProxy) -> &'static str {
    match p.transit_mode.trim().to_lowercase().as_str() {
        TRANSIT_MODE_AUTO => TRANSIT_MODE_AUTO,
        TRANSIT_MODE_DIRECT => TRANSIT_MODE_DIRECT,
        TRANSIT_MODE_CUSTOM => {
            if !p.transit_uri.trim().is_empty() {
                TRANSIT_MODE_CUSTOM
            } else {
                TRANSIT_MODE_CLASH
            }
        }
        TRANSIT_MODE_CLASH => TRANSIT_MODE_CLASH,
        _ => {
            if !p.transit_uri.trim().is_empty() {
                TRANSIT_MODE_CUSTOM
            } else {
                TRANSIT_MODE_CLASH
            }
        }
    }
}

pub fn normalize_proxy_transit(p: &mut ResidentialProxy) {
    let mode = effective_transit_mode(p).to_string();
    p.transit_mode = mode.clone();
    if mode != TRANSIT_MODE_CUSTOM {
        p.transit_uri.clear();
    } else {
        p.transit_uri = p.transit_uri.trim().to_string();
    }
}

pub fn effective_series_fail_mode(raw: &str) -> &'static str {
    if raw.trim().eq_ignore_ascii_case(SERIES_FAIL_MODE_FALLBACK_PROXY) {
        SERIES_FAIL_MODE_FALLBACK_PROXY
    } else {
        SERIES_FAIL_MODE_STRICT
    }
}

pub fn effective_residential_mode(cfg: &AppConfig) -> &'static str {
    if cfg.residential_mode.trim().eq_ignore_ascii_case(RESIDENTIAL_MODE_GLOBAL) {
        RESIDENTIAL_MODE_GLOBAL
    } else {
        RESIDENTIAL_MODE_SERIES
    }
}

pub fn parse_residential_mode(raw: &str) -> Option<&'static str> {
    match raw.trim().to_lowercase().as_str() {
        "" | RESIDENTIAL_MODE_SERIES => Some(RESIDENTIAL_MODE_SERIES),
        RESIDENTIAL_MODE_GLOBAL => Some(RESIDENTIAL_MODE_GLOBAL),
        _ => None,
    }
}

pub fn effective_direct_dns_mode(cfg: &AppConfig) -> &'static str {
    match cfg.direct_dns_mode.trim().to_lowercase().as_str() {
        DIRECT_DNS_MODE_DOH => DIRECT_DNS_MODE_DOH,
        DIRECT_DNS_MODE_SYSTEM => DIRECT_DNS_MODE_SYSTEM,
        _ => DIRECT_DNS_MODE_AUTO,
    }
}

pub fn parse_direct_dns_mode(raw: &str) -> Option<&'static str> {
    match raw.trim().to_lowercase().as_str() {
        "" | DIRECT_DNS_MODE_AUTO => Some(DIRECT_DNS_MODE_AUTO),
        DIRECT_DNS_MODE_DOH => Some(DIRECT_DNS_MODE_DOH),
        DIRECT_DNS_MODE_SYSTEM => Some(DIRECT_DNS_MODE_SYSTEM),
        _ => None,
    }
}

pub fn resolve_global_residential_selection(cfg: &AppConfig) -> (String, String, String, bool) {
    let fail_mode = effective_series_fail_mode(&cfg.global_fail_mode).to_string();
    if cfg.proxies.is_empty() {
        return (String::new(), String::new(), fail_mode, false);
    }
    let valid: HashSet<&str> = cfg
        .proxies
        .iter()
        .filter_map(|p| (!p.id.is_empty()).then_some(p.id.as_str()))
        .collect();
    let mut pri = cfg.global_residential_proxy_id.trim().to_string();
    let mut bak = cfg.global_backup_proxy_id.trim().to_string();
    if !bak.is_empty() && !valid.contains(bak.as_str()) {
        bak.clear();
    }
    if !pri.is_empty() && !valid.contains(pri.as_str()) {
        if !bak.is_empty() {
            pri = bak.clone();
            bak.clear();
        } else {
            pri.clear();
        }
    }
    if pri.is_empty() {
        pri = cfg.proxies[0].id.clone();
    }
    if bak == pri {
        bak.clear();
    }
    let ok = !pri.is_empty();
    (pri, bak, fail_mode, ok)
}

pub fn normalize_global_residential(cfg: &mut AppConfig) {
    cfg.residential_mode = effective_residential_mode(cfg).to_string();
    let (pri, bak, fm, _) = resolve_global_residential_selection(cfg);
    cfg.global_residential_proxy_id = pri;
    cfg.global_backup_proxy_id = bak;
    cfg.global_fail_mode = fm;
}

pub fn is_global_residential_active(cfg: &AppConfig) -> bool {
    if !cfg.enabled || effective_residential_mode(cfg) != RESIDENTIAL_MODE_GLOBAL {
        return false;
    }
    resolve_global_residential_selection(cfg).3
}

pub fn effective_global_transit(cfg: &AppConfig) -> (String, String) {
    let raw_mode = cfg.residential_transit_mode.trim().to_lowercase();
    let raw_uri = cfg.residential_transit_uri.trim().to_string();
    if raw_mode.is_empty() && raw_uri.is_empty() && !cfg.proxies.is_empty() {
        let m = effective_transit_mode(&cfg.proxies[0]);
        if m == TRANSIT_MODE_CUSTOM {
            return (
                TRANSIT_MODE_CUSTOM.to_string(),
                cfg.proxies[0].transit_uri.trim().to_string(),
            );
        }
        return (m.to_string(), String::new());
    }
    match raw_mode.as_str() {
        TRANSIT_MODE_AUTO => (TRANSIT_MODE_AUTO.to_string(), String::new()),
        TRANSIT_MODE_DIRECT => (TRANSIT_MODE_DIRECT.to_string(), String::new()),
        TRANSIT_MODE_CUSTOM => {
            if !raw_uri.is_empty() {
                (TRANSIT_MODE_CUSTOM.to_string(), raw_uri)
            } else {
                (TRANSIT_MODE_CLASH.to_string(), String::new())
            }
        }
        _ => {
            if raw_mode.is_empty() && !raw_uri.is_empty() {
                (TRANSIT_MODE_CUSTOM.to_string(), raw_uri)
            } else {
                (TRANSIT_MODE_CLASH.to_string(), String::new())
            }
        }
    }
}

pub fn normalize_app_transit(cfg: &mut AppConfig) {
    let (m, u) = effective_global_transit(cfg);
    cfg.residential_transit_mode = m;
    cfg.residential_transit_uri = u;
    if cfg.auto_transit_interval_min == 0 {
        cfg.auto_transit_interval_min = 10;
    } else {
        cfg.auto_transit_interval_min = cfg.auto_transit_interval_min.clamp(1, 240);
    }
}

pub fn effective_bypass_entries(cfg: &AppConfig) -> Vec<String> {
    if cfg.bypass_customized {
        parse_bypass_entries(&cfg.bypass_entries)
    } else {
        DEFAULT_BYPASS_ENTRIES.iter().map(|s| (*s).to_string()).collect()
    }
}

pub fn parse_bypass_entries(raw: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for chunk in raw {
        for tok in chunk.split(|c: char| {
            c == '\n'
                || c == '\r'
                || c == ','
                || c == ';'
                || c == '，'
                || c == '；'
                || c.is_whitespace()
        }) {
            let t = tok.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with("//") {
                continue;
            }
            let lower = t.to_lowercase();
            if lower == "localhost" || lower == "*.local" || lower == "local" {
                let norm = if lower == "local" {
                    "*.local".to_string()
                } else {
                    lower
                };
                if seen.insert(norm.clone()) {
                    out.push(norm);
                }
                continue;
            }
            if let Ok(net) = lower.parse::<IpNet>() {
                let norm = net.trunc().to_string();
                if seen.insert(norm.clone()) {
                    out.push(norm);
                }
                continue;
            }
            if let Ok(ip) = lower.parse::<IpAddr>() {
                let norm = ip.to_string();
                if seen.insert(norm.clone()) {
                    out.push(norm);
                }
                continue;
            }
            if let Some((disp, ascii)) = normalize_idn_domain(t) {
                if seen.insert(ascii) {
                    out.push(disp);
                }
            }
        }
    }
    out
}

pub fn split_bypass_domains_and_cidrs(entries: &[String]) -> (Vec<String>, Vec<String>) {
    let builtin_private: HashSet<&str> = [
        "127.0.0.1",
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
    ]
    .into_iter()
    .collect();

    let mut seen_dom = HashSet::new();
    let mut seen_cidr = HashSet::new();
    let mut domains = Vec::new();
    let mut cidrs = Vec::new();

    for e in entries {
        if e.is_empty() || builtin_private.contains(e.as_str()) {
            continue;
        }
        if e == "localhost" {
            if seen_dom.insert("localhost".to_string()) {
                domains.push("localhost".to_string());
            }
            continue;
        }
        if e == "*.local" || e == "local" {
            if seen_dom.insert("local".to_string()) {
                domains.push("local".to_string());
            }
            continue;
        }
        if let Ok(net) = e.parse::<IpNet>() {
            let norm = net.trunc().to_string();
            if !builtin_private.contains(norm.as_str()) && seen_cidr.insert(norm.clone()) {
                cidrs.push(norm);
            }
            continue;
        }
        if let Ok(ip) = e.parse::<IpAddr>() {
            let is_priv = match ip {
                IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
                IpAddr::V6(v6) => v6.is_loopback(),
            };
            if is_priv {
                continue;
            }
            let norm = match ip {
                IpAddr::V4(v4) => format!("{v4}/32"),
                IpAddr::V6(v6) => format!("{v6}/128"),
            };
            if seen_cidr.insert(norm.clone()) {
                cidrs.push(norm);
            }
            continue;
        }
        let raw_dom = e.to_lowercase();
        let raw_dom = raw_dom.strip_prefix("*.").unwrap_or(&raw_dom);
        let dom = {
            let a = domain_to_ascii(raw_dom);
            if a.is_empty() {
                raw_dom.to_string()
            } else {
                a
            }
        };
        if !dom.is_empty() && seen_dom.insert(dom.clone()) {
            domains.push(dom);
        }
    }
    (domains, cidrs)
}

pub fn normalize_domain_rule(raw: &str) -> String {
    let mut s = raw.trim();
    if s.is_empty() || s.starts_with('#') {
        return String::new();
    }
    if let Some(idx) = s.find('#') {
        s = s[..idx].trim();
    }
    if s.is_empty() {
        return String::new();
    }

    let lower = s.to_lowercase();
    let (mode, body) = if lower.starts_with("full:") {
        ("full", s[5..].trim())
    } else if lower.starts_with("domain:") {
        ("full", s[7..].trim())
    } else if lower.starts_with("keyword:") {
        ("keyword", s[8..].trim())
    } else if lower.starts_with("suffix:") {
        ("suffix", s[7..].trim())
    } else {
        ("suffix", s)
    };

    if mode == "keyword" {
        let kw = body.trim().to_lowercase();
        if kw.is_empty() || kw.contains([' ', '\t', '/', '\\']) {
            return String::new();
        }
        return format!("keyword:{kw}");
    }

    let Some((disp, _)) = normalize_idn_domain(body) else {
        return String::new();
    };
    if mode == "full" {
        format!("full:{disp}")
    } else {
        disp
    }
}

pub fn normalize_domain_list(items: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in items {
        for part in item.split(['\n', '\r', ',', '，']) {
            let norm = normalize_domain_rule(part);
            if norm.is_empty() {
                continue;
            }
            let dedup_key = if let Some(rest) = norm.strip_prefix("full:") {
                let a = domain_to_ascii(rest);
                if a.is_empty() {
                    norm.clone()
                } else {
                    format!("full:{a}")
                }
            } else if !norm.starts_with("keyword:") {
                let a = domain_to_ascii(&norm);
                if a.is_empty() {
                    norm.clone()
                } else {
                    a
                }
            } else {
                norm.clone()
            };
            if seen.insert(dedup_key) {
                out.push(norm);
            }
        }
    }
    out
}

pub fn canonical_series_identity_name(raw: &str) -> String {
    let collapsed = raw
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    if collapsed.is_empty() {
        return String::new();
    }
    for sfx in [" 系列", " 模板", "系列", "模板"] {
        if let Some(rest) = collapsed.strip_suffix(sfx) {
            let t = rest.trim();
            if !t.is_empty() {
                return t.to_string();
            }
        }
    }
    collapsed
}

pub fn effective_domain_rules(cfg: &AppConfig) -> Vec<DomainRuleGroup> {
    let mut out = Vec::new();
    for s in &cfg.series {
        if !s.enabled || s.proxy_id.trim().is_empty() {
            continue;
        }
        let mut backup_id = s.backup_proxy_id.trim().to_string();
        if backup_id == s.proxy_id {
            backup_id.clear();
        }
        let mut grp = DomainRuleGroup {
            series_id: s.id.clone(),
            series_name: s.name.clone(),
            proxy_id: s.proxy_id.clone(),
            backup_proxy_id: backup_id,
            fail_mode: effective_series_fail_mode(&s.fail_mode).to_string(),
            full: Vec::new(),
            suffix: Vec::new(),
            keyword: Vec::new(),
        };
        for raw in &s.domains {
            let norm = normalize_domain_rule(raw);
            if norm.is_empty() {
                continue;
            }
            if let Some(body) = norm.strip_prefix("full:") {
                let a = domain_to_ascii(body);
                grp.full.push(if a.is_empty() { body.to_string() } else { a });
            } else if let Some(kw) = norm.strip_prefix("keyword:") {
                grp.keyword.extend(expand_keyword_for_wire(kw));
            } else {
                let a = domain_to_ascii(&norm);
                grp.suffix.push(if a.is_empty() { norm } else { a });
            }
        }
        if !(grp.full.is_empty() && grp.suffix.is_empty() && grp.keyword.is_empty()) {
            out.push(grp);
        }
    }
    out
}

pub fn match_domain<'a>(
    host: &str,
    groups: &'a [DomainRuleGroup],
) -> Option<&'a DomainRuleGroup> {
    let trimmed = host.trim().trim_end_matches('.').to_lowercase();
    if trimmed.is_empty() || trimmed.parse::<IpAddr>().is_ok() {
        return None;
    }
    let h = canonical_host_fast(&trimmed);
    for g in groups {
        if g.full.iter().any(|d| *d == h) {
            return Some(g);
        }
        if g.suffix
            .iter()
            .any(|d| h == *d || h.ends_with(&format!(".{d}")))
        {
            return Some(g);
        }
        if g.keyword
            .iter()
            .any(|kw| h.contains(kw) || (trimmed != h && trimmed.contains(kw)))
        {
            return Some(g);
        }
    }
    None
}

pub fn validate_series_conflict(series_list: &[Series], candidate: &Series) -> Result<()> {
    let cand_canon = canonical_series_identity_name(&candidate.name);
    let cand_domains = normalize_domain_list(&candidate.domains);
    let cand_idx = series_list
        .iter()
        .position(|s| !candidate.id.is_empty() && s.id == candidate.id)
        .unwrap_or(series_list.len());

    for (i, other) in series_list.iter().enumerate() {
        if !candidate.id.is_empty() && other.id == candidate.id {
            continue;
        }
        if !cand_canon.is_empty() && canonical_series_identity_name(&other.name) == cand_canon {
            bail!("已存在同名或同系模板「{}」，请直接编辑原模板", other.name);
        }
        if !cand_domains.is_empty() {
            let other_domains = normalize_domain_list(&other.domains);
            if other_domains.is_empty() {
                continue;
            }
            let other_set: HashSet<&str> = other_domains.iter().map(|s| s.as_str()).collect();
            if cand_domains.iter().all(|d| other_set.contains(d.as_str())) {
                bail!(
                    "当前域名集合已全部包含在模板「{}」中，请直接编辑原模板",
                    other.name
                );
            }
            if i < cand_idx && other.enabled && candidate.enabled {
                let single = AppConfig {
                    series: vec![other.clone()],
                    ..AppConfig::default()
                };
                let grps = effective_domain_rules(&single);
                if let Some(grp) = grps.first() {
                    let all_shadowed = cand_domains.iter().all(|d| {
                        if let Some(kw) = d.strip_prefix("keyword:") {
                            let exp = expand_keyword_for_wire(kw);
                            !exp.is_empty() && exp.iter().all(|k| grp.keyword.contains(k))
                        } else if let Some(host) = d.strip_prefix("full:") {
                            match_domain(host, &grps).is_some()
                        } else {
                            let s = canonical_host_fast(d);
                            grp.suffix
                                .iter()
                                .any(|x| s == *x || s.ends_with(&format!(".{x}")))
                                || grp.keyword.iter().any(|kw| s.contains(kw))
                        }
                    });
                    if all_shadowed {
                        bail!(
                            "当前域名集合已被前序模板「{}」完全覆盖，请直接编辑原模板或调整域名",
                            other.name
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn has_active_routing(cfg: &AppConfig) -> bool {
    if effective_residential_mode(cfg) == RESIDENTIAL_MODE_GLOBAL {
        return resolve_global_residential_selection(cfg).3;
    }
    !effective_domain_rules(cfg).is_empty()
}

pub fn effective_cn_domains(cfg: &ClashConfig) -> Vec<String> {
    if cfg.cn_domains_customized {
        cfg.cn_domains.clone()
    } else {
        DEFAULT_CN_DOMAIN_SUFFIXES
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    }
}

pub fn is_clash_auto_selected(c: &ClashConfig) -> bool {
    c.selected_node_id.is_empty() || c.selected_node_id == CLASH_AUTO_NODE_ID
}

pub fn is_clash_info_banner_node(name: &str) -> bool {
    let ln = name.trim().to_lowercase();
    if ln.is_empty() {
        return false;
    }
    [
        "剩余流量",
        "套餐到期",
        "距离下次",
        "官网",
        "最新网址",
        "发布页",
        "过期时间",
        "流量重置",
    ]
    .iter()
    .any(|kw| ln.contains(kw))
}

fn sanitize_selected_node_id(sel: &str, nodes: &[ClashNode]) -> String {
    if sel.is_empty() || sel == CLASH_AUTO_NODE_ID {
        return CLASH_AUTO_NODE_ID.to_string();
    }
    if nodes.iter().any(|n| n.id == sel) {
        sel.to_string()
    } else {
        CLASH_AUTO_NODE_ID.to_string()
    }
}

fn sanitize_auto_node_fields(
    auto_id: &str,
    auto_name: &str,
    auto_lat: i64,
    auto_checked: &str,
    nodes: &[ClashNode],
) -> (String, String, i64, String) {
    if auto_id.is_empty() || nodes.is_empty() {
        return (String::new(), String::new(), 0, String::new());
    }
    if let Some(n) = nodes.iter().find(|n| n.id == auto_id) {
        return (
            n.id.clone(),
            n.name.clone(),
            auto_lat,
            auto_checked.to_string(),
        );
    }
    if !auto_name.is_empty() {
        if let Some(n) = nodes
            .iter()
            .find(|n| n.name == auto_name && !is_clash_info_banner_node(&n.name))
        {
            return (
                n.id.clone(),
                n.name.clone(),
                auto_lat,
                auto_checked.to_string(),
            );
        }
    }
    (String::new(), String::new(), 0, String::new())
}

pub fn sync_active_clash_profile(c: &mut ClashConfig) {
    if c.active_sub_id.is_empty() || c.subscriptions.is_empty() {
        return;
    }
    let Some(idx) = c.subscriptions.iter().position(|s| s.id == c.active_sub_id) else {
        return;
    };
    let all_match = !c.nodes.is_empty() && c.nodes.iter().all(|n| n.sub_id == c.active_sub_id);
    if all_match {
        let (aid, aname, alat, achk) = sanitize_auto_node_fields(
            &c.auto_node_id,
            &c.auto_node_name,
            c.auto_latency_ms,
            &c.auto_checked_at,
            &c.nodes,
        );
        c.auto_node_id = aid.clone();
        c.auto_node_name = aname.clone();
        c.auto_latency_ms = alat;
        c.auto_checked_at = achk.clone();
        let sel = sanitize_selected_node_id(&c.selected_node_id, &c.nodes);
        let sub = &mut c.subscriptions[idx];
        sub.nodes = c.nodes.clone();
        sub.node_count = c.nodes.len();
        sub.selected_node_id = sel;
        sub.auto_node_id = aid;
        sub.auto_node_name = aname;
        sub.auto_latency_ms = alat;
        sub.auto_checked_at = achk;
        sub.rule_chunks = c.rule_chunks.clone();
    }
}

pub fn activate_clash_subscription(c: &mut ClashConfig, sub_id: &str) -> bool {
    if sub_id.is_empty() {
        return false;
    }
    sync_active_clash_profile(c);
    let Some(idx) = c.subscriptions.iter().position(|s| s.id == sub_id) else {
        return false;
    };
    let target = c.subscriptions[idx].clone();
    c.active_sub_id = target.id.clone();
    c.nodes = target.nodes.clone();
    c.rule_chunks = target.rule_chunks.clone();
    let sel = sanitize_selected_node_id(&target.selected_node_id, &c.nodes);
    c.selected_node_id = sel.clone();
    let (aid, aname, alat, achk) = sanitize_auto_node_fields(
        &target.auto_node_id,
        &target.auto_node_name,
        target.auto_latency_ms,
        &target.auto_checked_at,
        &c.nodes,
    );
    c.auto_node_id = aid.clone();
    c.auto_node_name = aname.clone();
    c.auto_latency_ms = alat;
    c.auto_checked_at = achk.clone();
    let sub_mut = &mut c.subscriptions[idx];
    sub_mut.selected_node_id = sel;
    sub_mut.auto_node_id = aid;
    sub_mut.auto_node_name = aname;
    sub_mut.auto_latency_ms = alat;
    sub_mut.auto_checked_at = achk;
    sub_mut.node_count = sub_mut.nodes.len();
    true
}

pub fn normalize_clash_config(c: &mut ClashConfig) {
    if c.listen_port == 0 {
        c.listen_port = DEFAULT_CLASH_LISTEN_PORT;
    }
    c.mode = match c.mode.trim().to_lowercase().as_str() {
        "rule" | "global" | "direct" => c.mode.trim().to_lowercase(),
        _ => "rule".to_string(),
    };
    for r in &mut c.custom_rules {
        if r.position.trim().eq_ignore_ascii_case("append") {
            r.position = "append".to_string();
        } else {
            r.position = "prepend".to_string();
        }
    }
    if c.cn_domains_customized {
        c.cn_domains = normalize_cn_domain_text(&c.cn_domains.join("\n"));
    }
    for n in &mut c.nodes {
        if let Some(ob) = &mut n.outbound {
            sanitize_singbox_outbound(ob);
        }
    }
    for sub in &mut c.subscriptions {
        for n in &mut sub.nodes {
            if let Some(ob) = &mut n.outbound {
                sanitize_singbox_outbound(ob);
            }
        }
    }

    if c.subscriptions.is_empty() {
        c.active_sub_id.clear();
        c.selected_node_id = sanitize_selected_node_id(&c.selected_node_id, &c.nodes);
        let (aid, aname, alat, achk) = sanitize_auto_node_fields(
            &c.auto_node_id,
            &c.auto_node_name,
            c.auto_latency_ms,
            &c.auto_checked_at,
            &c.nodes,
        );
        c.auto_node_id = aid;
        c.auto_node_name = aname;
        c.auto_latency_ms = alat;
        c.auto_checked_at = achk;
        return;
    }

    let active_idx = c
        .subscriptions
        .iter()
        .position(|s| s.id == c.active_sub_id)
        .unwrap_or(0);
    c.active_sub_id = c.subscriptions[active_idx].id.clone();

    let c_matches_active =
        !c.nodes.is_empty() && c.nodes.iter().all(|n| n.sub_id == c.active_sub_id);
    if c_matches_active {
        c.selected_node_id = sanitize_selected_node_id(&c.selected_node_id, &c.nodes);
        if c.auto_node_id.is_empty() && !c.subscriptions[active_idx].auto_node_id.is_empty() {
            c.auto_node_id = c.subscriptions[active_idx].auto_node_id.clone();
            c.auto_node_name = c.subscriptions[active_idx].auto_node_name.clone();
            c.auto_latency_ms = c.subscriptions[active_idx].auto_latency_ms;
            c.auto_checked_at = c.subscriptions[active_idx].auto_checked_at.clone();
        }
        let (aid, aname, alat, achk) = sanitize_auto_node_fields(
            &c.auto_node_id,
            &c.auto_node_name,
            c.auto_latency_ms,
            &c.auto_checked_at,
            &c.nodes,
        );
        c.auto_node_id = aid.clone();
        c.auto_node_name = aname.clone();
        c.auto_latency_ms = alat;
        c.auto_checked_at = achk.clone();
        let sub = &mut c.subscriptions[active_idx];
        sub.nodes = c.nodes.clone();
        sub.node_count = c.nodes.len();
        sub.selected_node_id = c.selected_node_id.clone();
        sub.auto_node_id = aid;
        sub.auto_node_name = aname;
        sub.auto_latency_ms = alat;
        sub.auto_checked_at = achk;
        if !c.rule_chunks.is_empty() {
            sub.rule_chunks = c.rule_chunks.clone();
        } else if !sub.rule_chunks.is_empty() {
            c.rule_chunks = sub.rule_chunks.clone();
        }
    } else {
        let sub_clone = c.subscriptions[active_idx].clone();
        c.nodes = sub_clone.nodes.clone();
        c.rule_chunks = sub_clone.rule_chunks.clone();
        let raw_sel = if sub_clone.selected_node_id.is_empty() {
            &c.selected_node_id
        } else {
            &sub_clone.selected_node_id
        };
        c.selected_node_id = sanitize_selected_node_id(raw_sel, &c.nodes);
        let (aid, aname, alat, achk) = sanitize_auto_node_fields(
            &sub_clone.auto_node_id,
            &sub_clone.auto_node_name,
            sub_clone.auto_latency_ms,
            &sub_clone.auto_checked_at,
            &c.nodes,
        );
        c.auto_node_id = aid.clone();
        c.auto_node_name = aname.clone();
        c.auto_latency_ms = alat;
        c.auto_checked_at = achk.clone();
        let sub = &mut c.subscriptions[active_idx];
        sub.selected_node_id = c.selected_node_id.clone();
        sub.auto_node_id = aid;
        sub.auto_node_name = aname;
        sub.auto_latency_ms = alat;
        sub.auto_checked_at = achk;
    }
}

pub fn normalize_openvpn_config(ovpn: &mut OpenVPNConfig) {
    for p in &mut ovpn.profiles {
        if p.port == 0 {
            p.port = 1194;
        }
        if p.proto.trim().is_empty() {
            p.proto = "udp".to_string();
        }
        if p.route_policy != "full" {
            p.route_policy = "split".to_string();
        }
    }
    if ovpn.profiles.is_empty() {
        ovpn.active_profile_id.clear();
        ovpn.enabled = false;
    } else if !ovpn
        .profiles
        .iter()
        .any(|p| p.id == ovpn.active_profile_id)
    {
        ovpn.active_profile_id = ovpn.profiles[0].id.clone();
    }
}

pub fn parse_quick_proxy(raw: &str, default_proto: &str) -> Result<ResidentialProxy> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("代理地址不能为空");
    }
    let def_proto = if default_proto.trim().is_empty() {
        "socks5"
    } else {
        default_proto.trim()
    };

    if s.contains("://") {
        let u = url::Url::parse(s).map_err(|e| anyhow::anyhow!("解析代理 URL 失败: {e}"))?;
        let proto = match u.scheme().to_lowercase().as_str() {
            "socks5" | "socks5h" | "socks" => "socks5",
            "http" => "http",
            "https" => "https",
            other => bail!("不支持的住宅代理协议: {other}，支持 socks5 / http / https"),
        };
        let host = u.host_str().unwrap_or("").trim().to_string();
        let port = u.port().unwrap_or(0);
        if host.is_empty() || port == 0 {
            bail!("代理 URL 缺少有效的主机或端口");
        }
        let username = urlencoding_decode(u.username());
        let password = u.password().map(urlencoding_decode).unwrap_or_default();
        return Ok(ResidentialProxy {
            name: format!("{host}:{port}"),
            protocol: proto.to_string(),
            server: host,
            port,
            username,
            password,
            ..ResidentialProxy::default()
        });
    }

    if let Some((cred, host_port)) = s.rsplit_once('@') {
        if let Some((host, port_str)) = host_port.rsplit_once(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                if port > 0 && !host.is_empty() {
                    let (user, pass) = cred
                        .split_once(':')
                        .map(|(u, p)| (u.to_string(), p.to_string()))
                        .unwrap_or_else(|| (cred.to_string(), String::new()));
                    return Ok(ResidentialProxy {
                        name: format!("{host}:{port}"),
                        protocol: def_proto.to_lowercase(),
                        server: host.trim_matches(['[', ']']).to_string(),
                        port,
                        username: user,
                        password: pass,
                        ..ResidentialProxy::default()
                    });
                }
            }
        }
    }

    let parts: Vec<&str> = s.splitn(4, ':').collect();
    if parts.len() == 2 {
        let port: u16 = parts[1]
            .parse()
            .map_err(|_| anyhow::anyhow!("无效的 host:port 格式"))?;
        if port == 0 || parts[0].is_empty() {
            bail!("无效的 host:port 格式");
        }
        return Ok(ResidentialProxy {
            name: format!("{}:{port}", parts[0]),
            protocol: def_proto.to_lowercase(),
            server: parts[0].to_string(),
            port,
            ..ResidentialProxy::default()
        });
    }
    if parts.len() == 4 {
        let port: u16 = parts[1]
            .parse()
            .map_err(|_| anyhow::anyhow!("无效的 host:port:user:pass 格式"))?;
        if port == 0 || parts[0].is_empty() {
            bail!("无效的 host:port:user:pass 格式");
        }
        return Ok(ResidentialProxy {
            name: format!("{}:{port}", parts[0]),
            protocol: def_proto.to_lowercase(),
            server: parts[0].to_string(),
            port,
            username: parts[2].to_string(),
            password: parts[3].to_string(),
            ..ResidentialProxy::default()
        });
    }

    bail!("无法识别格式，请使用 host:port:user:pass 或 socks5://user:pass@host:port")
}

pub fn urlencoding_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(hex_str, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn scrub_config_passwords(mut cfg: AppConfig) -> AppConfig {
    for p in &mut cfg.proxies {
        normalize_proxy_transit(p);
        if !p.password.is_empty() {
            p.password = "••••••••".to_string();
        }
    }
    normalize_app_transit(&mut cfg);
    normalize_global_residential(&mut cfg);
    normalize_openvpn_config(&mut cfg.openvpn);
    for p in &mut cfg.openvpn.profiles {
        if !p.password.is_empty() {
            p.password = "••••••••".to_string();
        }
        if !p.key_passphrase.is_empty() {
            p.key_passphrase = "••••••••".to_string();
        }
    }
    cfg.bypass_entries = effective_bypass_entries(&cfg);
    for n in &mut cfg.clash.nodes {
        n.outbound = None;
        n.uri.clear();
    }
    for sub in &mut cfg.clash.subscriptions {
        sub.nodes.clear();
        sub.rule_chunks.clear();
    }
    cfg.clash.rule_chunks.clear();
    if !cfg.update.github_token.is_empty() {
        cfg.update.github_token = "••••••••".to_string();
    }
    cfg
}

pub fn build_clash_node_outbound(
    node: &ClashNode,
    tag: &str,
    phys_nic: &str,
) -> Result<HashMap<String, Value>> {
    let mut ob = if let Some(existing) = &node.outbound {
        existing.clone()
    } else if !node.uri.trim().is_empty() {
        build_transit_outbound(&node.uri, tag, phys_nic)?
            .ok_or_else(|| anyhow::anyhow!("节点 {} 出站为空", node.name))?
    } else {
        bail!("节点 {} 缺少出站配置", node.name);
    };
    sanitize_singbox_outbound(&mut ob);
    ob.insert("tag".to_string(), Value::String(tag.to_string()));
    if !phys_nic.trim().is_empty() {
        ob.insert(
            "bind_interface".to_string(),
            Value::String(phys_nic.trim().to_string()),
        );
    }
    Ok(ob)
}

pub struct Store {
    dir: PathBuf,
    cfg_path: PathBuf,
    token: String,
    cfg: RwLock<AppConfig>,
}

impl Store {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)
            .with_context(|| format!("create config dir {}", dir.display()))?;
        let cfg_path = dir.join("config.json");
        let token_path = dir.join("api.token");

        let token = if let Ok(raw) = fs::read_to_string(&token_path) {
            let t = raw.trim().to_string();
            if t.len() >= 32 {
                t
            } else {
                generate_and_save_token(&token_path)?
            }
        } else {
            generate_and_save_token(&token_path)?
        };

        let mut cfg = if cfg_path.exists() {
            let raw = fs::read_to_string(&cfg_path)
                .with_context(|| format!("read {}", cfg_path.display()))?;
            serde_json::from_str::<AppConfig>(&raw).unwrap_or_default()
        } else {
            AppConfig::default()
        };

        normalize_full_config(&mut cfg);
        let store = Self {
            dir,
            cfg_path,
            token,
            cfg: RwLock::new(cfg),
        };
        store.save()?;
        Ok(store)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn snapshot(&self) -> AppConfig {
        self.cfg.read().clone()
    }

    pub fn update<F>(&self, f: F) -> Result<AppConfig>
    where
        F: FnOnce(&mut AppConfig) -> Result<()>,
    {
        let mut guard = self.cfg.write();
        f(&mut guard)?;
        normalize_full_config(&mut guard);
        let cloned = guard.clone();
        drop(guard);
        self.save_snapshot(&cloned)?;
        Ok(cloned)
    }

    pub fn update_memory<F>(&self, f: F)
    where
        F: FnOnce(&mut AppConfig),
    {
        let mut guard = self.cfg.write();
        f(&mut guard);
    }

    pub fn save_openvpn_payload(&self, profile_id: &str, sanitized_ovpn: &str) -> Result<()> {
        let ovpn_dir = self.dir.join("openvpn");
        fs::create_dir_all(&ovpn_dir)?;
        let p = ovpn_dir.join(format!("{profile_id}.ovpn"));
        write_private_file(&p, sanitized_ovpn.as_bytes())
    }

    pub fn delete_openvpn_payload(&self, profile_id: &str) {
        let p = self.dir.join("openvpn").join(format!("{profile_id}.ovpn"));
        let _ = fs::remove_file(p);
    }

    pub fn save(&self) -> Result<()> {
        let snap = self.snapshot();
        self.save_snapshot(&snap)
    }

    fn save_snapshot(&self, snap: &AppConfig) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(snap)?;
        let tmp = self.cfg_path.with_extension("json.tmp");
        write_private_file(&tmp, &bytes)?;
        fs::rename(&tmp, &self.cfg_path)?;
        Ok(())
    }
}

fn generate_and_save_token(path: &Path) -> Result<String> {
    let mut buf = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut buf);
    let tok = hex::encode(buf);
    write_private_file(path, format!("{tok}\n").as_bytes())?;
    Ok(tok)
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn normalize_full_config(cfg: &mut AppConfig) {
    if cfg.listen_addr.trim().is_empty() {
        cfg.listen_addr = DEFAULT_LISTEN_ADDR.to_string();
    }
    if cfg.dispatcher_port == 0 {
        cfg.dispatcher_port = DEFAULT_DISPATCHER_PORT;
    }
    if cfg.next_local_port < DEFAULT_NEXT_LOCAL_PORT {
        cfg.next_local_port = DEFAULT_NEXT_LOCAL_PORT;
    }
    cfg.engine_core = "traffic-box".to_string();
    cfg.direct_dns_mode = effective_direct_dns_mode(cfg).to_string();
    normalize_clash_config(&mut cfg.clash);
    normalize_app_transit(cfg);

    let mut used: HashSet<u16> = [
        cfg.dispatcher_port,
        cfg.dispatcher_port.saturating_add(1),
        cfg.clash.listen_port,
        cfg.clash.listen_port.saturating_add(1),
        DEFAULT_CONTROL_PORT,
    ]
    .into_iter()
    .collect();

    for p in &mut cfg.proxies {
        normalize_proxy_transit(p);
        if p.local_port >= DEFAULT_NEXT_LOCAL_PORT && !used.contains(&p.local_port) {
            used.insert(p.local_port);
            continue;
        }
        while used.contains(&cfg.next_local_port) {
            cfg.next_local_port = cfg.next_local_port.saturating_add(1);
        }
        p.local_port = cfg.next_local_port;
        used.insert(p.local_port);
        cfg.next_local_port = cfg.next_local_port.saturating_add(1);
    }

    normalize_global_residential(cfg);
    normalize_openvpn_config(&mut cfg.openvpn);
    if !cfg.update.repo.is_empty() && !cfg.update.repo.eq_ignore_ascii_case(DEFAULT_UPDATE_REPO) {
        cfg.update.repo.clear();
    }
}

pub fn is_builtin_cn_ipv4(ip: Ipv4Addr, geoip_srs: Option<&tb_srs::CompiledRuleSet>) -> bool {
    if let Some(rs) = geoip_srs {
        return rs.matches_ip(IpAddr::V4(ip));
    }
    false
}
