use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{bail, Result};
use axum::body::Body;
use axum::extract::{Query, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router as AxumRouter};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tb_api::TRAFFIC_BOX_VERSION;
use tb_outbound::ConnectionSnapshot;
use tokio::net::TcpListener;
use tower_http::cors::CorsLayer;

use crate::clash_parser::{
    build_merged_clash_rule_items, build_transit_outbound, count_clash_sub_rules,
    normalize_clash_custom_rule, normalize_clash_rule_position, parse_clash_custom_rules_text,
    parse_clash_subscription_full, parse_subscription_userinfo,
};
use crate::cn_domains::{domain_to_ascii, normalize_cn_domain_text};
use crate::generator::{clash_node_tag, resolve_active_clash_node, resolve_direct_dns_server};
use crate::model::{
    activate_clash_subscription, effective_bypass_entries, effective_cn_domains,
    effective_direct_dns_mode, effective_domain_rules, effective_global_transit,
    effective_residential_mode, effective_series_fail_mode, effective_transit_mode,
    format_byte_size, has_active_routing, is_clash_info_banner_node,
    is_global_residential_active, match_domain, new_id, normalize_app_transit,
    normalize_clash_config, normalize_domain_list, normalize_global_residential,
    normalize_openvpn_config, now_hhmmss, now_mmdd_hhmm, now_unix_secs, now_ymd_hm,
    parse_bypass_entries, parse_direct_dns_mode, parse_quick_proxy, parse_residential_mode,
    resolve_global_residential_selection, scrub_config_passwords, sync_active_clash_profile,
    validate_series_conflict, AppConfig, ClashNode, ClashSubscription, HealthWarning,
    OpenVPNProfile, OpenVPNRuntimeStatus, RecentEvent, ResidentialProxy, Series, SeriesApp, Store,
    APP_VERSION, CLASH_AUTO_NODE_ID, DEFAULT_BYPASS_ENTRIES, DEFAULT_UPDATE_REPO,
    RESIDENTIAL_MODE_GLOBAL, TRANSIT_MODE_AUTO, TRANSIT_MODE_CLASH, TRANSIT_MODE_CUSTOM,
    TRANSIT_MODE_DIRECT,
};
use crate::netenv::detect_environment;
use crate::ovpn_parser::{
    normalize_openvpn_extra_cidrs, normalize_openvpn_extra_domains, parse_and_sanitize_ovpn,
};
use crate::prober::{
    audit_residential_purity, check_github_releases, extract_carriers_from_clash_nodes,
    fetch_subscription_url, probe_residential_proxy, test_clash_nodes_stream, ReleaseVersionInfo,
};
use crate::simulate::simulate_route;
use crate::tunnel_bridge::TunnelController;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SpeedPoint {
    pub time: String,
    pub up_bps: u64,
    pub down_bps: u64,
    pub res_up_bps: u64,
    pub res_down_bps: u64,
    pub proxy_up_bps: u64,
    pub proxy_down_bps: u64,
    pub direct_up_bps: u64,
    pub direct_down_bps: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SeriesUsageView {
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub up_bps: u64,
    pub down_bps: u64,
    pub active_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ActiveConnectionItem {
    pub id: String,
    pub category: String,
    pub match_type: String,
    pub network: String,
    pub inbound: String,
    pub source_app: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_icon: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub process_path: String,
    pub source_addr: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dest_ip: String,
    pub dest_port: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub series_id: String,
    pub series_name: String,
    pub rule_raw: String,
    pub exit_name: String,
    pub route_chain: Vec<String>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub up_bps: u64,
    pub down_bps: u64,
    pub start_at: String,
    pub duration_sec: u64,
}

struct MonitorTracker {
    last_sample_at: Option<Instant>,
    prev_conn_bytes: HashMap<String, (u64, u64)>,
    seen_conn_ids: HashSet<String>,
    history: VecDeque<SpeedPoint>,
    recent_residential: VecDeque<RecentEvent>,
    recent_general: VecDeque<RecentEvent>,
    res_up_total: u64,
    res_down_total: u64,
    proxy_up_total: u64,
    proxy_down_total: u64,
    direct_up_total: u64,
    direct_down_total: u64,
    pinned_hits: u64,
    proxy_hits: u64,
    direct_hits: u64,
    rule_hits: HashMap<String, u64>,
    event_seq: AtomicU64,
}

impl Default for MonitorTracker {
    fn default() -> Self {
        Self {
            last_sample_at: None,
            prev_conn_bytes: HashMap::new(),
            seen_conn_ids: HashSet::new(),
            history: VecDeque::with_capacity(64),
            recent_residential: VecDeque::with_capacity(80),
            recent_general: VecDeque::with_capacity(120),
            res_up_total: 0,
            res_down_total: 0,
            proxy_up_total: 0,
            proxy_down_total: 0,
            direct_up_total: 0,
            direct_down_total: 0,
            pinned_hits: 0,
            proxy_hits: 0,
            direct_hits: 0,
            rule_hits: HashMap::new(),
            event_seq: AtomicU64::new(1),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
struct UpdateStateCache {
    latest_version: String,
    has_update: bool,
    behind_count: usize,
    releases: Vec<ReleaseVersionInfo>,
    release_notes: String,
    published_at: String,
    release_url: String,
    phase: String,
    last_checked_at: String,
    last_checked_unix: u64,
    error: String,
}

#[derive(Clone)]
pub struct AppServerState {
    pub store: Arc<Store>,
    pub tunnel: Arc<dyn TunnelController>,
    pub ui_dir: Option<PathBuf>,
    monitor: Arc<Mutex<MonitorTracker>>,
    update_cache: Arc<RwLock<UpdateStateCache>>,
    last_error: Arc<RwLock<String>>,
}

impl AppServerState {
    pub fn new(
        store: Arc<Store>,
        tunnel: Arc<dyn TunnelController>,
        ui_dir: Option<PathBuf>,
    ) -> Self {
        Self {
            store,
            tunnel,
            ui_dir,
            monitor: Arc::new(Mutex::new(MonitorTracker::default())),
            update_cache: Arc::new(RwLock::new(UpdateStateCache {
                phase: "idle".to_string(),
                ..UpdateStateCache::default()
            })),
            last_error: Arc::new(RwLock::new(String::new())),
        }
    }

    pub fn set_last_error(&self, msg: impl Into<String>) {
        *self.last_error.write() = msg.into();
    }

    pub fn clear_last_error(&self) {
        self.last_error.write().clear();
    }

    pub fn reconcile(&self) -> Result<()> {
        let cfg = self.store.snapshot();
        match self.tunnel.reconcile(&cfg) {
            Ok(()) => {
                self.clear_last_error();
                Ok(())
            }
            Err(e) => {
                self.set_last_error(e.to_string());
                Err(e)
            }
        }
    }
}

pub async fn start_control_server(
    state: AppServerState,
    bind_addr: &str,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let app = build_control_router(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((local_addr, handle))
}

pub fn build_control_router(state: AppServerState) -> AxumRouter {
    let authed = AxumRouter::new()
        .route("/api/tray-state", get(handle_tray_state))
        .route("/api/status", get(handle_status))
        .route("/api/monitor", get(handle_monitor))
        .route(
            "/api/monitor/connections",
            delete(handle_monitor_close_conn),
        )
        .route("/api/stats/clear", post(handle_clear_stats))
        .route("/api/toggle", post(handle_toggle))
        .route(
            "/api/proxies",
            post(handle_proxies_save).delete(handle_proxies_delete),
        )
        .route("/api/proxies/test", post(handle_test_proxy))
        .route("/api/proxies/audit", post(handle_audit_proxy))
        .route("/api/proxies/transit", post(handle_proxies_transit))
        .route("/api/proxies/auto-transit", post(handle_auto_transit))
        .route(
            "/api/proxies/optimize-transit",
            post(handle_optimize_transit),
        )
        .route(
            "/api/openvpn",
            get(handle_openvpn_get)
                .post(handle_openvpn_post)
                .delete(handle_openvpn_delete),
        )
        .route("/api/simulate", post(handle_simulate))
        .route(
            "/api/rules",
            post(handle_rules_post).delete(handle_rules_delete),
        )
        .route(
            "/api/series",
            post(handle_series_post).delete(handle_series_delete),
        )
        .route("/api/apps", get(handle_apps))
        .route("/api/apps/pick", post(handle_pick_app))
        .route("/api/privilege", post(handle_privilege))
        .route("/api/clash-carriers", get(handle_clash_carriers))
        .route("/api/clean-shell-proxy", post(handle_clean_shell_proxy))
        .route("/api/clash/toggle", post(handle_clash_toggle))
        .route(
            "/api/clash/rules",
            get(handle_clash_rules_get)
                .post(handle_clash_rules_post)
                .delete(handle_clash_rules_delete),
        )
        .route(
            "/api/clash/subscriptions",
            post(handle_clash_sub_post).delete(handle_clash_sub_delete),
        )
        .route(
            "/api/clash/subscriptions/refresh",
            post(handle_clash_sub_refresh),
        )
        .route("/api/clash/test", post(handle_clash_test))
        .route("/api/clash/optimize", post(handle_clash_optimize))
        .route(
            "/api/settings",
            get(handle_settings_get).post(handle_settings_post),
        )
        .route(
            "/api/system/cache",
            get(handle_system_cache_get).post(handle_system_cache_post),
        )
        .route("/api/system/open-config-dir", post(handle_open_config_dir))
        .route("/api/update", get(handle_update_status))
        .route("/api/update/check", post(handle_update_check))
        .route("/api/daemon/reload", post(handle_daemon_reload))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    AxumRouter::new()
        .route("/api/ping", get(handle_ping))
        .route("/api/appicon", get(handle_appicon))
        .merge(authed)
        .fallback(get(handle_ui))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

async fn auth_middleware(
    State(st): State<AppServerState>,
    headers: HeaderMap,
    req: Request,
    next: Next,
) -> Response {
    let tok = headers
        .get("X-XyHomeIP-Token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim())
        .unwrap_or("");
    if tok.is_empty() || tok != st.store.token() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"ok": false, "error": "unauthorized"})),
        )
            .into_response();
    }
    next.run(req).await
}

fn json_err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(json!({"ok": false, "error": msg.into()}))).into_response()
}

async fn handle_ping(State(st): State<AppServerState>) -> Json<Value> {
    let snap = st.tunnel.snapshot();
    Json(json!({
        "ok": true,
        "app": "xyhomeip",
        "platform": "ios",
        "privileged": snap.vpn_permission_ready,
        "pid": std::process::id(),
        "version": APP_VERSION
    }))
}

async fn handle_appicon() -> Response {
    Response::builder()
        .status(StatusCode::NO_CONTENT)
        .body(Body::empty())
        .unwrap()
}

async fn handle_tray_state(State(st): State<AppServerState>) -> Json<Value> {
    let cfg = st.store.snapshot();
    let rt = st.tunnel.snapshot();
    Json(json!({
        "enabled": cfg.enabled,
        "tun_enabled": cfg.tun_enabled,
        "tun_active": rt.tun_active,
        "engine_core": "traffic-box",
        "engine_version": TRAFFIC_BOX_VERSION,
        "engine_memory_bytes": rt.memory_bytes,
        "traffic_box_available": true,
        "sing_box_available": false,
        "dispatcher_port": cfg.dispatcher_port
    }))
}

fn build_openvpn_status(cfg: &AppConfig) -> OpenVPNRuntimeStatus {
    let active_prof = cfg
        .openvpn
        .profiles
        .iter()
        .find(|p| p.id == cfg.openvpn.active_profile_id)
        .or_else(|| cfg.openvpn.profiles.first());

    if let Some(p) = active_prof {
        let mut routes = p.static_routes.clone();
        for c in &p.extra_cidrs {
            if !routes.contains(c) {
                routes.push(c.clone());
            }
        }
        let mut doms = p.static_dns_domains.clone();
        for d in &p.extra_domains {
            if !doms.contains(d) {
                doms.push(d.clone());
            }
        }
        OpenVPNRuntimeStatus {
            available: false,
            version: String::new(),
            enabled: cfg.openvpn.enabled,
            state: if cfg.openvpn.enabled {
                "connected".to_string()
            } else {
                "disconnected".to_string()
            },
            active_profile_id: p.id.clone(),
            active_profile_name: p.name.clone(),
            interface: "split-exclude".to_string(),
            server_addr: format!("{}:{}", p.server, p.port),
            up_bytes: 0,
            down_bytes: 0,
            effective_routes: routes,
            dns_domains: doms,
            last_error: String::new(),
        }
    } else {
        OpenVPNRuntimeStatus {
            available: false,
            enabled: false,
            state: "disconnected".to_string(),
            ..OpenVPNRuntimeStatus::default()
        }
    }
}

fn build_health_warnings(
    cfg: &AppConfig,
    rt: &crate::tunnel_bridge::TunnelRuntimeSnapshot,
    last_err: &str,
) -> Vec<HealthWarning> {
    let mut warnings = Vec::new();
    let clash_active = cfg.clash.enabled && !cfg.clash.nodes.is_empty();
    let has_active_res = cfg.enabled && has_active_routing(cfg);

    if (clash_active || has_active_res) && !rt.vpn_permission_ready {
        warnings.push(HealthWarning {
            id: "ios-vpn-permission".to_string(),
            level: "warning".to_string(),
            scope: "tun".to_string(),
            proxy_id: String::new(),
            message: "尚未完成 iOS 全局 VPN 隧道配置授权，请点击开启隧道授权".to_string(),
            action: "authorize".to_string(),
        });
    } else if (clash_active || has_active_res) && !cfg.tun_enabled {
        warnings.push(HealthWarning {
            id: "ios-tun-disabled".to_string(),
            level: "warning".to_string(),
            scope: "tun".to_string(),
            proxy_id: String::new(),
            message: "全局 VPN 隧道开关未开启，其他 App 流量当前不会经过分流".to_string(),
            action: "retry_tun".to_string(),
        });
    } else if (clash_active || has_active_res) && !rt.running && !last_err.trim().is_empty() {
        warnings.push(HealthWarning {
            id: "engine-stopped".to_string(),
            level: "error".to_string(),
            scope: "engine".to_string(),
            proxy_id: String::new(),
            message: last_err.trim().to_string(),
            action: "reload".to_string(),
        });
    }

    if cfg.enabled {
        let mut active_ids = HashSet::new();
        if effective_residential_mode(cfg) == RESIDENTIAL_MODE_GLOBAL {
            let (pri, _, _, ok) = resolve_global_residential_selection(cfg);
            if ok {
                active_ids.insert(pri);
            } else {
                warnings.push(HealthWarning {
                    id: "res-global-no-proxy".to_string(),
                    level: "warning".to_string(),
                    scope: "residential".to_string(),
                    proxy_id: String::new(),
                    message: "全局家宽模式尚未配置家宽节点，请先添加至少一个家宽节点".to_string(),
                    action: String::new(),
                });
            }
        } else {
            for ser in &cfg.series {
                if ser.enabled && !ser.proxy_id.is_empty() && !ser.domains.is_empty() {
                    active_ids.insert(ser.proxy_id.clone());
                }
            }
        }

        for p in &cfg.proxies {
            if !active_ids.contains(&p.id) || p.last_error.trim().is_empty() {
                continue;
            }
            let eff_mode = effective_transit_mode(p);
            let (action, msg) = if eff_mode == TRANSIT_MODE_CLASH && !cfg.clash.nodes.is_empty() {
                (
                    "switch_auto_transit",
                    format!(
                        "家宽节点 {} 无法连通：{}，当前跟随的常规代理节点可能拦截了 {} 端口",
                        p.name, p.last_error, p.port
                    ),
                )
            } else if eff_mode == TRANSIT_MODE_AUTO && !cfg.clash.nodes.is_empty() {
                (
                    "optimize_transit",
                    format!("家宽节点 {} 无法连通：{}", p.name, p.last_error),
                )
            } else {
                (
                    "test_proxy",
                    format!("家宽节点 {} 无法连通：{}", p.name, p.last_error),
                )
            };
            warnings.push(HealthWarning {
                id: format!("res-proxy-{}", p.id),
                level: "error".to_string(),
                scope: "residential".to_string(),
                proxy_id: p.id.clone(),
                message: msg,
                action: action.to_string(),
            });
        }
    }

    warnings
}

async fn handle_status(State(st): State<AppServerState>) -> Json<Value> {
    let mut cfg = st.store.snapshot();
    normalize_clash_config(&mut cfg.clash);
    normalize_openvpn_config(&mut cfg.openvpn);

    let env = detect_environment(&cfg);
    let (_, eff_direct_dns) = resolve_direct_dns_server(&cfg, &env);
    let rt = st.tunnel.snapshot();
    let _ = sample_monitor(&st, &cfg, &env, &rt.connections);

    let active_clash_name = resolve_active_clash_node(&cfg)
        .map(|n| n.name.clone())
        .unwrap_or_default();
    let clash_used_bytes = rt.upload_total.saturating_add(rt.download_total);
    let clash_used_text = if clash_used_bytes > 0 {
        format_byte_size(clash_used_bytes)
    } else {
        String::new()
    };
    let sub_rule_count = count_clash_sub_rules(&cfg.clash.rule_chunks);
    let total_rule_count = build_merged_clash_rule_items(&cfg.clash).len();
    let last_err = {
        let e = st.last_error.read().clone();
        if e.is_empty() {
            rt.last_error.clone()
        } else {
            e
        }
    };
    let mem_text = if rt.memory_bytes > 0 {
        format_byte_size(rt.memory_bytes)
    } else {
        String::new()
    };
    let warnings = build_health_warnings(&cfg, &rt, &last_err);
    let ovpn_status = build_openvpn_status(&cfg);
    let scrubbed = scrub_config_passwords(cfg);

    let stats_val = {
        let mon = st.monitor.lock();
        json!({
            "pinned_hits": mon.pinned_hits,
            "passthrough_hits": mon.proxy_hits + mon.direct_hits,
            "proxy_hits": mon.proxy_hits,
            "direct_hits": mon.direct_hits,
            "rule_hits": mon.rule_hits,
            "recent_events": mon.recent_residential.iter().cloned().collect::<Vec<_>>(),
            "general_events": mon.recent_general.iter().cloned().collect::<Vec<_>>(),
        })
    };

    Json(json!({
        "version": APP_VERSION,
        "platform": "ios",
        "privileged": rt.vpn_permission_ready,
        "auto_start": false,
        "singbox_running": rt.running,
        "engine_core": "traffic-box",
        "engine_version": TRAFFIC_BOX_VERSION,
        "traffic_box_version": TRAFFIC_BOX_VERSION,
        "sing_box_version": "",
        "engine_memory_bytes": rt.memory_bytes,
        "engine_memory_text": mem_text,
        "traffic_box_available": true,
        "sing_box_available": false,
        "pf_active": false,
        "tun_active": rt.tun_active,
        "system_proxy_managed": false,
        "system_proxy_port": scrubbed.dispatcher_port,
        "local_clash_available": false,
        "clash_active_node": active_clash_name,
        "clash_quarantined_count": 0,
        "clash_local_used_bytes": clash_used_bytes,
        "clash_local_used_text": clash_used_text,
        "clash_sub_rule_count": sub_rule_count,
        "clash_total_rule_count": total_rule_count,
        "effective_direct_dns": eff_direct_dns,
        "openvpn_status": ovpn_status,
        "last_error": last_err,
        "health_warnings": warnings,
        "config": scrubbed,
        "environment": env,
        "stats": stats_val,
    }))
}

fn sample_monitor(
    st: &AppServerState,
    cfg: &AppConfig,
    env: &crate::netenv::EnvironmentSnapshot,
    conns: &[ConnectionSnapshot],
) -> Value {
    let mut mon = st.monitor.lock();
    let now = Instant::now();
    let dt = mon
        .last_sample_at
        .map(|prev| now.duration_since(prev).as_secs_f64().max(0.25))
        .unwrap_or(1.0);
    mon.last_sample_at = Some(now);

    let proxy_by_id: HashMap<&str, &ResidentialProxy> =
        cfg.proxies.iter().map(|p| (p.id.as_str(), p)).collect();
    let node_name_by_tag: HashMap<String, String> = cfg
        .clash
        .nodes
        .iter()
        .map(|n| (clash_node_tag(&n.id), n.name.clone()))
        .collect();
    let active_clash_name = resolve_active_clash_node(cfg)
        .map(|n| n.name.clone())
        .unwrap_or_else(|| "常规代理".to_string());
    let dom_groups = effective_domain_rules(cfg);
    let global_res = is_global_residential_active(cfg);
    let phys_nic = if env.physical_interface.is_empty() {
        "en0"
    } else {
        env.physical_interface.as_str()
    };

    let mut next_prev: HashMap<String, (u64, u64)> = HashMap::with_capacity(conns.len());
    let mut res_up_bps = 0u64;
    let mut res_down_bps = 0u64;
    let mut proxy_up_bps = 0u64;
    let mut proxy_down_bps = 0u64;
    let mut direct_up_bps = 0u64;
    let mut direct_down_bps = 0u64;
    let mut active_res = 0usize;
    let mut active_proxy = 0usize;
    let mut active_direct = 0usize;
    let mut series_usage: HashMap<String, SeriesUsageView> = HashMap::new();
    let mut items: Vec<ActiveConnectionItem> = Vec::with_capacity(conns.len());

    let time_str = now_hhmmss();

    for c in conns {
        if c.metadata.destination_port == "53" {
            continue;
        }
        let (prev_u, prev_d) = mon.prev_conn_bytes.get(&c.id).copied().unwrap_or((0, 0));
        let du = c.upload.saturating_sub(prev_u);
        let dd = c.download.saturating_sub(prev_d);
        next_prev.insert(c.id.clone(), (c.upload, c.download));

        let c_up_bps = (du as f64 / dt) as u64;
        let c_down_bps = (dd as f64 / dt) as u64;

        let leaf = c.chains.first().map(|s| s.as_str()).unwrap_or("direct-nic");
        let host = c.metadata.host.trim().to_string();
        let dip = c.metadata.destination_ip.trim().to_string();
        let dport = c.metadata.destination_port.trim().to_string();
        let target = if !host.is_empty() {
            if !dport.is_empty() && dport != "443" && dport != "80" {
                format!("{host}:{dport}")
            } else {
                host.clone()
            }
        } else if !dip.is_empty() {
            format!("{dip}:{dport}")
        } else {
            dport.clone()
        };

        let (category, match_type, series_id, series_name, exit_name) =
            if let Some(res_id) = leaf.strip_prefix("out-") {
                let p_name = proxy_by_id
                    .get(res_id)
                    .map(|p| p.name.clone())
                    .unwrap_or_else(|| "家宽出口".to_string());
                if global_res {
                    (
                        "residential",
                        "global",
                        "__global__".to_string(),
                        "全局家宽".to_string(),
                        p_name,
                    )
                } else if let Some(grp) = (!host.is_empty())
                    .then(|| match_domain(&host, &dom_groups))
                    .flatten()
                {
                    (
                        "residential",
                        "domain",
                        grp.series_id.clone(),
                        grp.series_name.clone(),
                        p_name,
                    )
                } else {
                    (
                        "residential",
                        "domain",
                        String::new(),
                        "家宽模板".to_string(),
                        p_name,
                    )
                }
            } else if leaf == "direct-nic" {
                (
                    "direct",
                    "direct",
                    String::new(),
                    "物理直连".to_string(),
                    format!("直连 / {phys_nic}"),
                )
            } else {
                let n_name = node_name_by_tag
                    .get(leaf)
                    .cloned()
                    .unwrap_or_else(|| active_clash_name.clone());
                (
                    "proxy",
                    "proxy",
                    String::new(),
                    "常规代理".to_string(),
                    n_name,
                )
            };

        match category {
            "residential" => {
                active_res += 1;
                res_up_bps += c_up_bps;
                res_down_bps += c_down_bps;
                mon.res_up_total += du;
                mon.res_down_total += dd;
                if !series_id.is_empty() {
                    let entry = series_usage.entry(series_id.clone()).or_default();
                    entry.upload_bytes += c.upload;
                    entry.download_bytes += c.download;
                    entry.up_bps += c_up_bps;
                    entry.down_bps += c_down_bps;
                    entry.active_count += 1;
                }
            }
            "proxy" => {
                active_proxy += 1;
                proxy_up_bps += c_up_bps;
                proxy_down_bps += c_down_bps;
                mon.proxy_up_total += du;
                mon.proxy_down_total += dd;
            }
            _ => {
                active_direct += 1;
                direct_up_bps += c_up_bps;
                direct_down_bps += c_down_bps;
                mon.direct_up_total += du;
                mon.direct_down_total += dd;
            }
        }

        if mon.seen_conn_ids.insert(c.id.clone()) && !target.is_empty() {
            let seq = mon.event_seq.fetch_add(1, Ordering::Relaxed);
            let ev = RecentEvent {
                seq,
                category: category.to_string(),
                time: time_str.clone(),
                match_type: match_type.to_string(),
                series_id: series_id.clone(),
                series_name: series_name.clone(),
                source_app: String::new(),
                source_icon: String::new(),
                target: target.clone(),
                proxy_name: exit_name.clone(),
                pid: 0,
            };
            if category == "residential" {
                mon.pinned_hits += 1;
                if !series_id.is_empty() {
                    *mon.rule_hits.entry(series_id.clone()).or_insert(0) += 1;
                }
                if mon.recent_residential.len() >= 80 {
                    mon.recent_residential.pop_back();
                }
                mon.recent_residential.push_front(ev);
            } else {
                if category == "proxy" {
                    mon.proxy_hits += 1;
                } else {
                    mon.direct_hits += 1;
                }
                if mon.recent_general.len() >= 120 {
                    mon.recent_general.pop_back();
                }
                mon.recent_general.push_front(ev);
            }
        }

        let mut route_chain: Vec<String> = c.chains.iter().rev().cloned().collect();
        if route_chain.is_empty() {
            route_chain.push(exit_name.clone());
        }

        items.push(ActiveConnectionItem {
            id: c.id.clone(),
            category: category.to_string(),
            match_type: match_type.to_string(),
            network: c.metadata.network.clone(),
            inbound: c.metadata.conn_type.clone(),
            source_app: "iOS 全局隧道".to_string(),
            source_icon: String::new(),
            process_path: String::new(),
            source_addr: format!("{}:{}", c.metadata.source_ip, c.metadata.source_port),
            host,
            dest_ip: dip,
            dest_port: dport,
            target,
            series_id,
            series_name,
            rule_raw: if c.rule_payload.is_empty() {
                c.rule.clone()
            } else {
                format!("{} {}", c.rule, c.rule_payload)
            },
            exit_name,
            route_chain,
            upload_bytes: c.upload,
            download_bytes: c.download,
            up_bps: c_up_bps,
            down_bps: c_down_bps,
            start_at: c.start.clone(),
            duration_sec: 1,
        });
    }

    mon.prev_conn_bytes = next_prev;
    if mon.seen_conn_ids.len() > 2000 {
        mon.seen_conn_ids.clear();
    }

    let up_bps = res_up_bps + proxy_up_bps + direct_up_bps;
    let down_bps = res_down_bps + proxy_down_bps + direct_down_bps;
    if mon.history.len() >= 60 {
        mon.history.pop_front();
    }
    mon.history.push_back(SpeedPoint {
        time: time_str,
        up_bps,
        down_bps,
        res_up_bps,
        res_down_bps,
        proxy_up_bps,
        proxy_down_bps,
        direct_up_bps,
        direct_down_bps,
    });

    let rt_mem = st.tunnel.snapshot().memory_bytes;
    json!({
        "up_bps": up_bps,
        "down_bps": down_bps,
        "res_up_bps": res_up_bps,
        "res_down_bps": res_down_bps,
        "proxy_up_bps": proxy_up_bps,
        "proxy_down_bps": proxy_down_bps,
        "direct_up_bps": direct_up_bps,
        "direct_down_bps": direct_down_bps,
        "total_up_bytes": mon.res_up_total + mon.proxy_up_total + mon.direct_up_total,
        "total_down_bytes": mon.res_down_total + mon.proxy_down_total + mon.direct_down_total,
        "res_up_bytes": mon.res_up_total,
        "res_down_bytes": mon.res_down_total,
        "proxy_up_bytes": mon.proxy_up_total,
        "proxy_down_bytes": mon.proxy_down_total,
        "direct_up_bytes": mon.direct_up_total,
        "direct_down_bytes": mon.direct_down_total,
        "memory_bytes": rt_mem,
        "active_total": items.len(),
        "active_residential": active_res,
        "active_proxy": active_proxy,
        "active_direct": active_direct,
        "series_usage": series_usage,
        "history": mon.history.iter().cloned().collect::<Vec<_>>(),
        "connections": items,
    })
}

async fn handle_monitor(State(st): State<AppServerState>) -> Json<Value> {
    let cfg = st.store.snapshot();
    let env = detect_environment(&cfg);
    let rt = st.tunnel.snapshot();
    Json(sample_monitor(&st, &cfg, &env, &rt.connections))
}

#[derive(Deserialize, Default)]
struct IdQuery {
    #[serde(default)]
    id: String,
}

async fn handle_monitor_close_conn(
    State(st): State<AppServerState>,
    Query(q): Query<IdQuery>,
) -> Json<Value> {
    let id_opt = (!q.id.trim().is_empty()).then_some(q.id.trim());
    st.tunnel.close_connection(id_opt);
    Json(json!({"ok": true}))
}

async fn handle_clear_stats(State(st): State<AppServerState>) -> Json<Value> {
    let mut mon = st.monitor.lock();
    *mon = MonitorTracker::default();
    Json(json!({"ok": true}))
}

fn apply_global_residential_updates(
    cfg: &mut AppConfig,
    req_mode: Option<&str>,
    req_pri: Option<&str>,
    req_bak: Option<&str>,
    req_fail: Option<&str>,
    enabling_now: bool,
) -> Result<()> {
    if let Some(m) = req_mode {
        let Some(norm) = parse_residential_mode(m) else {
            bail!("无效的家宽分流模式: {m}");
        };
        if norm == RESIDENTIAL_MODE_GLOBAL && cfg.proxies.is_empty() {
            bail!("请先添加至少一个家宽节点后再切换为全局家宽模式");
        }
        cfg.residential_mode = norm.to_string();
    }
    if enabling_now
        && effective_residential_mode(cfg) == RESIDENTIAL_MODE_GLOBAL
        && cfg.proxies.is_empty()
    {
        bail!("请先添加至少一个家宽节点后再开启全局家宽模式");
    }
    let valid: HashSet<String> = cfg.proxies.iter().map(|p| p.id.clone()).collect();
    if let Some(pri) = req_pri {
        let id = pri.trim();
        if !id.is_empty() && !valid.contains(id) {
            bail!("所选主用家宽节点不存在");
        }
        cfg.global_residential_proxy_id = id.to_string();
    }
    if let Some(bak) = req_bak {
        let mut id = bak.trim();
        if id == "__none__" {
            id = "";
        }
        if !id.is_empty() && !valid.contains(id) {
            bail!("所选备用家宽节点不存在");
        }
        cfg.global_backup_proxy_id = id.to_string();
    }
    if let Some(fm) = req_fail {
        cfg.global_fail_mode = effective_series_fail_mode(fm).to_string();
    }
    normalize_global_residential(cfg);
    Ok(())
}

#[derive(Deserialize)]
struct ToggleReq {
    enabled: Option<bool>,
    tun_enabled: Option<bool>,
    residential_mode: Option<String>,
    global_residential_proxy_id: Option<String>,
    global_backup_proxy_id: Option<String>,
    global_fail_mode: Option<String>,
}

async fn handle_toggle(
    State(st): State<AppServerState>,
    Json(req): Json<ToggleReq>,
) -> Response {
    let res = st.store.update(|cfg| {
        if let Some(e) = req.enabled {
            cfg.enabled = e;
        }
        if let Some(t) = req.tun_enabled {
            cfg.tun_enabled = t;
        }
        let enabling_now = req.enabled == Some(true);
        apply_global_residential_updates(
            cfg,
            req.residential_mode.as_deref(),
            req.global_residential_proxy_id.as_deref(),
            req.global_backup_proxy_id.as_deref(),
            req.global_fail_mode.as_deref(),
            enabling_now,
        )
    });
    if let Err(e) = res {
        return json_err(StatusCode::BAD_REQUEST, e.to_string());
    }
    if let Err(e) = st.reconcile() {
        return json_err(StatusCode::BAD_REQUEST, e.to_string());
    }
    handle_status(State(st)).await.into_response()
}

#[derive(Deserialize, Default)]
struct ProxySaveReq {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    quick_input: String,
    #[serde(default)]
    protocol: String,
    #[serde(default)]
    server: String,
    #[serde(default)]
    port: u16,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    transit_mode: String,
    #[serde(default)]
    transit_uri: String,
}

async fn handle_proxies_save(
    State(st): State<AppServerState>,
    Json(req): Json<ProxySaveReq>,
) -> Response {
    let mut item = if !req.quick_input.trim().is_empty() {
        match parse_quick_proxy(&req.quick_input, &req.protocol) {
            Ok(p) => p,
            Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
        }
    } else if !req.server.trim().is_empty() {
        if req.port == 0 {
            return json_err(StatusCode::BAD_REQUEST, "请填写有效的代理服务器地址与端口");
        }
        let proto = if req.protocol.trim().is_empty() {
            "socks5".to_string()
        } else {
            req.protocol.trim().to_lowercase()
        };
        ResidentialProxy {
            protocol: proto,
            server: req.server.trim().to_string(),
            port: req.port,
            username: req.username.trim().to_string(),
            password: req.password.clone(),
            ..ResidentialProxy::default()
        }
    } else if !req.id.trim().is_empty() {
        let snap = st.store.snapshot();
        let Some(existing) = snap.proxies.iter().find(|p| p.id == req.id).cloned() else {
            return json_err(StatusCode::NOT_FOUND, "未找到要更新的住宅代理");
        };
        existing
    } else {
        return json_err(StatusCode::BAD_REQUEST, "请填写有效的代理服务器地址与端口");
    };

    if !req.name.trim().is_empty() {
        item.name = req.name.trim().to_string();
    } else if item.name.is_empty() {
        item.name = format!("{}:{}", item.server, item.port);
    }

    let raw_mode = req.transit_mode.trim().to_lowercase();
    let raw_uri = req.transit_uri.trim().to_string();
    match raw_mode.as_str() {
        TRANSIT_MODE_AUTO => {
            item.transit_mode = TRANSIT_MODE_AUTO.to_string();
            item.transit_uri.clear();
        }
        TRANSIT_MODE_DIRECT => {
            item.transit_mode = TRANSIT_MODE_DIRECT.to_string();
            item.transit_uri.clear();
        }
        TRANSIT_MODE_CLASH => {
            item.transit_mode = TRANSIT_MODE_CLASH.to_string();
            item.transit_uri.clear();
        }
        TRANSIT_MODE_CUSTOM => {
            if raw_uri.is_empty() {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    "请填写或选择自定义前置节点链接，或切换为跟随常规代理",
                );
            }
            if let Err(e) = build_transit_outbound(&raw_uri, "check", "en0") {
                return json_err(StatusCode::BAD_REQUEST, e.to_string());
            }
            item.transit_mode = TRANSIT_MODE_CUSTOM.to_string();
            item.transit_uri = raw_uri;
        }
        "" => {
            if !raw_uri.is_empty() {
                if let Err(e) = build_transit_outbound(&raw_uri, "check", "en0") {
                    return json_err(StatusCode::BAD_REQUEST, e.to_string());
                }
                item.transit_mode = TRANSIT_MODE_CUSTOM.to_string();
                item.transit_uri = raw_uri;
            } else {
                let (m, u) = effective_global_transit(&st.store.snapshot());
                item.transit_mode = m;
                item.transit_uri = u;
            }
        }
        other => {
            return json_err(StatusCode::BAD_REQUEST, format!("无效的前置模式: {other}"));
        }
    }

    let mut saved_id = String::new();
    let res = st.store.update(|cfg| {
        if !req.id.trim().is_empty() {
            if let Some(prev) = cfg.proxies.iter_mut().find(|p| p.id == req.id) {
                item.id = prev.id.clone();
                item.local_port = prev.local_port;
                if item.password == "••••••••" || item.password.is_empty() {
                    item.password = prev.password.clone();
                }
                if item.server.eq_ignore_ascii_case(&prev.server) && item.port == prev.port {
                    if item.last_exit_ip.is_empty() {
                        item.last_exit_ip = prev.last_exit_ip.clone();
                        item.last_country = prev.last_country.clone();
                        item.last_colo = prev.last_colo.clone();
                        item.last_latency_ms = prev.last_latency_ms;
                        item.last_checked_at = prev.last_checked_at.clone();
                    }
                    if item.last_audited_at.is_empty() {
                        item.last_asn = prev.last_asn.clone();
                        item.last_isp = prev.last_isp.clone();
                        item.last_ip_type = prev.last_ip_type.clone();
                        item.last_purity_grade = prev.last_purity_grade.clone();
                        item.last_dns_country = prev.last_dns_country.clone();
                        item.last_dns_consistent = prev.last_dns_consistent;
                        item.last_purity_summary = prev.last_purity_summary.clone();
                        item.last_audited_at = prev.last_audited_at.clone();
                    }
                }
                saved_id = item.id.clone();
                *prev = item;
                return Ok(());
            }
        }
        item.id = new_id("res");
        saved_id = item.id.clone();
        cfg.proxies.push(item);
        Ok(())
    });

    if let Err(e) = res {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    let _ = st.reconcile();
    Json(json!({"ok": true, "id": saved_id})).into_response()
}

async fn handle_proxies_delete(
    State(st): State<AppServerState>,
    Query(q): Query<IdQuery>,
) -> Response {
    let id = q.id.trim();
    if id.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "缺少 id");
    }
    let _ = st.store.update(|cfg| {
        cfg.proxies.retain(|p| p.id != id);
        cfg.rules.retain(|r| r.proxy_id != id);
        let mut next_series = Vec::with_capacity(cfg.series.len());
        for mut ser in cfg.series.drain(..) {
            if ser.backup_proxy_id == id {
                ser.backup_proxy_id.clear();
            }
            if ser.proxy_id == id {
                if !ser.backup_proxy_id.is_empty() {
                    ser.proxy_id = ser.backup_proxy_id.clone();
                    ser.backup_proxy_id.clear();
                    next_series.push(ser);
                }
                continue;
            }
            next_series.push(ser);
        }
        cfg.series = next_series;
        Ok(())
    });
    let _ = st.reconcile();
    Json(json!({"ok": true})).into_response()
}

#[derive(Deserialize, Default)]
struct IdBodyReq {
    #[serde(default)]
    id: String,
}

async fn handle_test_proxy(
    State(st): State<AppServerState>,
    Json(req): Json<IdBodyReq>,
) -> Response {
    let id = req.id.trim();
    if id.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "缺少代理 ID");
    }
    let cfg = st.store.snapshot();
    let Some(target) = cfg.proxies.iter().find(|p| p.id == id).cloned() else {
        return json_err(StatusCode::NOT_FOUND, "未找到该住宅代理");
    };
    let env = detect_environment(&cfg);
    let res = probe_residential_proxy(&target, &cfg, &env.physical_interface, None).await;
    let now = now_hhmmss();
    let _ = st.store.update(|c| {
        if let Some(p) = c.proxies.iter_mut().find(|p| p.id == id) {
            p.last_checked_at = now;
            p.last_latency_ms = res.latency_ms;
            if res.success {
                p.last_exit_ip = res.exit_ip.clone();
                p.last_country = res.country.clone();
                p.last_colo = res.colo.clone();
                p.last_error.clear();
            } else {
                p.last_error = if res.hint.is_empty() {
                    res.error.clone()
                } else {
                    res.hint.clone()
                };
            }
        }
        Ok(())
    });
    let _ = st.reconcile();
    Json(res).into_response()
}

async fn handle_audit_proxy(
    State(st): State<AppServerState>,
    Json(req): Json<IdBodyReq>,
) -> Response {
    let id = req.id.trim();
    if id.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "缺少代理 ID");
    }
    let cfg = st.store.snapshot();
    let Some(target) = cfg.proxies.iter().find(|p| p.id == id).cloned() else {
        return json_err(StatusCode::NOT_FOUND, "未找到该住宅代理");
    };
    let env = detect_environment(&cfg);
    let audit = audit_residential_purity(&target, &cfg, &env.physical_interface).await;
    let now = now_hhmmss();
    let _ = st.store.update(|c| {
        if let Some(p) = c.proxies.iter_mut().find(|p| p.id == id) {
            p.last_checked_at = now.clone();
            p.last_latency_ms = audit.latency_ms;
            if audit.success {
                p.last_exit_ip = audit.exit_ip.clone();
                if !audit.country.is_empty() {
                    p.last_country = audit.country.clone();
                }
                if !audit.colo.is_empty() {
                    p.last_colo = audit.colo.clone();
                }
                p.last_error.clear();
                p.last_asn = audit.asn.clone();
                p.last_isp = audit.isp.clone();
                p.last_ip_type = audit.ip_type.clone();
                p.last_purity_grade = audit.purity_grade.clone();
                p.last_dns_country = audit.dns_country.clone();
                p.last_dns_consistent = audit.dns_consistent;
                p.last_purity_summary = audit.summary.clone();
                p.last_audited_at = now;
            } else if !audit.error.is_empty() {
                p.last_error = audit.error.clone();
            }
        }
        Ok(())
    });
    let _ = st.reconcile();
    Json(audit).into_response()
}

#[derive(Deserialize, Default)]
struct BatchTransitReq {
    #[serde(default)]
    transit_mode: String,
    #[serde(default)]
    transit_uri: String,
}

async fn handle_proxies_transit(
    State(st): State<AppServerState>,
    Json(req): Json<BatchTransitReq>,
) -> Response {
    let raw_mode = req.transit_mode.trim().to_lowercase();
    let raw_uri = req.transit_uri.trim().to_string();
    let (next_mode, next_uri) = match raw_mode.as_str() {
        TRANSIT_MODE_AUTO => (TRANSIT_MODE_AUTO.to_string(), String::new()),
        "" | TRANSIT_MODE_CLASH => (TRANSIT_MODE_CLASH.to_string(), String::new()),
        TRANSIT_MODE_DIRECT => (TRANSIT_MODE_DIRECT.to_string(), String::new()),
        TRANSIT_MODE_CUSTOM => {
            if raw_uri.is_empty() {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    "请填写或选择自定义前置节点链接，或切换为跟随常规代理",
                );
            }
            if let Err(e) = build_transit_outbound(&raw_uri, "check", "en0") {
                return json_err(StatusCode::BAD_REQUEST, e.to_string());
            }
            (TRANSIT_MODE_CUSTOM.to_string(), raw_uri)
        }
        other => return json_err(StatusCode::BAD_REQUEST, format!("无效的前置模式: {other}")),
    };

    let _ = st.store.update(|cfg| {
        cfg.residential_transit_mode = next_mode.clone();
        cfg.residential_transit_uri = next_uri.clone();
        for p in &mut cfg.proxies {
            p.transit_mode = next_mode.clone();
            p.transit_uri = next_uri.clone();
        }
        Ok(())
    });
    let _ = st.reconcile();
    Json(json!({
        "ok": true,
        "transit_mode": next_mode,
        "transit_uri": next_uri
    }))
    .into_response()
}

async fn optimize_transit_for_proxies(
    st: &AppServerState,
    only_id: &str,
) -> Result<Vec<Value>> {
    let snap = st.store.snapshot();
    let candidates: Vec<ClashNode> = snap
        .clash
        .nodes
        .iter()
        .filter(|n| !is_clash_info_banner_node(&n.name))
        .take(12)
        .cloned()
        .collect();
    if candidates.is_empty() {
        bail!("请先导入常规代理订阅节点后再执行双跳前置优选");
    }
    let targets: Vec<ResidentialProxy> = snap
        .proxies
        .iter()
        .filter(|p| only_id.is_empty() || p.id == only_id)
        .cloned()
        .collect();
    if targets.is_empty() {
        bail!("没有可优选的家宽节点");
    }
    let env = detect_environment(&snap);
    let mut out_results = Vec::new();

    for proxy in targets {
        let mut best: Option<(ClashNode, crate::prober::ProbeResult)> = None;
        for cand in &candidates {
            let probe =
                probe_residential_proxy(&proxy, &snap, &env.physical_interface, Some(cand)).await;
            if probe.success
                && best
                    .as_ref()
                    .map(|(_, b)| probe.latency_ms < b.latency_ms)
                    .unwrap_or(true)
            {
                best = Some((cand.clone(), probe));
            }
        }
        let now = now_hhmmss();
        if let Some((winner, probe)) = best {
            let _ = st.store.update(|c| {
                if let Some(p) = c.proxies.iter_mut().find(|x| x.id == proxy.id) {
                    p.transit_mode = TRANSIT_MODE_AUTO.to_string();
                    p.auto_transit_node_id = winner.id.clone();
                    p.auto_transit_node_name = winner.name.clone();
                    p.auto_transit_latency_ms = probe.latency_ms;
                    p.auto_transit_checked_at = now.clone();
                    p.last_exit_ip = probe.exit_ip.clone();
                    p.last_country = probe.country.clone();
                    p.last_colo = probe.colo.clone();
                    p.last_latency_ms = probe.latency_ms;
                    p.last_checked_at = now;
                    p.last_error.clear();
                }
                Ok(())
            });
            out_results.push(json!({
                "proxy_id": proxy.id,
                "node_id": winner.id,
                "node_name": winner.name,
                "latency_ms": probe.latency_ms,
                "exit_ip": probe.exit_ip
            }));
        }
    }
    let _ = st.reconcile();
    Ok(out_results)
}

async fn handle_optimize_transit(
    State(st): State<AppServerState>,
    body: Option<Json<IdBodyReq>>,
) -> Response {
    let only_id = body.map(|b| b.0.id).unwrap_or_default();
    match optimize_transit_for_proxies(&st, only_id.trim()).await {
        Ok(results) => Json(json!({"ok": true, "results": results})).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize, Default)]
struct AutoTransitReq {
    #[serde(default)]
    id: String,
    #[serde(default)]
    quick_input: String,
    #[serde(default)]
    protocol: String,
    #[serde(default)]
    global: bool,
}

async fn handle_auto_transit(
    State(st): State<AppServerState>,
    Json(req): Json<AutoTransitReq>,
) -> Response {
    let snap = st.store.snapshot();
    let target = if !req.id.trim().is_empty() {
        let Some(p) = snap.proxies.iter().find(|p| p.id == req.id).cloned() else {
            return json_err(StatusCode::NOT_FOUND, "未找到该住宅代理");
        };
        p
    } else if !req.quick_input.trim().is_empty() {
        match parse_quick_proxy(&req.quick_input, &req.protocol) {
            Ok(p) => p,
            Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
        }
    } else if req.global {
        let Some(p) = snap.proxies.first().cloned() else {
            return json_err(
                StatusCode::BAD_REQUEST,
                "请先添加至少一个家宽节点后再执行自动实测筛选",
            );
        };
        p
    } else {
        return json_err(
            StatusCode::BAD_REQUEST,
            "请先填写住宅代理信息或指定已有卡片",
        );
    };

    let candidates: Vec<ClashNode> = snap
        .clash
        .nodes
        .iter()
        .filter(|n| !n.uri.is_empty() && !is_clash_info_banner_node(&n.name))
        .take(12)
        .cloned()
        .collect();
    if candidates.is_empty() {
        return json_err(
            StatusCode::BAD_REQUEST,
            "请先导入常规代理订阅节点后再执行自动匹配",
        );
    }

    let env = detect_environment(&snap);
    let mut best: Option<(ClashNode, crate::prober::ProbeResult)> = None;
    for cand in &candidates {
        let probe =
            probe_residential_proxy(&target, &snap, &env.physical_interface, Some(cand)).await;
        if probe.success
            && best
                .as_ref()
                .map(|(_, b)| probe.latency_ms < b.latency_ms)
                .unwrap_or(true)
        {
            best = Some((cand.clone(), probe));
        }
    }

    let Some((winner, probe)) = best else {
        return Json(json!({
            "success": false,
            "error": "未找到能连通该家宽端口的前置节点"
        }))
        .into_response();
    };

    let now = now_hhmmss();
    if req.global {
        let _ = st.store.update(|c| {
            c.residential_transit_mode = TRANSIT_MODE_CUSTOM.to_string();
            c.residential_transit_uri = winner.uri.clone();
            for p in &mut c.proxies {
                p.transit_mode = TRANSIT_MODE_CUSTOM.to_string();
                p.transit_uri = winner.uri.clone();
                if p.id == target.id {
                    p.last_exit_ip = probe.exit_ip.clone();
                    p.last_country = probe.country.clone();
                    p.last_colo = probe.colo.clone();
                    p.last_latency_ms = probe.latency_ms;
                    p.last_checked_at = now.clone();
                    p.last_error.clear();
                }
            }
            Ok(())
        });
        let _ = st.reconcile();
    } else if !req.id.is_empty() {
        let _ = st.store.update(|c| {
            if let Some(p) = c.proxies.iter_mut().find(|p| p.id == req.id) {
                p.transit_mode = TRANSIT_MODE_CUSTOM.to_string();
                p.transit_uri = winner.uri.clone();
                p.last_exit_ip = probe.exit_ip.clone();
                p.last_country = probe.country.clone();
                p.last_colo = probe.colo.clone();
                p.last_latency_ms = probe.latency_ms;
                p.last_checked_at = now;
                p.last_error.clear();
            }
            Ok(())
        });
        let _ = st.reconcile();
    }

    Json(json!({
        "success": true,
        "transit_name": winner.name,
        "transit_uri": winner.uri,
        "probe": probe
    }))
    .into_response()
}

async fn handle_openvpn_get(State(st): State<AppServerState>) -> Json<Value> {
    let cfg = st.store.snapshot();
    let ovpn_status = build_openvpn_status(&cfg);
    let scrubbed = scrub_config_passwords(cfg);
    Json(json!({
        "ok": true,
        "openvpn": scrubbed.openvpn,
        "openvpn_status": ovpn_status,
        "discovered": []
    }))
}

#[derive(Deserialize, Default)]
struct OpenVpnPostReq {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    file_name: String,
    #[serde(default)]
    raw_ovpn: String,
    enabled: Option<bool>,
    active_profile_id: Option<String>,
    auto_connect: Option<bool>,
    route_policy: Option<String>,
    extra_domains: Option<Vec<String>>,
    extra_cidrs: Option<Vec<String>>,
    username: Option<String>,
    password: Option<String>,
    key_passphrase: Option<String>,
}

async fn handle_openvpn_post(
    State(st): State<AppServerState>,
    Json(req): Json<OpenVpnPostReq>,
) -> Response {
    let raw_ovpn = req.raw_ovpn.trim();
    let mut saved_profile_id = String::new();

    if !raw_ovpn.is_empty() {
        let parsed = match parse_and_sanitize_ovpn(raw_ovpn) {
            Ok(p) => p,
            Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
        };
        let prof_name = if !req.name.trim().is_empty() {
            req.name.trim().to_string()
        } else if !req.file_name.trim().is_empty() {
            req.file_name
                .trim()
                .trim_end_matches(".ovpn")
                .to_string()
        } else {
            parsed.server.clone()
        };
        let route_pol = match req.route_policy.as_deref() {
            Some("full") => "full".to_string(),
            _ => "split".to_string(),
        };
        let extra_domains = req
            .extra_domains
            .as_ref()
            .map(|v| normalize_openvpn_extra_domains(v))
            .unwrap_or_default();
        let extra_cidrs = req
            .extra_cidrs
            .as_ref()
            .map(|v| normalize_openvpn_extra_cidrs(v))
            .unwrap_or_default();

        let target_id = if !req.id.trim().is_empty() {
            req.id.trim().to_string()
        } else {
            new_id("ovpn")
        };
        let _ = st
            .store
            .save_openvpn_payload(&target_id, &parsed.sanitized_content);
        let now_str = now_ymd_hm();

        let res = st.store.update(|cfg| {
            let mut item = OpenVPNProfile {
                id: target_id.clone(),
                name: prof_name,
                server: parsed.server,
                port: parsed.port,
                proto: parsed.proto,
                needs_user_pass: parsed.needs_user_pass,
                needs_key_pass: parsed.needs_key_pass,
                username: req.username.clone().unwrap_or_default(),
                password: req.password.clone().unwrap_or_default(),
                key_passphrase: req.key_passphrase.clone().unwrap_or_default(),
                route_policy: route_pol,
                extra_domains,
                extra_cidrs,
                static_routes: parsed.static_routes,
                static_dns_domains: parsed.static_dns_domains,
                updated_at: now_str,
            };
            if let Some(existing) = cfg.openvpn.profiles.iter_mut().find(|p| p.id == target_id) {
                if item.password.is_empty() || item.password == "••••••••" {
                    item.password = existing.password.clone();
                }
                if item.key_passphrase.is_empty() || item.key_passphrase == "••••••••" {
                    item.key_passphrase = existing.key_passphrase.clone();
                }
                *existing = item;
            } else {
                cfg.openvpn.profiles.push(item);
            }
            cfg.openvpn.active_profile_id = target_id.clone();
            if let Some(en) = req.enabled {
                cfg.openvpn.enabled = en;
            } else if req.auto_connect == Some(true) {
                cfg.openvpn.enabled = true;
            }
            normalize_openvpn_config(&mut cfg.openvpn);
            Ok(())
        });
        if let Err(e) = res {
            return json_err(StatusCode::BAD_REQUEST, e.to_string());
        }
        saved_profile_id = target_id;
    } else if !req.id.trim().is_empty() {
        let tid = req.id.trim().to_string();
        let now_str = now_ymd_hm();
        let res = st.store.update(|cfg| {
            let Some(p) = cfg.openvpn.profiles.iter_mut().find(|p| p.id == tid) else {
                bail!("未找到指定的专网配置");
            };
            if !req.name.trim().is_empty() {
                p.name = req.name.trim().to_string();
            }
            if let Some(rp) = &req.route_policy {
                p.route_policy = if rp == "full" {
                    "full".to_string()
                } else {
                    "split".to_string()
                };
            }
            if let Some(ed) = &req.extra_domains {
                p.extra_domains = normalize_openvpn_extra_domains(ed);
            }
            if let Some(ec) = &req.extra_cidrs {
                p.extra_cidrs = normalize_openvpn_extra_cidrs(ec);
            }
            if let Some(u) = &req.username {
                p.username = u.trim().to_string();
            }
            if let Some(pw) = &req.password {
                if pw != "••••••••" {
                    p.password = pw.clone();
                }
            }
            if let Some(kp) = &req.key_passphrase {
                if kp != "••••••••" {
                    p.key_passphrase = kp.clone();
                }
            }
            p.updated_at = now_str;
            if let Some(act) = &req.active_profile_id {
                cfg.openvpn.active_profile_id = act.trim().to_string();
            }
            if let Some(en) = req.enabled {
                cfg.openvpn.enabled = en;
            }
            normalize_openvpn_config(&mut cfg.openvpn);
            Ok(())
        });
        if let Err(e) = res {
            return json_err(StatusCode::BAD_REQUEST, e.to_string());
        }
        saved_profile_id = tid;
    } else {
        let res = st.store.update(|cfg| {
            if let Some(act) = &req.active_profile_id {
                let want = act.trim();
                if !want.is_empty() && !cfg.openvpn.profiles.iter().any(|p| p.id == want) {
                    bail!("所选专网配置不存在");
                }
                cfg.openvpn.active_profile_id = want.to_string();
            }
            if let Some(en) = req.enabled {
                if en && cfg.openvpn.profiles.is_empty() {
                    bail!("请先导入 .ovpn 专网配置文件");
                }
                cfg.openvpn.enabled = en;
            }
            normalize_openvpn_config(&mut cfg.openvpn);
            Ok(())
        });
        if let Err(e) = res {
            return json_err(StatusCode::BAD_REQUEST, e.to_string());
        }
    }

    let _ = st.reconcile();
    let updated = st.store.snapshot();
    let ovpn_status = build_openvpn_status(&updated);
    let scrubbed = scrub_config_passwords(updated);
    if saved_profile_id.is_empty() {
        saved_profile_id = scrubbed.openvpn.active_profile_id.clone();
    }
    Json(json!({
        "ok": true,
        "profile_id": saved_profile_id,
        "openvpn": scrubbed.openvpn,
        "openvpn_status": ovpn_status
    }))
    .into_response()
}

async fn handle_openvpn_delete(
    State(st): State<AppServerState>,
    Query(q): Query<IdQuery>,
) -> Response {
    let id = q.id.trim();
    if id.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "缺少专网配置 id");
    }
    st.store.delete_openvpn_payload(id);
    let _ = st.store.update(|cfg| {
        cfg.openvpn.profiles.retain(|p| p.id != id);
        normalize_openvpn_config(&mut cfg.openvpn);
        Ok(())
    });
    let _ = st.reconcile();
    let updated = st.store.snapshot();
    let ovpn_status = build_openvpn_status(&updated);
    let scrubbed = scrub_config_passwords(updated);
    Json(json!({
        "ok": true,
        "openvpn": scrubbed.openvpn,
        "openvpn_status": ovpn_status
    }))
    .into_response()
}

#[derive(Deserialize, Default)]
struct SimulateReq {
    #[serde(default)]
    target: String,
}

async fn handle_simulate(
    State(st): State<AppServerState>,
    Json(req): Json<SimulateReq>,
) -> Response {
    let cfg = st.store.snapshot();
    let env = detect_environment(&cfg);
    match simulate_route(&cfg, &env, &req.target) {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn handle_rules_post() -> Json<Value> {
    Json(json!({"ok": true}))
}

async fn handle_rules_delete(
    State(st): State<AppServerState>,
    Query(q): Query<IdQuery>,
) -> Json<Value> {
    let _ = st.store.update(|cfg| {
        cfg.rules.retain(|r| r.id != q.id);
        Ok(())
    });
    let _ = st.reconcile();
    Json(json!({"ok": true}))
}

#[derive(Deserialize, Default)]
struct SeriesSaveReq {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    proxy_id: String,
    #[serde(default)]
    backup_proxy_id: String,
    #[serde(default)]
    fail_mode: String,
    enabled: Option<bool>,
    #[serde(default)]
    apps: Vec<SeriesApp>,
    #[serde(default)]
    domains: Vec<String>,
}

async fn handle_series_post(
    State(st): State<AppServerState>,
    Json(req): Json<SeriesSaveReq>,
) -> Response {
    let name = req.name.trim().to_string();
    let proxy_id = req.proxy_id.trim().to_string();
    if name.is_empty() || proxy_id.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "请填写模板名称并选择目标住宅 IP");
    }
    let domains = normalize_domain_list(&req.domains);
    if domains.is_empty() && req.apps.is_empty() {
        return json_err(
            StatusCode::BAD_REQUEST,
            "一个模板至少需要包含 1 条有效域名规则",
        );
    }
    let enabled = req.enabled.unwrap_or(true);
    let mut backup_proxy_id = req.backup_proxy_id.trim().to_string();
    if backup_proxy_id == proxy_id || backup_proxy_id == "__none__" {
        backup_proxy_id.clear();
    }
    let fail_mode = effective_series_fail_mode(&req.fail_mode).to_string();
    let mut saved_id = String::new();

    let res = st.store.update(|cfg| {
        let existing_idx = (!req.id.trim().is_empty())
            .then(|| cfg.series.iter().position(|s| s.id == req.id))
            .flatten();
        let cand_id = existing_idx.map(|_| req.id.clone()).unwrap_or_default();
        let candidate = Series {
            id: cand_id,
            name: name.clone(),
            proxy_id: proxy_id.clone(),
            backup_proxy_id: backup_proxy_id.clone(),
            fail_mode: fail_mode.clone(),
            enabled,
            apps: req.apps.clone(),
            domains: domains.clone(),
        };
        let is_simple_disable = existing_idx
            .map(|idx| cfg.series[idx].enabled && !enabled)
            .unwrap_or(false);
        if !is_simple_disable {
            validate_series_conflict(&cfg.series, &candidate)?;
        }
        if let Some(idx) = existing_idx {
            saved_id = req.id.clone();
            let mut updated = candidate;
            updated.id = saved_id.clone();
            cfg.series[idx] = updated;
        } else {
            saved_id = new_id("ser");
            let mut created = candidate;
            created.id = saved_id.clone();
            cfg.series.push(created);
        }
        Ok(())
    });

    if let Err(e) = res {
        return json_err(StatusCode::BAD_REQUEST, e.to_string());
    }
    let _ = st.reconcile();
    Json(json!({"ok": true, "id": saved_id})).into_response()
}

async fn handle_series_delete(
    State(st): State<AppServerState>,
    Query(q): Query<IdQuery>,
) -> Response {
    let id = q.id.trim();
    if id.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "缺少模板 id");
    }
    let _ = st.store.update(|cfg| {
        cfg.series.retain(|s| s.id != id);
        Ok(())
    });
    let _ = st.reconcile();
    Json(json!({"ok": true})).into_response()
}

async fn handle_apps() -> Json<Value> {
    Json(json!({"apps": []}))
}

async fn handle_pick_app() -> Json<Value> {
    Json(json!({"ok": false, "unsupported": true}))
}

async fn handle_privilege(State(st): State<AppServerState>) -> Response {
    match st.tunnel.request_vpn_permission() {
        Ok(ready) => {
            let _ = st.reconcile();
            Json(json!({"ok": true, "privileged": ready})).into_response()
        }
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn handle_clash_carriers(State(st): State<AppServerState>) -> Json<Value> {
    let snap = st.store.snapshot();
    let carriers = extract_carriers_from_clash_nodes(&snap.clash.nodes);
    Json(json!({"carriers": carriers}))
}

async fn handle_clean_shell_proxy() -> Json<Value> {
    Json(json!({"ok": true, "changed": false, "backups": []}))
}

#[derive(Deserialize, Default)]
struct ClashToggleReq {
    enabled: Option<bool>,
    mode: Option<String>,
    active_sub_id: Option<String>,
    selected_node_id: Option<String>,
    set_system_proxy: Option<bool>,
}

async fn handle_clash_toggle(
    State(st): State<AppServerState>,
    Json(req): Json<ClashToggleReq>,
) -> Response {
    let res = st.store.update(|cfg| {
        if let Some(sub_id) = &req.active_sub_id {
            if !activate_clash_subscription(&mut cfg.clash, sub_id.trim()) {
                bail!("未找到指定的订阅配置");
            }
        }
        if let Some(en) = req.enabled {
            cfg.clash.enabled = en;
        }
        if let Some(mode) = &req.mode {
            let m = mode.trim().to_lowercase();
            if !matches!(m.as_str(), "rule" | "global" | "direct") {
                bail!("模式必须为 rule / global / direct");
            }
            cfg.clash.mode = m;
        }
        if let Some(sel) = &req.selected_node_id {
            cfg.clash.selected_node_id = sel.trim().to_string();
            sync_active_clash_profile(&mut cfg.clash);
        }
        if let Some(sp) = req.set_system_proxy {
            cfg.clash.set_system_proxy = sp;
        }
        Ok(())
    });

    if let Err(e) = res {
        return json_err(StatusCode::BAD_REQUEST, e.to_string());
    }
    if let Err(e) = st.reconcile() {
        return json_err(StatusCode::BAD_REQUEST, e.to_string());
    }
    handle_status(State(st)).await.into_response()
}

async fn handle_clash_rules_get(State(st): State<AppServerState>) -> Json<Value> {
    let mut cfg = st.store.snapshot();
    normalize_clash_config(&mut cfg.clash);
    let items = build_merged_clash_rule_items(&cfg.clash);
    let sub_count = count_clash_sub_rules(&cfg.clash.rule_chunks);
    let cn_domains = effective_cn_domains(&cfg.clash);
    Json(json!({
        "ok": true,
        "custom_rules": cfg.clash.custom_rules,
        "cn_domains": cn_domains,
        "cn_domains_customized": cfg.clash.cn_domains_customized,
        "rules": items,
        "sub_rule_count": sub_count,
        "total_count": items.len()
    }))
}

#[derive(Deserialize, Default)]
struct ClashRulesPostReq {
    #[serde(default)]
    id: String,
    #[serde(default, rename = "type")]
    rule_type: String,
    #[serde(default)]
    value: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    position: String,
    note: Option<String>,
    enabled: Option<bool>,
    batch_text: Option<String>,
    #[serde(default)]
    ordered_ids: Vec<String>,
    cn_domains_text: Option<String>,
    #[serde(default)]
    reset_cn_domains: bool,
}

async fn handle_clash_rules_post(
    State(st): State<AppServerState>,
    Json(req): Json<ClashRulesPostReq>,
) -> Response {
    if req.reset_cn_domains || req.cn_domains_text.is_some() {
        let updated = match st.store.update(|cfg| {
            if req.reset_cn_domains {
                cfg.clash.cn_domains_customized = false;
                cfg.clash.cn_domains.clear();
            } else if let Some(txt) = &req.cn_domains_text {
                cfg.clash.cn_domains_customized = true;
                cfg.clash.cn_domains = normalize_cn_domain_text(txt);
            }
            normalize_clash_config(&mut cfg.clash);
            Ok(())
        }) {
            Ok(u) => u,
            Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
        };
        let _ = st.reconcile();
        let items = build_merged_clash_rule_items(&updated.clash);
        let cn_domains = effective_cn_domains(&updated.clash);
        return Json(json!({
            "ok": true,
            "cn_domains": cn_domains,
            "cn_domains_customized": updated.clash.cn_domains_customized,
            "rules": items,
            "total_count": items.len()
        }))
        .into_response();
    }

    if let Some(batch) = &req.batch_text {
        let parsed = match parse_clash_custom_rules_text(batch, "direct") {
            Ok(p) => p,
            Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
        };
        let updated = match st.store.update(|cfg| {
            cfg.clash.custom_rules = parsed;
            normalize_clash_config(&mut cfg.clash);
            Ok(())
        }) {
            Ok(u) => u,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };
        let _ = st.reconcile();
        return Json(json!({"ok": true, "custom_rules": updated.clash.custom_rules}))
            .into_response();
    }

    if !req.ordered_ids.is_empty() {
        let updated = match st.store.update(|cfg| {
            let by_id: HashMap<String, _> = cfg
                .clash
                .custom_rules
                .iter()
                .map(|r| (r.id.clone(), r.clone()))
                .collect();
            let mut seen = HashSet::new();
            let mut next = Vec::with_capacity(cfg.clash.custom_rules.len());
            for id in &req.ordered_ids {
                if let Some(cr) = by_id.get(id) {
                    if seen.insert(id.clone()) {
                        next.push(cr.clone());
                    }
                }
            }
            for cr in &cfg.clash.custom_rules {
                if seen.insert(cr.id.clone()) {
                    next.push(cr.clone());
                }
            }
            cfg.clash.custom_rules = next;
            Ok(())
        }) {
            Ok(u) => u,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };
        let _ = st.reconcile();
        return Json(json!({"ok": true, "custom_rules": updated.clash.custom_rules}))
            .into_response();
    }

    let mut saved_rule = None;
    let res = st.store.update(|cfg| {
        if !req.id.trim().is_empty() {
            let Some(cur) = cfg
                .clash
                .custom_rules
                .iter_mut()
                .find(|r| r.id == req.id.trim())
            else {
                bail!("未找到该自定义规则");
            };
            let next_type = if req.rule_type.trim().is_empty() {
                &cur.rule_type
            } else {
                &req.rule_type
            };
            let next_val = if req.value.trim().is_empty() {
                &cur.value
            } else {
                &req.value
            };
            let next_act = if req.action.trim().is_empty() {
                &cur.action
            } else {
                &req.action
            };
            let next_pos = if req.position.trim().is_empty() {
                normalize_clash_rule_position(&cur.position)
            } else {
                normalize_clash_rule_position(&req.position)
            };
            let next_note = req
                .note
                .as_deref()
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|| cur.note.clone());

            let mut norm = normalize_clash_custom_rule(next_type, next_val, next_act, &next_note)?;
            norm.id = cur.id.clone();
            norm.position = next_pos.to_string();
            norm.enabled = req.enabled.unwrap_or(cur.enabled);
            *cur = norm.clone();
            saved_rule = Some(norm);
            return Ok(());
        }

        let note_str = req.note.as_deref().unwrap_or("");
        let mut norm =
            normalize_clash_custom_rule(&req.rule_type, &req.value, &req.action, note_str)?;
        norm.position = normalize_clash_rule_position(&req.position).to_string();
        if let Some(en) = req.enabled {
            norm.enabled = en;
        }
        let mut next = Vec::with_capacity(cfg.clash.custom_rules.len() + 1);
        for existing in &cfg.clash.custom_rules {
            if existing.rule_type == norm.rule_type
                && existing.value.eq_ignore_ascii_case(&norm.value)
            {
                norm.id = existing.id.clone();
                if norm.note.is_empty() {
                    norm.note = existing.note.clone();
                }
                continue;
            }
            next.push(existing.clone());
        }
        if norm.position == "append" {
            next.push(norm.clone());
        } else {
            next.insert(0, norm.clone());
        }
        cfg.clash.custom_rules = next;
        saved_rule = Some(norm);
        Ok(())
    });

    match res {
        Ok(updated) => {
            let _ = st.reconcile();
            Json(json!({
                "ok": true,
                "rule": saved_rule,
                "custom_rules": updated.clash.custom_rules
            }))
            .into_response()
        }
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn handle_clash_rules_delete(
    State(st): State<AppServerState>,
    Query(q): Query<IdQuery>,
) -> Response {
    let id = q.id.trim();
    if id.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "缺少规则 id");
    }
    let updated = match st.store.update(|cfg| {
        if id == "__all__" {
            cfg.clash.custom_rules.clear();
        } else {
            cfg.clash.custom_rules.retain(|r| r.id != id);
        }
        Ok(())
    }) {
        Ok(u) => u,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let _ = st.reconcile();
    Json(json!({"ok": true, "custom_rules": updated.clash.custom_rules})).into_response()
}

#[derive(Deserialize, Default)]
struct ClashSubPostReq {
    #[serde(default)]
    name: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    content: String,
}

async fn handle_clash_sub_post(
    State(st): State<AppServerState>,
    Json(req): Json<ClashSubPostReq>,
) -> Response {
    let sub_id = new_id("csub");
    let mut sub_name = req.name.trim().to_string();
    let mut sub_url = req.url.trim().to_string();
    let mut raw_body = req.content.trim().to_string();
    let mut up_bytes = 0u64;
    let mut down_bytes = 0u64;
    let mut total_bytes = 0u64;
    let mut rem_text = String::new();
    let mut exp_text = String::new();

    if !sub_url.is_empty() && raw_body.is_empty() {
        let lower = sub_url.to_lowercase();
        if lower.starts_with("http://") || lower.starts_with("https://") {
            let active_ob = st.tunnel.active_outbounds();
            let fb = active_ob.as_ref().map(|m| (m, "clash-select"));
            match fetch_subscription_url(&sub_url, fb).await {
                Ok((body, cd_name, hdr_info)) => {
                    raw_body = body;
                    if !hdr_info.is_empty() {
                        let (u, d, t, r, e) = parse_subscription_userinfo(&hdr_info);
                        up_bytes = u;
                        down_bytes = d;
                        total_bytes = t;
                        rem_text = r;
                        exp_text = e;
                    }
                    if sub_name.is_empty() && !cd_name.is_empty() {
                        sub_name = cd_name;
                    }
                    if sub_name.is_empty() {
                        if let Ok(u) = url::Url::parse(&sub_url) {
                            if let Some(h) = u.host_str() {
                                sub_name = h.to_string();
                            }
                        }
                    }
                }
                Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
            }
        } else {
            raw_body = std::mem::take(&mut sub_url);
        }
    }

    if sub_name.is_empty() {
        sub_name = "我的订阅".to_string();
    }

    let (nodes, rule_chunks, banner_rem, banner_exp) =
        match parse_clash_subscription_full(&raw_body, &sub_id) {
            Ok(v) => v,
            Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
        };
    if rem_text.is_empty() {
        rem_text = banner_rem;
    }
    if exp_text.is_empty() {
        exp_text = banner_exp;
    }

    let added_count = nodes.len();
    let sub = ClashSubscription {
        id: sub_id.clone(),
        name: sub_name,
        url: sub_url,
        updated_at: now_mmdd_hhmm(),
        upload_bytes: up_bytes,
        download_bytes: down_bytes,
        total_bytes,
        remaining_text: rem_text,
        expire_text: exp_text,
        node_count: added_count,
        selected_node_id: CLASH_AUTO_NODE_ID.to_string(),
        auto_node_id: String::new(),
        auto_node_name: String::new(),
        auto_latency_ms: 0,
        auto_checked_at: String::new(),
        nodes,
        rule_chunks,
    };

    let mut resp_sub = sub.clone();
    resp_sub.nodes.clear();
    resp_sub.rule_chunks.clear();

    if let Err(e) = st.store.update(|cfg| {
        sync_active_clash_profile(&mut cfg.clash);
        cfg.clash.subscriptions.push(sub);
        activate_clash_subscription(&mut cfg.clash, &sub_id);
        if cfg.clash.subscriptions.len() == 1 && !cfg.clash.enabled {
            cfg.clash.enabled = true;
        }
        Ok(())
    }) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }

    let _ = st.reconcile();
    Json(json!({
        "ok": true,
        "subscription": resp_sub,
        "added_count": added_count
    }))
    .into_response()
}

async fn handle_clash_sub_delete(
    State(st): State<AppServerState>,
    Query(q): Query<IdQuery>,
) -> Response {
    let id = q.id.trim();
    if id.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "缺少订阅 id");
    }
    let _ = st.store.update(|cfg| {
        sync_active_clash_profile(&mut cfg.clash);
        let was_active = cfg.clash.active_sub_id == id;
        cfg.clash.subscriptions.retain(|s| s.id != id);
        if cfg.clash.subscriptions.is_empty() {
            cfg.clash.active_sub_id.clear();
            cfg.clash.nodes.clear();
            cfg.clash.rule_chunks.clear();
            cfg.clash.selected_node_id = CLASH_AUTO_NODE_ID.to_string();
            cfg.clash.enabled = false;
        } else if was_active {
            let first_id = cfg.clash.subscriptions[0].id.clone();
            activate_clash_subscription(&mut cfg.clash, &first_id);
        }
        Ok(())
    });
    let _ = st.reconcile();
    Json(json!({"ok": true})).into_response()
}

async fn handle_clash_sub_refresh(
    State(st): State<AppServerState>,
    Json(req): Json<IdBodyReq>,
) -> Response {
    let sub_id = req.id.trim();
    if sub_id.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "缺少订阅 ID");
    }
    let snap = st.store.snapshot();
    let Some(target) = snap
        .clash
        .subscriptions
        .iter()
        .find(|s| s.id == sub_id)
        .cloned()
    else {
        return json_err(StatusCode::NOT_FOUND, "未找到该订阅");
    };
    if target.url.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "手动导入的订阅没有更新链接");
    }

    let active_ob = st.tunnel.active_outbounds();
    let fb = active_ob.as_ref().map(|m| (m, "clash-select"));
    let (raw_body, _, hdr_info) = match fetch_subscription_url(&target.url, fb).await {
        Ok(v) => v,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };

    let (up_bytes, down_bytes, total_bytes, mut rem_text, mut exp_text) = if !hdr_info.is_empty() {
        parse_subscription_userinfo(&hdr_info)
    } else {
        (0, 0, 0, String::new(), String::new())
    };

    let (mut new_nodes, new_chunks, banner_rem, banner_exp) =
        match parse_clash_subscription_full(&raw_body, &target.id) {
            Ok(v) => v,
            Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
        };
    if rem_text.is_empty() {
        rem_text = banner_rem;
    }
    if exp_text.is_empty() {
        exp_text = banner_exp;
    }

    let node_count = new_nodes.len();
    let _ = st.store.update(|cfg| {
        sync_active_clash_profile(&mut cfg.clash);
        let is_active = cfg.clash.active_sub_id == target.id;
        let Some(sub_entry) = cfg
            .clash
            .subscriptions
            .iter_mut()
            .find(|s| s.id == target.id)
        else {
            bail!("未找到该订阅");
        };

        let mut old_by_key: HashMap<String, Vec<ClashNode>> = HashMap::new();
        for n in &sub_entry.nodes {
            let k = format!("{}|{}|{}|{}", n.name, n.protocol, n.server, n.port);
            old_by_key.entry(k).or_default().push(n.clone());
        }
        for nn in &mut new_nodes {
            let k = format!("{}|{}|{}|{}", nn.name, nn.protocol, nn.server, nn.port);
            if let Some(list) = old_by_key.get_mut(&k) {
                if !list.is_empty() {
                    let prev = list.remove(0);
                    nn.id = prev.id;
                    nn.latency_ms = prev.latency_ms;
                    nn.last_checked_at = prev.last_checked_at;
                }
            }
        }

        sub_entry.nodes = new_nodes.clone();
        sub_entry.node_count = node_count;
        sub_entry.updated_at = now_mmdd_hhmm();
        if !new_chunks.is_empty() {
            sub_entry.rule_chunks = new_chunks.clone();
        }
        if total_bytes > 0 {
            sub_entry.upload_bytes = up_bytes;
            sub_entry.download_bytes = down_bytes;
            sub_entry.total_bytes = total_bytes;
        }
        if !rem_text.is_empty() {
            sub_entry.remaining_text = rem_text;
        }
        if !exp_text.is_empty() {
            sub_entry.expire_text = exp_text;
        }
        if is_active {
            cfg.clash.nodes = new_nodes;
            if !new_chunks.is_empty() {
                cfg.clash.rule_chunks = new_chunks;
            }
        }
        Ok(())
    });

    let _ = st.reconcile();
    Json(json!({"ok": true, "node_count": node_count})).into_response()
}

#[derive(Deserialize, Default)]
struct ClashTestReq {
    #[serde(default)]
    node_id: String,
}

async fn handle_clash_test(
    State(st): State<AppServerState>,
    body: Option<Json<ClashTestReq>>,
) -> Response {
    let want_id = body.map(|b| b.0.node_id).unwrap_or_default();
    let snap = st.store.snapshot();
    let targets: Vec<ClashNode> = snap
        .clash
        .nodes
        .iter()
        .filter(|n| want_id.is_empty() || n.id == want_id)
        .cloned()
        .collect();
    if targets.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "没有可测速的节点");
    }

    let target_ids: HashSet<String> = targets.iter().map(|t| t.id.clone()).collect();
    st.store.update_memory(|c| {
        for n in &mut c.clash.nodes {
            if target_ids.contains(&n.id) {
                n.latency_ms = 0;
                n.last_checked_at.clear();
            }
        }
    });

    let env = detect_environment(&snap);
    let store_stream = Arc::clone(&st.store);
    let latencies = match test_clash_nodes_stream(&targets, &env.physical_interface, move |nid, lat| {
        let ts = now_hhmmss();
        store_stream.update_memory(|c| {
            if let Some(n) = c.clash.nodes.iter_mut().find(|n| n.id == nid) {
                n.latency_ms = lat;
                n.last_checked_at = ts;
            }
        });
    })
    .await
    {
        Ok(l) => l,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };

    let now = now_hhmmss();
    let _ = st.store.update(|c| {
        for n in &mut c.clash.nodes {
            if let Some(&lat) = latencies.get(&n.id) {
                n.latency_ms = lat;
                n.last_checked_at = now.clone();
            }
        }
        sync_active_clash_profile(&mut c.clash);
        Ok(())
    });

    Json(json!({"ok": true, "latencies": latencies})).into_response()
}

async fn handle_clash_optimize(State(st): State<AppServerState>) -> Response {
    let snap = st.store.snapshot();
    if snap.clash.nodes.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "尚未导入任何常规代理节点");
    }
    let env = detect_environment(&snap);
    let store_stream = Arc::clone(&st.store);
    let latencies = match test_clash_nodes_stream(
        &snap.clash.nodes,
        &env.physical_interface,
        move |nid, lat| {
            let ts = now_hhmmss();
            store_stream.update_memory(|c| {
                if let Some(n) = c.clash.nodes.iter_mut().find(|n| n.id == nid) {
                    n.latency_ms = lat;
                    n.last_checked_at = ts;
                }
            });
        },
    )
    .await
    {
        Ok(l) => l,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };

    let winner = snap
        .clash
        .nodes
        .iter()
        .filter(|n| !is_clash_info_banner_node(&n.name))
        .filter_map(|n| {
            let lat = *latencies.get(&n.id)?;
            (lat > 0).then_some((n.clone(), lat))
        })
        .min_by_key(|(_, lat)| *lat);

    let Some((winner_node, winner_lat)) = winner else {
        return json_err(StatusCode::BAD_REQUEST, "所有节点测速均超时，未找到可用节点");
    };

    let now = now_hhmmss();
    let prev_active = resolve_active_clash_node(&snap).map(|n| n.id.clone());
    let switched = prev_active.as_deref() != Some(winner_node.id.as_str());

    let _ = st.store.update(|c| {
        c.clash.selected_node_id = CLASH_AUTO_NODE_ID.to_string();
        c.clash.auto_node_id = winner_node.id.clone();
        c.clash.auto_node_name = winner_node.name.clone();
        c.clash.auto_latency_ms = winner_lat;
        c.clash.auto_checked_at = now.clone();
        for n in &mut c.clash.nodes {
            if let Some(&lat) = latencies.get(&n.id) {
                n.latency_ms = lat;
                n.last_checked_at = now.clone();
            }
        }
        sync_active_clash_profile(&mut c.clash);
        Ok(())
    });
    let _ = st.reconcile();

    Json(json!({
        "ok": true,
        "result": {
            "node_id": winner_node.id,
            "node_name": winner_node.name,
            "latency_ms": winner_lat,
            "switched": switched,
            "tested_count": latencies.len(),
            "quarantined_count": 0
        }
    }))
    .into_response()
}

async fn handle_settings_get(State(st): State<AppServerState>) -> Json<Value> {
    let mut cfg = st.store.snapshot();
    normalize_app_transit(&mut cfg);
    normalize_global_residential(&mut cfg);
    Json(json!({
        "ok": true,
        "auto_start": false,
        "engine_core": "traffic-box",
        "traffic_box_version": TRAFFIC_BOX_VERSION,
        "sing_box_version": "",
        "traffic_box_available": true,
        "sing_box_available": false,
        "bypass_entries": effective_bypass_entries(&cfg),
        "bypass_customized": cfg.bypass_customized,
        "default_bypass_entries": DEFAULT_BYPASS_ENTRIES,
        "bypass_apps": cfg.bypass_apps,
        "set_system_proxy": cfg.clash.set_system_proxy,
        "direct_dns_mode": effective_direct_dns_mode(&cfg),
        "residential_mode": cfg.residential_mode,
        "global_residential_proxy_id": cfg.global_residential_proxy_id,
        "global_backup_proxy_id": cfg.global_backup_proxy_id,
        "global_fail_mode": cfg.global_fail_mode,
        "residential_transit_mode": cfg.residential_transit_mode,
        "residential_transit_uri": cfg.residential_transit_uri,
        "auto_transit_interval_min": cfg.auto_transit_interval_min,
    }))
}

#[derive(Deserialize, Default)]
struct SettingsPostReq {
    bypass_entries: Option<Vec<String>>,
    bypass_text: Option<String>,
    add_bypass: Option<String>,
    remove_bypass: Option<String>,
    #[serde(default)]
    reset_bypass: bool,
    set_system_proxy: Option<bool>,
    direct_dns_mode: Option<String>,
    residential_mode: Option<String>,
    global_residential_proxy_id: Option<String>,
    global_backup_proxy_id: Option<String>,
    global_fail_mode: Option<String>,
    residential_transit_mode: Option<String>,
    residential_transit_uri: Option<String>,
    auto_transit_interval_min: Option<u32>,
}

async fn handle_settings_post(
    State(st): State<AppServerState>,
    Json(req): Json<SettingsPostReq>,
) -> Response {
    let res = st.store.update(|cfg| {
        if req.reset_bypass {
            cfg.bypass_entries.clear();
            cfg.bypass_customized = false;
        } else if let Some(entries) = &req.bypass_entries {
            cfg.bypass_entries = parse_bypass_entries(entries);
            cfg.bypass_customized = true;
        } else if let Some(txt) = &req.bypass_text {
            cfg.bypass_entries = parse_bypass_entries(std::slice::from_ref(txt));
            cfg.bypass_customized = true;
        } else if let Some(add) = &req.add_bypass {
            let mut cur = effective_bypass_entries(cfg);
            let added = parse_bypass_entries(std::slice::from_ref(add));
            if added.is_empty() {
                bail!("请输入有效的域名、IP 或 CIDR 网段");
            }
            cur.extend(added);
            cfg.bypass_entries = parse_bypass_entries(&cur);
            cfg.bypass_customized = true;
        } else if let Some(rem) = &req.remove_bypass {
            let target = rem.trim().to_lowercase();
            let target_ascii = domain_to_ascii(&target);
            let cur = effective_bypass_entries(cfg);
            cfg.bypass_entries = cur
                .into_iter()
                .filter(|item| {
                    if item.eq_ignore_ascii_case(&target) {
                        return false;
                    }
                    if !target_ascii.is_empty() && domain_to_ascii(item) == target_ascii {
                        return false;
                    }
                    true
                })
                .collect();
            cfg.bypass_customized = true;
        }

        if let Some(sp) = req.set_system_proxy {
            cfg.clash.set_system_proxy = sp;
        }
        if let Some(dm) = &req.direct_dns_mode {
            let Some(norm) = parse_direct_dns_mode(dm) else {
                bail!("无效的直连 DNS 模式: {dm}");
            };
            cfg.direct_dns_mode = norm.to_string();
        }

        apply_global_residential_updates(
            cfg,
            req.residential_mode.as_deref(),
            req.global_residential_proxy_id.as_deref(),
            req.global_backup_proxy_id.as_deref(),
            req.global_fail_mode.as_deref(),
            false,
        )?;

        if req.residential_transit_mode.is_some() || req.residential_transit_uri.is_some() {
            let mode = req
                .residential_transit_mode
                .as_deref()
                .unwrap_or(&cfg.residential_transit_mode)
                .trim()
                .to_lowercase();
            let uri = req
                .residential_transit_uri
                .as_deref()
                .unwrap_or(&cfg.residential_transit_uri)
                .trim()
                .to_string();
            match mode.as_str() {
                TRANSIT_MODE_AUTO => {
                    cfg.residential_transit_mode = TRANSIT_MODE_AUTO.to_string();
                    cfg.residential_transit_uri.clear();
                }
                TRANSIT_MODE_DIRECT => {
                    cfg.residential_transit_mode = TRANSIT_MODE_DIRECT.to_string();
                    cfg.residential_transit_uri.clear();
                }
                TRANSIT_MODE_CUSTOM => {
                    if uri.is_empty() {
                        bail!("自定义前置模式需要填写有效的节点 URI");
                    }
                    build_transit_outbound(&uri, "transit-validate", "en0")?;
                    cfg.residential_transit_mode = TRANSIT_MODE_CUSTOM.to_string();
                    cfg.residential_transit_uri = uri;
                }
                _ => {
                    cfg.residential_transit_mode = TRANSIT_MODE_CLASH.to_string();
                    cfg.residential_transit_uri.clear();
                }
            }
            for p in &mut cfg.proxies {
                p.transit_mode = cfg.residential_transit_mode.clone();
                p.transit_uri = cfg.residential_transit_uri.clone();
                p.last_error.clear();
            }
        }

        if let Some(iv) = req.auto_transit_interval_min {
            if !(1..=240).contains(&iv) {
                bail!("智能优选巡检间隔需在 1 ~ 240 分钟之间");
            }
            cfg.auto_transit_interval_min = iv;
        }
        Ok(())
    });

    if let Err(e) = res {
        return json_err(StatusCode::BAD_REQUEST, e.to_string());
    }
    let _ = st.reconcile();
    handle_settings_get(State(st)).await.into_response()
}

fn measure_cache_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    for name in ["fakeip-cache.tb.json", "sing-box.log", "tunnel.log"] {
        if let Ok(m) = fs::metadata(dir.join(name)) {
            total += m.len();
        }
    }
    total
}

async fn handle_system_cache_get(State(st): State<AppServerState>) -> Json<Value> {
    let b = measure_cache_bytes(st.store.dir());
    Json(json!({
        "ok": true,
        "config_dir": st.store.dir().to_string_lossy(),
        "cache_bytes": b,
        "cache_text": format_byte_size(b)
    }))
}

async fn handle_system_cache_post(State(st): State<AppServerState>) -> Json<Value> {
    let before = measure_cache_bytes(st.store.dir());
    for name in ["fakeip-cache.tb.json", "sing-box.log", "tunnel.log"] {
        let _ = fs::remove_file(st.store.dir().join(name));
    }
    let rem = measure_cache_bytes(st.store.dir());
    let freed = before.saturating_sub(rem);
    Json(json!({
        "ok": true,
        "config_dir": st.store.dir().to_string_lossy(),
        "freed_bytes": freed,
        "freed_text": format_byte_size(freed),
        "cache_bytes": rem,
        "cache_text": format_byte_size(rem)
    }))
}

async fn handle_open_config_dir(State(st): State<AppServerState>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "config_dir": st.store.dir().to_string_lossy()
    }))
}

async fn handle_update_status(State(st): State<AppServerState>) -> Json<Value> {
    let uc = st.update_cache.read().clone();
    Json(json!({
        "current_version": APP_VERSION,
        "latest_version": uc.latest_version,
        "has_update": uc.has_update,
        "behind_count": uc.behind_count,
        "releases": uc.releases,
        "release_notes": uc.release_notes,
        "published_at": uc.published_at,
        "release_url": uc.release_url,
        "repo": DEFAULT_UPDATE_REPO,
        "auth_source": "none",
        "has_custom_token": false,
        "phase": uc.phase,
        "progress_pct": 0,
        "downloaded_bytes": 0,
        "total_bytes": 0,
        "last_checked_at": uc.last_checked_at,
        "last_checked_unix": uc.last_checked_unix,
        "error": uc.error,
    }))
}

async fn handle_update_check(State(st): State<AppServerState>) -> Response {
    let active_ob = st.tunnel.active_outbounds();
    let fb = active_ob.as_ref().map(|m| (m, "clash-select"));
    let now_str = now_hhmmss();
    let now_unix = now_unix_secs();

    match check_github_releases(fb).await {
        Ok(releases) => {
            {
                let mut uc = st.update_cache.write();
                uc.last_checked_at = now_str;
                uc.last_checked_unix = now_unix;
                uc.phase = "idle".to_string();
                uc.error.clear();
                uc.behind_count = releases.iter().filter(|r| r.relation == "newer").count();
                if let Some(first) = releases.first() {
                    uc.latest_version = first.version.clone();
                    uc.has_update = first.relation == "newer";
                    uc.release_notes = first.release_notes.clone();
                    uc.published_at = first.published_at.clone();
                    uc.release_url = first.release_url.clone();
                }
                uc.releases = releases;
            }
            handle_update_status(State(st)).await.into_response()
        }
        Err(e) => {
            {
                let mut uc = st.update_cache.write();
                uc.last_checked_at = now_str;
                uc.last_checked_unix = now_unix;
                uc.phase = "error".to_string();
                uc.error = e.to_string();
            }
            handle_update_status(State(st)).await.into_response()
        }
    }
}

async fn handle_daemon_reload(State(st): State<AppServerState>) -> Response {
    match st.reconcile() {
        Ok(()) => Json(json!({"ok": true})).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn handle_ui(State(st): State<AppServerState>, req: Request) -> Response {
    let Some(base_dir) = &st.ui_dir else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "UI bundle directory not configured",
        )
            .into_response();
    };
    let rel = req.uri().path().trim_start_matches('/');
    if rel.contains("..") {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let candidate = if rel.is_empty() || rel == "index.html" {
        base_dir.join("index.html")
    } else {
        base_dir.join(rel)
    };
    let target_file = if candidate.is_file() {
        candidate
    } else {
        base_dir.join("index.html")
    };
    let Ok(bytes) = fs::read(&target_file) else {
        return (StatusCode::NOT_FOUND, "UI asset not found").into_response();
    };
    let ext = target_file
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let mime = match ext {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "woff2" => "font/woff2",
        "ico" => "image/x-icon",
        "json" => "application/json",
        _ => "application/octet-stream",
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime)
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(bytes))
        .unwrap()
}
