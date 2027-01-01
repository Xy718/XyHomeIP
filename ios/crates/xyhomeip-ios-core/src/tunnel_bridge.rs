use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use anyhow::Result;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tb_api::{current_process_rss_bytes, TRAFFIC_BOX_VERSION};
use tb_config::KernelConfig;
use tb_dns::DnsEngine;
use tb_inbound::InboundServer;
use tb_outbound::{ConnectionSnapshot, OutboundDomainResolver, OutboundManager};
use tb_procmap::ProcessMapper;
use tb_router::Router;

use crate::generator::{generate_kernel_config, GeneratorOptions};
use crate::model::{has_active_routing, AppConfig};
use crate::netenv::detect_environment;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TunnelRuntimeSnapshot {
    pub running: bool,
    pub tun_active: bool,
    pub vpn_permission_ready: bool,
    pub memory_bytes: u64,
    pub upload_total: u64,
    pub download_total: u64,
    pub connections: Vec<ConnectionSnapshot>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_error: String,
}

/// Abstracts how the Rust Control Plane drives the active proxy/TUN data plane:
/// - On real signed iOS devices: bridges directly to `NETunnelProviderManager` + `sendProviderMessage:` IPC
///   into `XyHomeIPTunnel.appex` (`NEPacketTunnelProvider`).
/// - In iOS Simulator / local loopback mode / QA testing: drives an in-process pure-Rust `traffic-box` kernel.
pub trait TunnelController: Send + Sync {
    fn snapshot(&self) -> TunnelRuntimeSnapshot;
    fn reconcile(&self, cfg: &AppConfig) -> Result<()>;
    fn close_connection(&self, id: Option<&str>);
    fn request_vpn_permission(&self) -> Result<bool>;
    fn active_outbounds(&self) -> Option<Arc<OutboundManager>> {
        None
    }
}

struct RunningLocalEngine {
    outbounds: Arc<OutboundManager>,
    _dns: Arc<DnsEngine>,
    _router: Arc<Router>,
    inbounds: InboundServer,
    tun_simulated: bool,
}

/// In-process pure-Rust data plane controller (used in Simulator, foreground local proxy, and live QA).
pub struct InProcessKernelController {
    work_dir: PathBuf,
    bind_local_inbounds: bool,
    inner: Mutex<Option<RunningLocalEngine>>,
    last_err: Mutex<String>,
}

impl InProcessKernelController {
    pub fn new(work_dir: impl AsRef<Path>, bind_local_inbounds: bool) -> Self {
        Self {
            work_dir: work_dir.as_ref().to_path_buf(),
            bind_local_inbounds,
            inner: Mutex::new(None),
            last_err: Mutex::new(String::new()),
        }
    }
}

impl TunnelController for InProcessKernelController {
    fn snapshot(&self) -> TunnelRuntimeSnapshot {
        let guard = self.inner.lock();
        let last_error = self.last_err.lock().clone();
        if let Some(eng) = guard.as_ref() {
            let conns = eng.outbounds.tracker.snapshot();
            let up = eng.outbounds.tracker.total_upload.load(Ordering::Relaxed);
            let down = eng.outbounds.tracker.total_download.load(Ordering::Relaxed);
            TunnelRuntimeSnapshot {
                running: true,
                tun_active: eng.tun_simulated,
                vpn_permission_ready: true,
                memory_bytes: current_process_rss_bytes(),
                upload_total: up,
                download_total: down,
                connections: conns,
                last_error,
            }
        } else {
            TunnelRuntimeSnapshot {
                running: false,
                tun_active: false,
                vpn_permission_ready: true,
                memory_bytes: current_process_rss_bytes(),
                upload_total: 0,
                download_total: 0,
                connections: Vec::new(),
                last_error,
            }
        }
    }

    fn reconcile(&self, cfg: &AppConfig) -> Result<()> {
        let clash_active = cfg.clash.enabled && !cfg.clash.nodes.is_empty();
        let res_active = cfg.enabled && has_active_routing(cfg);
        let should_run = clash_active || res_active;

        if !should_run {
            if let Some(mut old) = self.inner.lock().take() {
                old.inbounds.shutdown();
            }
            self.last_err.lock().clear();
            return Ok(());
        }

        let env = detect_environment(cfg);
        let opts = GeneratorOptions {
            include_tun_inbound: false,
            bind_local_inbounds: self.bind_local_inbounds,
            ..GeneratorOptions::default()
        };
        let kcfg: KernelConfig = generate_kernel_config(cfg, &env, &self.work_dir, &opts)?;

        // Write `sing-box-runtime.json` into shared work_dir so `NEPacketTunnelProvider` also sees the latest compiled config
        if let Ok(pretty) = serde_json::to_string_pretty(&kcfg) {
            let _ = std::fs::write(self.work_dir.join("sing-box-runtime.json"), pretty);
        }

        kcfg.validate()?;
        let rule_sets = Router::load_rule_sets(&kcfg)?;
        let outbounds = OutboundManager::from_kernel_config(&kcfg)?;
        let dns =
            DnsEngine::from_kernel_config(&kcfg, Arc::clone(&outbounds), Arc::clone(&rule_sets))?;
        let dns_resolver: Arc<dyn OutboundDomainResolver> = Arc::clone(&dns) as _;
        outbounds.set_domain_resolver(Arc::downgrade(&dns_resolver));
        let router = Router::from_kernel_config(
            &kcfg,
            Arc::clone(&dns),
            Arc::clone(&outbounds),
            rule_sets,
        )?;
        let proc_mapper = Arc::new(ProcessMapper::new());

        let inbounds = if self.bind_local_inbounds {
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(InboundServer::start_all(
                    &kcfg,
                    Arc::clone(&router),
                    Arc::clone(&outbounds),
                    proc_mapper,
                ))
            })?
        } else {
            tokio::task::block_in_place(|| {
                let empty_cfg = KernelConfig::default();
                tokio::runtime::Handle::current().block_on(InboundServer::start_all(
                    &empty_cfg,
                    Arc::clone(&router),
                    Arc::clone(&outbounds),
                    proc_mapper,
                ))
            })?
        };

        let mut guard = self.inner.lock();
        if let Some(mut old) = guard.take() {
            old.inbounds.shutdown();
        }
        *guard = Some(RunningLocalEngine {
            outbounds,
            _dns: dns,
            _router: router,
            inbounds,
            tun_simulated: cfg.tun_enabled,
        });
        self.last_err.lock().clear();
        tracing::info!("xyhomeip-ios in-process traffic-box {TRAFFIC_BOX_VERSION} reconciled");
        Ok(())
    }

    fn close_connection(&self, id: Option<&str>) {
        if let Some(eng) = self.inner.lock().as_ref() {
            if let Some(cid) = id.filter(|s| !s.is_empty()) {
                eng.outbounds.tracker.close_one(cid);
            } else {
                eng.outbounds.tracker.close_all();
            }
        }
    }

    fn request_vpn_permission(&self) -> Result<bool> {
        Ok(true)
    }

    fn active_outbounds(&self) -> Option<Arc<OutboundManager>> {
        self.inner.lock().as_ref().map(|e| Arc::clone(&e.outbounds))
    }
}
