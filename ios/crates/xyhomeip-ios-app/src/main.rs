#[cfg(not(target_os = "ios"))]
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use xyhomeip_ios_core::model::Store;
use xyhomeip_ios_core::server::{start_control_server, AppServerState};
#[cfg(not(target_os = "ios"))]
use xyhomeip_ios_core::tunnel_bridge::InProcessKernelController;

#[cfg(target_os = "ios")]
mod ios_runtime {
    use std::ffi::{CStr, CString};
    use std::os::raw::{c_char, c_int};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use anyhow::{bail, Result};
    use parking_lot::Mutex;
    use serde_json::json;
    use tb_outbound::OutboundManager;
    use xyhomeip_ios_core::model::{has_active_routing, AppConfig};
    use xyhomeip_ios_core::tunnel_bridge::{
        InProcessKernelController, TunnelController, TunnelRuntimeSnapshot,
    };

    extern "C" {
        fn xy_ios_free_string(s: *mut c_char);
        fn xy_ios_shared_data_dir() -> *mut c_char;
        fn xy_ios_bundled_ui_dir() -> *mut c_char;
        fn xy_ios_vpn_connection_state(out_perm_ready: *mut c_int) -> c_int;
        fn xy_ios_vpn_request_permission(err_buf: *mut c_char, err_cap: usize) -> c_int;
        fn xy_ios_vpn_reconcile(should_run: c_int, err_buf: *mut c_char, err_cap: usize) -> c_int;
        fn xy_ios_vpn_query_ipc(req_json: *const c_char) -> *mut c_char;
        pub fn xy_ios_run_uikit_app(port: u16, token: *const c_char) -> c_int;
    }

    fn take_c_string(ptr: *mut c_char) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        let s = unsafe { CStr::from_ptr(ptr).to_string_lossy().into_owned() };
        unsafe { xy_ios_free_string(ptr) };
        Some(s)
    }

    pub fn resolve_ios_paths() -> (PathBuf, Option<PathBuf>) {
        let data_dir = take_c_string(unsafe { xy_ios_shared_data_dir() })
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("XyHomeIP"));
        let ui_dir = take_c_string(unsafe { xy_ios_bundled_ui_dir() }).map(PathBuf::from);
        (data_dir, ui_dir)
    }

    /// Bridges the Rust control plane to iOS `NETunnelProviderManager` (`XyHomeIPTunnel.appex`)
    /// while keeping an in-process outbound engine ready for foreground exit probing, speed tests, and purity audits.
    pub struct IosNetTunnelController {
        in_process: InProcessKernelController,
        vpn_last_error: Mutex<String>,
    }

    impl IosNetTunnelController {
        pub fn new(work_dir: impl AsRef<Path>) -> Self {
            Self {
                in_process: InProcessKernelController::new(work_dir, false),
                vpn_last_error: Mutex::new(String::new()),
            }
        }

        fn query_extension_ipc(&self, payload: &serde_json::Value) -> Option<String> {
            let c_req = CString::new(payload.to_string()).ok()?;
            take_c_string(unsafe { xy_ios_vpn_query_ipc(c_req.as_ptr()) })
        }
    }

    impl TunnelController for IosNetTunnelController {
        fn snapshot(&self) -> TunnelRuntimeSnapshot {
            let mut perm_ready: c_int = 0;
            let vpn_connected =
                unsafe { xy_ios_vpn_connection_state(&mut perm_ready as *mut c_int) } != 0;

            if vpn_connected {
                if let Some(raw) = self.query_extension_ipc(&json!({ "op": "snapshot" })) {
                    if let Ok(mut snap) = serde_json::from_str::<TunnelRuntimeSnapshot>(&raw) {
                        snap.vpn_permission_ready = true;
                        return snap;
                    }
                }
            }

            let mut local = self.in_process.snapshot();
            local.tun_active = vpn_connected;
            local.vpn_permission_ready = perm_ready != 0;
            if local.last_error.is_empty() {
                let err = self.vpn_last_error.lock().clone();
                if !err.is_empty() {
                    local.last_error = err;
                }
            }
            local
        }

        fn reconcile(&self, cfg: &AppConfig) -> Result<()> {
            // Keep foreground OutboundManager synced for instant probing / latency tests
            self.in_process.reconcile(cfg)?;

            let clash_active = cfg.clash.enabled && !cfg.clash.nodes.is_empty();
            let res_active = cfg.enabled && has_active_routing(cfg);
            let want_system_tunnel = cfg.tun_enabled && (clash_active || res_active);

            let mut err_buf = vec![0u8; 512];
            let rc = unsafe {
                xy_ios_vpn_reconcile(
                    if want_system_tunnel { 1 } else { 0 },
                    err_buf.as_mut_ptr() as *mut c_char,
                    err_buf.len(),
                )
            };
            if rc != 0 {
                let nul_pos = err_buf
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(err_buf.len());
                let msg = String::from_utf8_lossy(&err_buf[..nul_pos])
                    .trim()
                    .to_string();
                *self.vpn_last_error.lock() = msg;
            } else {
                self.vpn_last_error.lock().clear();
            }
            Ok(())
        }

        fn close_connection(&self, id: Option<&str>) {
            let _ = self.query_extension_ipc(&json!({
                "op": "close_conn",
                "id": id.unwrap_or(""),
            }));
            self.in_process.close_connection(id);
        }

        fn request_vpn_permission(&self) -> Result<bool> {
            let mut err_buf = vec![0u8; 512];
            let rc = unsafe {
                xy_ios_vpn_request_permission(err_buf.as_mut_ptr() as *mut c_char, err_buf.len())
            };
            if rc != 0 {
                let nul_pos = err_buf
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(err_buf.len());
                let msg = String::from_utf8_lossy(&err_buf[..nul_pos])
                    .trim()
                    .to_string();
                *self.vpn_last_error.lock() = msg.clone();
                bail!("申请 iOS VPN 隧道权限失败: {}", msg);
            }
            self.vpn_last_error.lock().clear();
            Ok(true)
        }

        fn active_outbounds(&self) -> Option<Arc<OutboundManager>> {
            self.in_process.active_outbounds()
        }
    }
}

fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();
}

#[cfg(target_os = "ios")]
fn main() -> Result<()> {
    use std::ffi::CString;

    init_tracing();
    let (data_dir, ui_dir) = ios_runtime::resolve_ios_paths();
    let store = Arc::new(Store::open(&data_dir)?);
    let token = store.token().to_string();
    let tunnel = Arc::new(ios_runtime::IosNetTunnelController::new(&data_dir));
    let state = AppServerState::new(Arc::clone(&store), tunnel, ui_dir);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("xy-ios-ctrl")
        .enable_all()
        .build()?;

    let bound_addr = rt.block_on(async {
        let _ = state.reconcile();
        let (addr, _handle) = start_control_server(state, "127.0.0.1:0").await?;
        Ok::<_, anyhow::Error>(addr)
    })?;

    tracing::info!(
        "XyHomeIP iOS Rust control plane listening on http://{}",
        bound_addr
    );
    let c_token = CString::new(token)?;
    unsafe {
        ios_runtime::xy_ios_run_uikit_app(bound_addr.port(), c_token.as_ptr());
    }
    Ok(())
}

#[cfg(not(target_os = "ios"))]
#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();

    let mut listen_addr = "127.0.0.1:32899".to_string();
    let mut data_dir = std::env::temp_dir().join("xyhomeip-ios-dev");
    let mut ui_dir: Option<PathBuf> = None;
    let mut bind_inbounds = false;
    let mut print_token_file: Option<PathBuf> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--qa-serve" => {}
            "--listen" => {
                if let Some(v) = args.next() {
                    listen_addr = v;
                }
            }
            "--data-dir" => {
                if let Some(v) = args.next() {
                    data_dir = PathBuf::from(v);
                }
            }
            "--ui-dir" => {
                if let Some(v) = args.next() {
                    ui_dir = Some(PathBuf::from(v));
                }
            }
            "--bind-inbounds" => {
                bind_inbounds = true;
            }
            "--write-url-file" => {
                if let Some(v) = args.next() {
                    print_token_file = Some(PathBuf::from(v));
                }
            }
            "--help" | "-h" => {
                println!(
                    "xyhomeip-ios-app host QA runner\n  --qa-serve\n  --listen <host:port>\n  --data-dir <dir>\n  --ui-dir <dir>\n  --bind-inbounds\n  --write-url-file <path>"
                );
                return Ok(());
            }
            _ => {}
        }
    }

    let store = Arc::new(Store::open(&data_dir)?);
    let tunnel = Arc::new(InProcessKernelController::new(&data_dir, bind_inbounds));
    let state = AppServerState::new(Arc::clone(&store), tunnel, ui_dir);
    let _ = state.reconcile();

    let (addr, handle) = start_control_server(state, &listen_addr).await?;
    let launch_url = format!("http://{}/?token={}", addr, store.token());
    if let Some(path) = print_token_file {
        let _ = std::fs::write(path, &launch_url);
    }
    tracing::info!(
        "xyhomeip-ios-app QA control plane listening on http://{}",
        addr
    );
    tokio::select! {
        _ = handle => {},
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("shutting down xyhomeip-ios-app QA server");
        }
    }
    Ok(())
}
