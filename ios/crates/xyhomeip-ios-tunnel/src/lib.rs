use std::ffi::{CStr, CString};
use std::net::Ipv4Addr;
use std::os::raw::{c_char, c_int, c_void};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use anyhow::Result;
use ipnet::Ipv4Net;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tb_api::current_process_rss_bytes;
use tb_dns::DnsEngine;
use tb_outbound::{OutboundDomainResolver, OutboundManager};
use tb_procmap::ProcessMapper;
use tb_router::Router;
use tb_tun::{parse_tun_ipv4_config, run_tun_packet_engine};
use tokio::runtime::{Builder as RuntimeBuilder, Runtime};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use xyhomeip_ios_core::generator::{generate_kernel_config, GeneratorOptions};
use xyhomeip_ios_core::model::Store;
use xyhomeip_ios_core::netenv::detect_environment;
use xyhomeip_ios_core::tunnel_bridge::TunnelRuntimeSnapshot;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ipv4RouteEntry {
    pub destination: String,
    pub subnet_mask: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacketTunnelNetworkSpec {
    pub tunnel_remote_address: String,
    pub ipv4_address: String,
    pub ipv4_subnet_mask: String,
    pub mtu: u32,
    pub dns_servers: Vec<String>,
    pub included_routes: Vec<Ipv4RouteEntry>,
    pub excluded_routes: Vec<Ipv4RouteEntry>,
}

fn net_to_route_entry(net: Ipv4Net) -> Ipv4RouteEntry {
    Ipv4RouteEntry {
        destination: net.network().to_string(),
        subnet_mask: net.netmask().to_string(),
    }
}

/// Computes the exact `NEPacketTunnelNetworkSettings` routing & Fake-IP DNS configuration from `config.json`.
pub fn build_packet_tunnel_network_spec(data_dir: &Path) -> Result<PacketTunnelNetworkSpec> {
    let store = Store::open(data_dir)?;
    let cfg = store.snapshot();
    let env = detect_environment(&cfg);
    let opts = GeneratorOptions {
        include_tun_inbound: true,
        bind_local_inbounds: false,
        tun_subnet: "198.51.100.1/30".to_string(),
        mtu: 1400,
    };
    let kcfg = generate_kernel_config(&cfg, &env, data_dir, &opts)?;

    let (tun_net, mtu, effective_routes) = kcfg
        .inbounds
        .iter()
        .find(|ib| ib.r#type == "tun")
        .map(parse_tun_ipv4_config)
        .unwrap_or_else(|| {
            let def_net: Ipv4Net = "198.51.100.1/30".parse().unwrap();
            (
                def_net,
                1400,
                vec![
                    "0.0.0.0/1".parse().unwrap(),
                    "128.0.0.0/1".parse().unwrap(),
                ],
            )
        });

    let included_routes: Vec<Ipv4RouteEntry> =
        effective_routes.into_iter().map(net_to_route_entry).collect();
    let excluded_routes: Vec<Ipv4RouteEntry> = env
        .local_subnets
        .iter()
        .filter_map(|s| s.parse::<Ipv4Net>().ok())
        .map(net_to_route_entry)
        .collect();

    Ok(PacketTunnelNetworkSpec {
        tunnel_remote_address: "198.51.100.2".to_string(),
        ipv4_address: tun_net.addr().to_string(),
        ipv4_subnet_mask: tun_net.netmask().to_string(),
        mtu,
        dns_servers: vec!["198.51.100.2".to_string()],
        included_routes,
        excluded_routes,
    })
}

struct ActiveDataplane {
    outbounds: Arc<OutboundManager>,
    _dns: Arc<DnsEngine>,
    _router: Arc<Router>,
    ingress_tx: mpsc::Sender<Vec<u8>>,
    engine_task: JoinHandle<()>,
    egress_task: JoinHandle<()>,
}

impl ActiveDataplane {
    fn abort(&self) {
        self.engine_task.abort();
        self.egress_task.abort();
    }
}

pub type EgressCallback = Arc<dyn Fn(&[u8], i32) + Send + Sync + 'static>;

/// Low-memory pure-Rust iOS `NEPacketTunnelProvider` session (< 20 MB RSS footprint).
pub struct PacketTunnelSession {
    data_dir: PathBuf,
    rt: Runtime,
    egress_cb: EgressCallback,
    dataplane: Mutex<Option<ActiveDataplane>>,
    last_error: Mutex<String>,
}

impl PacketTunnelSession {
    pub fn start(data_dir: impl AsRef<Path>, egress_cb: EgressCallback) -> Result<Self> {
        let rt = RuntimeBuilder::new_multi_thread()
            .worker_threads(2)
            .thread_stack_size(512 * 1024)
            .thread_name("xy-ios-tun")
            .enable_all()
            .build()?;

        let session = Self {
            data_dir: data_dir.as_ref().to_path_buf(),
            rt,
            egress_cb,
            dataplane: Mutex::new(None),
            last_error: Mutex::new(String::new()),
        };
        session.reload()?;
        Ok(session)
    }

    pub fn reload(&self) -> Result<()> {
        let store = Store::open(&self.data_dir)?;
        let cfg = store.snapshot();
        let env = detect_environment(&cfg);
        let opts = GeneratorOptions {
            include_tun_inbound: true,
            bind_local_inbounds: false,
            tun_subnet: "198.51.100.1/30".to_string(),
            mtu: 1400,
        };
        let kcfg = generate_kernel_config(&cfg, &env, &self.data_dir, &opts)?;
        kcfg.validate()?;

        let (local_v4, mtu) = kcfg
            .inbounds
            .iter()
            .find(|ib| ib.r#type == "tun")
            .map(|ib| {
                let (net, m, _) = parse_tun_ipv4_config(ib);
                (net.addr(), m)
            })
            .unwrap_or((Ipv4Addr::new(198, 51, 100, 1), 1400));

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

        let (ingress_tx, ingress_rx) = mpsc::channel::<Vec<u8>>(512);
        let (egress_tx, mut egress_rx) = mpsc::channel::<Vec<u8>>(512);

        let ob_for_tun = Arc::clone(&outbounds);
        let rt_for_tun = Arc::clone(&router);
        let engine_task = self.rt.spawn(async move {
            run_tun_packet_engine(
                "tun-xyhomeip".to_string(),
                local_v4,
                mtu,
                ingress_rx,
                egress_tx,
                rt_for_tun,
                ob_for_tun,
                proc_mapper,
            )
            .await;
        });

        let cb = Arc::clone(&self.egress_cb);
        let egress_task = self.rt.spawn(async move {
            while let Some(pkt) = egress_rx.recv().await {
                if pkt.is_empty() {
                    continue;
                }
                let af = match pkt[0] >> 4 {
                    6 => libc::AF_INET6,
                    _ => libc::AF_INET,
                };
                cb(&pkt, af);
            }
        });

        let mut guard = self.dataplane.lock();
        if let Some(old) = guard.take() {
            old.abort();
        }
        *guard = Some(ActiveDataplane {
            outbounds,
            _dns: dns,
            _router: router,
            ingress_tx,
            engine_task,
            egress_task,
        });
        self.last_error.lock().clear();
        Ok(())
    }

    /// Pushes a raw IPv4/IPv6 packet read from `NEPacketTunnelProvider.packetFlow` into `smoltcp`.
    pub fn push_inbound_packet(&self, packet: &[u8]) -> bool {
        if packet.is_empty() {
            return false;
        }
        // Only feed IPv4 packets into the IPv4 smoltcp stack
        if (packet[0] >> 4) != 4 {
            return false;
        }
        let guard = self.dataplane.lock();
        if let Some(dp) = guard.as_ref() {
            dp.ingress_tx.try_send(packet.to_vec()).is_ok()
        } else {
            false
        }
    }

    pub fn snapshot(&self) -> TunnelRuntimeSnapshot {
        let guard = self.dataplane.lock();
        let err = self.last_error.lock().clone();
        if let Some(dp) = guard.as_ref() {
            TunnelRuntimeSnapshot {
                running: true,
                tun_active: true,
                vpn_permission_ready: true,
                memory_bytes: current_process_rss_bytes(),
                upload_total: dp.outbounds.tracker.total_upload.load(Ordering::Relaxed),
                download_total: dp.outbounds.tracker.total_download.load(Ordering::Relaxed),
                connections: dp.outbounds.tracker.snapshot(),
                last_error: err,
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
                last_error: err,
            }
        }
    }

    /// Handles `handleAppMessage:completionHandler:` JSON IPC calls from the container iOS App.
    pub fn handle_ipc_json(&self, req_json: &str) -> String {
        let parsed: Value = serde_json::from_str(req_json).unwrap_or_else(|_| json!({}));
        let op = parsed
            .get("op")
            .and_then(|v| v.as_str())
            .unwrap_or("snapshot");

        match op {
            "reload" => match self.reload() {
                Ok(()) => serde_json::to_string(&json!({
                    "ok": true,
                    "snapshot": self.snapshot()
                }))
                .unwrap_or_default(),
                Err(e) => {
                    *self.last_error.lock() = e.to_string();
                    serde_json::to_string(&json!({
                        "ok": false,
                        "error": e.to_string()
                    }))
                    .unwrap_or_default()
                }
            },
            "close_conn" => {
                let id = parsed
                    .get("id")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty());
                if let Some(dp) = self.dataplane.lock().as_ref() {
                    if let Some(cid) = id {
                        dp.outbounds.tracker.close_one(cid);
                    } else {
                        dp.outbounds.tracker.close_all();
                    }
                }
                serde_json::to_string(&json!({"ok": true})).unwrap_or_default()
            }
            _ => serde_json::to_string(&self.snapshot()).unwrap_or_default(),
        }
    }

    pub fn shutdown(&self) {
        if let Some(old) = self.dataplane.lock().take() {
            old.abort();
        }
    }
}

impl Drop for PacketTunnelSession {
    fn drop(&mut self) {
        self.shutdown();
    }
}

// ============================================================================
// C FFI Exports for `PacketTunnelProvider.m` (`NEPacketTunnelProvider`)
// ============================================================================

pub type CWritePacketFn = extern "C" fn(ctx: *mut c_void, data: *const u8, len: usize, af: c_int);

#[derive(Clone, Copy)]
struct SendCtx(*mut c_void);
unsafe impl Send for SendCtx {}
unsafe impl Sync for SendCtx {}

#[no_mangle]
pub unsafe extern "C" fn xy_tunnel_prepare_settings(data_dir: *const c_char) -> *mut c_char {
    if data_dir.is_null() {
        return std::ptr::null_mut();
    }
    let dir_str = CStr::from_ptr(data_dir).to_string_lossy();
    let res = match build_packet_tunnel_network_spec(Path::new(dir_str.as_ref())) {
        Ok(spec) => serde_json::to_string(&spec).unwrap_or_default(),
        Err(e) => serde_json::to_string(&json!({"error": e.to_string()})).unwrap_or_default(),
    };
    CString::new(res)
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub unsafe extern "C" fn xy_tunnel_start(
    data_dir: *const c_char,
    cb_ctx: *mut c_void,
    write_cb: Option<CWritePacketFn>,
) -> *mut PacketTunnelSession {
    if data_dir.is_null() {
        return std::ptr::null_mut();
    }
    let dir_str = CStr::from_ptr(data_dir).to_string_lossy().into_owned();
    let ctx_wrap = SendCtx(cb_ctx);
    let cb: EgressCallback = Arc::new(move |pkt: &[u8], af: i32| {
        let _ = &ctx_wrap;
        if let Some(f) = write_cb {
            f(ctx_wrap.0, pkt.as_ptr(), pkt.len(), af as c_int);
        }
    });

    match PacketTunnelSession::start(Path::new(&dir_str), cb) {
        Ok(sess) => Box::into_raw(Box::new(sess)),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn xy_tunnel_push_packet(
    handle: *mut PacketTunnelSession,
    data: *const u8,
    len: usize,
) -> c_int {
    if handle.is_null() || data.is_null() || len == 0 {
        return 0;
    }
    let sess = &*handle;
    let slice = std::slice::from_raw_parts(data, len);
    i32::from(sess.push_inbound_packet(slice))
}

#[no_mangle]
pub unsafe extern "C" fn xy_tunnel_ipc(
    handle: *mut PacketTunnelSession,
    req_json: *const c_char,
) -> *mut c_char {
    if handle.is_null() {
        return std::ptr::null_mut();
    }
    let sess = &*handle;
    let req_str = if req_json.is_null() {
        "{}".to_string()
    } else {
        CStr::from_ptr(req_json).to_string_lossy().into_owned()
    };
    let resp = sess.handle_ipc_json(&req_str);
    CString::new(resp)
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub unsafe extern "C" fn xy_tunnel_stop(handle: *mut PacketTunnelSession) {
    if !handle.is_null() {
        let sess = Box::from_raw(handle);
        sess.shutdown();
    }
}

#[no_mangle]
pub unsafe extern "C" fn xy_tunnel_free_string(s: *mut c_char) {
    if !s.is_null() {
        let _ = CString::from_raw(s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use xyhomeip_ios_core::clash_parser::parse_clash_subscription_full;
    use xyhomeip_ios_core::model::{new_id, ClashSubscription, Series};

    fn internet_checksum(data: &[u8]) -> u16 {
        let mut sum = 0u32;
        let mut i = 0;
        while i + 1 < data.len() {
            sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
            i += 2;
        }
        if i < data.len() {
            sum += (data[i] as u32) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn build_ipv4_udp_dns_query(qname: &str) -> Vec<u8> {
        let mut dns = vec![
            0x12, 0x34, // ID
            0x01, 0x00, // RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in qname.split('.') {
            dns.push(label.len() as u8);
            dns.extend_from_slice(label.as_bytes());
        }
        dns.push(0);
        dns.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

        let udp_len = (8 + dns.len()) as u16;
        let mut udp = Vec::with_capacity(udp_len as usize);
        udp.extend_from_slice(&54321u16.to_be_bytes());
        udp.extend_from_slice(&53u16.to_be_bytes());
        udp.extend_from_slice(&udp_len.to_be_bytes());
        udp.extend_from_slice(&0u16.to_be_bytes()); // UDP checksum optional in IPv4
        udp.extend_from_slice(&dns);

        let total_len = (20 + udp.len()) as u16;
        let mut ip = vec![
            0x45,
            0x00,
            (total_len >> 8) as u8,
            (total_len & 0xFF) as u8,
            0x00,
            0x01,
            0x00,
            0x00,
            64,
            17, // UDP
            0x00,
            0x00,
            198,
            51,
            100,
            1, // src: iOS TUN local IP
            198,
            51,
            100,
            2, // dst: iOS TUN DNS peer IP
        ];
        let csum = internet_checksum(&ip);
        ip[10] = (csum >> 8) as u8;
        ip[11] = (csum & 0xFF) as u8;
        ip.extend_from_slice(&udp);
        ip
    }

    #[test]
    fn packet_tunnel_engine_answers_fakeip_dns_and_handles_ipc_hot_reload() {
        let tmp = std::env::temp_dir().join(format!("xyhomeip-pt-test-{}", new_id("pt")));
        let store = Store::open(&tmp).expect("open store");

        let uri = "vless://00000000-0000-4000-8000-000000000001@198.51.100.10:443?security=reality&sni=example.com&fp=chrome&pbk=m1f5L7K4jR9x2Q8vN3pW6tY0zA1bC4dE7fG8hI9jK0A&sid=0102#HK\n";
        let (nodes, chunks, _, _) = parse_clash_subscription_full(uri, "csub-1").unwrap();
        store
            .update(|cfg| {
                cfg.tun_enabled = true;
                cfg.proxies.push(xyhomeip_ios_core::model::ResidentialProxy {
                    id: "res-1".to_string(),
                    name: "US-ISP".to_string(),
                    protocol: "socks5".to_string(),
                    server: "198.51.100.20".to_string(),
                    port: 1080,
                    ..Default::default()
                });
                cfg.series.push(Series {
                    id: "ser-ai".to_string(),
                    name: "OpenAI 模板".to_string(),
                    proxy_id: "res-1".to_string(),
                    backup_proxy_id: String::new(),
                    fail_mode: "strict".to_string(),
                    enabled: true,
                    apps: Vec::new(),
                    domains: vec!["chatgpt.com".to_string()],
                });
                cfg.clash.enabled = true;
                cfg.clash.subscriptions.push(ClashSubscription {
                    id: "csub-1".to_string(),
                    name: "Sub".to_string(),
                    node_count: nodes.len(),
                    selected_node_id: "__auto__".to_string(),
                    nodes,
                    rule_chunks: chunks,
                    ..Default::default()
                });
                Ok(())
            })
            .unwrap();

        let spec = build_packet_tunnel_network_spec(&tmp).expect("build spec");
        assert_eq!(spec.ipv4_address, "198.51.100.1");
        assert_eq!(spec.dns_servers, vec!["198.51.100.2"]);
        assert!(!spec.included_routes.is_empty());

        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let sess = PacketTunnelSession::start(
            &tmp,
            Arc::new(move |pkt, af| {
                if af == libc::AF_INET {
                    let _ = tx.send(pkt.to_vec());
                }
            }),
        )
        .expect("start packet tunnel session");

        let query_pkt = build_ipv4_udp_dns_query("chatgpt.com");
        assert!(sess.push_inbound_packet(&query_pkt));

        let reply = rx
            .recv_timeout(Duration::from_secs(3))
            .expect("should receive Fake-IP DNS reply packet from PacketTunnelSession");
        assert!(reply.len() > 28 + 16);
        assert_eq!(reply[9], 17); // UDP
        // Last 4 bytes of A-record DNS reply must be in Fake-IP 198.18.0.0/15!
        let tail_ip = Ipv4Addr::new(
            reply[reply.len() - 4],
            reply[reply.len() - 3],
            reply[reply.len() - 2],
            reply[reply.len() - 1],
        );
        assert_eq!(tail_ip.octets()[0], 198);
        assert!(tail_ip.octets()[1] == 18 || tail_ip.octets()[1] == 19);

        // Verify IPC snapshot & hot-reload
        let snap_json = sess.handle_ipc_json(r#"{"op":"snapshot"}"#);
        assert!(snap_json.contains("\"tun_active\":true"));
        let reload_json = sess.handle_ipc_json(r#"{"op":"reload"}"#);
        assert!(reload_json.contains("\"ok\":true"));

        sess.shutdown();
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
