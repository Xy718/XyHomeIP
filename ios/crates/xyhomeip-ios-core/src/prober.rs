use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tb_config::KernelConfig;
use tb_outbound::{OutboundManager, TargetAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::clash_parser::build_transit_outbound;
use crate::generator::clash_node_tag;
use crate::model::{
    build_clash_node_outbound, effective_transit_mode, is_clash_info_banner_node, urlencoding_decode,
    AppConfig, ClashNode, ResidentialProxy, APP_VERSION, DEFAULT_UPDATE_REPO, TRANSIT_MODE_AUTO,
    TRANSIT_MODE_CLASH, TRANSIT_MODE_CUSTOM,
};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProbeResult {
    pub success: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exit_ip: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub country: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub colo: String,
    #[serde(default)]
    pub latency_ms: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hint: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PurityAuditResult {
    pub success: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exit_ip: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub country: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub colo: String,
    #[serde(default)]
    pub latency_ms: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub asn: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub isp: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ip_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub purity_grade: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dns_country: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_consistent: Option<bool>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransitCandidate {
    pub name: String,
    pub uri: String,
    pub direct: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReleaseVersionInfo {
    pub version: String,
    pub tag_name: String,
    pub relation: String,
    pub is_latest: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub published_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub release_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub release_notes: String,
}

const HOSTING_KEYWORDS: &[&str] = &[
    "amazon",
    "aws",
    "digitalocean",
    "choopa",
    "vultr",
    "constant company",
    "linode",
    "akamai connected cloud",
    "hetzner",
    "ovh",
    "contabo",
    "leaseweb",
    "m247",
    "datacamp",
    "cdn77",
    "packethub",
    "cogent",
    "frantech",
    "buyvm",
    "racknerd",
    "cloudflare",
    "google cloud",
    "google llc",
    "microsoft corporation",
    "oracle",
    "alibaba",
    "aliyun",
    "tencent",
    "huawei cloud",
    "zenlayer",
    "gsl networks",
    "performive",
    "multacom",
    "psychz",
    "quadranet",
    "colocrossing",
    "hostroyale",
    "sharktech",
    "kamatera",
    "upcloud",
    "scaleway",
    "equinix",
    "datacenter",
    "data center",
    "hosting",
    "cloud",
    "vps",
    "dedicated",
    "server",
];

const RESIDENTIAL_ISP_KEYWORDS: &[&str] = &[
    "comcast",
    "xfinity",
    "at&t",
    "att ",
    "verizon",
    "charter",
    "spectrum",
    "cox ",
    "t-mobile",
    "tmobile",
    "frontier",
    "centurylink",
    "qwest",
    "lumen",
    "optimum",
    "altice",
    "cablevision",
    "windstream",
    "mediacom",
    "astound",
    "rcn",
    "bell canada",
    "rogers",
    "telus",
    "shaw",
    "videotron",
    "bt ",
    "british telecommunications",
    "virgin media",
    "sky uk",
    "talktalk",
    "vodafone",
    "deutsche telekom",
    "telefonica",
    "orange",
    "free sas",
    "proxad",
    "bouygues",
    "swisscom",
    "kpn",
    "ziggo",
    "telenor",
    "telia",
    "ntt",
    "ocn",
    "kddi",
    "softbank",
    "sony network",
    "j:com",
    "jupiter",
    "korea telecom",
    "kt ",
    "sk broadband",
    "lg uplus",
    "chunghwa",
    "hinet",
    "taiwan mobile",
    "far eastrans",
    "hkt",
    "pccw",
    "hong kong broadband",
    "hkbn",
    "smartone",
    "csl",
    "singtel",
    "starhub",
    "m1 ",
    "myrepublic",
    "telstra",
    "optus",
    "tpg",
    "telecom",
    "broadband",
    "cable",
    "fiber",
    "fibre",
    "communications",
];

const MOBILE_CARRIER_KEYWORDS: &[&str] = &[
    "t-mobile",
    "tmobile",
    "verizon wireless",
    "at&t mobility",
    "vodafone",
    "docomo",
    "rakuten mobile",
    "smartone",
    "csl",
    "ee limited",
    "three",
    "cellular",
    "wireless",
    "mobile",
    "mobility",
];

pub fn classify_asn_and_org(
    asn: &str,
    isp: &str,
    org: &str,
    upstream_type: &str,
    api_hosting: bool,
    api_proxy: bool,
    api_mobile: bool,
) -> (&'static str, &'static str, &'static str) {
    let combined = format!("{asn} {isp} {org}").trim().to_lowercase();
    let u_type = upstream_type.trim().to_lowercase();

    let matched_hosting = HOSTING_KEYWORDS.iter().any(|kw| combined.contains(kw));
    let matched_isp = RESIDENTIAL_ISP_KEYWORDS.iter().any(|kw| combined.contains(kw));
    let matched_mobile = MOBILE_CARRIER_KEYWORDS.iter().any(|kw| combined.contains(kw));

    if api_hosting || u_type == "hosting" || (matched_hosting && !matched_isp) {
        if api_proxy {
            ("hosting", "risk", "机房托管 / 公开代理特征 — 高风控风险")
        } else {
            ("hosting", "risk", "机房 / 云服务器 ASN — 非原生家宽")
        }
    } else if api_mobile || matched_mobile {
        ("cellular", "clean", "原生移动蜂窝网络 ISP")
    } else if u_type == "isp" || matched_isp {
        if api_proxy {
            ("isp", "normal", "住宅宽带运营商 — 含共享代理标记")
        } else {
            ("isp", "clean", "原生住宅宽带 ISP")
        }
    } else if matches!(u_type.as_str(), "business" | "education" | "government") {
        if api_proxy {
            ("business", "risk", "企业网络 — 含公开代理标记")
        } else {
            ("business", "normal", "商业 / 机构专线网络")
        }
    } else if !combined.is_empty() {
        if api_proxy {
            ("business", "risk", "检测到共享代理标记")
        } else {
            ("business", "normal", "常规商业宽带 ASN")
        }
    } else {
        ("unknown", "normal", "未能识别 ASN 运营商类型")
    }
}

#[allow(deprecated)]
fn tls_connector() -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(cfg))
}

#[derive(Debug)]
pub struct SimpleHttpResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: String,
}

async fn http_get_over_stream<S>(
    stream: S,
    use_tls: bool,
    host: &str,
    path_and_query: &str,
    user_agent: &str,
) -> Result<SimpleHttpResponse>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let req_text = format!(
        "GET {path_and_query} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {user_agent}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );

    let mut raw_buf = Vec::with_capacity(8192);
    if use_tls {
        let connector = tls_connector();
        let sni = ServerName::try_from(host.to_string())
            .map_err(|_| anyhow::anyhow!("invalid TLS server name {host}"))?;
        let mut tls_stream = connector.connect(sni, stream).await?;
        tls_stream.write_all(req_text.as_bytes()).await?;
        tls_stream.flush().await?;
        read_bounded(&mut tls_stream, &mut raw_buf, 8 * 1024 * 1024).await?;
    } else {
        let mut plain = stream;
        plain.write_all(req_text.as_bytes()).await?;
        plain.flush().await?;
        read_bounded(&mut plain, &mut raw_buf, 8 * 1024 * 1024).await?;
    }

    parse_http1_response(&raw_buf)
}

async fn read_bounded<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    dst: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<()> {
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if dst.len() + n > max_bytes {
            dst.extend_from_slice(&chunk[..max_bytes - dst.len()]);
            break;
        }
        dst.extend_from_slice(&chunk[..n]);
    }
    Ok(())
}

fn parse_http1_response(raw: &[u8]) -> Result<SimpleHttpResponse> {
    let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        bail!("HTTP 响应头部不完整");
    };
    let hdr_str = String::from_utf8_lossy(&raw[..hdr_end]);
    let mut lines = hdr_str.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if status == 0 {
        bail!("无效的 HTTP 状态行");
    }

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
    }

    let body_bytes = &raw[hdr_end + 4..];
    let decoded_body = if headers
        .get("transfer-encoding")
        .map(|v| v.to_lowercase().contains("chunked"))
        .unwrap_or(false)
    {
        decode_chunked_body(body_bytes)
    } else {
        body_bytes.to_vec()
    };

    Ok(SimpleHttpResponse {
        status,
        headers,
        body: String::from_utf8_lossy(&decoded_body).into_owned(),
    })
}

fn decode_chunked_body(mut buf: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
        let len_str = String::from_utf8_lossy(&buf[..pos]);
        let hex_part = len_str.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(hex_part, 16) else {
            break;
        };
        buf = &buf[pos + 2..];
        if chunk_len == 0 || buf.len() < chunk_len {
            break;
        }
        out.extend_from_slice(&buf[..chunk_len]);
        buf = &buf[chunk_len..];
        if buf.starts_with(b"\r\n") {
            buf = &buf[2..];
        }
    }
    out
}

async fn http_get_via_outbound(
    ob_mgr: &Arc<OutboundManager>,
    outbound_tag: &str,
    raw_url: &str,
    user_agent: &str,
    max_wait: Duration,
) -> Result<SimpleHttpResponse> {
    let mut cur_url = raw_url.to_string();
    for _ in 0..4 {
        let u = url::Url::parse(&cur_url)?;
        let use_tls = u.scheme().eq_ignore_ascii_case("https");
        let host = u
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("URL missing host"))?
            .to_string();
        let port = u.port().unwrap_or(if use_tls { 443 } else { 80 });
        let mut path = u.path().to_string();
        if path.is_empty() {
            path = "/".to_string();
        }
        if let Some(q) = u.query() {
            path.push('?');
            path.push_str(q);
        }

        let target = if let Ok(ip) = host.parse() {
            TargetAddr::from_socket_addr(std::net::SocketAddr::new(ip, port))
        } else {
            TargetAddr::new(host.clone(), port)
        };

        let resp = timeout(max_wait, async {
            let (stream, _) = ob_mgr.dial_tcp_with_chain(outbound_tag, &target).await?;
            http_get_over_stream(stream, use_tls, &host, &path, user_agent).await
        })
        .await
        .map_err(|_| anyhow::anyhow!("连接超时"))??;

        if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = resp.headers.get("location") {
                let resolved = u
                    .join(loc)
                    .map(|nu| nu.to_string())
                    .unwrap_or_else(|_| loc.clone());
                cur_url = resolved;
                continue;
            }
        }
        return Ok(resp);
    }
    bail!("重定向次数过多")
}

pub async fn http_get_direct_or_proxy(
    raw_url: &str,
    user_agent: &str,
    fallback_ob: Option<(&Arc<OutboundManager>, &str)>,
) -> Result<SimpleHttpResponse> {
    if let Ok(resp) = timeout(Duration::from_secs(10), http_get_direct_once(raw_url, user_agent))
        .await
        .unwrap_or_else(|_| Err(anyhow::anyhow!("timeout")))
    {
        if (200..300).contains(&resp.status) {
            return Ok(resp);
        }
    }
    if let Some((mgr, tag)) = fallback_ob {
        let resp = http_get_via_outbound(mgr, tag, raw_url, user_agent, Duration::from_secs(12))
            .await?;
        if (200..300).contains(&resp.status) {
            return Ok(resp);
        }
        bail!("服务器返回 HTTP {}", resp.status);
    }
    let resp = timeout(Duration::from_secs(12), http_get_direct_once(raw_url, user_agent))
        .await
        .map_err(|_| anyhow::anyhow!("请求超时"))??;
    if !(200..300).contains(&resp.status) {
        bail!("服务器返回 HTTP {}", resp.status);
    }
    Ok(resp)
}

async fn http_get_direct_once(raw_url: &str, user_agent: &str) -> Result<SimpleHttpResponse> {
    let mut cur_url = raw_url.to_string();
    for _ in 0..4 {
        let u = url::Url::parse(&cur_url)?;
        let use_tls = u.scheme().eq_ignore_ascii_case("https");
        let host = u
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("URL 缺少主机"))?
            .to_string();
        let port = u.port().unwrap_or(if use_tls { 443 } else { 80 });
        let mut path = u.path().to_string();
        if path.is_empty() {
            path = "/".to_string();
        }
        if let Some(q) = u.query() {
            path.push('?');
            path.push_str(q);
        }
        let stream = TcpStream::connect((host.as_str(), port)).await?;
        let resp = http_get_over_stream(stream, use_tls, &host, &path, user_agent).await?;
        if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = resp.headers.get("location") {
                cur_url = u
                    .join(loc)
                    .map(|nu| nu.to_string())
                    .unwrap_or_else(|_| loc.clone());
                continue;
            }
        }
        return Ok(resp);
    }
    bail!("重定向次数过多")
}

/// Builds a lightweight isolated `OutboundManager` to probe a single residential proxy (including its 2-hop transit!).
pub fn build_residential_probe_manager(
    proxy: &ResidentialProxy,
    cfg: &AppConfig,
    phys_nic: &str,
    override_transit_node: Option<&ClashNode>,
) -> Result<(Arc<OutboundManager>, String, bool)> {
    let mut outbounds: Vec<Value> = vec![json!({
        "type": "direct",
        "tag": "direct-nic",
        "bind_interface": phys_nic
    })];

    let mut detour_tag: Option<String> = None;
    let eff_mode = effective_transit_mode(proxy);

    if let Some(explicit_node) = override_transit_node {
        let t_tag = clash_node_tag(&explicit_node.id);
        let ob_map = build_clash_node_outbound(explicit_node, &t_tag, phys_nic)?;
        outbounds.push(serde_json::to_value(ob_map)?);
        detour_tag = Some(t_tag);
    } else {
        match eff_mode {
            TRANSIT_MODE_CUSTOM => {
                if let Some(tob) =
                    build_transit_outbound(&proxy.transit_uri, "transit-custom", phys_nic)?
                {
                    outbounds.push(serde_json::to_value(tob)?);
                    detour_tag = Some("transit-custom".to_string());
                }
            }
            TRANSIT_MODE_AUTO => {
                let chosen = cfg
                    .clash
                    .nodes
                    .iter()
                    .find(|n| !proxy.auto_transit_node_id.is_empty() && n.id == proxy.auto_transit_node_id)
                    .or_else(|| crate::generator::resolve_active_clash_node(cfg));
                if let Some(n) = chosen {
                    let t_tag = clash_node_tag(&n.id);
                    if let Ok(ob_map) = build_clash_node_outbound(n, &t_tag, phys_nic) {
                        outbounds.push(serde_json::to_value(ob_map)?);
                        detour_tag = Some(t_tag);
                    }
                }
            }
            TRANSIT_MODE_CLASH => {
                if let Some(n) = crate::generator::resolve_active_clash_node(cfg) {
                    let t_tag = clash_node_tag(&n.id);
                    if let Ok(ob_map) = build_clash_node_outbound(n, &t_tag, phys_nic) {
                        outbounds.push(serde_json::to_value(ob_map)?);
                        detour_tag = Some(t_tag);
                    }
                }
            }
            _ => {}
        }
    }

    let has_transit = detour_tag.is_some();
    let proto = proxy.protocol.trim().to_lowercase();
    let mut rob = serde_json::Map::new();
    if proto == "http" || proto == "https" {
        rob.insert("type".to_string(), json!("http"));
        if proto == "https" {
            rob.insert(
                "tls".to_string(),
                json!({"enabled": true, "server_name": proxy.server.trim()}),
            );
        }
    } else {
        rob.insert("type".to_string(), json!("socks"));
        rob.insert("version".to_string(), json!("5"));
    }
    rob.insert("tag".to_string(), json!("probe-res"));
    rob.insert("server".to_string(), json!(proxy.server.trim()));
    rob.insert("server_port".to_string(), json!(proxy.port));
    if !proxy.username.is_empty() {
        rob.insert("username".to_string(), json!(proxy.username));
        rob.insert("password".to_string(), json!(proxy.password));
    }
    if let Some(dt) = detour_tag {
        rob.insert("detour".to_string(), json!(dt));
    } else if !phys_nic.is_empty() {
        rob.insert("bind_interface".to_string(), json!(phys_nic));
    }
    outbounds.push(Value::Object(rob));

    let kcfg = KernelConfig::from_json_str(&serde_json::to_string(&json!({
        "outbounds": outbounds
    }))?)?;
    let mgr = OutboundManager::from_kernel_config(&kcfg)?;
    Ok((mgr, "probe-res".to_string(), has_transit))
}

pub async fn probe_residential_proxy(
    proxy: &ResidentialProxy,
    cfg: &AppConfig,
    phys_nic: &str,
    override_transit_node: Option<&ClashNode>,
) -> ProbeResult {
    let (mgr, tag, has_transit) =
        match build_residential_probe_manager(proxy, cfg, phys_nic, override_transit_node) {
            Ok(v) => v,
            Err(e) => {
                return ProbeResult {
                    success: false,
                    error: e.to_string(),
                    ..ProbeResult::default()
                }
            }
        };

    let started = Instant::now();
    for url in [
        "https://1.1.1.1/cdn-cgi/trace",
        "https://www.cloudflare.com/cdn-cgi/trace",
    ] {
        if let Ok(resp) = http_get_via_outbound(
            &mgr,
            &tag,
            url,
            "Mozilla/5.0",
            Duration::from_secs(if has_transit { 9 } else { 7 }),
        )
        .await
        {
            if (200..300).contains(&resp.status) {
                let mut exit_ip = String::new();
                let mut country = String::new();
                let mut colo = String::new();
                for line in resp.body.lines() {
                    if let Some((k, v)) = line.split_once('=') {
                        match k.trim() {
                            "ip" => exit_ip = v.trim().to_string(),
                            "loc" => country = v.trim().to_uppercase(),
                            "colo" => colo = v.trim().to_uppercase(),
                            _ => {}
                        }
                    }
                }
                if !exit_ip.is_empty() {
                    return ProbeResult {
                        success: true,
                        exit_ip,
                        country,
                        colo,
                        latency_ms: started.elapsed().as_millis().max(1) as i64,
                        error: String::new(),
                        hint: String::new(),
                    };
                }
            }
        }
    }

    let hint = if has_transit {
        format!(
            "双跳探测超时或被前置节点拦截 {} 端口，建议切换智能优选前置或核查家宽账密",
            proxy.port
        )
    } else {
        "直连探测超时，海外家宽节点通常需要开启前置跳板".to_string()
    };
    ProbeResult {
        success: false,
        latency_ms: -1,
        error: hint.clone(),
        hint,
        ..ProbeResult::default()
    }
}

pub async fn audit_residential_purity(
    proxy: &ResidentialProxy,
    cfg: &AppConfig,
    phys_nic: &str,
) -> PurityAuditResult {
    let base = probe_residential_proxy(proxy, cfg, phys_nic, None).await;
    if !base.success || base.exit_ip.is_empty() {
        return PurityAuditResult {
            success: false,
            latency_ms: base.latency_ms,
            error: if base.error.is_empty() {
                "节点不可达，无法完成纯净度体检".to_string()
            } else {
                base.error
            },
            ..PurityAuditResult::default()
        };
    }

    let Ok((mgr, tag, _)) = build_residential_probe_manager(proxy, cfg, phys_nic, None) else {
        return PurityAuditResult {
            success: true,
            exit_ip: base.exit_ip,
            country: base.country,
            colo: base.colo,
            latency_ms: base.latency_ms,
            ip_type: "unknown".to_string(),
            purity_grade: "normal".to_string(),
            summary: "出口连通正常".to_string(),
            ..PurityAuditResult::default()
        };
    };

    let meta_url = format!("https://ipwho.is/{}", base.exit_ip);
    let mgr_dns = Arc::clone(&mgr);
    let tag_dns = tag.clone();

    let (meta_res, dns_res) = tokio::join!(
        http_get_via_outbound(&mgr, &tag, &meta_url, "Mozilla/5.0", Duration::from_secs(6)),
        http_get_via_outbound(
            &mgr_dns,
            &tag_dns,
            "http://edns.ip-api.com/json",
            "Mozilla/5.0",
            Duration::from_secs(5)
        )
    );

    let mut asn = String::new();
    let mut isp = String::new();
    let mut org = String::new();
    let mut u_type = String::new();
    let mut country = base.country.clone();
    let mut is_hosting = false;
    let mut is_proxy = false;

    if let Ok(resp) = meta_res {
        if let Ok(val) = serde_json::from_str::<Value>(&resp.body) {
            if country.is_empty() {
                country = val
                    .get("country_code")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_uppercase();
            }
            if let Some(conn) = val.get("connection") {
                if let Some(n) = conn.get("asn").and_then(|v| v.as_u64()) {
                    asn = format!("AS{n}");
                }
                isp = conn
                    .get("isp")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                org = conn
                    .get("org")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                u_type = conn
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
            }
            if let Some(sec) = val.get("security") {
                is_hosting = sec.get("hosting").and_then(|v| v.as_bool()).unwrap_or(false);
                is_proxy = sec.get("proxy").and_then(|v| v.as_bool()).unwrap_or(false)
                    || sec.get("vpn").and_then(|v| v.as_bool()).unwrap_or(false)
                    || sec.get("tor").and_then(|v| v.as_bool()).unwrap_or(false);
            }
        }
    }

    if isp.is_empty() && !org.is_empty() {
        isp = org.clone();
    }
    let is_mobile = MOBILE_CARRIER_KEYWORDS
        .iter()
        .any(|kw| isp.to_lowercase().contains(kw));

    let mut dns_country = String::new();
    if let Ok(resp) = dns_res {
        if let Ok(val) = serde_json::from_str::<Value>(&resp.body) {
            dns_country = val
                .get("dns")
                .and_then(|d| d.get("geo"))
                .and_then(|v| v.as_str())
                .map(|g| {
                    g.split('-')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_uppercase()
                })
                .unwrap_or_default();
        }
    }
    let dns_consistent = if !country.is_empty() && !dns_country.is_empty() {
        Some(country == dns_country || (country == "GB" && dns_country == "UK"))
    } else {
        None
    };

    let (ip_type, grade, summary) =
        classify_asn_and_org(&asn, &isp, &org, &u_type, is_hosting, is_proxy, is_mobile);

    PurityAuditResult {
        success: true,
        exit_ip: base.exit_ip,
        country,
        colo: base.colo,
        latency_ms: base.latency_ms,
        asn,
        isp,
        ip_type: ip_type.to_string(),
        purity_grade: grade.to_string(),
        dns_country,
        dns_consistent,
        summary: summary.to_string(),
        error: String::new(),
    }
}

pub async fn test_clash_nodes_stream<F>(
    targets: &[ClashNode],
    phys_nic: &str,
    on_result: F,
) -> Result<HashMap<String, i64>>
where
    F: Fn(&str, i64) + Send + Sync + 'static,
{
    let mut outbounds: Vec<Value> = vec![json!({
        "type": "direct",
        "tag": "direct-nic",
        "bind_interface": phys_nic
    })];
    let mut node_tags: Vec<(String, String)> = Vec::new();

    for n in targets {
        if is_clash_info_banner_node(&n.name) {
            continue;
        }
        let tag = clash_node_tag(&n.id);
        if let Ok(ob_map) = build_clash_node_outbound(n, &tag, phys_nic) {
            outbounds.push(serde_json::to_value(ob_map)?);
            node_tags.push((n.id.clone(), tag));
        }
    }
    if node_tags.is_empty() {
        return Ok(HashMap::new());
    }

    let kcfg = KernelConfig::from_json_str(&serde_json::to_string(&json!({
        "outbounds": outbounds
    }))?)?;
    let mgr = OutboundManager::from_kernel_config(&kcfg)?;
    let sem = Arc::new(Semaphore::new(12));
    let cb = Arc::new(on_result);

    let mut handles = Vec::with_capacity(node_tags.len());
    for (node_id, tag) in node_tags {
        let mgr_c = Arc::clone(&mgr);
        let sem_c = Arc::clone(&sem);
        let cb_c = Arc::clone(&cb);
        handles.push(tokio::spawn(async move {
            let _permit = sem_c.acquire_owned().await;
            let lat = match timeout(
                Duration::from_secs(6),
                mgr_c.probe_outbound_https_delay(&tag),
            )
            .await
            {
                Ok(Ok(ms)) if ms > 0 => ms as i64,
                _ => -1,
            };
            cb_c(&node_id, lat);
            (node_id, lat)
        }));
    }

    let mut results = HashMap::new();
    for h in handles {
        if let Ok((id, lat)) = h.await {
            results.insert(id, lat);
        }
    }
    Ok(results)
}

pub fn extract_carriers_from_clash_nodes(nodes: &[ClashNode]) -> Vec<TransitCandidate> {
    let mut out = Vec::new();
    for n in nodes {
        if n.uri.trim().is_empty() || is_clash_info_banner_node(&n.name) {
            continue;
        }
        let ln = n.name.to_lowercase();
        let ls = n.server.to_lowercase();
        let direct = !ln.contains("bgp")
            && !ln.contains("中转")
            && !ls.contains("relay")
            && !ls.contains("transit")
            && !ls.contains("mirror.");
        out.push(TransitCandidate {
            name: n.name.clone(),
            uri: n.uri.clone(),
            direct,
        });
    }
    out.sort_by_key(|c| !c.direct);
    out
}

pub async fn fetch_subscription_url(
    raw_url: &str,
    fallback_ob: Option<(&Arc<OutboundManager>, &str)>,
) -> Result<(String, String, String)> {
    let u = url::Url::parse(raw_url).map_err(|_| anyhow::anyhow!("订阅链接必须是 http:// 或 https://"))?;
    if !matches!(u.scheme(), "http" | "https") {
        bail!("订阅链接必须是 http:// 或 https://");
    }

    let resp = http_get_direct_or_proxy(
        raw_url,
        "clash-verge/v2.0.4 mihomo/1.18.0",
        fallback_ob,
    )
    .await
    .context("拉取订阅失败")?;

    let cd_name = resp
        .headers
        .get("content-disposition")
        .map(|cd| parse_content_disposition_filename(cd))
        .unwrap_or_default();
    let userinfo = resp
        .headers
        .get("subscription-userinfo")
        .cloned()
        .unwrap_or_default();
    Ok((resp.body, cd_name, userinfo))
}

fn parse_content_disposition_filename(cd: &str) -> String {
    for part in cd.split(';') {
        let p = part.trim();
        let lower = p.to_lowercase();
        if lower.starts_with("filename*=") {
            let mut v = &p["filename*=".len()..];
            if let Some(idx) = v.find("''") {
                v = &v[idx + 2..];
            }
            let dec = urlencoding_decode(v.trim_matches(['"', '\'', ' ']));
            if !dec.is_empty() {
                return dec.trim_end_matches(".yaml").trim_end_matches(".yml").to_string();
            }
        } else if lower.starts_with("filename=") {
            let v = p["filename=".len()..].trim_matches(['"', '\'', ' ']);
            if !v.is_empty() {
                return v.trim_end_matches(".yaml").trim_end_matches(".yml").to_string();
            }
        }
    }
    String::new()
}

pub async fn check_github_releases(
    fallback_ob: Option<(&Arc<OutboundManager>, &str)>,
) -> Result<Vec<ReleaseVersionInfo>> {
    let ua = format!("XyHomeIP-iOS/{APP_VERSION}");
    let api_url = format!("https://api.github.com/repos/{DEFAULT_UPDATE_REPO}/releases?per_page=10");
    if let Ok(resp) = http_get_direct_or_proxy(&api_url, &ua, fallback_ob).await {
        if let Ok(arr) = serde_json::from_str::<Vec<Value>>(&resp.body) {
            let mut list = Vec::new();
            for (idx, item) in arr.iter().enumerate() {
                if item.get("draft").and_then(|v| v.as_bool()).unwrap_or(false) {
                    continue;
                }
                let tag = item
                    .get("tag_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let ver = tag.trim_start_matches('v').to_string();
                if ver.is_empty() {
                    continue;
                }
                let rel = compare_semver(&ver, APP_VERSION);
                list.push(ReleaseVersionInfo {
                    version: ver,
                    tag_name: tag,
                    relation: rel.to_string(),
                    is_latest: idx == 0,
                    published_at: item
                        .get("published_at")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .chars()
                        .take(10)
                        .collect(),
                    release_url: item
                        .get("html_url")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    release_notes: item
                        .get("body")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                });
            }
            if !list.is_empty() {
                return Ok(list);
            }
        }
    }

    // Atom fallback when GitHub REST API is anonymously rate-limited
    let atom_url = format!("https://github.com/{DEFAULT_UPDATE_REPO}/releases.atom");
    let resp = http_get_direct_or_proxy(&atom_url, &ua, fallback_ob).await?;
    let mut list = Vec::new();
    for (idx, chunk) in resp.body.split("<entry>").skip(1).take(10).enumerate() {
        if let Some(tag_pos) = chunk.find("/releases/tag/") {
            let rest = &chunk[tag_pos + "/releases/tag/".len()..];
            let end = rest.find(['"', '<', '\'']).unwrap_or(rest.len());
            let tag = rest[..end].trim().to_string();
            let ver = tag.trim_start_matches('v').to_string();
            if !ver.is_empty() {
                list.push(ReleaseVersionInfo {
                    relation: compare_semver(&ver, APP_VERSION).to_string(),
                    version: ver,
                    release_url: format!("https://github.com/{DEFAULT_UPDATE_REPO}/releases/tag/{tag}"),
                    tag_name: tag,
                    is_latest: idx == 0,
                    published_at: String::new(),
                    release_notes: String::new(),
                });
            }
        }
    }
    Ok(list)
}

pub fn compare_semver(candidate: &str, current: &str) -> &'static str {
    let parse = |s: &str| -> (u32, u32, u32) {
        let mut it = s
            .trim_start_matches('v')
            .split(['.', '-'])
            .map(|x| x.parse::<u32>().unwrap_or(0));
        (
            it.next().unwrap_or(0),
            it.next().unwrap_or(0),
            it.next().unwrap_or(0),
        )
    };
    let a = parse(candidate);
    let b = parse(current);
    if a > b {
        "newer"
    } else if a == b {
        "current"
    } else {
        "older"
    }
}
