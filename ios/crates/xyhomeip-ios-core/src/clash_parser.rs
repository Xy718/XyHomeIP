use std::collections::HashMap;
use std::net::IpAddr;

use anyhow::{bail, Result};
use base64::Engine as _;
use ipnet::Ipv4Net;
use regex::Regex;
use serde_json::{json, Value};

use crate::cn_domains::{canonical_host_fast, expand_keyword_for_wire, normalize_idn_domain};
use crate::model::{
    effective_cn_domains, format_byte_size, format_unix_ymd, new_id, urlencoding_decode,
    ClashConfig, ClashCustomRule, ClashNode, ClashRuleChunk, ClashRuleItem,
};

pub fn normalize_reality_short_id(raw: &str) -> String {
    let mut s = raw.trim();
    if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        s = rest;
    }
    if s.is_empty()
        || s == "~"
        || s.eq_ignore_ascii_case("null")
        || s.eq_ignore_ascii_case("none")
        || s.eq_ignore_ascii_case("nil")
        || s.len() > 16
        || !s.chars().all(|c| c.is_ascii_hexdigit())
    {
        return String::new();
    }
    if s.len() % 2 == 1 {
        format!("0{}", s.to_lowercase())
    } else {
        s.to_lowercase()
    }
}

pub fn normalize_vless_flow(raw: &str) -> String {
    if raw.trim().eq_ignore_ascii_case("xtls-rprx-vision") {
        "xtls-rprx-vision".to_string()
    } else {
        String::new()
    }
}

pub fn normalize_utls_fingerprint(raw: &str) -> String {
    let s = raw.trim().to_lowercase();
    if s.is_empty() || s == "~" || s == "null" || s == "none" || s == "nil" {
        return String::new();
    }
    match s.as_str() {
        "chrome" | "firefox" | "edge" | "safari" | "360" | "qq" | "ios" | "android"
        | "random" | "randomized" => s,
        _ => "chrome".to_string(),
    }
}

pub fn sanitize_singbox_outbound(ob: &mut HashMap<String, Value>) {
    let typ = ob
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let srv = ob
        .get("server")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    if typ == "vless" {
        if let Some(flow_val) = ob.get("flow").and_then(|v| v.as_str()) {
            let norm = normalize_vless_flow(flow_val);
            if norm.is_empty() {
                ob.remove("flow");
            } else {
                ob.insert("flow".to_string(), Value::String(norm));
            }
        }
    }

    if let Some(obfs_obj) = ob.get("obfs").and_then(|v| v.as_object()) {
        let pw = obfs_obj
            .get("password")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if pw.is_empty() || pw == "~" || pw.eq_ignore_ascii_case("null") {
            ob.remove("obfs");
        }
    }

    if let Some(Value::Object(tls_obj)) = ob.get_mut("tls") {
        if let Some(sn) = tls_obj
            .get("server_name")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
        {
            if (sn.is_empty() || sn == "~" || sn.eq_ignore_ascii_case("null")) && !srv.is_empty() {
                tls_obj.insert("server_name".to_string(), Value::String(srv));
            }
        }

        if let Some(fp) = tls_obj
            .get("utls")
            .and_then(|v| v.as_object())
            .and_then(|u| u.get("fingerprint"))
            .and_then(|v| v.as_str())
            .map(normalize_utls_fingerprint)
        {
            if fp.is_empty() {
                tls_obj.remove("utls");
            } else if let Some(Value::Object(u)) = tls_obj.get_mut("utls") {
                u.insert("fingerprint".to_string(), Value::String(fp));
            }
        }

        let mut need_default_utls = false;
        if let Some(Value::Object(real_obj)) = tls_obj.get_mut("reality") {
            let pbk = real_obj
                .get("public_key")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if pbk.is_empty() || pbk == "~" || pbk.eq_ignore_ascii_case("null") {
                tls_obj.remove("reality");
            } else {
                let sid = real_obj
                    .get("short_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                real_obj.insert(
                    "short_id".to_string(),
                    Value::String(normalize_reality_short_id(sid)),
                );
                need_default_utls = !tls_obj.contains_key("utls");
            }
        }
        if need_default_utls {
            tls_obj.insert(
                "utls".to_string(),
                json!({"enabled": true, "fingerprint": "chrome"}),
            );
        }
    }
}

pub fn decode_base64_flexible(raw: &str) -> Option<String> {
    let clean: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.is_empty() {
        return None;
    }
    for engine in [
        base64::engine::general_purpose::URL_SAFE_NO_PAD,
        base64::engine::general_purpose::URL_SAFE,
        base64::engine::general_purpose::STANDARD_NO_PAD,
        base64::engine::general_purpose::STANDARD,
    ] {
        if let Ok(bytes) = engine.decode(&clean) {
            if let Ok(s) = String::from_utf8(bytes) {
                return Some(s);
            }
        }
    }
    // Retry with '=' padding aligned to 4
    let rem = clean.len() % 4;
    if rem != 0 {
        let padded = format!("{clean}{}", "=".repeat(4 - rem));
        for engine in [
            base64::engine::general_purpose::URL_SAFE,
            base64::engine::general_purpose::STANDARD,
        ] {
            if let Ok(bytes) = engine.decode(&padded) {
                if let Ok(s) = String::from_utf8(bytes) {
                    return Some(s);
                }
            }
        }
    }
    None
}

pub fn build_transit_outbound(
    uri_str: &str,
    tag: &str,
    phys_nic: &str,
) -> Result<Option<HashMap<String, Value>>> {
    let raw = uri_str.trim();
    if raw.is_empty() {
        return Ok(None);
    }

    if raw.to_lowercase().starts_with("ss://") {
        let mut base = HashMap::new();
        base.insert("tag".to_string(), Value::String(tag.to_string()));
        if !phys_nic.trim().is_empty() {
            base.insert(
                "bind_interface".to_string(),
                Value::String(phys_nic.trim().to_string()),
            );
        }
        parse_ss_outbound(raw, &mut base)?;
        return Ok(Some(base));
    }

    let u = url::Url::parse(raw).map_err(|e| anyhow::anyhow!("前置节点链接解析失败: {e}"))?;
    let scheme = u.scheme().to_lowercase();
    let mut base = HashMap::new();
    base.insert("tag".to_string(), Value::String(tag.to_string()));
    if !phys_nic.trim().is_empty() {
        base.insert(
            "bind_interface".to_string(),
            Value::String(phys_nic.trim().to_string()),
        );
    }

    let query_map: HashMap<String, String> = u
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let qget = |k: &str| query_map.get(k).map(|s| s.as_str()).unwrap_or("");
    let host = u
        .host_str()
        .unwrap_or("")
        .trim_matches(['[', ']'])
        .to_string();

    match scheme.as_str() {
        "socks5" | "socks5h" | "socks" => {
            let port = u
                .port()
                .ok_or_else(|| anyhow::anyhow!("socks5 前置节点缺少主机或端口"))?;
            if host.is_empty() {
                bail!("socks5 前置节点缺少主机或端口");
            }
            base.insert("type".to_string(), json!("socks"));
            base.insert("server".to_string(), json!(host));
            base.insert("server_port".to_string(), json!(port));
            base.insert("version".to_string(), json!("5"));
            if !u.username().is_empty() {
                base.insert(
                    "username".to_string(),
                    json!(urlencoding_decode(u.username())),
                );
                if let Some(pw) = u.password() {
                    base.insert("password".to_string(), json!(urlencoding_decode(pw)));
                }
            }
            Ok(Some(base))
        }
        "http" | "https" => {
            let port = u
                .port()
                .unwrap_or(if scheme == "https" { 443 } else { 80 });
            if host.is_empty() {
                bail!("http 前置节点缺少主机");
            }
            base.insert("type".to_string(), json!("http"));
            base.insert("server".to_string(), json!(host));
            base.insert("server_port".to_string(), json!(port));
            if !u.username().is_empty() {
                base.insert(
                    "username".to_string(),
                    json!(urlencoding_decode(u.username())),
                );
                if let Some(pw) = u.password() {
                    base.insert("password".to_string(), json!(urlencoding_decode(pw)));
                }
            }
            if scheme == "https" {
                base.insert(
                    "tls".to_string(),
                    json!({"enabled": true, "server_name": host}),
                );
            }
            Ok(Some(base))
        }
        "trojan" => {
            let port = u
                .port()
                .ok_or_else(|| anyhow::anyhow!("trojan 链接缺少密码、主机或端口"))?;
            if host.is_empty() || u.username().is_empty() {
                bail!("trojan 链接缺少密码、主机或端口");
            }
            let mut sni = qget("sni").to_string();
            if sni.is_empty() {
                sni = qget("peer").to_string();
            }
            if sni.is_empty() {
                sni = host.clone();
            }
            base.insert("type".to_string(), json!("trojan"));
            base.insert("server".to_string(), json!(host));
            base.insert("server_port".to_string(), json!(port));
            base.insert(
                "password".to_string(),
                json!(urlencoding_decode(u.username())),
            );
            base.insert(
                "tls".to_string(),
                json!({
                    "enabled": true,
                    "server_name": sni,
                    "insecure": qget("allowInsecure") == "1" || qget("insecure") == "1"
                }),
            );
            Ok(Some(base))
        }
        "vless" => {
            let port = u
                .port()
                .ok_or_else(|| anyhow::anyhow!("vless 链接缺少 UUID、主机或端口"))?;
            if host.is_empty() || u.username().is_empty() {
                bail!("vless 链接缺少 UUID、主机或端口");
            }
            base.insert("type".to_string(), json!("vless"));
            base.insert("server".to_string(), json!(host));
            base.insert("server_port".to_string(), json!(port));
            base.insert("uuid".to_string(), json!(urlencoding_decode(u.username())));
            let flow = normalize_vless_flow(qget("flow"));
            if !flow.is_empty() {
                base.insert("flow".to_string(), json!(flow));
            }
            let sec = qget("security").to_lowercase();
            if sec == "tls" || sec == "reality" {
                let sni = if qget("sni").is_empty() {
                    host.clone()
                } else {
                    qget("sni").to_string()
                };
                let mut tls_obj = serde_json::Map::new();
                tls_obj.insert("enabled".to_string(), json!(true));
                tls_obj.insert("server_name".to_string(), json!(sni));
                tls_obj.insert(
                    "insecure".to_string(),
                    json!(qget("allowInsecure") == "1" || qget("insecure") == "1"),
                );
                let alpn = parse_yaml_string_list(qget("alpn"));
                if !alpn.is_empty() {
                    tls_obj.insert("alpn".to_string(), json!(alpn));
                }
                let mut fp = normalize_utls_fingerprint(qget("fp"));
                if sec == "reality" && fp.is_empty() {
                    fp = "chrome".to_string();
                }
                if !fp.is_empty() {
                    tls_obj.insert("utls".to_string(), json!({"enabled": true, "fingerprint": fp}));
                }
                if sec == "reality" {
                    let pbk = qget("pbk").trim();
                    if !pbk.is_empty() && !pbk.eq_ignore_ascii_case("null") {
                        tls_obj.insert(
                            "reality".to_string(),
                            json!({
                                "enabled": true,
                                "public_key": pbk,
                                "short_id": normalize_reality_short_id(qget("sid")),
                            }),
                        );
                    }
                }
                base.insert("tls".to_string(), Value::Object(tls_obj));
            }
            match qget("type").to_lowercase().as_str() {
                "ws" => {
                    let mut ws = serde_json::Map::new();
                    ws.insert("type".to_string(), json!("ws"));
                    if !qget("path").is_empty() {
                        ws.insert("path".to_string(), json!(qget("path")));
                    }
                    if !qget("host").is_empty() {
                        ws.insert("headers".to_string(), json!({"Host": qget("host")}));
                    }
                    base.insert("transport".to_string(), Value::Object(ws));
                }
                "grpc" => {
                    base.insert(
                        "transport".to_string(),
                        json!({"type": "grpc", "service_name": qget("serviceName")}),
                    );
                }
                _ => {}
            }
            Ok(Some(base))
        }
        "hy2" | "hysteria2" => {
            let port = u.port().unwrap_or(443);
            if host.is_empty() || u.username().is_empty() {
                bail!("hysteria2 链接缺少认证信息或主机");
            }
            let mut pw = urlencoding_decode(u.username());
            if let Some(p2) = u.password() {
                if !p2.is_empty() {
                    pw = format!("{pw}:{}", urlencoding_decode(p2));
                }
            }
            let sni = if qget("sni").is_empty() {
                host.clone()
            } else {
                qget("sni").to_string()
            };
            base.insert("type".to_string(), json!("hysteria2"));
            base.insert("server".to_string(), json!(host));
            base.insert("server_port".to_string(), json!(port));
            base.insert("password".to_string(), json!(pw));
            let mport = qget("mport");
            if !mport.is_empty() {
                base.insert(
                    "server_ports".to_string(),
                    json!([mport.replace('-', ":")]),
                );
            }
            if qget("obfs").eq_ignore_ascii_case("salamander") && !qget("obfs-password").is_empty()
            {
                base.insert(
                    "obfs".to_string(),
                    json!({"type": "salamander", "password": qget("obfs-password")}),
                );
            }
            base.insert(
                "tls".to_string(),
                json!({
                    "enabled": true,
                    "server_name": sni,
                    "insecure": qget("insecure") == "1" || qget("allowInsecure") == "1"
                }),
            );
            Ok(Some(base))
        }
        "tuic" => {
            let port = u.port().unwrap_or(443);
            if host.is_empty() || u.username().is_empty() {
                bail!("tuic 链接缺少 UUID 或主机");
            }
            let mut pw = u.password().map(urlencoding_decode).unwrap_or_default();
            if pw.is_empty() {
                pw = qget("password").to_string();
            }
            let sni = if qget("sni").is_empty() {
                host.clone()
            } else {
                qget("sni").to_string()
            };
            let mut tls_obj = serde_json::Map::new();
            tls_obj.insert("enabled".to_string(), json!(true));
            tls_obj.insert("server_name".to_string(), json!(sni));
            tls_obj.insert(
                "insecure".to_string(),
                json!(
                    qget("allow_insecure") == "1"
                        || qget("allowInsecure") == "1"
                        || qget("insecure") == "1"
                ),
            );
            let alpn = parse_yaml_string_list(qget("alpn"));
            if !alpn.is_empty() {
                tls_obj.insert("alpn".to_string(), json!(alpn));
            }
            base.insert("type".to_string(), json!("tuic"));
            base.insert("server".to_string(), json!(host));
            base.insert("server_port".to_string(), json!(port));
            base.insert("uuid".to_string(), json!(urlencoding_decode(u.username())));
            base.insert("password".to_string(), json!(pw));
            base.insert("tls".to_string(), Value::Object(tls_obj));
            let cc = qget("congestion_control").trim().to_lowercase();
            if matches!(cc.as_str(), "cubic" | "new_reno" | "bbr") {
                base.insert("congestion_control".to_string(), json!(cc));
            } else if !cc.is_empty() {
                base.insert("congestion_control".to_string(), json!("bbr"));
            }
            let urm = qget("udp_relay_mode").trim().to_lowercase();
            if urm == "native" || urm == "quic" {
                base.insert("udp_relay_mode".to_string(), json!(urm));
            }
            Ok(Some(base))
        }
        "anytls" => {
            let port = u.port().unwrap_or(443);
            if host.is_empty() || u.username().is_empty() {
                bail!("anytls 链接缺少认证密码或主机");
            }
            let mut pw = urlencoding_decode(u.username());
            if let Some(p2) = u.password() {
                if !p2.is_empty() {
                    pw = format!("{pw}:{}", urlencoding_decode(p2));
                }
            }
            let mut sni = qget("sni").to_string();
            if sni.is_empty() {
                sni = qget("peer").to_string();
            }
            if sni.is_empty() {
                sni = host.clone();
            }
            let mut tls_obj = serde_json::Map::new();
            tls_obj.insert("enabled".to_string(), json!(true));
            tls_obj.insert("server_name".to_string(), json!(sni));
            tls_obj.insert(
                "insecure".to_string(),
                json!(qget("insecure") == "1" || qget("allowInsecure") == "1"),
            );
            let alpn = parse_yaml_string_list(qget("alpn"));
            if !alpn.is_empty() {
                tls_obj.insert("alpn".to_string(), json!(alpn));
            }
            let fp = normalize_utls_fingerprint(qget("fp"));
            if !fp.is_empty() {
                tls_obj.insert("utls".to_string(), json!({"enabled": true, "fingerprint": fp}));
            }
            base.insert("type".to_string(), json!("anytls"));
            base.insert("server".to_string(), json!(host));
            base.insert("server_port".to_string(), json!(port));
            base.insert("password".to_string(), json!(pw));
            base.insert("tls".to_string(), Value::Object(tls_obj));
            Ok(Some(base))
        }
        other => bail!(
            "不支持的前置节点协议: {other}，支持 ss / trojan / vless / hy2 / tuic / anytls / socks5 / http"
        ),
    }
}

fn parse_ss_outbound(raw: &str, base: &mut HashMap<String, Value>) -> Result<()> {
    let mut trimmed = raw
        .strip_prefix("ss://")
        .or_else(|| raw.strip_prefix("SS://"))
        .unwrap_or(raw);
    if let Some(idx) = trimmed.find('#') {
        trimmed = &trimmed[..idx];
    }
    if let Some(idx) = trimmed.find('?') {
        trimmed = &trimmed[..idx];
    }

    let (method, password, host, port) = if let Some((userinfo_raw, host_port)) =
        trimmed.rsplit_once('@')
    {
        let userinfo = decode_base64_flexible(userinfo_raw)
            .filter(|d| d.contains(':'))
            .unwrap_or_else(|| urlencoding_decode(userinfo_raw));
        let Some((m, pw)) = userinfo.split_once(':') else {
            bail!("ss 链接认证字段格式错误");
        };
        let Some((h, p_str)) = host_port.rsplit_once(':') else {
            bail!("ss 链接主机端口格式错误");
        };
        let port: u16 = p_str
            .parse()
            .map_err(|_| anyhow::anyhow!("ss 链接端口无效"))?;
        (
            m.to_string(),
            pw.to_string(),
            h.trim_matches(['[', ']']).to_string(),
            port,
        )
    } else {
        let decoded = decode_base64_flexible(trimmed)
            .ok_or_else(|| anyhow::anyhow!("ss 链接 Base64 解码失败"))?;
        let Some((cred, host_port)) = decoded.rsplit_once('@') else {
            bail!("ss 链接缺少 @ 分隔符");
        };
        let Some((m, pw)) = cred.split_once(':') else {
            bail!("ss 链接认证字段格式错误");
        };
        let Some((h, p_str)) = host_port.rsplit_once(':') else {
            bail!("ss 链接主机端口格式错误");
        };
        let port: u16 = p_str
            .parse()
            .map_err(|_| anyhow::anyhow!("ss 链接端口无效"))?;
        (
            m.to_string(),
            pw.to_string(),
            h.trim_matches(['[', ']']).to_string(),
            port,
        )
    };

    if method.is_empty() || host.is_empty() || port == 0 {
        bail!("ss 链接字段不完整");
    }
    base.insert("type".to_string(), json!("shadowsocks"));
    base.insert("server".to_string(), json!(host));
    base.insert("server_port".to_string(), json!(port));
    base.insert("method".to_string(), json!(method.to_lowercase()));
    base.insert("password".to_string(), json!(password));
    Ok(())
}

pub fn parse_subscription_userinfo(hdr: &str) -> (u64, u64, u64, String, String) {
    let mut up = 0u64;
    let mut down = 0u64;
    let mut total = 0u64;
    let mut exp_text = String::new();
    for part in hdr.split(';') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        let Ok(val) = v.trim().parse::<i64>() else {
            continue;
        };
        match k.trim().to_lowercase().as_str() {
            "upload" if val > 0 => up = val as u64,
            "download" if val > 0 => down = val as u64,
            "total" if val > 0 => total = val as u64,
            "expire" if val > 0 => exp_text = format_unix_ymd(val),
            _ => {}
        }
    }
    let rem_text = if total > 0 {
        let rem = total.saturating_sub(up.saturating_add(down));
        format_byte_size(rem)
    } else {
        String::new()
    };
    (up, down, total, rem_text, exp_text)
}

fn is_banner_node_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    [
        "剩余流量",
        "流量剩余",
        "可用流量",
        "距离下次",
        "套餐到期",
        "到期时间",
        "官网",
        "网址",
        "群组",
        "剩余:",
        "剩余：",
        "到期:",
        "到期：",
        "已用流量",
        "重置剩余",
        "traffic:",
        "remaining:",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn extract_banner_info(text: &str, rem_text: &mut String, exp_text: &mut String) {
    let s = text.trim();
    if s.is_empty() {
        return;
    }
    let lower = s.to_lowercase();
    if let Some(idx) = lower.find("subscription-userinfo") {
        let rest = s[idx + "subscription-userinfo".len()..]
            .trim_start_matches([' ', '\t', ':', '：', '=']);
        let (_, _, _, r, e) = parse_subscription_userinfo(rest);
        if rem_text.is_empty() && !r.is_empty() {
            *rem_text = r;
        }
        if exp_text.is_empty() && !e.is_empty() {
            *exp_text = e;
        }
    }
    if rem_text.is_empty() {
        if let Ok(re) = Regex::new(
            r"(?i)(?:剩余流量|流量剩余|可用流量|剩余|remaining)\s*[:：]?\s*(\d+(?:\.\d+)?\s*(?:TB|GB|MB|KB|T|G|M|K|B))",
        ) {
            if let Some(caps) = re.captures(s) {
                if let Some(m) = caps.get(1) {
                    *rem_text = m.as_str().trim().to_string();
                }
            }
        }
    }
    if exp_text.is_empty() {
        if let Ok(re) = Regex::new(r"(20\d{2}[-/.]\d{1,2}[-/.]\d{1,2}|长期有效|永久|不限时)")
        {
            if let Some(caps) = re.captures(s) {
                if let Some(m) = caps.get(1) {
                    *exp_text = m.as_str().trim().to_string();
                }
            }
        }
    }
}

fn contains_proxy_scheme(s: &str) -> bool {
    let lower = s.to_lowercase();
    [
        "vmess://",
        "vless://",
        "hy2://",
        "hysteria2://",
        "tuic://",
        "anytls://",
        "trojan://",
        "ss://",
        "socks5://",
        "socks://",
        "http://",
        "https://",
    ]
    .iter()
    .any(|sc| lower.contains(sc))
}

pub fn parse_clash_subscription_full(
    raw: &str,
    sub_id: &str,
) -> Result<(Vec<ClashNode>, Vec<ClashRuleChunk>, String, String)> {
    let mut trimmed = raw.trim().trim_start_matches('\u{feff}').to_string();
    if trimmed.is_empty() {
        bail!("订阅内容为空");
    }

    if !trimmed.contains("proxies:") && !contains_proxy_scheme(&trimmed) {
        if let Some(decoded) = decode_base64_flexible(&trimmed) {
            if decoded.contains("proxies:") || contains_proxy_scheme(&decoded) {
                trimmed = decoded.trim().to_string();
            }
        }
    }

    let (nodes, rule_chunks, rem_text, exp_text) = if trimmed.contains("proxies:") {
        let (n, r, e) = parse_clash_yaml_proxies(&trimmed, sub_id);
        let chunks = parse_clash_yaml_rules(&trimmed);
        (n, chunks, r, e)
    } else {
        let (n, r, e) = parse_uri_lines(&trimmed, sub_id);
        (n, Vec::new(), r, e)
    };

    if nodes.is_empty() {
        bail!("未解析到可用代理节点，支持 Clash YAML / Base64 / vless / hy2 / tuic / anytls / vmess / trojan / ss");
    }
    Ok((nodes, rule_chunks, rem_text, exp_text))
}

fn parse_uri_lines(raw: &str, sub_id: &str) -> (Vec<ClashNode>, String, String) {
    let mut nodes = Vec::new();
    let mut rem_text = String::new();
    let mut exp_text = String::new();

    for line in raw.lines() {
        let u_str = line.trim();
        if u_str.is_empty() {
            continue;
        }
        let upper = u_str.to_uppercase();
        if u_str.starts_with('#') || upper.starts_with("STATUS=") || upper.starts_with("REMARKS=")
        {
            extract_banner_info(u_str, &mut rem_text, &mut exp_text);
            continue;
        }
        if u_str.to_lowercase().starts_with("vmess://") {
            if let Some(n) = parse_vmess_uri(u_str, sub_id) {
                if is_banner_node_name(&n.name) {
                    extract_banner_info(&n.name, &mut rem_text, &mut exp_text);
                    continue;
                }
                nodes.push(n);
            }
            continue;
        }
        let Ok(Some(mut ob)) = build_transit_outbound(u_str, "check", "") else {
            continue;
        };
        let mut name = String::new();
        if let Some((_, frag)) = u_str.split_once('#') {
            name = urlencoding_decode(frag).trim().to_string();
        }
        let srv = ob
            .get("server")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let port = ob
            .get("server_port")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u16;
        let typ = ob
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if name.is_empty() {
            name = format!("{srv}:{port}");
        }
        if is_banner_node_name(&name) {
            extract_banner_info(&name, &mut rem_text, &mut exp_text);
            continue;
        }
        ob.remove("tag");
        ob.remove("bind_interface");
        nodes.push(ClashNode {
            id: new_id("cnode"),
            sub_id: sub_id.to_string(),
            name,
            protocol: typ,
            server: srv,
            port,
            uri: u_str.to_string(),
            outbound: Some(ob),
            latency_ms: 0,
            last_checked_at: String::new(),
        });
    }
    (nodes, rem_text, exp_text)
}

fn parse_vmess_uri(raw: &str, sub_id: &str) -> Option<ClashNode> {
    let payload = raw.get("vmess://".len()..)?.trim();
    let decoded = decode_base64_flexible(payload)?;
    let m: HashMap<String, Value> = serde_json::from_str(&decoded).ok()?;
    let srv = m.get("add")?.as_str()?.trim().to_string();
    let uuid = m.get("id")?.as_str()?.trim().to_string();
    let port = value_to_u16(m.get("port")?)?;
    if srv.is_empty() || uuid.is_empty() || port == 0 {
        return None;
    }
    let mut name = m
        .get("ps")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if name.is_empty() {
        name = format!("{srv}:{port}");
    }
    let aid = m.get("aid").and_then(value_to_u16).unwrap_or(0);
    let scy = m
        .get("scy")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("auto");

    let mut ob = HashMap::new();
    ob.insert("type".to_string(), json!("vmess"));
    ob.insert("server".to_string(), json!(srv));
    ob.insert("server_port".to_string(), json!(port));
    ob.insert("uuid".to_string(), json!(uuid));
    ob.insert("security".to_string(), json!(scy));
    ob.insert("alter_id".to_string(), json!(aid));

    if m.get("tls")
        .and_then(|v| v.as_str())
        .map(|s| s.eq_ignore_ascii_case("tls"))
        .unwrap_or(false)
    {
        let sni = m
            .get("sni")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| m.get("host").and_then(|v| v.as_str()).filter(|s| !s.is_empty()))
            .unwrap_or(&srv);
        let mut tls_obj = serde_json::Map::new();
        tls_obj.insert("enabled".to_string(), json!(true));
        tls_obj.insert("server_name".to_string(), json!(sni));
        if let Some(fp) = m
            .get("fp")
            .and_then(|v| v.as_str())
            .map(normalize_utls_fingerprint)
            .filter(|s| !s.is_empty())
        {
            tls_obj.insert("utls".to_string(), json!({"enabled": true, "fingerprint": fp}));
        }
        ob.insert("tls".to_string(), Value::Object(tls_obj));
    }

    match m
        .get("net")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_lowercase()
        .as_str()
    {
        "ws" => {
            let mut ws = serde_json::Map::new();
            ws.insert("type".to_string(), json!("ws"));
            if let Some(p) = m.get("path").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                ws.insert("path".to_string(), json!(p));
            }
            if let Some(h) = m.get("host").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                ws.insert("headers".to_string(), json!({"Host": h}));
            }
            ob.insert("transport".to_string(), Value::Object(ws));
        }
        "grpc" => {
            let sn = m
                .get("path")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .or_else(|| m.get("serviceName").and_then(|v| v.as_str()))
                .unwrap_or("");
            ob.insert(
                "transport".to_string(),
                json!({"type": "grpc", "service_name": sn}),
            );
        }
        _ => {}
    }

    Some(ClashNode {
        id: new_id("cnode"),
        sub_id: sub_id.to_string(),
        name,
        protocol: "vmess".to_string(),
        server: srv,
        port,
        uri: String::new(),
        outbound: Some(ob),
        latency_ms: 0,
        last_checked_at: String::new(),
    })
}

fn value_to_u16(v: &Value) -> Option<u16> {
    if let Some(n) = v.as_u64() {
        u16::try_from(n).ok()
    } else if let Some(s) = v.as_str() {
        s.trim().parse::<u16>().ok()
    } else {
        None
    }
}

fn count_leading_spaces(s: &str) -> isize {
    let mut n = 0isize;
    for b in s.bytes() {
        if b == b' ' {
            n += 1;
        } else if b == b'\t' {
            n += 2;
        } else {
            break;
        }
    }
    n
}

fn strip_inline_yaml_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut quote = 0u8;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if quote != 0 {
            if c == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if c == quote {
                quote = 0;
            }
            i += 1;
            continue;
        }
        if c == b'"' || c == b'\'' {
            quote = c;
            i += 1;
            continue;
        }
        if c == b'#' && i > 0 && bytes[i - 1] == b' ' {
            return s[..i].trim();
        }
        i += 1;
    }
    s
}

fn clean_yaml_value(v: &str) -> String {
    let s = strip_inline_yaml_comment(v).trim();
    if s == "~" || s.eq_ignore_ascii_case("null") {
        return String::new();
    }
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        return s[1..s.len() - 1].trim().to_string();
    }
    s.to_string()
}

fn parse_yaml_string_list(raw: &str) -> Vec<String> {
    let mut s = raw.trim();
    if s.starts_with('[') && s.ends_with(']') {
        s = s[1..s.len() - 1].trim();
    }
    if s.is_empty() {
        return Vec::new();
    }
    s.split(',')
        .map(clean_yaml_value)
        .filter(|x| !x.is_empty())
        .collect()
}

fn split_top_level_comma(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut brack = 0i32;
    let mut quote = 0u8;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        if quote != 0 {
            if c == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if c == quote {
                quote = 0;
            }
            i += 1;
            continue;
        }
        match c {
            b'"' | b'\'' => quote = c,
            b'{' => depth += 1,
            b'}' => depth = (depth - 1).max(0),
            b'[' => brack += 1,
            b']' => brack = (brack - 1).max(0),
            b',' if depth == 0 && brack == 0 => {
                out.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

fn index_top_level_colon(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut quote = 0u8;
    for (i, &c) in bytes.iter().enumerate() {
        if quote != 0 {
            if c == quote {
                quote = 0;
            }
            continue;
        }
        if c == b'"' || c == b'\'' {
            quote = c;
            continue;
        }
        if c == b':' {
            return Some(i);
        }
    }
    None
}

fn set_yaml_field(dst: &mut HashMap<String, String>, section: &str, key: &str, raw_val: &str) {
    let val = clean_yaml_value(raw_val);
    let lk = key.to_lowercase();
    if !section.is_empty() {
        dst.insert(format!("{}.{lk}", section.to_lowercase()), val.clone());
    }
    match lk.as_str() {
        "name" | "type" | "server" | "port" => {
            if section.is_empty() {
                dst.insert(lk, val);
            }
        }
        _ => {
            if !dst.contains_key(&lk) || section.is_empty() {
                dst.insert(lk, val);
            }
        }
    }
}

fn parse_inline_flow_map(text: &str, prefix: &str, dst: &mut HashMap<String, String>) {
    let mut s = text.trim();
    if s.starts_with('{') && s.ends_with('}') {
        s = &s[1..s.len() - 1];
    } else {
        s = s.strip_prefix('{').unwrap_or(s);
        if let Some(idx) = s.rfind('}') {
            s = &s[..idx];
        }
    }
    for entry in split_top_level_comma(s) {
        let Some(colon_idx) = index_top_level_colon(entry) else {
            continue;
        };
        if colon_idx == 0 {
            continue;
        }
        let k = clean_yaml_value(&entry[..colon_idx]);
        let v = entry[colon_idx + 1..].trim();
        if v.starts_with('{') {
            let next_pref = if prefix.is_empty() {
                k.to_lowercase()
            } else {
                format!("{prefix}.{}", k.to_lowercase())
            };
            parse_inline_flow_map(v, &next_pref, dst);
            continue;
        }
        set_yaml_field(dst, prefix, &k, v);
    }
}

fn parse_clash_yaml_proxies(
    yaml_text: &str,
    sub_id: &str,
) -> (Vec<ClashNode>, String, String) {
    let mut nodes = Vec::new();
    let mut rem_text = String::new();
    let mut exp_text = String::new();

    let mut in_proxies = false;
    let mut proxies_indent = -1isize;
    let mut item_indent = -1isize;
    let mut cur: Option<HashMap<String, String>> = None;
    let mut sub_section = String::new();
    let mut sub_section_indent = -1isize;

    let flush = |cur_opt: &mut Option<HashMap<String, String>>,
                 nodes_out: &mut Vec<ClashNode>,
                 rem: &mut String,
                 exp: &mut String| {
        let Some(m) = cur_opt.take() else {
            return;
        };
        if m.is_empty() {
            return;
        }
        let nm = m.get("name").map(|s| s.trim()).unwrap_or("");
        if is_banner_node_name(nm) {
            extract_banner_info(nm, rem, exp);
            return;
        }
        if let Some(node) = clash_map_to_node(&m, sub_id) {
            nodes_out.push(node);
        }
    };

    for raw_line in yaml_text.lines() {
        let no_cr = raw_line.trim_end_matches('\r');
        let trimmed = no_cr.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            extract_banner_info(trimmed, &mut rem_text, &mut exp_text);
            continue;
        }
        let indent = count_leading_spaces(no_cr);

        if !in_proxies {
            if trimmed == "proxies:" {
                in_proxies = true;
                proxies_indent = indent;
            }
            continue;
        }

        if indent <= proxies_indent && !trimmed.starts_with('-') {
            flush(&mut cur, &mut nodes, &mut rem_text, &mut exp_text);
            break;
        }

        if trimmed.starts_with("- ") || trimmed == "-" {
            if let Some(map_ref) = cur.as_mut() {
                if item_indent >= 0
                    && indent > item_indent
                    && !sub_section.is_empty()
                    && indent > sub_section_indent
                {
                    let elem = clean_yaml_value(trimmed.trim_start_matches('-').trim());
                    if !elem.is_empty() {
                        let sk = sub_section.to_lowercase();
                        let entry = map_ref.entry(sk).or_default();
                        if !entry.is_empty() {
                            entry.push(',');
                        }
                        entry.push_str(&elem);
                    }
                    continue;
                }
            }
            flush(&mut cur, &mut nodes, &mut rem_text, &mut exp_text);
            item_indent = indent;
            sub_section.clear();
            sub_section_indent = -1;
            let mut m = HashMap::new();
            let rest = trimmed.trim_start_matches('-').trim();
            if rest.starts_with('{') {
                parse_inline_flow_map(rest, "", &mut m);
                cur = Some(m);
                flush(&mut cur, &mut nodes, &mut rem_text, &mut exp_text);
                continue;
            }
            if let Some((k, v)) = split_yaml_kv(rest) {
                set_yaml_field(&mut m, "", k, v);
            }
            cur = Some(m);
            continue;
        }

        let Some(map_ref) = cur.as_mut() else {
            continue;
        };
        if !sub_section.is_empty() && indent <= sub_section_indent {
            sub_section.clear();
            sub_section_indent = -1;
        }
        let Some((k, raw_v)) = split_yaml_kv(trimmed) else {
            continue;
        };
        let v = strip_inline_yaml_comment(raw_v).trim();
        if v.is_empty() {
            if indent > item_indent {
                if !sub_section.is_empty() && indent > sub_section_indent {
                    sub_section = format!("{sub_section}.{k}");
                } else {
                    sub_section = k.to_string();
                    sub_section_indent = indent;
                }
            }
            continue;
        }
        if v.starts_with('{') {
            let pref = if sub_section.is_empty() {
                k.to_string()
            } else {
                format!("{sub_section}.{k}")
            };
            parse_inline_flow_map(v, &pref, map_ref);
            continue;
        }
        set_yaml_field(map_ref, &sub_section, k, v);
    }
    flush(&mut cur, &mut nodes, &mut rem_text, &mut exp_text);
    (nodes, rem_text, exp_text)
}

fn split_yaml_kv(s: &str) -> Option<(&str, &str)> {
    let (k, v) = s.split_once(':')?;
    let kt = k.trim();
    if kt.is_empty()
        || !kt
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return None;
    }
    Some((kt, v.trim()))
}

fn clash_map_to_node(cur: &HashMap<String, String>, sub_id: &str) -> Option<ClashNode> {
    let get = |keys: &[&str]| -> String {
        for k in keys {
            if let Some(v) = cur.get(&k.to_lowercase()) {
                if !v.is_empty() {
                    return v.clone();
                }
            }
        }
        String::new()
    };

    let typ = get(&["type"]).to_lowercase();
    let name = get(&["name"]);
    let server = get(&["server"]);
    let port: u16 = get(&["port"]).parse().ok()?;
    if typ.is_empty() || name.is_empty() || server.is_empty() || port == 0 {
        return None;
    }

    let skip_cert = get(&["skip-cert-verify"]).eq_ignore_ascii_case("true");
    let mut sni = get(&["sni", "servername"]);
    let mut net_type = get(&["network"]).to_lowercase();
    if net_type.is_empty() {
        net_type = "tcp".to_string();
    }

    let attach_transport = |ob: &mut HashMap<String, Value>| match net_type.as_str() {
        "ws" => {
            let mut ws = serde_json::Map::new();
            ws.insert("type".to_string(), json!("ws"));
            let p = get(&["ws-opts.path", "path"]);
            if !p.is_empty() {
                ws.insert("path".to_string(), json!(p));
            }
            let h = get(&["ws-opts.headers.host", "host"]);
            if !h.is_empty() {
                ws.insert("headers".to_string(), json!({"Host": h}));
            }
            ob.insert("transport".to_string(), Value::Object(ws));
        }
        "grpc" => {
            let sn = get(&["grpc-opts.grpc-service-name", "grpc-service-name"]);
            if !sn.is_empty() {
                ob.insert(
                    "transport".to_string(),
                    json!({"type": "grpc", "service_name": sn}),
                );
            }
        }
        "h2" | "http" => {
            let mut tr = serde_json::Map::new();
            tr.insert("type".to_string(), json!("http"));
            let p = get(&["h2-opts.path", "path"]);
            if !p.is_empty() {
                tr.insert("path".to_string(), json!(p));
            }
            let h = get(&["h2-opts.host", "host"])
                .trim_matches(['[', ']', ' '])
                .to_string();
            if !h.is_empty() {
                tr.insert("host".to_string(), json!([h]));
            }
            ob.insert("transport".to_string(), Value::Object(tr));
        }
        _ => {}
    };

    match typ.as_str() {
        "hysteria2" | "hy2" => {
            let password = get(&["password"]);
            if password.is_empty() {
                return None;
            }
            if sni.is_empty() {
                sni = server.clone();
            }
            let mut ob = HashMap::new();
            ob.insert("type".to_string(), json!("hysteria2"));
            ob.insert("server".to_string(), json!(server));
            ob.insert("server_port".to_string(), json!(port));
            ob.insert("password".to_string(), json!(password));
            ob.insert(
                "tls".to_string(),
                json!({"enabled": true, "server_name": sni, "insecure": skip_cert}),
            );
            let ports = get(&["ports", "mport"]);
            if !ports.is_empty() {
                let ranges: Vec<String> = ports
                    .split(',')
                    .map(|p| p.trim())
                    .filter(|p| p.contains('-') || p.contains(':'))
                    .map(|p| p.replace('-', ":"))
                    .collect();
                if !ranges.is_empty() {
                    ob.insert("server_ports".to_string(), json!(ranges));
                }
            }
            if get(&["obfs"]).eq_ignore_ascii_case("salamander") {
                let obfs_pw = get(&["obfs-password"]);
                if !obfs_pw.is_empty() {
                    ob.insert(
                        "obfs".to_string(),
                        json!({"type": "salamander", "password": obfs_pw}),
                    );
                }
            }
            let uri = format!(
                "hy2://{}@{server}:{port}?sni={sni}",
                percent_encode_token(&password)
            );
            Some(ClashNode {
                id: new_id("cnode"),
                sub_id: sub_id.to_string(),
                name,
                protocol: "hysteria2".to_string(),
                server,
                port,
                uri,
                outbound: Some(ob),
                latency_ms: 0,
                last_checked_at: String::new(),
            })
        }
        "vless" => {
            let uuid = get(&["uuid"]);
            if uuid.is_empty() {
                return None;
            }
            let mut ob = HashMap::new();
            ob.insert("type".to_string(), json!("vless"));
            ob.insert("server".to_string(), json!(server));
            ob.insert("server_port".to_string(), json!(port));
            ob.insert("uuid".to_string(), json!(uuid));
            let flow = normalize_vless_flow(&get(&["flow"]));
            if !flow.is_empty() {
                ob.insert("flow".to_string(), json!(flow));
            }
            let pbk = get(&["reality-opts.public-key", "public-key"]);
            let sid = normalize_reality_short_id(&get(&["reality-opts.short-id", "short-id"]));
            let mut fp = normalize_utls_fingerprint(&get(&["client-fingerprint"]));
            if !pbk.is_empty() && fp.is_empty() {
                fp = "chrome".to_string();
            }
            let is_tls = get(&["tls"]).eq_ignore_ascii_case("true") || !pbk.is_empty();
            if is_tls {
                if sni.is_empty() {
                    sni = server.clone();
                }
                let mut tls_obj = serde_json::Map::new();
                tls_obj.insert("enabled".to_string(), json!(true));
                tls_obj.insert("server_name".to_string(), json!(sni));
                tls_obj.insert("insecure".to_string(), json!(skip_cert));
                let alpn = parse_yaml_string_list(&get(&["alpn"]));
                if !alpn.is_empty() {
                    tls_obj.insert("alpn".to_string(), json!(alpn));
                }
                if !fp.is_empty() {
                    tls_obj.insert("utls".to_string(), json!({"enabled": true, "fingerprint": fp}));
                }
                if !pbk.is_empty() {
                    tls_obj.insert(
                        "reality".to_string(),
                        json!({"enabled": true, "public_key": pbk, "short_id": sid}),
                    );
                }
                ob.insert("tls".to_string(), Value::Object(tls_obj));
            }
            attach_transport(&mut ob);
            let mut uri = format!("vless://{uuid}@{server}:{port}?type={net_type}");
            if !pbk.is_empty() {
                uri.push_str(&format!("&security=reality&pbk={pbk}"));
                if !sid.is_empty() {
                    uri.push_str(&format!("&sid={sid}"));
                }
            } else if is_tls {
                uri.push_str("&security=tls");
            }
            if !sni.is_empty() {
                uri.push_str(&format!("&sni={sni}"));
            }
            if !fp.is_empty() {
                uri.push_str(&format!("&fp={fp}"));
            }
            if !flow.is_empty() {
                uri.push_str(&format!("&flow={flow}"));
            }
            Some(ClashNode {
                id: new_id("cnode"),
                sub_id: sub_id.to_string(),
                name,
                protocol: "vless".to_string(),
                server,
                port,
                uri,
                outbound: Some(ob),
                latency_ms: 0,
                last_checked_at: String::new(),
            })
        }
        "tuic" => {
            let uuid = get(&["uuid"]);
            if uuid.is_empty() {
                return None;
            }
            let password = get(&["password"]);
            if sni.is_empty() {
                sni = server.clone();
            }
            let mut tls_obj = serde_json::Map::new();
            tls_obj.insert("enabled".to_string(), json!(true));
            tls_obj.insert("server_name".to_string(), json!(sni));
            tls_obj.insert("insecure".to_string(), json!(skip_cert));
            let alpn = parse_yaml_string_list(&get(&["alpn"]));
            if !alpn.is_empty() {
                tls_obj.insert("alpn".to_string(), json!(alpn));
            }
            let mut ob = HashMap::new();
            ob.insert("type".to_string(), json!("tuic"));
            ob.insert("server".to_string(), json!(server));
            ob.insert("server_port".to_string(), json!(port));
            ob.insert("uuid".to_string(), json!(uuid));
            ob.insert("password".to_string(), json!(password));
            ob.insert("tls".to_string(), Value::Object(tls_obj));
            let uri = format!(
                "tuic://{}:{}@{server}:{port}?sni={sni}",
                percent_encode_token(&uuid),
                percent_encode_token(&password)
            );
            Some(ClashNode {
                id: new_id("cnode"),
                sub_id: sub_id.to_string(),
                name,
                protocol: "tuic".to_string(),
                server,
                port,
                uri,
                outbound: Some(ob),
                latency_ms: 0,
                last_checked_at: String::new(),
            })
        }
        "anytls" => {
            let mut password = get(&["password"]);
            if password.is_empty() {
                password = get(&["uuid"]);
            }
            if password.is_empty() {
                return None;
            }
            if sni.is_empty() {
                sni = server.clone();
            }
            let fp = normalize_utls_fingerprint(&get(&["client-fingerprint"]));
            let mut tls_obj = serde_json::Map::new();
            tls_obj.insert("enabled".to_string(), json!(true));
            tls_obj.insert("server_name".to_string(), json!(sni));
            tls_obj.insert("insecure".to_string(), json!(skip_cert));
            if !fp.is_empty() {
                tls_obj.insert("utls".to_string(), json!({"enabled": true, "fingerprint": fp}));
            }
            let mut ob = HashMap::new();
            ob.insert("type".to_string(), json!("anytls"));
            ob.insert("server".to_string(), json!(server));
            ob.insert("server_port".to_string(), json!(port));
            ob.insert("password".to_string(), json!(password));
            ob.insert("tls".to_string(), Value::Object(tls_obj));
            let uri = format!(
                "anytls://{}@{server}:{port}?sni={sni}",
                percent_encode_token(&password)
            );
            Some(ClashNode {
                id: new_id("cnode"),
                sub_id: sub_id.to_string(),
                name,
                protocol: "anytls".to_string(),
                server,
                port,
                uri,
                outbound: Some(ob),
                latency_ms: 0,
                last_checked_at: String::new(),
            })
        }
        "vmess" => {
            let uuid = get(&["uuid"]);
            if uuid.is_empty() {
                return None;
            }
            let aid: u16 = get(&["alterid", "alterId"]).parse().unwrap_or(0);
            let mut cipher = get(&["cipher"]);
            if cipher.is_empty() {
                cipher = "auto".to_string();
            }
            let mut ob = HashMap::new();
            ob.insert("type".to_string(), json!("vmess"));
            ob.insert("server".to_string(), json!(server));
            ob.insert("server_port".to_string(), json!(port));
            ob.insert("uuid".to_string(), json!(uuid));
            ob.insert("security".to_string(), json!(cipher));
            ob.insert("alter_id".to_string(), json!(aid));
            if get(&["tls"]).eq_ignore_ascii_case("true") {
                if sni.is_empty() {
                    sni = get(&["ws-opts.headers.host", "host"]);
                }
                if sni.is_empty() {
                    sni = server.clone();
                }
                let mut tls_obj = serde_json::Map::new();
                tls_obj.insert("enabled".to_string(), json!(true));
                tls_obj.insert("server_name".to_string(), json!(sni));
                tls_obj.insert("insecure".to_string(), json!(skip_cert));
                let fp = normalize_utls_fingerprint(&get(&["client-fingerprint"]));
                if !fp.is_empty() {
                    tls_obj.insert("utls".to_string(), json!({"enabled": true, "fingerprint": fp}));
                }
                ob.insert("tls".to_string(), Value::Object(tls_obj));
            }
            attach_transport(&mut ob);
            Some(ClashNode {
                id: new_id("cnode"),
                sub_id: sub_id.to_string(),
                name,
                protocol: "vmess".to_string(),
                server,
                port,
                uri: String::new(),
                outbound: Some(ob),
                latency_ms: 0,
                last_checked_at: String::new(),
            })
        }
        "trojan" => {
            let password = get(&["password"]);
            if password.is_empty() {
                return None;
            }
            if sni.is_empty() {
                sni = server.clone();
            }
            let mut tls_obj = serde_json::Map::new();
            tls_obj.insert("enabled".to_string(), json!(true));
            tls_obj.insert("server_name".to_string(), json!(sni));
            tls_obj.insert("insecure".to_string(), json!(skip_cert));
            let fp = normalize_utls_fingerprint(&get(&["client-fingerprint"]));
            if !fp.is_empty() {
                tls_obj.insert("utls".to_string(), json!({"enabled": true, "fingerprint": fp}));
            }
            let mut ob = HashMap::new();
            ob.insert("type".to_string(), json!("trojan"));
            ob.insert("server".to_string(), json!(server));
            ob.insert("server_port".to_string(), json!(port));
            ob.insert("password".to_string(), json!(password));
            ob.insert("tls".to_string(), Value::Object(tls_obj));
            attach_transport(&mut ob);
            let uri = format!(
                "trojan://{}@{server}:{port}?sni={sni}",
                percent_encode_token(&password)
            );
            Some(ClashNode {
                id: new_id("cnode"),
                sub_id: sub_id.to_string(),
                name,
                protocol: "trojan".to_string(),
                server,
                port,
                uri,
                outbound: Some(ob),
                latency_ms: 0,
                last_checked_at: String::new(),
            })
        }
        "ss" | "shadowsocks" => {
            let cipher = get(&["cipher"]).to_lowercase();
            let password = get(&["password"]);
            if cipher.is_empty() || password.is_empty() || !is_supported_ss_method(&cipher) {
                return None;
            }
            let mut ob = HashMap::new();
            ob.insert("type".to_string(), json!("shadowsocks"));
            ob.insert("server".to_string(), json!(server));
            ob.insert("server_port".to_string(), json!(port));
            ob.insert("method".to_string(), json!(cipher));
            ob.insert("password".to_string(), json!(password));
            let userinfo = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(format!("{cipher}:{password}"));
            let uri = format!("ss://{userinfo}@{server}:{port}");
            Some(ClashNode {
                id: new_id("cnode"),
                sub_id: sub_id.to_string(),
                name,
                protocol: "shadowsocks".to_string(),
                server,
                port,
                uri,
                outbound: Some(ob),
                latency_ms: 0,
                last_checked_at: String::new(),
            })
        }
        "socks5" | "socks" => {
            let mut ob = HashMap::new();
            ob.insert("type".to_string(), json!("socks"));
            ob.insert("version".to_string(), json!("5"));
            ob.insert("server".to_string(), json!(server));
            ob.insert("server_port".to_string(), json!(port));
            let u = get(&["username"]);
            if !u.is_empty() {
                ob.insert("username".to_string(), json!(u));
                ob.insert("password".to_string(), json!(get(&["password"])));
            }
            Some(ClashNode {
                id: new_id("cnode"),
                sub_id: sub_id.to_string(),
                name,
                protocol: "socks".to_string(),
                server,
                port,
                uri: String::new(),
                outbound: Some(ob),
                latency_ms: 0,
                last_checked_at: String::new(),
            })
        }
        "http" | "https" => {
            let mut ob = HashMap::new();
            ob.insert("type".to_string(), json!("http"));
            ob.insert("server".to_string(), json!(server));
            ob.insert("server_port".to_string(), json!(port));
            let u = get(&["username"]);
            if !u.is_empty() {
                ob.insert("username".to_string(), json!(u));
                ob.insert("password".to_string(), json!(get(&["password"])));
            }
            if typ == "https" || get(&["tls"]).eq_ignore_ascii_case("true") {
                if sni.is_empty() {
                    sni = server.clone();
                }
                ob.insert(
                    "tls".to_string(),
                    json!({"enabled": true, "server_name": sni, "insecure": skip_cert}),
                );
            }
            Some(ClashNode {
                id: new_id("cnode"),
                sub_id: sub_id.to_string(),
                name,
                protocol: "http".to_string(),
                server,
                port,
                uri: String::new(),
                outbound: Some(ob),
                latency_ms: 0,
                last_checked_at: String::new(),
            })
        }
        _ => None,
    }
}

fn percent_encode_token(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn is_supported_ss_method(m: &str) -> bool {
    matches!(
        m,
        "2022-blake3-aes-128-gcm"
            | "2022-blake3-aes-256-gcm"
            | "2022-blake3-chacha20-poly1305"
            | "aes-128-gcm"
            | "aes-192-gcm"
            | "aes-256-gcm"
            | "chacha20-ietf-poly1305"
            | "xchacha20-ietf-poly1305"
            | "aes-128-ctr"
            | "aes-192-ctr"
            | "aes-256-ctr"
            | "aes-128-cfb"
            | "aes-192-cfb"
            | "aes-256-cfb"
            | "rc4-md5"
            | "chacha20-ietf"
            | "xchacha20"
            | "none"
    )
}

fn parse_clash_yaml_rules(yaml_text: &str) -> Vec<ClashRuleChunk> {
    let mut chunks: Vec<ClashRuleChunk> = Vec::new();
    let mut in_rules = false;
    let mut rules_indent = -1isize;

    for raw_line in yaml_text.lines() {
        let no_cr = raw_line.trim_end_matches('\r');
        let trimmed = no_cr.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = count_leading_spaces(no_cr);
        if !in_rules {
            if trimmed == "rules:" {
                in_rules = true;
                rules_indent = indent;
            }
            continue;
        }
        if indent <= rules_indent && !trimmed.starts_with('-') {
            break;
        }
        if !trimmed.starts_with('-') {
            continue;
        }
        let entry = clean_yaml_value(trimmed.trim_start_matches('-').trim());
        let parts: Vec<&str> = entry.split(',').collect();
        if parts.len() < 3 {
            continue;
        }
        let kind = parts[0].trim().to_uppercase();
        let val = parts[1].trim().to_lowercase();
        let target = parts[2].trim().to_uppercase();
        let action = match target.as_str() {
            "DIRECT" => "direct",
            "REJECT" | "REJECT-DROP" => "reject",
            _ => "proxy",
        };

        let mut push_item = |k: &str, v: String| {
            if chunks.last().map(|c| c.action.as_str()) != Some(action) {
                chunks.push(ClashRuleChunk {
                    action: action.to_string(),
                    ..ClashRuleChunk::default()
                });
            }
            let cur = chunks.last_mut().unwrap();
            match k {
                "DOMAIN" => cur.domain.push(v),
                "DOMAIN-SUFFIX" => cur.domain_suffix.push(v),
                "DOMAIN-KEYWORD" => cur.domain_keyword.push(v),
                "IP-CIDR" => cur.ip_cidr.push(v),
                _ => {}
            }
        };

        match kind.as_str() {
            "DOMAIN" | "DOMAIN-SUFFIX" => {
                if let Some((disp, _)) = normalize_idn_domain(&val) {
                    push_item(&kind, disp);
                } else if !val.is_empty() && !val.contains(char::is_whitespace) {
                    push_item(&kind, val);
                }
            }
            "DOMAIN-KEYWORD" => {
                if !val.is_empty() && !val.contains(char::is_whitespace) {
                    push_item("DOMAIN-KEYWORD", val);
                }
            }
            "IP-CIDR" => {
                if let Ok(net) = val.parse::<Ipv4Net>() {
                    push_item("IP-CIDR", net.trunc().to_string());
                }
            }
            _ => {}
        }
    }
    chunks
}

pub fn normalize_clash_rule_position(raw: &str) -> &'static str {
    if raw.trim().eq_ignore_ascii_case("append") {
        "append"
    } else {
        "prepend"
    }
}

pub fn normalize_clash_rule_action(raw: &str) -> Result<&'static str> {
    match raw.trim().to_uppercase().as_str() {
        "" | "DIRECT" | "直连" | "直连放行" | "放行" => Ok("direct"),
        "PROXY" | "代理" | "走代理" => Ok("proxy"),
        "REJECT" | "REJECT-DROP" | "拦截" | "屏蔽" | "拦截屏蔽" => Ok("reject"),
        other => bail!("不支持的规则动作: {other}，支持 direct / proxy / reject"),
    }
}

fn is_known_clash_rule_type_token(tok: &str) -> bool {
    matches!(
        tok.trim().to_uppercase().as_str(),
        "DOMAIN-SUFFIX"
            | "SUFFIX"
            | "DOMAIN"
            | "FULL"
            | "HOST"
            | "DOMAIN-KEYWORD"
            | "KEYWORD"
            | "IP-CIDR"
            | "IP-CIDR6"
            | "CIDR"
            | "DST-PORT"
            | "PORT"
            | "PROCESS-NAME"
            | "PROCESS"
    )
}

fn map_third_party_clash_target(raw: &str) -> &'static str {
    match raw.trim().to_uppercase().as_str() {
        "DIRECT" | "直连" | "直连放行" | "放行" => "direct",
        "REJECT" | "REJECT-DROP" | "拦截" | "屏蔽" | "拦截屏蔽" => "reject",
        _ => "proxy",
    }
}

fn try_normalize_ipv4_or_cidr(s: &str) -> Option<String> {
    let v = s.trim();
    if !v.contains('/') {
        if let Ok(IpAddr::V4(v4)) = v.parse::<IpAddr>() {
            return Some(format!("{v4}/32"));
        }
        return None;
    }
    v.parse::<Ipv4Net>().ok().map(|n| n.trunc().to_string())
}

fn try_normalize_port_spec(s: &str) -> Option<String> {
    let v = s.trim();
    if v.is_empty() {
        return None;
    }
    if let Ok(p) = v.parse::<u16>() {
        return (p >= 1).then(|| p.to_string());
    }
    let idx = v.find(['-', ':'])?;
    let lo: u16 = v[..idx].trim().parse().ok()?;
    let hi: u16 = v[idx + 1..].trim().parse().ok()?;
    if lo == 0 || hi == 0 || lo > hi {
        return None;
    }
    if lo == hi {
        Some(lo.to_string())
    } else {
        Some(format!("{lo}-{hi}"))
    }
}

pub fn normalize_clash_custom_rule(
    raw_type: &str,
    raw_value: &str,
    raw_action: &str,
    raw_note: &str,
) -> Result<ClashCustomRule> {
    let mut note = raw_note.trim().to_string();
    let mut val_input = raw_value.trim().to_string();
    if let Some(idx) = val_input.find('#') {
        if note.is_empty() {
            note = val_input[idx + 1..].trim().to_string();
        }
        val_input = val_input[..idx].trim().to_string();
    }
    if val_input.starts_with("- ") || val_input.starts_with("-\t") {
        val_input = val_input[1..].trim().to_string();
    }
    val_input = clean_yaml_value(&val_input);

    let mut r_type = raw_type.trim().to_uppercase();
    let mut action_str = raw_action.trim().to_string();

    if val_input.contains(',') {
        let parts: Vec<String> = val_input.split(',').map(|p| p.trim().to_string()).collect();
        if parts.len() >= 3 && is_known_clash_rule_type_token(&parts[0]) {
            r_type = parts[0].to_uppercase();
            val_input = parts[1].clone();
            action_str = map_third_party_clash_target(&parts[2]).to_string();
        } else if parts.len() == 2 && is_known_clash_rule_type_token(&parts[0]) {
            r_type = parts[0].to_uppercase();
            val_input = parts[1].clone();
        } else if parts.len() == 2 {
            val_input = parts[0].clone();
            action_str = map_third_party_clash_target(&parts[1]).to_string();
        }
    }

    if r_type.is_empty() {
        r_type = "DOMAIN-SUFFIX".to_string();
    }
    r_type = match r_type.as_str() {
        "DOMAIN-SUFFIX" | "SUFFIX" => "DOMAIN-SUFFIX".to_string(),
        "DOMAIN" | "FULL" | "HOST" => "DOMAIN".to_string(),
        "DOMAIN-KEYWORD" | "KEYWORD" => "DOMAIN-KEYWORD".to_string(),
        "IP-CIDR" | "IP-CIDR6" | "CIDR" => "IP-CIDR".to_string(),
        "DST-PORT" | "PORT" => "DST-PORT".to_string(),
        "PROCESS-NAME" | "PROCESS" => "PROCESS-NAME".to_string(),
        other => bail!("不支持的规则类型: {other}"),
    };

    let action = normalize_clash_rule_action(&action_str)?.to_string();
    if val_input.is_empty() {
        bail!("规则匹配内容不能为空");
    }

    if r_type == "DOMAIN-SUFFIX" || r_type == "DOMAIN" {
        if let Some(cidr) = try_normalize_ipv4_or_cidr(&val_input) {
            r_type = "IP-CIDR".to_string();
            val_input = cidr;
        }
    }

    let norm_val = match r_type.as_str() {
        "DOMAIN-SUFFIX" | "DOMAIN" => normalize_idn_domain(&val_input)
            .map(|(d, _)| d)
            .ok_or_else(|| anyhow::anyhow!("无效的域名格式: {val_input}"))?,
        "DOMAIN-KEYWORD" => {
            let kw = val_input.trim().to_lowercase();
            if kw.is_empty() || kw.contains([' ', '\t', '/', '\\', ':']) {
                bail!("无效的域名关键字: {val_input}");
            }
            kw
        }
        "IP-CIDR" => try_normalize_ipv4_or_cidr(&val_input)
            .ok_or_else(|| anyhow::anyhow!("无效的 IPv4 地址或 CIDR 网段: {val_input}"))?,
        "DST-PORT" => try_normalize_port_spec(&val_input)
            .ok_or_else(|| anyhow::anyhow!("无效的目标端口: {val_input}，支持 1-65535"))?,
        "PROCESS-NAME" => {
            let mut p = val_input.trim().trim_end_matches(['/', '\\']).to_string();
            if let Some(idx) = p.rfind(['/', '\\']) {
                p = p[idx + 1..].to_string();
            }
            if p.to_lowercase().ends_with(".app") && p.len() > 4 {
                p.truncate(p.len() - 4);
            }
            if p.is_empty() {
                bail!("无效的进程名称");
            }
            p
        }
        _ => unreachable!(),
    };

    Ok(ClashCustomRule {
        id: new_id("crule"),
        rule_type: r_type,
        value: norm_val,
        action,
        position: "prepend".to_string(),
        note,
        enabled: true,
    })
}

pub fn parse_clash_custom_rules_text(
    text: &str,
    default_action: &str,
) -> Result<Vec<ClashCustomRule>> {
    let def_act = if default_action.is_empty() {
        "direct"
    } else {
        default_action
    };
    let mut out: Vec<ClashCustomRule> = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut current_pos = "prepend";

    for (idx, raw_line) in text.lines().enumerate() {
        let mut line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let hdr = strip_inline_yaml_comment(line).trim().to_lowercase();
        match hdr.as_str() {
            "rules:" | "rules: []" | "prepend-rules:" | "prepend-rules: []" => {
                current_pos = "prepend";
                continue;
            }
            "append-rules:" | "append-rules: []" => {
                current_pos = "append";
                continue;
            }
            _ => {}
        }
        let mut disabled = false;
        if let Some(rest) = line.strip_prefix("//") {
            disabled = true;
            line = rest.trim();
            if line.is_empty() {
                continue;
            }
        } else if let Some(rest) = line.strip_prefix("- //") {
            disabled = true;
            line = rest.trim();
            if line.is_empty() {
                continue;
            }
        }
        let mut r = normalize_clash_custom_rule("DOMAIN-SUFFIX", line, def_act, "")
            .map_err(|e| anyhow::anyhow!("第 {} 行规则无效: {e}", idx + 1))?;
        r.position = current_pos.to_string();
        r.enabled = !disabled;
        let key = format!("{}|{}", r.rule_type, r.value.to_lowercase());
        if let Some(&prev_idx) = seen.get(&key) {
            if out[prev_idx].position == r.position {
                out[prev_idx] = r;
            } else {
                out.remove(prev_idx);
                out.push(r);
                seen.clear();
                for (i, item) in out.iter().enumerate() {
                    seen.insert(format!("{}|{}", item.rule_type, item.value.to_lowercase()), i);
                }
            }
            continue;
        }
        seen.insert(key, out.len());
        out.push(r);
    }
    Ok(out)
}

pub fn build_merged_clash_rule_items(cfg: &ClashConfig) -> Vec<ClashRuleItem> {
    let mut out = Vec::new();
    let target_upper = |act: &str| match act.trim().to_lowercase().as_str() {
        "direct" => "DIRECT".to_string(),
        "reject" => "REJECT".to_string(),
        _ => "PROXY".to_string(),
    };

    for r in &cfg.custom_rules {
        if r.enabled && !r.value.is_empty() && normalize_clash_rule_position(&r.position) != "append"
        {
            out.push(ClashRuleItem {
                rule_type: r.rule_type.clone(),
                payload: r.value.clone(),
                target: target_upper(&r.action),
                source: "prepend".to_string(),
                custom_id: r.id.clone(),
            });
        }
    }

    for ch in &cfg.rule_chunks {
        let target = target_upper(&ch.action);
        for v in &ch.domain {
            out.push(ClashRuleItem {
                rule_type: "DOMAIN".to_string(),
                payload: v.clone(),
                target: target.clone(),
                source: "subscription".to_string(),
                custom_id: String::new(),
            });
        }
        for v in &ch.domain_suffix {
            out.push(ClashRuleItem {
                rule_type: "DOMAIN-SUFFIX".to_string(),
                payload: v.clone(),
                target: target.clone(),
                source: "subscription".to_string(),
                custom_id: String::new(),
            });
        }
        for v in &ch.domain_keyword {
            out.push(ClashRuleItem {
                rule_type: "DOMAIN-KEYWORD".to_string(),
                payload: v.clone(),
                target: target.clone(),
                source: "subscription".to_string(),
                custom_id: String::new(),
            });
        }
        for v in &ch.ip_cidr {
            out.push(ClashRuleItem {
                rule_type: "IP-CIDR".to_string(),
                payload: v.clone(),
                target: target.clone(),
                source: "subscription".to_string(),
                custom_id: String::new(),
            });
        }
    }

    for r in &cfg.custom_rules {
        if r.enabled && !r.value.is_empty() && normalize_clash_rule_position(&r.position) == "append"
        {
            out.push(ClashRuleItem {
                rule_type: r.rule_type.clone(),
                payload: r.value.clone(),
                target: target_upper(&r.action),
                source: "append".to_string(),
                custom_id: r.id.clone(),
            });
        }
    }

    let match_target = if cfg.mode.trim().eq_ignore_ascii_case("direct") {
        "DIRECT"
    } else {
        "PROXY"
    };
    let cn_list = effective_cn_domains(cfg);
    if !cn_list.is_empty() {
        let label = if cfg.cn_domains_customized {
            format!("CN Domains — 大陆域名兜底，自定义 {} 条", cn_list.len())
        } else {
            format!(
                "CN Domains + GeoSite-CN — 大陆全量域名库 9680+ 条，核心 {} 条",
                cn_list.len()
            )
        };
        out.push(ClashRuleItem {
            rule_type: "DOMAIN-SUFFIX".to_string(),
            payload: label,
            target: "DIRECT".to_string(),
            source: "builtin".to_string(),
            custom_id: "__cn_domains__".to_string(),
        });
    }
    out.push(ClashRuleItem {
        rule_type: "GEOIP".to_string(),
        payload: "CN".to_string(),
        target: "DIRECT".to_string(),
        source: "builtin".to_string(),
        custom_id: String::new(),
    });
    out.push(ClashRuleItem {
        rule_type: "MATCH".to_string(),
        payload: "*".to_string(),
        target: match_target.to_string(),
        source: "builtin".to_string(),
        custom_id: String::new(),
    });
    out
}

pub fn count_clash_sub_rules(chunks: &[ClashRuleChunk]) -> usize {
    chunks
        .iter()
        .map(|ch| {
            ch.domain.len()
                + ch.domain_suffix.len()
                + ch.domain_keyword.len()
                + ch.ip_cidr.len()
        })
        .sum()
}

pub fn match_clash_host_rule(host: &str, cfg: &ClashConfig) -> Option<(String, bool, String)> {
    let trimmed = host.trim().trim_end_matches('.').to_lowercase();
    if trimmed.is_empty() {
        return None;
    }
    let h = canonical_host_fast(&trimmed);

    let match_custom = |want_append: bool| -> Option<(String, String)> {
        for r in &cfg.custom_rules {
            if !r.enabled {
                continue;
            }
            let is_append = normalize_clash_rule_position(&r.position) == "append";
            if is_append != want_append {
                continue;
            }
            let matched = match r.rule_type.as_str() {
                "DOMAIN" => h == canonical_host_fast(&r.value),
                "DOMAIN-SUFFIX" => {
                    let rv = canonical_host_fast(&r.value);
                    h == rv || h.ends_with(&format!(".{rv}"))
                }
                "DOMAIN-KEYWORD" => expand_keyword_for_wire(&r.value)
                    .iter()
                    .any(|kw| h.contains(kw) || (trimmed != h && trimmed.contains(kw))),
                _ => false,
            };
            if matched {
                return Some((
                    r.action.clone(),
                    format!("{},{} -> {}", r.rule_type, r.value, r.action.to_uppercase()),
                ));
            }
        }
        None
    };

    if let Some((act, desc)) = match_custom(false) {
        return Some((act, true, desc));
    }
    for ch in &cfg.rule_chunks {
        for d in &ch.domain {
            if h == canonical_host_fast(d) {
                return Some((
                    ch.action.clone(),
                    false,
                    format!("DOMAIN,{d} -> {}", ch.action.to_uppercase()),
                ));
            }
        }
        for sfx in &ch.domain_suffix {
            let asfx = canonical_host_fast(sfx);
            if h == asfx || h.ends_with(&format!(".{asfx}")) {
                return Some((
                    ch.action.clone(),
                    false,
                    format!("DOMAIN-SUFFIX,{sfx} -> {}", ch.action.to_uppercase()),
                ));
            }
        }
        for kw in &ch.domain_keyword {
            if !kw.is_empty()
                && expand_keyword_for_wire(kw)
                    .iter()
                    .any(|wkw| h.contains(wkw) || (trimmed != h && trimmed.contains(wkw)))
            {
                return Some((
                    ch.action.clone(),
                    false,
                    format!("DOMAIN-KEYWORD,{kw} -> {}", ch.action.to_uppercase()),
                ));
            }
        }
    }
    if let Some((act, desc)) = match_custom(true) {
        return Some((act, true, desc));
    }
    None
}
