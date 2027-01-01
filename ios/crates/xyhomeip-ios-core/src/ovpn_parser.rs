use std::collections::HashSet;
use std::net::Ipv4Addr;

use anyhow::{bail, Result};
use ipnet::Ipv4Net;

use crate::cn_domains::normalize_idn_domain;

#[derive(Debug, Clone, Default)]
pub struct ParsedOVPN {
    pub sanitized_content: String,
    pub server: String,
    pub port: u16,
    pub proto: String,
    pub needs_user_pass: bool,
    pub needs_key_pass: bool,
    pub static_routes: Vec<String>,
    pub static_dns_domains: Vec<String>,
}

const BLOCKED_DIRECTIVES: &[&str] = &[
    "script-security",
    "up",
    "down",
    "route-up",
    "route-pre-down",
    "ipchange",
    "client-connect",
    "client-disconnect",
    "learn-address",
    "tls-verify",
    "auth-user-pass-verify",
    "plugin",
    "management",
    "management-hold",
    "management-query-passwords",
    "management-client",
    "log",
    "log-append",
    "status",
    "writepid",
    "chroot",
    "daemon",
    "cd",
    "user",
    "group",
    "service",
    "msg-channel",
    "windows-driver",
    "dev-node",
    "askpass",
];

const INLINE_TAGS: &[&str] = &[
    "ca",
    "cert",
    "key",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "pkcs12",
    "extra-certs",
    "http-proxy-user-pass",
    "connection",
];

pub fn parse_and_sanitize_ovpn(raw_content: &str) -> Result<ParsedOVPN> {
    let trimmed = raw_content.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        bail!(".ovpn 配置内容不能为空");
    }
    if trimmed.len() > 2 * 1024 * 1024 {
        bail!(".ovpn 配置文件体积超出限制");
    }

    let blocked: HashSet<&str> = BLOCKED_DIRECTIVES.iter().copied().collect();
    let inline_tags: HashSet<&str> = INLINE_TAGS.iter().copied().collect();

    let mut parsed = ParsedOVPN {
        port: 1194,
        proto: "udp".to_string(),
        ..ParsedOVPN::default()
    };

    let mut out_lines = Vec::new();
    let mut in_block = String::new();
    let mut block_buf = String::new();
    let mut has_remote = false;
    let mut seen_routes = HashSet::new();
    let mut seen_domains = HashSet::new();

    for raw_line in trimmed.replace("\r\n", "\n").lines() {
        let line_trim = raw_line.trim();
        if !in_block.is_empty() {
            let close_tag = format!("</{in_block}>");
            if line_trim.eq_ignore_ascii_case(&close_tag) {
                let upper = block_buf.to_uppercase();
                if in_block == "key"
                    && (upper.contains("BEGIN ENCRYPTED PRIVATE KEY")
                        || (upper.contains("PROC-TYPE:") && upper.contains("ENCRYPTED")))
                {
                    parsed.needs_key_pass = true;
                }
                out_lines.push(format!("<{in_block}>"));
                out_lines.push(block_buf.trim_end().to_string());
                out_lines.push(format!("</{in_block}>"));
                in_block.clear();
                block_buf.clear();
            } else {
                block_buf.push_str(raw_line);
                block_buf.push('\n');
            }
            continue;
        }

        if line_trim.is_empty() || line_trim.starts_with('#') || line_trim.starts_with(';') {
            continue;
        }

        if line_trim.starts_with('<') && line_trim.ends_with('>') && !line_trim.starts_with("</") {
            let tag = line_trim[1..line_trim.len() - 1].trim().to_lowercase();
            if inline_tags.contains(tag.as_str()) {
                in_block = tag;
                block_buf.clear();
                continue;
            }
        }

        let tokens = split_ovpn_tokens(line_trim);
        if tokens.is_empty() {
            continue;
        }
        let directive = tokens[0].to_lowercase();
        if blocked.contains(directive.as_str()) {
            continue;
        }

        match directive.as_str() {
            "remote" => {
                if tokens.len() >= 2 {
                    let host = tokens[1].trim().to_string();
                    if !host.is_empty() {
                        has_remote = true;
                        if parsed.server.is_empty() {
                            parsed.server = host;
                            if tokens.len() >= 3 {
                                if let Ok(p) = tokens[2].parse::<u16>() {
                                    if p > 0 {
                                        parsed.port = p;
                                    }
                                }
                            }
                            if tokens.len() >= 4 {
                                let pr = tokens[3].to_lowercase();
                                if pr.starts_with("tcp") {
                                    parsed.proto = "tcp".to_string();
                                } else if pr.starts_with("udp") {
                                    parsed.proto = "udp".to_string();
                                }
                            }
                        }
                    }
                }
            }
            "port" if tokens.len() >= 2 => {
                if let Ok(p) = tokens[1].parse::<u16>() {
                    if p > 0 {
                        parsed.port = p;
                    }
                }
            }
            "proto" if tokens.len() >= 2 => {
                let pr = tokens[1].to_lowercase();
                if pr.starts_with("tcp") {
                    parsed.proto = "tcp".to_string();
                } else if pr.starts_with("udp") {
                    parsed.proto = "udp".to_string();
                }
            }
            "auth-user-pass" => {
                parsed.needs_user_pass = true;
            }
            "route" if tokens.len() >= 2 => {
                if let Ok(net_ip) = tokens[1].parse::<Ipv4Addr>() {
                    let mask = tokens
                        .get(2)
                        .and_then(|m| m.parse::<Ipv4Addr>().ok())
                        .unwrap_or(Ipv4Addr::new(255, 255, 255, 255));
                    let prefix = u32::from(mask).leading_ones() as u8;
                    if let Ok(cidr) = Ipv4Net::new(net_ip, prefix) {
                        let norm = cidr.trunc().to_string();
                        if seen_routes.insert(norm.clone()) {
                            parsed.static_routes.push(norm);
                        }
                    }
                }
            }
            "dhcp-option" if tokens.len() >= 3 => {
                let kind = tokens[1].to_uppercase();
                if kind == "DOMAIN" || kind == "DOMAIN-SEARCH" {
                    if let Some((disp, ascii)) = normalize_idn_domain(&tokens[2]) {
                        if seen_domains.insert(ascii) {
                            parsed.static_dns_domains.push(disp);
                        }
                    }
                }
            }
            _ => {}
        }

        out_lines.push(line_trim.to_string());
    }

    if !in_block.is_empty() {
        bail!(".ovpn 内联标签 <{in_block}> 未闭合");
    }
    if !has_remote || parsed.server.is_empty() {
        bail!(".ovpn 配置缺少有效的 remote 服务器地址");
    }

    parsed.sanitized_content = out_lines.join("\n");
    Ok(parsed)
}

pub fn normalize_openvpn_extra_domains(raw: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in raw {
        for tok in item.split(|c: char| {
            c == '\n'
                || c == '\r'
                || c == ','
                || c == ';'
                || c == '，'
                || c == '；'
                || c.is_whitespace()
        }) {
            let t = tok.trim();
            if t.is_empty() {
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

pub fn normalize_openvpn_extra_cidrs(raw: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in raw {
        for tok in item.split(|c: char| {
            c == '\n'
                || c == '\r'
                || c == ','
                || c == ';'
                || c == '，'
                || c == '；'
                || c.is_whitespace()
        }) {
            let t = tok.trim();
            if t.is_empty() {
                continue;
            }
            if let Ok(net) = t.parse::<Ipv4Net>() {
                let norm = net.trunc().to_string();
                if seen.insert(norm.clone()) {
                    out.push(norm);
                }
            } else if let Ok(ip) = t.parse::<Ipv4Addr>() {
                let norm = format!("{ip}/32");
                if seen.insert(norm.clone()) {
                    out.push(norm);
                }
            }
        }
    }
    out
}

fn split_ovpn_tokens(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;

    for ch in line.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            continue;
        }
        if ch == '#' || ch == ';' {
            break;
        }
        if ch == ' ' || ch == '\t' {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            continue;
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}
