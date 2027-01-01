pub mod clash_parser;
pub mod cn_domains;
pub mod generator;
pub mod model;
pub mod netenv;
pub mod ovpn_parser;
pub mod prober;
pub mod server;
pub mod simulate;
pub mod tunnel_bridge;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clash_parser::{
        build_merged_clash_rule_items, parse_clash_custom_rules_text,
        parse_clash_subscription_full,
    };
    use crate::generator::{generate_kernel_config, GeneratorOptions};
    use crate::model::{
        parse_quick_proxy, validate_series_conflict, AppConfig, Series, Store,
        RESIDENTIAL_MODE_GLOBAL,
    };
    use crate::netenv::detect_environment;
    use crate::ovpn_parser::parse_and_sanitize_ovpn;
    use crate::prober::classify_asn_and_org;
    use crate::simulate::simulate_route;

    #[test]
    fn parses_clash_yaml_and_uris_with_rules() {
        let yaml = r#"
# subscription-userinfo: upload=1073741824; download=2147483648; total=107374182400; expire=1893456000
proxies:
  - { name: "🇭🇰 香港 IEPL 01", type: vless, server: hk1.example.net, port: 443, uuid: "00000000-0000-4000-8000-000000000001", tls: true, servername: www.microsoft.com, client-fingerprint: chrome, flow: xtls-rprx-vision, reality-opts: { public-key: "m1f5L7K4jR9x2Q8vN3pW6tY0zA1bC4dE7fG8hI9jK0A", short-id: "1a2b" } }
  - name: "🇺🇸 美国 Hysteria2"
    type: hysteria2
    server: us1.example.net
    port: 8443
    ports: 20000-30000
    password: secretpassword
    sni: us1.example.net
    obfs: salamander
    obfs-password: obfspw
rules:
  - DOMAIN-SUFFIX,openai.com,PROXY
  - DOMAIN-SUFFIX,gov.cn,DIRECT
"#;
        let (nodes, chunks, rem, exp) =
            parse_clash_subscription_full(yaml, "csub-test").expect("parse yaml");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].protocol, "vless");
        assert_eq!(nodes[1].protocol, "hysteria2");
        assert_eq!(chunks.len(), 2);
        assert!(!rem.is_empty());
        assert_eq!(exp, "2030-01-01");
    }

    #[test]
    fn parses_residential_quick_formats_and_generates_valid_2hop_kernel_config() {
        let tmp = std::env::temp_dir().join(format!("xyhomeip-ios-test-{}", model::new_id("t")));
        let store = Store::open(&tmp).expect("open store");

        let p1 =
            parse_quick_proxy("us-isp.example.com:10800:user01:pass01", "socks5").expect("quick");
        assert_eq!(p1.server, "us-isp.example.com");
        assert_eq!(p1.port, 10800);
        assert_eq!(p1.username, "user01");
        assert_eq!(p1.password, "pass01");

        let uri_list = "vless://00000000-0000-4000-8000-000000000001@198.51.100.10:443?security=reality&sni=example.com&fp=chrome&pbk=m1f5L7K4jR9x2Q8vN3pW6tY0zA1bC4dE7fG8hI9jK0A&sid=0102&flow=xtls-rprx-vision#HK-Node\n";
        let (nodes, chunks, _, _) =
            parse_clash_subscription_full(uri_list, "csub-1").expect("parse uri");

        let updated = store
            .update(|cfg| {
                let mut res_proxy = p1.clone();
                res_proxy.id = "res-1".to_string();
                res_proxy.name = "美国原生家宽".to_string();
                cfg.proxies.push(res_proxy);

                cfg.series.push(Series {
                    id: "ser-openai".to_string(),
                    name: "OpenAI 模板".to_string(),
                    proxy_id: "res-1".to_string(),
                    backup_proxy_id: String::new(),
                    fail_mode: "strict".to_string(),
                    enabled: true,
                    apps: Vec::new(),
                    domains: vec!["openai.com".to_string(), "chatgpt.com".to_string()],
                });

                cfg.clash.enabled = true;
                cfg.clash.subscriptions.push(model::ClashSubscription {
                    id: "csub-1".to_string(),
                    name: "测试订阅".to_string(),
                    url: String::new(),
                    updated_at: "01-01 12:00".to_string(),
                    node_count: nodes.len(),
                    selected_node_id: "__auto__".to_string(),
                    nodes,
                    rule_chunks: chunks,
                    ..Default::default()
                });
                Ok(())
            })
            .expect("update store");

        let env = detect_environment(&updated);
        let kcfg = generate_kernel_config(
            &updated,
            &env,
            &tmp,
            &GeneratorOptions {
                include_tun_inbound: true,
                bind_local_inbounds: false,
                tun_subnet: "198.51.100.1/30".to_string(),
                mtu: 1400,
            },
        )
        .expect("generate kernel config");
        kcfg.validate().expect("kernel config validates cleanly");

        // Verify 2-hop detour chain: `out-res-1` detours through `clash-select`
        let res_ob = kcfg
            .outbounds
            .iter()
            .find(|o| o.tag == "out-res-1")
            .expect("out-res-1");
        assert_eq!(res_ob.detour.as_deref(), Some("clash-select"));

        // Verify Route Simulator parity & strict zero-parentheses (`no-paren-data`) in dynamic strings
        let sim_res =
            simulate_route(&updated, &env, "https://chatgpt.com/").expect("simulate series");
        assert_eq!(sim_res.category, "residential");
        for field in [
            &sim_res.matched_stage,
            &sim_res.matched_rule,
            &sim_res.dns_path,
            &sim_res.transit_hop,
            &sim_res.exit_hop,
            &sim_res.fail_policy,
        ] {
            assert!(
                !field.contains('(')
                    && !field.contains(')')
                    && !field.contains('（')
                    && !field.contains('）'),
                "no-paren-data violation in simulate field: {field}"
            );
        }

        let sim_cn = simulate_route(&updated, &env, "taobao.com").expect("simulate cn");
        assert_eq!(sim_cn.category, "direct");

        // Global residential mode check
        let mut global_cfg: AppConfig = updated.clone();
        global_cfg.residential_mode = RESIDENTIAL_MODE_GLOBAL.to_string();
        let sim_global =
            simulate_route(&global_cfg, &env, "github.com").expect("simulate global res");
        assert_eq!(sim_global.category, "residential");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn validates_series_conflicts_ovpn_and_purity_no_parens() {
        let existing = vec![Series {
            id: "ser-1".to_string(),
            name: "Google 模板".to_string(),
            proxy_id: "res-1".to_string(),
            backup_proxy_id: String::new(),
            fail_mode: "strict".to_string(),
            enabled: true,
            apps: Vec::new(),
            domains: vec!["google.com".to_string()],
        }];
        let dup = Series {
            id: String::new(),
            name: "Google 系列".to_string(),
            proxy_id: "res-1".to_string(),
            backup_proxy_id: String::new(),
            fail_mode: "strict".to_string(),
            enabled: true,
            apps: Vec::new(),
            domains: vec!["gemini.google.com".to_string()],
        };
        assert!(validate_series_conflict(&existing, &dup).is_err());

        let ovpn = r#"
client
dev tun
proto udp
remote vpn.corp.example.com 1194
route 10.88.0.0 255.255.0.0
dhcp-option DOMAIN corp.internal
auth-user-pass
script-security 2
up /etc/evil.sh
<ca>
TEST-CA
</ca>
"#;
        let parsed_ovpn = parse_and_sanitize_ovpn(ovpn).expect("ovpn");
        assert_eq!(parsed_ovpn.server, "vpn.corp.example.com");
        assert_eq!(parsed_ovpn.port, 1194);
        assert!(parsed_ovpn.needs_user_pass);
        assert_eq!(parsed_ovpn.static_routes, vec!["10.88.0.0/16"]);
        assert_eq!(parsed_ovpn.static_dns_domains, vec!["corp.internal"]);
        assert!(!parsed_ovpn.sanitized_content.contains("evil.sh"));

        let rules =
            parse_clash_custom_rules_text("prepend-rules:\n- DOMAIN-SUFFIX,apple.com,DIRECT\nappend-rules:\n- IP-CIDR,1.1.1.1/32,PROXY", "direct")
                .expect("custom rules");
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].position, "prepend");
        assert_eq!(rules[1].position, "append");

        let mut ccfg = model::ClashConfig::default();
        ccfg.custom_rules = rules;
        for item in build_merged_clash_rule_items(&ccfg) {
            assert!(
                !item.payload.contains('(')
                    && !item.payload.contains(')')
                    && !item.payload.contains('（')
                    && !item.payload.contains('）'),
                "no-paren-data violation in rule payload: {}",
                item.payload
            );
        }

        for (asn, isp, org, ut, h, p, m) in [
            ("AS7922", "Comcast Cable", "", "isp", false, false, false),
            ("AS16509", "Amazon.com", "AWS", "hosting", true, false, false),
            ("AS21928", "T-Mobile USA", "", "isp", false, false, true),
        ] {
            let (_, _, summary) = classify_asn_and_org(asn, isp, org, ut, h, p, m);
            assert!(
                !summary.contains('(')
                    && !summary.contains(')')
                    && !summary.contains('（')
                    && !summary.contains('）'),
                "no-paren-data violation in purity summary: {summary}"
            );
        }
    }
}
