use std::collections::HashSet;

pub const CHINESE_HANZI_PUNYCODE_REGEX: &str = r"(^|\.)xn--[a-z0-9-]*[0-9][a-z0-9-]*$";

pub const BUILTIN_DIRECT_SERVICE_DOMAINS: &[&str] = &[
    "steamserver.net",
    "steamconnecttest.com",
];

pub const DEFAULT_CN_DOMAIN_SUFFIXES: &[&str] = &[
    "cn",
    "xn--fiqs8s",
    "xn--55qx5d",
    "xn--io0a7i",
    "qq.com",
    "weixin.qq.com",
    "wechat.com",
    "servicewechat.com",
    "tenpay.com",
    "gtimg.cn",
    "gtimg.com",
    "qpic.cn",
    "qlogo.cn",
    "myapp.com",
    "tencent.com",
    "tencent-cloud.net",
    "tencentcloudapi.com",
    "myqcloud.com",
    "idqqimg.com",
    "qqmail.com",
    "wework.qq.com",
    "work.weixin.qq.com",
    "feishu.cn",
    "feishucdn.com",
    "feishuoffice.com",
    "larkoffice.com",
    "larksuite.com",
    "bytedance.com",
    "byteimg.com",
    "bytescm.com",
    "bytetos.com",
    "byted-static.com",
    "bytednsdoc.com",
    "bytegoofy.com",
    "bytegecko.com",
    "bytesfield.com",
    "byteacctimg.com",
    "byteeffecttos.com",
    "bdurl.net",
    "pstatp.com",
    "snssdk.com",
    "amemv.com",
    "zijieapi.com",
    "zjcdn.com",
    "douyin.com",
    "douyinpic.com",
    "douyinvod.com",
    "douyincdn.com",
    "douyinliving.com",
    "douyinstatic.com",
    "doubao.com",
    "ixigua.com",
    "ixiguavideo.com",
    "toutiao.com",
    "toutiaovod.com",
    "toutiaocdn.com",
    "toutiaopage.com",
    "huoshan.com",
    "huoshanzhibo.com",
    "volces.com",
    "volcengine.com",
    "volccdn.com",
    "ibytedtos.com",
    "taobao.com",
    "tmall.com",
    "tbcdn.cn",
    "alicdn.com",
    "aliyun.com",
    "aliyuncs.com",
    "alipay.com",
    "alipayobjects.com",
    "1688.com",
    "dingtalk.com",
    "amap.com",
    "autonavi.com",
    "youku.com",
    "ele.me",
    "mmstat.com",
    "baidu.com",
    "bdstatic.com",
    "bdimg.com",
    "baidupcs.com",
    "bcebos.com",
    "jd.com",
    "360buyimg.com",
    "jdcloud.com",
    "jcloudcs.com",
    "bilibili.com",
    "bilivideo.com",
    "bilivideo.cn",
    "hdslb.com",
    "biliimg.com",
    "163.com",
    "126.com",
    "126.net",
    "127.net",
    "netease.com",
    "xiaomi.com",
    "mi.com",
    "miui.com",
    "huawei.com",
    "vmall.com",
    "dbankcdn.com",
    "hicloud.com",
    "meituan.com",
    "meituan.net",
    "dianping.com",
    "sankuai.com",
    "pinduoduo.com",
    "yangkeduo.com",
    "xiaohongshu.com",
    "xhscdn.com",
    "zhihu.com",
    "zhimg.com",
    "weibo.com",
    "sina.com",
    "sinaimg.cn",
    "kuaishou.com",
    "kwaicdn.com",
    "kwai.net",
    "gifshow.com",
    "chenzhongtech.com",
    "yximgs.com",
    "ctrip.com",
    "iqiyi.com",
    "qiyi.com",
    "iqiyipic.com",
    "mgtv.com",
    "hunantv.com",
    "ykimg.com",
    "cibntv.net",
    "sohu.com",
    "douban.com",
    "csdn.net",
    "jianshu.com",
    "juejin.cn",
    "gitee.com",
    "oschina.net",
    "npmjs.taobao.org",
    "npmmirror.com",
    "tuna.tsinghua.edu.cn",
    "ustc.edu.cn",
    "12306.cn",
    "icbc.com.cn",
    "cmbchina.com",
    "boc.cn",
    "ccb.com",
    "abchina.com",
    "10086.cn",
    "10010.com",
    "189.cn",
    "cdn-apple.com",
    "mzstatic.com",
    "icloud-content.com",
    "aaplimg.com",
    "akadns.net",
    "chinacache.net",
    "cdnetworks.com",
    "azure.cn",
    "21vbluecloud.com",
    "ipip.net",
    "yunduns.com",
    "cip.cc",
    "ip138.com",
    "ip.cn",
    "speedtest.cn",
    "biligame.com",
    "biliapi.net",
    "biliapi.com",
    "mihoyo.com",
    "miyoushe.com",
    "bhsr.com",
    "anticheatexpert.com",
    "igamecj.com",
    "gameley.com",
    "wegame.com.cn",
    "hypergryph.com",
    "hg-cdn.com",
    "papegames.com",
    "kurogames.com",
    "wmupd.com",
    "wanmei.com",
    "steam.clngaa.com",
    "dl.steam.clngaa.com",
    "st.dl.eccdnx.com",
    "st.dl.bscstorage.net",
    "pphimalayanrt.com",
    "steamcontent.tnkjmec.com",
    "tnkjmec.com",
    "steamchina.com",
    "wmsjsteam.com",
    "steampowered.com.8686c.com",
    "steamstatic.com.8686c.com",
    "alibaba.cdn.steampipe.steamcontent.com",
    "steamserver.net",
    "steamconnecttest.com",
    "cainiao.com",
    "tbcache.com",
    "wechatpay.cn",
    "deepseek.com",
    "moonshot.cn",
    "taptap.cn",
    "quark.cn",
    "uc.cn",
    "wps.cn",
    "kingsoft.com",
    "alipan.com",
    "aliyundrive.com",
    "gaode.com",
    "didiglobal.com",
    "ximalaya.com",
    "kugou.com",
    "115.com",
    "yuque.com",
];

pub fn contains_chinese_hanzi(s: &str) -> bool {
    s.chars().any(|c| ('\u{4E00}'..='\u{9FFF}').contains(&c))
}

pub fn domain_to_ascii(raw: &str) -> String {
    let mut s = raw.trim().trim_end_matches('.').to_lowercase();
    if let Some(stripped) = s.strip_prefix("*.") {
        s = stripped.to_string();
    } else if let Some(stripped) = s.strip_prefix('.') {
        s = stripped.to_string();
    }
    if s.is_empty() {
        return String::new();
    }
    idna::domain_to_ascii(&s).unwrap_or_default()
}

pub fn canonical_host_fast(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('.').to_lowercase();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.is_ascii() {
        return trimmed;
    }
    let ascii = domain_to_ascii(&trimmed);
    if ascii.is_empty() {
        trimmed
    } else {
        ascii
    }
}

/// Normalizes a domain/URL input into `(display_domain, ascii_punycode)` if valid.
pub fn normalize_idn_domain(raw: &str) -> Option<(String, String)> {
    let mut s = raw.trim().to_string();
    if s.is_empty() {
        return None;
    }
    if s.contains("://") {
        if let Ok(u) = url::Url::parse(&s) {
            s = u.host_str()?.to_string();
        }
    } else if let Some(idx) = s.find(['/', '?', '#']) {
        s.truncate(idx);
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        if !h.contains(':') && p.parse::<u16>().is_ok() {
            s = h.to_string();
        }
    }
    s = s
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_lowercase();
    if let Some(rest) = s.strip_prefix("*.") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix('.') {
        s = rest.to_string();
    }
    if s.is_empty() || s.contains(char::is_whitespace) || s.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let ascii = idna::domain_to_ascii(&s).ok()?;
    if ascii.is_empty()
        || ascii.starts_with('-')
        || ascii.ends_with('-')
        || ascii.contains("..")
        || !ascii
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
    {
        return None;
    }
    Some((s, ascii))
}

pub fn expand_keyword_for_wire(kw: &str) -> Vec<String> {
    let clean = kw.trim().to_lowercase();
    if clean.is_empty() {
        return Vec::new();
    }
    let mut out = vec![clean.clone()];
    if !clean.is_ascii() {
        if let Ok(ascii) = idna::domain_to_ascii(&clean) {
            if !ascii.is_empty() && ascii != clean {
                out.push(ascii);
            }
        }
    }
    out
}

pub fn normalize_cn_domain_text(text: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for tok in text.split(|c: char| {
        c == '\n' || c == '\r' || c == ',' || c == ';' || c == '，' || c == '；' || c.is_whitespace()
    }) {
        let t = tok.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with("//") {
            continue;
        }
        if let Some((disp, ascii)) = normalize_idn_domain(t) {
            if seen.insert(ascii) {
                out.push(disp);
            }
        }
    }
    out
}

pub fn to_ascii_domain_slice(list: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(list.len());
    for raw in list {
        let a = canonical_host_fast(raw);
        if !a.is_empty() && seen.insert(a.clone()) {
            out.push(a);
        }
    }
    out
}

pub fn match_cn_domain(host: &str, cn_domains: &[String]) -> bool {
    let h = canonical_host_fast(host);
    if h.is_empty() {
        return false;
    }
    for d in cn_domains {
        let ad = canonical_host_fast(d);
        if !ad.is_empty() && (h == ad || h.ends_with(&format!(".{ad}"))) {
            return true;
        }
    }
    false
}
