use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ns_model::{
    AdapterKind, CheckResult, FilePath, HostName, Hypothesis, Luid, MacAddr, Observation, OsError,
    SensitiveIp, Ssid, TargetId, TargetSpec, UrlValue, UserName,
};
use ns_platform::{AdapterRecord, RecordedValue, RecordingFile, RequestKey, SystemData};
use serde::{Deserialize, Serialize};

use crate::model::ReportDocument;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplacementCategory {
    Ip,
    Mac,
    Host,
    Url,
    Ssid,
    User,
    Path,
    Adapter,
    Device,
    OsError,
}

impl ReplacementCategory {
    pub fn label_ru(self) -> &'static str {
        match self {
            Self::Ip => "IP-адрес",
            Self::Mac => "MAC-адрес",
            Self::Host => "Имя узла",
            Self::Url => "URL",
            Self::Ssid => "Wi-Fi SSID",
            Self::User => "Пользователь",
            Self::Path => "Путь / ресурс",
            Self::Adapter => "Адаптер",
            Self::Device => "Устройство",
            Self::OsError => "Ошибка API",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ReplacementEntry {
    pub category: ReplacementCategory,
    pub original: String,
    pub anonymized: String,
}

const DEFAULT_CONTROL_HOSTS: &[&str] = &[
    "www.msftconnecttest.com",
    "ipv6.msftconnecttest.com",
    "ya.ru",
    "example.com",
    "www.microsoft.com",
];

fn is_default_control_ip(ip: IpAddr) -> bool {
    matches!(
        ip.to_string().as_str(),
        "1.1.1.1"
            | "8.8.8.8"
            | "77.88.88.8"
            | "2606:4700:4700::1111"
            | "2001:4860:4860::8888"
            | "2a02:6b8::feed:0ff"
    )
}

fn is_default_control_host(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    DEFAULT_CONTROL_HOSTS.contains(&lower.as_str())
}

fn split_http_url(raw: &str) -> Option<(&'static str, &str, &str)> {
    let (scheme_raw, rest) = raw.split_once("://")?;
    let scheme = if scheme_raw.eq_ignore_ascii_case("http") {
        "http"
    } else if scheme_raw.eq_ignore_ascii_case("https") {
        "https"
    } else {
        return None;
    };
    let (authority, path_part) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    Some((scheme, authority, path_part))
}

fn is_default_control_url(raw: &str) -> bool {
    let Some((scheme, authority, path_part)) = split_http_url(raw) else {
        return false;
    };
    let host = authority.trim_end_matches('.').to_ascii_lowercase();
    matches!(
        (scheme, host.as_str(), path_part),
        ("http", "www.msftconnecttest.com", "/connecttest.txt")
            | ("http", "ipv6.msftconnecttest.com", "/connecttest.txt")
            | ("https", "ya.ru", "" | "/")
            | ("https", "www.microsoft.com", "" | "/")
    )
}

fn is_preserved_ip(ip: IpAddr) -> bool {
    if is_default_control_ip(ip) {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_link_local() || v4.is_multicast() || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
                || v6.is_unspecified()
        }
    }
}

fn os_random_bit() -> bool {
    (getrandom::u32().unwrap_or(0) & 1) != 0
}

fn os_random_public_octet(orig: u8) -> u8 {
    // Выбираем детерминированно не-частный/не-резервный первый октет, отличный от orig.
    const CANDIDATES: &[u8] = &[
        11, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34,
        35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57,
        58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 78, 79, 80, 81,
        82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 101, 102, 103, 104,
        105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122,
        123, 124, 125,
    ];
    let idx = (getrandom::u32().unwrap_or(1) as usize) % CANDIDATES.len();
    let mut picked = CANDIDATES[idx];
    if picked == orig {
        picked = CANDIDATES[(idx + 1) % CANDIDATES.len()];
    }
    picked
}

/// Узел ленивого битового дерева префиксов (раздел 10 спецификации).
#[derive(Default)]
struct TrieNode {
    flip: Option<bool>,
    left: Option<Box<TrieNode>>,
    right: Option<Box<TrieNode>>,
}

impl TrieNode {
    fn flip_bit(&mut self, bit: bool) -> bool {
        let f = *self.flip.get_or_insert_with(os_random_bit);
        bit ^ f
    }

    fn next(&mut self, bit: bool) -> &mut TrieNode {
        if bit {
            self.right.get_or_insert_with(|| Box::new(Self::default()))
        } else {
            self.left.get_or_insert_with(|| Box::new(Self::default()))
        }
    }
}

/// Типовой обезличиватель с сохранением общих IP-префиксов (раздел 10).
#[derive(Default)]
pub struct Anonymizer {
    v4_trie: TrieNode,
    v6_trie: TrieNode,
    public_v4_first_octet: HashMap<u8, u8>,
    macs: HashMap<String, String>,
    hosts: HashMap<String, String>,
    ssids: HashMap<String, String>,
    users: HashMap<String, String>,
    paths: HashMap<String, String>,
    adapter_counters: HashMap<AdapterKind, usize>,
    adapters_by_luid: HashMap<Luid, String>,
    replacements: BTreeSet<(ReplacementCategory, String, String)>,
}

impl Anonymizer {
    pub fn new() -> Self {
        Self::default()
    }

    fn record_replacement(
        &mut self,
        category: ReplacementCategory,
        original: &str,
        anonymized: &str,
    ) {
        if !original.is_empty() && original != anonymized {
            self.replacements
                .insert((category, original.to_owned(), anonymized.to_owned()));
        }
    }

    pub fn replacements(&self) -> Vec<ReplacementEntry> {
        self.replacements
            .iter()
            .map(|(category, original, anonymized)| ReplacementEntry {
                category: *category,
                original: original.clone(),
                anonymized: anonymized.clone(),
            })
            .collect()
    }

    pub fn anonymize_ip(&mut self, ip: IpAddr) -> IpAddr {
        if is_preserved_ip(ip) {
            return ip;
        }
        let out = match ip {
            IpAddr::V4(v4) => IpAddr::V4(self.anonymize_v4(v4)),
            IpAddr::V6(v6) => IpAddr::V6(self.anonymize_v6(v6)),
        };
        if out != ip {
            self.record_replacement(ReplacementCategory::Ip, &ip.to_string(), &out.to_string());
        }
        out
    }

    fn anonymize_v4(&mut self, v4: Ipv4Addr) -> Ipv4Addr {
        let octs = v4.octets();
        let raw = u32::from(v4);
        let (fixed_bits, prefix_val) = if octs[0] == 10 {
            (8, raw & 0xFF00_0000)
        } else if octs[0] == 172 && (16..=31).contains(&octs[1]) {
            (12, raw & 0xFFF0_0000)
        } else if octs[0] == 192 && octs[1] == 168 {
            (16, raw & 0xFFFF_0000)
        } else if octs[0] == 100 && (octs[1] & 0b1100_0000) == 64 {
            (10, raw & 0xFFC0_0000)
        } else {
            let mapped = *self
                .public_v4_first_octet
                .entry(octs[0])
                .or_insert_with(|| os_random_public_octet(octs[0]));
            (8, (mapped as u32) << 24)
        };

        let mut out = prefix_val;
        let mut node = &mut self.v4_trie;
        for shift in (0..(32 - fixed_bits)).rev() {
            let bit = ((raw >> shift) & 1) != 0;
            let flipped = node.flip_bit(bit);
            if flipped {
                out |= 1u32 << shift;
            }
            node = node.next(bit);
        }
        // Гарантируем, что исходный публичный IP отличается если не вырожденно.
        Ipv4Addr::from(out)
    }

    fn anonymize_v6(&mut self, v6: Ipv6Addr) -> Ipv6Addr {
        let raw = u128::from(v6);
        let fixed_bits = if v6.is_unique_local() {
            7 // fc00::/7
        } else {
            3 // 2000::/3 global unicast
        };
        let mask = !0u128 << (128 - fixed_bits);
        let mut out = raw & mask;
        let mut node = &mut self.v6_trie;
        for shift in (0..(128 - fixed_bits)).rev() {
            let bit = ((raw >> shift) & 1) != 0;
            let flipped = node.flip_bit(bit);
            if flipped {
                out |= 1u128 << shift;
            }
            node = node.next(bit);
        }
        Ipv6Addr::from(out)
    }

    pub fn anonymize_sensitive_ip(&mut self, ip: SensitiveIp) -> SensitiveIp {
        SensitiveIp(self.anonymize_ip(ip.0))
    }

    pub fn anonymize_mac(&mut self, mac: &MacAddr) -> MacAddr {
        let next = self.macs.len() + 1;
        let label = self
            .macs
            .entry(mac.0.to_ascii_uppercase())
            .or_insert_with(|| format!("MAC-{next}"))
            .clone();
        self.record_replacement(ReplacementCategory::Mac, &mac.0, &label);
        MacAddr(label)
    }

    pub fn anonymize_host(&mut self, host: &HostName) -> HostName {
        if let Ok(ip) = host.0.parse::<IpAddr>() {
            return HostName(self.anonymize_ip(ip).to_string());
        }
        if is_default_control_host(&host.0) {
            return host.clone();
        }
        let key = host.0.trim_end_matches('.').to_ascii_lowercase();
        let next = self.hosts.len() + 1;
        let label = self
            .hosts
            .entry(key)
            .or_insert_with(|| format!("host-{next}"))
            .clone();
        self.record_replacement(ReplacementCategory::Host, &host.0, &label);
        HostName(label)
    }

    pub fn anonymize_ssid(&mut self, ssid: &Ssid) -> Ssid {
        let next = self.ssids.len() + 1;
        let label = self
            .ssids
            .entry(ssid.0.clone())
            .or_insert_with(|| format!("SSID-{next}"))
            .clone();
        self.record_replacement(ReplacementCategory::Ssid, &ssid.0, &label);
        Ssid(label)
    }

    pub fn anonymize_user(&mut self, user: &UserName) -> UserName {
        let next = self.users.len() + 1;
        let label = self
            .users
            .entry(user.0.clone())
            .or_insert_with(|| format!("USER-{next}"))
            .clone();
        self.record_replacement(ReplacementCategory::User, &user.0, &label);
        UserName(label)
    }

    pub fn anonymize_path(&mut self, path: &FilePath) -> FilePath {
        let next = self.paths.len() + 1;
        let label = self
            .paths
            .entry(path.0.clone())
            .or_insert_with(|| format!("PATH-{next}"))
            .clone();
        self.record_replacement(ReplacementCategory::Path, &path.0, &label);
        FilePath(label)
    }

    fn anonymize_authority(&mut self, authority: &str) -> String {
        if let Some((userinfo, hostport)) = authority.rsplit_once('@') {
            let anon_user = self.anonymize_user(&UserName(userinfo.to_owned())).0;
            let anon_hp = self.anonymize_hostport(hostport);
            return format!("{anon_user}@{anon_hp}");
        }
        self.anonymize_hostport(authority)
    }

    fn anonymize_hostport(&mut self, authority: &str) -> String {
        if let Some(rest) = authority.strip_prefix('[')
            && let Some((ip_str, after)) = rest.split_once(']')
            && let Ok(ip) = ip_str.parse::<IpAddr>()
        {
            let anon_ip = self.anonymize_ip(ip);
            if after.is_empty() {
                return format!("[{anon_ip}]");
            }
            if let Some(port_str) = after.strip_prefix(':')
                && let Ok(port) = port_str.parse::<u16>()
            {
                return format!("[{anon_ip}]:{port}");
            }
            return format!(
                "[{anon_ip}]{}",
                self.anonymize_path(&FilePath(after.to_owned())).0
            );
        }
        if authority.parse::<IpAddr>().is_ok() {
            return self.anonymize_host(&HostName(authority.to_owned())).0;
        }
        if let Some((host, port_str)) = authority.rsplit_once(':')
            && !host.is_empty()
            && !host.contains(':')
            && let Ok(port) = port_str.parse::<u16>()
        {
            let h = self.anonymize_host(&HostName(host.to_owned()));
            return format!("{}:{}", h.0, port);
        }
        self.anonymize_host(&HostName(authority.to_owned())).0
    }

    pub fn anonymize_url(&mut self, url: &UrlValue) -> UrlValue {
        if is_default_control_url(&url.0) {
            return url.clone();
        }
        if let Some((scheme, authority, path_part)) = split_http_url(&url.0) {
            let new_auth = self.anonymize_authority(authority);
            let new_path = if path_part.is_empty() || path_part == "/" {
                path_part.to_owned()
            } else {
                format!(
                    "/{}",
                    self.anonymize_path(&FilePath(path_part.to_owned())).0
                )
            };
            let out = format!("{scheme}://{new_auth}{new_path}");
            self.record_replacement(ReplacementCategory::Url, &url.0, &out);
            return UrlValue(out);
        }
        if !url.0.contains("://")
            && !url.0.contains(['/', '\\', '?', '#'])
            && !url.0.chars().any(char::is_whitespace)
            && !url.0.is_empty()
        {
            let out = self.anonymize_authority(&url.0);
            self.record_replacement(ReplacementCategory::Url, &url.0, &out);
            return UrlValue(out);
        }
        let p = self.anonymize_path(&FilePath(url.0.clone()));
        self.record_replacement(ReplacementCategory::Url, &url.0, &p.0);
        UrlValue(p.0)
    }

    pub fn anonymize_target_spec(&mut self, tgt: &mut TargetSpec) {
        match tgt {
            TargetSpec::Host { host } => *host = self.anonymize_host(host),
            TargetSpec::HostPort { host, .. } => *host = self.anonymize_host(host),
            TargetSpec::Url {
                host, raw, path, ..
            } => {
                let is_ctrl_url = is_default_control_url(&raw.0);
                let anon_raw = self.anonymize_url(raw);
                *host = self.anonymize_host(host);
                if !is_ctrl_url && !path.is_empty() && path != "/" {
                    *path = format!("/{}", self.anonymize_path(&FilePath(path.clone())).0);
                }
                *raw = anon_raw;
            }
            TargetSpec::UncShare { server, share } => {
                *server = self.anonymize_host(server);
                *share = self.anonymize_path(&FilePath(share.clone())).0;
            }
        }
    }

    fn anonymize_target_id_str(&mut self, s: &str) -> String {
        if let Ok(mut spec) = TargetSpec::parse(s) {
            self.anonymize_target_spec(&mut spec);
            spec.target_id()
        } else if let Ok(ip) = s.parse::<IpAddr>() {
            self.anonymize_ip(ip).to_string()
        } else {
            self.anonymize_host(&HostName(s.to_owned())).0
        }
    }

    fn anonymize_adapter(&mut self, a: &mut AdapterRecord) {
        let label = if let Some(existing) = self.adapters_by_luid.get(&a.luid) {
            existing.clone()
        } else {
            let count = {
                let e = self.adapter_counters.entry(a.kind).or_insert(0);
                *e += 1;
                *e
            };
            let new_label = match a.kind {
                AdapterKind::Physical => format!("Физический-{count}"),
                AdapterKind::Virtual => format!("Виртуальный-{count}"),
                AdapterKind::Vpn => format!("VPN-{count}"),
                AdapterKind::Loopback => format!("Loopback-{count}"),
                AdapterKind::Other => format!("Адаптер-{count}"),
            };
            self.adapters_by_luid.insert(a.luid, new_label.clone());
            new_label
        };
        let orig_friendly = a.friendly_name.clone();
        let orig_desc = a.description.clone();
        self.record_replacement(ReplacementCategory::Adapter, &orig_friendly, &label);
        self.record_replacement(ReplacementCategory::Adapter, &orig_desc, &label);
        a.friendly_name = label.clone();
        a.description = label;
        a.mac = a.mac.as_ref().map(|m| self.anonymize_mac(m));
        a.dhcp_server = a.dhcp_server.map(|ip| self.anonymize_sensitive_ip(ip));
        a.dns_suffix = a.dns_suffix.as_ref().map(|h| self.anonymize_host(h));
        for addr in &mut a.addresses {
            addr.addr = self.anonymize_sensitive_ip(addr.addr);
        }
        for gw in &mut a.gateways {
            *gw = self.anonymize_sensitive_ip(*gw);
        }
        for d in &mut a.dns_servers {
            *d = self.anonymize_sensitive_ip(*d);
        }
    }

    fn anonymize_os_error(&mut self, err: &mut OsError) {
        // Оставляем только код и категорию, убирая потенциальный свободный текст.
        let orig = err.api.clone();
        let new_api = format!("{:?}", err.kind);
        self.record_replacement(ReplacementCategory::OsError, &orig, &new_api);
        err.api = new_api;
    }

    fn anonymize_result(&mut self, r: &mut CheckResult) {
        r.scope.target = r
            .scope
            .target
            .as_ref()
            .map(|t| TargetId(self.anonymize_target_id_str(&t.0)));
        if let ns_model::Via::Proxy(p) = &mut r.scope.via {
            p.0 = self.anonymize_url(&UrlValue(p.0.clone())).0;
        }
        r.path.local = r.path.local.map(|ip| self.anonymize_sensitive_ip(ip));
        r.path.remote = r.path.remote.map(|ip| self.anonymize_sensitive_ip(ip));
        r.path.next_hop = r.path.next_hop.map(|ip| self.anonymize_sensitive_ip(ip));
        if let Some(err) = &mut r.os_error {
            self.anonymize_os_error(err);
        }

        match &mut r.observation {
            Observation::Adapters { adapters } => {
                for a in adapters {
                    a.mac = a.mac.as_ref().map(|m| self.anonymize_mac(m));
                    a.dns_suffix = a.dns_suffix.as_ref().map(|h| self.anonymize_host(h));
                    for addr in &mut a.addresses {
                        addr.addr = self.anonymize_sensitive_ip(addr.addr);
                    }
                    for gw in &mut a.gateways {
                        *gw = self.anonymize_sensitive_ip(*gw);
                    }
                    for d in &mut a.dns_servers {
                        *d = self.anonymize_sensitive_ip(*d);
                    }
                }
            }
            Observation::Route { next_hop, .. } => {
                *next_hop = next_hop.map(|ip| self.anonymize_sensitive_ip(ip));
            }
            Observation::Neighbor { ip, .. } => {
                *ip = self.anonymize_sensitive_ip(*ip);
            }
            Observation::ProxyConfig {
                pac_url,
                proxy,
                proxy_bypass,
                winhttp_proxy,
                ..
            } => {
                *pac_url = pac_url.as_ref().map(|u| self.anonymize_url(u));
                *proxy = proxy.as_ref().map(|h| self.anonymize_host(h));
                for b in proxy_bypass {
                    *b = self.anonymize_host(&HostName(b.clone())).0;
                }
                *winhttp_proxy = winhttp_proxy.as_ref().map(|h| self.anonymize_host(h));
            }
            Observation::ProxyResolution {
                proxy_url,
                proxy_host,
                ..
            } => {
                *proxy_url = proxy_url.as_ref().map(|u| self.anonymize_url(u));
                *proxy_host = proxy_host.as_ref().map(|h| self.anonymize_host(h));
            }
            Observation::DnsSystem { name, addrs, .. } => {
                *name = self.anonymize_host(name);
                for ip in addrs {
                    *ip = self.anonymize_sensitive_ip(*ip);
                }
            }
            Observation::DnsDirect {
                name,
                server,
                addrs,
                ..
            } => {
                *name = self.anonymize_host(name);
                *server = self.anonymize_sensitive_ip(*server);
                for ip in addrs {
                    *ip = self.anonymize_sensitive_ip(*ip);
                }
            }
            Observation::Tcp { target, .. } => {
                *target = self.anonymize_sensitive_ip(*target);
            }
            Observation::Http {
                url,
                location_header,
                ..
            } => {
                *url = self.anonymize_url(url);
                *location_header = location_header.as_ref().map(|u| self.anonymize_url(u));
            }
            Observation::Wifi { ssid, .. } => {
                *ssid = ssid.as_ref().map(|s| self.anonymize_ssid(s));
            }
            Observation::Services { stopped } => {
                // Имена системных служб не содержат пользовательских данных, оставляем.
                let _ = stopped;
            }
            _ => {}
        }
    }

    fn anonymize_hypothesis(&mut self, h: &mut Hypothesis) {
        h.target = h
            .target
            .as_ref()
            .map(|t| TargetId(self.anonymize_target_id_str(&t.0)));
        for sub in &mut h.sub_hypotheses {
            self.anonymize_hypothesis(sub);
        }
    }

    pub fn anonymize_report(&mut self, doc: &mut ReportDocument) {
        for t in &mut doc.targets {
            self.anonymize_target_spec(t);
        }
        for a in &mut doc.interfaces {
            self.anonymize_adapter(a);
        }
        for r in &mut doc.results {
            self.anonymize_result(r);
        }
        for h in &mut doc.hypotheses {
            self.anonymize_hypothesis(h);
        }
        doc.anonymized = true;
    }

    fn anonymize_request_key(&mut self, key: &mut RequestKey) {
        if let Some(t) = &key.target {
            if key.op == "tcp_connect"
                && let Some(idx) = t.rfind(':')
                && let Ok(ip) = t[..idx].parse::<IpAddr>()
                && let Ok(port) = t[idx + 1..].parse::<u16>()
            {
                key.target = Some(format!("{}:{port}", self.anonymize_ip(ip)));
            } else {
                key.target = Some(self.anonymize_target_id_str(t));
            }
        }
        // В `dns_query` params содержит `server=<IP>`.
        if key.op == "dns_query"
            && let Some(idx) = key.params.find("server=")
        {
            let after = &key.params[idx + 7..];
            let end = after.find(',').unwrap_or(after.len());
            let srv = &after[..end];
            if !srv.is_empty()
                && let Ok(ip) = srv.parse::<IpAddr>()
            {
                let anon = self.anonymize_ip(ip).to_string();
                key.params = format!("{}server={}{}", &key.params[..idx], anon, &after[end..]);
            }
        }
        // В `http_get` via содержит Proxy(url).
        if let ns_model::Via::Proxy(p) = &mut key.via {
            p.0 = self.anonymize_url(&UrlValue(p.0.clone())).0;
        }
    }

    pub fn anonymize_recording(&mut self, rec: &mut RecordingFile) {
        if let Some(t) = &mut rec.config.target {
            self.anonymize_target_spec(t);
        }
        for ip in &mut rec.config.ipv4_targets {
            *ip = self.anonymize_sensitive_ip(*ip);
        }
        for ip in &mut rec.config.ipv6_targets {
            *ip = self.anonymize_sensitive_ip(*ip);
        }
        for h in &mut rec.config.dns_names {
            *h = self.anonymize_host(h);
        }
        rec.config.control_http_url = self.anonymize_url(&rec.config.control_http_url);
        rec.config.control_ipv6_http_url = self.anonymize_url(&rec.config.control_ipv6_http_url);
        for u in &mut rec.config.control_https_urls {
            *u = self.anonymize_url(u);
        }

        let (orig_ncsi_override_active, orig_ncsi_body) = rec
            .entries
            .iter()
            .find_map(|entry| match &entry.value {
                RecordedValue::SystemData(SystemData::NcsiProbeOverride {
                    url,
                    expected_body: Some(b),
                }) => Some((url.is_some(), Some(b.clone()))),
                _ => None,
            })
            .unwrap_or((false, None));

        for entry in &mut rec.entries {
            self.anonymize_request_key(&mut entry.key);
            match &mut entry.value {
                RecordedValue::Inventory(inv) => {
                    for a in &mut inv.adapters {
                        self.anonymize_adapter(a);
                    }
                    for r in &mut inv.routes {
                        r.destination = self.anonymize_sensitive_ip(r.destination);
                        r.next_hop = r.next_hop.map(|ip| self.anonymize_sensitive_ip(ip));
                    }
                    for n in &mut inv.neighbors {
                        n.ip = self.anonymize_sensitive_ip(n.ip);
                        n.mac = n.mac.as_ref().map(|m| self.anonymize_mac(m));
                    }
                }
                RecordedValue::Route(r) => {
                    r.destination = self.anonymize_sensitive_ip(r.destination);
                    r.next_hop = r.next_hop.map(|ip| self.anonymize_sensitive_ip(ip));
                }
                RecordedValue::ProxyConfig(cfg) => {
                    cfg.pac_url = cfg.pac_url.as_ref().map(|u| self.anonymize_url(u));
                    cfg.proxy = cfg.proxy.as_ref().map(|h| self.anonymize_host(h));
                    cfg.winhttp_proxy = cfg.winhttp_proxy.as_ref().map(|h| self.anonymize_host(h));
                    for b in &mut cfg.proxy_bypass {
                        *b = self.anonymize_host(&HostName(b.clone())).0;
                    }
                }
                RecordedValue::ProxyChoice(ch) => {
                    ch.proxy_url = ch.proxy_url.as_ref().map(|u| self.anonymize_url(u));
                    ch.proxy_host = ch.proxy_host.as_ref().map(|h| self.anonymize_host(h));
                }
                RecordedValue::IcmpReply(rep) => {
                    rep.responder = rep.responder.map(|ip| self.anonymize_sensitive_ip(ip));
                }
                RecordedValue::TcpOutcome(tcp) => {
                    tcp.local_ip = tcp.local_ip.map(|ip| self.anonymize_sensitive_ip(ip));
                }
                RecordedValue::DnsOutcome(dns) => {
                    for ip in &mut dns.addrs {
                        *ip = self.anonymize_sensitive_ip(*ip);
                    }
                }
                RecordedValue::HttpOutcome(http) => {
                    http.location_header =
                        http.location_header.as_ref().map(|u| self.anonymize_url(u));
                    http.local_ip = http.local_ip.map(|ip| self.anonymize_sensitive_ip(ip));
                    http.remote_ip = http.remote_ip.map(|ip| self.anonymize_sensitive_ip(ip));
                    if let Some(body) = &http.body {
                        let trimmed = body.trim();
                        let matches_ncsi = orig_ncsi_body
                            .as_deref()
                            .is_some_and(|exp| trimmed == exp.trim());
                        let matches_default =
                            trimmed == rec.config.control_http_expected_body.trim();
                        if orig_ncsi_override_active && matches_ncsi {
                            http.body = Some("NCSI-BODY".to_owned());
                        } else if matches_default {
                            // Сохраняем эталонное тело встроенной контрольной HTTP-пробы.
                        } else if matches_ncsi {
                            http.body = Some("NCSI-BODY".to_owned());
                        } else {
                            http.body = None;
                        }
                    }
                }
                RecordedValue::SystemData(data) => match data {
                    SystemData::DeviceStates { devices, .. } => {
                        for (i, d) in devices.iter_mut().enumerate() {
                            let new_id = format!("DEV-{}", i + 1);
                            let new_name = format!("Устройство-{}", i + 1);
                            self.record_replacement(
                                ReplacementCategory::Device,
                                &d.instance_id,
                                &new_id,
                            );
                            self.record_replacement(
                                ReplacementCategory::Device,
                                &d.friendly_name,
                                &new_name,
                            );
                            self.record_replacement(
                                ReplacementCategory::Device,
                                &d.device_desc,
                                &new_name,
                            );
                            d.instance_id = new_id;
                            d.friendly_name = new_name.clone();
                            d.device_desc = new_name;
                        }
                    }
                    SystemData::Wifi { ssid, .. } => {
                        *ssid = ssid.as_ref().map(|s| self.anonymize_ssid(s));
                    }
                    SystemData::DomainController { dc_address, .. } => {
                        *dc_address = dc_address.as_ref().map(|h| self.anonymize_host(h));
                    }
                    SystemData::NcsiProbeOverride { url, expected_body } => {
                        *url = url.as_ref().map(|u| self.anonymize_url(u));
                        if expected_body.is_some() {
                            *expected_body = Some("NCSI-BODY".to_owned());
                        }
                    }
                    SystemData::Neighbors { entries } => {
                        for n in entries {
                            n.ip = self.anonymize_sensitive_ip(n.ip);
                            n.mac = n.mac.as_ref().map(|m| self.anonymize_mac(m));
                        }
                    }
                    _ => {}
                },
                RecordedValue::Err(e) => self.anonymize_os_error(e),
                RecordedValue::Luid(_) => {}
            }
        }
    }
}
