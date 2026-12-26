use std::net::IpAddr;

use ns_model::{
    AdapterKind, DadState, DnsOutcomeKind, HostName, IfIndex, Luid, MacAddr, NeighborState,
    ProxyConnectKind, SensitiveIp, Ssid, TcpResultKind, TlsErrorKind, UrlValue,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressEntry {
    pub addr: SensitiveIp,
    pub prefix_len: u8,
    pub dad_state: DadState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DeviceStateRecord {
    pub instance_id: String,
    pub friendly_name: String,
    pub device_desc: String,
    pub devnode_status: u32,
    pub problem_code: u32,
    pub disabled: bool,
    pub faulty: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterRecord {
    pub luid: Luid,
    pub if_index: IfIndex,
    #[serde(default)]
    pub friendly_name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub if_type: u32,
    pub kind: AdapterKind,
    pub is_tunnel: bool,
    pub is_ndis_filter: bool,
    pub admin_up: bool,
    pub oper_up: bool,
    pub media_up: bool,
    pub dhcp_on: bool,
    #[serde(default)]
    pub dhcp_server: Option<SensitiveIp>,
    pub lease_valid: Option<bool>,
    #[serde(default)]
    pub ipv4_metric: Option<u32>,
    #[serde(default)]
    pub ipv6_metric: Option<u32>,
    pub mac: Option<MacAddr>,
    pub mtu: u32,
    pub link_speed_bps: Option<u64>,
    pub errors_in: u64,
    pub errors_out: u64,
    pub addresses: Vec<AddressEntry>,
    pub gateways: Vec<SensitiveIp>,
    pub dns_servers: Vec<SensitiveIp>,
    pub dns_suffix: Option<HostName>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    pub iface: Luid,
    pub destination: SensitiveIp,
    pub prefix_len: u8,
    pub next_hop: Option<SensitiveIp>,
    pub metric: u32,
    pub via_tunnel: bool,
    pub gw_in_prefix: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeighborEntry {
    pub iface: Luid,
    pub ip: SensitiveIp,
    pub mac: Option<MacAddr>,
    pub state: NeighborState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Inventory {
    pub adapters: Vec<AdapterRecord>,
    pub routes: Vec<Route>,
    pub neighbors: Vec<NeighborEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProxyConfig {
    pub auto_detect: bool,
    pub pac_url: Option<UrlValue>,
    pub proxy: Option<HostName>,
    pub proxy_port: Option<u16>,
    pub proxy_bypass: Vec<String>,
    pub winhttp_proxy: Option<HostName>,
    pub proxy_required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProxyChoice {
    pub applies: bool,
    pub proxy_url: Option<UrlValue>,
    pub proxy_host: Option<HostName>,
    pub proxy_port: Option<u16>,
    pub pac_error: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcmpRequest {
    pub target: SensitiveIp,
    pub source_iface: Option<Luid>,
    pub source_ip: Option<SensitiveIp>,
    pub payload_size: u16,
    pub dont_fragment: bool,
    pub ttl: Option<u8>,
    pub timeout_ms: u32,
    pub attempt: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcmpReply {
    pub replied: bool,
    pub too_big: bool,
    pub rtt_ms: Option<u32>,
    pub responder: Option<SensitiveIp>,
    pub path_iface: Option<Luid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpRequest {
    pub target: SensitiveIp,
    pub port: u16,
    pub source_iface: Option<Luid>,
    pub timeout_ms: u32,
    pub attempt: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpOutcome {
    pub outcome: TcpResultKind,
    pub rtt_ms: Option<u32>,
    pub path_iface: Option<Luid>,
    pub local_ip: Option<SensitiveIp>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsRecordType {
    A,
    Aaaa,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRequest {
    pub name: HostName,
    pub record_type: DnsRecordType,
    /// Если `Some`, выполняется прямой запрос C09 (при этом `iface_index` ОБЯЗАН быть `None`!).
    pub server: Option<SensitiveIp>,
    /// Если `Some`, выполняется системный запрос C08 через указанный адаптер (`server` ОБЯЗАН быть `None`!).
    pub iface_index: Option<u32>,
    pub bypass_cache: bool,
    pub timeout_ms: u32,
    pub attempt: u8,
}

impl DnsRequest {
    pub fn validate(&self) -> Result<(), ns_model::OsError> {
        if self.server.is_some() && self.iface_index.is_some() {
            return Err(ns_model::OsError::invalid_param(
                "DnsQueryEx forbids combining pDnsServerList and InterfaceIndex",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsOutcome {
    pub outcome: DnsOutcomeKind,
    pub rcode: Option<u32>,
    pub addrs: Vec<SensitiveIp>,
    pub path_iface: Option<Luid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequest {
    pub url: UrlValue,
    pub via_proxy: Option<UrlValue>,
    pub timeout_ms: u32,
    pub attempt: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpOutcome {
    pub status_code: Option<u16>,
    pub body: Option<String>,
    pub redirect: bool,
    pub location_header: Option<UrlValue>,
    pub date_skew_s: Option<i64>,
    pub tls_error: TlsErrorKind,
    pub proxy_connect: ProxyConnectKind,
    pub path_iface: Option<Luid>,
    pub local_ip: Option<SensitiveIp>,
    pub remote_ip: Option<SensitiveIp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "query", rename_all = "snake_case")]
pub enum SystemQuery {
    DeviceStates,
    Ncsi,
    Wifi { iface: Luid },
    Services,
    Events,
    CountersDelta { iface: Luid },
    DomainController,
    NcsiProbeOverride,
    Neighbors { iface: Option<Luid> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "data", rename_all = "snake_case")]
pub enum SystemData {
    DeviceStates {
        disabled_count: u32,
        faulty_count: u32,
        problem_codes: Vec<u32>,
        #[serde(default)]
        devices: Vec<DeviceStateRecord>,
    },
    Ncsi {
        states: Vec<(Luid, bool)>,
    },
    Wifi {
        ssid: Option<Ssid>,
        rssi_dbm: Option<i32>,
        channel: Option<u32>,
        location_denied: bool,
    },
    Services {
        stopped: Vec<String>,
    },
    Events {
        ip_conflict: bool,
        dhcp_error: bool,
        driver_error: bool,
        policy_block: bool,
    },
    CountersDelta {
        errors_delta: u64,
        errors_growing: bool,
    },
    DomainController {
        domain_joined: bool,
        dc_found: Option<bool>,
        dc_tcp_ok: Option<bool>,
        #[serde(default)]
        dc_address: Option<HostName>,
    },
    NcsiProbeOverride {
        url: Option<UrlValue>,
        expected_body: Option<String>,
    },
    Neighbors {
        entries: Vec<NeighborEntry>,
    },
}

pub fn url_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if let Some(b) = authority.strip_prefix('[') {
        let end = b.find(']')?;
        Some(b[..end].to_owned())
    } else if let Some(idx) = authority.rfind(':') {
        let h = &authority[..idx];
        if h.parse::<IpAddr>().is_ok() || !h.is_empty() {
            Some(h.to_owned())
        } else {
            None
        }
    } else {
        Some(authority.to_owned())
    }
}

pub fn proxy_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let rest = if lower.starts_with("https://") {
        &trimmed[8..]
    } else if lower.starts_with("http://") {
        &trimmed[7..]
    } else {
        trimmed
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() {
        return None;
    }
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    if hostport.is_empty() {
        return None;
    }
    if let Some(b) = hostport.strip_prefix('[') {
        let end = b.find(']')?;
        let inner = &b[..end];
        if inner.is_empty() {
            return None;
        }
        let after = &b[end + 1..];
        if let Some(port_str) = after.strip_prefix(':') {
            if !port_str.is_empty() && port_str.parse::<u16>().is_err() {
                return None;
            }
        } else if !after.is_empty() {
            return None;
        }
        Some(inner.to_owned())
    } else if hostport.parse::<IpAddr>().is_ok() {
        Some(hostport.to_owned())
    } else if let Some(idx) = hostport.rfind(':') {
        let h = &hostport[..idx];
        let port_str = &hostport[idx + 1..];
        if h.is_empty()
            || h.contains(':')
            || (!port_str.is_empty() && port_str.parse::<u16>().is_err())
        {
            return None;
        }
        Some(h.to_owned())
    } else {
        Some(hostport.to_owned())
    }
}

fn parse_endpoint_parts(
    raw: &str,
    default_scheme_ports: bool,
) -> Option<(Option<String>, String, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (scheme, rest) = if let Some(pos) = trimmed.find("://") {
        let s = trimmed[..pos].to_ascii_lowercase();
        (Some(s), &trimmed[pos + 3..])
    } else {
        (None, trimmed)
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() {
        return None;
    }
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    if hostport.is_empty() {
        return None;
    }
    let (host, explicit_port) = if let Some(b) = hostport.strip_prefix('[') {
        let end = b.find(']')?;
        let inner = b[..end].to_ascii_lowercase();
        if inner.is_empty() {
            return None;
        }
        let after = &b[end + 1..];
        let port = if let Some(p) = after.strip_prefix(':') {
            if p.is_empty() {
                None
            } else {
                Some(p.parse::<u16>().ok()?)
            }
        } else if after.is_empty() {
            None
        } else {
            return None;
        };
        (inner, port)
    } else if hostport.parse::<IpAddr>().is_ok() {
        (hostport.to_ascii_lowercase(), None)
    } else if let Some(idx) = hostport.rfind(':') {
        let h = &hostport[..idx];
        let p = &hostport[idx + 1..];
        if h.is_empty() || h.contains(':') {
            return None;
        }
        let port = if p.is_empty() {
            None
        } else {
            Some(p.parse::<u16>().ok()?)
        };
        (h.to_ascii_lowercase(), port)
    } else {
        (hostport.to_ascii_lowercase(), None)
    };
    let port = explicit_port.or(if default_scheme_ports {
        match scheme.as_deref() {
            Some("http") => Some(80),
            Some("https") => Some(443),
            _ => None,
        }
    } else {
        None
    });
    Some((scheme, host, port))
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;
    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn proxy_bypass_matches(url: &str, bypass_list: &[String]) -> bool {
    let Some((url_scheme, raw_host, url_port)) = parse_endpoint_parts(url, true) else {
        return false;
    };
    let url_host = raw_host.trim_end_matches('.');
    for entry in bypass_list {
        let pat = entry.trim();
        if pat.is_empty() {
            continue;
        }
        if pat.eq_ignore_ascii_case("<local>") {
            if !url_host.contains('.')
                || url_host == "localhost"
                || url_host == "127.0.0.1"
                || url_host == "::1"
            {
                return true;
            }
            continue;
        }
        let Some((pat_scheme, raw_pat_host, pat_port)) = parse_endpoint_parts(pat, false) else {
            continue;
        };
        if let Some(ps) = pat_scheme.as_deref()
            && url_scheme.as_deref() != Some(ps)
        {
            continue;
        }
        if let Some(pp) = pat_port
            && url_port != Some(pp)
        {
            continue;
        }
        let pat_host = raw_pat_host.trim_end_matches('.');
        if wildcard_match(pat_host, url_host)
            || pat_host
                .strip_prefix("*.")
                .is_some_and(|rest| wildcard_match(rest, url_host))
        {
            return true;
        }
    }
    false
}
