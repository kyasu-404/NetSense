use serde::{Deserialize, Serialize};

use crate::i18n::MsgKey;
use crate::sensitive::{HostName, MacAddr, SensitiveIp, Ssid, UrlValue};
use crate::target::{ReachLevel, TargetSpec};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Luid(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct IfIndex(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    V4,
    V6,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TargetId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProxyId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ResultId(pub String);

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default,
)]
#[serde(transparent)]
pub struct Timestamp(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CheckId {
    C01,
    C02,
    C03,
    C04,
    C05,
    C06,
    C07,
    C08,
    C09,
    C10,
    C11,
    C12,
    C13,
    C14,
    C15,
    C16,
    C17,
    C18,
    C19,
    C20,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RuleId {
    H01,
    H02,
    H03,
    H04,
    H05,
    H06,
    H07,
    H08,
    H09,
    H10,
    H11,
    H12,
    H13,
    H14,
    H15,
    H16,
    H17,
    H18,
    H19,
    H20,
    H21,
    H22,
    H23,
}

/// Слои диагностики (порядок важен: меньшее значение — более низкий слой).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Layer {
    Adapter,
    Address,
    Route,
    Gateway,
    Transport,
    Dns,
    Service,
    Info,
}

/// Уровень уверенности (порядок: Low < Medium < High).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Strength {
    Direct,
    Characteristic,
    Indirect,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Via {
    #[default]
    Direct,
    Proxy(ProxyId),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default)]
pub struct Scope {
    pub iface: Option<Luid>,
    pub family: Option<Family>,
    pub target: Option<TargetId>,
    pub via: Via,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub struct PathInfo {
    pub iface: Option<Luid>,
    pub local: Option<SensitiveIp>,
    pub remote: Option<SensitiveIp>,
    pub next_hop: Option<SensitiveIp>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Ok,
    Warning,
    Failed,
    NotApplicable,
    Unavailable,
    NotRun,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsErrorKind {
    AccessDenied,
    Timeout,
    Cancelled,
    PolicyBlocked,
    NotFound,
    InvalidParam,
    Unsupported,
    MissingInReplay,
    Panic,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsError {
    pub api: String,
    pub code: i32,
    pub kind: OsErrorKind,
}

impl OsError {
    pub fn new(api: impl Into<String>, code: i32, kind: OsErrorKind) -> Self {
        Self {
            api: api.into(),
            code,
            kind,
        }
    }

    pub fn policy_blocked(api: impl Into<String>) -> Self {
        Self::new(api, 0, OsErrorKind::PolicyBlocked)
    }

    pub fn missing_in_replay(api: impl Into<String>) -> Self {
        Self::new(api, -1, OsErrorKind::MissingInReplay)
    }

    pub fn timeout(api: impl Into<String>) -> Self {
        Self::new(api, 1460, OsErrorKind::Timeout)
    }

    pub fn cancelled(api: impl Into<String>) -> Self {
        Self::new(api, 1223, OsErrorKind::Cancelled)
    }

    pub fn invalid_param(api: impl Into<String>) -> Self {
        Self::new(api, 87, OsErrorKind::InvalidParam)
    }

    pub fn unavailable(api: impl Into<String>) -> Self {
        Self::new(api, -2, OsErrorKind::Unsupported)
    }

    pub fn panic_err(api: impl Into<String>) -> Self {
        Self::new(api, -3, OsErrorKind::Panic)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scenario {
    Internet,
    Lan,
    Resource,
    Vpn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunMode {
    Quick,
    Extended,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagConfig {
    pub scenario: Scenario,
    pub mode: RunMode,
    pub target: Option<TargetSpec>,
    pub selected_adapter: Option<Luid>,
    pub no_external: bool,
    pub ipv4_targets: Vec<SensitiveIp>,
    pub ipv6_targets: Vec<SensitiveIp>,
    pub dns_names: Vec<HostName>,
    pub control_http_url: UrlValue,
    pub control_http_expected_body: String,
    pub control_ipv6_http_url: UrlValue,
    pub control_https_urls: Vec<UrlValue>,
    pub phase_budgets_ms: PhaseBudgets,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhaseBudgets {
    pub p0_ms: u32,
    pub p1_ms: u32,
    pub p2_ms: u32,
    pub p3_ms: u32,
    pub p4_ms: u32,
    pub quick_total_ms: u32,
    pub extended_total_ms: u32,
}

impl Default for PhaseBudgets {
    fn default() -> Self {
        Self {
            p0_ms: 2_000,
            p1_ms: 4_000,
            p2_ms: 5_000,
            p3_ms: 13_000,
            p4_ms: 4_000,
            quick_total_ms: 30_000,
            extended_total_ms: 120_000,
        }
    }
}

impl DiagConfig {
    pub fn default_for(scenario: Scenario) -> Self {
        Self {
            scenario,
            mode: RunMode::Quick,
            target: None,
            selected_adapter: None,
            no_external: matches!(scenario, Scenario::Lan),
            ipv4_targets: vec![
                SensitiveIp("1.1.1.1".parse().unwrap()),
                SensitiveIp("8.8.8.8".parse().unwrap()),
                SensitiveIp("77.88.88.8".parse().unwrap()),
            ],
            ipv6_targets: vec![
                SensitiveIp("2606:4700:4700::1111".parse().unwrap()),
                SensitiveIp("2001:4860:4860::8888".parse().unwrap()),
                SensitiveIp("2a02:6b8::feed:0ff".parse().unwrap()),
            ],
            dns_names: vec![
                HostName("www.msftconnecttest.com".to_owned()),
                HostName("ya.ru".to_owned()),
                HostName("example.com".to_owned()),
            ],
            control_http_url: UrlValue("http://www.msftconnecttest.com/connecttest.txt".to_owned()),
            control_http_expected_body: "Microsoft Connect Test".to_owned(),
            control_ipv6_http_url: UrlValue(
                "http://ipv6.msftconnecttest.com/connecttest.txt".to_owned(),
            ),
            control_https_urls: vec![
                UrlValue("https://ya.ru/".to_owned()),
                UrlValue("https://www.microsoft.com/".to_owned()),
            ],
            phase_budgets_ms: PhaseBudgets::default(),
        }
    }

    pub fn external_probes_allowed(&self) -> bool {
        !self.no_external && self.scenario != Scenario::Lan
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterKind {
    Physical,
    Virtual,
    Vpn,
    Loopback,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DadState {
    Preferred,
    Duplicate,
    Tentative,
    Deprecated,
    Invalid,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpPrefixObs {
    pub addr: SensitiveIp,
    pub prefix_len: u8,
    pub dad_state: DadState,
    pub is_apipa: bool,
    pub is_global_v6: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterObs {
    pub luid: Luid,
    pub if_index: IfIndex,
    pub kind: AdapterKind,
    pub is_tunnel: bool,
    pub admin_up: bool,
    pub oper_up: bool,
    pub media_up: bool,
    pub dhcp_on: bool,
    pub lease_valid: Option<bool>,
    pub mac: Option<MacAddr>,
    pub mtu: u32,
    pub link_speed_bps: Option<u64>,
    pub addresses: Vec<IpPrefixObs>,
    pub gateways: Vec<SensitiveIp>,
    pub dns_servers: Vec<SensitiveIp>,
    pub dns_suffix: Option<HostName>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NeighborState {
    Reachable,
    Stale,
    Delay,
    Probe,
    Unreachable,
    Incomplete,
    Permanent,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpResultKind {
    Ok,
    Refused,
    Timeout,
    Unreachable,
    Denied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsOutcomeKind {
    Resolved,
    Nxdomain,
    Timeout,
    Servfail,
    Refused,
    NoServer,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsErrorKind {
    None,
    Date,
    Name,
    Ca,
    Revoked,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProxyConnectKind {
    Ok,
    Refused,
    Timeout,
    Dns,
    #[default]
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Observation {
    None,
    Adapters {
        adapters: Vec<AdapterObs>,
    },
    AdapterState {
        luid: Luid,
        admin_up: bool,
        oper_up: bool,
        media_up: bool,
        mtu: u32,
        is_tunnel: bool,
        link_speed_bps: Option<u64>,
        errors_in: u64,
        errors_out: u64,
    },
    DeviceStates {
        disabled_count: u32,
        faulty_count: u32,
        problem_codes: Vec<u32>,
    },
    Route {
        found: bool,
        has_gateway: bool,
        via_tunnel: bool,
        gw_in_prefix: Option<bool>,
        next_hop: Option<SensitiveIp>,
        metric: Option<u32>,
    },
    Neighbor {
        ip: SensitiveIp,
        state: NeighborState,
    },
    Icmp {
        sent: u32,
        received: u32,
        loss_pct: Option<u8>,
        avg_rtt_ms: Option<u32>,
    },
    ProxyConfig {
        auto_detect: bool,
        pac_url: Option<UrlValue>,
        proxy: Option<HostName>,
        proxy_port: Option<u16>,
        #[serde(default)]
        proxy_bypass: Vec<String>,
        winhttp_proxy: Option<HostName>,
        proxy_required: bool,
    },
    ProxyResolution {
        applies: bool,
        proxy_url: Option<UrlValue>,
        proxy_host: Option<HostName>,
        proxy_port: Option<u16>,
        pac_error: bool,
        skipped_no_external: bool,
    },
    DnsSystem {
        name: HostName,
        is_target: bool,
        outcome: DnsOutcomeKind,
        rcode: Option<u32>,
        addrs: Vec<SensitiveIp>,
        public_name_private_ip: bool,
        iface_index: u32,
    },
    /// Результат прямого DNS-запроса C09 (поправка v0.3.1 по итогам M0).
    DnsDirect {
        name: HostName,
        server: SensitiveIp,
        server_is_local: bool,
        server_is_tunnel: bool,
        /// Предполагаемый интерфейс от GetBestInterfaceEx (НЕ подтверждённый!).
        estimated_iface: Option<Luid>,
        /// Всегда false для C09: DnsQueryEx не позволяет одновременно задать pDnsServerList и InterfaceIndex.
        route_confirmed: bool,
        outcome: DnsOutcomeKind,
        rcode: Option<u32>,
        addrs: Vec<SensitiveIp>,
    },
    Tcp {
        target: SensitiveIp,
        port: u16,
        is_control: bool,
        is_user_target: bool,
        is_unc_445: bool,
        outcome: TcpResultKind,
        rtt_ms: Option<u32>,
    },
    Http {
        url: UrlValue,
        is_control_http: bool,
        is_control_https: bool,
        is_user_target: bool,
        via_proxy: bool,
        status_code: Option<u16>,
        control_match: Option<bool>,
        redirect: bool,
        tls_error: TlsErrorKind,
        proxy_connect: ProxyConnectKind,
        date_skew_s: Option<i64>,
        location_header: Option<UrlValue>,
    },
    Ncsi {
        iface: Luid,
        internet: bool,
    },
    ClockSkew {
        skew_s: i64,
    },
    Wifi {
        iface: Luid,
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
        iface: Luid,
        errors_delta: u64,
        errors_growing: bool,
    },
    PathMtu {
        iface_mtu: u32,
        small_ok: Option<bool>,
        full_ok: Option<bool>,
        max_ok: Option<u32>,
        too_big: Option<bool>,
        large_fails: Option<bool>,
    },
    Trace {
        hops: u32,
        reached: bool,
    },
    DomainController {
        domain_joined: bool,
        dc_found: Option<bool>,
        dc_tcp_ok: Option<bool>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    pub id: ResultId,
    pub check: CheckId,
    pub scope: Scope,
    pub path: PathInfo,
    pub started: Timestamp,
    pub duration_ms: u32,
    pub timeout_ms: u32,
    pub status: CheckStatus,
    pub observation: Observation,
    pub os_error: Option<OsError>,
    pub depends_on: Vec<ResultId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HypothesisState {
    Active,
    Refuted,
    Consequence,
    NotChecked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hypothesis {
    pub id: RuleId,
    pub layer: Layer,
    pub state: HypothesisState,
    pub confidence: Option<Confidence>,
    pub iface: Option<Luid>,
    pub family: Option<Family>,
    pub target: Option<TargetId>,
    pub affects_task: bool,
    pub blocked_by: Vec<RuleId>,
    pub sub_hypotheses: Vec<Hypothesis>,
    pub evidence: Vec<ResultId>,
    pub contradictions: Vec<ResultId>,
    pub missing: Vec<String>,
    pub title: MsgKey,
    pub advice: MsgKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverallStatus {
    Confirmed,
    ProblemsFound,
    InsufficientData,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosisReport {
    pub status: OverallStatus,
    pub reach: ReachLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter_reach: Option<ReachLevel>,
    pub hypotheses: Vec<Hypothesis>,
    pub not_checked: Vec<MsgKey>,
    pub limitations: Vec<MsgKey>,
    pub policy_violations: u32,
}
