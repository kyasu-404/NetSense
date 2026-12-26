use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use ns_model::{DiagConfig, Family, Luid, OsError, OsErrorKind, SensitiveIp, UrlValue, Via};
use serde::{Deserialize, Serialize};

use crate::cancel::OpCtx;
use crate::trait_def::Platform;
use crate::types::{
    DnsOutcome, DnsRequest, HttpOutcome, HttpRequest, IcmpReply, IcmpRequest, Inventory,
    ProxyChoice, ProxyConfig, Route, SystemData, SystemQuery, TcpOutcome, TcpRequest,
};

pub const RECORD_SCHEMA_VERSION: u32 = 1;

/// Канонический ключ запроса для record/replay (раздел 3 спецификации).
/// Порядок вызовов, время и случайные ID в ключ не входят.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RequestKey {
    pub op: String,
    pub params: String,
    pub iface: Option<Luid>,
    pub family: Option<Family>,
    pub target: Option<String>,
    pub via: Via,
    pub attempt: u8,
}

fn family_of(ip: IpAddr) -> Family {
    match ip {
        IpAddr::V4(_) => Family::V4,
        IpAddr::V6(_) => Family::V6,
    }
}

impl RequestKey {
    pub fn inventory() -> Self {
        Self {
            op: "inventory".into(),
            params: String::new(),
            iface: None,
            family: None,
            target: None,
            via: Via::Direct,
            attempt: 0,
        }
    }

    pub fn best_route(dst: IpAddr, iface: Option<Luid>) -> Self {
        Self {
            op: "best_route".into(),
            params: String::new(),
            iface,
            family: Some(family_of(dst)),
            target: Some(dst.to_string()),
            via: Via::Direct,
            attempt: 0,
        }
    }

    pub fn best_interface(dst: IpAddr) -> Self {
        Self {
            op: "best_interface".into(),
            params: String::new(),
            iface: None,
            family: Some(family_of(dst)),
            target: Some(dst.to_string()),
            via: Via::Direct,
            attempt: 0,
        }
    }

    pub fn proxy_config() -> Self {
        Self {
            op: "proxy_config".into(),
            params: String::new(),
            iface: None,
            family: None,
            target: None,
            via: Via::Direct,
            attempt: 0,
        }
    }

    pub fn proxy_for_url(url: &str) -> Self {
        Self {
            op: "proxy_for_url".into(),
            params: String::new(),
            iface: None,
            family: None,
            target: Some(url.to_owned()),
            via: Via::Direct,
            attempt: 0,
        }
    }

    pub fn icmp_echo(req: &IcmpRequest) -> Self {
        let ttl = req.ttl.map(|t| t.to_string()).unwrap_or_default();
        Self {
            op: "icmp_echo".into(),
            params: format!(
                "size={},df={},ttl={}",
                req.payload_size, req.dont_fragment, ttl
            ),
            iface: req.source_iface,
            family: Some(family_of(req.target.0)),
            target: Some(req.target.0.to_string()),
            via: Via::Direct,
            attempt: req.attempt,
        }
    }

    pub fn tcp_connect(req: &TcpRequest) -> Self {
        Self {
            op: "tcp_connect".into(),
            params: format!("port={}", req.port),
            iface: req.source_iface,
            family: Some(family_of(req.target.0)),
            target: Some(format!("{}:{}", req.target.0, req.port)),
            via: Via::Direct,
            attempt: req.attempt,
        }
    }

    pub fn dns_query(req: &DnsRequest) -> Self {
        let srv = req.server.map(|s| s.0.to_string()).unwrap_or_default();
        let iface = req.iface_index.map(|i| Luid(i as u64));
        Self {
            op: "dns_query".into(),
            params: format!(
                "type={:?},server={},bypass={}",
                req.record_type, srv, req.bypass_cache
            ),
            iface,
            family: req.server.map(|s| family_of(s.0)),
            target: Some(req.name.0.to_ascii_lowercase()),
            via: Via::Direct,
            attempt: req.attempt,
        }
    }

    pub fn http_get(req: &HttpRequest) -> Self {
        let via = match &req.via_proxy {
            Some(p) => Via::Proxy(ns_model::ProxyId(p.0.clone())),
            None => Via::Direct,
        };
        Self {
            op: "http_get".into(),
            params: String::new(),
            iface: None,
            family: None,
            target: Some(req.url.0.clone()),
            via,
            attempt: req.attempt,
        }
    }

    pub fn system_info(what: &SystemQuery) -> Self {
        let (params, iface) = match what {
            SystemQuery::DeviceStates => ("device_states".into(), None),
            SystemQuery::Ncsi => ("ncsi".into(), None),
            SystemQuery::Wifi { iface } => ("wifi".into(), Some(*iface)),
            SystemQuery::Services => ("services".into(), None),
            SystemQuery::Events => ("events".into(), None),
            SystemQuery::CountersDelta { iface } => ("counters_delta".into(), Some(*iface)),
            SystemQuery::DomainController => ("domain_controller".into(), None),
            SystemQuery::NcsiProbeOverride => ("ncsi_probe_override".into(), None),
            SystemQuery::Neighbors { iface } => ("neighbors".into(), *iface),
        };
        Self {
            op: "system_info".into(),
            params,
            iface,
            family: None,
            target: None,
            via: Via::Direct,
            attempt: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "payload", rename_all = "snake_case")]
pub enum RecordedValue {
    Inventory(Inventory),
    Route(Route),
    Luid(Luid),
    ProxyConfig(ProxyConfig),
    ProxyChoice(ProxyChoice),
    IcmpReply(IcmpReply),
    TcpOutcome(TcpOutcome),
    DnsOutcome(DnsOutcome),
    HttpOutcome(HttpOutcome),
    SystemData(SystemData),
    Err(OsError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedEntry {
    pub key: RequestKey,
    pub duration_ms: u32,
    pub value: RecordedValue,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingFile {
    pub schema_version: u32,
    pub config: DiagConfig,
    #[serde(default)]
    pub cancelled_at_start: bool,
    #[serde(default)]
    pub cancelled: bool,
    pub entries: Vec<RecordedEntry>,
}

impl RecordingFile {
    pub fn from_json(json: &str) -> Result<Self, ReplayError> {
        let file: Self =
            serde_json::from_str(json).map_err(|e| ReplayError::Parse(e.to_string()))?;
        if file.schema_version != RECORD_SCHEMA_VERSION {
            return Err(ReplayError::UnsupportedSchema(file.schema_version));
        }
        Ok(file)
    }

    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayError {
    Parse(String),
    UnsupportedSchema(u32),
}

impl std::fmt::Display for ReplayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Parse(e) => write!(f, "failed to parse record file: {e}"),
            Self::UnsupportedSchema(v) => {
                write!(
                    f,
                    "unsupported record schema_version {v} (expected {RECORD_SCHEMA_VERSION})"
                )
            }
        }
    }
}

impl std::error::Error for ReplayError {}

pub struct RecordingPlatform<P> {
    inner: P,
    config: DiagConfig,
    cancelled: AtomicBool,
    entries: Mutex<BTreeMap<RequestKey, RecordedEntry>>,
}

impl<P: Platform> RecordingPlatform<P> {
    pub fn new(inner: P, config: DiagConfig) -> Self {
        Self {
            inner,
            config,
            cancelled: AtomicBool::new(false),
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn mark_cancelled(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }

    fn record(&self, key: RequestKey, duration_ms: u32, value: RecordedValue) {
        if matches!(&value, RecordedValue::Err(e) if e.kind == OsErrorKind::Cancelled) {
            self.mark_cancelled();
        }
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                key.clone(),
                RecordedEntry {
                    key,
                    duration_ms,
                    value,
                },
            );
    }

    pub fn export_with_cancelled(&self, cancelled: bool) -> RecordingFile {
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        RecordingFile {
            schema_version: RECORD_SCHEMA_VERSION,
            config: self.config.clone(),
            cancelled_at_start: false,
            cancelled: cancelled || self.cancelled.load(Ordering::Relaxed),
            entries,
        }
    }

    pub fn export(&self) -> RecordingFile {
        self.export_with_cancelled(false)
    }
}

impl<P: Platform> Platform for RecordingPlatform<P> {
    fn inventory(&self, cx: &OpCtx) -> Result<Inventory, OsError> {
        let t = Instant::now();
        let res = self.inner.inventory(cx);
        let d = t.elapsed().as_millis() as u32;
        let val = match &res {
            Ok(v) => RecordedValue::Inventory(v.clone()),
            Err(e) => RecordedValue::Err(e.clone()),
        };
        self.record(RequestKey::inventory(), d, val);
        res
    }

    fn best_route(&self, dst: IpAddr, iface: Option<Luid>, cx: &OpCtx) -> Result<Route, OsError> {
        let t = Instant::now();
        let res = self.inner.best_route(dst, iface, cx);
        let d = t.elapsed().as_millis() as u32;
        let val = match &res {
            Ok(v) => RecordedValue::Route(v.clone()),
            Err(e) => RecordedValue::Err(e.clone()),
        };
        self.record(RequestKey::best_route(dst, iface), d, val);
        res
    }

    fn best_interface(&self, dst: IpAddr, cx: &OpCtx) -> Result<Luid, OsError> {
        let t = Instant::now();
        let res = self.inner.best_interface(dst, cx);
        let d = t.elapsed().as_millis() as u32;
        let val = match &res {
            Ok(v) => RecordedValue::Luid(*v),
            Err(e) => RecordedValue::Err(e.clone()),
        };
        self.record(RequestKey::best_interface(dst), d, val);
        res
    }

    fn proxy_config(&self, cx: &OpCtx) -> Result<ProxyConfig, OsError> {
        let t = Instant::now();
        let res = self.inner.proxy_config(cx);
        let d = t.elapsed().as_millis() as u32;
        let val = match &res {
            Ok(v) => RecordedValue::ProxyConfig(v.clone()),
            Err(e) => RecordedValue::Err(e.clone()),
        };
        self.record(RequestKey::proxy_config(), d, val);
        res
    }

    fn proxy_for_url(&self, url: &UrlValue, cx: &OpCtx) -> Result<ProxyChoice, OsError> {
        let t = Instant::now();
        let res = self.inner.proxy_for_url(url, cx);
        let d = t.elapsed().as_millis() as u32;
        let val = match &res {
            Ok(v) => RecordedValue::ProxyChoice(v.clone()),
            Err(e) => RecordedValue::Err(e.clone()),
        };
        self.record(RequestKey::proxy_for_url(&url.0), d, val);
        res
    }

    fn icmp_echo(&self, req: IcmpRequest, cx: &OpCtx) -> Result<IcmpReply, OsError> {
        let key = RequestKey::icmp_echo(&req);
        let t = Instant::now();
        let res = self.inner.icmp_echo(req, cx);
        let d = t.elapsed().as_millis() as u32;
        let val = match &res {
            Ok(v) => RecordedValue::IcmpReply(v.clone()),
            Err(e) => RecordedValue::Err(e.clone()),
        };
        self.record(key, d, val);
        res
    }

    fn tcp_connect(&self, req: TcpRequest, cx: &OpCtx) -> Result<TcpOutcome, OsError> {
        let key = RequestKey::tcp_connect(&req);
        let t = Instant::now();
        let res = self.inner.tcp_connect(req, cx);
        let d = t.elapsed().as_millis() as u32;
        let val = match &res {
            Ok(v) => RecordedValue::TcpOutcome(v.clone()),
            Err(e) => RecordedValue::Err(e.clone()),
        };
        self.record(key, d, val);
        res
    }

    fn dns_query(&self, req: DnsRequest, cx: &OpCtx) -> Result<DnsOutcome, OsError> {
        req.validate()?;
        let key = RequestKey::dns_query(&req);
        let t = Instant::now();
        let res = self.inner.dns_query(req, cx);
        let d = t.elapsed().as_millis() as u32;
        let val = match &res {
            Ok(v) => RecordedValue::DnsOutcome(v.clone()),
            Err(e) => RecordedValue::Err(e.clone()),
        };
        self.record(key, d, val);
        res
    }

    fn http_get(&self, req: HttpRequest, cx: &OpCtx) -> Result<HttpOutcome, OsError> {
        let key = RequestKey::http_get(&req);
        let t = Instant::now();
        let res = self.inner.http_get(req, cx);
        let d = t.elapsed().as_millis() as u32;
        let val = match &res {
            Ok(v) => RecordedValue::HttpOutcome(v.clone()),
            Err(e) => RecordedValue::Err(e.clone()),
        };
        self.record(key, d, val);
        res
    }

    fn system_info(&self, what: SystemQuery, cx: &OpCtx) -> Result<SystemData, OsError> {
        let key = RequestKey::system_info(&what);
        let t = Instant::now();
        let res = self.inner.system_info(what, cx);
        let d = t.elapsed().as_millis() as u32;
        let val = match &res {
            Ok(v) => RecordedValue::SystemData(v.clone()),
            Err(e) => RecordedValue::Err(e.clone()),
        };
        self.record(key, d, val);
        res
    }
}

pub struct ReplayPlatform {
    config: DiagConfig,
    cancelled_at_start: bool,
    cancelled: bool,
    map: BTreeMap<RequestKey, RecordedEntry>,
    missing_keys: Mutex<Vec<RequestKey>>,
}

impl ReplayPlatform {
    pub fn from_recording(file: RecordingFile) -> Result<Self, ReplayError> {
        if file.schema_version != RECORD_SCHEMA_VERSION {
            return Err(ReplayError::UnsupportedSchema(file.schema_version));
        }
        let mut map = BTreeMap::new();
        for e in file.entries {
            map.insert(e.key.clone(), e);
        }
        Ok(Self {
            config: file.config,
            cancelled_at_start: file.cancelled_at_start,
            cancelled: file.cancelled,
            map,
            missing_keys: Mutex::new(Vec::new()),
        })
    }

    pub fn from_json(json: &str) -> Result<Self, ReplayError> {
        Self::from_recording(RecordingFile::from_json(json)?)
    }

    pub fn config(&self) -> &DiagConfig {
        &self.config
    }

    pub fn cancelled_at_start(&self) -> bool {
        self.cancelled_at_start
    }

    pub fn missing_keys(&self) -> Vec<RequestKey> {
        self.missing_keys
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn lookup(&self, key: RequestKey) -> Result<RecordedValue, OsError> {
        if let Some(entry) = self.map.get(&key) {
            Ok(entry.value.clone())
        } else {
            let op = format!("{}:{}", key.op, key.params);
            if self.cancelled {
                return Err(OsError::cancelled(op));
            }
            self.missing_keys
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(key);
            Err(OsError::missing_in_replay(op))
        }
    }

    fn wrong_variant(op: &str) -> OsError {
        OsError::new(op, -4, OsErrorKind::Other)
    }
}

impl Platform for ReplayPlatform {
    fn inventory(&self, _cx: &OpCtx) -> Result<Inventory, OsError> {
        match self.lookup(RequestKey::inventory())? {
            RecordedValue::Inventory(v) => Ok(v),
            RecordedValue::Err(e) => Err(e),
            _ => Err(Self::wrong_variant("inventory")),
        }
    }

    fn best_route(&self, dst: IpAddr, iface: Option<Luid>, _cx: &OpCtx) -> Result<Route, OsError> {
        match self.lookup(RequestKey::best_route(dst, iface))? {
            RecordedValue::Route(v) => Ok(v),
            RecordedValue::Err(e) => Err(e),
            _ => Err(Self::wrong_variant("best_route")),
        }
    }

    fn best_interface(&self, dst: IpAddr, _cx: &OpCtx) -> Result<Luid, OsError> {
        match self.lookup(RequestKey::best_interface(dst))? {
            RecordedValue::Luid(v) => Ok(v),
            RecordedValue::Err(e) => Err(e),
            _ => {
                // Фоллбэк: если в записи не было отдельного best_interface, попробуем best_route(dst, None).
                if let Some(e) = self.map.get(&RequestKey::best_route(dst, None))
                    && let RecordedValue::Route(r) = &e.value
                {
                    return Ok(r.iface);
                }
                Err(Self::wrong_variant("best_interface"))
            }
        }
    }

    fn proxy_config(&self, _cx: &OpCtx) -> Result<ProxyConfig, OsError> {
        match self.lookup(RequestKey::proxy_config())? {
            RecordedValue::ProxyConfig(v) => Ok(v),
            RecordedValue::Err(e) => Err(e),
            _ => Err(Self::wrong_variant("proxy_config")),
        }
    }

    fn proxy_for_url(&self, url: &UrlValue, _cx: &OpCtx) -> Result<ProxyChoice, OsError> {
        match self.lookup(RequestKey::proxy_for_url(&url.0))? {
            RecordedValue::ProxyChoice(v) => Ok(v),
            RecordedValue::Err(e) => Err(e),
            _ => Err(Self::wrong_variant("proxy_for_url")),
        }
    }

    fn icmp_echo(&self, req: IcmpRequest, _cx: &OpCtx) -> Result<IcmpReply, OsError> {
        match self.lookup(RequestKey::icmp_echo(&req))? {
            RecordedValue::IcmpReply(v) => Ok(v),
            RecordedValue::Err(e) => Err(e),
            _ => Err(Self::wrong_variant("icmp_echo")),
        }
    }

    fn tcp_connect(&self, req: TcpRequest, _cx: &OpCtx) -> Result<TcpOutcome, OsError> {
        match self.lookup(RequestKey::tcp_connect(&req))? {
            RecordedValue::TcpOutcome(v) => Ok(v),
            RecordedValue::Err(e) => Err(e),
            _ => Err(Self::wrong_variant("tcp_connect")),
        }
    }

    fn dns_query(&self, req: DnsRequest, _cx: &OpCtx) -> Result<DnsOutcome, OsError> {
        req.validate()?;
        match self.lookup(RequestKey::dns_query(&req))? {
            RecordedValue::DnsOutcome(v) => Ok(v),
            RecordedValue::Err(e) => Err(e),
            _ => Err(Self::wrong_variant("dns_query")),
        }
    }

    fn http_get(&self, req: HttpRequest, _cx: &OpCtx) -> Result<HttpOutcome, OsError> {
        match self.lookup(RequestKey::http_get(&req))? {
            RecordedValue::HttpOutcome(v) => Ok(v),
            RecordedValue::Err(e) => Err(e),
            _ => Err(Self::wrong_variant("http_get")),
        }
    }

    fn system_info(&self, what: SystemQuery, _cx: &OpCtx) -> Result<SystemData, OsError> {
        match self.lookup(RequestKey::system_info(&what))? {
            RecordedValue::SystemData(v) => Ok(v),
            RecordedValue::Err(e) => Err(e),
            _ => Err(Self::wrong_variant("system_info")),
        }
    }

    fn is_replay(&self) -> bool {
        true
    }

    fn replay_cancelled(&self) -> bool {
        self.cancelled || self.cancelled_at_start
    }
}

/// Вспомогательный конструктор для тестов.
pub fn dns_ip(s: &str) -> SensitiveIp {
    SensitiveIp(s.parse().unwrap())
}
