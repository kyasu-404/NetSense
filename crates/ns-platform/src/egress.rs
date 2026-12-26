use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use ns_model::{Luid, OsError, UrlValue};

use crate::cancel::OpCtx;
use crate::trait_def::Platform;
use crate::types::{
    DnsOutcome, DnsRequest, HttpOutcome, HttpRequest, IcmpReply, IcmpRequest, Inventory,
    ProxyChoice, ProxyConfig, Route, SystemData, SystemQuery, TcpOutcome, TcpRequest, proxy_host,
    url_host,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpPrefix {
    pub network: IpAddr,
    pub prefix_len: u8,
}

impl IpPrefix {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(addr)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                if self.prefix_len >= 32 {
                    return net == addr;
                }
                let mask = !0u32 << (32 - self.prefix_len);
                (u32::from(net) & mask) == (u32::from(addr) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(addr)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                if self.prefix_len >= 128 {
                    return net == addr;
                }
                let mask = !0u128 << (128 - self.prefix_len);
                (u128::from(net) & mask) == (u128::from(addr) & mask)
            }
            _ => false,
        }
    }
}

pub fn is_private_or_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10
                || v4.is_unspecified()
                || v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unicast_link_local()
                || v6.is_unique_local()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6 == Ipv6Addr::LOCALHOST
        }
    }
}

/// Единая точка контроля исходящего трафика (раздел 5 спецификации).
/// Любая сетевая операция проходит через эту обёртку.
pub struct EgressPolicy<P> {
    inner: P,
    no_external: bool,
    user_target_hosts: Vec<String>,
    user_target_ips: Vec<IpAddr>,
    local_state: Mutex<LocalScope>,
    blocked_calls: Mutex<Vec<String>>,
}

#[derive(Default)]
struct LocalScope {
    subnets: Vec<IpPrefix>,
    gateways: Vec<IpAddr>,
    dns_suffixes: Vec<String>,
}

impl<P: Platform> EgressPolicy<P> {
    pub fn new(
        inner: P,
        no_external: bool,
        user_target_hosts: Vec<String>,
        user_target_ips: Vec<IpAddr>,
    ) -> Self {
        Self {
            inner,
            no_external,
            user_target_hosts: user_target_hosts
                .into_iter()
                .map(|h| h.to_ascii_lowercase())
                .collect(),
            user_target_ips,
            local_state: Mutex::new(LocalScope::default()),
            blocked_calls: Mutex::new(Vec::new()),
        }
    }

    pub fn no_external(&self) -> bool {
        self.no_external
    }

    pub fn blocked_calls(&self) -> Vec<String> {
        self.blocked_calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn update_from_inventory(&self, inv: &Inventory) {
        let mut st = self.local_state.lock().unwrap_or_else(|e| e.into_inner());
        st.subnets.clear();
        st.gateways.clear();
        st.dns_suffixes.clear();
        for a in &inv.adapters {
            for addr in &a.addresses {
                if addr.addr.0 != IpAddr::V4(Ipv4Addr::UNSPECIFIED) {
                    st.subnets.push(IpPrefix {
                        network: addr.addr.0,
                        prefix_len: addr.prefix_len,
                    });
                }
            }
            for gw in &a.gateways {
                if !gw.0.is_unspecified() {
                    st.gateways.push(gw.0);
                }
            }
            if let Some(sfx) = &a.dns_suffix {
                let s = sfx.0.trim().to_ascii_lowercase();
                if !s.is_empty() && !st.dns_suffixes.contains(&s) {
                    st.dns_suffixes.push(s);
                }
            }
        }
    }

    fn record_block(&self, what: String) {
        self.blocked_calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(what);
    }

    fn is_ip_local(&self, ip: IpAddr) -> bool {
        if is_private_or_local_ip(ip) {
            return true;
        }
        let st = self.local_state.lock().unwrap_or_else(|e| e.into_inner());
        st.gateways.contains(&ip) || st.subnets.iter().any(|s| s.contains(ip))
    }

    fn is_user_target_ip(&self, ip: IpAddr) -> bool {
        self.user_target_ips.contains(&ip)
    }

    fn is_user_target_host(&self, host: &str) -> bool {
        let lower = host.trim_end_matches('.').to_ascii_lowercase();
        self.user_target_hosts
            .iter()
            .any(|t| t.trim_end_matches('.') == lower)
    }

    fn is_local_dns_name(&self, name: &str) -> bool {
        let lower = name.trim_end_matches('.').to_ascii_lowercase();
        let st = self.local_state.lock().unwrap_or_else(|e| e.into_inner());
        st.dns_suffixes
            .iter()
            .any(|sfx| lower == *sfx || lower.ends_with(&format!(".{sfx}")))
    }

    fn allow_ip_probe(&self, ip: IpAddr, op: &str) -> Result<(), OsError> {
        if !self.no_external || self.is_ip_local(ip) || self.is_user_target_ip(ip) {
            return Ok(());
        }
        self.record_block(format!("{op}:{ip}"));
        Err(OsError::policy_blocked(op))
    }

    fn allow_dns(&self, req: &DnsRequest) -> Result<(), OsError> {
        if !self.no_external {
            return Ok(());
        }
        // Цель пользователя разрешается всегда, даже через публичный DNS.
        if self.is_user_target_host(&req.name.0) {
            return Ok(());
        }
        if let Some(srv) = req.server {
            if self.is_ip_local(srv.0) && self.is_local_dns_name(&req.name.0) {
                return Ok(());
            }
            self.record_block(format!("dns:{}:{}", srv.0, req.name.0));
            return Err(OsError::policy_blocked("dns_query"));
        }
        if self.is_local_dns_name(&req.name.0) {
            return Ok(());
        }
        self.record_block(format!("dns:sys:{}", req.name.0));
        Err(OsError::policy_blocked("dns_query"))
    }

    fn allow_http(&self, url: &str) -> Result<(), OsError> {
        if !self.no_external {
            return Ok(());
        }
        if let Some(host) = url_host(url) {
            if self.is_user_target_host(&host) || self.is_local_dns_name(&host) {
                return Ok(());
            }
            if let Ok(ip) = host.parse::<IpAddr>()
                && (self.is_ip_local(ip) || self.is_user_target_ip(ip))
            {
                return Ok(());
            }
        }
        self.record_block(format!("http:{url}"));
        Err(OsError::policy_blocked("http_get"))
    }

    fn allow_http_proxy(&self, proxy: &str) -> Result<(), OsError> {
        if !self.no_external {
            return Ok(());
        }
        if let Some(host) = proxy_host(proxy) {
            if let Ok(ip) = host.parse::<IpAddr>() {
                if self.is_ip_local(ip) || self.is_user_target_ip(ip) {
                    return Ok(());
                }
            } else if self.is_local_dns_name(&host) || self.is_user_target_host(&host) {
                return Ok(());
            }
        }
        self.record_block(format!("http_proxy:{proxy}"));
        Err(OsError::policy_blocked("http_get_proxy"))
    }
}

impl<P: Platform> Platform for EgressPolicy<P> {
    fn inventory(&self, cx: &OpCtx) -> Result<Inventory, OsError> {
        let inv = self.inner.inventory(cx)?;
        self.update_from_inventory(&inv);
        Ok(inv)
    }

    fn best_route(&self, dst: IpAddr, iface: Option<Luid>, cx: &OpCtx) -> Result<Route, OsError> {
        self.inner.best_route(dst, iface, cx)
    }

    fn best_interface(&self, dst: IpAddr, cx: &OpCtx) -> Result<Luid, OsError> {
        self.inner.best_interface(dst, cx)
    }

    fn proxy_config(&self, cx: &OpCtx) -> Result<ProxyConfig, OsError> {
        self.inner.proxy_config(cx)
    }

    fn proxy_for_url(&self, url: &UrlValue, cx: &OpCtx) -> Result<ProxyChoice, OsError> {
        if self.no_external {
            self.record_block(format!("pac:{}", url.0));
            return Err(OsError::policy_blocked("proxy_for_url"));
        }
        self.inner.proxy_for_url(url, cx)
    }

    fn icmp_echo(&self, req: IcmpRequest, cx: &OpCtx) -> Result<IcmpReply, OsError> {
        self.allow_ip_probe(req.target.0, "icmp_echo")?;
        self.inner.icmp_echo(req, cx)
    }

    fn tcp_connect(&self, req: TcpRequest, cx: &OpCtx) -> Result<TcpOutcome, OsError> {
        self.allow_ip_probe(req.target.0, "tcp_connect")?;
        self.inner.tcp_connect(req, cx)
    }

    fn dns_query(&self, req: DnsRequest, cx: &OpCtx) -> Result<DnsOutcome, OsError> {
        req.validate()?;
        self.allow_dns(&req)?;
        self.inner.dns_query(req, cx)
    }

    fn http_get(&self, req: HttpRequest, cx: &OpCtx) -> Result<HttpOutcome, OsError> {
        self.allow_http(&req.url.0)?;
        if let Some(proxy) = &req.via_proxy {
            self.allow_http_proxy(&proxy.0)?;
        }
        self.inner.http_get(req, cx)
    }

    fn system_info(&self, what: SystemQuery, cx: &OpCtx) -> Result<SystemData, OsError> {
        self.inner.system_info(what, cx)
    }

    fn is_replay(&self) -> bool {
        self.inner.is_replay()
    }

    fn replay_cancelled(&self) -> bool {
        self.inner.replay_cancelled()
    }
}

impl<P: Platform + ?Sized> Platform for Arc<P> {
    fn inventory(&self, cx: &OpCtx) -> Result<Inventory, OsError> {
        (**self).inventory(cx)
    }
    fn best_route(&self, dst: IpAddr, iface: Option<Luid>, cx: &OpCtx) -> Result<Route, OsError> {
        (**self).best_route(dst, iface, cx)
    }
    fn best_interface(&self, dst: IpAddr, cx: &OpCtx) -> Result<Luid, OsError> {
        (**self).best_interface(dst, cx)
    }
    fn proxy_config(&self, cx: &OpCtx) -> Result<ProxyConfig, OsError> {
        (**self).proxy_config(cx)
    }
    fn proxy_for_url(&self, url: &UrlValue, cx: &OpCtx) -> Result<ProxyChoice, OsError> {
        (**self).proxy_for_url(url, cx)
    }
    fn icmp_echo(&self, req: IcmpRequest, cx: &OpCtx) -> Result<IcmpReply, OsError> {
        (**self).icmp_echo(req, cx)
    }
    fn tcp_connect(&self, req: TcpRequest, cx: &OpCtx) -> Result<TcpOutcome, OsError> {
        (**self).tcp_connect(req, cx)
    }
    fn dns_query(&self, req: DnsRequest, cx: &OpCtx) -> Result<DnsOutcome, OsError> {
        (**self).dns_query(req, cx)
    }
    fn http_get(&self, req: HttpRequest, cx: &OpCtx) -> Result<HttpOutcome, OsError> {
        (**self).http_get(req, cx)
    }
    fn system_info(&self, what: SystemQuery, cx: &OpCtx) -> Result<SystemData, OsError> {
        (**self).system_info(what, cx)
    }
    fn is_replay(&self) -> bool {
        (**self).is_replay()
    }
    fn replay_cancelled(&self) -> bool {
        (**self).replay_cancelled()
    }
}
