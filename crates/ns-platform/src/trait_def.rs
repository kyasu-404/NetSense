use std::net::IpAddr;

use ns_model::{Luid, OsError, UrlValue};

use crate::cancel::OpCtx;
use crate::types::{
    DnsOutcome, DnsRequest, HttpOutcome, HttpRequest, IcmpReply, IcmpRequest, Inventory,
    ProxyChoice, ProxyConfig, Route, SystemData, SystemQuery, TcpOutcome, TcpRequest,
};

pub trait Platform: Send + Sync {
    fn inventory(&self, cx: &OpCtx) -> Result<Inventory, OsError>;
    fn best_route(&self, dst: IpAddr, iface: Option<Luid>, cx: &OpCtx) -> Result<Route, OsError>;
    /// Предполагаемый интерфейс по умолчанию (на Windows реализуется через `GetBestInterfaceEx` перед `GetBestRoute2`).
    fn best_interface(&self, dst: IpAddr, cx: &OpCtx) -> Result<Luid, OsError> {
        self.best_route(dst, None, cx).map(|r| r.iface)
    }
    fn proxy_config(&self, cx: &OpCtx) -> Result<ProxyConfig, OsError>;
    fn proxy_for_url(&self, url: &UrlValue, cx: &OpCtx) -> Result<ProxyChoice, OsError>;
    fn icmp_echo(&self, req: IcmpRequest, cx: &OpCtx) -> Result<IcmpReply, OsError>;
    fn tcp_connect(&self, req: TcpRequest, cx: &OpCtx) -> Result<TcpOutcome, OsError>;
    fn dns_query(&self, req: DnsRequest, cx: &OpCtx) -> Result<DnsOutcome, OsError>;
    fn http_get(&self, req: HttpRequest, cx: &OpCtx) -> Result<HttpOutcome, OsError>;
    fn system_info(&self, what: SystemQuery, cx: &OpCtx) -> Result<SystemData, OsError>;

    /// `true` для `ReplayPlatform` (не ждёт реальное время).
    fn is_replay(&self) -> bool {
        false
    }

    /// `true` для `ReplayPlatform`, если исходная запись была отменена до начала или в ходе прогона.
    fn replay_cancelled(&self) -> bool {
        false
    }
}
