use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use ns_checks::{check_c18_path_mtu, trace_route_hops};
use ns_model::{
    AdapterKind, CheckId, CheckStatus, DadState, DiagConfig, HostName, IfIndex, Luid, MsgKey,
    Observation, OsError, OsErrorKind, RunMode, Scenario, SensitiveIp, TcpResultKind, UrlValue,
};
use ns_platform::{
    AdapterRecord, AddressEntry, CancellationToken, DnsOutcome, DnsRequest, HttpOutcome,
    HttpRequest, IcmpReply, IcmpRequest, Inventory, OpCtx, Platform, ProxyChoice, ProxyConfig,
    Route, SystemData, SystemQuery, TcpOutcome, TcpRequest,
};
use ns_runner::{RunnerOptions, run_diagnostics};

struct M6MockPlatform {
    mtu_ceiling_total: u32,
}

impl Platform for M6MockPlatform {
    fn inventory(&self, _cx: &OpCtx) -> Result<Inventory, OsError> {
        Ok(Inventory {
            adapters: vec![AdapterRecord {
                luid: Luid(1),
                if_index: IfIndex(1),
                friendly_name: "Wi-Fi".into(),
                description: "Mock Wi-Fi".into(),
                if_type: 71,
                kind: AdapterKind::Physical,
                is_tunnel: false,
                is_ndis_filter: false,
                admin_up: true,
                oper_up: true,
                media_up: true,
                dhcp_on: true,
                dhcp_server: Some(SensitiveIp(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))),
                lease_valid: Some(true),
                ipv4_metric: Some(25),
                ipv6_metric: None,
                mac: None,
                mtu: 1500,
                link_speed_bps: Some(300_000_000),
                errors_in: 0,
                errors_out: 0,
                addresses: vec![AddressEntry {
                    addr: SensitiveIp(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
                    prefix_len: 24,
                    dad_state: DadState::Preferred,
                }],
                gateways: vec![SensitiveIp(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))],
                dns_servers: vec![SensitiveIp(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))],
                dns_suffix: None,
            }],
            routes: vec![],
            neighbors: vec![],
        })
    }

    fn best_route(
        &self,
        _dst: IpAddr,
        _iface: Option<Luid>,
        _cx: &OpCtx,
    ) -> Result<Route, OsError> {
        Err(OsError::unavailable("mock"))
    }

    fn proxy_config(&self, _cx: &OpCtx) -> Result<ProxyConfig, OsError> {
        Ok(ProxyConfig::default())
    }

    fn proxy_for_url(&self, _url: &UrlValue, _cx: &OpCtx) -> Result<ProxyChoice, OsError> {
        Ok(ProxyChoice::default())
    }

    fn icmp_echo(&self, req: IcmpRequest, _cx: &OpCtx) -> Result<IcmpReply, OsError> {
        if let Some(ttl) = req.ttl {
            return Ok(match ttl {
                1 => IcmpReply {
                    replied: false,
                    too_big: false,
                    rtt_ms: Some(2),
                    responder: Some(SensitiveIp(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))),
                    path_iface: req.source_iface,
                },
                2 => IcmpReply {
                    replied: false,
                    too_big: false,
                    rtt_ms: Some(8),
                    responder: Some(SensitiveIp(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))),
                    path_iface: req.source_iface,
                },
                _ => IcmpReply {
                    replied: true,
                    too_big: false,
                    rtt_ms: Some(15),
                    responder: Some(req.target),
                    path_iface: req.source_iface,
                },
            });
        }

        let total = req.payload_size as u32 + 28;
        if total <= self.mtu_ceiling_total {
            Ok(IcmpReply {
                replied: true,
                too_big: false,
                rtt_ms: Some(5),
                responder: Some(req.target),
                path_iface: req.source_iface,
            })
        } else {
            Ok(IcmpReply {
                replied: false,
                too_big: true,
                rtt_ms: None,
                responder: None,
                path_iface: req.source_iface,
            })
        }
    }

    fn tcp_connect(&self, _req: TcpRequest, _cx: &OpCtx) -> Result<TcpOutcome, OsError> {
        Err(OsError::unavailable("mock"))
    }

    fn dns_query(&self, _req: DnsRequest, _cx: &OpCtx) -> Result<DnsOutcome, OsError> {
        Err(OsError::unavailable("mock"))
    }

    fn http_get(&self, _req: HttpRequest, _cx: &OpCtx) -> Result<HttpOutcome, OsError> {
        Err(OsError::unavailable("mock"))
    }

    fn system_info(&self, what: SystemQuery, _cx: &OpCtx) -> Result<SystemData, OsError> {
        match what {
            SystemQuery::Wifi { .. } => Ok(SystemData::Wifi {
                ssid: None,
                rssi_dbm: Some(-60),
                channel: Some(36),
                location_denied: true,
            }),
            SystemQuery::Services => Ok(SystemData::Services { stopped: vec![] }),
            SystemQuery::Events => Ok(SystemData::Events {
                ip_conflict: false,
                dhcp_error: false,
                driver_error: false,
                policy_block: false,
            }),
            SystemQuery::CountersDelta { .. } => Ok(SystemData::CountersDelta {
                errors_delta: 0,
                errors_growing: false,
            }),
            SystemQuery::DomainController => Ok(SystemData::DomainController {
                domain_joined: false,
                dc_found: None,
                dc_tcp_ok: None,
                dc_address: None,
            }),
            SystemQuery::DeviceStates => Ok(SystemData::DeviceStates {
                disabled_count: 0,
                faulty_count: 0,
                problem_codes: vec![],
                devices: vec![],
            }),
            SystemQuery::Ncsi => Ok(SystemData::Ncsi { states: vec![] }),
            _ => Err(OsError::unavailable("mock")),
        }
    }
}

#[test]
fn c18_path_mtu_binary_search_finds_exact_ceiling() {
    let plat = M6MockPlatform {
        mtu_ceiling_total: 1400,
    };
    let cx = OpCtx::with_timeout(std::time::Duration::from_secs(5), CancellationToken::new());
    let target = SensitiveIp(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
    let r = check_c18_path_mtu("c18".into(), target, Some(Luid(1)), 1500, &plat, &cx);
    assert_eq!(
        r.observation,
        Observation::PathMtu {
            iface_mtu: 1500,
            small_ok: Some(true),
            full_ok: Some(false),
            max_ok: Some(1400),
            too_big: Some(true),
            large_fails: Some(true),
        }
    );
}

#[test]
fn c19_trace_route_hops_collects_three_hops_to_target() {
    let plat = M6MockPlatform {
        mtu_ceiling_total: 1500,
    };
    let cx = OpCtx::with_timeout(std::time::Duration::from_secs(5), CancellationToken::new());
    let target = SensitiveIp(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
    let (res, hops) = trace_route_hops("c19".into(), target, Some(Luid(1)), &plat, &cx);
    assert_eq!(hops.len(), 3);
    assert_eq!(hops[0].ttl, 1);
    assert_eq!(hops[0].rtt_ms, Some(2));
    assert!(!hops[0].reached);
    assert_eq!(hops[1].ttl, 2);
    assert_eq!(hops[1].rtt_ms, Some(8));
    assert!(!hops[1].reached);
    assert_eq!(hops[2].ttl, 3);
    assert_eq!(hops[2].responder, Some(target));
    assert!(hops[2].reached);
    assert_eq!(
        res.observation,
        Observation::Trace {
            hops: 3,
            reached: true,
        }
    );
}

#[test]
fn c14_location_denied_adds_limitation_in_extended_mode() {
    let plat = Arc::new(M6MockPlatform {
        mtu_ceiling_total: 1500,
    });
    let mut cfg = DiagConfig::default_for(Scenario::Internet);
    cfg.mode = RunMode::Extended;
    cfg.no_external = true;

    let out = run_diagnostics(
        plat,
        &cfg,
        CancellationToken::new(),
        RunnerOptions::default(),
        |_| {},
    );
    assert!(
        out.limitations
            .contains(&MsgKey::LimitationWifiLocationDenied),
        "expected LimitationWifiLocationDenied in {:?}",
        out.limitations
    );
}

struct C20MockPlatform {
    dc_address: HostName,
    dns_called: AtomicBool,
    tcp_389_ok: bool,
}

impl Platform for C20MockPlatform {
    fn inventory(&self, cx: &OpCtx) -> Result<Inventory, OsError> {
        M6MockPlatform {
            mtu_ceiling_total: 1500,
        }
        .inventory(cx)
    }
    fn best_route(
        &self,
        _dst: IpAddr,
        _iface: Option<Luid>,
        _cx: &OpCtx,
    ) -> Result<Route, OsError> {
        Err(OsError::unavailable("mock"))
    }
    fn proxy_config(&self, _cx: &OpCtx) -> Result<ProxyConfig, OsError> {
        Ok(ProxyConfig::default())
    }
    fn proxy_for_url(&self, _url: &UrlValue, _cx: &OpCtx) -> Result<ProxyChoice, OsError> {
        Ok(ProxyChoice::default())
    }
    fn icmp_echo(&self, _req: IcmpRequest, _cx: &OpCtx) -> Result<IcmpReply, OsError> {
        Err(OsError::unavailable("mock"))
    }
    fn tcp_connect(&self, req: TcpRequest, _cx: &OpCtx) -> Result<TcpOutcome, OsError> {
        if self.tcp_389_ok
            && req.target.0 == IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))
            && req.port == 389
        {
            Ok(TcpOutcome {
                outcome: TcpResultKind::Ok,
                rtt_ms: Some(2),
                path_iface: Some(Luid(1)),
                local_ip: None,
            })
        } else {
            Err(OsError::unavailable("mock"))
        }
    }
    fn dns_query(&self, _req: DnsRequest, _cx: &OpCtx) -> Result<DnsOutcome, OsError> {
        self.dns_called.store(true, Ordering::Relaxed);
        Err(OsError::unavailable("should not bypass policy"))
    }
    fn http_get(&self, _req: HttpRequest, _cx: &OpCtx) -> Result<HttpOutcome, OsError> {
        Err(OsError::unavailable("mock"))
    }
    fn system_info(&self, what: SystemQuery, cx: &OpCtx) -> Result<SystemData, OsError> {
        match what {
            SystemQuery::DomainController => Ok(SystemData::DomainController {
                domain_joined: true,
                dc_found: Some(true),
                dc_tcp_ok: None,
                dc_address: Some(self.dc_address.clone()),
            }),
            other => M6MockPlatform {
                mtu_ceiling_total: 1500,
            }
            .system_info(other, cx),
        }
    }
}

#[test]
fn c20_external_dc_probes_are_blocked_by_egress_policy_in_no_external_mode() {
    let plat = Arc::new(C20MockPlatform {
        dc_address: HostName("dc.external.example".into()),
        dns_called: AtomicBool::new(false),
        tcp_389_ok: false,
    });
    let mut cfg = DiagConfig::default_for(Scenario::Internet);
    cfg.mode = RunMode::Extended;
    cfg.no_external = true;

    let out = run_diagnostics(
        Arc::clone(&plat),
        &cfg,
        CancellationToken::new(),
        RunnerOptions::default(),
        |_| {},
    );
    assert!(
        out.policy_violations > 0,
        "expected policy_violations > 0 when DC is external in no_external mode"
    );
    assert!(
        !plat.dns_called.load(Ordering::Relaxed),
        "C20 DNS probe must not bypass EgressPolicy"
    );
    let c20 = out
        .results
        .iter()
        .find(|r| r.check == CheckId::C20)
        .expect("C20 result missing");
    assert_eq!(c20.status, CheckStatus::Unavailable);
    assert_eq!(
        c20.os_error.as_ref().map(|e| e.kind),
        Some(OsErrorKind::PolicyBlocked)
    );
}

#[test]
fn c20_local_dc_probes_succeed_through_platform_and_record() {
    let plat = Arc::new(C20MockPlatform {
        dc_address: HostName("192.168.1.50".into()),
        dns_called: AtomicBool::new(false),
        tcp_389_ok: true,
    });
    let mut cfg = DiagConfig::default_for(Scenario::Internet);
    cfg.mode = RunMode::Extended;
    cfg.no_external = true;

    let out = run_diagnostics(
        plat,
        &cfg,
        CancellationToken::new(),
        RunnerOptions::default(),
        |_| {},
    );
    let c20 = out
        .results
        .iter()
        .find(|r| r.check == CheckId::C20)
        .expect("C20 result missing");
    assert_eq!(c20.status, CheckStatus::Ok);
    assert_eq!(
        c20.observation,
        Observation::DomainController {
            domain_joined: true,
            dc_found: Some(true),
            dc_tcp_ok: Some(true),
        }
    );
}
