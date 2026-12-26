use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ns_checks::{check_c18_path_mtu, trace_route_hops};
use ns_model::{
    AdapterKind, CheckId, CheckStatus, DadState, DiagConfig, DnsOutcomeKind, Family, HostName,
    IfIndex, Luid, MsgKey, Observation, OsError, OsErrorKind, ProxyConnectKind, RunMode, Scenario,
    SensitiveIp, TargetSpec, TcpResultKind, TlsErrorKind, UrlValue, Via,
};
use ns_platform::{
    AdapterRecord, AddressEntry, CancellationToken, DnsOutcome, DnsRecordType, DnsRequest,
    HttpOutcome, HttpRequest, IcmpReply, IcmpRequest, Inventory, OpCtx, Platform, ProxyChoice,
    ProxyConfig, RecordingPlatform, ReplayPlatform, Route, SystemData, SystemQuery, TcpOutcome,
    TcpRequest,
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

fn eth_and_vpn_inventory() -> Inventory {
    Inventory {
        adapters: vec![
            AdapterRecord {
                luid: Luid(1),
                if_index: IfIndex(1),
                friendly_name: "Ethernet".into(),
                description: "Mock Ethernet".into(),
                if_type: 6,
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
                link_speed_bps: Some(1_000_000_000),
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
            },
            AdapterRecord {
                luid: Luid(10),
                if_index: IfIndex(10),
                friendly_name: "VPN".into(),
                description: "Mock VPN".into(),
                if_type: 53,
                kind: AdapterKind::Vpn,
                is_tunnel: true,
                is_ndis_filter: false,
                admin_up: true,
                oper_up: true,
                media_up: true,
                dhcp_on: false,
                dhcp_server: None,
                lease_valid: None,
                ipv4_metric: Some(10),
                ipv6_metric: None,
                mac: None,
                mtu: 1400,
                link_speed_bps: Some(100_000_000),
                errors_in: 0,
                errors_out: 0,
                addresses: vec![AddressEntry {
                    addr: SensitiveIp(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 2))),
                    prefix_len: 16,
                    dad_state: DadState::Preferred,
                }],
                gateways: vec![],
                dns_servers: vec![],
                dns_suffix: Some(HostName("corp.local".into())),
            },
        ],
        routes: vec![],
        neighbors: vec![],
    }
}

struct HungDnsPlatform;

impl Platform for HungDnsPlatform {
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
        Ok(Route {
            iface: Luid(1),
            destination: SensitiveIp(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))),
            prefix_len: 0,
            next_hop: Some(SensitiveIp(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))),
            metric: 25,
            via_tunnel: false,
            gw_in_prefix: Some(true),
        })
    }
    fn proxy_config(&self, _cx: &OpCtx) -> Result<ProxyConfig, OsError> {
        Ok(ProxyConfig::default())
    }
    fn proxy_for_url(&self, _url: &UrlValue, _cx: &OpCtx) -> Result<ProxyChoice, OsError> {
        Ok(ProxyChoice::default())
    }
    fn icmp_echo(&self, req: IcmpRequest, _cx: &OpCtx) -> Result<IcmpReply, OsError> {
        Ok(IcmpReply {
            replied: true,
            too_big: false,
            rtt_ms: Some(1),
            responder: Some(req.target),
            path_iface: req.source_iface,
        })
    }
    fn tcp_connect(&self, _req: TcpRequest, cx: &OpCtx) -> Result<TcpOutcome, OsError> {
        if cx.is_cancelled() || cx.remaining().is_zero() {
            return Err(OsError::timeout("tcp_connect"));
        }
        std::thread::sleep(Duration::from_millis(5));
        Ok(TcpOutcome {
            outcome: TcpResultKind::Ok,
            rtt_ms: Some(5),
            path_iface: Some(Luid(1)),
            local_ip: None,
        })
    }
    fn dns_query(&self, _req: DnsRequest, _cx: &OpCtx) -> Result<DnsOutcome, OsError> {
        std::thread::sleep(Duration::from_millis(300));
        Err(OsError::timeout("dns_query"))
    }
    fn http_get(&self, _req: HttpRequest, _cx: &OpCtx) -> Result<HttpOutcome, OsError> {
        Err(OsError::timeout("http_get"))
    }
    fn system_info(&self, what: SystemQuery, cx: &OpCtx) -> Result<SystemData, OsError> {
        M6MockPlatform {
            mtu_ceiling_total: 1500,
        }
        .system_info(what, cx)
    }
}

#[test]
fn hung_dns_does_not_starve_numeric_ip_tcp_probes() {
    let mut cfg = DiagConfig::default_for(Scenario::Internet);
    cfg.phase_budgets_ms.p2_ms = 250;

    let out = run_diagnostics(
        Arc::new(HungDnsPlatform),
        &cfg,
        CancellationToken::new(),
        RunnerOptions::default(),
        |_| {},
    );
    for id in ["c10_v4_0", "c10_v4_1", "c10_v4_2"] {
        let r = out
            .results
            .iter()
            .find(|r| r.id.0 == id)
            .unwrap_or_else(|| panic!("missing TCP result {id}"));
        assert_eq!(
            r.status,
            CheckStatus::Ok,
            "{id} should succeed despite hung DNS, got {:?}",
            r
        );
    }
}

struct SplitTunnelPlatform;

impl Platform for SplitTunnelPlatform {
    fn inventory(&self, _cx: &OpCtx) -> Result<Inventory, OsError> {
        Ok(eth_and_vpn_inventory())
    }
    fn best_route(
        &self,
        dst: IpAddr,
        _iface: Option<Luid>,
        _cx: &OpCtx,
    ) -> Result<Route, OsError> {
        if dst == IpAddr::V4(Ipv4Addr::new(10, 50, 0, 10)) {
            Ok(Route {
                iface: Luid(10),
                destination: SensitiveIp(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 0))),
                prefix_len: 16,
                next_hop: None,
                metric: 10,
                via_tunnel: true,
                gw_in_prefix: None,
            })
        } else {
            Ok(Route {
                iface: Luid(1),
                destination: SensitiveIp(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))),
                prefix_len: 0,
                next_hop: Some(SensitiveIp(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))),
                metric: 25,
                via_tunnel: false,
                gw_in_prefix: Some(true),
            })
        }
    }
    fn proxy_config(&self, _cx: &OpCtx) -> Result<ProxyConfig, OsError> {
        Ok(ProxyConfig::default())
    }
    fn proxy_for_url(&self, _url: &UrlValue, _cx: &OpCtx) -> Result<ProxyChoice, OsError> {
        Ok(ProxyChoice::default())
    }
    fn icmp_echo(&self, req: IcmpRequest, _cx: &OpCtx) -> Result<IcmpReply, OsError> {
        Ok(IcmpReply {
            replied: true,
            too_big: false,
            rtt_ms: Some(1),
            responder: Some(req.target),
            path_iface: req.source_iface,
        })
    }
    fn tcp_connect(&self, req: TcpRequest, _cx: &OpCtx) -> Result<TcpOutcome, OsError> {
        let iface = if req.target.0 == IpAddr::V4(Ipv4Addr::new(10, 50, 0, 10)) {
            Luid(10)
        } else {
            Luid(1)
        };
        Ok(TcpOutcome {
            outcome: TcpResultKind::Ok,
            rtt_ms: Some(5),
            path_iface: Some(iface),
            local_ip: None,
        })
    }
    fn dns_query(&self, req: DnsRequest, _cx: &OpCtx) -> Result<DnsOutcome, OsError> {
        let addrs = if req.name.0 == "vpn.corp.local" && req.record_type == DnsRecordType::A {
            vec![SensitiveIp(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 10)))]
        } else if req.record_type == DnsRecordType::A {
            vec![SensitiveIp(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))]
        } else {
            vec![]
        };
        Ok(DnsOutcome {
            outcome: DnsOutcomeKind::Resolved,
            rcode: Some(0),
            addrs,
            path_iface: Some(Luid(1)),
        })
    }
    fn http_get(&self, req: HttpRequest, _cx: &OpCtx) -> Result<HttpOutcome, OsError> {
        let iface = if req.url.0.contains("vpn.corp.local") {
            Luid(10)
        } else {
            Luid(1)
        };
        Ok(HttpOutcome {
            status_code: Some(200),
            body: Some("Microsoft Connect Test".into()),
            redirect: false,
            location_header: None,
            date_skew_s: Some(0),
            tls_error: TlsErrorKind::None,
            proxy_connect: ProxyConnectKind::None,
            path_iface: Some(iface),
            local_ip: None,
            remote_ip: None,
        })
    }
    fn system_info(&self, what: SystemQuery, cx: &OpCtx) -> Result<SystemData, OsError> {
        M6MockPlatform {
            mtu_ceiling_total: 1500,
        }
        .system_info(what, cx)
    }
}

#[test]
fn domain_target_queries_separate_target_route_even_when_control_route_ran() {
    let mut cfg = DiagConfig::default_for(Scenario::Resource);
    cfg.target = Some(TargetSpec::parse("https://vpn.corp.local/").unwrap());

    let out = run_diagnostics(
        Arc::new(SplitTunnelPlatform),
        &cfg,
        CancellationToken::new(),
        RunnerOptions::default(),
        |_| {},
    );
    let c04_primary = out
        .results
        .iter()
        .find(|r| r.id.0 == "c04_primary")
        .expect("c04_primary must run for 1.1.1.1");
    assert_eq!(c04_primary.path.iface, Some(Luid(1)));

    let c04_target = out
        .results
        .iter()
        .find(|r| r.id.0 == "c04_target")
        .expect("c04_target must run separately for resolved 10.50.0.10");
    assert_eq!(
        c04_target.path.remote,
        Some(SensitiveIp(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 10))))
    );
    assert_eq!(c04_target.path.iface, Some(Luid(10)));
    assert!(matches!(
        c04_target.observation,
        Observation::Route {
            found: true,
            via_tunnel: true,
            ..
        }
    ));
}

struct Ipv6OnlyPlatform;

impl Platform for Ipv6OnlyPlatform {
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
        Ok(Route {
            iface: Luid(1),
            destination: SensitiveIp(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            prefix_len: 0,
            next_hop: None,
            metric: 25,
            via_tunnel: false,
            gw_in_prefix: None,
        })
    }
    fn proxy_config(&self, _cx: &OpCtx) -> Result<ProxyConfig, OsError> {
        Ok(ProxyConfig::default())
    }
    fn proxy_for_url(&self, _url: &UrlValue, _cx: &OpCtx) -> Result<ProxyChoice, OsError> {
        Ok(ProxyChoice::default())
    }
    fn icmp_echo(&self, req: IcmpRequest, _cx: &OpCtx) -> Result<IcmpReply, OsError> {
        Ok(IcmpReply {
            replied: true,
            too_big: false,
            rtt_ms: Some(1),
            responder: Some(req.target),
            path_iface: req.source_iface,
        })
    }
    fn tcp_connect(&self, req: TcpRequest, _cx: &OpCtx) -> Result<TcpOutcome, OsError> {
        let first_v6: IpAddr = "2001:db8::10".parse().unwrap();
        let outcome = if req.target.0 == first_v6 {
            TcpResultKind::Timeout
        } else {
            TcpResultKind::Ok
        };
        Ok(TcpOutcome {
            outcome,
            rtt_ms: Some(5),
            path_iface: Some(Luid(1)),
            local_ip: None,
        })
    }
    fn dns_query(&self, req: DnsRequest, _cx: &OpCtx) -> Result<DnsOutcome, OsError> {
        if req.name.0 == "v6only.example" {
            return match req.record_type {
                DnsRecordType::A => Ok(DnsOutcome {
                    outcome: DnsOutcomeKind::Failed,
                    rcode: Some(2),
                    addrs: vec![],
                    path_iface: Some(Luid(1)),
                }),
                DnsRecordType::Aaaa => Ok(DnsOutcome {
                    outcome: DnsOutcomeKind::Resolved,
                    rcode: Some(0),
                    addrs: vec![
                        SensitiveIp("2001:db8::10".parse().unwrap()),
                        SensitiveIp("2001:db8::20".parse().unwrap()),
                    ],
                    path_iface: Some(Luid(1)),
                }),
            };
        }
        Ok(DnsOutcome {
            outcome: DnsOutcomeKind::Resolved,
            rcode: Some(0),
            addrs: if req.record_type == DnsRecordType::A {
                vec![SensitiveIp(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))]
            } else {
                vec![]
            },
            path_iface: Some(Luid(1)),
        })
    }
    fn http_get(&self, req: HttpRequest, _cx: &OpCtx) -> Result<HttpOutcome, OsError> {
        let remote_ip = if req.url.0.contains("v6only.example") {
            Some(SensitiveIp("2001:db8::20".parse().unwrap()))
        } else {
            Some(SensitiveIp(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))))
        };
        Ok(HttpOutcome {
            status_code: Some(200),
            body: Some("Microsoft Connect Test".into()),
            redirect: false,
            location_header: None,
            date_skew_s: Some(0),
            tls_error: TlsErrorKind::None,
            proxy_connect: ProxyConnectKind::None,
            path_iface: Some(Luid(1)),
            local_ip: None,
            remote_ip,
        })
    }
    fn system_info(&self, what: SystemQuery, cx: &OpCtx) -> Result<SystemData, OsError> {
        M6MockPlatform {
            mtu_ceiling_total: 1500,
        }
        .system_info(what, cx)
    }
}

#[test]
fn ipv6_only_aaaa_domain_resolves_probes_v6_and_records_actual_http_family() {
    let mut cfg = DiagConfig::default_for(Scenario::Resource);
    cfg.target = Some(TargetSpec::parse("https://v6only.example/").unwrap());

    let out = run_diagnostics(
        Arc::new(Ipv6OnlyPlatform),
        &cfg,
        CancellationToken::new(),
        RunnerOptions::default(),
        |_| {},
    );

    let dns = out
        .results
        .iter()
        .find(|r| r.id.0 == "c08_target")
        .expect("c08_target missing");
    assert_eq!(dns.scope.family, Some(Family::V6));
    assert!(matches!(
        &dns.observation,
        Observation::DnsSystem {
            outcome: DnsOutcomeKind::Resolved,
            addrs,
            ..
        } if addrs == &vec![
            SensitiveIp("2001:db8::10".parse().unwrap()),
            SensitiveIp("2001:db8::20".parse().unwrap()),
        ]
    ));

    let tcp_ok = out.results.iter().any(|r| {
        matches!(
            &r.observation,
            Observation::Tcp {
                target,
                is_user_target: true,
                outcome: TcpResultKind::Ok,
                ..
            } if target.0 == "2001:db8::20".parse::<IpAddr>().unwrap()
        )
    });
    assert!(tcp_ok, "expected target TCP Ok on second IPv6 address");

    let http = out
        .results
        .iter()
        .find(|r| r.id.0 == "c11_target")
        .expect("c11_target missing");
    assert_eq!(http.scope.family, Some(Family::V6));
}

struct PerUrlProxyPlatform {
    proxy_cfg: ProxyConfig,
    pac_map: Vec<(String, ProxyChoice)>,
    seen_http: Mutex<Vec<(String, Option<String>)>>,
}

impl Platform for PerUrlProxyPlatform {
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
        Ok(Route {
            iface: Luid(1),
            destination: SensitiveIp(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))),
            prefix_len: 0,
            next_hop: Some(SensitiveIp(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))),
            metric: 25,
            via_tunnel: false,
            gw_in_prefix: Some(true),
        })
    }
    fn proxy_config(&self, _cx: &OpCtx) -> Result<ProxyConfig, OsError> {
        Ok(self.proxy_cfg.clone())
    }
    fn proxy_for_url(&self, url: &UrlValue, _cx: &OpCtx) -> Result<ProxyChoice, OsError> {
        for (needle, choice) in &self.pac_map {
            if url.0.contains(needle) {
                return Ok(choice.clone());
            }
        }
        Ok(ProxyChoice::default())
    }
    fn icmp_echo(&self, req: IcmpRequest, _cx: &OpCtx) -> Result<IcmpReply, OsError> {
        Ok(IcmpReply {
            replied: true,
            too_big: false,
            rtt_ms: Some(1),
            responder: Some(req.target),
            path_iface: req.source_iface,
        })
    }
    fn tcp_connect(&self, _req: TcpRequest, _cx: &OpCtx) -> Result<TcpOutcome, OsError> {
        Ok(TcpOutcome {
            outcome: TcpResultKind::Ok,
            rtt_ms: Some(5),
            path_iface: Some(Luid(1)),
            local_ip: None,
        })
    }
    fn dns_query(&self, req: DnsRequest, _cx: &OpCtx) -> Result<DnsOutcome, OsError> {
        Ok(DnsOutcome {
            outcome: DnsOutcomeKind::Resolved,
            rcode: Some(0),
            addrs: if req.record_type == DnsRecordType::A {
                vec![SensitiveIp(IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40)))]
            } else {
                vec![]
            },
            path_iface: Some(Luid(1)),
        })
    }
    fn http_get(&self, req: HttpRequest, _cx: &OpCtx) -> Result<HttpOutcome, OsError> {
        self.seen_http
            .lock()
            .unwrap()
            .push((req.url.0.clone(), req.via_proxy.as_ref().map(|u| u.0.clone())));
        Ok(HttpOutcome {
            status_code: Some(200),
            body: Some("Microsoft Connect Test".into()),
            redirect: false,
            location_header: None,
            date_skew_s: Some(0),
            tls_error: TlsErrorKind::None,
            proxy_connect: if req.via_proxy.is_some() {
                ProxyConnectKind::Ok
            } else {
                ProxyConnectKind::None
            },
            path_iface: Some(Luid(1)),
            local_ip: None,
            remote_ip: Some(SensitiveIp(IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40)))),
        })
    }
    fn system_info(&self, what: SystemQuery, cx: &OpCtx) -> Result<SystemData, OsError> {
        M6MockPlatform {
            mtu_ceiling_total: 1500,
        }
        .system_info(what, cx)
    }
}

#[test]
fn per_url_pac_and_proxy_bypass_select_different_proxies_per_url() {
    // Part A: static proxy with proxy_bypass
    let bypass_plat = Arc::new(PerUrlProxyPlatform {
        proxy_cfg: ProxyConfig {
            proxy: Some(HostName("proxy.corp.local".into())),
            proxy_port: Some(8080),
            proxy_bypass: vec!["*.corp.local".into()],
            ..Default::default()
        },
        pac_map: vec![],
        seen_http: Mutex::new(vec![]),
    });
    let mut cfg_bypass = DiagConfig::default_for(Scenario::Resource);
    cfg_bypass.target = Some(TargetSpec::parse("https://app.corp.local/").unwrap());
    let out_bypass = run_diagnostics(
        Arc::clone(&bypass_plat),
        &cfg_bypass,
        CancellationToken::new(),
        RunnerOptions::default(),
        |_| {},
    );
    let ctrl_http = out_bypass
        .results
        .iter()
        .find(|r| r.id.0 == "c11_ctrl_http")
        .expect("c11_ctrl_http missing");
    assert!(matches!(ctrl_http.scope.via, Via::Proxy(_)));
    let tgt_http = out_bypass
        .results
        .iter()
        .find(|r| r.id.0 == "c11_target")
        .expect("c11_target missing");
    assert_eq!(tgt_http.scope.via, Via::Direct);

    // Part B: PAC returns proxy for control URL and DIRECT for target URL
    let pac_plat = Arc::new(PerUrlProxyPlatform {
        proxy_cfg: ProxyConfig {
            pac_url: Some(UrlValue("http://wpad.example/wpad.dat".into())),
            ..Default::default()
        },
        pac_map: vec![
            (
                "www.msftconnecttest.com".into(),
                ProxyChoice {
                    applies: true,
                    proxy_url: Some(UrlValue("http://pac-proxy.example:3128".into())),
                    proxy_host: Some(HostName("pac-proxy.example".into())),
                    proxy_port: Some(3128),
                    pac_error: false,
                },
            ),
            (
                "direct.example.org".into(),
                ProxyChoice {
                    applies: false,
                    proxy_url: None,
                    proxy_host: None,
                    proxy_port: None,
                    pac_error: false,
                },
            ),
        ],
        seen_http: Mutex::new(vec![]),
    });
    let mut cfg_pac = DiagConfig::default_for(Scenario::Resource);
    cfg_pac.target = Some(TargetSpec::parse("https://direct.example.org/").unwrap());
    let _out_pac = run_diagnostics(
        Arc::clone(&pac_plat),
        &cfg_pac,
        CancellationToken::new(),
        RunnerOptions::default(),
        |_| {},
    );
    let seen = pac_plat.seen_http.lock().unwrap();
    let ctrl_via = seen
        .iter()
        .find(|(u, _)| u.contains("www.msftconnecttest.com"))
        .map(|(_, p)| p.as_deref());
    let tgt_via = seen
        .iter()
        .find(|(u, _)| u.contains("direct.example.org"))
        .map(|(_, p)| p.as_deref());
    assert_eq!(ctrl_via, Some(Some("http://pac-proxy.example:3128")));
    assert_eq!(tgt_via, Some(None));
}

#[test]
fn c18_path_mtu_binary_search_produces_identical_result_on_record_and_replay() {
    let cfg = DiagConfig::default_for(Scenario::Internet);
    let recorder = RecordingPlatform::new(
        M6MockPlatform {
            mtu_ceiling_total: 1400,
        },
        cfg,
    );
    let cx = OpCtx::with_timeout(Duration::from_secs(5), CancellationToken::new());
    let target = SensitiveIp(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));

    let live = check_c18_path_mtu("c18".into(), target, Some(Luid(1)), 1500, &recorder, &cx);
    let replay = ReplayPlatform::from_recording(recorder.export()).unwrap();
    let replayed = check_c18_path_mtu("c18".into(), target, Some(Luid(1)), 1500, &replay, &cx);

    assert!(replay.missing_keys().is_empty());
    assert_eq!(
        live.observation,
        Observation::PathMtu {
            iface_mtu: 1500,
            small_ok: Some(true),
            full_ok: Some(false),
            max_ok: Some(1400),
            too_big: Some(true),
            large_fails: Some(true),
        }
    );
    assert_eq!(replayed.observation, live.observation);
}
