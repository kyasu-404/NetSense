use std::net::IpAddr;
use std::time::Duration;

use ns_model::{
    AdapterKind, DadState, DiagConfig, DnsOutcomeKind, HostName, IfIndex, Luid, OsError,
    OsErrorKind, ProxyConnectKind, Scenario, SensitiveIp, TcpResultKind, TlsErrorKind, UrlValue,
};
use ns_platform::{
    AdapterRecord, AddressEntry, CancellationToken, DnsOutcome, DnsRecordType, DnsRequest,
    EgressPolicy, HttpOutcome, HttpRequest, IcmpReply, IcmpRequest, Inventory, OpCtx, Platform,
    ProxyChoice, ProxyConfig, RECORD_SCHEMA_VERSION, RecordedEntry, RecordedValue, RecordingFile,
    ReplayError, ReplayPlatform, RequestKey, Route, SystemData, SystemQuery, TcpOutcome,
    TcpRequest, proxy_bypass_matches, proxy_host,
};

struct PanicIfCalledPlatform;

impl Platform for PanicIfCalledPlatform {
    fn inventory(&self, _cx: &OpCtx) -> Result<Inventory, OsError> {
        Ok(Inventory {
            adapters: vec![AdapterRecord {
                luid: Luid(1),
                if_index: IfIndex(1),
                friendly_name: "Ethernet".into(),
                description: "Test Adapter".into(),
                if_type: 6,
                kind: AdapterKind::Physical,
                is_tunnel: false,
                is_ndis_filter: false,
                admin_up: true,
                oper_up: true,
                media_up: true,
                dhcp_on: true,
                dhcp_server: None,
                lease_valid: Some(true),
                ipv4_metric: Some(25),
                ipv6_metric: None,
                mac: None,
                mtu: 1500,
                link_speed_bps: Some(1_000_000_000),
                errors_in: 0,
                errors_out: 0,
                addresses: vec![AddressEntry {
                    addr: SensitiveIp("192.168.1.10".parse().unwrap()),
                    prefix_len: 24,
                    dad_state: DadState::Preferred,
                }],
                gateways: vec![SensitiveIp("192.168.1.1".parse().unwrap())],
                dns_servers: vec![SensitiveIp("192.168.1.1".parse().unwrap())],
                dns_suffix: Some(HostName("corp.local".into())),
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
        panic!("should not be called")
    }
    fn proxy_config(&self, _cx: &OpCtx) -> Result<ProxyConfig, OsError> {
        Ok(ProxyConfig::default())
    }
    fn proxy_for_url(&self, _url: &UrlValue, _cx: &OpCtx) -> Result<ProxyChoice, OsError> {
        panic!("PAC must be blocked in no_external mode")
    }
    fn icmp_echo(&self, _req: IcmpRequest, _cx: &OpCtx) -> Result<IcmpReply, OsError> {
        Ok(IcmpReply {
            replied: true,
            too_big: false,
            rtt_ms: Some(1),
            responder: None,
            path_iface: Some(Luid(1)),
        })
    }
    fn tcp_connect(&self, _req: TcpRequest, _cx: &OpCtx) -> Result<TcpOutcome, OsError> {
        Ok(TcpOutcome {
            outcome: TcpResultKind::Ok,
            rtt_ms: Some(1),
            path_iface: Some(Luid(1)),
            local_ip: None,
        })
    }
    fn dns_query(&self, _req: DnsRequest, _cx: &OpCtx) -> Result<DnsOutcome, OsError> {
        Ok(DnsOutcome {
            outcome: DnsOutcomeKind::Resolved,
            rcode: Some(0),
            addrs: vec![],
            path_iface: Some(Luid(1)),
        })
    }
    fn http_get(&self, _req: HttpRequest, _cx: &OpCtx) -> Result<HttpOutcome, OsError> {
        panic!("external HTTP must be blocked in no_external mode")
    }
    fn system_info(&self, _what: SystemQuery, _cx: &OpCtx) -> Result<SystemData, OsError> {
        panic!("unused")
    }
}

#[test]
fn egress_policy_blocks_external_and_pac_in_no_external_mode() {
    let policy = EgressPolicy::new(
        PanicIfCalledPlatform,
        true,
        vec!["app.example.org".into()],
        vec!["203.0.113.5".parse().unwrap()],
    );
    let cx = OpCtx::with_timeout(Duration::from_secs(1), CancellationToken::new());
    let _ = policy.inventory(&cx).unwrap();

    // Локальный шлюз разрешён
    assert!(
        policy
            .icmp_echo(
                IcmpRequest {
                    target: SensitiveIp("192.168.1.1".parse().unwrap()),
                    source_iface: Some(Luid(1)),
                    source_ip: None,
                    payload_size: 32,
                    dont_fragment: false,
                    ttl: None,
                    timeout_ms: 500,
                    attempt: 0,
                },
                &cx,
            )
            .is_ok()
    );

    // Внешний контрольный IP заблокирован
    let ext = policy.tcp_connect(
        TcpRequest {
            target: SensitiveIp("1.1.1.1".parse().unwrap()),
            port: 443,
            source_iface: None,
            timeout_ms: 500,
            attempt: 0,
        },
        &cx,
    );
    assert_eq!(ext.unwrap_err().kind, OsErrorKind::PolicyBlocked);

    // Цель пользователя разрешена даже на публичном IP
    assert!(
        policy
            .tcp_connect(
                TcpRequest {
                    target: SensitiveIp("203.0.113.5".parse().unwrap()),
                    port: 443,
                    source_iface: None,
                    timeout_ms: 500,
                    attempt: 0,
                },
                &cx,
            )
            .is_ok()
    );

    // PAC заблокирован
    let pac = policy.proxy_for_url(&UrlValue("https://example.com/".into()), &cx);
    assert_eq!(pac.unwrap_err().kind, OsErrorKind::PolicyBlocked);

    // Внешний HTTP заблокирован
    let http = policy.http_get(
        HttpRequest {
            url: UrlValue("http://www.msftconnecttest.com/connecttest.txt".into()),
            via_proxy: None,
            timeout_ms: 500,
            attempt: 0,
        },
        &cx,
    );
    assert_eq!(http.unwrap_err().kind, OsErrorKind::PolicyBlocked);

    // DNS: локальный суффикс к локальному серверу разрешён
    assert!(
        policy
            .dns_query(
                DnsRequest {
                    name: HostName("dc01.corp.local".into()),
                    record_type: DnsRecordType::A,
                    server: Some(SensitiveIp("192.168.1.1".parse().unwrap())),
                    iface_index: None,
                    bypass_cache: true,
                    timeout_ms: 500,
                    attempt: 0,
                },
                &cx,
            )
            .is_ok()
    );

    // DNS: внешнее тестовое имя заблокировано
    let dns_ext = policy.dns_query(
        DnsRequest {
            name: HostName("example.com".into()),
            record_type: DnsRecordType::A,
            server: Some(SensitiveIp("192.168.1.1".parse().unwrap())),
            iface_index: None,
            bypass_cache: true,
            timeout_ms: 500,
            attempt: 0,
        },
        &cx,
    );
    assert_eq!(dns_ext.unwrap_err().kind, OsErrorKind::PolicyBlocked);

    // DNS: имя цели пользователя разрешено даже через публичный DNS
    assert!(
        policy
            .dns_query(
                DnsRequest {
                    name: HostName("app.example.org".into()),
                    record_type: DnsRecordType::A,
                    server: Some(SensitiveIp("8.8.8.8".parse().unwrap())),
                    iface_index: None,
                    bypass_cache: true,
                    timeout_ms: 500,
                    attempt: 0,
                },
                &cx,
            )
            .is_ok()
    );

    // Запрет комбинации pDnsServerList + InterfaceIndex (решение M0)
    let dns_bad = policy.dns_query(
        DnsRequest {
            name: HostName("app.example.org".into()),
            record_type: DnsRecordType::A,
            server: Some(SensitiveIp("8.8.8.8".parse().unwrap())),
            iface_index: Some(1),
            bypass_cache: true,
            timeout_ms: 500,
            attempt: 0,
        },
        &cx,
    );
    assert_eq!(dns_bad.unwrap_err().kind, OsErrorKind::InvalidParam);
    assert_eq!(policy.blocked_calls().len(), 4);
}

#[test]
fn replay_rejects_unknown_schema_and_reports_missing_keys() {
    let bad = RecordingFile {
        schema_version: RECORD_SCHEMA_VERSION + 1,
        config: DiagConfig::default_for(Scenario::Internet),
        cancelled_at_start: false,
        cancelled: false,
        entries: vec![],
    };
    let json = bad.to_json_pretty().unwrap();
    assert!(matches!(
        ReplayPlatform::from_json(&json),
        Err(ReplayError::UnsupportedSchema(2))
    ));

    let empty = RecordingFile {
        schema_version: RECORD_SCHEMA_VERSION,
        config: DiagConfig::default_for(Scenario::Internet),
        cancelled_at_start: false,
        cancelled: false,
        entries: vec![],
    };
    let replay = ReplayPlatform::from_recording(empty).unwrap();
    let cx = OpCtx::with_timeout(Duration::from_secs(1), CancellationToken::new());
    let res = replay.inventory(&cx);
    assert_eq!(res.unwrap_err().kind, OsErrorKind::MissingInReplay);
    assert_eq!(replay.missing_keys().len(), 1);
}

struct AllowHttpPlatform;

impl Platform for AllowHttpPlatform {
    fn inventory(&self, cx: &OpCtx) -> Result<Inventory, OsError> {
        PanicIfCalledPlatform.inventory(cx)
    }
    fn best_route(
        &self,
        _dst: IpAddr,
        _iface: Option<Luid>,
        _cx: &OpCtx,
    ) -> Result<Route, OsError> {
        panic!("should not be called")
    }
    fn proxy_config(&self, _cx: &OpCtx) -> Result<ProxyConfig, OsError> {
        Ok(ProxyConfig::default())
    }
    fn proxy_for_url(&self, _url: &UrlValue, _cx: &OpCtx) -> Result<ProxyChoice, OsError> {
        panic!("PAC should not be called")
    }
    fn icmp_echo(&self, _req: IcmpRequest, _cx: &OpCtx) -> Result<IcmpReply, OsError> {
        panic!("unused")
    }
    fn tcp_connect(&self, _req: TcpRequest, _cx: &OpCtx) -> Result<TcpOutcome, OsError> {
        panic!("unused")
    }
    fn dns_query(&self, _req: DnsRequest, _cx: &OpCtx) -> Result<DnsOutcome, OsError> {
        panic!("unused")
    }
    fn http_get(&self, _req: HttpRequest, _cx: &OpCtx) -> Result<HttpOutcome, OsError> {
        Ok(HttpOutcome {
            status_code: Some(200),
            body: Some("ok".into()),
            redirect: false,
            location_header: None,
            date_skew_s: None,
            tls_error: TlsErrorKind::None,
            proxy_connect: ProxyConnectKind::Ok,
            path_iface: Some(Luid(1)),
            local_ip: None,
            remote_ip: None,
        })
    }
    fn system_info(&self, _what: SystemQuery, _cx: &OpCtx) -> Result<SystemData, OsError> {
        panic!("unused")
    }
}

#[test]
fn egress_policy_blocks_http_via_external_proxy_in_no_external_mode() {
    let cx = OpCtx::with_timeout(Duration::from_secs(1), CancellationToken::new());

    let blocking = EgressPolicy::new(
        PanicIfCalledPlatform,
        true,
        vec!["app.example.org".into()],
        vec![],
    );
    let _ = blocking.inventory(&cx).unwrap();
    let blocked = blocking.http_get(
        HttpRequest {
            url: UrlValue("https://app.example.org/".into()),
            via_proxy: Some(UrlValue("http://203.0.113.99:8080".into())),
            timeout_ms: 500,
            attempt: 0,
        },
        &cx,
    );
    assert_eq!(blocked.unwrap_err().kind, OsErrorKind::PolicyBlocked);
    assert_eq!(blocking.blocked_calls().len(), 1);

    assert_eq!(proxy_host("socks5://203.0.113.99:1080"), None);
    let blocked_socks = blocking.http_get(
        HttpRequest {
            url: UrlValue("https://app.example.org/".into()),
            via_proxy: Some(UrlValue("socks5://203.0.113.99:1080".into())),
            timeout_ms: 500,
            attempt: 0,
        },
        &cx,
    );
    assert_eq!(blocked_socks.unwrap_err().kind, OsErrorKind::PolicyBlocked);
    assert_eq!(blocking.blocked_calls().len(), 2);

    let allowing = EgressPolicy::new(
        AllowHttpPlatform,
        true,
        vec!["app.example.org".into()],
        vec![],
    );
    let _ = allowing.inventory(&cx).unwrap();
    assert!(
        allowing
            .http_get(
                HttpRequest {
                    url: UrlValue("https://app.example.org/".into()),
                    via_proxy: Some(UrlValue("http://192.168.1.5:8080".into())),
                    timeout_ms: 500,
                    attempt: 0,
                },
                &cx,
            )
            .is_ok()
    );
    assert!(
        allowing
            .http_get(
                HttpRequest {
                    url: UrlValue("https://app.example.org/".into()),
                    via_proxy: Some(UrlValue("http://proxy.corp.local:8080".into())),
                    timeout_ms: 500,
                    attempt: 0,
                },
                &cx,
            )
            .is_ok()
    );
    assert!(
        allowing
            .http_get(
                HttpRequest {
                    url: UrlValue("https://app.corp.local/".into()),
                    via_proxy: None,
                    timeout_ms: 500,
                    attempt: 0,
                },
                &cx,
            )
            .is_ok()
    );
    assert!(allowing.blocked_calls().is_empty());
}

#[test]
fn proxy_bypass_matches_local_wildcards_and_ports() {
    let local = vec!["<local>".to_owned()];
    assert!(proxy_bypass_matches("intranet", &local));
    assert!(proxy_bypass_matches("http://intranet/", &local));
    assert!(proxy_bypass_matches("localhost", &local));
    assert!(proxy_bypass_matches("http://localhost:8080/api", &local));
    assert!(proxy_bypass_matches("127.0.0.1", &local));
    assert!(proxy_bypass_matches("http://127.0.0.1:9000/", &local));
    assert!(proxy_bypass_matches("[::1]", &local));
    assert!(proxy_bypass_matches("http://[::1]:8080/", &local));
    assert!(!proxy_bypass_matches(
        "https://[2001:4860:4860::8888]/",
        &local
    ));
    assert!(!proxy_bypass_matches("app.example.org", &local));
    assert!(!proxy_bypass_matches("https://app.example.org/", &local));

    let wild = vec!["*.corp.local".to_owned()];
    assert!(proxy_bypass_matches("dc.corp.local", &wild));
    assert!(proxy_bypass_matches("HTTP://DC.CORP.LOCAL/", &wild));
    assert!(proxy_bypass_matches("corp.local", &wild));
    assert!(!proxy_bypass_matches("evilcorp.local", &wild));

    let subnet = vec!["10.*".to_owned()];
    assert!(proxy_bypass_matches("http://10.20.30.40:8080/x", &subnet));
    assert!(!proxy_bypass_matches("192.168.1.1", &subnet));

    let exact_port = vec!["exact.host:8443".to_owned()];
    assert!(proxy_bypass_matches(
        "https://exact.host:8443/x",
        &exact_port
    ));
    assert!(!proxy_bypass_matches("https://exact.host/x", &exact_port));
    assert!(!proxy_bypass_matches(
        "http://exact.host:8080/x",
        &exact_port
    ));

    let scheme_pat = vec!["https://*.corp.local".to_owned()];
    assert!(proxy_bypass_matches("https://svc.corp.local/", &scheme_pat));
    assert!(!proxy_bypass_matches("http://svc.corp.local/", &scheme_pat));
}

#[test]
fn replay_reproduces_mid_run_cancelled_recording() {
    let cx = OpCtx::with_timeout(Duration::from_secs(1), CancellationToken::new());
    let inv = PanicIfCalledPlatform.inventory(&cx).unwrap();
    let rec = RecordingFile {
        schema_version: RECORD_SCHEMA_VERSION,
        config: DiagConfig::default_for(Scenario::Internet),
        cancelled_at_start: false,
        cancelled: true,
        entries: vec![
            RecordedEntry {
                key: RequestKey::inventory(),
                duration_ms: 1,
                value: RecordedValue::Inventory(inv),
            },
            RecordedEntry {
                key: RequestKey::proxy_config(),
                duration_ms: 1,
                value: RecordedValue::ProxyConfig(ProxyConfig::default()),
            },
        ],
    };
    let replay = ReplayPlatform::from_recording(rec).unwrap();
    assert!(replay.replay_cancelled());
    assert!(replay.inventory(&cx).is_ok());
    assert!(replay.proxy_config(&cx).is_ok());
    assert_eq!(
        replay
            .best_route("1.1.1.1".parse().unwrap(), None, &cx)
            .unwrap_err()
            .kind,
        OsErrorKind::Cancelled
    );
    assert_eq!(
        replay
            .dns_query(
                DnsRequest {
                    name: HostName("example.com".into()),
                    record_type: DnsRecordType::A,
                    server: None,
                    iface_index: None,
                    bypass_cache: true,
                    timeout_ms: 500,
                    attempt: 0,
                },
                &cx,
            )
            .unwrap_err()
            .kind,
        OsErrorKind::Cancelled
    );
    assert!(replay.missing_keys().is_empty());
}
