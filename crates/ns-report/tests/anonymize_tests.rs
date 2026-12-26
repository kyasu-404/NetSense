use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::Arc;

use ns_analysis::analyze;
use ns_model::{
    AdapterKind, CheckId, CheckResult, CheckStatus, DadState, DiagConfig, HostName,
    HypothesisState, IfIndex, Luid, MacAddr, Observation, OsError, OsErrorKind, PathInfo, ResultId,
    RunMode, Scenario, Scope, SensitiveIp, Ssid, TargetSpec, Timestamp, UrlValue,
};
use ns_platform::{
    AdapterRecord, AddressEntry, CancellationToken, DeviceStateRecord, Inventory, RecordedEntry,
    RecordedValue, RecordingFile, ReplayPlatform, RequestKey, SystemData, SystemQuery,
};
use ns_report::{Anonymizer, OsMeta, ReportDocument, render_html, render_json, render_txt};
use ns_runner::{RunnerOptions, run_diagnostics};

fn ipv4(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn ipv6(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

#[test]
fn preserves_ip_ranges_common_prefixes_and_default_targets() {
    let mut anon = Anonymizer::new();

    // 10/8 и общий префикс /24
    let a1 = anon.anonymize_ip(IpAddr::V4(ipv4("10.20.30.1")));
    let a2 = anon.anonymize_ip(IpAddr::V4(ipv4("10.20.30.2")));
    let a3 = anon.anonymize_ip(IpAddr::V4(ipv4("10.20.31.1")));
    let (IpAddr::V4(v1), IpAddr::V4(v2), IpAddr::V4(v3)) = (a1, a2, a3) else {
        panic!("expected ipv4");
    };
    assert_eq!(v1.octets()[0], 10);
    assert_eq!(v2.octets()[0], 10);
    assert_eq!(&v1.octets()[..3], &v2.octets()[..3]);
    assert_ne!(&v1.octets()[..3], &v3.octets()[..3]);

    // 192.168/16, 172.16/12, 100.64/10
    let IpAddr::V4(r192) = anon.anonymize_ip(IpAddr::V4(ipv4("192.168.5.10"))) else {
        panic!()
    };
    assert_eq!(&r192.octets()[..2], &[192, 168]);
    let IpAddr::V4(r172) = anon.anonymize_ip(IpAddr::V4(ipv4("172.20.1.5"))) else {
        panic!()
    };
    assert_eq!(r172.octets()[0], 172);
    assert!((16..=31).contains(&r172.octets()[1]));
    let IpAddr::V4(r100) = anon.anonymize_ip(IpAddr::V4(ipv4("100.65.2.3"))) else {
        panic!()
    };
    assert_eq!(r100.octets()[0], 100);
    assert!((64..=127).contains(&r100.octets()[1]));

    // Публичные IPv4: сохраняют общий префикс /24 и остаются публичными
    let IpAddr::V4(p1) = anon.anonymize_ip(IpAddr::V4(ipv4("203.0.113.10"))) else {
        panic!()
    };
    let IpAddr::V4(p2) = anon.anonymize_ip(IpAddr::V4(ipv4("203.0.113.20"))) else {
        panic!()
    };
    assert_eq!(&p1.octets()[..3], &p2.octets()[..3]);
    assert!(!p1.is_private() && !p1.is_loopback() && !p1.is_link_local());

    // IPv6 ULA и глобальные
    let IpAddr::V6(u1) = anon.anonymize_ip(IpAddr::V6(ipv6("fc00::1"))) else {
        panic!()
    };
    assert!(u1.is_unique_local());
    let IpAddr::V6(g1) = anon.anonymize_ip(IpAddr::V6(ipv6("2001:db8::1"))) else {
        panic!()
    };
    let IpAddr::V6(g2) = anon.anonymize_ip(IpAddr::V6(ipv6("2001:db8::2"))) else {
        panic!()
    };
    assert_eq!(u128::from(g1) >> 64, u128::from(g2) >> 64);

    // Loopback, APIPA, link-local и тестовые цели по умолчанию не меняются
    for kept in [
        "127.0.0.1",
        "169.254.1.2",
        "1.1.1.1",
        "8.8.8.8",
        "77.88.88.8",
        "::1",
        "fe80::1",
        "2606:4700:4700::1111",
    ] {
        let ip: IpAddr = kept.parse().unwrap();
        assert_eq!(anon.anonymize_ip(ip), ip, "must preserve {kept}");
    }
}

#[test]
fn canaries_never_leak_into_anonymized_report_or_recording() {
    let adapter = AdapterRecord {
        luid: Luid(1),
        if_index: IfIndex(1),
        friendly_name: "CANARY_IFACE_NAME".into(),
        description: "CANARY_IFACE_DESC".into(),
        if_type: 6,
        kind: AdapterKind::Physical,
        is_tunnel: false,
        is_ndis_filter: false,
        admin_up: true,
        oper_up: true,
        media_up: true,
        dhcp_on: true,
        dhcp_server: Some(SensitiveIp("10.55.66.1".parse().unwrap())),
        lease_valid: Some(true),
        ipv4_metric: Some(25),
        ipv6_metric: None,
        mac: Some(MacAddr("AA:BB:CC:DD:EE:FF".into())),
        mtu: 1500,
        link_speed_bps: Some(1_000_000_000),
        errors_in: 0,
        errors_out: 0,
        addresses: vec![AddressEntry {
            addr: SensitiveIp("10.55.66.77".parse().unwrap()),
            prefix_len: 24,
            dad_state: DadState::Preferred,
        }],
        gateways: vec![SensitiveIp("10.55.66.1".parse().unwrap())],
        dns_servers: vec![SensitiveIp("10.55.66.53".parse().unwrap())],
        dns_suffix: Some(HostName("CANARY_SUFFIX.corp".into())),
    };

    let mut cfg = DiagConfig::default_for(Scenario::Resource);
    cfg.target = Some(TargetSpec::parse("https://CANARY_TARGET.corp/CANARY_PATH").unwrap());

    let mut doc = ReportDocument::from_diagnosis(
        "0.1.0",
        OsMeta {
            name: "Windows".into(),
            version: "10.0.19045".into(),
            arch: "x86_64".into(),
        },
        Scenario::Resource,
        RunMode::Quick,
        cfg.target.clone(),
        vec![adapter.clone()],
        vec![
            CheckResult {
                id: ResultId("c14".into()),
                check: CheckId::C14,
                scope: Scope::default(),
                path: PathInfo::default(),
                started: Timestamp(0),
                duration_ms: 1,
                timeout_ms: 3000,
                status: CheckStatus::Ok,
                observation: Observation::Wifi {
                    iface: Luid(1),
                    ssid: Some(Ssid("CANARY_SSID".into())),
                    rssi_dbm: Some(-55),
                    channel: Some(36),
                    location_denied: false,
                },
                os_error: Some(OsError::new(
                    "CANARY_API_TEXT",
                    5,
                    OsErrorKind::AccessDenied,
                )),
                depends_on: vec![],
            },
            CheckResult {
                id: ResultId("c11".into()),
                check: CheckId::C11,
                scope: Scope::default(),
                path: PathInfo::default(),
                started: Timestamp(0),
                duration_ms: 1,
                timeout_ms: 8000,
                status: CheckStatus::Failed,
                observation: Observation::Http {
                    url: UrlValue("https://CANARY_HTTP.corp/CANARY_SECRET".into()),
                    is_control_http: false,
                    is_control_https: false,
                    is_user_target: true,
                    via_proxy: false,
                    status_code: Some(302),
                    control_match: None,
                    redirect: true,
                    tls_error: ns_model::TlsErrorKind::None,
                    proxy_connect: ns_model::ProxyConnectKind::None,
                    date_skew_s: None,
                    location_header: Some(UrlValue("https://CANARY_LOCATION.corp/login".into())),
                },
                os_error: None,
                depends_on: vec![],
            },
        ],
        ns_model::DiagnosisReport {
            status: ns_model::OverallStatus::InsufficientData,
            reach: ns_model::ReachLevel::Service,
            adapter_reach: None,
            hypotheses: vec![],
            not_checked: vec![],
            limitations: vec![],
            policy_violations: 0,
        },
    );

    let mut rec = RecordingFile {
        schema_version: ns_platform::RECORD_SCHEMA_VERSION,
        config: cfg,
        cancelled_at_start: false,
        cancelled: false,
        entries: vec![
            RecordedEntry {
                key: RequestKey::inventory(),
                duration_ms: 1,
                value: RecordedValue::Inventory(Inventory {
                    adapters: vec![adapter],
                    routes: vec![],
                    neighbors: vec![],
                }),
            },
            RecordedEntry {
                key: RequestKey::system_info(&SystemQuery::DeviceStates),
                duration_ms: 1,
                value: RecordedValue::SystemData(SystemData::DeviceStates {
                    disabled_count: 0,
                    faulty_count: 0,
                    problem_codes: vec![],
                    devices: vec![DeviceStateRecord {
                        instance_id: "CANARY_DEVICE_ID".into(),
                        friendly_name: "CANARY_DEVICE_NAME".into(),
                        device_desc: "CANARY_DEVICE_DESC".into(),
                        devnode_status: 0,
                        problem_code: 0,
                        disabled: false,
                        faulty: false,
                    }],
                }),
            },
            RecordedEntry {
                key: RequestKey::system_info(&SystemQuery::Wifi { iface: Luid(1) }),
                duration_ms: 1,
                value: RecordedValue::SystemData(SystemData::Wifi {
                    ssid: Some(Ssid("CANARY_SSID_REC".into())),
                    rssi_dbm: Some(-60),
                    channel: Some(1),
                    location_denied: false,
                }),
            },
        ],
    };

    let mut anon = Anonymizer::new();
    anon.anonymize_report(&mut doc);
    anon.anonymize_recording(&mut rec);

    assert!(doc.anonymized);
    assert_eq!(doc.interfaces[0].friendly_name, "Физический-1");
    if let RecordedValue::Inventory(inv) = &rec.entries[0].value {
        assert_eq!(
            inv.adapters[0].friendly_name,
            doc.interfaces[0].friendly_name
        );
    } else {
        panic!("expected inventory entry");
    }
    let report_json = render_json(&doc).unwrap();
    let report_txt = render_txt(&doc, true);
    let report_html = render_html(&doc, true);
    let rec_json = rec.to_json_pretty().unwrap();

    for canary in [
        "CANARY_IFACE_NAME",
        "CANARY_IFACE_DESC",
        "CANARY_SUFFIX",
        "CANARY_TARGET",
        "CANARY_PATH",
        "CANARY_SSID",
        "CANARY_API_TEXT",
        "CANARY_HTTP",
        "CANARY_SECRET",
        "CANARY_LOCATION",
        "CANARY_DEVICE_ID",
        "CANARY_DEVICE_NAME",
        "CANARY_DEVICE_DESC",
        "CANARY_SSID_REC",
        "AA:BB:CC:DD:EE:FF",
        "10.55.66.77",
        "10.55.66.1",
        "10.55.66.53",
    ] {
        assert!(
            !report_json.contains(canary),
            "canary leaked into report JSON: {canary}"
        );
        assert!(
            !report_txt.contains(canary),
            "canary leaked into report TXT: {canary}"
        );
        assert!(
            !report_html.contains(canary),
            "canary leaked into report HTML: {canary}"
        );
        assert!(
            !rec_json.contains(canary),
            "canary leaked into recording JSON: {canary}"
        );
    }
}

#[test]
fn anonymized_recording_replays_to_same_hypotheses() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();

    for id in ["T01", "T08", "T12", "T13", "T18", "T22", "T33", "T36"] {
        let raw =
            std::fs::read_to_string(root.join("fixtures").join(id).join("record.json")).unwrap();
        let orig_file = RecordingFile::from_json(&raw).unwrap();
        let mut anon_file = orig_file.clone();
        Anonymizer::new().anonymize_recording(&mut anon_file);

        let run_one = |file: RecordingFile| {
            let replay = Arc::new(ReplayPlatform::from_recording(file).unwrap());
            let cfg = replay.config().clone();
            let out = run_diagnostics(
                Arc::clone(&replay),
                &cfg,
                CancellationToken::new(),
                RunnerOptions::default(),
                |_| {},
            );
            assert!(
                replay.missing_keys().is_empty(),
                "{id}: missing keys after anonymization: {:?}",
                replay.missing_keys()
            );
            analyze(
                &out.results,
                &cfg,
                out.reach,
                out.adapter_reach,
                out.cancelled,
                out.limitations,
                out.policy_violations,
            )
        };

        let r_orig = run_one(orig_file);
        let r_anon = run_one(anon_file);

        assert_eq!(r_orig.status, r_anon.status, "{id}: status diverged");
        assert_eq!(r_orig.reach, r_anon.reach, "{id}: reach diverged");
        let active_orig: Vec<_> = r_orig
            .hypotheses
            .iter()
            .filter(|h| h.state == HypothesisState::Active)
            .map(|h| (h.id, h.confidence))
            .collect();
        let active_anon: Vec<_> = r_anon
            .hypotheses
            .iter()
            .filter(|h| h.state == HypothesisState::Active)
            .map(|h| (h.id, h.confidence))
            .collect();
        assert_eq!(active_orig, active_anon, "{id}: active hypotheses diverged");
    }
}
