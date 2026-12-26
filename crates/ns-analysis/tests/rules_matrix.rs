use ns_analysis::{DnsServerFact, Facts, evaluate_facts};
use ns_model::{
    Confidence, DiagConfig, HypothesisState, Luid, ProxyConnectKind, ReachLevel, ResultId, RuleId,
    Scenario, SensitiveIp, TargetSpec, TcpResultKind, TlsErrorKind, Tri,
};

fn eval(f: &Facts, cfg: &DiagConfig) -> ns_model::DiagnosisReport {
    evaluate_facts(f, cfg, ReachLevel::None, None, false, vec![], 0)
}

fn find(rep: &ns_model::DiagnosisReport, id: RuleId) -> Option<&ns_model::Hypothesis> {
    rep.hypotheses.iter().find(|h| h.id == id).or_else(|| {
        rep.hypotheses
            .iter()
            .flat_map(|h| h.sub_hypotheses.iter())
            .find(|s| s.id == id)
    })
}

fn assert_active(f: &Facts, cfg: &DiagConfig, id: RuleId, min_conf: Confidence) {
    let rep = eval(f, cfg);
    let h = find(&rep, id).unwrap_or_else(|| panic!("{id:?} not present in {:?}", rep.hypotheses));
    assert_eq!(h.state, HypothesisState::Active, "{id:?} state: {h:?}");
    assert!(
        h.confidence.is_some_and(|c| c >= min_conf),
        "{id:?} conf {:?} < {min_conf:?}",
        h.confidence
    );
}

fn assert_refuted(f: &Facts, cfg: &DiagConfig, id: RuleId) {
    let rep = eval(f, cfg);
    let h = find(&rep, id).unwrap_or_else(|| panic!("{id:?} not present"));
    assert_eq!(
        h.state,
        HypothesisState::Refuted,
        "{id:?} expected Refuted, got {h:?}"
    );
}

fn assert_not_active(f: &Facts, cfg: &DiagConfig, id: RuleId) {
    let rep = eval(f, cfg);
    if let Some(h) = find(&rep, id) {
        assert_ne!(
            h.state,
            HypothesisState::Active,
            "{id:?} should not be Active when data missing: {h:?}"
        );
    }
}

// H01
#[test]
fn h01_three_cases() {
    let cfg = DiagConfig::default_for(Scenario::Internet);
    let f_hit = Facts {
        selected: Tri::True,
        admin_up: Tri::False,
        oper_up: Tri::False,
        ..Default::default()
    };
    assert_active(&f_hit, &cfg, RuleId::H01, Confidence::High);

    let f_ref = Facts {
        selected: Tri::True,
        admin_up: Tri::False,
        oper_up: Tri::True,
        ..Default::default()
    };
    assert_refuted(&f_ref, &cfg, RuleId::H01);

    let f_unk = Facts {
        selected: Tri::Unknown,
        ..Default::default()
    };
    assert_not_active(&f_unk, &cfg, RuleId::H01);
}

// H02
#[test]
fn h02_three_cases() {
    let cfg = DiagConfig::default_for(Scenario::Internet);
    let f_hit = Facts {
        selected: Tri::True,
        admin_up: Tri::True,
        media_up: Tri::False,
        oper_up: Tri::False,
        ..Default::default()
    };
    assert_active(&f_hit, &cfg, RuleId::H02, Confidence::High);

    let f_ref = Facts {
        selected: Tri::True,
        admin_up: Tri::True,
        media_up: Tri::False,
        oper_up: Tri::True,
        ..Default::default()
    };
    assert_refuted(&f_ref, &cfg, RuleId::H02);

    let f_unk = Facts {
        selected: Tri::True,
        admin_up: Tri::Unknown,
        media_up: Tri::False,
        ..Default::default()
    };
    assert_not_active(&f_unk, &cfg, RuleId::H02);
}

// H03
#[test]
fn h03_three_cases() {
    let cfg = DiagConfig::default_for(Scenario::Internet);
    let f_hit = Facts {
        oper_up: Tri::True,
        dhcp_on: Tri::True,
        apipa: Tri::True,
        ip_usable: Tri::False,
        ..Default::default()
    };
    assert_active(&f_hit, &cfg, RuleId::H03, Confidence::High);

    let f_ref = Facts {
        oper_up: Tri::True,
        dhcp_on: Tri::True,
        ip_usable: Tri::True,
        lease_valid: Tri::True,
        ..Default::default()
    };
    assert_refuted(&f_ref, &cfg, RuleId::H03);

    let f_unk = Facts {
        oper_up: Tri::True,
        dhcp_on: Tri::Unknown,
        apipa: Tri::True,
        ..Default::default()
    };
    assert_not_active(&f_unk, &cfg, RuleId::H03);
}

// H04
#[test]
fn h04_three_cases() {
    let cfg = DiagConfig::default_for(Scenario::Internet);
    let f_hit = Facts {
        oper_up: Tri::True,
        ip_duplicate: Tri::True,
        ..Default::default()
    };
    assert_active(&f_hit, &cfg, RuleId::H04, Confidence::High);

    // Проверка ослабления при beyond_gw_ok = True (refute пуст, проверка отсутствия при ip_duplicate = False).
    let f_weak = Facts {
        oper_up: Tri::True,
        ip_duplicate: Tri::True,
        beyond_gw_ok: Tri::True,
        ..Default::default()
    };
    let rep = eval(&f_weak, &cfg);
    assert_eq!(
        find(&rep, RuleId::H04).unwrap().confidence,
        Some(Confidence::Medium)
    );

    let f_unk = Facts {
        oper_up: Tri::Unknown,
        ip_duplicate: Tri::True,
        ..Default::default()
    };
    assert_not_active(&f_unk, &cfg, RuleId::H04);
}

// H05
#[test]
fn h05_three_cases() {
    let cfg = DiagConfig::default_for(Scenario::Internet);
    let f_hit = Facts {
        ip_usable: Tri::True,
        route_found: Tri::True,
        has_gateway: Tri::True,
        via_tunnel: Tri::False,
        gw_neigh_failed: Tri::True,
        ..Default::default()
    };
    assert_active(&f_hit, &cfg, RuleId::H05, Confidence::High);

    let f_ref = Facts {
        ip_usable: Tri::True,
        route_found: Tri::True,
        has_gateway: Tri::True,
        via_tunnel: Tri::False,
        gw_icmp_ok: Tri::True,
        gw_neigh_failed: Tri::True,
        ..Default::default()
    };
    assert_refuted(&f_ref, &cfg, RuleId::H05);

    let f_unk = Facts {
        ip_usable: Tri::True,
        route_found: Tri::Unknown,
        has_gateway: Tri::True,
        via_tunnel: Tri::False,
        gw_neigh_failed: Tri::True,
        ..Default::default()
    };
    assert_not_active(&f_unk, &cfg, RuleId::H05);
}

// H06
#[test]
fn h06_three_cases() {
    let cfg = DiagConfig::default_for(Scenario::Internet);
    let f_hit = Facts {
        external_allowed: true,
        route_found: Tri::False,
        ..Default::default()
    };
    assert_active(&f_hit, &cfg, RuleId::H06, Confidence::High);

    let f_ref = Facts {
        external_allowed: true,
        route_found: Tri::True,
        ..Default::default()
    };
    assert_refuted(&f_ref, &cfg, RuleId::H06);

    let f_unk = Facts {
        external_allowed: true,
        route_found: Tri::Unknown,
        ..Default::default()
    };
    assert_not_active(&f_unk, &cfg, RuleId::H06);
}

// H07
#[test]
fn h07_three_cases() {
    let cfg = DiagConfig::default_for(Scenario::Vpn);
    let f_hit = Facts {
        route_found: Tri::True,
        via_tunnel: Tri::True,
        ext_fail_count: 3,
        ..Default::default()
    };
    let rep = eval(&f_hit, &cfg);
    assert_eq!(
        find(&rep, RuleId::H07).unwrap().confidence,
        Some(Confidence::Medium)
    );

    let f_ref = Facts {
        route_found: Tri::True,
        via_tunnel: Tri::True,
        ext_ok_count: 1,
        ..Default::default()
    };
    assert_refuted(&f_ref, &cfg, RuleId::H07);

    let f_unk = Facts {
        route_found: Tri::True,
        via_tunnel: Tri::Unknown,
        ext_fail_count: 3,
        ..Default::default()
    };
    assert_not_active(&f_unk, &cfg, RuleId::H07);
}

// H08
#[test]
fn h08_three_cases() {
    let cfg = DiagConfig::default_for(Scenario::Internet);
    let f_hit = Facts {
        external_allowed: true,
        route_found: Tri::True,
        gw_icmp_ok: Tri::True,
        proxy_applies: Tri::False,
        ext_fail_count: 3,
        control_http_failed: Tri::True,
        ..Default::default()
    };
    assert_active(&f_hit, &cfg, RuleId::H08, Confidence::High);

    let f_ref = Facts {
        external_allowed: true,
        route_found: Tri::True,
        gw_icmp_ok: Tri::True,
        proxy_applies: Tri::False,
        ext_fail_count: 3,
        web_ok: Tri::True,
        ..Default::default()
    };
    assert_refuted(&f_ref, &cfg, RuleId::H08);

    // T28: 2 отказа + 1 missing → H08 не активна
    let f_unk = Facts {
        external_allowed: true,
        route_found: Tri::True,
        gw_icmp_ok: Tri::True,
        proxy_applies: Tri::False,
        ext_fail_count: 2,
        ext_missing_count: 1,
        ..Default::default()
    };
    assert_not_active(&f_unk, &cfg, RuleId::H08);
}

// H09
#[test]
fn h09_three_cases() {
    let cfg = DiagConfig::default_for(Scenario::Internet);
    let f_hit = Facts {
        ext_ok_count: 2,
        sys_ok_count: 0,
        sys_fail_count: 3,
        ..Default::default()
    };
    assert_active(&f_hit, &cfg, RuleId::H09, Confidence::High);

    let f_ref = Facts {
        ext_ok_count: 2,
        sys_ok_count: 1,
        sys_fail_count: 2,
        ..Default::default()
    };
    assert_refuted(&f_ref, &cfg, RuleId::H09);

    let f_unk = Facts {
        sys_ok_count: 0,
        sys_fail_count: 3,
        ..Default::default()
    };
    assert_not_active(&f_unk, &cfg, RuleId::H09);
}

// H10
#[test]
fn h10_three_cases() {
    let cfg = DiagConfig::default_for(Scenario::Internet);
    let srv_down = DnsServerFact {
        server: SensitiveIp("10.0.0.53".parse().unwrap()),
        is_local: true,
        is_tunnel: false,
        estimated_iface: Some(Luid(1)),
        route_confirmed: false,
        ok: Tri::False,
        result_id: ResultId("c09_1".into()),
    };
    let srv_up = DnsServerFact {
        ok: Tri::True,
        ..srv_down.clone()
    };

    assert_active(
        &Facts {
            dns_servers: vec![srv_down],
            ..Default::default()
        },
        &cfg,
        RuleId::H10,
        Confidence::High,
    );
    assert_refuted(
        &Facts {
            dns_servers: vec![srv_up],
            ..Default::default()
        },
        &cfg,
        RuleId::H10,
    );
    assert_not_active(&Facts::default(), &cfg, RuleId::H10);
}

// H11
#[test]
fn h11_three_cases() {
    let cfg = DiagConfig::default_for(Scenario::Internet);
    let f_hit = Facts {
        proxy_applies: Tri::True,
        proxy_connect: ProxyConnectKind::Refused,
        ..Default::default()
    };
    assert_active(&f_hit, &cfg, RuleId::H11, Confidence::High);

    let f_ref = Facts {
        proxy_applies: Tri::True,
        proxy_connect: ProxyConnectKind::Refused,
        proxy_path_ok: Tri::True,
        ..Default::default()
    };
    assert_refuted(&f_ref, &cfg, RuleId::H11);

    let f_unk = Facts {
        proxy_applies: Tri::Unknown,
        proxy_connect: ProxyConnectKind::Refused,
        ..Default::default()
    };
    assert_not_active(&f_unk, &cfg, RuleId::H11);
}

// H12
#[test]
fn h12_three_cases() {
    let mut cfg = DiagConfig::default_for(Scenario::Resource);
    cfg.target = Some(TargetSpec::parse("10.0.0.5:443").unwrap());
    let f_hit = Facts {
        target_is_set: true,
        route_found: Tri::True,
        tgt_tcp: Some(TcpResultKind::Refused),
        ..Default::default()
    };
    assert_active(&f_hit, &cfg, RuleId::H12, Confidence::High);

    let f_ref = Facts {
        target_is_set: true,
        route_found: Tri::True,
        tgt_tcp: Some(TcpResultKind::Ok),
        ..Default::default()
    };
    assert_refuted(&f_ref, &cfg, RuleId::H12);

    let f_unk = Facts {
        target_is_set: true,
        route_found: Tri::Unknown,
        tgt_tcp: Some(TcpResultKind::Refused),
        ..Default::default()
    };
    assert_not_active(&f_unk, &cfg, RuleId::H12);
}

// H13
#[test]
fn h13_three_cases() {
    let cfg = DiagConfig::default_for(Scenario::Internet);
    let f_hit = Facts {
        connection_established: Tri::True,
        tls_error: Some(TlsErrorKind::Ca),
        ..Default::default()
    };
    assert_active(&f_hit, &cfg, RuleId::H13, Confidence::High);

    let f_ref = Facts {
        connection_established: Tri::True,
        tls_error: Some(TlsErrorKind::None),
        ..Default::default()
    };
    assert_refuted(&f_ref, &cfg, RuleId::H13);

    let f_unk = Facts {
        connection_established: Tri::Unknown,
        tls_error: Some(TlsErrorKind::Ca),
        ..Default::default()
    };
    assert_not_active(&f_unk, &cfg, RuleId::H13);
}

// H14
#[test]
fn h14_three_cases() {
    let cfg = DiagConfig::default_for(Scenario::Internet);
    let f_hit = Facts {
        control_http_redirect: Tri::True,
        ..Default::default()
    };
    assert_active(&f_hit, &cfg, RuleId::H14, Confidence::Medium);

    let f_ref = Facts {
        control_http_match: Tri::True,
        control_http_redirect: Tri::True,
        ..Default::default()
    };
    assert_refuted(&f_ref, &cfg, RuleId::H14);

    assert_not_active(&Facts::default(), &cfg, RuleId::H14);
}

// H15
#[test]
fn h15_three_cases() {
    let cfg = DiagConfig::default_for(Scenario::Internet);
    let f_hit = Facts {
        policy_denied: Tri::True,
        ..Default::default()
    };
    assert_active(&f_hit, &cfg, RuleId::H15, Confidence::Medium);

    // T30: при обязательном прокси и 407 прямые отказы не активируют H15.
    let f_t30 = Facts {
        proxy_applies: Tri::True,
        proxy_status: Some(407),
        policy_denied: Tri::True,
        ..Default::default()
    };
    assert_not_active(&f_t30, &cfg, RuleId::H15);

    assert_not_active(&Facts::default(), &cfg, RuleId::H15);
}

// H16
#[test]
fn h16_three_cases() {
    let cfg = DiagConfig::default_for(Scenario::Internet);
    let f_hit = Facts {
        oper_up: Tri::True,
        errors_growing: Tri::True,
        ..Default::default()
    };
    assert_active(&f_hit, &cfg, RuleId::H16, Confidence::Medium);

    let f_low_loss = Facts {
        oper_up: Tri::True,
        gw_icmp_sent: 3,
        gw_icmp_received: 1,
        gw_loss_pct: Some(66),
        ..Default::default()
    };
    assert_not_active(&f_low_loss, &cfg, RuleId::H16);

    let f_unk = Facts {
        oper_up: Tri::Unknown,
        errors_growing: Tri::True,
        ..Default::default()
    };
    assert_not_active(&f_unk, &cfg, RuleId::H16);
}

// H17
#[test]
fn h17_three_cases() {
    let cfg = DiagConfig::default_for(Scenario::Internet);
    let f_hit = Facts {
        mtu_small_ok: Tri::True,
        mtu_too_big: Tri::True,
        ..Default::default()
    };
    assert_active(&f_hit, &cfg, RuleId::H17, Confidence::High);

    let f_ref = Facts {
        mtu_small_ok: Tri::True,
        mtu_full_ok: Tri::True,
        mtu_too_big: Tri::True,
        ..Default::default()
    };
    assert_refuted(&f_ref, &cfg, RuleId::H17);

    let f_unk = Facts {
        mtu_small_ok: Tri::Unknown,
        mtu_too_big: Tri::True,
        ..Default::default()
    };
    assert_not_active(&f_unk, &cfg, RuleId::H17);
}

// H18
#[test]
fn h18_three_cases() {
    let cfg = DiagConfig::default_for(Scenario::Internet);
    let f_hit = Facts {
        v6_global: Tri::True,
        v4_ok: Tri::True,
        v6_ok: Tri::False,
        ..Default::default()
    };
    assert_active(&f_hit, &cfg, RuleId::H18, Confidence::High);

    let f_ref = Facts {
        v6_global: Tri::True,
        v4_ok: Tri::True,
        v6_ok: Tri::True,
        ..Default::default()
    };
    assert_refuted(&f_ref, &cfg, RuleId::H18);

    let f_no_v6 = Facts {
        v6_global: Tri::False,
        v4_ok: Tri::True,
        v6_ok: Tri::False,
        ..Default::default()
    };
    assert_not_active(&f_no_v6, &cfg, RuleId::H18);
}

// H19
#[test]
fn h19_three_cases() {
    let cfg = DiagConfig::default_for(Scenario::Internet);
    let f_hit = Facts {
        ncsi_internet: Tri::False,
        ext_ok_count: 3,
        web_ok: Tri::True,
        ..Default::default()
    };
    assert_active(&f_hit, &cfg, RuleId::H19, Confidence::High);

    let f_ref = Facts {
        ncsi_internet: Tri::True,
        ext_ok_count: 3,
        web_ok: Tri::True,
        ..Default::default()
    };
    assert_refuted(&f_ref, &cfg, RuleId::H19);

    let f_unk = Facts {
        ncsi_internet: Tri::Unknown,
        ext_ok_count: 3,
        web_ok: Tri::True,
        ..Default::default()
    };
    assert_not_active(&f_unk, &cfg, RuleId::H19);
}

// H20
#[test]
fn h20_three_cases() {
    let cfg = DiagConfig::default_for(Scenario::Internet);
    let f_hit = Facts {
        service_stopped: Tri::True,
        ..Default::default()
    };
    assert_active(&f_hit, &cfg, RuleId::H20, Confidence::High);

    let f_driver = Facts {
        driver_event: Tri::True,
        ..Default::default()
    };
    assert_active(&f_driver, &cfg, RuleId::H20, Confidence::Medium);

    assert_not_active(&Facts::default(), &cfg, RuleId::H20);
}

// H21
#[test]
fn h21_three_cases() {
    let cfg = DiagConfig::default_for(Scenario::Lan);
    let f_hit = Facts {
        domain_joined: Tri::True,
        dc_found: Tri::False,
        ..Default::default()
    };
    assert_active(&f_hit, &cfg, RuleId::H21, Confidence::Medium);

    let f_ref = Facts {
        domain_joined: Tri::True,
        dc_found: Tri::True,
        dc_tcp_ok: Tri::True,
        ..Default::default()
    };
    assert_refuted(&f_ref, &cfg, RuleId::H21);

    let f_unk = Facts {
        domain_joined: Tri::Unknown,
        dc_found: Tri::False,
        ..Default::default()
    };
    assert_not_active(&f_unk, &cfg, RuleId::H21);
}

// H22
#[test]
fn h22_three_cases() {
    let mut cfg = DiagConfig::default_for(Scenario::Resource);
    cfg.target = Some(TargetSpec::parse("nosuch.example").unwrap());
    let f_hit = Facts {
        target_is_name: true,
        tgt_name_nxdomain: Tri::True,
        ..Default::default()
    };
    assert_active(&f_hit, &cfg, RuleId::H22, Confidence::High);

    let f_ref = Facts {
        target_is_name: true,
        tgt_name_resolved: Tri::True,
        ..Default::default()
    };
    assert_refuted(&f_ref, &cfg, RuleId::H22);

    let f_unk = Facts {
        target_is_name: true,
        tgt_name_nxdomain: Tri::Unknown,
        ..Default::default()
    };
    assert_not_active(&f_unk, &cfg, RuleId::H22);
}

// H23
#[test]
fn h23_three_cases() {
    let mut cfg = DiagConfig::default_for(Scenario::Resource);
    cfg.target = Some(TargetSpec::parse("https://app.example/secret").unwrap());
    let f_hit = Facts {
        target_is_url: true,
        tgt_http_status: Some(403),
        ..Default::default()
    };
    assert_active(&f_hit, &cfg, RuleId::H23, Confidence::High);

    let f_ref = Facts {
        target_is_url: true,
        tgt_http_status: Some(200),
        ..Default::default()
    };
    assert_refuted(&f_ref, &cfg, RuleId::H23);

    let f_unk = Facts {
        target_is_url: true,
        tgt_http_status: None,
        ..Default::default()
    };
    assert_not_active(&f_unk, &cfg, RuleId::H23);
}

#[test]
fn selected_adapter_not_confirmed_when_http_succeeds_via_wifi_or_unconfirmed_proxy() {
    use ns_analysis::analyze;
    use ns_model::{
        CheckId, CheckResult, CheckStatus, MsgKey, Observation, OverallStatus, PathInfo, Scope,
        TargetId, Timestamp, UrlValue, Via,
    };

    let url = "https://app.example.com/";
    for (label, path_iface, via_proxy) in [
        ("wifi_other_iface", Some(Luid(2)), false),
        ("unconfirmed_proxy", None, true),
    ] {
        let mut cfg = DiagConfig::default_for(Scenario::Resource);
        cfg.selected_adapter = Some(Luid(1));
        cfg.target = Some(TargetSpec::parse(url).unwrap());
        let results = vec![CheckResult {
            id: ResultId("c11_target".into()),
            check: CheckId::C11,
            scope: Scope {
                iface: None,
                family: None,
                target: Some(TargetId(url.into())),
                via: if via_proxy {
                    Via::Proxy(ns_model::ProxyId("http://proxy:8080".into()))
                } else {
                    Via::Direct
                },
            },
            path: PathInfo {
                iface: path_iface,
                ..Default::default()
            },
            started: Timestamp(0),
            duration_ms: 10,
            timeout_ms: 8000,
            status: CheckStatus::Ok,
            observation: Observation::Http {
                url: UrlValue(url.into()),
                is_control_http: false,
                is_control_https: false,
                is_user_target: true,
                via_proxy,
                status_code: Some(200),
                control_match: None,
                redirect: false,
                tls_error: TlsErrorKind::None,
                proxy_connect: if via_proxy {
                    ProxyConnectKind::Ok
                } else {
                    ProxyConnectKind::None
                },
                date_skew_s: None,
                location_header: None,
            },
            os_error: None,
            depends_on: vec![],
        }];
        let rep = analyze(
            &results,
            &cfg,
            ReachLevel::Resource,
            Some(ReachLevel::None),
            false,
            vec![],
            0,
        );
        assert_eq!(rep.reach, ReachLevel::Resource, "{label}: host reach");
        assert_eq!(
            rep.adapter_reach,
            Some(ReachLevel::None),
            "{label}: selected adapter reach"
        );
        assert_ne!(
            rep.status,
            OverallStatus::Confirmed,
            "{label}: must NOT confirm selected adapter"
        );
        assert_eq!(
            rep.status,
            OverallStatus::InsufficientData,
            "{label}: expected InsufficientData"
        );
        assert!(
            rep.not_checked
                .contains(&MsgKey::LimitationSelectedAdapterNotChecked),
            "{label}: missing LimitationSelectedAdapterNotChecked in {:?}",
            rep.not_checked
        );
    }
}

#[test]
fn target_route_multi_addr_tcp_and_actual_http_family_facts() {
    use ns_analysis::extract_facts;
    use ns_model::{
        CheckId, CheckResult, CheckStatus, Family, Observation, PathInfo, Scope, TargetId,
        Timestamp, UrlValue,
    };

    let mut cfg = DiagConfig::default_for(Scenario::Resource);
    cfg.target = Some(TargetSpec::parse("https://vpn.corp.local/").unwrap());

    let results = vec![
        CheckResult {
            id: ResultId("c04_primary".into()),
            check: CheckId::C04,
            scope: Scope {
                family: Some(Family::V4),
                ..Default::default()
            },
            path: PathInfo {
                iface: Some(Luid(1)),
                remote: Some(SensitiveIp("1.1.1.1".parse().unwrap())),
                ..Default::default()
            },
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 1000,
            status: CheckStatus::Ok,
            observation: Observation::Route {
                found: true,
                has_gateway: true,
                via_tunnel: false,
                gw_in_prefix: Some(true),
                next_hop: Some(SensitiveIp("192.168.1.1".parse().unwrap())),
                metric: Some(25),
            },
            os_error: None,
            depends_on: vec![],
        },
        CheckResult {
            id: ResultId("c04_target".into()),
            check: CheckId::C04,
            scope: Scope {
                family: Some(Family::V4),
                target: Some(TargetId("https://vpn.corp.local/".into())),
                ..Default::default()
            },
            path: PathInfo {
                iface: Some(Luid(10)),
                remote: Some(SensitiveIp("10.50.0.10".parse().unwrap())),
                ..Default::default()
            },
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 1000,
            status: CheckStatus::Ok,
            observation: Observation::Route {
                found: true,
                has_gateway: false,
                via_tunnel: true,
                gw_in_prefix: None,
                next_hop: None,
                metric: Some(10),
            },
            os_error: None,
            depends_on: vec![],
        },
        // First address Ok, second address fails -> must keep Ok
        CheckResult {
            id: ResultId("c10_target".into()),
            check: CheckId::C10,
            scope: Scope {
                family: Some(Family::V6),
                target: Some(TargetId("https://vpn.corp.local/".into())),
                ..Default::default()
            },
            path: PathInfo {
                iface: Some(Luid(10)),
                ..Default::default()
            },
            started: Timestamp(0),
            duration_ms: 5,
            timeout_ms: 3000,
            status: CheckStatus::Ok,
            observation: Observation::Tcp {
                target: SensitiveIp("2001:db8::10".parse().unwrap()),
                port: 443,
                is_control: false,
                is_user_target: true,
                is_unc_445: false,
                outcome: TcpResultKind::Ok,
                rtt_ms: Some(5),
            },
            os_error: None,
            depends_on: vec![],
        },
        CheckResult {
            id: ResultId("c10_target_1".into()),
            check: CheckId::C10,
            scope: Scope {
                family: Some(Family::V4),
                target: Some(TargetId("https://vpn.corp.local/".into())),
                ..Default::default()
            },
            path: PathInfo {
                iface: Some(Luid(10)),
                ..Default::default()
            },
            started: Timestamp(0),
            duration_ms: 5,
            timeout_ms: 3000,
            status: CheckStatus::Failed,
            observation: Observation::Tcp {
                target: SensitiveIp("10.50.0.10".parse().unwrap()),
                port: 443,
                is_control: false,
                is_user_target: true,
                is_unc_445: false,
                outcome: TcpResultKind::Timeout,
                rtt_ms: None,
            },
            os_error: None,
            depends_on: vec![],
        },
        // Control IPv6 HTTP actually connected over V6
        CheckResult {
            id: ResultId("c11_ctrl_v6".into()),
            check: CheckId::C11,
            scope: Scope {
                family: Some(Family::V6),
                target: Some(TargetId(
                    "http://ipv6.msftconnecttest.com/connecttest.txt".into(),
                )),
                ..Default::default()
            },
            path: PathInfo {
                iface: Some(Luid(1)),
                remote: Some(SensitiveIp("2001:db8::99".parse().unwrap())),
                ..Default::default()
            },
            started: Timestamp(0),
            duration_ms: 5,
            timeout_ms: 8000,
            status: CheckStatus::Ok,
            observation: Observation::Http {
                url: UrlValue("http://ipv6.msftconnecttest.com/connecttest.txt".into()),
                is_control_http: true,
                is_control_https: false,
                is_user_target: false,
                via_proxy: false,
                status_code: Some(200),
                control_match: Some(true),
                redirect: false,
                tls_error: TlsErrorKind::None,
                proxy_connect: ProxyConnectKind::None,
                date_skew_s: Some(0),
                location_header: None,
            },
            os_error: None,
            depends_on: vec![],
        },
    ];

    let (facts, _) = extract_facts(&results, &cfg, false);
    assert_eq!(facts.route_found, Tri::True);
    assert_eq!(facts.control_route_found, Tri::True);
    assert_eq!(facts.via_tunnel, Tri::True);
    assert_eq!(facts.tgt_tcp, Some(TcpResultKind::Ok));
    assert_eq!(facts.tgt_tcp_ok, Tri::True);
    assert_eq!(facts.v6_ok, Tri::True);
    assert_eq!(facts.family, None, "dual-stack target should yield family=None");
}

#[test]
fn multi_address_target_tcp_failure_precedence_is_order_independent() {
    use ns_analysis::extract_facts;
    use ns_model::{
        CheckId, CheckResult, CheckStatus, Family, Observation, PathInfo, Scope, TargetId,
        Timestamp,
    };

    let mut cfg = DiagConfig::default_for(Scenario::Resource);
    cfg.target = Some(TargetSpec::parse("https://dual.example/").unwrap());

    let mk_tcp = |id: &str, ip: &str, fam: Family, outcome: TcpResultKind| CheckResult {
        id: ResultId(id.into()),
        check: CheckId::C10,
        scope: Scope {
            family: Some(fam),
            target: Some(TargetId("https://dual.example/".into())),
            ..Default::default()
        },
        path: PathInfo {
            iface: Some(Luid(1)),
            ..Default::default()
        },
        started: Timestamp(0),
        duration_ms: 5,
        timeout_ms: 3000,
        status: CheckStatus::Failed,
        observation: Observation::Tcp {
            target: SensitiveIp(ip.parse().unwrap()),
            port: 443,
            is_control: false,
            is_user_target: true,
            is_unc_445: false,
            outcome,
            rtt_ms: None,
        },
        os_error: None,
        depends_on: vec![],
    };

    let refused_first = vec![
        mk_tcp("c10_target", "203.0.113.10", Family::V4, TcpResultKind::Refused),
        mk_tcp("c10_target_1", "2001:db8::10", Family::V6, TcpResultKind::Timeout),
    ];
    let timeout_first = vec![
        mk_tcp("c10_target", "2001:db8::10", Family::V6, TcpResultKind::Timeout),
        mk_tcp("c10_target_1", "203.0.113.10", Family::V4, TcpResultKind::Refused),
    ];

    let (f1, _) = extract_facts(&refused_first, &cfg, false);
    let (f2, _) = extract_facts(&timeout_first, &cfg, false);
    assert_eq!(f1.tgt_tcp, Some(TcpResultKind::Refused));
    assert_eq!(f2.tgt_tcp, Some(TcpResultKind::Refused));
    assert_eq!(f1.tgt_tcp_ok, Tri::False);
    assert_eq!(f2.tgt_tcp_ok, Tri::False);
}

#[test]
fn pac_skipped_no_external_yields_unknown_proxy_applies() {
    use ns_analysis::extract_facts;
    use ns_model::{
        CheckId, CheckResult, CheckStatus, Observation, PathInfo, Scope, TargetId, Timestamp,
        UrlValue,
    };

    let mut cfg = DiagConfig::default_for(Scenario::Internet);
    cfg.no_external = true;

    let proxy_cfg = CheckResult {
        id: ResultId("c07_cfg".into()),
        check: CheckId::C07,
        scope: Scope::default(),
        path: PathInfo::default(),
        started: Timestamp(0),
        duration_ms: 0,
        timeout_ms: 5000,
        status: CheckStatus::Ok,
        observation: Observation::ProxyConfig {
            auto_detect: true,
            pac_url: Some(UrlValue("http://wpad.corp.local/wpad.dat".into())),
            proxy: None,
            proxy_port: None,
            proxy_bypass: vec![],
            winhttp_proxy: None,
            proxy_required: false,
        },
        os_error: None,
        depends_on: vec![],
    };
    let pac_skipped = CheckResult {
        id: ResultId("c07_pac".into()),
        check: CheckId::C07,
        scope: Scope {
            target: Some(TargetId(
                "http://www.msftconnecttest.com/connecttest.txt".into(),
            )),
            ..Default::default()
        },
        path: PathInfo::default(),
        started: Timestamp(0),
        duration_ms: 0,
        timeout_ms: 5000,
        status: CheckStatus::NotRun,
        observation: Observation::ProxyResolution {
            applies: false,
            proxy_url: None,
            proxy_host: None,
            proxy_port: None,
            pac_error: false,
            skipped_no_external: true,
        },
        os_error: None,
        depends_on: vec![],
    };

    let (f1, _) = extract_facts(&[proxy_cfg.clone(), pac_skipped.clone()], &cfg, false);
    let (f2, _) = extract_facts(&[pac_skipped, proxy_cfg], &cfg, false);
    assert_eq!(f1.proxy_applies, Tri::Unknown);
    assert_eq!(f2.proxy_applies, Tri::Unknown);
}

#[test]
fn static_proxy_bypassed_target_http_sets_proxy_applies_false() {
    use ns_analysis::extract_facts;
    use ns_model::{
        CheckId, CheckResult, CheckStatus, HostName, Observation, PathInfo, Scope, TargetId,
        Timestamp, UrlValue,
    };

    let mut cfg = DiagConfig::default_for(Scenario::Resource);
    cfg.target = Some(TargetSpec::parse("https://app.corp.local/").unwrap());

    let proxy_cfg = CheckResult {
        id: ResultId("c07_cfg".into()),
        check: CheckId::C07,
        scope: Scope::default(),
        path: PathInfo::default(),
        started: Timestamp(0),
        duration_ms: 0,
        timeout_ms: 5000,
        status: CheckStatus::Ok,
        observation: Observation::ProxyConfig {
            auto_detect: false,
            pac_url: None,
            proxy: Some(HostName("proxy.corp.local".into())),
            proxy_port: Some(8080),
            proxy_bypass: vec!["*.corp.local".into()],
            winhttp_proxy: None,
            proxy_required: false,
        },
        os_error: None,
        depends_on: vec![],
    };
    let target_http_direct = CheckResult {
        id: ResultId("c11_target".into()),
        check: CheckId::C11,
        scope: Scope {
            target: Some(TargetId("https://app.corp.local/".into())),
            ..Default::default()
        },
        path: PathInfo {
            iface: Some(Luid(1)),
            ..Default::default()
        },
        started: Timestamp(0),
        duration_ms: 5,
        timeout_ms: 8000,
        status: CheckStatus::Ok,
        observation: Observation::Http {
            url: UrlValue("https://app.corp.local/".into()),
            is_control_http: false,
            is_control_https: false,
            is_user_target: true,
            via_proxy: false,
            status_code: Some(200),
            control_match: None,
            redirect: false,
            tls_error: TlsErrorKind::None,
            proxy_connect: ProxyConnectKind::None,
            date_skew_s: Some(0),
            location_header: None,
        },
        os_error: None,
        depends_on: vec![],
    };

    let (f1, _) = extract_facts(&[proxy_cfg.clone(), target_http_direct.clone()], &cfg, false);
    let (f2, _) = extract_facts(&[target_http_direct, proxy_cfg], &cfg, false);
    assert_eq!(f1.proxy_applies, Tri::False);
    assert_eq!(f2.proxy_applies, Tri::False);
}
