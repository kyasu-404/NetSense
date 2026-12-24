use ns_analysis::{DnsServerFact, Facts, evaluate_facts};
use ns_model::{
    Confidence, DiagConfig, HypothesisState, Luid, ProxyConnectKind, ReachLevel, ResultId, RuleId,
    Scenario, SensitiveIp, TargetSpec, TcpResultKind, TlsErrorKind, Tri,
};

fn eval(f: &Facts, cfg: &DiagConfig) -> ns_model::DiagnosisReport {
    evaluate_facts(f, cfg, ReachLevel::None, false, vec![], 0)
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
