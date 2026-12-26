use std::path::Path;
use std::sync::Arc;

use ns_analysis::analyze;
use ns_model::{
    AdapterKind, CheckId, CheckResult, CheckStatus, DadState, DiagnosisReport, HostName, IfIndex,
    Luid, MacAddr, Observation, OsError, OsErrorKind, OverallStatus, PathInfo, ReachLevel,
    ResultId, RunMode, Scenario, Scope, SensitiveIp, Ssid, TargetSpec, Timestamp, TlsErrorKind,
    UrlValue,
};
use ns_platform::{AdapterRecord, AddressEntry, CancellationToken, ReplayPlatform};
use ns_report::{
    OsMeta, ReplacementCategory, ReportDocument, build_anonymization_preview, escape_html,
    render_html, render_html_with_preview, render_preview_json, render_preview_txt, render_txt,
};
use ns_runner::{RunnerOptions, run_diagnostics};

fn sample_doc_with_hostile_fields() -> ReportDocument {
    let xss = "<script>alert('xss')</script>";
    let img = "\"><img src=x onerror=alert(1)>";
    let attr = "' onmouseover='evil()";
    let amp = "&<>\"'";

    let adapter = AdapterRecord {
        luid: Luid(42),
        if_index: IfIndex(7),
        friendly_name: format!("WLAN {xss}"),
        description: format!("Desc {img}"),
        if_type: 71,
        kind: AdapterKind::Physical,
        is_tunnel: false,
        is_ndis_filter: false,
        admin_up: true,
        oper_up: true,
        media_up: true,
        dhcp_on: true,
        dhcp_server: Some(SensitiveIp("10.44.55.1".parse().unwrap())),
        lease_valid: Some(true),
        ipv4_metric: Some(25),
        ipv6_metric: None,
        mac: Some(MacAddr("AA:11:22:33:44:55".into())),
        mtu: 1500,
        link_speed_bps: Some(866_000_000),
        errors_in: 0,
        errors_out: 0,
        addresses: vec![
            AddressEntry {
                addr: SensitiveIp("10.44.55.10".parse().unwrap()),
                prefix_len: 24,
                dad_state: DadState::Preferred,
            },
            AddressEntry {
                addr: SensitiveIp("127.0.0.1".parse().unwrap()),
                prefix_len: 8,
                dad_state: DadState::Preferred,
            },
        ],
        gateways: vec![SensitiveIp("10.44.55.1".parse().unwrap())],
        dns_servers: vec![
            SensitiveIp("1.1.1.1".parse().unwrap()),
            SensitiveIp("10.44.55.53".parse().unwrap()),
        ],
        dns_suffix: Some(HostName(format!("corp-{amp}.local"))),
    };

    ReportDocument::from_diagnosis(
        "0.1.0",
        OsMeta {
            name: "windows".into(),
            version: format!("10.0 {attr}"),
            arch: "x86_64".into(),
        },
        Scenario::Resource,
        RunMode::Quick,
        Some(TargetSpec::parse("https://app.secret.corp/login").unwrap()),
        vec![adapter],
        vec![
            CheckResult {
                id: ResultId("c14_wifi".into()),
                check: CheckId::C14,
                scope: Scope::default(),
                path: PathInfo::default(),
                started: Timestamp(0),
                duration_ms: 5,
                timeout_ms: 3000,
                status: CheckStatus::Ok,
                observation: Observation::Wifi {
                    iface: Luid(42),
                    ssid: Some(Ssid(xss.to_owned())),
                    rssi_dbm: Some(-52),
                    channel: Some(36),
                    location_denied: false,
                },
                os_error: Some(OsError::new(
                    format!("API_{img}"),
                    5,
                    OsErrorKind::AccessDenied,
                )),
                depends_on: vec![],
            },
            CheckResult {
                id: ResultId("c11_http".into()),
                check: CheckId::C11,
                scope: Scope::default(),
                path: PathInfo::default(),
                started: Timestamp(0),
                duration_ms: 12,
                timeout_ms: 8000,
                status: CheckStatus::Warning,
                observation: Observation::Http {
                    url: UrlValue(format!("https://app.secret.corp/{attr}")),
                    is_control_http: false,
                    is_control_https: false,
                    is_user_target: true,
                    via_proxy: false,
                    status_code: Some(302),
                    control_match: None,
                    redirect: true,
                    tls_error: TlsErrorKind::None,
                    proxy_connect: ns_model::ProxyConnectKind::None,
                    date_skew_s: None,
                    location_header: Some(UrlValue("javascript:alert(1)".into())),
                },
                os_error: None,
                depends_on: vec![],
            },
            CheckResult {
                id: ResultId("c08_ctrl".into()),
                check: CheckId::C08,
                scope: Scope::default(),
                path: PathInfo::default(),
                started: Timestamp(0),
                duration_ms: 2,
                timeout_ms: 3000,
                status: CheckStatus::Ok,
                observation: Observation::DnsSystem {
                    name: HostName("www.msftconnecttest.com".into()),
                    is_target: false,
                    outcome: ns_model::DnsOutcomeKind::Resolved,
                    rcode: Some(0),
                    addrs: vec![SensitiveIp("1.1.1.1".parse().unwrap())],
                    public_name_private_ip: false,
                    iface_index: 7,
                },
                os_error: None,
                depends_on: vec![],
            },
        ],
        DiagnosisReport {
            status: OverallStatus::InsufficientData,
            reach: ReachLevel::Service,
            adapter_reach: None,
            hypotheses: vec![],
            not_checked: vec![],
            limitations: vec![],
            policy_violations: 0,
        },
    )
}

#[test]
fn html_escapes_hostile_ssid_and_other_fields() {
    let doc = sample_doc_with_hostile_fields();
    let escaped_xss = escape_html("<script>alert('xss')</script>");
    let escaped_img = escape_html("\"><img src=x onerror=alert(1)>");
    let escaped_attr = escape_html("' onmouseover='evil()");
    let escaped_amp = escape_html("&<>\"'");
    assert_eq!(
        escaped_xss,
        "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;"
    );

    for technical in [false, true] {
        let html = render_html(&doc, technical);
        assert!(
            !html.contains("<script>"),
            "raw <script> leaked (technical={technical})"
        );
        assert!(
            !html.contains("<img "),
            "raw <img> leaked (technical={technical})"
        );
        assert!(
            !html.contains("href=\"javascript:"),
            "clickable javascript: URL leaked (technical={technical})"
        );
        assert!(
            html.contains(&escaped_xss),
            "escaped hostile SSID missing (technical={technical})"
        );
        assert!(
            html.contains(&escaped_img),
            "escaped hostile img payload missing (technical={technical})"
        );
        assert!(
            html.contains(&escaped_attr),
            "escaped hostile attribute payload missing (technical={technical})"
        );
        assert!(
            html.contains(&escaped_amp),
            "escaped special chars payload missing (technical={technical})"
        );
    }
}

#[test]
fn html_is_self_contained_with_no_scripts_or_external_resources() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();

    for id in [
        "T01", "T03", "T08", "T09", "T13", "T15", "T23", "T30", "T33", "T34", "T36",
    ] {
        let raw =
            std::fs::read_to_string(root.join("fixtures").join(id).join("record.json")).unwrap();
        let replay = Arc::new(ReplayPlatform::from_json(&raw).unwrap());
        let cfg = replay.config().clone();
        let out = run_diagnostics(
            replay,
            &cfg,
            CancellationToken::new(),
            RunnerOptions::default(),
            |_| {},
        );
        let diag = analyze(
            &out.results,
            &cfg,
            out.reach,
            out.adapter_reach,
            out.cancelled,
            out.limitations,
            out.policy_violations,
        );
        let doc = ReportDocument::from_diagnosis(
            "0.1.0",
            OsMeta {
                name: "replay".into(),
                version: id.into(),
                arch: "x86_64".into(),
            },
            cfg.scenario,
            cfg.mode,
            cfg.target.clone(),
            vec![],
            out.results,
            diag,
        );

        for technical in [false, true] {
            let html = render_html(&doc, technical);
            let lower = html.to_ascii_lowercase();
            assert!(html.starts_with("<!DOCTYPE html>"), "{id}: missing doctype");
            assert!(
                html.contains("Content-Security-Policy"),
                "{id}: missing CSP meta tag"
            );
            assert!(html.contains("<style>"), "{id}: missing inline style");
            assert!(!lower.contains("<script"), "{id}: found <script");
            assert!(!lower.contains("javascript:"), "{id}: found javascript:");
            assert!(!lower.contains("href=\"http"), "{id}: found external href");
            assert!(!lower.contains("src=\"http"), "{id}: found external src");
            assert!(!lower.contains("@import"), "{id}: found @import");
            assert!(!lower.contains("url(http"), "{id}: found external url(");

            if id == "T09" {
                assert!(html.contains("H09"), "T09 HTML should mention H09");
                assert!(html.contains("H10"), "T09 HTML should mention nested H10");
            }
            if id == "T01" {
                assert!(
                    !html.contains("Уровень доступности"),
                    "T01 without target must omit reach level"
                );
                assert!(
                    !render_txt(&doc, technical).contains("Уровень доступности"),
                    "T01 TXT without target must omit reach level"
                );
            }
            if matches!(id, "T33" | "T34") {
                assert!(
                    html.contains("Уровень доступности"),
                    "{id}: HTML with target must show reach level"
                );
                assert!(
                    html.contains("Служба"),
                    "{id}: HTML must show service reach level"
                );
            }
        }
    }
}

#[test]
fn anonymization_preview_lists_replacements_and_preserves_defaults() {
    let doc = sample_doc_with_hostile_fields();
    let preview = build_anonymization_preview(&doc);

    assert!(preview.anonymized_report.anonymized);
    assert!(!preview.replacements.is_empty());

    let has_cat = |cat| preview.replacements.iter().any(|r| r.category == cat);
    assert!(has_cat(ReplacementCategory::Ip));
    assert!(has_cat(ReplacementCategory::Mac));
    assert!(has_cat(ReplacementCategory::Host));
    assert!(has_cat(ReplacementCategory::Url));
    assert!(has_cat(ReplacementCategory::Ssid));
    assert!(has_cat(ReplacementCategory::Adapter));
    assert!(has_cat(ReplacementCategory::OsError));

    // Preserved default values must NOT be listed as replacements.
    for kept in ["1.1.1.1", "127.0.0.1", "www.msftconnecttest.com"] {
        assert!(
            !preview.replacements.iter().any(|r| r.original == kept),
            "preserved default {kept} should not be in replacements"
        );
    }

    let txt = render_preview_txt(&preview);
    let json = render_preview_json(&preview).unwrap();
    let html = render_html_with_preview(&preview, true);

    assert!(txt.contains("Предпросмотр обезличивания"));
    assert!(txt.contains(&preview.preserved_note));
    assert!(json.contains("\"replacements\""));
    assert!(html.contains("Предпросмотр обезличивания"));
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(!html.to_ascii_lowercase().contains("<script"));

    // Anonymized report inside preview must not leak original sensitive values.
    let anon_json = serde_json::to_string(&preview.anonymized_report).unwrap();
    for leak in [
        "10.44.55.10",
        "10.44.55.1",
        "10.44.55.53",
        "AA:11:22:33:44:55",
        "app.secret.corp",
        "<script>alert('xss')</script>",
    ] {
        assert!(
            !anon_json.contains(leak),
            "leaked {leak} in anonymized_report"
        );
    }
}
