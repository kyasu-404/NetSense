use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ns_analysis::analyze;
use ns_model::{
    AdapterKind, Confidence, DadState, DiagConfig, DnsOutcomeKind, HostName, HypothesisState,
    IfIndex, Luid, NeighborState, OsError, OsErrorKind, OverallStatus, ProxyConnectKind,
    ReachLevel, RuleId, RunMode, Scenario, SensitiveIp, TargetSpec, TcpResultKind, TlsErrorKind,
    UrlValue,
};
use ns_platform::{
    AdapterRecord, AddressEntry, CancellationToken, DnsOutcome, DnsRecordType, DnsRequest,
    HttpOutcome, IcmpReply, Inventory, NeighborEntry, ProxyConfig, RECORD_SCHEMA_VERSION,
    RecordedEntry, RecordedValue, RecordingFile, ReplayPlatform, RequestKey, Route, SystemData,
    SystemQuery, TcpOutcome, TcpRequest,
};
use ns_runner::{RunnerOptions, run_diagnostics};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ExpectedHypothesis {
    id: RuleId,
    confidence: Confidence,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ExpectedFixture {
    id: String,
    status: OverallStatus,
    #[serde(default)]
    reach: Option<ReachLevel>,
    #[serde(default)]
    active: Vec<ExpectedHypothesis>,
    #[serde(default)]
    refuted: Vec<RuleId>,
    #[serde(default)]
    consequences: Vec<RuleId>,
    #[serde(default)]
    absent: Vec<RuleId>,
    #[serde(default)]
    zero_policy_violations: bool,
    #[serde(default)]
    allow_missing_keys: bool,
    #[serde(default)]
    must_contain_limitation: Option<ns_model::MsgKey>,
}

fn ip(s: &str) -> SensitiveIp {
    SensitiveIp(s.parse().unwrap())
}

fn addr(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

struct RecBuilder {
    config: DiagConfig,
    cancelled_at_start: bool,
    map: BTreeMap<RequestKey, RecordedEntry>,
}

impl RecBuilder {
    fn new(config: DiagConfig) -> Self {
        Self {
            config,
            cancelled_at_start: false,
            map: BTreeMap::new(),
        }
    }

    fn put(&mut self, key: RequestKey, value: RecordedValue) {
        self.map.insert(
            key.clone(),
            RecordedEntry {
                key,
                duration_ms: 1,
                value,
            },
        );
    }

    fn eth_adapter(luid: u64, if_idx: u32, ipv4: &str, gw: &str, dns: &str) -> AdapterRecord {
        AdapterRecord {
            luid: Luid(luid),
            if_index: IfIndex(if_idx),
            friendly_name: String::new(),
            description: String::new(),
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
            ipv4_metric: None,
            ipv6_metric: None,
            mac: None,
            mtu: 1500,
            link_speed_bps: Some(1_000_000_000),
            errors_in: 0,
            errors_out: 0,
            addresses: vec![AddressEntry {
                addr: ip(ipv4),
                prefix_len: 24,
                dad_state: DadState::Preferred,
            }],
            gateways: if gw.is_empty() { vec![] } else { vec![ip(gw)] },
            dns_servers: if dns.is_empty() {
                vec![]
            } else {
                vec![ip(dns)]
            },
            dns_suffix: Some(HostName("corp.local".into())),
        }
    }

    fn vpn_adapter(luid: u64, if_idx: u32, ipv4: &str, dns: &str) -> AdapterRecord {
        let mut a = Self::eth_adapter(luid, if_idx, ipv4, "", dns);
        a.kind = AdapterKind::Vpn;
        a.is_tunnel = true;
        a.dhcp_on = false;
        a.lease_valid = None;
        a
    }

    fn with_defaults(
        mut self,
        adapters: Vec<AdapterRecord>,
        neighbors: Vec<NeighborEntry>,
    ) -> Self {
        let primary_luid = self.config.selected_adapter.unwrap_or_else(|| {
            adapters
                .iter()
                .find(|a| a.oper_up)
                .map(|a| a.luid)
                .unwrap_or(adapters[0].luid)
        });
        let primary_via_tunnel = adapters
            .iter()
            .find(|a| a.luid == primary_luid)
            .is_some_and(|a| a.is_tunnel);
        let primary_gw = adapters
            .iter()
            .find(|a| a.luid == primary_luid)
            .and_then(|a| a.gateways.first().copied());

        self.put(
            RequestKey::inventory(),
            RecordedValue::Inventory(Inventory {
                adapters: adapters.clone(),
                routes: vec![],
                neighbors,
            }),
        );
        self.put(
            RequestKey::system_info(&SystemQuery::DeviceStates),
            RecordedValue::SystemData(SystemData::DeviceStates {
                disabled_count: 0,
                faulty_count: 0,
                problem_codes: vec![],
                devices: vec![],
            }),
        );
        self.put(
            RequestKey::proxy_config(),
            RecordedValue::ProxyConfig(ProxyConfig::default()),
        );
        self.put(
            RequestKey::system_info(&SystemQuery::NcsiProbeOverride),
            RecordedValue::SystemData(SystemData::NcsiProbeOverride {
                url: None,
                expected_body: None,
            }),
        );
        let ncsi_states: Vec<_> = adapters.iter().map(|a| (a.luid, a.oper_up)).collect();
        self.put(
            RequestKey::system_info(&SystemQuery::Ncsi),
            RecordedValue::SystemData(SystemData::Ncsi {
                states: ncsi_states,
            }),
        );

        // Маршруты
        self.put(
            RequestKey::best_route(addr("1.1.1.1"), self.config.selected_adapter),
            RecordedValue::Route(Route {
                iface: primary_luid,
                destination: ip("0.0.0.0"),
                prefix_len: 0,
                next_hop: primary_gw,
                metric: 25,
                via_tunnel: primary_via_tunnel,
                gw_in_prefix: Some(true),
            }),
        );
        self.put(
            RequestKey::best_interface(addr("192.168.1.1")),
            RecordedValue::Luid(primary_luid),
        );

        // ICMP шлюза (3 или 10 попыток)
        let count = if self.config.mode == RunMode::Extended {
            10
        } else {
            3
        };
        for a in &adapters {
            if !a.oper_up {
                continue;
            }
            for gw in &a.gateways {
                for att in 0..count {
                    self.put(
                        RequestKey::icmp_echo(&ns_platform::IcmpRequest {
                            target: *gw,
                            source_iface: Some(a.luid),
                            source_ip: a.addresses.first().map(|e| e.addr),
                            payload_size: 32,
                            dont_fragment: false,
                            ttl: None,
                            timeout_ms: 1000,
                            attempt: att,
                        }),
                        RecordedValue::IcmpReply(IcmpReply {
                            replied: true,
                            too_big: false,
                            rtt_ms: Some(1),
                            responder: Some(*gw),
                            path_iface: Some(a.luid),
                        }),
                    );
                }
            }
        }

        // Контрольные DNS
        let dns_names = self.config.dns_names.clone();
        for name in &dns_names {
            self.set_sys_dns(
                &name.0,
                self.config
                    .selected_adapter
                    .map(|_| {
                        adapters
                            .iter()
                            .find(|a| Some(a.luid) == self.config.selected_adapter)
                            .map(|a| a.if_index.0)
                            .unwrap_or(0)
                    })
                    .filter(|&i| i > 0),
                DnsOutcomeKind::Resolved,
                vec![ip("93.184.216.34")],
                Some(primary_luid),
            );
        }

        // Контрольные IPv4 TCP
        let v4s = self.config.ipv4_targets.clone();
        for target_ip in &v4s {
            self.set_tcp(
                target_ip.0,
                443,
                self.config.selected_adapter,
                TcpResultKind::Ok,
                Some(primary_luid),
            );
        }

        // Контрольные HTTP(S)
        let ctl_http = self.config.control_http_url.0.clone();
        self.set_http(
            &ctl_http,
            None,
            Some(200),
            Some("Microsoft Connect Test"),
            false,
            TlsErrorKind::None,
            ProxyConnectKind::None,
            Some(primary_luid),
        );
        let ctl_https = self.config.control_https_urls.clone();
        for u in &ctl_https {
            self.set_http(
                &u.0,
                None,
                Some(200),
                None,
                false,
                TlsErrorKind::None,
                ProxyConnectKind::None,
                Some(primary_luid),
            );
        }

        if self.config.mode == RunMode::Extended {
            for a in &adapters {
                self.put(
                    RequestKey::system_info(&SystemQuery::Wifi { iface: a.luid }),
                    RecordedValue::SystemData(SystemData::Wifi {
                        ssid: None,
                        rssi_dbm: Some(-55),
                        channel: Some(36),
                        location_denied: false,
                    }),
                );
                self.put(
                    RequestKey::system_info(&SystemQuery::CountersDelta { iface: a.luid }),
                    RecordedValue::SystemData(SystemData::CountersDelta {
                        errors_delta: 0,
                        errors_growing: false,
                    }),
                );
            }
            self.put(
                RequestKey::system_info(&SystemQuery::Services),
                RecordedValue::SystemData(SystemData::Services { stopped: vec![] }),
            );
            self.put(
                RequestKey::system_info(&SystemQuery::Events),
                RecordedValue::SystemData(SystemData::Events {
                    ip_conflict: false,
                    dhcp_error: false,
                    driver_error: false,
                    policy_block: false,
                }),
            );
            self.put(
                RequestKey::system_info(&SystemQuery::DomainController),
                RecordedValue::SystemData(SystemData::DomainController {
                    domain_joined: false,
                    dc_found: None,
                    dc_tcp_ok: None,
                    dc_address: None,
                }),
            );
            // MTU small & full OK
            for sz in [548u16, 1472u16] {
                self.put(
                    RequestKey::icmp_echo(&ns_platform::IcmpRequest {
                        target: ip("1.1.1.1"),
                        source_iface: self.config.selected_adapter,
                        source_ip: None,
                        payload_size: sz,
                        dont_fragment: true,
                        ttl: None,
                        timeout_ms: 1000,
                        attempt: 0,
                    }),
                    RecordedValue::IcmpReply(IcmpReply {
                        replied: true,
                        too_big: false,
                        rtt_ms: Some(2),
                        responder: Some(ip("1.1.1.1")),
                        path_iface: Some(primary_luid),
                    }),
                );
            }
            // Trace 1 hop reached
            self.put(
                RequestKey::icmp_echo(&ns_platform::IcmpRequest {
                    target: ip("1.1.1.1"),
                    source_iface: self.config.selected_adapter,
                    source_ip: None,
                    payload_size: 32,
                    dont_fragment: false,
                    ttl: Some(1),
                    timeout_ms: 800,
                    attempt: 0,
                }),
                RecordedValue::IcmpReply(IcmpReply {
                    replied: true,
                    too_big: false,
                    rtt_ms: Some(2),
                    responder: Some(ip("1.1.1.1")),
                    path_iface: Some(primary_luid),
                }),
            );
        }

        self
    }

    fn set_sys_dns(
        &mut self,
        name: &str,
        iface_index: Option<u32>,
        outcome: DnsOutcomeKind,
        addrs: Vec<SensitiveIp>,
        path_iface: Option<Luid>,
    ) {
        let rcode = Some(match outcome {
            DnsOutcomeKind::Resolved => 0,
            DnsOutcomeKind::Nxdomain => 3,
            _ => 2,
        });
        let req_a = DnsRequest {
            name: HostName(name.into()),
            record_type: DnsRecordType::A,
            server: None,
            iface_index,
            bypass_cache: true,
            timeout_ms: 4000,
            attempt: 0,
        };
        self.put(
            RequestKey::dns_query(&req_a),
            RecordedValue::DnsOutcome(DnsOutcome {
                outcome,
                rcode,
                addrs,
                path_iface,
            }),
        );
        let req_aaaa = DnsRequest {
            record_type: DnsRecordType::Aaaa,
            ..req_a
        };
        self.put(
            RequestKey::dns_query(&req_aaaa),
            RecordedValue::DnsOutcome(DnsOutcome {
                outcome,
                rcode,
                addrs: vec![],
                path_iface,
            }),
        );
    }

    fn set_direct_dns(
        &mut self,
        name: &str,
        server: &str,
        outcome: DnsOutcomeKind,
        estimated_iface: Luid,
    ) {
        let s = ip(server);
        self.put(
            RequestKey::best_interface(s.0),
            RecordedValue::Luid(estimated_iface),
        );
        let rcode = Some(if outcome == DnsOutcomeKind::Resolved {
            0
        } else {
            2
        });
        let req_a = DnsRequest {
            name: HostName(name.into()),
            record_type: DnsRecordType::A,
            server: Some(s),
            iface_index: None,
            bypass_cache: true,
            timeout_ms: 2000,
            attempt: 0,
        };
        self.put(
            RequestKey::dns_query(&req_a),
            RecordedValue::DnsOutcome(DnsOutcome {
                outcome,
                rcode,
                addrs: if outcome == DnsOutcomeKind::Resolved {
                    vec![ip("93.184.216.34")]
                } else {
                    vec![]
                },
                path_iface: None,
            }),
        );
        let req_aaaa = DnsRequest {
            record_type: DnsRecordType::Aaaa,
            ..req_a
        };
        self.put(
            RequestKey::dns_query(&req_aaaa),
            RecordedValue::DnsOutcome(DnsOutcome {
                outcome,
                rcode,
                addrs: vec![],
                path_iface: None,
            }),
        );
    }

    fn set_tcp(
        &mut self,
        dst: IpAddr,
        port: u16,
        source_iface: Option<Luid>,
        outcome: TcpResultKind,
        path_iface: Option<Luid>,
    ) {
        self.put(
            RequestKey::tcp_connect(&TcpRequest {
                target: SensitiveIp(dst),
                port,
                source_iface,
                timeout_ms: 3000,
                attempt: 0,
            }),
            RecordedValue::TcpOutcome(TcpOutcome {
                outcome,
                rtt_ms: Some(5),
                path_iface,
                local_ip: None,
            }),
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn set_http(
        &mut self,
        url: &str,
        via_proxy: Option<&str>,
        status_code: Option<u16>,
        body: Option<&str>,
        redirect: bool,
        tls_error: TlsErrorKind,
        proxy_connect: ProxyConnectKind,
        path_iface: Option<Luid>,
    ) {
        let via = via_proxy.map(|p| UrlValue(p.into()));
        let key = RequestKey::http_get(&ns_platform::HttpRequest {
            url: UrlValue(url.into()),
            via_proxy: via,
            timeout_ms: 8000,
            attempt: 0,
        });
        self.put(
            key,
            RecordedValue::HttpOutcome(HttpOutcome {
                status_code,
                body: body.map(str::to_owned),
                redirect,
                location_header: None,
                date_skew_s: Some(0),
                tls_error,
                proxy_connect,
                path_iface,
                local_ip: None,
                remote_ip: None,
            }),
        );
    }

    fn set_all_gw_icmp(&mut self, iface: Luid, gw: &str, src: &str, replied: bool, count: u8) {
        for att in 0..count {
            self.put(
                RequestKey::icmp_echo(&ns_platform::IcmpRequest {
                    target: ip(gw),
                    source_iface: Some(iface),
                    source_ip: Some(ip(src)),
                    payload_size: 32,
                    dont_fragment: false,
                    ttl: None,
                    timeout_ms: 1000,
                    attempt: att,
                }),
                RecordedValue::IcmpReply(IcmpReply {
                    replied,
                    too_big: false,
                    rtt_ms: if replied { Some(1) } else { None },
                    responder: if replied { Some(ip(gw)) } else { None },
                    path_iface: Some(iface),
                }),
            );
        }
    }

    fn set_all_ctrl_tcp(&mut self, outcome: TcpResultKind, path_iface: Option<Luid>) {
        let v4s = self.config.ipv4_targets.clone();
        for t in v4s {
            self.set_tcp(t.0, 443, self.config.selected_adapter, outcome, path_iface);
        }
    }

    fn set_all_ctrl_dns(
        &mut self,
        if_idx: Option<u32>,
        outcome: DnsOutcomeKind,
        path_iface: Option<Luid>,
    ) {
        let names = self.config.dns_names.clone();
        for n in names {
            self.set_sys_dns(&n.0, if_idx, outcome, vec![], path_iface);
        }
    }

    fn build(self) -> RecordingFile {
        RecordingFile {
            schema_version: RECORD_SCHEMA_VERSION,
            config: self.config,
            cancelled_at_start: self.cancelled_at_start,
            cancelled: false,
            entries: self.map.into_values().collect(),
        }
    }
}

fn std_neighbor(luid: u64, gw: &str, state: NeighborState) -> NeighborEntry {
    NeighborEntry {
        iface: Luid(luid),
        ip: ip(gw),
        mac: None,
        state,
    }
}

fn build_all_fixtures() -> Vec<(String, RecordingFile, ExpectedFixture)> {
    let mut out = Vec::new();
    let std_eth = || RecBuilder::eth_adapter(1, 1, "192.168.1.10", "192.168.1.1", "192.168.1.1");
    let std_neigh = || vec![std_neighbor(1, "192.168.1.1", NeighborState::Reachable)];

    // T01: Исправная сеть
    {
        let rec = RecBuilder::new(DiagConfig::default_for(Scenario::Internet))
            .with_defaults(vec![std_eth()], std_neigh())
            .build();
        out.push((
            "T01".into(),
            rec,
            ExpectedFixture {
                id: "T01".into(),
                status: OverallStatus::Confirmed,
                reach: None,
                active: vec![],
                refuted: vec![],
                consequences: vec![],
                absent: vec![],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T02: Ethernet отключён, Wi-Fi работает
    {
        let mut eth = RecBuilder::eth_adapter(1, 1, "0.0.0.0", "", "");
        eth.admin_up = false;
        eth.oper_up = false;
        eth.media_up = false;
        let wifi = RecBuilder::eth_adapter(2, 2, "192.168.1.20", "192.168.1.1", "192.168.1.1");
        let rec = RecBuilder::new(DiagConfig::default_for(Scenario::Internet))
            .with_defaults(
                vec![eth, wifi],
                vec![std_neighbor(2, "192.168.1.1", NeighborState::Reachable)],
            )
            .build();
        out.push((
            "T02".into(),
            rec,
            ExpectedFixture {
                id: "T02".into(),
                status: OverallStatus::Confirmed,
                reach: None,
                active: vec![],
                refuted: vec![],
                consequences: vec![],
                absent: vec![RuleId::H02],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T03: Нет связи на выбранном адаптере → H02 высокая, зависимые следствия
    {
        let mut cfg = DiagConfig::default_for(Scenario::Internet);
        cfg.selected_adapter = Some(Luid(1));
        let mut eth = std_eth();
        eth.oper_up = false;
        eth.media_up = false;
        let mut b = RecBuilder::new(cfg).with_defaults(vec![eth], std_neigh());
        b.set_all_gw_icmp(Luid(1), "192.168.1.1", "192.168.1.10", false, 3);
        b.set_all_ctrl_tcp(TcpResultKind::Unreachable, Some(Luid(1)));
        b.set_all_ctrl_dns(Some(1), DnsOutcomeKind::Timeout, Some(Luid(1)));
        b.set_direct_dns(
            "www.msftconnecttest.com",
            "192.168.1.1",
            DnsOutcomeKind::Timeout,
            Luid(1),
        );
        b.put(
            RequestKey::best_route(addr("1.1.1.1"), Some(Luid(1))),
            RecordedValue::Err(OsError::new("best_route", 1168, OsErrorKind::NotFound)),
        );
        out.push((
            "T03".into(),
            b.build(),
            ExpectedFixture {
                id: "T03".into(),
                status: OverallStatus::ProblemsFound,
                reach: None,
                active: vec![ExpectedHypothesis {
                    id: RuleId::H02,
                    confidence: Confidence::High,
                }],
                refuted: vec![],
                consequences: vec![RuleId::H06],
                absent: vec![],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T04: DHCP + APIPA → H03 высокая, H06 следствие
    {
        let mut eth = RecBuilder::eth_adapter(1, 1, "169.254.10.20", "", "");
        eth.lease_valid = Some(false);
        let mut b = RecBuilder::new(DiagConfig::default_for(Scenario::Internet))
            .with_defaults(vec![eth], vec![]);
        b.put(
            RequestKey::best_route(addr("1.1.1.1"), None),
            RecordedValue::Err(OsError::new("best_route", 1168, OsErrorKind::NotFound)),
        );
        b.set_all_ctrl_tcp(TcpResultKind::Unreachable, Some(Luid(1)));
        b.set_all_ctrl_dns(None, DnsOutcomeKind::Timeout, Some(Luid(1)));
        out.push((
            "T04".into(),
            b.build(),
            ExpectedFixture {
                id: "T04".into(),
                status: OverallStatus::ProblemsFound,
                reach: None,
                active: vec![ExpectedHypothesis {
                    id: RuleId::H03,
                    confidence: Confidence::High,
                }],
                refuted: vec![],
                consequences: vec![RuleId::H06],
                absent: vec![],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T05: Статический IP без DHCP → подтверждено
    {
        let mut eth = std_eth();
        eth.dhcp_on = false;
        eth.lease_valid = None;
        let rec = RecBuilder::new(DiagConfig::default_for(Scenario::Internet))
            .with_defaults(vec![eth], std_neigh())
            .build();
        out.push((
            "T05".into(),
            rec,
            ExpectedFixture {
                id: "T05".into(),
                status: OverallStatus::Confirmed,
                reach: None,
                active: vec![],
                refuted: vec![],
                consequences: vec![],
                absent: vec![RuleId::H03],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T06: lan без Интернета → подтверждено, H08 нет
    {
        let cfg = DiagConfig::default_for(Scenario::Lan);
        let mut b = RecBuilder::new(cfg).with_defaults(vec![std_eth()], std_neigh());
        b.put(
            RequestKey::best_route(addr("192.168.1.1"), None),
            RecordedValue::Route(Route {
                iface: Luid(1),
                destination: ip("192.168.1.0"),
                prefix_len: 24,
                next_hop: Some(ip("192.168.1.1")),
                metric: 25,
                via_tunnel: false,
                gw_in_prefix: Some(true),
            }),
        );
        b.set_direct_dns(
            "corp.local",
            "192.168.1.1",
            DnsOutcomeKind::Resolved,
            Luid(1),
        );
        out.push((
            "T06".into(),
            b.build(),
            ExpectedFixture {
                id: "T06".into(),
                status: OverallStatus::Confirmed,
                reach: None,
                active: vec![],
                refuted: vec![],
                consequences: vec![],
                absent: vec![RuleId::H08],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T07: Шлюз молчит на ICMP, HTTPS работает → H05 отклонена, подтверждено
    {
        let mut b = RecBuilder::new(DiagConfig::default_for(Scenario::Internet))
            .with_defaults(vec![std_eth()], std_neigh());
        b.set_all_gw_icmp(Luid(1), "192.168.1.1", "192.168.1.10", false, 3);
        out.push((
            "T07".into(),
            b.build(),
            ExpectedFixture {
                id: "T07".into(),
                status: OverallStatus::Confirmed,
                reach: None,
                active: vec![],
                refuted: vec![RuleId::H05],
                consequences: vec![],
                absent: vec![RuleId::H05],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T08: Имя цели даёт NXDOMAIN → H22 высокая, H09 нет
    {
        let mut cfg = DiagConfig::default_for(Scenario::Resource);
        cfg.target = Some(TargetSpec::parse("nosuch.example.com").unwrap());
        let mut b = RecBuilder::new(cfg).with_defaults(vec![std_eth()], std_neigh());
        b.set_sys_dns(
            "nosuch.example.com",
            None,
            DnsOutcomeKind::Nxdomain,
            vec![],
            Some(Luid(1)),
        );
        out.push((
            "T08".into(),
            b.build(),
            ExpectedFixture {
                id: "T08".into(),
                status: OverallStatus::ProblemsFound,
                reach: Some(ReachLevel::None),
                active: vec![ExpectedHypothesis {
                    id: RuleId::H22,
                    confidence: Confidence::High,
                }],
                refuted: vec![],
                consequences: vec![],
                absent: vec![RuleId::H09],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T09: DNS молчит, TCP по IP работает → H09 высокая, H08 нет
    {
        let mut b = RecBuilder::new(DiagConfig::default_for(Scenario::Internet))
            .with_defaults(vec![std_eth()], std_neigh());
        b.set_all_ctrl_dns(None, DnsOutcomeKind::Timeout, Some(Luid(1)));
        b.set_direct_dns(
            "www.msftconnecttest.com",
            "192.168.1.1",
            DnsOutcomeKind::Timeout,
            Luid(1),
        );
        b.set_http(
            "http://www.msftconnecttest.com/connecttest.txt",
            None,
            None,
            None,
            false,
            TlsErrorKind::None,
            ProxyConnectKind::None,
            Some(Luid(1)),
        );
        out.push((
            "T09".into(),
            b.build(),
            ExpectedFixture {
                id: "T09".into(),
                status: OverallStatus::ProblemsFound,
                reach: None,
                active: vec![ExpectedHypothesis {
                    id: RuleId::H09,
                    confidence: Confidence::High,
                }],
                refuted: vec![],
                consequences: vec![],
                absent: vec![RuleId::H08],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T10: VPN активен и работает → гипотез нет
    {
        let vpn = RecBuilder::vpn_adapter(10, 10, "172.19.0.1", "172.19.0.2");
        let rec = RecBuilder::new(DiagConfig::default_for(Scenario::Vpn))
            .with_defaults(vec![vpn], vec![])
            .build();
        out.push((
            "T10".into(),
            rec,
            ExpectedFixture {
                id: "T10".into(),
                status: OverallStatus::Confirmed,
                reach: None,
                active: vec![],
                refuted: vec![],
                consequences: vec![],
                absent: vec![RuleId::H07],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T11: Маршрут через VPN, внешние цели не отвечают → H07 средняя, H08 нет
    {
        let vpn = RecBuilder::vpn_adapter(10, 10, "172.19.0.1", "172.19.0.2");
        let mut b = RecBuilder::new(DiagConfig::default_for(Scenario::Vpn))
            .with_defaults(vec![vpn], vec![]);
        b.set_all_ctrl_tcp(TcpResultKind::Timeout, Some(Luid(10)));
        b.set_http(
            "http://www.msftconnecttest.com/connecttest.txt",
            None,
            None,
            None,
            false,
            TlsErrorKind::None,
            ProxyConnectKind::None,
            Some(Luid(10)),
        );
        b.set_http(
            "https://ya.ru/",
            None,
            None,
            None,
            false,
            TlsErrorKind::None,
            ProxyConnectKind::None,
            Some(Luid(10)),
        );
        b.set_http(
            "https://www.microsoft.com/",
            None,
            None,
            None,
            false,
            TlsErrorKind::None,
            ProxyConnectKind::None,
            Some(Luid(10)),
        );
        out.push((
            "T11".into(),
            b.build(),
            ExpectedFixture {
                id: "T11".into(),
                status: OverallStatus::ProblemsFound,
                reach: None,
                active: vec![ExpectedHypothesis {
                    id: RuleId::H07,
                    confidence: Confidence::Medium,
                }],
                refuted: vec![],
                consequences: vec![],
                absent: vec![RuleId::H08],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T12: Прокси обязателен и работает → подтверждено, H08 и H11 нет
    {
        let mut b = RecBuilder::new(DiagConfig::default_for(Scenario::Internet))
            .with_defaults(vec![std_eth()], std_neigh());
        b.put(
            RequestKey::proxy_config(),
            RecordedValue::ProxyConfig(ProxyConfig {
                proxy: Some(HostName("proxy.corp.local".into())),
                proxy_port: Some(8080),
                proxy_required: true,
                ..Default::default()
            }),
        );
        b.set_all_ctrl_tcp(TcpResultKind::Timeout, Some(Luid(1)));
        b.set_http(
            "http://www.msftconnecttest.com/connecttest.txt",
            Some("http://proxy.corp.local:8080"),
            Some(200),
            Some("Microsoft Connect Test"),
            false,
            TlsErrorKind::None,
            ProxyConnectKind::Ok,
            Some(Luid(1)),
        );
        b.set_http(
            "https://ya.ru/",
            Some("http://proxy.corp.local:8080"),
            Some(200),
            None,
            false,
            TlsErrorKind::None,
            ProxyConnectKind::Ok,
            Some(Luid(1)),
        );
        b.set_http(
            "https://www.microsoft.com/",
            Some("http://proxy.corp.local:8080"),
            Some(200),
            None,
            false,
            TlsErrorKind::None,
            ProxyConnectKind::Ok,
            Some(Luid(1)),
        );
        out.push((
            "T12".into(),
            b.build(),
            ExpectedFixture {
                id: "T12".into(),
                status: OverallStatus::Confirmed,
                reach: None,
                active: vec![],
                refuted: vec![RuleId::H11],
                consequences: vec![],
                absent: vec![RuleId::H08, RuleId::H11],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T13: Прокси недоступен → H11 высокая, H08 нет
    {
        let mut b = RecBuilder::new(DiagConfig::default_for(Scenario::Internet))
            .with_defaults(vec![std_eth()], std_neigh());
        b.put(
            RequestKey::proxy_config(),
            RecordedValue::ProxyConfig(ProxyConfig {
                proxy: Some(HostName("proxy.corp.local".into())),
                proxy_port: Some(8080),
                proxy_required: true,
                ..Default::default()
            }),
        );
        b.set_http(
            "http://www.msftconnecttest.com/connecttest.txt",
            Some("http://proxy.corp.local:8080"),
            None,
            None,
            false,
            TlsErrorKind::None,
            ProxyConnectKind::Refused,
            Some(Luid(1)),
        );
        b.set_http(
            "https://ya.ru/",
            Some("http://proxy.corp.local:8080"),
            None,
            None,
            false,
            TlsErrorKind::None,
            ProxyConnectKind::Refused,
            Some(Luid(1)),
        );
        b.set_http(
            "https://www.microsoft.com/",
            Some("http://proxy.corp.local:8080"),
            None,
            None,
            false,
            TlsErrorKind::None,
            ProxyConnectKind::Refused,
            Some(Luid(1)),
        );
        out.push((
            "T13".into(),
            b.build(),
            ExpectedFixture {
                id: "T13".into(),
                status: OverallStatus::ProblemsFound,
                reach: None,
                active: vec![ExpectedHypothesis {
                    id: RuleId::H11,
                    confidence: Confidence::High,
                }],
                refuted: vec![],
                consequences: vec![],
                absent: vec![RuleId::H08],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T14: Нет глобального IPv6 → H18 нет
    {
        let rec = RecBuilder::new(DiagConfig::default_for(Scenario::Internet))
            .with_defaults(vec![std_eth()], std_neigh())
            .build();
        out.push((
            "T14".into(),
            rec,
            ExpectedFixture {
                id: "T14".into(),
                status: OverallStatus::Confirmed,
                reach: None,
                active: vec![],
                refuted: vec![],
                consequences: vec![],
                absent: vec![RuleId::H18],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T15: Недоверенный CA → H13 высокая
    {
        let mut cfg = DiagConfig::default_for(Scenario::Resource);
        cfg.target = Some(TargetSpec::parse("https://self-signed.example/").unwrap());
        let mut b = RecBuilder::new(cfg).with_defaults(vec![std_eth()], std_neigh());
        b.set_sys_dns(
            "self-signed.example",
            None,
            DnsOutcomeKind::Resolved,
            vec![ip("203.0.113.10")],
            Some(Luid(1)),
        );
        b.put(
            RequestKey::best_route(addr("203.0.113.10"), None),
            RecordedValue::Route(Route {
                iface: Luid(1),
                destination: ip("0.0.0.0"),
                prefix_len: 0,
                next_hop: Some(ip("192.168.1.1")),
                metric: 25,
                via_tunnel: false,
                gw_in_prefix: Some(true),
            }),
        );
        b.set_tcp(
            addr("203.0.113.10"),
            443,
            None,
            TcpResultKind::Ok,
            Some(Luid(1)),
        );
        b.set_http(
            "https://self-signed.example/",
            None,
            None,
            None,
            false,
            TlsErrorKind::Ca,
            ProxyConnectKind::None,
            Some(Luid(1)),
        );
        out.push((
            "T15".into(),
            b.build(),
            ExpectedFixture {
                id: "T15".into(),
                status: OverallStatus::ProblemsFound,
                reach: None,
                active: vec![ExpectedHypothesis {
                    id: RuleId::H13,
                    confidence: Confidence::High,
                }],
                refuted: vec![],
                consequences: vec![],
                absent: vec![],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T16: ICMP для MTU заблокирован → H17 нет
    {
        let mut cfg = DiagConfig::default_for(Scenario::Internet);
        cfg.mode = RunMode::Extended;
        let mut b = RecBuilder::new(cfg).with_defaults(vec![std_eth()], std_neigh());
        b.set_direct_dns(
            "www.msftconnecttest.com",
            "192.168.1.1",
            DnsOutcomeKind::Resolved,
            Luid(1),
        );
        b.put(
            RequestKey::icmp_echo(&ns_platform::IcmpRequest {
                target: ip("1.1.1.1"),
                source_iface: None,
                source_ip: None,
                payload_size: 548,
                dont_fragment: true,
                ttl: None,
                timeout_ms: 1000,
                attempt: 0,
            }),
            RecordedValue::IcmpReply(IcmpReply {
                replied: false,
                too_big: false,
                rtt_ms: None,
                responder: None,
                path_iface: Some(Luid(1)),
            }),
        );
        out.push((
            "T16".into(),
            b.build(),
            ExpectedFixture {
                id: "T16".into(),
                status: OverallStatus::Confirmed,
                reach: None,
                active: vec![],
                refuted: vec![],
                consequences: vec![],
                absent: vec![RuleId::H17],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T17: API сведений о драйвере (C03) недоступен → Unavailable, отчёт сформирован
    {
        let mut b = RecBuilder::new(DiagConfig::default_for(Scenario::Internet))
            .with_defaults(vec![std_eth()], std_neigh());
        b.put(
            RequestKey::system_info(&SystemQuery::DeviceStates),
            RecordedValue::Err(OsError::new(
                "SetupDiGetClassDevsW",
                5,
                OsErrorKind::AccessDenied,
            )),
        );
        out.push((
            "T17".into(),
            b.build(),
            ExpectedFixture {
                id: "T17".into(),
                status: OverallStatus::Confirmed,
                reach: None,
                active: vec![],
                refuted: vec![],
                consequences: vec![],
                absent: vec![RuleId::H01],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T18: Отказывает один ресурс (refused) → H12 высокая, H08 нет
    {
        let mut cfg = DiagConfig::default_for(Scenario::Resource);
        cfg.target = Some(TargetSpec::parse("203.0.113.20:8443").unwrap());
        let mut b = RecBuilder::new(cfg).with_defaults(vec![std_eth()], std_neigh());
        b.put(
            RequestKey::best_route(addr("203.0.113.20"), None),
            RecordedValue::Route(Route {
                iface: Luid(1),
                destination: ip("0.0.0.0"),
                prefix_len: 0,
                next_hop: Some(ip("192.168.1.1")),
                metric: 25,
                via_tunnel: false,
                gw_in_prefix: Some(true),
            }),
        );
        b.set_tcp(
            addr("203.0.113.20"),
            8443,
            None,
            TcpResultKind::Refused,
            Some(Luid(1)),
        );
        out.push((
            "T18".into(),
            b.build(),
            ExpectedFixture {
                id: "T18".into(),
                status: OverallStatus::ProblemsFound,
                reach: Some(ReachLevel::Host),
                active: vec![ExpectedHypothesis {
                    id: RuleId::H12,
                    confidence: Confidence::High,
                }],
                refuted: vec![],
                consequences: vec![],
                absent: vec![RuleId::H08],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T19: Расширенный режим: молчит один из двух DNS, цель refused → H10 и H12
    {
        let mut cfg = DiagConfig::default_for(Scenario::Resource);
        cfg.mode = RunMode::Extended;
        cfg.target = Some(TargetSpec::parse("203.0.113.20:8443").unwrap());
        let mut eth = std_eth();
        eth.dns_servers = vec![ip("192.168.1.1"), ip("192.168.1.2")];
        let mut b = RecBuilder::new(cfg).with_defaults(vec![eth], std_neigh());
        b.put(
            RequestKey::best_route(addr("203.0.113.20"), None),
            RecordedValue::Route(Route {
                iface: Luid(1),
                destination: ip("0.0.0.0"),
                prefix_len: 0,
                next_hop: Some(ip("192.168.1.1")),
                metric: 25,
                via_tunnel: false,
                gw_in_prefix: Some(true),
            }),
        );
        b.set_tcp(
            addr("203.0.113.20"),
            8443,
            None,
            TcpResultKind::Refused,
            Some(Luid(1)),
        );
        b.set_direct_dns(
            "www.msftconnecttest.com",
            "192.168.1.1",
            DnsOutcomeKind::Resolved,
            Luid(1),
        );
        b.set_direct_dns(
            "www.msftconnecttest.com",
            "192.168.1.2",
            DnsOutcomeKind::Timeout,
            Luid(1),
        );
        b.put(
            RequestKey::icmp_echo(&ns_platform::IcmpRequest {
                target: ip("203.0.113.20"),
                source_iface: None,
                source_ip: None,
                payload_size: 548,
                dont_fragment: true,
                ttl: None,
                timeout_ms: 1000,
                attempt: 0,
            }),
            RecordedValue::IcmpReply(IcmpReply {
                replied: true,
                too_big: false,
                rtt_ms: Some(2),
                responder: Some(ip("203.0.113.20")),
                path_iface: Some(Luid(1)),
            }),
        );
        b.put(
            RequestKey::icmp_echo(&ns_platform::IcmpRequest {
                target: ip("203.0.113.20"),
                source_iface: None,
                source_ip: None,
                payload_size: 1472,
                dont_fragment: true,
                ttl: None,
                timeout_ms: 1000,
                attempt: 0,
            }),
            RecordedValue::IcmpReply(IcmpReply {
                replied: true,
                too_big: false,
                rtt_ms: Some(2),
                responder: Some(ip("203.0.113.20")),
                path_iface: Some(Luid(1)),
            }),
        );
        b.put(
            RequestKey::icmp_echo(&ns_platform::IcmpRequest {
                target: ip("203.0.113.20"),
                source_iface: None,
                source_ip: None,
                payload_size: 32,
                dont_fragment: false,
                ttl: Some(1),
                timeout_ms: 800,
                attempt: 0,
            }),
            RecordedValue::IcmpReply(IcmpReply {
                replied: true,
                too_big: false,
                rtt_ms: Some(2),
                responder: Some(ip("203.0.113.20")),
                path_iface: Some(Luid(1)),
            }),
        );
        out.push((
            "T19".into(),
            b.build(),
            ExpectedFixture {
                id: "T19".into(),
                status: OverallStatus::ProblemsFound,
                reach: Some(ReachLevel::Host),
                active: vec![
                    ExpectedHypothesis {
                        id: RuleId::H10,
                        confidence: Confidence::High,
                    },
                    ExpectedHypothesis {
                        id: RuleId::H12,
                        confidence: Confidence::High,
                    },
                ],
                refuted: vec![],
                consequences: vec![],
                absent: vec![],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T20: Внешние проверки выключены (включая PAC!) → ни одного вызова вне политики, отмечено в отчёте
    {
        let mut cfg = DiagConfig::default_for(Scenario::Internet);
        cfg.no_external = true;
        let mut b = RecBuilder::new(cfg).with_defaults(vec![std_eth()], std_neigh());
        b.put(
            RequestKey::proxy_config(),
            RecordedValue::ProxyConfig(ProxyConfig {
                auto_detect: true,
                pac_url: Some(UrlValue("http://wpad.corp.local/wpad.dat".into())),
                ..Default::default()
            }),
        );
        b.put(
            RequestKey::best_route(addr("192.168.1.1"), None),
            RecordedValue::Route(Route {
                iface: Luid(1),
                destination: ip("192.168.1.0"),
                prefix_len: 24,
                next_hop: Some(ip("192.168.1.1")),
                metric: 25,
                via_tunnel: false,
                gw_in_prefix: Some(true),
            }),
        );
        b.set_direct_dns(
            "corp.local",
            "192.168.1.1",
            DnsOutcomeKind::Resolved,
            Luid(1),
        );
        out.push((
            "T20".into(),
            b.build(),
            ExpectedFixture {
                id: "T20".into(),
                status: OverallStatus::InsufficientData,
                reach: None,
                active: vec![],
                refuted: vec![],
                consequences: vec![],
                absent: vec![RuleId::H08],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: Some(ns_model::MsgKey::LimitationNoExternal),
            },
        ));
    }

    // T21: Отмена → частичный отчёт, недостаточно данных
    {
        let mut b = RecBuilder::new(DiagConfig::default_for(Scenario::Internet))
            .with_defaults(vec![std_eth()], std_neigh());
        b.cancelled_at_start = true;
        out.push((
            "T21".into(),
            b.build(),
            ExpectedFixture {
                id: "T21".into(),
                status: OverallStatus::InsufficientData,
                reach: None,
                active: vec![],
                refuted: vec![],
                consequences: vec![],
                absent: vec![],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T22: Duplicate у адреса → H04 высокая
    {
        let mut eth = std_eth();
        eth.addresses[0].dad_state = DadState::Duplicate;
        let rec = RecBuilder::new(DiagConfig::default_for(Scenario::Internet))
            .with_defaults(vec![eth], std_neigh())
            .build();
        out.push((
            "T22".into(),
            rec,
            ExpectedFixture {
                id: "T22".into(),
                status: OverallStatus::ProblemsFound,
                reach: None,
                active: vec![ExpectedHypothesis {
                    id: RuleId::H04,
                    confidence: Confidence::Medium,
                }],
                refuted: vec![],
                consequences: vec![],
                absent: vec![],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T23: Редирект контрольного HTTP → H14 средняя
    {
        let mut b = RecBuilder::new(DiagConfig::default_for(Scenario::Internet))
            .with_defaults(vec![std_eth()], std_neigh());
        b.set_http(
            "http://www.msftconnecttest.com/connecttest.txt",
            None,
            Some(302),
            None,
            true,
            TlsErrorKind::None,
            ProxyConnectKind::None,
            Some(Luid(1)),
        );
        out.push((
            "T23".into(),
            b.build(),
            ExpectedFixture {
                id: "T23".into(),
                status: OverallStatus::ProblemsFound,
                reach: None,
                active: vec![ExpectedHypothesis {
                    id: RuleId::H14,
                    confidence: Confidence::Medium,
                }],
                refuted: vec![],
                consequences: vec![],
                absent: vec![],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T24: Только NCSI сообщает «нет Интернета» → H19 (подтверждено!)
    {
        let mut b = RecBuilder::new(DiagConfig::default_for(Scenario::Internet))
            .with_defaults(vec![std_eth()], std_neigh());
        b.put(
            RequestKey::system_info(&SystemQuery::Ncsi),
            RecordedValue::SystemData(SystemData::Ncsi {
                states: vec![(Luid(1), false)],
            }),
        );
        out.push((
            "T24".into(),
            b.build(),
            ExpectedFixture {
                id: "T24".into(),
                status: OverallStatus::Confirmed,
                reach: None,
                active: vec![ExpectedHypothesis {
                    id: RuleId::H19,
                    confidence: Confidence::High,
                }],
                refuted: vec![],
                consequences: vec![],
                absent: vec![],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T25: Шлюз доступен, все внешние TCP и HTTP не проходят → H08 высокая
    {
        let mut b = RecBuilder::new(DiagConfig::default_for(Scenario::Internet))
            .with_defaults(vec![std_eth()], std_neigh());
        b.set_all_ctrl_tcp(TcpResultKind::Timeout, Some(Luid(1)));
        b.set_http(
            "http://www.msftconnecttest.com/connecttest.txt",
            None,
            None,
            None,
            false,
            TlsErrorKind::None,
            ProxyConnectKind::None,
            Some(Luid(1)),
        );
        b.set_http(
            "https://ya.ru/",
            None,
            None,
            None,
            false,
            TlsErrorKind::None,
            ProxyConnectKind::None,
            Some(Luid(1)),
        );
        b.set_http(
            "https://www.microsoft.com/",
            None,
            None,
            None,
            false,
            TlsErrorKind::None,
            ProxyConnectKind::None,
            Some(Luid(1)),
        );
        out.push((
            "T25".into(),
            b.build(),
            ExpectedFixture {
                id: "T25".into(),
                status: OverallStatus::ProblemsFound,
                reach: None,
                active: vec![ExpectedHypothesis {
                    id: RuleId::H08,
                    confidence: Confidence::High,
                }],
                refuted: vec![],
                consequences: vec![],
                absent: vec![],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T26: Домен-контроллер не найден → H21 средняя
    {
        let mut cfg = DiagConfig::default_for(Scenario::Lan);
        cfg.mode = RunMode::Extended;
        let mut b = RecBuilder::new(cfg).with_defaults(vec![std_eth()], std_neigh());
        b.put(
            RequestKey::best_route(addr("192.168.1.1"), None),
            RecordedValue::Route(Route {
                iface: Luid(1),
                destination: ip("192.168.1.0"),
                prefix_len: 24,
                next_hop: Some(ip("192.168.1.1")),
                metric: 25,
                via_tunnel: false,
                gw_in_prefix: Some(true),
            }),
        );
        b.set_direct_dns(
            "corp.local",
            "192.168.1.1",
            DnsOutcomeKind::Resolved,
            Luid(1),
        );
        b.put(
            RequestKey::system_info(&SystemQuery::DomainController),
            RecordedValue::SystemData(SystemData::DomainController {
                domain_joined: true,
                dc_found: Some(false),
                dc_tcp_ok: None,
                dc_address: None,
            }),
        );
        out.push((
            "T26".into(),
            b.build(),
            ExpectedFixture {
                id: "T26".into(),
                status: OverallStatus::ProblemsFound,
                reach: None,
                active: vec![ExpectedHypothesis {
                    id: RuleId::H21,
                    confidence: Confidence::Medium,
                }],
                refuted: vec![],
                consequences: vec![],
                absent: vec![],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T27: Выбран Ethernet: шлюз не отвечает на ARP, по Wi-Fi всё работает → H05 высокая для Ethernet
    {
        let mut cfg = DiagConfig::default_for(Scenario::Internet);
        cfg.selected_adapter = Some(Luid(1));
        let eth = std_eth();
        let wifi = RecBuilder::eth_adapter(2, 2, "192.168.2.20", "192.168.2.1", "192.168.2.1");
        let mut b = RecBuilder::new(cfg).with_defaults(
            vec![eth, wifi],
            vec![
                std_neighbor(1, "192.168.1.1", NeighborState::Unreachable),
                std_neighbor(2, "192.168.2.1", NeighborState::Reachable),
            ],
        );
        b.set_all_gw_icmp(Luid(1), "192.168.1.1", "192.168.1.10", false, 3);
        // Контрольные проверки прошли по Wi-Fi (Luid 2) — не должны отклонять H05 для Ethernet (Luid 1)!
        b.set_all_ctrl_tcp(TcpResultKind::Ok, Some(Luid(2)));
        b.set_all_ctrl_dns(Some(1), DnsOutcomeKind::Resolved, Some(Luid(2)));
        b.set_http(
            "http://www.msftconnecttest.com/connecttest.txt",
            None,
            Some(200),
            Some("Microsoft Connect Test"),
            false,
            TlsErrorKind::None,
            ProxyConnectKind::None,
            Some(Luid(2)),
        );
        out.push((
            "T27".into(),
            b.build(),
            ExpectedFixture {
                id: "T27".into(),
                status: OverallStatus::ProblemsFound,
                reach: None,
                active: vec![ExpectedHypothesis {
                    id: RuleId::H05,
                    confidence: Confidence::High,
                }],
                refuted: vec![],
                consequences: vec![],
                absent: vec![],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T28: Две IP-пробы не прошли, третья не выполнена, контрольный HTTP не прошёл → H08 нет, недостаточно данных
    {
        let mut b = RecBuilder::new(DiagConfig::default_for(Scenario::Internet))
            .with_defaults(vec![std_eth()], std_neigh());
        b.set_tcp(
            addr("1.1.1.1"),
            443,
            None,
            TcpResultKind::Timeout,
            Some(Luid(1)),
        );
        b.set_tcp(
            addr("8.8.8.8"),
            443,
            None,
            TcpResultKind::Timeout,
            Some(Luid(1)),
        );
        // Третья цель 77.88.88.8 намеренно удаляется из записи (Unavailable / не выполнена).
        b.map.remove(&RequestKey::tcp_connect(&TcpRequest {
            target: ip("77.88.88.8"),
            port: 443,
            source_iface: None,
            timeout_ms: 3000,
            attempt: 0,
        }));
        b.set_http(
            "http://www.msftconnecttest.com/connecttest.txt",
            None,
            None,
            None,
            false,
            TlsErrorKind::None,
            ProxyConnectKind::None,
            Some(Luid(1)),
        );
        out.push((
            "T28".into(),
            b.build(),
            ExpectedFixture {
                id: "T28".into(),
                status: OverallStatus::InsufficientData,
                reach: None,
                active: vec![],
                refuted: vec![],
                consequences: vec![],
                absent: vec![RuleId::H08],
                zero_policy_violations: true,
                allow_missing_keys: true,
                must_contain_limitation: None,
            },
        ));
    }

    // T29: Изолированная сеть без шлюза, статические адреса, цель отвечает → подтверждено; H05, H06, H08 нет
    {
        let mut cfg = DiagConfig::default_for(Scenario::Lan);
        cfg.target = Some(TargetSpec::parse("192.168.1.50").unwrap());
        let mut eth = RecBuilder::eth_adapter(1, 1, "192.168.1.10", "", "");
        eth.dhcp_on = false;
        eth.lease_valid = None;
        let mut b = RecBuilder::new(cfg).with_defaults(vec![eth], vec![]);
        b.put(
            RequestKey::best_route(addr("192.168.1.50"), None),
            RecordedValue::Route(Route {
                iface: Luid(1),
                destination: ip("192.168.1.0"),
                prefix_len: 24,
                next_hop: None,
                metric: 25,
                via_tunnel: false,
                gw_in_prefix: None,
            }),
        );
        for att in 0..3 {
            b.put(
                RequestKey::icmp_echo(&ns_platform::IcmpRequest {
                    target: ip("192.168.1.50"),
                    source_iface: None,
                    source_ip: None,
                    payload_size: 32,
                    dont_fragment: false,
                    ttl: None,
                    timeout_ms: 1000,
                    attempt: att,
                }),
                RecordedValue::IcmpReply(IcmpReply {
                    replied: true,
                    too_big: false,
                    rtt_ms: Some(1),
                    responder: Some(ip("192.168.1.50")),
                    path_iface: Some(Luid(1)),
                }),
            );
        }
        b.set_tcp(
            addr("192.168.1.50"),
            443,
            None,
            TcpResultKind::Ok,
            Some(Luid(1)),
        );
        out.push((
            "T29".into(),
            b.build(),
            ExpectedFixture {
                id: "T29".into(),
                status: OverallStatus::Confirmed,
                reach: Some(ReachLevel::Service),
                active: vec![],
                refuted: vec![],
                consequences: vec![],
                absent: vec![RuleId::H05, RuleId::H06, RuleId::H08],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T30: Обязательный прокси отвечает 407, прямые соединения запрещены политикой → H11 низкая; H08, H15 нет; недостаточно данных
    {
        let mut b = RecBuilder::new(DiagConfig::default_for(Scenario::Internet))
            .with_defaults(vec![std_eth()], std_neigh());
        b.put(
            RequestKey::proxy_config(),
            RecordedValue::ProxyConfig(ProxyConfig {
                proxy: Some(HostName("proxy.corp.local".into())),
                proxy_port: Some(8080),
                proxy_required: true,
                ..Default::default()
            }),
        );
        b.set_all_ctrl_tcp(TcpResultKind::Denied, Some(Luid(1)));
        b.set_http(
            "http://www.msftconnecttest.com/connecttest.txt",
            Some("http://proxy.corp.local:8080"),
            Some(407),
            None,
            false,
            TlsErrorKind::None,
            ProxyConnectKind::Ok,
            Some(Luid(1)),
        );
        b.set_http(
            "https://ya.ru/",
            Some("http://proxy.corp.local:8080"),
            Some(407),
            None,
            false,
            TlsErrorKind::None,
            ProxyConnectKind::Ok,
            Some(Luid(1)),
        );
        b.set_http(
            "https://www.microsoft.com/",
            Some("http://proxy.corp.local:8080"),
            Some(407),
            None,
            false,
            TlsErrorKind::None,
            ProxyConnectKind::Ok,
            Some(Luid(1)),
        );
        out.push((
            "T30".into(),
            b.build(),
            ExpectedFixture {
                id: "T30".into(),
                status: OverallStatus::InsufficientData,
                reach: None,
                active: vec![ExpectedHypothesis {
                    id: RuleId::H11,
                    confidence: Confidence::Low,
                }],
                refuted: vec![],
                consequences: vec![],
                absent: vec![RuleId::H08, RuleId::H15],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: Some(ns_model::MsgKey::LimitationProxy407NoAuth),
            },
        ));
    }

    // T31: Через VPN ресурс B — тайм-аут → H07 средняя, H12 низкая
    {
        let mut cfg = DiagConfig::default_for(Scenario::Vpn);
        cfg.target = Some(TargetSpec::parse("10.50.0.20:443").unwrap());
        let vpn = RecBuilder::vpn_adapter(10, 10, "172.19.0.1", "172.19.0.2");
        let mut b = RecBuilder::new(cfg).with_defaults(vec![vpn], vec![]);
        b.put(
            RequestKey::best_route(addr("10.50.0.20"), None),
            RecordedValue::Route(Route {
                iface: Luid(10),
                destination: ip("10.50.0.0"),
                prefix_len: 16,
                next_hop: None,
                metric: 10,
                via_tunnel: true,
                gw_in_prefix: None,
            }),
        );
        b.set_tcp(
            addr("10.50.0.20"),
            443,
            None,
            TcpResultKind::Timeout,
            Some(Luid(10)),
        );
        out.push((
            "T31".into(),
            b.build(),
            ExpectedFixture {
                id: "T31".into(),
                status: OverallStatus::ProblemsFound,
                reach: Some(ReachLevel::None),
                active: vec![
                    ExpectedHypothesis {
                        id: RuleId::H07,
                        confidence: Confidence::Medium,
                    },
                    ExpectedHypothesis {
                        id: RuleId::H12,
                        confidence: Confidence::Low,
                    },
                ],
                refuted: vec![],
                consequences: vec![],
                absent: vec![],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T32: NCSI «нет Интернета» на VPN, msftconnecttest заблокирован, сайты открываются → H19 высокая, подтверждено
    {
        let vpn = RecBuilder::vpn_adapter(10, 10, "172.19.0.1", "172.19.0.2");
        let mut b = RecBuilder::new(DiagConfig::default_for(Scenario::Vpn))
            .with_defaults(vec![vpn], vec![]);
        b.put(
            RequestKey::system_info(&SystemQuery::Ncsi),
            RecordedValue::SystemData(SystemData::Ncsi {
                states: vec![(Luid(10), false)],
            }),
        );
        b.set_http(
            "http://www.msftconnecttest.com/connecttest.txt",
            None,
            None,
            None,
            false,
            TlsErrorKind::None,
            ProxyConnectKind::None,
            Some(Luid(10)),
        );
        out.push((
            "T32".into(),
            b.build(),
            ExpectedFixture {
                id: "T32".into(),
                status: OverallStatus::Confirmed,
                reach: None,
                active: vec![ExpectedHypothesis {
                    id: RuleId::H19,
                    confidence: Confidence::High,
                }],
                refuted: vec![],
                consequences: vec![],
                absent: vec![],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T33: URL отвечает 403 → уровень «служба», H23 высокая, обнаружены проблемы
    {
        let mut cfg = DiagConfig::default_for(Scenario::Resource);
        cfg.target = Some(TargetSpec::parse("https://app.example.com/admin").unwrap());
        let mut b = RecBuilder::new(cfg).with_defaults(vec![std_eth()], std_neigh());
        b.set_sys_dns(
            "app.example.com",
            None,
            DnsOutcomeKind::Resolved,
            vec![ip("203.0.113.30")],
            Some(Luid(1)),
        );
        b.put(
            RequestKey::best_route(addr("203.0.113.30"), None),
            RecordedValue::Route(Route {
                iface: Luid(1),
                destination: ip("0.0.0.0"),
                prefix_len: 0,
                next_hop: Some(ip("192.168.1.1")),
                metric: 25,
                via_tunnel: false,
                gw_in_prefix: Some(true),
            }),
        );
        b.set_tcp(
            addr("203.0.113.30"),
            443,
            None,
            TcpResultKind::Ok,
            Some(Luid(1)),
        );
        b.set_http(
            "https://app.example.com/admin",
            None,
            Some(403),
            None,
            false,
            TlsErrorKind::None,
            ProxyConnectKind::None,
            Some(Luid(1)),
        );
        out.push((
            "T33".into(),
            b.build(),
            ExpectedFixture {
                id: "T33".into(),
                status: OverallStatus::ProblemsFound,
                reach: Some(ReachLevel::Service),
                active: vec![ExpectedHypothesis {
                    id: RuleId::H23,
                    confidence: Confidence::High,
                }],
                refuted: vec![],
                consequences: vec![],
                absent: vec![],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T34: \\server\share, порт 445 открыт → уровень «служба», недостаточно данных
    {
        let mut cfg = DiagConfig::default_for(Scenario::Resource);
        cfg.target = Some(TargetSpec::parse(r"\\fileserver\share").unwrap());
        let mut b = RecBuilder::new(cfg).with_defaults(vec![std_eth()], std_neigh());
        b.set_sys_dns(
            "fileserver",
            None,
            DnsOutcomeKind::Resolved,
            vec![ip("192.168.1.40")],
            Some(Luid(1)),
        );
        b.put(
            RequestKey::best_route(addr("192.168.1.40"), None),
            RecordedValue::Route(Route {
                iface: Luid(1),
                destination: ip("192.168.1.0"),
                prefix_len: 24,
                next_hop: None,
                metric: 25,
                via_tunnel: false,
                gw_in_prefix: None,
            }),
        );
        b.set_tcp(
            addr("192.168.1.40"),
            445,
            None,
            TcpResultKind::Ok,
            Some(Luid(1)),
        );
        out.push((
            "T34".into(),
            b.build(),
            ExpectedFixture {
                id: "T34".into(),
                status: OverallStatus::InsufficientData,
                reach: Some(ReachLevel::Service),
                active: vec![],
                refuted: vec![],
                consequences: vec![],
                absent: vec![],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: Some(ns_model::MsgKey::LimitationUncShareOnly445),
            },
        ));
    }

    // T35: Запись для T35 (сама проверка потокового лимита <= 4 выполняется в ns-platform::blocking_pool::tests)
    {
        let mut b = RecBuilder::new(DiagConfig::default_for(Scenario::Internet))
            .with_defaults(vec![std_eth()], std_neigh());
        b.put(
            RequestKey::system_info(&SystemQuery::DeviceStates),
            RecordedValue::Err(OsError::timeout("c03_device_states")),
        );
        out.push((
            "T35".into(),
            b.build(),
            ExpectedFixture {
                id: "T35".into(),
                status: OverallStatus::Confirmed,
                reach: None,
                active: vec![],
                refuted: vec![],
                consequences: vec![],
                absent: vec![RuleId::H01],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: None,
            },
        ));
    }

    // T36 (поправка v0.3.1 по итогам M0):
    // Два активных адаптера (eth0 выбран пользователем + активный VPN vpn0).
    // C08 на eth0 падает; прямой C09 отвечает через vpn0 с НЕПОДТВЕРЖДЁННЫМ маршрутом (path.iface = None, route_confirmed = false).
    // Успех C09 НЕ подтверждает eth0 и НЕ отклоняет H09 для eth0!
    {
        let mut cfg = DiagConfig::default_for(Scenario::Internet);
        cfg.selected_adapter = Some(Luid(4));
        let eth = RecBuilder::eth_adapter(4, 4, "10.0.0.67", "192.168.6.1", "8.8.8.8");
        let vpn = RecBuilder::vpn_adapter(7, 7, "172.19.0.1", "172.19.0.2");
        let mut b = RecBuilder::new(cfg).with_defaults(
            vec![eth, vpn],
            vec![std_neighbor(4, "192.168.6.1", NeighborState::Reachable)],
        );
        // C08 на выбранном eth0 (if_index=4) уходит в тайм-аут!
        b.set_all_ctrl_dns(Some(4), DnsOutcomeKind::Timeout, Some(Luid(4)));
        // Прямой C09 к 8.8.8.8 отвечает (перехвачен vpn0, estimated_iface=Luid(7), route_confirmed=false)!
        b.set_direct_dns(
            "www.msftconnecttest.com",
            "8.8.8.8",
            DnsOutcomeKind::Resolved,
            Luid(7),
        );
        // HTTP на eth0 не проходит из-за сбоя DNS на eth0.
        b.set_http(
            "http://www.msftconnecttest.com/connecttest.txt",
            None,
            None,
            None,
            false,
            TlsErrorKind::None,
            ProxyConnectKind::None,
            Some(Luid(4)),
        );
        out.push((
            "T36".into(),
            b.build(),
            ExpectedFixture {
                id: "T36".into(),
                status: OverallStatus::ProblemsFound,
                reach: None,
                active: vec![ExpectedHypothesis {
                    id: RuleId::H09,
                    confidence: Confidence::High,
                }],
                refuted: vec![],
                consequences: vec![],
                absent: vec![RuleId::H08],
                zero_policy_violations: true,
                allow_missing_keys: false,
                must_contain_limitation: Some(ns_model::MsgKey::LimitationC09UnconfirmedPath),
            },
        ));
    }

    out
}

fn ensure_fixtures_generated() {
    let base = workspace_root().join("fixtures");
    let force = std::env::var("GENERATE_FIXTURES").is_ok();
    if !force && base.join("T36").join("expected.json").exists() {
        return;
    }
    for (id, rec, exp) in build_all_fixtures() {
        let dir = base.join(&id);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("record.json"), rec.to_json_pretty().unwrap()).unwrap();
        std::fs::write(
            dir.join("expected.json"),
            serde_json::to_string_pretty(&exp).unwrap(),
        )
        .unwrap();
    }
}

fn run_single_fixture(
    id: &str,
    shuffle_seed: Option<u64>,
) -> (ns_model::DiagnosisReport, ExpectedFixture, Vec<RequestKey>) {
    let dir = workspace_root().join("fixtures").join(id);
    let rec_json = std::fs::read_to_string(dir.join("record.json")).unwrap();
    let exp_json = std::fs::read_to_string(dir.join("expected.json")).unwrap();
    let exp: ExpectedFixture = serde_json::from_str(&exp_json).unwrap();

    let replay = Arc::new(ReplayPlatform::from_json(&rec_json).unwrap());
    let cfg = replay.config().clone();
    let cancel = CancellationToken::new();
    if replay.cancelled_at_start() {
        cancel.cancel();
    }

    let output = run_diagnostics(
        Arc::clone(&replay),
        &cfg,
        cancel,
        RunnerOptions {
            shuffle_seed,
            pool: None,
        },
        |_| {},
    );
    let report = analyze(
        &output.results,
        &cfg,
        output.reach,
        output.adapter_reach,
        output.cancelled,
        output.limitations,
        output.policy_violations,
    );
    (report, exp, replay.missing_keys())
}

#[test]
fn fixtures_t01_through_t36_match_expected() {
    ensure_fixtures_generated();

    for n in 1..=36 {
        let id = format!("T{n:02}");
        let (report, exp, missing) = run_single_fixture(&id, None);
        if !exp.allow_missing_keys {
            assert!(
                missing.is_empty(),
                "{id}: unexpected missing replay keys: {missing:#?}"
            );
        }
        assert_eq!(
            report.status, exp.status,
            "{id}: status mismatch (hyps={:#?})",
            report.hypotheses
        );
        if let Some(r) = exp.reach {
            assert_eq!(report.reach, r, "{id}: reach mismatch");
        }
        if exp.zero_policy_violations {
            assert_eq!(
                report.policy_violations, 0,
                "{id}: policy violations detected"
            );
        }
        if let Some(lim) = exp.must_contain_limitation {
            assert!(
                report.limitations.contains(&lim),
                "{id}: expected limitation {lim:?}, got {:?}",
                report.limitations
            );
        }

        for want in &exp.active {
            let h = report
                .hypotheses
                .iter()
                .find(|h| h.id == want.id)
                .unwrap_or_else(|| {
                    panic!(
                        "{id}: expected active {:?}, got {:#?}",
                        want.id, report.hypotheses
                    )
                });
            assert_eq!(
                h.state,
                HypothesisState::Active,
                "{id}: {:?} state mismatch",
                want.id
            );
            assert_eq!(
                h.confidence,
                Some(want.confidence),
                "{id}: {:?} confidence mismatch",
                want.id
            );
        }
        for ref_id in &exp.refuted {
            let h = report
                .hypotheses
                .iter()
                .find(|h| h.id == *ref_id)
                .unwrap_or_else(|| panic!("{id}: expected refuted {ref_id:?}"));
            assert_eq!(
                h.state,
                HypothesisState::Refuted,
                "{id}: {ref_id:?} not refuted"
            );
        }
        for cons_id in &exp.consequences {
            let h = report
                .hypotheses
                .iter()
                .find(|h| h.id == *cons_id)
                .unwrap_or_else(|| panic!("{id}: expected consequence {cons_id:?}"));
            assert_eq!(
                h.state,
                HypothesisState::Consequence,
                "{id}: {cons_id:?} not consequence"
            );
        }
        for abs_id in &exp.absent {
            if let Some(h) = report.hypotheses.iter().find(|h| h.id == *abs_id) {
                assert_ne!(
                    h.state,
                    HypothesisState::Active,
                    "{id}: {abs_id:?} must NOT be active (got {h:#?})"
                );
            }
        }
    }
}

/// 100 прогонов replay с разным порядком задач дают один и тот же результат.
#[test]
fn replay_determinism_100_shuffles() {
    ensure_fixtures_generated();
    let (baseline, _, _) = run_single_fixture("T01", Some(0));
    let baseline_json = serde_json::to_string(&baseline).unwrap();
    for seed in 1..100u64 {
        let (rep, _, missing) = run_single_fixture("T01", Some(seed));
        assert!(missing.is_empty());
        assert_eq!(
            serde_json::to_string(&rep).unwrap(),
            baseline_json,
            "result drifted for shuffle_seed={seed}"
        );
    }
}

/// T31 часть A: через VPN ресурс A отвечает → подтверждено.
#[test]
fn t31_resource_a_confirmed_on_vpn() {
    let mut cfg = DiagConfig::default_for(Scenario::Vpn);
    cfg.target = Some(TargetSpec::parse("10.50.0.10:443").unwrap());
    let vpn = RecBuilder::vpn_adapter(10, 10, "172.19.0.1", "172.19.0.2");
    let mut b = RecBuilder::new(cfg.clone()).with_defaults(vec![vpn], vec![]);
    b.put(
        RequestKey::best_route(addr("10.50.0.10"), None),
        RecordedValue::Route(Route {
            iface: Luid(10),
            destination: ip("10.50.0.0"),
            prefix_len: 16,
            next_hop: None,
            metric: 10,
            via_tunnel: true,
            gw_in_prefix: None,
        }),
    );
    b.set_tcp(
        addr("10.50.0.10"),
        443,
        None,
        TcpResultKind::Ok,
        Some(Luid(10)),
    );

    let replay = Arc::new(ReplayPlatform::from_recording(b.build()).unwrap());
    let out = run_diagnostics(
        replay,
        &cfg,
        CancellationToken::new(),
        RunnerOptions::default(),
        |_| {},
    );
    let rep = analyze(
        &out.results,
        &cfg,
        out.reach,
        out.adapter_reach,
        out.cancelled,
        out.limitations,
        out.policy_violations,
    );
    assert_eq!(rep.status, OverallStatus::Confirmed);
    assert_eq!(rep.reach, ReachLevel::Service);
}
