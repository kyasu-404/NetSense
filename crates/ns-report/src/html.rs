use std::fmt::Write as _;

use ns_model::{
    AdapterKind, CheckResult, CheckStatus, Confidence, DadState, Hypothesis, HypothesisState,
    Layer, MsgKey, Observation, OverallStatus, ReachLevel, RunMode, Scenario, TargetSpec, ru,
};
use ns_platform::AdapterRecord;

use crate::model::ReportDocument;
use crate::preview::{ANONYMIZATION_PRESERVED_NOTE, AnonymizationPreview};

/// Строгое экранирование HTML для всех динамических строк в отчёте.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

const REPORT_CSS: &str = r#"
:root {
  color-scheme: light dark;
  --bg: #f8fafc;
  --surface: #ffffff;
  --surface-alt: #f1f5f9;
  --text: #0f172a;
  --muted: #475569;
  --border: #cbd5e1;
  --accent: #2563eb;
  --ok-bg: #dcfce7;
  --ok-fg: #166534;
  --ok-bd: #86efac;
  --warn-bg: #fef9c3;
  --warn-fg: #854d0e;
  --warn-bd: #fde047;
  --err-bg: #fee2e2;
  --err-fg: #991b1b;
  --err-bd: #fca5a5;
  --info-bg: #e0f2fe;
  --info-fg: #075985;
  --info-bd: #7dd3fc;
  --neutral-bg: #e2e8f0;
  --neutral-fg: #334155;
  --neutral-bd: #cbd5e1;
  --radius: 6px;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0f172a;
    --surface: #1e293b;
    --surface-alt: #0f172a;
    --text: #f1f5f9;
    --muted: #cbd5e1;
    --border: #334155;
    --accent: #60a5fa;
    --ok-bg: #052e16;
    --ok-fg: #86efac;
    --ok-bd: #166534;
    --warn-bg: #422006;
    --warn-fg: #fde047;
    --warn-bd: #854d0e;
    --err-bg: #450a0a;
    --err-fg: #fca5a5;
    --err-bd: #991b1b;
    --info-bg: #082f49;
    --info-fg: #7dd3fc;
    --info-bd: #075985;
    --neutral-bg: #334155;
    --neutral-fg: #e2e8f0;
    --neutral-bd: #475569;
  }
}
*, *::before, *::after { box-sizing: border-box; }
body {
  margin: 0;
  padding: 24px 16px;
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, "Noto Sans", sans-serif;
  font-size: 14px;
  line-height: 1.5;
  background: var(--bg);
  color: var(--text);
}
main { max-width: 1120px; margin: 0 auto; display: grid; gap: 16px; }
header, section, footer {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 16px 20px;
}
h1 { margin: 0 0 8px 0; font-size: 20px; }
h2 { margin: 0 0 12px 0; font-size: 16px; color: var(--text); }
h3 { margin: 12px 0 8px 0; font-size: 14px; color: var(--muted); }
p { margin: 0 0 8px 0; }
p:last-child { margin-bottom: 0; }
code, .mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12.5px;
  word-break: break-word;
}
.meta-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 8px 16px;
  margin-top: 8px;
}
.meta-item { font-size: 13px; }
.meta-label { color: var(--muted); font-size: 12px; display: block; }
.banner {
  margin-top: 12px;
  padding: 12px 16px;
  border-radius: var(--radius);
  border: 1px solid var(--border);
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-weight: 600;
}
.banner-ok { background: var(--ok-bg); color: var(--ok-fg); border-color: var(--ok-bd); }
.banner-err { background: var(--err-bg); color: var(--err-fg); border-color: var(--err-bd); }
.banner-warn { background: var(--warn-bg); color: var(--warn-fg); border-color: var(--warn-bd); }
.badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: var(--radius);
  border: 1px solid var(--neutral-bd);
  font-size: 12px;
  font-weight: 600;
  white-space: nowrap;
  background: var(--neutral-bg);
  color: var(--neutral-fg);
}
.badge-ok { background: var(--ok-bg); color: var(--ok-fg); border-color: var(--ok-bd); }
.badge-err { background: var(--err-bg); color: var(--err-fg); border-color: var(--err-bd); }
.badge-warn { background: var(--warn-bg); color: var(--warn-fg); border-color: var(--warn-bd); }
.badge-info { background: var(--info-bg); color: var(--info-fg); border-color: var(--info-bd); }
.cards { display: grid; gap: 12px; }
.card {
  border: 1px solid var(--border);
  border-left: 4px solid var(--accent);
  border-radius: var(--radius);
  padding: 12px 16px;
  background: var(--surface-alt);
}
.card-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 6px; }
.card-title { font-weight: 600; }
.sub-list { margin: 8px 0 0 16px; padding: 0; list-style: disc; }
.sub-list li { margin-bottom: 4px; }
.callout {
  padding: 10px 14px;
  border-radius: var(--radius);
  border: 1px solid var(--info-bd);
  background: var(--info-bg);
  color: var(--info-fg);
  margin-bottom: 8px;
}
.callout:last-child { margin-bottom: 0; }
.callout ul { margin: 4px 0 0 18px; padding: 0; }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td {
  text-align: left;
  vertical-align: top;
  padding: 8px;
  border-bottom: 1px solid var(--border);
}
th {
  font-size: 12px;
  color: var(--muted);
  background: var(--surface-alt);
  white-space: nowrap;
}
details { margin-top: 8px; }
summary { cursor: pointer; font-weight: 600; color: var(--accent); user-select: none; }
.kv { margin: 8px 0 0 0; font-size: 12.5px; color: var(--muted); }
footer { font-size: 12.5px; color: var(--muted); }
.muted { color: var(--muted); }
@media print {
  body { background: #fff; color: #000; padding: 0; }
  header, section, footer, .card { border-color: #999; break-inside: avoid; }
  details { display: block; }
}
"#;

fn status_meta(s: OverallStatus) -> (&'static str, &'static str, MsgKey) {
    match s {
        OverallStatus::Confirmed => ("✓", "banner-ok", MsgKey::StatusConfirmed),
        OverallStatus::ProblemsFound => ("✕", "banner-err", MsgKey::StatusProblemsFound),
        OverallStatus::InsufficientData => ("?", "banner-warn", MsgKey::StatusInsufficientData),
    }
}

fn reach_key(r: ReachLevel) -> MsgKey {
    match r {
        ReachLevel::None => MsgKey::ReachNone,
        ReachLevel::Host => MsgKey::ReachHost,
        ReachLevel::Service => MsgKey::ReachService,
        ReachLevel::Resource => MsgKey::ReachResource,
    }
}

fn scenario_ru(s: Scenario) -> &'static str {
    match s {
        Scenario::Internet => "Интернет",
        Scenario::Lan => "Локальная сеть",
        Scenario::Resource => "Ресурс",
        Scenario::Vpn => "VPN",
    }
}

fn mode_ru(m: RunMode) -> &'static str {
    match m {
        RunMode::Quick => "Быстрый",
        RunMode::Extended => "Расширенный",
    }
}

fn confidence_meta(c: Option<Confidence>) -> (&'static str, &'static str) {
    match c {
        Some(Confidence::High) => ("badge-err", "Высокая"),
        Some(Confidence::Medium) => ("badge-warn", "Средняя"),
        Some(Confidence::Low) => ("badge-info", "Низкая"),
        None => ("", "Не указана"),
    }
}

fn state_ru(st: HypothesisState) -> (&'static str, &'static str) {
    match st {
        HypothesisState::Active => ("badge-err", "Активна"),
        HypothesisState::Refuted => ("badge-ok", "Отклонена"),
        HypothesisState::Consequence => ("badge-warn", "Следствие"),
        HypothesisState::NotChecked => ("", "Не проверена"),
    }
}

fn layer_ru(l: Layer) -> &'static str {
    match l {
        Layer::Adapter => "Адаптер",
        Layer::Address => "Адрес",
        Layer::Route => "Маршрут",
        Layer::Gateway => "Шлюз",
        Layer::Transport => "Транспорт",
        Layer::Dns => "DNS",
        Layer::Service => "Служба",
        Layer::Info => "Справочно",
    }
}

fn check_status_meta(s: CheckStatus) -> (&'static str, &'static str, &'static str) {
    match s {
        CheckStatus::Ok => ("✓", "badge-ok", "OK"),
        CheckStatus::Warning => ("⚠", "badge-warn", "Предупреждение"),
        CheckStatus::Failed => ("✕", "badge-err", "Ошибка"),
        CheckStatus::NotApplicable => ("—", "", "Не применимо"),
        CheckStatus::Unavailable => ("?", "badge-warn", "Недоступно"),
        CheckStatus::NotRun => ("—", "", "Не запускалась"),
        CheckStatus::Cancelled => ("—", "badge-warn", "Отменена"),
    }
}

fn adapter_kind_ru(k: AdapterKind) -> &'static str {
    match k {
        AdapterKind::Physical => "Физический",
        AdapterKind::Virtual => "Виртуальный",
        AdapterKind::Vpn => "VPN / туннель",
        AdapterKind::Loopback => "Loopback",
        AdapterKind::Other => "Другой",
    }
}

fn dad_state_ru(d: DadState) -> &'static str {
    match d {
        DadState::Preferred => "Preferred",
        DadState::Duplicate => "Duplicate",
        DadState::Tentative => "Tentative",
        DadState::Deprecated => "Deprecated",
        DadState::Invalid => "Invalid",
        DadState::Other => "Other",
    }
}

fn format_speed(bps: Option<u64>) -> String {
    match bps {
        Some(v) if v >= 1_000_000_000 => format!("{:.1} Гбит/с", v as f64 / 1_000_000_000.0),
        Some(v) if v >= 1_000_000 => format!("{:.0} Мбит/с", v as f64 / 1_000_000.0),
        Some(v) if v >= 1_000 => format!("{:.0} кбит/с", v as f64 / 1_000.0),
        Some(v) => format!("{v} бит/с"),
        None => "—".to_owned(),
    }
}

fn format_target(t: &TargetSpec) -> String {
    t.target_id()
}

fn format_luid(l: Option<ns_model::Luid>) -> String {
    l.map(|v| format!("0x{:016X}", v.0))
        .unwrap_or_else(|| "—".to_owned())
}

fn summarize_observation(obs: &Observation) -> String {
    match obs {
        Observation::None => "—".to_owned(),
        Observation::Adapters { adapters } => format!("Адаптеров: {}", adapters.len()),
        Observation::AdapterState {
            luid,
            admin_up,
            oper_up,
            media_up,
            mtu,
            is_tunnel,
            link_speed_bps,
            errors_in,
            errors_out,
        } => format!(
            "luid=0x{:016X}, admin_up={admin_up}, oper_up={oper_up}, media_up={media_up}, mtu={mtu}, tunnel={is_tunnel}, speed={}, errors={errors_in}/{errors_out}",
            luid.0,
            format_speed(*link_speed_bps)
        ),
        Observation::DeviceStates {
            disabled_count,
            faulty_count,
            problem_codes,
        } => format!(
            "Отключено: {disabled_count}, неисправно: {faulty_count}, коды: {problem_codes:?}"
        ),
        Observation::Route {
            found,
            has_gateway,
            via_tunnel,
            gw_in_prefix,
            next_hop,
            metric,
        } => format!(
            "found={found}, has_gw={has_gateway}, tunnel={via_tunnel}, gw_in_prefix={gw_in_prefix:?}, next_hop={}, metric={metric:?}",
            next_hop
                .map(|ip| ip.0.to_string())
                .unwrap_or_else(|| "—".to_owned())
        ),
        Observation::Neighbor { ip, state } => format!("{} ({state:?})", ip.0),
        Observation::Icmp {
            sent,
            received,
            loss_pct,
            avg_rtt_ms,
        } => format!(
            "отправлено={sent}, получено={received}, потери={loss_pct:?}%, avg_rtt={avg_rtt_ms:?} ms"
        ),
        Observation::ProxyConfig {
            auto_detect,
            pac_url,
            proxy,
            proxy_port,
            proxy_bypass,
            winhttp_proxy,
            proxy_required,
        } => format!(
            "auto_detect={auto_detect}, required={proxy_required}, pac={}, proxy={}, port={proxy_port:?}, bypass={}, winhttp={}",
            pac_url.as_ref().map(|u| u.0.as_str()).unwrap_or("—"),
            proxy.as_ref().map(|h| h.0.as_str()).unwrap_or("—"),
            if proxy_bypass.is_empty() {
                "—".to_owned()
            } else {
                proxy_bypass.join(";")
            },
            winhttp_proxy.as_ref().map(|h| h.0.as_str()).unwrap_or("—")
        ),
        Observation::ProxyResolution {
            applies,
            proxy_url,
            proxy_host,
            proxy_port,
            pac_error,
            skipped_no_external,
        } => format!(
            "applies={applies}, url={}, host={}, port={proxy_port:?}, pac_error={pac_error}, skipped_no_external={skipped_no_external}",
            proxy_url.as_ref().map(|u| u.0.as_str()).unwrap_or("—"),
            proxy_host.as_ref().map(|h| h.0.as_str()).unwrap_or("—")
        ),
        Observation::DnsSystem {
            name,
            is_target,
            outcome,
            rcode,
            addrs,
            public_name_private_ip,
            iface_index,
        } => {
            let ips: Vec<String> = addrs.iter().map(|a| a.0.to_string()).collect();
            format!(
                "name={}, target={is_target}, outcome={outcome:?}, rcode={rcode:?}, addrs=[{}], pub_to_priv={public_name_private_ip}, if_index={iface_index}",
                name.0,
                ips.join(", ")
            )
        }
        Observation::DnsDirect {
            name,
            server,
            server_is_local,
            server_is_tunnel,
            estimated_iface,
            route_confirmed,
            outcome,
            rcode,
            addrs,
        } => {
            let ips: Vec<String> = addrs.iter().map(|a| a.0.to_string()).collect();
            format!(
                "name={}, server={}, local={server_is_local}, tunnel={server_is_tunnel}, estimated_iface={}, route_confirmed={route_confirmed}, outcome={outcome:?}, rcode={rcode:?}, addrs=[{}]",
                name.0,
                server.0,
                format_luid(*estimated_iface),
                ips.join(", ")
            )
        }
        Observation::Tcp {
            target,
            port,
            is_control,
            is_user_target,
            is_unc_445,
            outcome,
            rtt_ms,
        } => format!(
            "{}:{port}, outcome={outcome:?}, rtt={rtt_ms:?} ms, control={is_control}, user_target={is_user_target}, unc445={is_unc_445}",
            target.0
        ),
        Observation::Http {
            url,
            is_control_http,
            is_control_https,
            is_user_target,
            via_proxy,
            status_code,
            control_match,
            redirect,
            tls_error,
            proxy_connect,
            date_skew_s,
            location_header,
        } => format!(
            "url={}, status={status_code:?}, via_proxy={via_proxy}, control={is_control_http}/{is_control_https}, user_target={is_user_target}, match={control_match:?}, redirect={redirect}, tls={tls_error:?}, proxy_connect={proxy_connect:?}, date_skew={date_skew_s:?}s, location={}",
            url.0,
            location_header
                .as_ref()
                .map(|u| u.0.as_str())
                .unwrap_or("—")
        ),
        Observation::Ncsi { iface, internet } => {
            format!("iface=0x{:016X}, internet={internet}", iface.0)
        }
        Observation::ClockSkew { skew_s } => format!("skew={skew_s} s"),
        Observation::Wifi {
            iface,
            ssid,
            rssi_dbm,
            channel,
            location_denied,
        } => format!(
            "iface=0x{:016X}, ssid={}, rssi={rssi_dbm:?} dBm, channel={channel:?}, location_denied={location_denied}",
            iface.0,
            ssid.as_ref().map(|s| s.0.as_str()).unwrap_or("—")
        ),
        Observation::Services { stopped } => {
            if stopped.is_empty() {
                "Все проверяемые службы запущены".to_owned()
            } else {
                format!("Остановлены: {}", stopped.join(", "))
            }
        }
        Observation::Events {
            ip_conflict,
            dhcp_error,
            driver_error,
            policy_block,
        } => format!(
            "ip_conflict={ip_conflict}, dhcp_error={dhcp_error}, driver_error={driver_error}, policy_block={policy_block}"
        ),
        Observation::CountersDelta {
            iface,
            errors_delta,
            errors_growing,
        } => format!(
            "iface=0x{:016X}, delta={errors_delta}, growing={errors_growing}",
            iface.0
        ),
        Observation::PathMtu {
            iface_mtu,
            small_ok,
            full_ok,
            max_ok,
            too_big,
            large_fails,
        } => format!(
            "iface_mtu={iface_mtu}, small_ok={small_ok:?}, full_ok={full_ok:?}, max_ok={max_ok:?}, too_big={too_big:?}, large_fails={large_fails:?}"
        ),
        Observation::Trace { hops, reached } => format!("hops={hops}, reached={reached}"),
        Observation::DomainController {
            domain_joined,
            dc_found,
            dc_tcp_ok,
        } => {
            format!("domain_joined={domain_joined}, dc_found={dc_found:?}, dc_tcp_ok={dc_tcp_ok:?}")
        }
    }
}

fn write_hypothesis_card(out: &mut String, h: &Hypothesis, technical: bool) {
    let (conf_cls, conf_label) = confidence_meta(h.confidence);
    let _ = writeln!(out, "<article class=\"card\">");
    let _ = writeln!(
        out,
        "<div class=\"card-head\"><span class=\"badge mono\">{}</span><span class=\"badge {conf_cls}\">{}</span><span class=\"card-title\">{}</span></div>",
        escape_html(&format!("{:?}", h.id)),
        escape_html(conf_label),
        escape_html(ru(h.title))
    );
    let _ = writeln!(
        out,
        "<p><strong>Что делать дальше:</strong> {}</p>",
        escape_html(ru(h.advice))
    );

    if !h.sub_hypotheses.is_empty() {
        out.push_str("<ul class=\"sub-list\">");
        for sub in &h.sub_hypotheses {
            let (s_cls, s_label) = confidence_meta(sub.confidence);
            let _ = writeln!(
                out,
                "<li><span class=\"badge mono\">{}</span> <span class=\"badge {s_cls}\">{}</span> {}</li>",
                escape_html(&format!("{:?}", sub.id)),
                escape_html(s_label),
                escape_html(ru(sub.title))
            );
        }
        out.push_str("</ul>");
    }

    let open_attr = if technical { " open" } else { "" };
    let _ = writeln!(
        out,
        "<details{open_attr}><summary>Основания и детали</summary><div class=\"kv\">"
    );
    let ev: Vec<String> = h.evidence.iter().map(|e| escape_html(&e.0)).collect();
    let ctr: Vec<String> = h.contradictions.iter().map(|c| escape_html(&c.0)).collect();
    let miss: Vec<String> = h.missing.iter().map(|m| escape_html(m)).collect();
    let _ = writeln!(
        out,
        "<p><strong>Основания:</strong> {}</p>",
        if ev.is_empty() {
            "—".to_owned()
        } else {
            ev.join(", ")
        }
    );
    if !ctr.is_empty() {
        let _ = writeln!(
            out,
            "<p><strong>Противоречия:</strong> {}</p>",
            ctr.join(", ")
        );
    }
    if !miss.is_empty() {
        let _ = writeln!(
            out,
            "<p><strong>Недостающие данные:</strong> {}</p>",
            miss.join(", ")
        );
    }
    let _ = writeln!(
        out,
        "<p><strong>Слой:</strong> {} | <strong>Интерфейс:</strong> <span class=\"mono\">{}</span> | <strong>Цель:</strong> <span class=\"mono\">{}</span></p>",
        escape_html(layer_ru(h.layer)),
        escape_html(&format_luid(h.iface)),
        escape_html(h.target.as_ref().map(|t| t.0.as_str()).unwrap_or("—"))
    );
    out.push_str("</div></details></article>");
}

fn write_adapters_section(out: &mut String, adapters: &[AdapterRecord]) {
    if adapters.is_empty() {
        return;
    }
    out.push_str("<section><h2>Сетевые адаптеры</h2><div class=\"table-wrap\"><table><thead><tr>");
    out.push_str("<th>Адаптер</th><th>Тип</th><th>Состояние</th><th>IP-адреса</th><th>Шлюзы</th><th>DNS</th><th>MAC / DHCP / MTU / Скорость</th><th>Ошибки in/out</th>");
    out.push_str("</tr></thead><tbody>");
    for a in adapters {
        let state_text = match (a.admin_up, a.oper_up, a.media_up) {
            (true, true, true) => ("✓", "badge-ok", "UP"),
            (true, false, false) => ("✕", "badge-err", "DOWN"),
            (false, _, _) => ("—", "", "Admin DOWN"),
            _ => ("⚠", "badge-warn", "Частично"),
        };
        let addrs: Vec<String> = a
            .addresses
            .iter()
            .map(|e| {
                escape_html(&format!(
                    "{}/{} ({})",
                    e.addr.0,
                    e.prefix_len,
                    dad_state_ru(e.dad_state)
                ))
            })
            .collect();
        let gws: Vec<String> = a
            .gateways
            .iter()
            .map(|g| escape_html(&g.0.to_string()))
            .collect();
        let dns: Vec<String> = a
            .dns_servers
            .iter()
            .map(|d| escape_html(&d.0.to_string()))
            .collect();
        let mac = a.mac.as_ref().map(|m| m.0.as_str()).unwrap_or("—");
        let dhcp = if a.dhcp_on { "вкл" } else { "выкл" };
        let suffix = a
            .dns_suffix
            .as_ref()
            .map(|s| format!("<br>DNS-суффикс: {}", escape_html(&s.0)))
            .unwrap_or_default();
        let desc = if !a.description.is_empty() && a.description != a.friendly_name {
            format!("<div class=\"muted\">{}</div>", escape_html(&a.description))
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "<tr><td><strong>{}</strong>{desc}</td><td>{}</td><td><span class=\"badge {}\">{} {}</span></td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td class=\"mono\">MAC: {}<br>DHCP: {dhcp}<br>MTU: {}<br>{}{suffix}</td><td class=\"mono\">{}/{}</td></tr>",
            escape_html(if a.friendly_name.is_empty() {
                &a.description
            } else {
                &a.friendly_name
            }),
            escape_html(adapter_kind_ru(a.kind)),
            state_text.1,
            state_text.0,
            escape_html(state_text.2),
            if addrs.is_empty() {
                "—".to_owned()
            } else {
                addrs.join("<br>")
            },
            if gws.is_empty() {
                "—".to_owned()
            } else {
                gws.join("<br>")
            },
            if dns.is_empty() {
                "—".to_owned()
            } else {
                dns.join("<br>")
            },
            escape_html(mac),
            a.mtu,
            escape_html(&format_speed(a.link_speed_bps)),
            a.errors_in,
            a.errors_out
        );
    }
    out.push_str("</tbody></table></div></section>");
}

fn write_preview_section(out: &mut String, preview: &AnonymizationPreview) {
    let _ = writeln!(
        out,
        "<section><h2>Предпросмотр обезличивания (замен: {})</h2>",
        preview.replacements.len()
    );
    let _ = writeln!(out, "<p>{}</p>", escape_html(&preview.preserved_note));
    if preview.replacements.is_empty() {
        out.push_str("<p class=\"muted\">Чувствительных значений для замены не обнаружено.</p>");
    } else {
        out.push_str("<div class=\"table-wrap\"><table><thead><tr><th>Категория</th><th>Исходное значение</th><th>Обезличенное значение</th></tr></thead><tbody>");
        for r in &preview.replacements {
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>",
                escape_html(r.category.label_ru()),
                escape_html(&r.original),
                escape_html(&r.anonymized)
            );
        }
        out.push_str("</tbody></table></div>");
    }
    out.push_str("</section>");
}

fn write_results_table(out: &mut String, results: &[CheckResult]) {
    out.push_str("<div class=\"table-wrap\"><table><thead><tr>");
    out.push_str("<th>Проверка</th><th>ID</th><th>Статус</th><th>Время</th><th>Путь (LUID)</th><th>Детали / наблюдение</th><th>Ошибка ОС</th>");
    out.push_str("</tr></thead><tbody>");
    for r in results {
        let (icon, cls, label) = check_status_meta(r.status);
        let obs_summary = summarize_observation(&r.observation);
        let err_str = match &r.os_error {
            Some(e) => format!("{} (code={}, {:?})", e.api, e.code, e.kind),
            None => "—".to_owned(),
        };
        let _ = writeln!(
            out,
            "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td><span class=\"badge {cls}\">{icon} {}</span></td><td class=\"mono\">{} мс</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>",
            escape_html(&format!("{:?}", r.check)),
            escape_html(&r.id.0),
            escape_html(label),
            r.duration_ms,
            escape_html(&format_luid(r.path.iface)),
            escape_html(&obs_summary),
            escape_html(&err_str)
        );
    }
    out.push_str("</tbody></table></div>");
}

fn render_html_internal(
    doc: &ReportDocument,
    technical: bool,
    preview: Option<&AnonymizationPreview>,
) -> String {
    let (st_icon, st_cls, st_key) = status_meta(doc.status);
    let mut out = String::with_capacity(8192);
    out.push_str("<!DOCTYPE html>\n<html lang=\"ru\">\n<head>\n<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline';\">\n");
    out.push_str("<title>NetSense — отчёт диагностики сети</title>\n<style>");
    out.push_str(REPORT_CSS);
    out.push_str("</style>\n</head>\n<body>\n<main>\n");

    // Header & summary banner
    out.push_str("<header><h1>NetSense — отчёт диагностики сети</h1>");
    let _ = writeln!(
        out,
        "<div class=\"meta-grid\">\
<div class=\"meta-item\"><span class=\"meta-label\">Версия</span><span class=\"mono\">{} (правила {})</span></div>\
<div class=\"meta-item\"><span class=\"meta-label\">Дата (UTC)</span><span class=\"mono\">{}</span></div>\
<div class=\"meta-item\"><span class=\"meta-label\">ОС</span><span class=\"mono\">{} {} ({})</span></div>\
<div class=\"meta-item\"><span class=\"meta-label\">Сценарий / режим</span>{} / {}</div>\
<div class=\"meta-item\"><span class=\"meta-label\">Обезличивание</span><span class=\"badge {}\">{}</span></div>\
</div>",
        escape_html(&doc.app_version),
        escape_html(&doc.ruleset_version),
        escape_html(&doc.created_at),
        escape_html(&doc.os.name),
        escape_html(&doc.os.version),
        escape_html(&doc.os.arch),
        escape_html(scenario_ru(doc.scenario)),
        escape_html(mode_ru(doc.mode)),
        if doc.anonymized { "badge-ok" } else { "" },
        if doc.anonymized {
            "✓ Да"
        } else {
            "— Нет"
        }
    );

    let _ = write!(
        out,
        "<div class=\"banner {st_cls}\"><span>{st_icon} {}</span>",
        escape_html(ru(st_key))
    );
    if !doc.targets.is_empty() {
        let targets_str: Vec<String> = doc
            .targets
            .iter()
            .map(|t| escape_html(&format_target(t)))
            .collect();
        if let Some(ar) = doc.adapter_reach {
            let _ = write!(
                out,
                "<span>Доступность с ПК: {} | Через выбранный адаптер: {} | Цели: <span class=\"mono\">{}</span></span>",
                escape_html(ru(reach_key(doc.reach))),
                escape_html(ru(reach_key(ar))),
                targets_str.join(", ")
            );
        } else {
            let _ = write!(
                out,
                "<span>Уровень доступности: {} | Цели: <span class=\"mono\">{}</span></span>",
                escape_html(ru(reach_key(doc.reach))),
                targets_str.join(", ")
            );
        }
    }
    out.push_str("</div></header>\n");

    if let Some(prev) = preview {
        write_preview_section(&mut out, prev);
    }

    // Active hypotheses
    let active: Vec<_> = doc
        .hypotheses
        .iter()
        .filter(|h| h.state == HypothesisState::Active)
        .collect();
    out.push_str("<section><h2>Вероятные причины</h2>");
    if active.is_empty() {
        out.push_str("<p class=\"muted\">Активных проблемных гипотез не выявлено.</p>");
    } else {
        out.push_str("<div class=\"cards\">");
        let split = if technical {
            active.len()
        } else {
            active.len().min(3)
        };
        for h in &active[..split] {
            write_hypothesis_card(&mut out, h, technical);
        }
        out.push_str("</div>");
        if split < active.len() {
            let _ = writeln!(
                out,
                "<details><summary>Показать остальные вероятные причины ({})</summary><div class=\"cards\">",
                active.len() - split
            );
            for h in &active[split..] {
                write_hypothesis_card(&mut out, h, false);
            }
            out.push_str("</div></details>");
        }
    }
    out.push_str("</section>\n");

    // Limitations & not_checked
    if !doc.limitations.is_empty() || !doc.not_checked.is_empty() {
        out.push_str("<section><h2>Ограничения и непроверенное</h2>");
        if !doc.limitations.is_empty() {
            out.push_str("<div class=\"callout\"><strong>Ограничения и оговорки:</strong><ul>");
            for l in &doc.limitations {
                let _ = writeln!(out, "<li>{}</li>", escape_html(ru(*l)));
            }
            out.push_str("</ul></div>");
        }
        if !doc.not_checked.is_empty() {
            out.push_str("<div class=\"callout\"><strong>Не проверено:</strong><ul>");
            for nc in &doc.not_checked {
                let _ = writeln!(out, "<li>{}</li>", escape_html(ru(*nc)));
            }
            out.push_str("</ul></div>");
        }
        out.push_str("</section>\n");
    }

    // Network adapters
    write_adapters_section(&mut out, &doc.interfaces);

    // Technical details
    let others: Vec<_> = doc
        .hypotheses
        .iter()
        .filter(|h| h.state != HypothesisState::Active)
        .collect();
    let open_attr = if technical { " open" } else { "" };
    let _ = writeln!(
        out,
        "<section><details{open_attr}><summary>Технические детали: проверки ({}) и прочие гипотезы ({})</summary>",
        doc.results.len(),
        others.len()
    );
    if !others.is_empty() {
        out.push_str("<h3>Прочие гипотезы (следствия, отклонённые, не проверенные)</h3>");
        out.push_str("<div class=\"table-wrap\"><table><thead><tr><th>Правило</th><th>Состояние</th><th>Слой</th><th>Блокируется</th><th>Описание</th></tr></thead><tbody>");
        for h in &others {
            let (s_cls, s_label) = state_ru(h.state);
            let blocked: Vec<String> = h
                .blocked_by
                .iter()
                .map(|b| escape_html(&format!("{b:?}")))
                .collect();
            let _ = writeln!(
                out,
                "<tr><td class=\"mono\">{}</td><td><span class=\"badge {s_cls}\">{}</span></td><td>{}</td><td class=\"mono\">{}</td><td>{}</td></tr>",
                escape_html(&format!("{:?}", h.id)),
                escape_html(s_label),
                escape_html(layer_ru(h.layer)),
                if blocked.is_empty() {
                    "—".to_owned()
                } else {
                    blocked.join(", ")
                },
                escape_html(ru(h.title))
            );
        }
        out.push_str("</tbody></table></div>");
    }
    let _ = writeln!(out, "<h3>Результаты проверок ({})</h3>", doc.results.len());
    write_results_table(&mut out, &doc.results);
    out.push_str("</details></section>\n");

    // Footer
    out.push_str("<footer>");
    if doc.anonymized {
        let _ = writeln!(
            out,
            "<strong>Отчёт обезличен.</strong> {}",
            escape_html(ANONYMIZATION_PRESERVED_NOTE)
        );
    } else {
        out.push_str("<strong>Внимание:</strong> отчёт содержит исходные системные данные (имена адаптеров, адреса, цели). Перед передачей третьим лицам используйте обезличивание (<code>--anonymize</code> или <code>--preview-anonymize</code>).");
    }
    out.push_str("<br>Сформировано офлайн без скриптов и внешних ресурсов.</footer>\n");
    out.push_str("</main>\n</body>\n</html>\n");
    out
}

pub fn render_html(doc: &ReportDocument, technical: bool) -> String {
    render_html_internal(doc, technical, None)
}

pub fn render_html_with_preview(preview: &AnonymizationPreview, technical: bool) -> String {
    render_html_internal(&preview.anonymized_report, technical, Some(preview))
}
