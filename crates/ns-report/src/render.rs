use ns_model::{HypothesisState, MsgKey, OverallStatus, ReachLevel, ru};

use crate::model::ReportDocument;

fn status_key(s: OverallStatus) -> MsgKey {
    match s {
        OverallStatus::Confirmed => MsgKey::StatusConfirmed,
        OverallStatus::ProblemsFound => MsgKey::StatusProblemsFound,
        OverallStatus::InsufficientData => MsgKey::StatusInsufficientData,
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

pub fn render_txt(doc: &ReportDocument, technical: bool) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "=== NetSense {} (правила {}) | {} ===\n",
        doc.app_version, doc.ruleset_version, doc.created_at
    ));
    s.push_str(&format!(
        "ОС: {} {} ({}) | Сценарий: {:?} | Режим: {:?} | Обезличено: {}\n",
        doc.os.name,
        doc.os.version,
        doc.os.arch,
        doc.scenario,
        doc.mode,
        if doc.anonymized { "да" } else { "нет" }
    ));
    s.push_str(&format!("Статус: {}\n", ru(status_key(doc.status))));
    if !doc.targets.is_empty() {
        let targets: Vec<String> = doc.targets.iter().map(|t| t.target_id()).collect();
        s.push_str(&format!("Цели: {}\n", targets.join(", ")));
        if let Some(ar) = doc.adapter_reach {
            s.push_str(&format!(
                "Доступность с ПК: {} | Через выбранный адаптер: {}\n",
                ru(reach_key(doc.reach)),
                ru(reach_key(ar))
            ));
        } else {
            s.push_str(&format!(
                "Уровень доступности: {}\n",
                ru(reach_key(doc.reach))
            ));
        }
    }

    let active: Vec<_> = doc
        .hypotheses
        .iter()
        .filter(|h| h.state == HypothesisState::Active)
        .collect();
    if !active.is_empty() {
        let limit = if technical {
            active.len()
        } else {
            active.len().min(3)
        };
        s.push_str("\nВероятные причины:\n");
        for h in &active[..limit] {
            s.push_str(&format!(
                "  - {:?} ({:?}): {}\n    Дальше: {}\n",
                h.id,
                h.confidence,
                ru(h.title),
                ru(h.advice)
            ));
            for sub in &h.sub_hypotheses {
                s.push_str(&format!(
                    "      в т.ч. {:?} ({:?}): {}\n",
                    sub.id,
                    sub.confidence,
                    ru(sub.title)
                ));
            }
        }
    }

    if technical {
        let others: Vec<_> = doc
            .hypotheses
            .iter()
            .filter(|h| h.state != HypothesisState::Active)
            .collect();
        if !others.is_empty() {
            s.push_str("\nПрочие гипотезы (следствия / отклонённые / не проверенные):\n");
            for h in others {
                s.push_str(&format!(
                    "  - {:?} [{:?}] (layer={:?}): {}\n",
                    h.id,
                    h.state,
                    h.layer,
                    ru(h.title)
                ));
            }
        }

        s.push_str(&format!("\nПроверки ({}):\n", doc.results.len()));
        for r in &doc.results {
            let path_iface = r
                .path
                .iface
                .map(|l| format!("0x{:016X}", l.0))
                .unwrap_or_else(|| "—".to_owned());
            let err_str = r
                .os_error
                .as_ref()
                .map(|e| format!(" | err={} ({:?})", e.code, e.kind))
                .unwrap_or_default();
            s.push_str(&format!(
                "  - {:?} {} [{:?}] {} ms | path_iface={path_iface}{err_str}\n",
                r.check, r.id.0, r.status, r.duration_ms
            ));
        }
    }

    if !doc.limitations.is_empty() {
        s.push_str("\nОграничения и оговорки:\n");
        for l in &doc.limitations {
            s.push_str(&format!("  - {}\n", ru(*l)));
        }
    }
    if !doc.not_checked.is_empty() {
        s.push_str("\nНе проверено:\n");
        for nc in &doc.not_checked {
            s.push_str(&format!("  - {}\n", ru(*nc)));
        }
    }
    s
}

pub fn render_json(doc: &ReportDocument) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(doc)
}
