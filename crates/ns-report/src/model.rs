use std::time::{SystemTime, UNIX_EPOCH};

use ns_model::{
    CheckResult, DiagnosisReport, Hypothesis, MsgKey, OverallStatus, ReachLevel, RunMode, Scenario,
    TargetSpec,
};
use ns_platform::AdapterRecord;
use serde::{Deserialize, Serialize};

pub const REPORT_SCHEMA_VERSION: u32 = 1;
pub const RULESET_VERSION: &str = "0.3.1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsMeta {
    pub name: String,
    pub version: String,
    pub arch: String,
}

/// Единая модель отчёта (раздел 10 спецификации).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportDocument {
    pub schema_version: u32,
    pub app_version: String,
    pub ruleset_version: String,
    pub created_at: String,
    pub os: OsMeta,
    pub scenario: Scenario,
    pub mode: RunMode,
    pub targets: Vec<TargetSpec>,
    pub interfaces: Vec<AdapterRecord>,
    pub results: Vec<CheckResult>,
    pub hypotheses: Vec<Hypothesis>,
    pub status: OverallStatus,
    pub reach: ReachLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter_reach: Option<ReachLevel>,
    pub not_checked: Vec<MsgKey>,
    pub limitations: Vec<MsgKey>,
    pub anonymized: bool,
}

impl ReportDocument {
    #[allow(clippy::too_many_arguments)]
    pub fn from_diagnosis(
        app_version: impl Into<String>,
        os: OsMeta,
        scenario: Scenario,
        mode: RunMode,
        target: Option<TargetSpec>,
        interfaces: Vec<AdapterRecord>,
        results: Vec<CheckResult>,
        diagnosis: DiagnosisReport,
    ) -> Self {
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self {
            schema_version: REPORT_SCHEMA_VERSION,
            app_version: app_version.into(),
            ruleset_version: RULESET_VERSION.to_owned(),
            created_at: unix_to_iso8601_utc(now_s),
            os,
            scenario,
            mode,
            targets: target.into_iter().collect(),
            interfaces,
            results,
            hypotheses: diagnosis.hypotheses,
            status: diagnosis.status,
            reach: diagnosis.reach,
            adapter_reach: diagnosis.adapter_reach,
            not_checked: diagnosis.not_checked,
            limitations: diagnosis.limitations,
            anonymized: false,
        }
    }
}

/// Преобразование unix-секунд в ISO-8601 UTC без внешних крейтов (алгоритм civil_from_days).
pub fn unix_to_iso8601_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}
