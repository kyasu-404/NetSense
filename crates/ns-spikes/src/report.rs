use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CheckOutcome {
    Pass,
    Fail,
    NotVerified,
}

impl CheckOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::NotVerified => "NOT_VERIFIED",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SubCheck {
    pub id: String,
    pub title: String,
    pub outcome: CheckOutcome,
    pub duration_ms: u64,
    pub summary: String,
    pub details: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_verified_reason: Option<String>,
}

impl SubCheck {
    pub fn pass(
        id: impl Into<String>,
        title: impl Into<String>,
        duration_ms: u64,
        summary: impl Into<String>,
        details: serde_json::Value,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            outcome: CheckOutcome::Pass,
            duration_ms,
            summary: summary.into(),
            details,
            not_verified_reason: None,
        }
    }

    pub fn fail(
        id: impl Into<String>,
        title: impl Into<String>,
        duration_ms: u64,
        summary: impl Into<String>,
        details: serde_json::Value,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            outcome: CheckOutcome::Fail,
            duration_ms,
            summary: summary.into(),
            details,
            not_verified_reason: None,
        }
    }

    pub fn not_verified(
        id: impl Into<String>,
        title: impl Into<String>,
        duration_ms: u64,
        summary: impl Into<String>,
        reason: impl Into<String>,
        details: serde_json::Value,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            outcome: CheckOutcome::NotVerified,
            duration_ms,
            summary: summary.into(),
            details,
            not_verified_reason: Some(reason.into()),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SpikeReport {
    pub spike_id: String,
    pub title: String,
    pub outcome: CheckOutcome,
    pub checks: Vec<SubCheck>,
}

impl SpikeReport {
    pub fn from_checks(
        spike_id: impl Into<String>,
        title: impl Into<String>,
        checks: Vec<SubCheck>,
    ) -> Self {
        let outcome = aggregate_outcomes(checks.iter().map(|c| c.outcome));
        Self {
            spike_id: spike_id.into(),
            title: title.into(),
            outcome,
            checks,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Counts {
    pub pass: usize,
    pub fail: usize,
    pub not_verified: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnvironmentInfo {
    pub os: String,
    pub arch: String,
    pub executable: String,
    pub timestamp_unix_s: u64,
    pub no_external: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunReport {
    pub tool: String,
    pub version: String,
    pub environment: EnvironmentInfo,
    pub outcome: CheckOutcome,
    pub check_counts: Counts,
    pub spikes: Vec<SpikeReport>,
}

impl RunReport {
    pub fn from_spikes(spikes: Vec<SpikeReport>, no_external: bool) -> Self {
        let mut pass = 0usize;
        let mut fail = 0usize;
        let mut not_verified = 0usize;

        for s in &spikes {
            for c in &s.checks {
                match c.outcome {
                    CheckOutcome::Pass => pass += 1,
                    CheckOutcome::Fail => fail += 1,
                    CheckOutcome::NotVerified => not_verified += 1,
                }
            }
        }

        let outcome = aggregate_outcomes(spikes.iter().map(|s| s.outcome));
        let timestamp_unix_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let executable = std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "unknown".to_owned());

        Self {
            tool: "ns-spikes".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            environment: EnvironmentInfo {
                os: os_version_string(),
                arch: std::env::consts::ARCH.to_owned(),
                executable,
                timestamp_unix_s,
                no_external,
            },
            outcome,
            check_counts: Counts {
                pass,
                fail,
                not_verified,
            },
            spikes,
        }
    }

    pub fn exit_code(&self) -> i32 {
        match self.outcome {
            CheckOutcome::Pass => 0,
            CheckOutcome::Fail => 1,
            CheckOutcome::NotVerified => 2,
        }
    }

    pub fn render_txt(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "=== {} v{} | ИТОГ: {} ===\n",
            self.tool,
            self.version,
            self.outcome.as_str()
        ));
        out.push_str(&format!(
            "ОС: {} ({}) | Executable: {}\n",
            self.environment.os, self.environment.arch, self.environment.executable
        ));
        out.push_str(&format!(
            "Подпроверки: {} pass, {} not_verified, {} fail | no_external={}\n\n",
            self.check_counts.pass,
            self.check_counts.not_verified,
            self.check_counts.fail,
            self.environment.no_external
        ));

        for spike in &self.spikes {
            let sp = spike
                .checks
                .iter()
                .filter(|c| c.outcome == CheckOutcome::Pass)
                .count();
            let snv = spike
                .checks
                .iter()
                .filter(|c| c.outcome == CheckOutcome::NotVerified)
                .count();
            let sf = spike
                .checks
                .iter()
                .filter(|c| c.outcome == CheckOutcome::Fail)
                .count();
            out.push_str(&format!(
                "[{}] {} — {} ({} pass, {} not_verified, {} fail)\n",
                spike.outcome.as_str(),
                spike.spike_id,
                spike.title,
                sp,
                snv,
                sf
            ));
            for check in &spike.checks {
                out.push_str(&format!(
                    "  - [{}] {} ({} ms): {}\n",
                    check.outcome.as_str(),
                    check.id,
                    check.duration_ms,
                    check.summary
                ));
                if let Some(reason) = &check.not_verified_reason {
                    out.push_str(&format!("      Причина/как проверить: {reason}\n"));
                }
            }
            out.push('\n');
        }
        out
    }

    pub fn render_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

pub fn aggregate_outcomes(outcomes: impl IntoIterator<Item = CheckOutcome>) -> CheckOutcome {
    let mut saw_any = false;
    let mut saw_not_verified = false;
    for o in outcomes {
        saw_any = true;
        match o {
            CheckOutcome::Fail => return CheckOutcome::Fail,
            CheckOutcome::NotVerified => saw_not_verified = true,
            CheckOutcome::Pass => {}
        }
    }
    if !saw_any || saw_not_verified {
        CheckOutcome::NotVerified
    } else {
        CheckOutcome::Pass
    }
}

#[cfg(windows)]
fn os_version_string() -> String {
    use windows::Win32::System::SystemInformation::OSVERSIONINFOW;

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn RtlGetVersion(version_information: *mut OSVERSIONINFOW) -> i32;
    }

    let mut info = OSVERSIONINFOW {
        dwOSVersionInfoSize: std::mem::size_of::<OSVERSIONINFOW>() as u32,
        ..Default::default()
    };
    let status = unsafe { RtlGetVersion(&mut info) };
    if status == 0 {
        format!(
            "Windows {}.{}.{}",
            info.dwMajorVersion, info.dwMinorVersion, info.dwBuildNumber
        )
    } else {
        format!("Windows (RtlGetVersion status={status})")
    }
}

#[cfg(not(windows))]
fn os_version_string() -> String {
    std::env::consts::OS.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_empty_is_not_verified() {
        assert_eq!(aggregate_outcomes([]), CheckOutcome::NotVerified);
    }

    #[test]
    fn aggregate_all_pass_is_pass() {
        assert_eq!(
            aggregate_outcomes([CheckOutcome::Pass, CheckOutcome::Pass]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn aggregate_pass_plus_not_verified_is_not_verified() {
        assert_eq!(
            aggregate_outcomes([CheckOutcome::Pass, CheckOutcome::NotVerified]),
            CheckOutcome::NotVerified
        );
    }

    #[test]
    fn aggregate_any_fail_is_fail() {
        assert_eq!(
            aggregate_outcomes([
                CheckOutcome::Pass,
                CheckOutcome::NotVerified,
                CheckOutcome::Fail
            ]),
            CheckOutcome::Fail
        );
    }

    #[test]
    fn exit_codes_match_spec() {
        let pass_run = RunReport::from_spikes(
            vec![SpikeReport::from_checks(
                "S1",
                "t",
                vec![SubCheck::pass("c1", "t", 1, "ok", serde_json::json!({}))],
            )],
            false,
        );
        assert_eq!(pass_run.exit_code(), 0);

        let nv_run = RunReport::from_spikes(
            vec![SpikeReport::from_checks(
                "S1",
                "t",
                vec![
                    SubCheck::pass("c1", "t", 1, "ok", serde_json::json!({})),
                    SubCheck::not_verified("c2", "t", 1, "skip", "reason", serde_json::json!({})),
                ],
            )],
            false,
        );
        assert_eq!(nv_run.exit_code(), 2);

        let fail_run = RunReport::from_spikes(
            vec![SpikeReport::from_checks(
                "S1",
                "t",
                vec![SubCheck::fail("c1", "t", 1, "bad", serde_json::json!({}))],
            )],
            false,
        );
        assert_eq!(fail_run.exit_code(), 1);
    }
}
