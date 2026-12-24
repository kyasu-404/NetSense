use ns_model::{CheckResult, Observation, ReachLevel, TargetSpec, TcpResultKind};

/// Вычисление достигнутого уровня доступности цели (раздел 5 спецификации).
/// - `Host`: ICMP ответил или TCP ответил (включая refused)
/// - `Service`: TCP connect `ok` или для HTTP(S) получен любой HTTP-статус
/// - `Resource`: HTTP 2xx на заданный URL
/// - Для `\\SERVER\SHARE` уровень не превышает `Service` (доступ к папке не проверяется).
pub fn compute_reach_level(results: &[CheckResult], target: Option<&TargetSpec>) -> ReachLevel {
    let Some(tgt) = target else {
        return ReachLevel::None;
    };
    let tid = tgt.target_id();
    let mut level = ReachLevel::None;

    for r in results {
        let same_target = r.scope.target.as_ref().is_some_and(|t| t.0 == tid);
        match &r.observation {
            Observation::Icmp { received, .. } if same_target && *received > 0 => {
                level = level.max(ReachLevel::Host);
            }
            Observation::Tcp {
                is_user_target,
                is_unc_445,
                outcome,
                ..
            } if *is_user_target || same_target => match outcome {
                TcpResultKind::Ok => {
                    level = level.max(ReachLevel::Service);
                    if *is_unc_445 {
                        // Нельзя завышать уровень для UNC выше Service.
                        continue;
                    }
                }
                TcpResultKind::Refused => {
                    level = level.max(ReachLevel::Host);
                }
                _ => {}
            },
            Observation::Http {
                is_user_target,
                status_code: Some(code),
                ..
            } if *is_user_target || same_target => {
                if (200..300).contains(code) {
                    level = level.max(ReachLevel::Resource);
                } else {
                    level = level.max(ReachLevel::Service);
                }
            }
            _ => {}
        }
    }

    if matches!(tgt, TargetSpec::UncShare { .. }) {
        level = level.min(ReachLevel::Service);
    }
    level
}
