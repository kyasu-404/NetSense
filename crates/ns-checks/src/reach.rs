use ns_model::{CheckResult, Luid, Observation, ReachLevel, TargetSpec, TcpResultKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReachLevels {
    pub host: ReachLevel,
    pub selected_adapter: Option<ReachLevel>,
}

fn compute_reach_for(
    results: &[CheckResult],
    tgt: &TargetSpec,
    only_iface: Option<Luid>,
) -> ReachLevel {
    let tid = tgt.target_id();
    let mut level = ReachLevel::None;

    for r in results {
        if let Some(luid) = only_iface
            && r.path.iface != Some(luid)
        {
            continue;
        }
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

/// Вычисление достигнутого уровня доступности цели с ПК и отдельно по выбранному адаптеру.
pub fn compute_reach_levels(
    results: &[CheckResult],
    target: Option<&TargetSpec>,
    selected_adapter: Option<Luid>,
) -> ReachLevels {
    let Some(tgt) = target else {
        return ReachLevels {
            host: ReachLevel::None,
            selected_adapter: selected_adapter.map(|_| ReachLevel::None),
        };
    };
    ReachLevels {
        host: compute_reach_for(results, tgt, None),
        selected_adapter: selected_adapter.map(|luid| compute_reach_for(results, tgt, Some(luid))),
    }
}

/// Вычисление достигнутого уровня доступности цели (раздел 5 спецификации).
/// - `Host`: ICMP ответил или TCP ответил (включая refused)
/// - `Service`: TCP connect `ok` или для HTTP(S) получен любой HTTP-статус
/// - `Resource`: HTTP 2xx на заданный URL
/// - Для `\\SERVER\SHARE` уровень не превышает `Service` (доступ к папке не проверяется).
pub fn compute_reach_level(results: &[CheckResult], target: Option<&TargetSpec>) -> ReachLevel {
    compute_reach_levels(results, target, None).host
}

#[cfg(test)]
mod tests {
    use ns_model::{
        CheckId, CheckStatus, PathInfo, ProxyConnectKind, ResultId, Scope, TargetId, Timestamp,
        TlsErrorKind, UrlValue,
    };

    use super::*;

    fn http_result(url: &str, path_iface: Option<Luid>) -> CheckResult {
        CheckResult {
            id: ResultId("c11_target".into()),
            check: CheckId::C11,
            scope: Scope {
                iface: None,
                family: None,
                target: Some(TargetId(url.into())),
                ..Default::default()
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
                via_proxy: path_iface.is_none(),
                status_code: Some(200),
                control_match: None,
                redirect: false,
                tls_error: TlsErrorKind::None,
                proxy_connect: ProxyConnectKind::None,
                date_skew_s: None,
                location_header: None,
            },
            os_error: None,
            depends_on: vec![],
        }
    }

    #[test]
    fn reach_splits_host_vs_selected_adapter_when_http_uses_other_interface() {
        let url = "https://app.example.com/";
        let target = TargetSpec::parse(url).unwrap();

        for path_iface in [Some(Luid(2)), None] {
            let results = vec![http_result(url, path_iface)];
            let levels = compute_reach_levels(&results, Some(&target), Some(Luid(1)));
            assert_eq!(levels.host, ReachLevel::Resource);
            assert_eq!(levels.selected_adapter, Some(ReachLevel::None));
        }

        let same_iface = vec![http_result(url, Some(Luid(1)))];
        let levels = compute_reach_levels(&same_iface, Some(&target), Some(Luid(1)));
        assert_eq!(levels.host, ReachLevel::Resource);
        assert_eq!(levels.selected_adapter, Some(ReachLevel::Resource));

        let no_sel = compute_reach_levels(&same_iface, Some(&target), None);
        assert_eq!(no_sel.host, ReachLevel::Resource);
        assert_eq!(no_sel.selected_adapter, None);
    }
}
