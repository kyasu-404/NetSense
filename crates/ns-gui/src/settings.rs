use std::path::PathBuf;

use ns_model::{
    DiagConfig, HostName, HttpScheme, Luid, PhaseBudgets, RunMode, Scenario, SensitiveIp,
    TargetSpec, UrlValue,
};
use serde::{Deserialize, Serialize};

use crate::theme::ThemeMode;

pub const DEFAULT_UI_SCALE_PCT: u16 = 100;
pub const MIN_UI_SCALE_PCT: u16 = 85;
pub const MAX_UI_SCALE_PCT: u16 = 150;

fn default_ui_scale_pct() -> u16 {
    DEFAULT_UI_SCALE_PCT
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub theme: ThemeMode,
    #[serde(default = "default_ui_scale_pct")]
    pub ui_scale_pct: u16,
    pub default_mode: RunMode,
    pub no_external: bool,
    pub anonymize_default: bool,
    pub technical_default: bool,
    pub phase_budgets_ms: PhaseBudgets,
    pub ipv4_targets: Vec<String>,
    pub ipv6_targets: Vec<String>,
    pub dns_names: Vec<String>,
    pub control_http_url: String,
    pub control_https_urls: Vec<String>,
}

impl AppSettings {
    pub fn clamped_ui_scale_pct(&self) -> u16 {
        self.ui_scale_pct.clamp(MIN_UI_SCALE_PCT, MAX_UI_SCALE_PCT)
    }

    /// Коэффициент масштабирования для `egui::Context::set_zoom_factor`.
    /// НЕ умножается вручную на DPI Windows — egui сам вычисляет `zoom_factor * native_pixels_per_point`.
    pub fn ui_zoom_factor(&self) -> f32 {
        f32::from(self.clamped_ui_scale_pct()) / 100.0
    }
}

pub fn ms_to_seconds_f64(ms: u32) -> f64 {
    f64::from(ms) / 1000.0
}

pub fn seconds_to_ms_u32(secs: f64, min_ms: u32, max_ms: u32) -> u32 {
    if !secs.is_finite() {
        return min_ms;
    }
    let raw = (secs * 1000.0).round();
    raw.clamp(f64::from(min_ms), f64::from(max_ms)) as u32
}

pub fn format_budget_seconds(ms: u32) -> String {
    if ms.is_multiple_of(1000) {
        format!("{} с", ms / 1000)
    } else {
        let num = format!("{:.3}", f64::from(ms) / 1000.0);
        let trimmed = num.trim_end_matches('0').trim_end_matches('.');
        format!("{trimmed} с")
    }
}

pub fn validate_phase_budgets(b: &PhaseBudgets) -> Vec<String> {
    let mut warnings = Vec::new();
    let quick_sum = b
        .p0_ms
        .saturating_add(b.p1_ms)
        .saturating_add(b.p2_ms)
        .saturating_add(b.p3_ms);
    if b.quick_total_ms < quick_sum {
        warnings.push(format!(
            "Общий лимит быстрого режима ({}) меньше суммы этапов P0–P3 ({}). При запуске будет расширен до {}.",
            format_budget_seconds(b.quick_total_ms),
            format_budget_seconds(quick_sum),
            format_budget_seconds(quick_sum),
        ));
    }
    let ext_sum = quick_sum.saturating_add(b.p4_ms);
    let ext_min = ext_sum.max(b.quick_total_ms);
    if b.extended_total_ms < ext_min {
        warnings.push(format!(
            "Общий лимит расширенного режима ({}) меньше требуемого минимума ({}). При запуске будет расширен до {}.",
            format_budget_seconds(b.extended_total_ms),
            format_budget_seconds(ext_min),
            format_budget_seconds(ext_min),
        ));
    }
    warnings
}

pub fn normalized_phase_budgets(b: &PhaseBudgets) -> PhaseBudgets {
    let mut out = b.clone();
    let quick_sum = out
        .p0_ms
        .saturating_add(out.p1_ms)
        .saturating_add(out.p2_ms)
        .saturating_add(out.p3_ms);
    if out.quick_total_ms < quick_sum {
        out.quick_total_ms = quick_sum;
    }
    let ext_min = quick_sum.saturating_add(out.p4_ms).max(out.quick_total_ms);
    if out.extended_total_ms < ext_min {
        out.extended_total_ms = ext_min;
    }
    out
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: ThemeMode::System,
            ui_scale_pct: DEFAULT_UI_SCALE_PCT,
            default_mode: RunMode::Quick,
            no_external: false,
            anonymize_default: false,
            technical_default: false,
            phase_budgets_ms: PhaseBudgets::default(),
            ipv4_targets: vec![
                "1.1.1.1".to_owned(),
                "8.8.8.8".to_owned(),
                "77.88.88.8".to_owned(),
            ],
            ipv6_targets: vec![
                "2606:4700:4700::1111".to_owned(),
                "2001:4860:4860::8888".to_owned(),
                "2a02:6b8::feed:0ff".to_owned(),
            ],
            dns_names: vec![
                "www.msftconnecttest.com".to_owned(),
                "ya.ru".to_owned(),
                "example.com".to_owned(),
            ],
            control_http_url: "http://www.msftconnecttest.com/connecttest.txt".to_owned(),
            control_https_urls: vec![
                "https://ya.ru/".to_owned(),
                "https://www.microsoft.com/".to_owned(),
            ],
        }
    }
}

#[derive(Debug, Clone)]
pub struct SettingsStore {
    pub settings: AppSettings,
    pub path: PathBuf,
    pub read_only: bool,
    pub notice: Option<String>,
    exe_default_path: PathBuf,
    pointer_file: Option<PathBuf>,
    fallback_path: Option<PathBuf>,
}

fn default_appdata_netsense_dir() -> Option<PathBuf> {
    if cfg!(windows) {
        std::env::var_os("APPDATA")
            .filter(|s| !s.is_empty())
            .or_else(|| std::env::var_os("LOCALAPPDATA").filter(|s| !s.is_empty()))
            .map(|base| PathBuf::from(base).join("NetSense"))
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|s| !s.is_empty())
                    .map(|h| PathBuf::from(h).join(".config"))
            })
            .map(|base| base.join("netsense"))
    }
}

impl SettingsStore {
    pub fn load_default() -> Self {
        let exe_settings_path = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("netsense.json")))
            .unwrap_or_else(|| PathBuf::from("netsense.json"));
        let appdata = default_appdata_netsense_dir();
        let pointer_file = appdata.as_ref().map(|d| d.join("settings_location.txt"));
        let fallback_path = appdata.map(|d| d.join("netsense.json"));
        Self::load_with_paths(exe_settings_path, pointer_file, fallback_path)
    }

    pub fn load_with_paths(
        exe_settings_path: PathBuf,
        pointer_file: Option<PathBuf>,
        fallback_settings_path: Option<PathBuf>,
    ) -> Self {
        let chosen_path = pointer_file
            .as_ref()
            .filter(|ptr| ptr.exists())
            .and_then(|ptr| std::fs::read_to_string(ptr).ok())
            .map(|raw| raw.trim().to_owned())
            .filter(|trimmed| !trimmed.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.exists())
            .or_else(|| {
                if exe_settings_path.exists() {
                    Some(exe_settings_path.clone())
                } else {
                    None
                }
            })
            .or_else(|| {
                fallback_settings_path
                    .as_ref()
                    .filter(|fb| fb.exists())
                    .cloned()
            })
            .unwrap_or_else(|| exe_settings_path.clone());

        Self::load_file_into_store(
            chosen_path,
            exe_settings_path,
            pointer_file,
            fallback_settings_path,
        )
    }

    #[cfg(test)]
    pub fn load_from_path(path: PathBuf) -> Self {
        Self::load_file_into_store(path.clone(), path, None, None)
    }

    fn load_file_into_store(
        path: PathBuf,
        exe_default_path: PathBuf,
        pointer_file: Option<PathBuf>,
        fallback_path: Option<PathBuf>,
    ) -> Self {
        if !path.exists() {
            return Self {
                settings: AppSettings::default(),
                path,
                read_only: false,
                notice: None,
                exe_default_path,
                pointer_file,
                fallback_path,
            };
        }
        match std::fs::read_to_string(&path) {
            Ok(raw) => match serde_json::from_str::<AppSettings>(&raw) {
                Ok(settings) => Self {
                    settings,
                    path,
                    read_only: false,
                    notice: None,
                    exe_default_path,
                    pointer_file,
                    fallback_path,
                },
                Err(e) => Self {
                    settings: AppSettings::default(),
                    path,
                    read_only: false,
                    notice: Some(format!(
                        "Файл настроек повреждён ({e}). Загружены значения по умолчанию."
                    )),
                    exe_default_path,
                    pointer_file,
                    fallback_path,
                },
            },
            Err(e) => Self {
                settings: AppSettings::default(),
                path,
                read_only: true,
                notice: Some(format!(
                    "Не удалось прочитать файл настроек ({e}). Работа в памяти."
                )),
                exe_default_path,
                pointer_file,
                fallback_path,
            },
        }
    }

    pub fn save(&mut self) -> bool {
        let json = match serde_json::to_string_pretty(&self.settings) {
            Ok(j) => j,
            Err(e) => {
                self.notice = Some(format!("Ошибка сериализации настроек: {e}"));
                return false;
            }
        };
        match std::fs::write(&self.path, json) {
            Ok(()) => {
                self.read_only = false;
                self.notice = Some(format!("Настройки сохранены: {}", self.path.display()));
                true
            }
            Err(e) => {
                self.read_only = true;
                self.notice = Some(
                    if self.path == self.exe_default_path && self.fallback_path.is_some() {
                        format!(
                            "Не удалось записать настройки ({e}). Папка с программой недоступна для записи — выберите другую папку через «Выбрать папку…»."
                        )
                    } else {
                        format!(
                            "Не удалось записать настройки ({e}). Настройки сохраняются только в памяти — выберите другую папку."
                        )
                    },
                );
                false
            }
        }
    }

    pub fn set_directory(&mut self, dir: PathBuf) -> bool {
        let prev_path = self.path.clone();
        let prev_read_only = self.read_only;
        self.path = dir.join("netsense.json");
        self.read_only = false;
        if !self.save() {
            self.path = prev_path;
            self.read_only = prev_read_only;
            return false;
        }
        if let Some(ptr) = &self.pointer_file {
            if self.path == self.exe_default_path {
                if let Err(e) = std::fs::remove_file(ptr)
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    self.notice = Some(format!(
                        "Настройки сохранены: {}, но не удалось сбросить сохранённый путь к папке ({e}).",
                        self.path.display()
                    ));
                }
            } else {
                if let Some(parent) = ptr.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if let Err(e) = std::fs::write(ptr, self.path.to_string_lossy().as_ref()) {
                    self.notice = Some(format!(
                        "Настройки сохранены: {}, но не удалось запомнить путь к папке ({e}).",
                        self.path.display()
                    ));
                }
            }
        }
        true
    }

    pub fn validate_control_http_url(&self) -> (Option<UrlValue>, Option<String>) {
        let trimmed = self.settings.control_http_url.trim();
        if trimmed.is_empty() {
            return (None, None);
        }
        match TargetSpec::parse(trimmed) {
            Ok(TargetSpec::Url {
                scheme: HttpScheme::Http | HttpScheme::Https,
                raw,
                ..
            }) => (Some(raw), None),
            _ => (None, Some(trimmed.to_owned())),
        }
    }

    pub fn validate_control_https_urls(&self) -> (Vec<UrlValue>, Vec<String>) {
        let mut valid = Vec::new();
        let mut rejected = Vec::new();
        for entry in &self.settings.control_https_urls {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            match TargetSpec::parse(trimmed) {
                Ok(TargetSpec::Url {
                    scheme: HttpScheme::Https,
                    raw,
                    ..
                }) => valid.push(raw),
                _ => rejected.push(trimmed.to_owned()),
            }
        }
        (valid, rejected)
    }

    pub fn to_diag_config(
        &self,
        scenario: Scenario,
        mode: RunMode,
        target: Option<TargetSpec>,
        selected_adapter: Option<Luid>,
        no_external: bool,
    ) -> DiagConfig {
        let mut cfg = DiagConfig::default_for(scenario);
        cfg.mode = mode;
        cfg.target = target;
        cfg.selected_adapter = selected_adapter;
        cfg.no_external = no_external || scenario == Scenario::Lan;
        cfg.phase_budgets_ms = normalized_phase_budgets(&self.settings.phase_budgets_ms);

        let v4: Vec<SensitiveIp> = self
            .settings
            .ipv4_targets
            .iter()
            .filter_map(|s| s.trim().parse::<std::net::IpAddr>().ok())
            .filter(|ip| ip.is_ipv4())
            .map(SensitiveIp)
            .collect();
        if !v4.is_empty() {
            cfg.ipv4_targets = v4;
        }

        let v6: Vec<SensitiveIp> = self
            .settings
            .ipv6_targets
            .iter()
            .filter_map(|s| s.trim().parse::<std::net::IpAddr>().ok())
            .filter(|ip| ip.is_ipv6())
            .map(SensitiveIp)
            .collect();
        if !v6.is_empty() {
            cfg.ipv6_targets = v6;
        }

        let dns: Vec<HostName> = self
            .settings
            .dns_names
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| HostName(s.to_owned()))
            .collect();
        if !dns.is_empty() {
            cfg.dns_names = dns;
        }

        if let (Some(raw), None) = self.validate_control_http_url() {
            cfg.control_http_url = raw;
        }

        let (https, _) = self.validate_control_https_urls();
        if !https.is_empty() {
            cfg.control_https_urls = https;
        }

        cfg
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_diag_config_rejects_http_scheme_for_control_https_urls() {
        let mut store = SettingsStore::load_from_path(PathBuf::from("nonexistent.json"));
        store.settings.control_https_urls = vec![
            "http://insecure.example/".to_owned(),
            "https://valid.example/".to_owned(),
            "ftp://bad.example/".to_owned(),
        ];
        let cfg = store.to_diag_config(Scenario::Internet, RunMode::Quick, None, None, false);
        assert_eq!(
            cfg.control_https_urls,
            vec![UrlValue("https://valid.example/".to_owned())]
        );
    }

    #[test]
    fn to_diag_config_falls_back_to_default_https_when_only_http_given() {
        let mut store = SettingsStore::load_from_path(PathBuf::from("nonexistent.json"));
        store.settings.control_https_urls = vec!["http://only-plain-http.example/".to_owned()];
        let cfg = store.to_diag_config(Scenario::Internet, RunMode::Quick, None, None, false);
        assert!(
            cfg.control_https_urls
                .iter()
                .all(|u| u.0.starts_with("https://"))
        );
        assert!(!cfg.control_https_urls.is_empty());
    }

    #[test]
    fn custom_settings_directory_persists_across_restart() {
        let root =
            std::env::temp_dir().join(format!("netsense_dir_persist_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let exe_dir = root.join("exe_dir");
        let custom_dir = root.join("custom_dir");
        let appdata_dir = root.join("appdata");
        std::fs::create_dir_all(&exe_dir).unwrap();
        std::fs::create_dir_all(&custom_dir).unwrap();

        let exe_cfg = exe_dir.join("netsense.json");
        let pointer = appdata_dir.join("settings_location.txt");
        let fallback = appdata_dir.join("netsense.json");

        let mut store = SettingsStore::load_with_paths(
            exe_cfg.clone(),
            Some(pointer.clone()),
            Some(fallback.clone()),
        );
        store.settings.no_external = true;
        assert!(store.set_directory(custom_dir.clone()));
        assert_eq!(store.path, custom_dir.join("netsense.json"));

        // Simulated restart:
        let reloaded = SettingsStore::load_with_paths(
            exe_cfg.clone(),
            Some(pointer.clone()),
            Some(fallback.clone()),
        );
        assert_eq!(reloaded.path, custom_dir.join("netsense.json"));
        assert!(reloaded.settings.no_external);

        // Returning to exe_dir removes pointer_file cleanly:
        let mut back = reloaded;
        assert!(back.set_directory(exe_dir));
        assert_eq!(back.path, exe_cfg);
        assert!(!pointer.exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn load_with_paths_uses_fallback_when_pointer_and_exe_missing() {
        let root = std::env::temp_dir().join(format!("netsense_fallback_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let exe_dir = root.join("exe_dir");
        let appdata_dir = root.join("appdata");
        std::fs::create_dir_all(&exe_dir).unwrap();
        std::fs::create_dir_all(&appdata_dir).unwrap();

        let exe_cfg = exe_dir.join("netsense.json");
        let pointer = appdata_dir.join("settings_location.txt");
        let fallback = appdata_dir.join("netsense.json");

        let fb_settings = AppSettings {
            anonymize_default: true,
            ..AppSettings::default()
        };
        std::fs::write(&fallback, serde_json::to_string(&fb_settings).unwrap()).unwrap();

        let loaded = SettingsStore::load_with_paths(exe_cfg, Some(pointer), Some(fallback.clone()));
        assert_eq!(loaded.path, fallback);
        assert!(loaded.settings.anonymize_default);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn validate_control_https_urls_rejects_credentials_and_malformed_and_checks_http_url() {
        let mut store = SettingsStore::load_from_path(PathBuf::from("nonexistent.json"));
        store.settings.control_https_urls = vec![
            "https://user:pass@secret.example/".to_owned(),
            "https://".to_owned(),
            "not a url".to_owned(),
            "https://ok.example/path".to_owned(),
        ];
        store.settings.control_http_url = "ftp://invalid.example/".to_owned();

        let (valid, rejected) = store.validate_control_https_urls();
        assert_eq!(valid, vec![UrlValue("https://ok.example/path".to_owned())]);
        assert_eq!(
            rejected,
            vec![
                "https://user:pass@secret.example/".to_owned(),
                "https://".to_owned(),
                "not a url".to_owned(),
            ]
        );

        let cfg = store.to_diag_config(Scenario::Internet, RunMode::Quick, None, None, false);
        assert_eq!(
            cfg.control_https_urls,
            vec![UrlValue("https://ok.example/path".to_owned())]
        );
        assert!(cfg.control_http_url.0.starts_with("http://"));
    }

    #[test]
    fn gui_save_settings_shows_russian_warning_on_rejected_https_urls() {
        let root = std::env::temp_dir().join(format!("netsense_gui_warn_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let store = SettingsStore::load_from_path(root.join("netsense.json"));
        let mut app = crate::state::NetSenseApp::new(store, None, "test".to_owned());
        app.settings_https_buf = "http://plain.example/, https://good.example/".to_owned();
        app.save_settings();

        let notice = app.store.notice.as_deref().unwrap_or("");
        assert!(notice.contains("Отклонены некорректные контрольные HTTPS URL (требуется https://): http://plain.example/"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn set_directory_to_nonexistent_dir_rolls_back_path_and_read_only_state() {
        let root =
            std::env::temp_dir().join(format!("netsense_dir_rollback_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let original_path = root.join("netsense.json");
        let mut store = SettingsStore::load_from_path(original_path.clone());
        assert!(!store.read_only);

        let missing_dir = root.join("does_not_exist").join("nested");
        assert!(!store.set_directory(missing_dir));
        assert_eq!(store.path, original_path);
        assert!(!store.read_only);

        let notice = store.notice.as_deref().unwrap_or("");
        assert!(!notice.is_empty());
        assert!(notice.contains("Не удалось записать настройки"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn set_directory_to_exe_dir_reports_non_not_found_pointer_removal_error() {
        let root = std::env::temp_dir().join(format!("netsense_ptr_rm_err_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let exe_dir = root.join("exe_dir");
        let pointer_as_dir = root.join("appdata").join("settings_location.txt");
        std::fs::create_dir_all(&exe_dir).unwrap();
        // Make pointer_file a directory so std::fs::remove_file fails with a non-NotFound error.
        std::fs::create_dir_all(&pointer_as_dir).unwrap();

        let exe_cfg = exe_dir.join("netsense.json");
        let mut store =
            SettingsStore::load_with_paths(exe_cfg.clone(), Some(pointer_as_dir.clone()), None);
        assert!(store.set_directory(exe_dir.clone()));

        let notice = store.notice.as_deref().unwrap_or("");
        assert!(
            notice.contains("не удалось"),
            "expected pointer removal error in notice, got: {notice:?}"
        );
        assert!(crate::views::settings_view::is_warning_notice(
            notice,
            store.read_only
        ));

        // When pointer_file does not exist (NotFound), returning to exe_dir succeeds quietly.
        std::fs::remove_dir(&pointer_as_dir).unwrap();
        assert!(store.set_directory(exe_dir));
        let clean_notice = store.notice.as_deref().unwrap_or("");
        assert!(
            !clean_notice.contains("не удалось"),
            "NotFound removal should not produce warning: {clean_notice:?}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn gui_save_settings_warns_on_invalid_control_http_url() {
        let root =
            std::env::temp_dir().join(format!("netsense_gui_http_warn_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let store = SettingsStore::load_from_path(root.join("netsense.json"));
        let mut app = crate::state::NetSenseApp::new(store, None, "test".to_owned());
        app.store.settings.control_http_url = "ftp://bad.example/probe".to_owned();
        app.save_settings();

        let notice = app.store.notice.as_deref().unwrap_or("");
        assert!(
            notice.contains("Отклонён некорректный контрольный HTTP URL")
                && notice.contains("ftp://bad.example/probe"),
            "expected invalid control_http_url warning in notice, got: {notice:?}"
        );
        assert!(
            crate::views::settings_view::is_warning_notice(notice, app.store.read_only),
            "invalid control_http_url notice must trigger warning tone: {notice:?}"
        );

        // Valid HTTP URL produces no warning:
        app.store.settings.control_http_url = "http://probe.example/ok".to_owned();
        app.save_settings();
        let ok_notice = app.store.notice.as_deref().unwrap_or("");
        assert!(
            !crate::views::settings_view::is_warning_notice(ok_notice, app.store.read_only),
            "valid control_http_url should not warn: {ok_notice:?}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn legacy_config_without_ui_scale_loads_at_100_percent() {
        let legacy_json = r#"{
            "theme": "dark",
            "default_mode": "extended",
            "no_external": true
        }"#;
        let parsed: AppSettings = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(parsed.ui_scale_pct, 100);
        assert!((parsed.ui_zoom_factor() - 1.0).abs() < f32::EPSILON);

        let mut clamped = parsed;
        clamped.ui_scale_pct = 40;
        assert_eq!(clamped.clamped_ui_scale_pct(), MIN_UI_SCALE_PCT);
        clamped.ui_scale_pct = 300;
        assert_eq!(clamped.clamped_ui_scale_pct(), MAX_UI_SCALE_PCT);
    }

    #[test]
    fn seconds_conversion_preserves_millisecond_precision_and_checks_total_limits() {
        for ms in [500u32, 1250, 2250, 4001, 13_500, 30_000, 120_000] {
            let s = ms_to_seconds_f64(ms);
            assert_eq!(seconds_to_ms_u32(s, 500, 300_000), ms);
        }
        assert_eq!(format_budget_seconds(2_000), "2 с");
        assert_eq!(format_budget_seconds(2_500), "2.5 с");
        assert_eq!(format_budget_seconds(2_250), "2.25 с");
        assert_eq!(format_budget_seconds(4_001), "4.001 с");

        let bad = PhaseBudgets {
            p0_ms: 3_000,
            p1_ms: 5_000,
            p2_ms: 8_000,
            p3_ms: 14_000,
            p4_ms: 5_000,
            quick_total_ms: 15_000,
            extended_total_ms: 20_000,
        };
        let warns = validate_phase_budgets(&bad);
        assert_eq!(
            warns.len(),
            2,
            "expected quick & extended warnings: {warns:?}"
        );

        let norm = normalized_phase_budgets(&bad);
        assert_eq!(norm.quick_total_ms, 30_000);
        assert_eq!(norm.extended_total_ms, 35_000);
        assert!(validate_phase_budgets(&norm).is_empty());
    }
}
