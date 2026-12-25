use std::path::PathBuf;

use ns_model::{
    DiagConfig, HostName, Luid, PhaseBudgets, RunMode, Scenario, SensitiveIp, TargetSpec, UrlValue,
};
use serde::{Deserialize, Serialize};

use crate::theme::ThemeMode;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub theme: ThemeMode,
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

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: ThemeMode::System,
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
}

impl SettingsStore {
    pub fn load_default() -> Self {
        let path = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("netsense.json")))
            .unwrap_or_else(|| PathBuf::from("netsense.json"));
        Self::load_from_path(path)
    }

    pub fn load_from_path(path: PathBuf) -> Self {
        if !path.exists() {
            return Self {
                settings: AppSettings::default(),
                path,
                read_only: false,
                notice: None,
            };
        }
        match std::fs::read_to_string(&path) {
            Ok(raw) => match serde_json::from_str::<AppSettings>(&raw) {
                Ok(settings) => Self {
                    settings,
                    path,
                    read_only: false,
                    notice: None,
                },
                Err(e) => Self {
                    settings: AppSettings::default(),
                    path,
                    read_only: false,
                    notice: Some(format!(
                        "Файл настроек повреждён ({e}). Загружены значения по умолчанию."
                    )),
                },
            },
            Err(e) => Self {
                settings: AppSettings::default(),
                path,
                read_only: true,
                notice: Some(format!(
                    "Не удалось прочитать файл настроек ({e}). Работа в памяти."
                )),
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
                self.notice = Some(format!(
                    "Не удалось записать настройки ({e}). Настройки сохраняются только в памяти — выберите другую папку."
                ));
                false
            }
        }
    }

    pub fn set_directory(&mut self, dir: PathBuf) -> bool {
        self.path = dir.join("netsense.json");
        self.read_only = false;
        self.save()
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
        cfg.phase_budgets_ms = self.settings.phase_budgets_ms.clone();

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

        let http_url = self.settings.control_http_url.trim();
        if http_url.starts_with("http://") || http_url.starts_with("https://") {
            cfg.control_http_url = UrlValue(http_url.to_owned());
        }

        let https: Vec<UrlValue> = self
            .settings
            .control_https_urls
            .iter()
            .map(|s| s.trim())
            .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
            .map(|s| UrlValue(s.to_owned()))
            .collect();
        if !https.is_empty() {
            cfg.control_https_urls = https;
        }

        cfg
    }
}
