#![forbid(unsafe_code)]

pub mod i18n;
pub mod sensitive;
pub mod target;
pub mod tri;
pub mod types;

pub use i18n::{ALL_MSG_KEYS, MsgKey, ru};
pub use sensitive::{FilePath, HostName, MacAddr, SensitiveIp, Ssid, UrlValue, UserName};
pub use target::{HttpScheme, ReachLevel, TargetSpec, TargetValidationError};
pub use tri::Tri;
pub use types::*;
