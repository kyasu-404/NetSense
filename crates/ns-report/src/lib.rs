#![forbid(unsafe_code)]

pub mod anonymize;
pub mod model;
pub mod render;

pub use anonymize::Anonymizer;
pub use model::{
    OsMeta, REPORT_SCHEMA_VERSION, RULESET_VERSION, ReportDocument, unix_to_iso8601_utc,
};
pub use render::{render_json, render_txt};
