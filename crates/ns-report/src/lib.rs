#![forbid(unsafe_code)]

pub mod anonymize;
pub mod html;
pub mod model;
pub mod preview;
pub mod render;

pub use anonymize::{Anonymizer, ReplacementCategory, ReplacementEntry};
pub use html::{escape_html, render_html, render_html_with_preview};
pub use model::{
    OsMeta, REPORT_SCHEMA_VERSION, RULESET_VERSION, ReportDocument, unix_to_iso8601_utc,
};
pub use preview::{
    ANONYMIZATION_PRESERVED_NOTE, AnonymizationPreview, build_anonymization_preview,
    build_anonymization_preview_with_recording, render_preview_json, render_preview_txt,
};
pub use render::{render_json, render_txt};
