use ns_platform::RecordingFile;
use serde::{Deserialize, Serialize};

use crate::anonymize::{Anonymizer, ReplacementEntry};
use crate::model::ReportDocument;

pub const ANONYMIZATION_PRESERVED_NOTE: &str = "Сохранены диапазоны адресов (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7, fe80::/10), loopback, APIPA, multicast, тестовые цели по умолчанию и структура сети. Абсолютная анонимность не гарантируется.";

/// Предпросмотр обезличивания: список замен, готовый обезличенный отчёт и примечание о сохраняемых данных.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnonymizationPreview {
    pub replacements: Vec<ReplacementEntry>,
    pub anonymized_report: ReportDocument,
    pub preserved_note: String,
}

pub fn build_anonymization_preview(doc: &ReportDocument) -> AnonymizationPreview {
    let (preview, _) = build_anonymization_preview_with_recording(doc, None);
    preview
}

pub fn build_anonymization_preview_with_recording(
    doc: &ReportDocument,
    rec: Option<&RecordingFile>,
) -> (AnonymizationPreview, Option<RecordingFile>) {
    let mut anon = Anonymizer::new();
    let mut anonymized_report = doc.clone();
    anon.anonymize_report(&mut anonymized_report);

    let anonymized_rec = rec.map(|r| {
        let mut copy = r.clone();
        anon.anonymize_recording(&mut copy);
        copy
    });

    let preview = AnonymizationPreview {
        replacements: anon.replacements(),
        anonymized_report,
        preserved_note: ANONYMIZATION_PRESERVED_NOTE.to_owned(),
    };
    (preview, anonymized_rec)
}

pub fn render_preview_txt(preview: &AnonymizationPreview) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "=== Предпросмотр обезличивания NetSense (замен: {}) ===\n\n",
        preview.replacements.len()
    ));

    if preview.replacements.is_empty() {
        s.push_str("Чувствительных значений для замены не обнаружено.\n");
    } else {
        for r in &preview.replacements {
            s.push_str(&format!(
                "  [{}] {} -> {}\n",
                r.category.label_ru(),
                r.original,
                r.anonymized
            ));
        }
    }

    s.push_str(&format!("\n{}\n", preview.preserved_note));
    s
}

pub fn render_preview_json(preview: &AnonymizationPreview) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(preview)
}
