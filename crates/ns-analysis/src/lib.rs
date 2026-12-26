#![forbid(unsafe_code)]

pub mod engine;
pub mod facts;
pub mod rules;

pub use engine::{analyze, evaluate_facts};
pub use facts::{DnsServerFact, FactEvidence, Facts, extract_facts};
pub use rules::{RuleSpec, rules_catalog};
