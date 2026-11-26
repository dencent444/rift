use crate::recon::chains::AttackSuggestion;
use crate::recon::{ScanResult, ScanSummary};

mod html;
mod markdown;
mod summary;

pub use html::generate_html;
pub use markdown::generate_markdown;
use summary::{build_executive_summary, build_remediation_checklist, build_risk_table};

pub(super) fn escape_md(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}
