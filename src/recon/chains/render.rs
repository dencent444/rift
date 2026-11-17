use super::*;

pub(super) fn print(suggestions: &[AttackSuggestion], out: &Output) {
    // Print suggestions using new attack box UI
    if !suggestions.is_empty() {
        out.attack_header();
        let mut first = true;
        for s in suggestions {
            if !first {
                out.attack_divider();
            }
            first = false;
            out.attack_row(s.severity, s.title);
            out.attack_detail("why:", &s.why);
            out.attack_detail("tool:", s.tool);
            out.attack_cmd(&s.command);
        }
        out.attack_end();
    }
}
