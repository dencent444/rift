//! Plain terminal output - nmap-style: compact, no colors, no decorations.
//! Each method writes one line to stderr so stdout stays clean for --json / --sarif.

use std::sync::{Arc, Mutex};

/// Keep each untrusted value on one terminal line and remove control sequences.
pub fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| {
            let n = c as u32;
            if c.is_control() || (0x202a..=0x202e).contains(&n) || (0x2066..=0x2069).contains(&n) {
                '\u{FFFD}'
            } else {
                c
            }
        })
        .collect()
}

enum Sink {
    Stderr,
    Buffer(Arc<Mutex<Vec<String>>>),
}

pub struct Output {
    pub json_only: bool,
    sink: Sink,
}

impl Output {
    pub fn new(json_only: bool) -> Self {
        Self {
            json_only,
            sink: Sink::Stderr,
        }
    }

    /// Kept for call-site compatibility; color arg is ignored.
    pub fn new_with_color(json_only: bool, _force_no_color: bool) -> Self {
        Self::new(json_only)
    }

    /// Create an Output that captures all lines into a Vec instead of writing to stderr.
    /// Used in unit tests to verify terminal visibility of errors and findings.
    pub fn capture() -> (Self, Arc<Mutex<Vec<String>>>) {
        let buf = Arc::new(Mutex::new(Vec::<String>::new()));
        let out = Self {
            json_only: false,
            sink: Sink::Buffer(Arc::clone(&buf)),
        };
        (out, buf)
    }

    fn line(&self, marker: &str, message: &str) {
        if self.json_only {
            return;
        }
        let formatted = format!("{} {}", marker, sanitize(message));
        match &self.sink {
            Sink::Stderr => eprintln!("{}", formatted),
            Sink::Buffer(buf) => buf.lock().unwrap().push(formatted),
        }
    }

    pub fn info(&self, msg: &str) {
        self.line("[*]", msg);
    }
    pub fn ok(&self, msg: &str) {
        self.line("[+]", msg);
    }
    pub fn warn(&self, msg: &str) {
        self.line("[!]", msg);
    }
    pub fn err(&self, msg: &str) {
        // Errors surface even in --json/--sarif mode: they are written to stderr,
        // so they never corrupt the machine document on stdout, and a failure such
        // as the database not opening is no longer silently swallowed. (P2)
        let formatted = format!("[-] {}", sanitize(msg));
        match &self.sink {
            Sink::Stderr => eprintln!("{}", formatted),
            Sink::Buffer(buf) => {
                if let Ok(mut b) = buf.lock() {
                    b.push(formatted);
                }
            }
        }
    }
    pub fn critical(&self, msg: &str) {
        self.line("[!]", msg);
    }

    pub fn finding(&self, label: &str, value: &str) {
        if self.json_only {
            return;
        }
        let formatted = format!("    {:<24} {}", sanitize(label), sanitize(value));
        match &self.sink {
            Sink::Stderr => eprintln!("{}", formatted),
            Sink::Buffer(buf) => buf.lock().unwrap().push(formatted),
        }
    }

    pub fn section(&self, title: &str) {
        if self.json_only {
            return;
        }
        let formatted = format!("\n[>] {}", sanitize(title));
        match &self.sink {
            Sink::Stderr => eprintln!("{}", formatted),
            Sink::Buffer(buf) => buf.lock().unwrap().push(formatted),
        }
    }

    pub fn section_end(&self) {}

    pub fn summary_start(&self) {
        if self.json_only {
            return;
        }
        let formatted = "\n[>] Scan summary".to_string();
        match &self.sink {
            Sink::Stderr => eprintln!("{}", formatted),
            Sink::Buffer(buf) => buf.lock().unwrap().push(formatted),
        }
    }

    pub fn summary_row(&self, label: &str, value: &str, highlight: bool) {
        let marker = if highlight { "[!]" } else { "[+]" };
        self.line(marker, &format!("{:<24} {}", label, value));
    }

    pub fn summary_divider(&self) {}
    pub fn summary_end(&self) {}

    pub fn attack_header(&self) {
        if self.json_only {
            return;
        }
        let formatted = "\n[>] Attack suggestions".to_string();
        match &self.sink {
            Sink::Stderr => eprintln!("{}", formatted),
            Sink::Buffer(buf) => buf.lock().unwrap().push(formatted),
        }
    }

    pub fn attack_end(&self) {}

    pub fn attack_row(&self, severity: &str, title: &str) {
        self.line("[!]", &format!("{}  {}", severity, title));
    }

    pub fn attack_detail(&self, label: &str, value: &str) {
        self.finding(label, value);
    }

    pub fn attack_cmd(&self, cmd: &str) {
        if self.json_only {
            return;
        }
        // Print first line of multi-line command; full command is in --json output
        self.line("[$]", cmd.lines().next().unwrap_or(cmd));
    }

    pub fn attack_divider(&self) {}
}

#[cfg(test)]
mod tests {
    #[test]
    fn untrusted_text_cannot_add_terminal_lines_or_escapes() {
        let cleaned = super::sanitize("user\x1b[31m\r\n[+] fake\u{202e}");
        assert!(!cleaned
            .chars()
            .any(|c| matches!(c, '\x1b' | '\r' | '\n' | '\u{202e}')));
        assert!(cleaned.contains("user"));
    }
}
