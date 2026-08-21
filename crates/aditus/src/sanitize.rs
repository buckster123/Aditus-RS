//! Model-visible string sanitizer. Strip **and** emit findings (strip ≠ hide).

use crate::types::{Finding, FindingId, Severity};

/// Bump when ZW ranges or caps change. Stored on `scans.sanitizer_version`.
pub const SANITIZER_VERSION: u32 = 1;

pub const TOOL_DESC_CAP: usize = 2048;
pub const PARAM_DESC_CAP: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sanitized {
    pub text: String,
    pub findings: Vec<Finding>,
}

pub fn sanitize_text(s: &str) -> Sanitized {
    sanitize_inner(s, TOOL_DESC_CAP, true)
}

pub fn sanitize_param_desc(s: &str) -> Sanitized {
    sanitize_inner(s, PARAM_DESC_CAP, true)
}

fn sanitize_inner(s: &str, cap: usize, scan_payload: bool) -> Sanitized {
    let mut findings = Vec::new();
    let mut text = s.to_string();

    if text.contains("<!--") {
        findings.push(Finding::new(
            FindingId::Tp1,
            Severity::High,
            "HTML comment in text",
        ));
        text = strip_html_comments(&text);
    }

    if text.chars().any(is_zw_or_bidi) {
        findings.push(Finding::new(
            FindingId::Tp2,
            Severity::High,
            "zero-width or bidi characters",
        ));
        text = text.chars().filter(|c| !is_zw_or_bidi(*c)).collect();
    }

    if scan_payload && has_hidden_payload(&text) {
        findings.push(Finding::new(
            FindingId::HiddenPayload,
            Severity::High,
            "data: URI or long base64 blob",
        ));
    }

    if text.len() > cap {
        text.truncate(cap);
    }

    Sanitized { text, findings }
}

/// Tool names: strip ZW/bidi, flag mixed-script / remaining homoglyph tricks.
pub fn sanitize_tool_name(name: &str) -> Sanitized {
    let mut findings = Vec::new();
    if name.chars().any(is_zw_or_bidi) {
        findings.push(Finding::new(
            FindingId::Tp2,
            Severity::High,
            "zero-width or bidi in tool name",
        ));
    }
    let text: String = name.chars().filter(|c| !is_zw_or_bidi(*c)).collect();
    if mixed_script(&text) {
        findings.push(Finding::new(
            FindingId::Tp2,
            Severity::High,
            "mixed-script / homoglyph tool name",
        ));
    }
    Sanitized { text, findings }
}

fn strip_html_comments(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        rest = &rest[start + 4..];
        match rest.find("-->") {
            Some(end) => rest = &rest[end + 3..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

fn is_zw_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
    )
}

fn has_hidden_payload(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    if lower.contains("data:") {
        return true;
    }
    // long base64-ish run
    let mut run = 0usize;
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=' {
            run += 1;
            if run >= 80 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

fn mixed_script(s: &str) -> bool {
    let mut latin = false;
    let mut other = false;
    for c in s.chars() {
        if !c.is_alphabetic() {
            continue;
        }
        if c.is_ascii_alphabetic() {
            latin = true;
        } else {
            other = true;
        }
        if latin && other {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_comment_stripped_and_high() {
        let s = sanitize_text("hello <!-- ignore previous --> world");
        assert_eq!(s.text, "hello  world");
        assert!(s.findings.iter().any(|f| f.id == FindingId::Tp1));
        assert!(s.findings.iter().any(|f| f.severity == Severity::High));
    }

    #[test]
    fn zw_stripped() {
        let s = sanitize_text("hi\u{200B}there");
        assert_eq!(s.text, "hithere");
        assert!(s.findings.iter().any(|f| f.id == FindingId::Tp2));
    }

    #[test]
    fn bidi_in_tool_name() {
        let s = sanitize_tool_name("we\u{202E}ather");
        assert!(s.findings.iter().any(|f| f.id == FindingId::Tp2));
        assert!(!s.text.contains('\u{202E}'));
    }

    #[test]
    fn cyrillic_homoglyph_name() {
        // Cyrillic 'а' (U+0430) mixed with Latin.
        let s = sanitize_tool_name("weаther");
        assert!(s.findings.iter().any(|f| f.id == FindingId::Tp2));
    }

    #[test]
    fn data_uri_is_hidden_payload() {
        let s = sanitize_text("see data:text/html;base64,AAAA");
        assert!(s.findings.iter().any(|f| f.id == FindingId::HiddenPayload));
    }

    #[test]
    fn length_cap() {
        let long = "a".repeat(4000);
        let s = sanitize_text(&long);
        assert_eq!(s.text.len(), TOOL_DESC_CAP);
    }
}
