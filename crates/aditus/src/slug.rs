//! Slug = sanitized title/host + `-` + first 8 of the ULID.

const ULID_TAKE: usize = 8;
const BASE_MAX: usize = 48;

/// `[a-z0-9-]{1,64}` from a title or host plus a ULID suffix.
pub fn slug_from(title_or_host: &str, ulid: &str) -> String {
    let mut base = sanitize_base(title_or_host);
    if base.is_empty() {
        base.push_str("entry");
    }
    let suffix = ulid_suffix(ulid);
    let mut s = format!("{base}-{suffix}");
    if s.len() > 64 {
        s.truncate(64);
        s = s.trim_end_matches('-').to_string();
    }
    s
}

/// Append `-2`, `-3`, … when a slug is taken (revoked reuse).
pub fn slug_with_generation(base_slug: &str, generation: u32) -> String {
    if generation <= 1 {
        return base_slug.to_string();
    }
    let mut s = format!("{base_slug}-{generation}");
    if s.len() > 64 {
        s.truncate(64);
        s = s.trim_end_matches('-').to_string();
    }
    s
}

fn ulid_suffix(ulid: &str) -> String {
    ulid.chars()
        .flat_map(|c| c.to_lowercase())
        .filter(|c| c.is_ascii_alphanumeric())
        .take(ULID_TAKE)
        .collect()
}

fn sanitize_base(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for c in raw.chars().flat_map(|c| c.to_lowercase()) {
        let ok = c.is_ascii_lowercase() || c.is_ascii_digit();
        if ok {
            out.push(c);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= BASE_MAX {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn title_and_ulid() {
        let s = slug_from("Hello World", "01HZYXKABCDEFG");
        assert!(s.starts_with("hello-world-"));
        assert!(s
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'));
        assert!(s.len() <= 64);
        assert_eq!(s, "hello-world-01hzyxka");
    }

    #[test]
    fn empty_becomes_entry() {
        let s = slug_from("???", "01ABCDEF");
        assert!(s.starts_with("entry-"));
    }

    #[test]
    fn generation_suffix() {
        assert_eq!(
            slug_with_generation("weather-01hzyxka", 1),
            "weather-01hzyxka"
        );
        assert_eq!(
            slug_with_generation("weather-01hzyxka", 2),
            "weather-01hzyxka-2"
        );
    }
}
