//! D26 SSRF. Copied from ApexOS `is_blocked_ip` / `vetted_socket_addrs`, then
//! tightened: HTTPS-only by default; RFC1918 only with the allow_private pair.
//!
//! This module is DNS-free. Literal IPs and hostnames are checked statically.
//! Connect-time `PublicOnlyResolver` lands in S3 with reqwest.

use std::net::IpAddr;
use std::str::FromStr;

use url::Url;

use crate::error::{AditusError, ErrorCode};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SsrfPolicy {
    /// Per-entry `allow_http` (D26).
    pub allow_http: bool,
    /// Per-entry `allow_private` **and** process `ADITUS_ALLOW_PRIVATE=1`.
    pub allow_private: bool,
}

/// Hostnames that are never origins, even with `allow_private`.
const BLOCKED_HOSTS: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
];

/// True if the address must not be reached without `allow_private`.
/// Loopback / link-local / unspecified stay blocked even with `allow_private`
/// (confused-deputy / cloud metadata). RFC1918 and IPv6 ULA need the flag.
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    is_blocked_ip_with(ip, false)
}

pub fn is_blocked_ip_with(ip: IpAddr, allow_private: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() {
                return true;
            }
            if v4.is_private() {
                return !allow_private;
            }
            false
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_blocked_ip_with(IpAddr::V4(v4), allow_private);
            }
            let seg = v6.segments()[0];
            // link-local fe80::/10 — always blocked
            if (seg & 0xffc0) == 0xfe80 {
                return true;
            }
            // unique-local fc00::/7 — LAN, needs allow_private
            if (seg & 0xfe00) == 0xfc00 {
                return !allow_private;
            }
            false
        }
    }
}

pub fn ssrf_check(url: &str, policy: SsrfPolicy) -> Result<(), AditusError> {
    let parsed = Url::parse(url)
        .map_err(|e| AditusError::new(ErrorCode::Ssrf, format!("invalid url: {e}")))?;
    match parsed.scheme() {
        "https" => {}
        "http" if policy.allow_http => {}
        "http" => {
            return Err(AditusError::new(
                ErrorCode::Ssrf,
                "http origins require allow_http",
            ));
        }
        other => {
            return Err(AditusError::new(
                ErrorCode::Ssrf,
                format!("blocked scheme {other}"),
            ));
        }
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| AditusError::new(ErrorCode::Ssrf, "url has no host"))?;
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let host_lc = bare.to_ascii_lowercase();
    if BLOCKED_HOSTS.contains(&host_lc.as_str()) {
        return Err(AditusError::new(
            ErrorCode::Ssrf,
            format!("blocked hostname {host_lc}"),
        ));
    }
    if let Ok(ip) = IpAddr::from_str(bare) {
        if is_blocked_ip_with(ip, policy.allow_private) {
            return Err(AditusError::new(
                ErrorCode::Ssrf,
                format!("blocked: {ip} is a non-public address"),
            ));
        }
    }
    Ok(())
}

/// Same-host redirect is allowed; host change fails closed (S3 hop rule, testable here).
pub fn same_host(a: &str, b: &str) -> Result<bool, AditusError> {
    let ua = Url::parse(a)?;
    let ub = Url::parse(b)?;
    Ok(ua.host_str().map(|s| s.to_ascii_lowercase())
        == ub.host_str().map(|s| s.to_ascii_lowercase())
        && ua.scheme() == ub.scheme())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_blocked_ip_corpus() {
        let blocked = [
            "127.0.0.1",
            "127.9.9.9",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "::ffff:192.168.1.1",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
        ];
        for ip in blocked {
            assert!(
                is_blocked_ip(IpAddr::from_str(ip).unwrap()),
                "{ip} must be blocked"
            );
        }
        let allowed = [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "2606:4700:4700::1111",
        ];
        for ip in allowed {
            assert!(
                !is_blocked_ip(IpAddr::from_str(ip).unwrap()),
                "{ip} must be allowed"
            );
        }
    }

    #[test]
    fn allow_private_unblocks_rfc1918_not_loopback() {
        let lan = IpAddr::from_str("192.168.0.10").unwrap();
        let loopback = IpAddr::from_str("127.0.0.1").unwrap();
        let meta = IpAddr::from_str("169.254.169.254").unwrap();
        assert!(is_blocked_ip_with(lan, false));
        assert!(!is_blocked_ip_with(lan, true));
        assert!(is_blocked_ip_with(loopback, true));
        assert!(is_blocked_ip_with(meta, true));
    }

    #[test]
    fn https_public_literal_ok() {
        ssrf_check("https://8.8.8.8/", SsrfPolicy::default()).unwrap();
        ssrf_check("https://1.1.1.1/mcp", SsrfPolicy::default()).unwrap();
    }

    #[test]
    fn http_requires_flag() {
        assert_eq!(
            ssrf_check("http://8.8.8.8/", SsrfPolicy::default())
                .unwrap_err()
                .code,
            ErrorCode::Ssrf
        );
        ssrf_check(
            "http://8.8.8.8/",
            SsrfPolicy {
                allow_http: true,
                allow_private: false,
            },
        )
        .unwrap();
    }

    #[test]
    fn rejects_loopback_metadata_file() {
        let p = SsrfPolicy::default();
        for u in [
            "https://127.0.0.1/",
            "https://localhost/mcp",
            "https://169.254.169.254/",
            "https://metadata.google.internal/",
            "file:///etc/passwd",
            "",
            "not a url",
        ] {
            assert!(ssrf_check(u, p).is_err(), "must reject {u:?}");
        }
    }

    #[test]
    fn same_host_path_ok_host_change_not() {
        assert!(same_host("https://mcp.example/v1", "https://mcp.example/session/abc").unwrap());
        assert!(!same_host("https://mcp.example/v1", "https://evil.example/v1").unwrap());
    }
}
