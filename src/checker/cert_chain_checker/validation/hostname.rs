use crate::types::check_result::CheckResult;
use openssl::x509::X509Ref;
use std::net::IpAddr;

pub fn check_leaf_matches_hostname(leaf: &X509Ref, hostname: &str, out: &mut CheckResult) {
    if !leaf_matches_hostname(leaf, hostname) {
        out.add_error(format!(
            "Leaf certificate does not match hostname '{hostname}'"
        ));
    }
}

fn leaf_matches_hostname(cert: &X509Ref, hostname: &str) -> bool {
    let hostname = hostname.to_lowercase();

    // IP address targets (IPv6 hosts come bracketed from the URL) are only
    // matched against IP SANs, never against DNS SANs or the CN
    let ip_candidate = hostname
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(&hostname);
    if let Ok(ip) = ip_candidate.parse::<IpAddr>() {
        return ip_san_matches(cert, ip);
    }

    // 1. If the certificate has DNS SANs, only they are considered
    //    (RFC 6125 section 6.4.4: the CN must not be used in that case)
    let dns_sans: Vec<String> = cert
        .subject_alt_names()
        .map(|sans| {
            sans.iter()
                .filter_map(|entry| entry.dnsname().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if !dns_sans.is_empty() {
        return dns_sans.iter().any(|dns| dns_name_matches(dns, &hostname));
    }

    // 2. Without DNS SANs, fall back to the CN (legacy certificates)
    if let Some(cn) = cert
        .subject_name()
        .entries_by_nid(openssl::nid::Nid::COMMONNAME)
        .next()
        && let Ok(cn_utf8) = cn.data().to_string()
        && dns_name_matches(&cn_utf8, &hostname)
    {
        return true;
    }

    false
}

fn ip_san_matches(cert: &X509Ref, ip: IpAddr) -> bool {
    let expected: Vec<u8> = match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    };
    cert.subject_alt_names().is_some_and(|sans| {
        sans.iter()
            .filter_map(|entry| entry.ipaddress())
            .any(|bytes| bytes == expected.as_slice())
    })
}

/// Performs RFC 6125-compliant DNS name matching for certificates.
///
/// Rules:
/// - Both pattern and hostname are case-insensitive
/// - Wildcard `*` matches exactly one DNS label (not multiple levels)
/// - Wildcard cannot match empty labels or appear in other positions
/// - Example: `*.example.com` matches `www.example.com` but NOT `a.b.example.com`
fn dns_name_matches(pattern: &str, hostname: &str) -> bool {
    let pattern = pattern.to_lowercase();
    let hostname = hostname.to_lowercase();

    // Exact match
    if pattern == hostname {
        return true;
    }

    // Wildcard matching: `*.example.com` format
    if let Some(rest) = pattern.strip_prefix("*.") {
        // Wildcard cannot be at the end
        if rest.is_empty() {
            return false;
        }

        // Only a single, left-most wildcard is allowed, and it must be followed by
        // at least two labels (browsers reject e.g. `*.com`)
        if rest.contains('*') || !rest.contains('.') {
            return false;
        }

        // The hostname must end with `.<rest>`, i.e. the suffix has to start at a
        // label boundary (`*.example.com` must not match `evilexample.com`)
        let Some(label) = hostname
            .strip_suffix(rest)
            .and_then(|prefix| prefix.strip_suffix('.'))
        else {
            return false;
        };

        // The wildcard replaces exactly one non-empty label
        return !label.is_empty() && !label.contains('.');
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checker::cert_chain_checker::test_utils::{
        Validity, make_ca, make_leaf, make_self_signed_cert_with_cn,
    };

    #[test]
    fn test_exact_hostname_match() {
        let cert = make_self_signed_cert_with_cn("example.com");
        let mut out = CheckResult::new("Test");

        check_leaf_matches_hostname(cert.as_ref(), "example.com", &mut out);

        assert!(out.errors().is_empty());
    }

    #[test]
    fn test_exact_match_case_insensitive() {
        let cert = make_self_signed_cert_with_cn("Example.COM");
        let mut out = CheckResult::new("Test");

        check_leaf_matches_hostname(cert.as_ref(), "example.com", &mut out);

        assert!(out.errors().is_empty());
    }

    #[test]
    fn test_wildcard_single_level() {
        assert!(dns_name_matches("*.example.com", "www.example.com"));
    }

    #[test]
    fn test_wildcard_does_not_match_multiple_levels() {
        assert!(!dns_name_matches("*.example.com", "a.b.example.com"));
    }

    #[test]
    fn test_wildcard_does_not_match_empty_label() {
        assert!(!dns_name_matches("*.example.com", "example.com"));
    }

    #[test]
    fn test_wildcard_case_insensitive() {
        assert!(dns_name_matches("*.Example.COM", "www.example.com"));
    }

    #[test]
    fn test_wildcard_only_at_start() {
        assert!(!dns_name_matches("www.*.com", "www.example.com"));
    }

    #[test]
    fn test_multiple_wildcards_invalid() {
        assert!(!dns_name_matches("*.*.example.com", "a.b.example.com"));
    }

    #[test]
    fn test_wildcard_requires_dot_before_suffix() {
        assert!(!dns_name_matches("*.example.com", "evilexample.com"));
        assert!(!dns_name_matches("*.example.com", "www.evilexample.com"));
    }

    #[test]
    fn test_wildcard_needs_at_least_two_labels() {
        assert!(!dns_name_matches("*.com", "example.com"));
        assert!(dns_name_matches("*.example.com", "www.example.com"));
    }

    #[test]
    fn test_cn_ignored_when_dns_san_present() {
        let ca = make_ca("Test CA");
        let leaf = make_leaf(&ca, "example.com", &["other.test"], Validity::CURRENT);
        let mut result = CheckResult::new("test");

        check_leaf_matches_hostname(&leaf.cert, "example.com", &mut result);

        assert!(
            !result.errors().is_empty(),
            "CN must be ignored when the certificate has a DNS SAN"
        );
    }

    #[test]
    fn test_san_match_with_different_cn() {
        let ca = make_ca("Test CA");
        let leaf = make_leaf(
            &ca,
            "unrelated",
            &["other.test", "example.com"],
            Validity::CURRENT,
        );
        let mut result = CheckResult::new("test");

        check_leaf_matches_hostname(&leaf.cert, "example.com", &mut result);

        assert!(result.errors().is_empty(), "errors: {:?}", result.errors());
    }

    #[test]
    fn test_ip_san_matches_ip_target() {
        let ca = make_ca("Test CA");
        let leaf = make_leaf(&ca, "server", &["127.0.0.1", "::1"], Validity::CURRENT);

        for host in ["127.0.0.1", "[::1]"] {
            let mut result = CheckResult::new("test");
            check_leaf_matches_hostname(&leaf.cert, host, &mut result);
            assert!(result.errors().is_empty(), "{host}: {:?}", result.errors());
        }
    }

    #[test]
    fn test_ip_target_does_not_match_other_ip_or_dns_name() {
        let ca = make_ca("Test CA");
        let leaf = make_leaf(
            &ca,
            "127.0.0.2",
            &["127.0.0.2", "10.0.0.1"],
            Validity::CURRENT,
        );
        let mut result = CheckResult::new("test");

        check_leaf_matches_hostname(&leaf.cert, "127.0.0.1", &mut result);

        assert!(!result.errors().is_empty());
    }

    #[test]
    fn test_plain_subdomain_mismatch() {
        assert!(!dns_name_matches("www.example.com", "api.example.com"));
    }

    #[test]
    fn test_leaf_hostname_match_fail() {
        let cert = make_self_signed_cert_with_cn("wrong.com");

        let mut result = CheckResult::new("test");
        check_leaf_matches_hostname(&cert, "example.com", &mut result);

        assert!(
            !result.errors().is_empty(),
            "should detect hostname mismatch"
        );

        assert!(
            result.errors()[0].contains("Leaf certificate does not match hostname"),
            "expected specific error message"
        );
    }

    #[test]
    fn test_wildcard_certificate_matches_subdomain() {
        let cert = make_self_signed_cert_with_cn("*.example.com");

        let mut result = CheckResult::new("test");
        check_leaf_matches_hostname(&cert, "www.example.com", &mut result);

        assert!(
            result.errors().is_empty(),
            "wildcard cert should match subdomain"
        );
    }

    #[test]
    fn test_wildcard_certificate_rejects_multi_level() {
        let cert = make_self_signed_cert_with_cn("*.example.com");

        let mut result = CheckResult::new("test");
        check_leaf_matches_hostname(&cert, "a.b.example.com", &mut result);

        assert!(
            !result.errors().is_empty(),
            "wildcard cert should NOT match multi-level subdomain"
        );
    }

    #[test]
    fn test_cn_with_embedded_nul_does_not_match_prefix() {
        // Classic null-prefix attack: a CA may sign "example.com\0.evil.test"
        // for the owner of evil.test. It must not match "example.com".
        let cert = make_self_signed_cert_with_cn("example.com\0.evil.test");
        let mut out = CheckResult::new("Test");

        check_leaf_matches_hostname(&cert, "example.com", &mut out);

        assert_eq!(
            out.errors(),
            ["Leaf certificate does not match hostname 'example.com'"]
        );
    }
}
