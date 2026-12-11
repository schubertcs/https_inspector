use crate::types::check_result::CheckResult;
use openssl::x509::X509Ref;

pub fn check_leaf_matches_hostname(leaf: &X509Ref, hostname: &str, out: &mut CheckResult) {
    if !leaf_matches_hostname(leaf, hostname) {
        out.add_error(format!(
            "Leaf certificate does not match hostname '{hostname}'"
        ));
    }
}

fn leaf_matches_hostname(cert: &X509Ref, hostname: &str) -> bool {
    let hostname = hostname.to_lowercase();

    // 1. SAN entries take precedence
    if let Some(san) = cert.subject_alt_names() {
        for entry in san {
            if let Some(dns) = entry.dnsname()
                && dns_name_matches(dns, &hostname)
            {
                return true;
            }
        }
    }

    // 2. If no SAN matches, fallback to CN
    if let Some(cn) = cert
        .subject_name()
        .entries_by_nid(openssl::nid::Nid::COMMONNAME)
        .next()
        && let Ok(cn_utf8) = cn.data().as_utf8()
        && dns_name_matches(cn_utf8.to_string().as_str(), &hostname)
    {
        return true;
    }

    false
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
    use crate::checker::cert_chain_checker::test_utils::make_self_signed_cert_with_cn;

    #[test]
    fn test_exact_hostname_match() {
        let cert = make_self_signed_cert_with_cn("example.com");
        let mut out = CheckResult::new("Test");

        check_leaf_matches_hostname(cert.as_ref(), "example.com", &mut out);

        assert!(out.errors.is_empty());
    }

    #[test]
    fn test_exact_match_case_insensitive() {
        let cert = make_self_signed_cert_with_cn("Example.COM");
        let mut out = CheckResult::new("Test");

        check_leaf_matches_hostname(cert.as_ref(), "example.com", &mut out);

        assert!(out.errors.is_empty());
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
    fn test_plain_subdomain_mismatch() {
        assert!(!dns_name_matches("www.example.com", "api.example.com"));
    }

    #[test]
    fn test_leaf_hostname_match_fail() {
        let cert = make_self_signed_cert_with_cn("wrong.com");

        let mut result = CheckResult::new("test");
        check_leaf_matches_hostname(&cert, "example.com", &mut result);

        assert!(!result.errors.is_empty(), "should detect hostname mismatch");

        assert!(
            result.errors[0].contains("Leaf certificate does not match hostname"),
            "expected specific error message"
        );
    }

    #[test]
    fn test_wildcard_certificate_matches_subdomain() {
        let cert = make_self_signed_cert_with_cn("*.example.com");

        let mut result = CheckResult::new("test");
        check_leaf_matches_hostname(&cert, "www.example.com", &mut result);

        assert!(
            result.errors.is_empty(),
            "wildcard cert should match subdomain"
        );
    }

    #[test]
    fn test_wildcard_certificate_rejects_multi_level() {
        let cert = make_self_signed_cert_with_cn("*.example.com");

        let mut result = CheckResult::new("test");
        check_leaf_matches_hostname(&cert, "a.b.example.com", &mut result);

        assert!(
            !result.errors.is_empty(),
            "wildcard cert should NOT match multi-level subdomain"
        );
    }
}
