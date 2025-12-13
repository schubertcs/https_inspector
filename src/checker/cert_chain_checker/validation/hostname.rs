use crate::types::check_result::CheckResult;
use openssl::x509::X509Ref;

pub fn check_leaf_matches_hostname(leaf: &X509Ref, hostname: &str, out: &mut CheckResult) {
    if !leaf_matches_hostname(leaf, hostname) {
        out.add_error(format!(
            "Leaf certificate does not match hostname '{}'",
            hostname
        ));
    }
}

fn leaf_matches_hostname(cert: &X509Ref, hostname: &str) -> bool {
    let hostname = hostname.to_lowercase();

    // 1. SAN entries take precedence
    if let Some(san) = cert.subject_alt_names() {
        for entry in san {
            if let Some(dns) = entry.dnsname() {
                if dns_name_matches(dns, &hostname) {
                    return true;
                }
            }
        }
    }

    // 2. If no SAN matches, fallback to CN
    if let Some(cn) = cert
        .subject_name()
        .entries_by_nid(openssl::nid::Nid::COMMONNAME)
        .next()
    {
        if let Ok(cn_utf8) = cn.data().as_utf8() {
            if dns_name_matches(cn_utf8.to_string().as_str(), &hostname) {
                return true;
            }
        }
    }

    false
}

fn dns_name_matches(pattern: &str, hostname: &str) -> bool {
    let pattern = pattern.to_lowercase();

    // wildcard form: *.example.com
    if let Some(rest) = pattern.strip_prefix("*.") {
        return hostname.ends_with(rest);
    }

    pattern == hostname
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::checker::cert_chain_checker::test_utils::make_self_signed_cert_with_cn;

    #[test]
    fn hostname_matches() {
        let cert = make_self_signed_cert_with_cn("example.com");
        let mut out = CheckResult::new("Test");

        check_leaf_matches_hostname(cert.as_ref(), "example.com", &mut out);

        assert!(out.errors.is_empty());
    }

    #[test]
    fn test_leaf_hostname_match_success() {
        let cert = make_self_signed_cert_with_cn("example.com");

        let mut result = CheckResult::new("test");
        check_leaf_matches_hostname(&cert, "example.com", &mut result);

        assert!(result.errors.is_empty(), "should match hostname");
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
}
