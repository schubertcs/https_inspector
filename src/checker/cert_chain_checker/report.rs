use crate::types::text::escape_control_chars;
use openssl::x509::{X509, X509NameRef};
use std::fmt::Write as _;

/// formatted short and verbose certificate chain overview
pub fn format_cert_chain(certs: &[X509], verbose: bool) -> String {
    let mut out = String::new();
    out.push_str("Extracted the following Certificate Chain:");

    for (i, cert) in certs.iter().enumerate() {
        let subject = x509_name_to_string(cert.subject_name());
        let issuer = x509_name_to_string(cert.issuer_name());

        let nb = cert.not_before().to_string();
        let na = cert.not_after().to_string();

        let _ = write!(out, "\n {i}: ");
        if verbose {
            let _ = write!(
                out,
                "Subject:  {:?}\n    Issuer:   {:?}\n    Valid:    {} to {}\n    Serial:   {}",
                cert.subject_name(),
                cert.issuer_name(),
                cert.not_before(),
                cert.not_after(),
                cert.serial_number()
                    .to_bn()
                    .map_or_else(|_| "?".to_string(), |bn| bn.to_string())
            );
        } else {
            let _ = write!(out, "{subject} ← {issuer} ({nb} → {na})");
        }
    }

    out
}

fn x509_name_to_string(name: &X509NameRef) -> String {
    name.entries()
        .map(|e| {
            let key = e.object().nid().short_name().unwrap_or("?");
            let val = e.data().to_string().unwrap_or_else(|_| "?".to_string());
            format!("{key}={}", escape_control_chars(&val, false))
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checker::cert_chain_checker::test_utils::make_self_signed_cert_with_cn;
    use openssl::x509::X509NameBuilder;

    #[test]
    fn test_format_cert_chain_basic() {
        let cert = make_self_signed_cert_with_cn("example.com");

        let out = format_cert_chain(&[cert], false);
        assert!(out.contains("CN=example.com"));
        assert!(out.contains("0:"));
    }

    #[test]
    fn test_format_cert_chain_verbose() {
        let cert = make_self_signed_cert_with_cn("example.com");

        let out = format_cert_chain(&[cert], true);
        assert!(out.contains("Subject"));
        assert!(out.contains("Valid"));
    }

    #[test]
    fn test_x509_name_to_string() {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "example.com").unwrap();
        let name = name.build();

        let out = x509_name_to_string(&name);
        assert_eq!(out, "CN=example.com");
    }

    #[test]
    fn test_x509_name_to_string_escapes_control_characters() {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("O", "\u{1b}[31mEvil\nERROR: fake")
            .unwrap();
        let name = name.build();

        let out = x509_name_to_string(&name);
        assert_eq!(out, "O=\\u{1b}[31mEvil\\nERROR: fake");
    }

    #[test]
    fn test_x509_name_to_string_shows_embedded_nul() {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "example.com\0.evil.test")
            .unwrap();
        let name = name.build();

        let out = x509_name_to_string(&name);
        assert_eq!(out, "CN=example.com\\u{0}.evil.test");
    }

    #[test]
    fn test_verbose_output_contains_no_raw_control_characters() {
        let ca = crate::checker::cert_chain_checker::test_utils::make_ca("\u{1b}[31mEvil\nCA");

        let out = format_cert_chain(&[ca.cert], true);

        assert!(
            !out.contains('\u{1b}') && !out.contains("\nCA"),
            "raw control characters in: {out:?}"
        );
    }
}
