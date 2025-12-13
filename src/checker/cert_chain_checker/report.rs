use openssl::x509::{X509, X509NameRef};

/// formatted short + verbose certificate chain overview
pub fn format_cert_chain(certs: &[X509], verbose: bool) -> String {
    // TODO: use out parameter
    let mut out = String::new();
    out.push_str("Extracted the following Certificate Chain:");

    for (i, cert) in certs.iter().enumerate() {
        let subject = x509_name_to_string(cert.subject_name());
        let issuer = x509_name_to_string(cert.issuer_name());

        let nb = cert.not_before().to_string();
        let na = cert.not_after().to_string();

        out.push_str(format!("\n {}: ", i.to_string()).as_str());
        if !verbose {
            out.push_str(format!("{} ← {} ({} → {})", subject, issuer, nb, na).as_str());
        } else {
            out.push_str(&format!(
                "Subject:  {:?}\n    Issuer:   {:?}\n    Valid:    {} to {}\n    Serial:   {}",
                cert.subject_name(),
                cert.issuer_name(),
                cert.not_before(),
                cert.not_after(),
                cert.serial_number()
                    .to_bn()
                    .expect("could not get serial number")
            ));
        }
    }

    out
}

fn x509_name_to_string(name: &X509NameRef) -> String {
    name.entries()
        .map(|e| {
            let key = e.object().nid().short_name().unwrap_or("?");
            let val = e
                .data()
                .as_utf8()
                .map(|s| s.to_string())
                .unwrap_or("?".to_string());
            format!("{}={}", key, val)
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
}
