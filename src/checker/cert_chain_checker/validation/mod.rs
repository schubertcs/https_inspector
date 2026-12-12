use crate::checker::trust_store::system_store;
use crate::types::check_result::CheckResult;
use openssl::x509::X509;
use openssl::x509::store::X509Store;

mod dates;
mod hostname;
mod trust;

pub fn run_all(certs: &[X509], host: &str, out: &mut CheckResult) {
    match system_store() {
        Ok(store) => run_all_with_store(certs, host, &store, out),
        Err(e) => out.add_error(format!("Failed to load system root certificates: {e}")),
    }
}

fn run_all_with_store(certs: &[X509], host: &str, store: &X509Store, out: &mut CheckResult) {
    if certs.is_empty() {
        out.add_error("No peer certificate provided");
        return;
    }

    hostname::check_leaf_matches_hostname(certs[0].as_ref(), host, out);

    // If the chain is trusted, only check the dates of the served certificates
    // that are part of the verified path. Servers often still send unused
    // (possibly expired) cross-signs that clients ignore. If the chain is not
    // trusted, every served certificate is checked.
    let mut trust_result = CheckResult::new("trust");
    let verified_path = trust::verify_chain_with_store(certs, store, &mut trust_result);
    let relevant: Vec<(usize, &X509)> = certs
        .iter()
        .enumerate()
        .filter(|(_, cert)| {
            verified_path
                .as_ref()
                .is_none_or(|path| path.iter().any(|p| same_cert(p, cert)))
        })
        .collect();

    dates::check_cert_dates_now(&relevant, out);
    dates::check_cert_dates_in_one_month(&relevant, out);
    out.append(trust_result);
}

fn same_cert(a: &X509, b: &X509) -> bool {
    matches!((a.to_der(), b.to_der()), (Ok(a), Ok(b)) if a == b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checker::cert_chain_checker::test_utils::{
        Validity, make_ca, make_ca_with_validity, make_intermediate, make_leaf,
    };
    use openssl::x509::store::X509StoreBuilder;

    #[test]
    fn test_unused_expired_cross_sign_is_ignored_for_trusted_chain() {
        let root = make_ca("Test Root");
        let intermediate = make_intermediate(&root, "Test Intermediate");
        let leaf = make_leaf(
            &intermediate,
            "example.com",
            &["example.com"],
            Validity::CURRENT,
        );
        // Extra expired certificate a server might still send (e.g. an old
        // cross-sign); it is not needed to build the trusted path.
        let stale = make_ca_with_validity(
            "Old Cross Sign",
            Validity {
                from_days: -3000,
                to_days: -100,
            },
        );
        let mut store = X509StoreBuilder::new().unwrap();
        store.add_cert(root.cert.clone()).unwrap();
        let store = store.build();
        let mut result = CheckResult::new("test");

        run_all_with_store(
            &[leaf.cert, intermediate.cert, stale.cert],
            "example.com",
            &store,
            &mut result,
        );

        assert!(result.errors().is_empty(), "errors: {:?}", result.errors());
        assert!(result.notes().iter().any(|n| n.contains("is trusted")));
    }

    #[test]
    fn test_untrusted_chain_still_checks_all_served_dates() {
        let root = make_ca("Test Root");
        let leaf = make_leaf(
            &root,
            "example.com",
            &["example.com"],
            Validity {
                from_days: -60,
                to_days: -30,
            },
        );
        let empty_store = X509StoreBuilder::new().unwrap().build();
        let mut result = CheckResult::new("test");

        run_all_with_store(&[leaf.cert], "example.com", &empty_store, &mut result);

        assert!(
            result
                .errors()
                .iter()
                .any(|e| e.contains("Certificate expired"))
        );
        assert!(result.errors().iter().any(|e| e.contains("not trusted")));
    }
}
