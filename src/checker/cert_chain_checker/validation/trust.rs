use crate::types::check_result::CheckResult;
use openssl::stack::Stack;
use openssl::x509::store::{X509Store, X509StoreBuilder};
use openssl::x509::{X509, X509StoreContext};

pub(super) fn system_store() -> anyhow::Result<X509Store> {
    let mut store_builder = X509StoreBuilder::new()?;
    store_builder.set_default_paths()?;
    Ok(store_builder.build())
}

/// Verifies the served chain against `store`. On success returns the
/// verified path (leaf first, ending with the trust anchor).
pub(super) fn verify_chain_with_store(
    certs: &[X509],
    store: &X509Store,
    out: &mut CheckResult,
) -> Option<Vec<X509>> {
    let Some((leaf, intermediates)) = certs.split_first() else {
        out.add_error("No certificates provided");
        return None;
    };

    match verify_chain_trust(store, leaf, intermediates) {
        Ok(path) => {
            out.add_note("Certificates chain is trusted");
            Some(path)
        }
        Err(e) => {
            out.add_error(format!("Certificate chain is not trusted: {e}"));
            None
        }
    }
}

fn verify_chain_trust(
    store: &X509Store,
    leaf: &X509,
    intermediates: &[X509],
) -> anyhow::Result<Vec<X509>> {
    let mut chain = Stack::new()?;
    for cert in intermediates {
        chain.push(cert.clone())?;
    }

    let mut ctx = X509StoreContext::new()?;

    // verify_cert() returns Ok(false) on a verification failure; the reason is
    // available via error(). Only internal OpenSSL failures yield Err.
    let outcome = ctx.init(store, leaf, &chain, |c| {
        Ok(if c.verify_cert()? {
            let path = c
                .chain()
                .map(|stack| stack.iter().map(ToOwned::to_owned).collect())
                .unwrap_or_default();
            Ok(path)
        } else {
            Err(c.error())
        })
    })?;

    outcome.map_err(|err| anyhow::anyhow!("{err}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checker::cert_chain_checker::test_utils::{
        Validity, make_ca, make_intermediate, make_leaf, make_self_signed_cert_with_cn,
    };

    fn store_with_root(root: &X509) -> X509Store {
        let mut builder = X509StoreBuilder::new().unwrap();
        builder.add_cert(root.clone()).unwrap();
        builder.build()
    }

    #[test]
    fn test_self_signed_cert_is_not_trusted() {
        let cert = make_self_signed_cert_with_cn("example.com");
        let mut result = CheckResult::new("trust");

        let _ = verify_chain_with_store(&[cert], &system_store().unwrap(), &mut result);

        assert!(
            result.errors().iter().any(|e| e.contains("not trusted")),
            "self-signed cert must not be trusted, got notes={:?} errors={:?}",
            result.notes(),
            result.errors()
        );
        assert!(!result.notes().iter().any(|n| n.contains("is trusted")));
    }

    #[test]
    fn test_chain_to_trusted_root_is_trusted() {
        let root = make_ca("Test Root");
        let intermediate = make_intermediate(&root, "Test Intermediate");
        let leaf = make_leaf(
            &intermediate,
            "example.com",
            &["example.com"],
            Validity::CURRENT,
        );
        let mut result = CheckResult::new("trust");

        let _ = verify_chain_with_store(
            &[leaf.cert, intermediate.cert],
            &store_with_root(&root.cert),
            &mut result,
        );

        assert!(result.errors().is_empty(), "errors: {:?}", result.errors());
        assert!(result.notes().iter().any(|n| n.contains("is trusted")));
    }

    #[test]
    fn test_missing_intermediate_is_not_trusted() {
        let root = make_ca("Test Root");
        let intermediate = make_intermediate(&root, "Test Intermediate");
        let leaf = make_leaf(
            &intermediate,
            "example.com",
            &["example.com"],
            Validity::CURRENT,
        );
        let mut result = CheckResult::new("trust");

        let _ = verify_chain_with_store(&[leaf.cert], &store_with_root(&root.cert), &mut result);

        assert!(result.errors().iter().any(|e| e.contains("not trusted")));
    }

    #[test]
    fn test_expired_leaf_is_not_trusted() {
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
        let mut result = CheckResult::new("trust");

        let _ = verify_chain_with_store(&[leaf.cert], &store_with_root(&root.cert), &mut result);

        assert!(
            result.errors().iter().any(|e| e.contains("expired")),
            "errors: {:?}",
            result.errors()
        );
    }
}
