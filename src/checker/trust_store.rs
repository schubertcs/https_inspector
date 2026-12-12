//! The store of trusted root certificates used by all checks.

use anyhow::Context;
use openssl::ssl::SslFiletype;
use openssl::x509::store::{X509Lookup, X509Store, X509StoreBuilder};
use openssl_probe::ProbeResult;
use std::path::PathBuf;

/// Builds the store of trusted root certificates of this system.
///
/// Uses OpenSSL's default locations, which honour the `SSL_CERT_FILE` and
/// `SSL_CERT_DIR` environment variables. Unless one of them is set, the
/// usual system locations are added as well: a vendored (statically linked)
/// OpenSSL only knows the locations of the machine it was built on.
pub fn system_store() -> anyhow::Result<X509Store> {
    let locations = if openssl_probe::has_ssl_cert_env_vars() {
        ProbeResult {
            cert_file: None,
            cert_dir: vec![],
        }
    } else {
        with_fallback_cert_file(openssl_probe::probe(), FALLBACK_CERT_FILES)
    };
    store_with_locations(&locations)
}

/// Certificate bundles that openssl-probe does not know about.
#[cfg(target_os = "macos")]
const FALLBACK_CERT_FILES: &[&str] = &["/etc/ssl/cert.pem"];
#[cfg(not(target_os = "macos"))]
const FALLBACK_CERT_FILES: &[&str] = &[];

/// Uses the first existing file of `candidates` if no certificate file was found.
fn with_fallback_cert_file(mut locations: ProbeResult, candidates: &[&str]) -> ProbeResult {
    if locations.cert_file.is_none() {
        locations.cert_file = candidates
            .iter()
            .map(PathBuf::from)
            .find(|path| path.exists());
    }
    locations
}

fn store_with_locations(locations: &ProbeResult) -> anyhow::Result<X509Store> {
    let mut builder = X509StoreBuilder::new()?;
    builder.set_default_paths()?;

    if let Some(file) = &locations.cert_file {
        builder
            .add_lookup(X509Lookup::file())?
            .load_cert_file(file, SslFiletype::PEM)
            .with_context(|| format!("Failed to load certificates from {}", file.display()))?;
    }
    if !locations.cert_dir.is_empty() {
        let lookup = builder.add_lookup(X509Lookup::hash_dir())?;
        for dir in &locations.cert_dir {
            let dir = dir.to_str().with_context(|| {
                format!("Certificate directory is not UTF-8: {}", dir.display())
            })?;
            lookup.add_dir(dir, SslFiletype::PEM)?;
        }
    }

    Ok(builder.build())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checker::cert_chain_checker::test_utils::{Validity, make_ca, make_leaf};
    use openssl::stack::Stack;
    use openssl::x509::{X509, X509StoreContext};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Creates a new empty directory below the system temp directory.
    fn temp_dir() -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "https_inspector_trust_store_{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn trusts(store: &X509Store, leaf: &X509) -> bool {
        let chain = Stack::new().unwrap();
        let mut ctx = X509StoreContext::new().unwrap();
        ctx.init(store, leaf, &chain, |c| c.verify_cert()).unwrap()
    }

    #[test]
    fn test_store_trusts_root_from_probed_cert_file() {
        let ca = make_ca("Probed File CA");
        let leaf = make_leaf(&ca, "example.test", &["example.test"], Validity::CURRENT);
        let dir = temp_dir();
        let file = dir.join("ca-bundle.pem");
        std::fs::write(&file, ca.cert.to_pem().unwrap()).unwrap();

        let store = store_with_locations(&ProbeResult {
            cert_file: Some(file),
            cert_dir: vec![],
        })
        .unwrap();

        assert!(trusts(&store, &leaf.cert));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_store_trusts_root_from_probed_cert_dir() {
        let ca = make_ca("Probed Dir CA");
        let leaf = make_leaf(&ca, "example.test", &["example.test"], Validity::CURRENT);
        let dir = temp_dir();
        // OpenSSL looks up certificates in a directory by subject name hash
        let name = format!("{:08x}.0", ca.cert.subject_name_hash());
        std::fs::write(dir.join(name), ca.cert.to_pem().unwrap()).unwrap();

        let store = store_with_locations(&ProbeResult {
            cert_file: None,
            cert_dir: vec![dir.clone()],
        })
        .unwrap();

        assert!(trusts(&store, &leaf.cert));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_fallback_cert_file_is_used_if_none_was_found() {
        let dir = temp_dir();
        let existing = dir.join("cert.pem");
        std::fs::write(&existing, b"").unwrap();
        let missing = dir.join("missing.pem");

        let locations = with_fallback_cert_file(
            ProbeResult {
                cert_file: None,
                cert_dir: vec![],
            },
            &[missing.to_str().unwrap(), existing.to_str().unwrap()],
        );

        assert_eq!(locations.cert_file, Some(existing));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_fallback_cert_file_does_not_replace_a_found_file() {
        let dir = temp_dir();
        let found = dir.join("found.pem");
        let fallback = dir.join("fallback.pem");
        std::fs::write(&fallback, b"").unwrap();

        let locations = with_fallback_cert_file(
            ProbeResult {
                cert_file: Some(found.clone()),
                cert_dir: vec![],
            },
            &[fallback.to_str().unwrap()],
        );

        assert_eq!(locations.cert_file, Some(found));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_system_store_contains_root_certificates() {
        // Linux and macOS ship a bundle of root certificates in a file
        // (e.g. /etc/ssl/certs/ca-certificates.crt or /etc/ssl/cert.pem).
        // A vendored OpenSSL does not know these locations by itself.
        let store = system_store().unwrap();

        assert!(!store.all_certificates().is_empty());
    }
}
