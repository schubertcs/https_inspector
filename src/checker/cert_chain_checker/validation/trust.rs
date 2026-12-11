use crate::types::check_result::CheckResult;
use openssl::stack::Stack;
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::{X509, X509StoreContext};

pub fn verify_chain(certs: &[X509], out: &mut CheckResult) {
    if certs.is_empty() {
        out.add_error("No certificates provided");
        return;
    }

    let leaf = &certs[0];

    // 2. Chain + trust verification
    if let Err(e) = verify_chain_trust(leaf, &certs[1..]) {
        out.add_error(format!("Certificate chain is not trusted: {e}"));
    } else {
        out.add_note("Certificates chain is trusted");
    }
}

fn verify_chain_trust(leaf: &X509, intermediates: &[X509]) -> anyhow::Result<()> {
    // Load system root certificates
    let mut store_builder = X509StoreBuilder::new()?;
    store_builder.set_default_paths()?;
    let store = store_builder.build();

    // Convert intermediates into OpenSSL Stack
    let mut chain = Stack::new()?;
    for cert in intermediates {
        chain.push(cert.to_owned())?;
    }

    let mut ctx = X509StoreContext::new()?;

    ctx.init(
        &store,
        leaf,
        &chain,
        openssl::x509::X509StoreContextRef::verify_cert,
    )?;

    Ok(())
}
