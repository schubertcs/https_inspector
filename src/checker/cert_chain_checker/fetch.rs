use crate::checker::net;
use anyhow::Context;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use openssl::x509::X509;
use std::time::Duration;

pub fn fetch_cert_chain(host: &str, port: u16, timeout: Duration) -> anyhow::Result<Vec<X509>> {
    // Build connector but disable automatic verification so we can connect even to broken servers and still inspect
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    builder.set_verify(SslVerifyMode::NONE);
    let connector = builder.build();

    let stream = net::connect(host, port, timeout)?;

    let ssl_stream = match connector.connect(net::tls_server_name(host), stream) {
        Ok(stream) => stream,
        Err(e) => {
            // If handshake fails due to unsupported protocol, this is handled by ProtocolVersionChecker
            // Certificate chain extraction cannot proceed in this case
            return Err(e).context("Unable to establish TLS connection to fetch certificate chain");
        }
    };

    let ssl_ref = ssl_stream.ssl();

    // On the client side, peer_cert_chain() already starts with the leaf
    // certificate, so it must not be combined with peer_certificate().
    let certs = match ssl_ref.peer_cert_chain() {
        Some(chain) => chain.iter().map(ToOwned::to_owned).collect(),
        None => ssl_ref.peer_certificate().into_iter().collect(),
    };

    Ok(certs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checker::cert_chain_checker::test_utils::{
        Validity, make_ca, make_intermediate, make_leaf,
    };
    use crate::checker::test_server::{respond_ok, spawn_tls_server, spawn_tls_server_ipv6};

    #[test]
    fn test_fetch_returns_served_chain_without_duplicates() {
        let root = make_ca("Test Root");
        let intermediate = make_intermediate(&root, "Test Intermediate");
        let leaf = make_leaf(
            &intermediate,
            "localhost",
            &["localhost"],
            Validity::CURRENT,
        );
        let port = spawn_tls_server(
            &[leaf.cert.clone(), intermediate.cert.clone()],
            &leaf.key,
            respond_ok,
        );

        let certs = fetch_cert_chain("127.0.0.1", port, Duration::from_secs(5)).unwrap();

        let served = [
            leaf.cert.to_der().unwrap(),
            intermediate.cert.to_der().unwrap(),
        ];
        let fetched: Vec<_> = certs.iter().map(|c| c.to_der().unwrap()).collect();
        assert_eq!(fetched, served, "expected exactly [leaf, intermediate]");
    }

    #[test]
    fn test_fetch_from_ipv6_literal_host() {
        let ca = make_ca("Test CA");
        let leaf = make_leaf(&ca, "localhost", &["::1"], Validity::CURRENT);
        let port = spawn_tls_server_ipv6(std::slice::from_ref(&leaf.cert), &leaf.key, respond_ok);

        // url::Url::host_str() returns IPv6 literals in brackets
        let certs = fetch_cert_chain("[::1]", port, Duration::from_secs(5));

        assert!(certs.is_ok(), "{:#}", certs.unwrap_err());
    }
}
