use anyhow::Context;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use openssl::x509::X509;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

pub fn fetch_cert_chain(host: &str, port: u16, timeout: Duration) -> anyhow::Result<Vec<X509>> {
    // Build connector but disable automatic verification so we can connect even to broken servers and still inspect
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    builder.set_verify(SslVerifyMode::NONE);
    let connector = builder.build();

    let addr = format!("{}:{}", host, port);
    let socket_addr = &addr
        .to_socket_addrs()?
        .next()
        .context(format!("could not resolve socket address: {addr}"))?;
    let stream = TcpStream::connect_timeout(socket_addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let ssl_stream = match connector.connect(host, stream) {
        Ok(stream) => stream,
        Err(e) => {
            // If handshake fails due to unsupported protocol, this is handled by ProtocolVersionChecker
            // Certificate chain extraction cannot proceed in this case
            return Err(e).context("Unable to establish TLS connection to fetch certificate chain");
        }
    };

    let ssl_ref = ssl_stream.ssl();

    // peer_certificate might be present
    let mut certs = Vec::new();
    if let Some(cert) = ssl_ref.peer_certificate() {
        certs.push(cert.to_owned());
    }
    // peer_cert_chain returns Option<StackRef<X509>>
    if let Some(chain) = ssl_ref.peer_cert_chain() {
        for i in 0..chain.len() {
            if let Some(c) = chain.get(i) {
                certs.push(c.to_owned());
            }
        }
    }

    Ok(certs)
}
