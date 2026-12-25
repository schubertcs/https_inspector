//! Minimal in-process TLS server for tests.
#![cfg(test)]

use openssl::pkey::{PKeyRef, Private};
use openssl::ssl::{SslAcceptor, SslAcceptorBuilder, SslMethod, SslStream, SslVersion};
use openssl::x509::X509;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

/// Starts a TLS server on 127.0.0.1 with an ephemeral port that serves
/// `chain` (leaf first) and runs `handler` for each accepted connection.
/// Returns the port. The server thread lives until the test process exits.
pub fn spawn_tls_server(
    chain: &[X509],
    key: &PKeyRef<Private>,
    handler: impl Fn(&mut SslStream<TcpStream>) + Send + Sync + 'static,
) -> u16 {
    spawn_tls_server_with_max_version(chain, key, None, handler)
}

/// Like [`spawn_tls_server`], but listening on the IPv6 loopback `[::1]`.
pub fn spawn_tls_server_ipv6(
    chain: &[X509],
    key: &PKeyRef<Private>,
    handler: impl Fn(&mut SslStream<TcpStream>) + Send + Sync + 'static,
) -> u16 {
    spawn(chain, key, |_| {}, "[::1]:0", handler)
}

/// Like [`spawn_tls_server`], but limits the server to `max_version`
/// (e.g. TLS 1.0) to simulate legacy servers.
pub fn spawn_tls_server_with_max_version(
    chain: &[X509],
    key: &PKeyRef<Private>,
    max_version: Option<SslVersion>,
    handler: impl Fn(&mut SslStream<TcpStream>) + Send + Sync + 'static,
) -> u16 {
    let configure = move |builder: &mut SslAcceptorBuilder| {
        if let Some(version) = max_version {
            builder.set_security_level(0);
            builder.set_cipher_list("DEFAULT@SECLEVEL=0").unwrap();
            builder.set_min_proto_version(Some(version)).unwrap();
            builder.set_max_proto_version(Some(version)).unwrap();
        }
    };
    spawn(chain, key, configure, "127.0.0.1:0", handler)
}

/// Like [`spawn_tls_server`], but only speaks TLS 1.2 with the given
/// OpenSSL cipher list, to simulate servers with legacy cipher suites.
pub fn spawn_tls12_server_with_ciphers(
    chain: &[X509],
    key: &PKeyRef<Private>,
    cipher_list: &'static str,
    handler: impl Fn(&mut SslStream<TcpStream>) + Send + Sync + 'static,
) -> u16 {
    let configure = move |builder: &mut SslAcceptorBuilder| {
        builder.set_cipher_list(cipher_list).unwrap();
        builder
            .set_min_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        builder
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
    };
    spawn(chain, key, configure, "127.0.0.1:0", handler)
}

fn spawn(
    chain: &[X509],
    key: &PKeyRef<Private>,
    configure: impl FnOnce(&mut SslAcceptorBuilder),
    bind_addr: &str,
    handler: impl Fn(&mut SslStream<TcpStream>) + Send + Sync + 'static,
) -> u16 {
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    configure(&mut builder);
    builder.set_certificate(&chain[0]).unwrap();
    for extra in &chain[1..] {
        builder.add_extra_chain_cert(extra.clone()).unwrap();
    }
    builder.set_private_key(key).unwrap();
    let acceptor = builder.build();

    let listener = TcpListener::bind(bind_addr).unwrap();
    let port = listener.local_addr().unwrap().port();

    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if let Ok(mut tls) = acceptor.accept(stream) {
                handler(&mut tls);
            }
        }
    });

    port
}

/// Reads an HTTP request head (up to the blank line) and returns it.
pub fn read_request_head(stream: &mut impl Read) -> String {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => buf.push(byte[0]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Handler that answers every request with `200 OK` and an empty body.
pub fn respond_ok(stream: &mut SslStream<TcpStream>) {
    read_request_head(stream);
    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = stream.shutdown();
}

/// Starts a plain TCP server on 127.0.0.1 that reads the start of the TLS
/// ClientHello and then closes the connection, like a server that drops
/// connections during the handshake. Returns the port.
pub fn spawn_closing_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            // Read the whole first TLS record (5-byte header + body). Closing
            // with unread data would send RST instead of FIN.
            let mut header = [0u8; 5];
            if stream.read_exact(&mut header).is_ok() {
                let len = u16::from_be_bytes([header[3], header[4]]) as usize;
                let mut body = vec![0u8; len];
                let _ = stream.read_exact(&mut body);
            }
            // Dropping the stream sends FIN: the client sees an unexpected EOF.
        }
    });
    port
}
