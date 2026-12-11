//! Minimal in-process TLS server for tests.
#![cfg(test)]

use openssl::pkey::{PKeyRef, Private};
use openssl::ssl::{SslAcceptor, SslMethod, SslStream, SslVersion};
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
    spawn(chain, key, None, "[::1]:0", handler)
}

/// Like [`spawn_tls_server`], but limits the server to `max_version`
/// (e.g. TLS 1.0) to simulate legacy servers.
pub fn spawn_tls_server_with_max_version(
    chain: &[X509],
    key: &PKeyRef<Private>,
    max_version: Option<SslVersion>,
    handler: impl Fn(&mut SslStream<TcpStream>) + Send + Sync + 'static,
) -> u16 {
    spawn(chain, key, max_version, "127.0.0.1:0", handler)
}

fn spawn(
    chain: &[X509],
    key: &PKeyRef<Private>,
    max_version: Option<SslVersion>,
    bind_addr: &str,
    handler: impl Fn(&mut SslStream<TcpStream>) + Send + Sync + 'static,
) -> u16 {
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    if let Some(version) = max_version {
        builder.set_security_level(0);
        builder.set_cipher_list("DEFAULT@SECLEVEL=0").unwrap();
        builder.set_min_proto_version(Some(version)).unwrap();
        builder.set_max_proto_version(Some(version)).unwrap();
    }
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
