use anyhow::{Context, anyhow};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// Resolves `host:port` and opens a TCP connection whose whole lifetime is
/// bounded by `timeout` (see [`DeadlineStream`]).
///
/// `host` is the URL host string (IPv6 literals are bracketed, e.g. `[::1]`).
pub fn connect(host: &str, port: u16, timeout: Duration) -> anyhow::Result<DeadlineStream> {
    let addr = format!("{host}:{port}");
    let addrs: Vec<SocketAddr> = addr
        .to_socket_addrs()
        .with_context(|| format!("could not resolve {addr}"))?
        .collect();
    let deadline = Instant::now() + timeout;
    connect_any(&addrs, deadline).with_context(|| format!("could not connect to {addr}"))
}

/// Converts a URL host string into the name to pass to OpenSSL.
///
/// URLs put IPv6 literals in brackets (`[::1]`). OpenSSL needs the bare address:
/// otherwise it is treated as a DNS name, which is sent as SNI, never matches
/// an IP SAN, and is rejected as an invalid hostname by OpenSSL 4.
pub fn tls_server_name(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

/// Tries all addresses in order (e.g. IPv6 then IPv4) and returns the first
/// successful connection, or the last error if none succeeds before `deadline`.
fn connect_any(addrs: &[SocketAddr], deadline: Instant) -> anyhow::Result<DeadlineStream> {
    let mut last_error = None;
    for addr in addrs {
        let Some(remaining) = remaining_until(deadline) else {
            last_error = Some(anyhow!("timed out before connecting to {addr}"));
            break;
        };
        match TcpStream::connect_timeout(addr, remaining) {
            Ok(stream) => return Ok(DeadlineStream { stream, deadline }),
            Err(e) => last_error = Some(anyhow::Error::new(e).context(format!("{addr}"))),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow!("no addresses resolved")))
}

/// Time left until `deadline`, or `None` once it has passed.
fn remaining_until(deadline: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
}

/// A TCP stream with an overall deadline for all reads and writes.
///
/// Socket timeouts only limit a single `read`/`write` call. A malicious server
/// that sends one byte just before each timeout expires could otherwise keep
/// the connection (TLS handshake or response) open almost indefinitely.
/// Before each call the socket timeout is shrunk to the time left until the
/// deadline; after the deadline every call fails with `TimedOut`.
#[derive(Debug)]
pub struct DeadlineStream {
    stream: TcpStream,
    deadline: Instant,
}

impl DeadlineStream {
    fn remaining(&self) -> io::Result<Duration> {
        remaining_until(self.deadline)
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "connection deadline exceeded"))
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(buf)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn closed_port_addr() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
        // listener dropped here, port is closed again
    }

    fn deadline_in(secs: u64) -> Instant {
        Instant::now() + Duration::from_secs(secs)
    }

    #[test]
    fn test_tls_server_name_strips_only_ipv6_brackets() {
        assert_eq!(tls_server_name("[::1]"), "::1");
        assert_eq!(tls_server_name("127.0.0.1"), "127.0.0.1");
        assert_eq!(tls_server_name("example.com"), "example.com");
    }

    #[test]
    fn test_connect_any_falls_back_to_next_address() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addrs = [closed_port_addr(), listener.local_addr().unwrap()];

        let stream = connect_any(&addrs, deadline_in(2));

        assert!(stream.is_ok(), "should fall back: {:?}", stream.err());
    }

    #[test]
    fn test_connect_any_reports_failure_when_all_fail() {
        let addrs = [closed_port_addr(), closed_port_addr()];
        assert!(connect_any(&addrs, deadline_in(2)).is_err());
    }

    #[test]
    fn test_connect_any_without_addresses_fails() {
        assert!(connect_any(&[], deadline_in(2)).is_err());
    }

    #[test]
    fn test_connect_any_fails_after_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addrs = [listener.local_addr().unwrap()];

        assert!(connect_any(&addrs, Instant::now()).is_err());
    }

    #[test]
    fn test_deadline_stops_slow_drip_server() {
        // The server sends one byte every 50 ms, which never trips a per-read
        // timeout. The overall deadline must still end the connection.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            while socket.write_all(b"x").is_ok() {
                thread::sleep(Duration::from_millis(50));
            }
        });

        let start = Instant::now();
        let mut stream = connect_any(&[addr], Instant::now() + Duration::from_millis(500)).unwrap();
        let mut buf = [0u8; 1];
        let error = loop {
            match stream.read(&mut buf) {
                Ok(0) => panic!("server closed the connection"),
                Ok(_) => {}
                Err(e) => break e,
            }
        };

        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ),
            "unexpected error: {error}"
        );
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
