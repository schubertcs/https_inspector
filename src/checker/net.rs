use anyhow::{Context, anyhow};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Resolves `host:port` and opens a TCP connection with read/write timeouts.
///
/// `host` is the URL host string (IPv6 literals are bracketed, e.g. `[::1]`).
pub fn connect(host: &str, port: u16, timeout: Duration) -> anyhow::Result<TcpStream> {
    let addr = format!("{host}:{port}");
    let addrs: Vec<SocketAddr> = addr
        .to_socket_addrs()
        .with_context(|| format!("could not resolve {addr}"))?
        .collect();
    connect_any(&addrs, timeout).with_context(|| format!("could not connect to {addr}"))
}

/// Tries all addresses in order (e.g. IPv6 then IPv4) and returns the first
/// successful connection, or the last error if none succeeds.
fn connect_any(addrs: &[SocketAddr], timeout: Duration) -> anyhow::Result<TcpStream> {
    let mut last_error = None;
    for addr in addrs {
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(stream) => {
                stream.set_read_timeout(Some(timeout))?;
                stream.set_write_timeout(Some(timeout))?;
                return Ok(stream);
            }
            Err(e) => last_error = Some(anyhow::Error::new(e).context(format!("{addr}"))),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow!("no addresses resolved")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn closed_port_addr() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
        // listener dropped here, port is closed again
    }

    #[test]
    fn test_connect_any_falls_back_to_next_address() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addrs = [closed_port_addr(), listener.local_addr().unwrap()];

        let stream = connect_any(&addrs, Duration::from_secs(2));

        assert!(stream.is_ok(), "should fall back: {:?}", stream.err());
    }

    #[test]
    fn test_connect_any_reports_failure_when_all_fail() {
        let addrs = [closed_port_addr(), closed_port_addr()];
        assert!(connect_any(&addrs, Duration::from_secs(2)).is_err());
    }

    #[test]
    fn test_connect_any_without_addresses_fails() {
        assert!(connect_any(&[], Duration::from_secs(2)).is_err());
    }
}
