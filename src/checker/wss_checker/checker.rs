use super::config::WssConfig;
use crate::types::{check_result::CheckResult, checker::Checker};
use anyhow::{Context, Result, anyhow};
use base64::Engine as _;
use openssl::sha::sha1;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use openssl::{rand, ssl};
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

pub struct WssChecker {
    config: WssConfig,
}

impl WssChecker {
    pub fn new(config: WssConfig) -> Self {
        Self { config }
    }

    fn build_request(
        host: &str,
        path: &str,
        sec_key_b64: &str,
        subprotocols: &[String],
        extra_headers: &[(String, String)],
    ) -> String {
        let mut req = String::new();
        let _ = write!(
            req,
            "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n",
            if path.is_empty() { "/" } else { path },
            host,
            sec_key_b64
        );

        if !subprotocols.is_empty() {
            let joined = subprotocols.join(", ");
            let _ = write!(req, "Sec-WebSocket-Protocol: {}\r\n", joined);
        }

        for (k, v) in extra_headers {
            let _ = write!(req, "{}: {}\r\n", k, v);
        }

        req.push_str("\r\n");
        req
    }

    fn compute_accept(sec_key_b64: &str) -> String {
        // RFC 6455: GUID
        const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        let mut data = String::with_capacity(sec_key_b64.len() + GUID.len());
        data.push_str(sec_key_b64);
        data.push_str(GUID);
        let digest = sha1(data.as_bytes());
        base64::engine::general_purpose::STANDARD.encode(digest)
    }

    fn parse_status_and_headers(resp: &str) -> Result<(u16, Vec<(String, String)>)> {
        let mut lines = resp.split("\r\n");
        let status_line = lines.next().ok_or_else(|| anyhow!("empty response"))?;
        let parts: Vec<&str> = status_line.split_whitespace().collect();
        if parts.len() < 2 {
            return Err(anyhow!("invalid status line: {}", status_line));
        }
        let status: u16 = parts[1]
            .parse()
            .with_context(|| format!("invalid status code in line: {}", status_line))?;

        let mut headers = Vec::new();
        for line in lines {
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
            }
        }
        Ok((status, headers))
    }
}

impl Checker for WssChecker {
    fn check(&self, ctx: &crate::types::checker::CheckContext) -> CheckResult {
        let mut out = CheckResult::new("WebSocket (WSS) Connection");

        // 1) Extract host/port
        let (host, port) = match (ctx.url.host_str(), ctx.url.port().or(Some(443))) {
            (Some(h), Some(p)) => (h, p),
            _ => return out.fail_with_message("URL has no host"),
        };

        // 2) Establish TLS stream
        let connector = match prepare_connector() {
            Ok(c) => c,
            Err(e) => return out.fail_with_error("Failed to create SSL connector: ", e),
        };
        let addr = match resolve_addr(host, port) {
            Ok(a) => a,
            Err(e) => return out.fail_with_error("DNS resolve failed: ", e),
        };
        let stream = match connect_tcp(&addr, self.config.timeout) {
            Ok(s) => s,
            Err(e) => return out.fail_with_error("TCP connect failed: ", e),
        };
        let mut tls = match tls_connect(&connector, host, stream) {
            Ok(s) => {
                out.add_note("TLS Handshake was successful");
                s
            }
            Err(e) => return out.fail_with_error("TLS handshake failed: ", e),
        };

        // 3) Send upgrade request
        let sec_key_b64 = match generate_sec_key_b64() {
            Ok(k) => k,
            Err(e) => return out.fail_with_error("Failed to generate Sec-WebSocket-Key: ", e),
        };
        let request = Self::build_request(
            host,
            &self.config.path,
            &sec_key_b64,
            &self.config.subprotocols,
            &self.config.headers,
        );
        if let Err(e) = send_request(&mut tls, request.as_bytes()) {
            return out.fail_with_error("Failed to send request: ", e);
        }

        // 4) Read and parse response headers
        let header_str = match read_headers_block(&mut tls) {
            Ok(h) => h,
            Err(e) => return out.fail_with_error("Failed to read response: ", e),
        };
        let (status, headers) = match Self::parse_status_and_headers(&header_str) {
            Ok(v) => v,
            Err(e) => return out.fail_with_error("Invalid HTTP response: ", e),
        };
        if status != 101 {
            out.add_error(format!(
                "Unexpected HTTP status for WebSocket upgrade: {}",
                status
            ));
            return out;
        }

        // 5) Validate headers and subprotocols
        validate_headers(&headers, &sec_key_b64, &self.config.subprotocols, &mut out);
        if !out.errors.is_empty() {
            return out;
        }

        out.add_note("WebSocket upgrade successful (101 Switching Protocols)");
        out
    }
}

fn find_headers_end(buf: &[u8]) -> Option<usize> {
    // Look for \r\n\r\n
    if buf.len() < 4 {
        return None;
    }
    for i in 0..=(buf.len() - 4) {
        if &buf[i..i + 4] == b"\r\n\r\n" {
            return Some(i + 4);
        }
    }
    None
}

// --- helpers ---

fn prepare_connector() -> Result<SslConnector> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    builder.set_verify(SslVerifyMode::NONE);
    Ok(builder.build())
}

fn resolve_addr(host: &str, port: u16) -> Result<SocketAddr> {
    let addr = format!("{}:{}", host, port);
    addr.to_socket_addrs()?
        .next()
        .ok_or_else(|| anyhow!("resolve failed"))
}

fn connect_tcp(addr: &SocketAddr, timeout: Duration) -> Result<TcpStream> {
    let stream = TcpStream::connect_timeout(addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(stream)
}

fn tls_connect(
    connector: &SslConnector,
    host: &str,
    stream: TcpStream,
) -> Result<ssl::SslStream<TcpStream>> {
    Ok(connector.connect(host, stream)?)
}

fn generate_sec_key_b64() -> Result<String> {
    let mut key_bytes = [0u8; 16];
    rand::rand_bytes(&mut key_bytes)?;
    Ok(base64::engine::general_purpose::STANDARD.encode(key_bytes))
}

fn send_request(tls: &mut ssl::SslStream<TcpStream>, data: &[u8]) -> Result<()> {
    tls.write_all(data)?;
    tls.flush()?;
    Ok(())
}

fn read_headers_block(tls: &mut ssl::SslStream<TcpStream>) -> Result<String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let mut header_end_idx: Option<usize> = None;
    loop {
        let n = tls.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(idx) = find_headers_end(&buf) {
            header_end_idx = Some(idx);
            break;
        }
        if buf.len() > 64 * 1024 {
            return Err(anyhow!("Response headers too large"));
        }
    }
    let idx = header_end_idx.ok_or_else(|| anyhow!("Did not receive complete HTTP headers"))?;
    let header_str =
        std::str::from_utf8(&buf[..idx]).map_err(|_| anyhow!("Invalid UTF-8 in HTTP headers"))?;
    Ok(header_str.to_string())
}

fn validate_headers(
    headers: &[(String, String)],
    sec_key_b64: &str,
    requested_subprotocols: &[String],
    out: &mut CheckResult,
) {
    let mut upgrade_ok = false;
    let mut connection_ok = false;
    let mut accept_ok = false;
    let expected_accept = WssChecker::compute_accept(sec_key_b64);

    let mut selected_subprotocol: Option<String> = None;
    for (k, v) in headers.iter() {
        if k == "upgrade" && v.eq_ignore_ascii_case("websocket") {
            upgrade_ok = true;
        } else if k == "connection" && v.to_ascii_lowercase().contains("upgrade") {
            connection_ok = true;
        } else if k == "sec-websocket-accept" {
            if v == &expected_accept {
                accept_ok = true;
            }
        } else if k == "sec-websocket-protocol" {
            selected_subprotocol = Some(v.clone());
        }
    }

    if !upgrade_ok {
        out.add_error("Missing or invalid Upgrade: websocket header");
    }
    if !connection_ok {
        out.add_error("Missing or invalid Connection: Upgrade header");
    }
    if !accept_ok {
        out.add_error("Missing or invalid Sec-WebSocket-Accept header");
    }

    if !requested_subprotocols.is_empty() {
        match &selected_subprotocol {
            Some(sel) => {
                if !requested_subprotocols
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(sel))
                {
                    out.add_warning(format!("Server selected unexpected subprotocol: {}", sel));
                } else {
                    out.add_note(format!("Negotiated subprotocol: {}", sel));
                }
            }
            None => out.add_warning("Server did not select a subprotocol"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_accept_known_vector() {
        // Example from RFC 6455 Section 1.3: key "dGhlIHNhbXBsZSBub25jZQ=="
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let accept = WssChecker::compute_accept(key);
        assert_eq!(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn test_build_request_includes_mandatory_headers() {
        let req = WssChecker::build_request(
            "example.com",
            "/ws",
            "abc=",
            &["chat".to_string()],
            &[("Origin".to_string(), "https://example.com".to_string())],
        );
        assert!(req.starts_with("GET /ws HTTP/1.1\r\n"));
        assert!(req.contains("Host: example.com\r\n"));
        assert!(req.contains("Upgrade: websocket\r\n"));
        assert!(req.contains("Connection: Upgrade\r\n"));
        assert!(req.contains("Sec-WebSocket-Key: abc=\r\n"));
        assert!(req.contains("Sec-WebSocket-Version: 13\r\n"));
        assert!(req.contains("Sec-WebSocket-Protocol: chat\r\n"));
        assert!(req.ends_with("\r\n\r\n"));
    }

    #[test]
    fn test_parse_status_and_headers_simple() {
        let resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
        let (status, headers) = WssChecker::parse_status_and_headers(resp).unwrap();
        assert_eq!(status, 101);
        assert!(
            headers
                .iter()
                .any(|(k, v)| k == "upgrade" && v == "websocket")
        );
        assert!(headers.iter().any(|(k, _)| k == "sec-websocket-accept"));
    }
}
