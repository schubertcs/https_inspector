use super::config::WssConfig;
use crate::checker::net::{self, DeadlineStream};
use crate::checker::trust_store::system_store;
use crate::checker::utils::{describe_connection_error, error_chain_to_string};
use crate::types::{check_result::CheckResult, checker::Checker};
use anyhow::{Context, Result, anyhow};
use base64::Engine as _;
use openssl::sha::sha1;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use openssl::x509::X509VerifyResult;
use openssl::{rand, ssl};
use std::fmt::Write as _;
use std::io::{Read, Write};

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
            let _ = write!(req, "Sec-WebSocket-Protocol: {joined}\r\n");
        }

        for (k, v) in extra_headers {
            let _ = write!(req, "{k}: {v}\r\n");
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
            return Err(anyhow!("invalid status line: {status_line}"));
        }
        let status: u16 = parts[1]
            .parse()
            .with_context(|| format!("invalid status code in line: {status_line}"))?;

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
        let Some(host) = ctx.url.host_str() else {
            return out.fail_with_message("URL has no host");
        };
        let port = ctx.url.port().unwrap_or(443);

        // 2) Establish TLS stream
        let connector = match prepare_connector() {
            Ok(c) => c,
            Err(e) => return out.fail_with_error("Failed to create SSL connector: ", &e),
        };
        let stream = match net::connect(host, port, self.config.timeout) {
            Ok(s) => s,
            Err(e) => {
                return out
                    .fail_with_error("TCP connect failed: ", &error_chain_to_string(e.as_ref()));
            }
        };
        let mut tls = match tls_connect(&connector, host, stream) {
            Ok(s) => {
                out.add_note("TLS Handshake was successful");
                s
            }
            Err(e) => {
                return out.fail_with_error(
                    "TLS handshake failed: ",
                    &describe_connection_error(e.as_ref()),
                );
            }
        };

        // The connection is not verified (so broken servers can be inspected),
        // but OpenSSL still records the verification result including the
        // hostname check. Query strings often carry credentials or tokens.
        if ctx.url.query().is_some_and(|q| !q.is_empty()) {
            let verify_result = tls.ssl().verify_result();
            if verify_result != X509VerifyResult::OK {
                out.add_warning(format!(
                    "The URL query string is sent over a TLS connection whose certificate \
                     could not be verified ({verify_result}). Do not use real credentials \
                     or tokens in the URL until the certificate problem is fixed."
                ));
            }
        }

        // 3) Send upgrade request
        let sec_key_b64 = match generate_sec_key_b64() {
            Ok(k) => k,
            Err(e) => return out.fail_with_error("Failed to generate Sec-WebSocket-Key: ", &e),
        };
        // RFC 7230 5.4: the Host header includes the port unless it is the
        // scheme's default (url.port() is None for the default port).
        let host_header = match ctx.url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_string(),
        };
        let request = Self::build_request(
            &host_header,
            &self.config.path,
            &sec_key_b64,
            &self.config.subprotocols,
            &self.config.headers,
        );
        if let Err(e) = send_request(&mut tls, request.as_bytes()) {
            return out.fail_with_error("Failed to send request: ", &e);
        }

        // 4) Read and parse response headers
        let header_str = match read_headers_block(&mut tls) {
            Ok(h) => h,
            Err(e) => return out.fail_with_error("Failed to read response: ", &e),
        };
        let (status, headers) = match Self::parse_status_and_headers(&header_str) {
            Ok(v) => v,
            Err(e) => return out.fail_with_error("Invalid HTTP response: ", &e),
        };
        if status != 101 {
            out.add_error(format!(
                "Unexpected HTTP status for WebSocket upgrade: {status}"
            ));
            return out;
        }

        // 5) Validate headers and subprotocols
        validate_headers(&headers, &sec_key_b64, &self.config.subprotocols, &mut out);
        if out.has_errors() {
            return out;
        }

        out.add_note("WebSocket upgrade successful (101 Switching Protocols)");
        out
    }
}

/// Maximum size of the response header block read from the server.
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Returns the index just after the first `\r\n\r\n` that starts at or after
/// `from`. Callers pass the start of the not-yet-searched data, so the buffer
/// is scanned only once in total.
fn find_headers_end(buf: &[u8], from: usize) -> Option<usize> {
    buf.get(from..)?
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| from + pos + 4)
}

// --- helpers ---

fn prepare_connector() -> Result<SslConnector> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    builder.set_verify(SslVerifyMode::NONE);
    builder.set_cert_store(system_store()?);
    Ok(builder.build())
}

fn tls_connect(
    connector: &SslConnector,
    host: &str,
    stream: DeadlineStream,
) -> Result<ssl::SslStream<DeadlineStream>> {
    Ok(connector.connect(net::tls_server_name(host), stream)?)
}

fn generate_sec_key_b64() -> Result<String> {
    let mut key_bytes = [0u8; 16];
    rand::rand_bytes(&mut key_bytes)?;
    Ok(base64::engine::general_purpose::STANDARD.encode(key_bytes))
}

fn send_request(tls: &mut ssl::SslStream<DeadlineStream>, data: &[u8]) -> Result<()> {
    tls.write_all(data)?;
    tls.flush()?;
    Ok(())
}

/// Reads the response header block. The total time is bounded by the
/// deadline of the underlying [`DeadlineStream`], the size by
/// [`MAX_HEADER_BYTES`].
fn read_headers_block<S: Read>(tls: &mut S) -> Result<String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let mut header_end_idx: Option<usize> = None;
    loop {
        let n = tls.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        // A terminator may straddle the previous and the new chunk.
        let search_from = buf.len().saturating_sub(3);
        buf.extend_from_slice(&tmp[..n]);
        if let Some(idx) = find_headers_end(&buf, search_from) {
            header_end_idx = Some(idx);
            break;
        }
        if buf.len() > MAX_HEADER_BYTES {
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
    for (k, v) in headers {
        if k == "upgrade" && v.eq_ignore_ascii_case("websocket") {
            upgrade_ok = true;
        } else if k == "connection"
            && v.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
        {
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

    // RFC 6455 4.1: the client must fail the connection if the server selects
    // a subprotocol that was not requested (including when none was requested).
    match &selected_subprotocol {
        Some(sel)
            if requested_subprotocols
                .iter()
                .any(|p| p.eq_ignore_ascii_case(sel)) =>
        {
            out.add_note(format!("Negotiated subprotocol: {sel}"));
        }
        Some(sel) => {
            out.add_error(format!(
                "Server selected a subprotocol that was not requested: {sel}"
            ));
        }
        None if !requested_subprotocols.is_empty() => {
            out.add_warning("Server did not select a subprotocol");
        }
        None => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checker::cert_chain_checker::test_utils::{Validity, make_ca, make_leaf};
    use crate::checker::test_server::{
        read_request_head, respond_ok, spawn_closing_server, spawn_tls_server,
        spawn_tls_server_ipv6,
    };
    use crate::checker::utils::CLOSED_DURING_HANDSHAKE_HINT;
    use crate::types::checker::CheckContext;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    #[test]
    fn test_connector_uses_system_root_certificates() {
        // The query string warning relies on the verify result, which needs
        // the same root certificates as the certificate chain check.
        let connector = prepare_connector().unwrap();

        assert!(
            !connector
                .context()
                .cert_store()
                .all_certificates()
                .is_empty()
        );
    }

    /// Starts a local WSS server. `extra_headers` is appended to a valid 101
    /// response. Returns the port and the captured request heads.
    fn spawn_ws_server(extra_headers: &'static str) -> (u16, Arc<Mutex<Vec<String>>>) {
        let ca = make_ca("Test CA");
        let leaf = make_leaf(&ca, "localhost", &["127.0.0.1"], Validity::CURRENT);
        let requests = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&requests);
        let port = spawn_tls_server(std::slice::from_ref(&leaf.cert), &leaf.key, move |tls| {
            let head = read_request_head(tls);
            let key = head
                .lines()
                .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
                .unwrap_or_default()
                .to_string();
            captured.lock().unwrap().push(head);
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n{extra_headers}\r\n",
                WssChecker::compute_accept(&key)
            );
            let _ = tls.write_all(response.as_bytes());
            let _ = tls.shutdown();
        });
        (port, requests)
    }

    fn run_check(port: u16, subprotocols: &[&str]) -> CheckResult {
        run_check_path(port, "/chat?x=1", subprotocols)
    }

    fn run_check_path(port: u16, path: &str, subprotocols: &[&str]) -> CheckResult {
        let url = url::Url::parse(&format!("wss://127.0.0.1:{port}{path}")).unwrap();
        let mut config = WssConfig::new(Duration::from_secs(5), path);
        config.subprotocols = subprotocols.iter().map(ToString::to_string).collect();
        WssChecker::new(config).check(&CheckContext { url: &url })
    }

    #[test]
    fn test_upgrade_succeeds_and_host_header_includes_port() {
        let (port, requests) = spawn_ws_server("");

        let result = run_check(port, &[]);

        assert!(!result.has_errors(), "errors: {:?}", result.errors());
        let requests = requests.lock().unwrap();
        assert!(requests[0].starts_with("GET /chat?x=1 HTTP/1.1\r\n"));
        assert!(
            requests[0].contains(&format!("\r\nHost: 127.0.0.1:{port}\r\n")),
            "request: {:?}",
            requests[0]
        );
    }

    #[test]
    fn test_tls_handshake_with_ipv6_literal_host() {
        let ca = make_ca("Test CA");
        let leaf = make_leaf(&ca, "localhost", &["::1"], Validity::CURRENT);
        let port = spawn_tls_server_ipv6(std::slice::from_ref(&leaf.cert), &leaf.key, respond_ok);
        let url = url::Url::parse(&format!("wss://[::1]:{port}/")).unwrap();
        let checker = WssChecker::new(WssConfig::new(Duration::from_secs(5), "/"));

        let result = checker.check(&CheckContext { url: &url });

        assert!(
            result.notes().contains(&"TLS Handshake was successful"),
            "errors: {:?}",
            result.errors()
        );
    }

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

    #[test]
    fn test_unrequested_subprotocol_is_an_error() {
        let (port, _) = spawn_ws_server("Sec-WebSocket-Protocol: chat\r\n");

        let result = run_check(port, &[]);

        assert!(
            result
                .errors()
                .iter()
                .any(|e| e.contains("subprotocol") && e.contains("chat")),
            "errors: {:?}",
            result.errors()
        );
    }

    #[test]
    fn test_requested_subprotocol_is_accepted() {
        let (port, requests) = spawn_ws_server("Sec-WebSocket-Protocol: chat\r\n");

        let result = run_check(port, &["chat"]);

        assert!(!result.has_errors(), "errors: {:?}", result.errors());
        assert!(requests.lock().unwrap()[0].contains("Sec-WebSocket-Protocol: chat\r\n"));
        assert!(result.notes().contains(&"Negotiated subprotocol: chat"));
    }

    #[test]
    fn test_warns_when_query_is_sent_over_unverified_tls() {
        // The test server's certificate is issued by an unknown CA.
        let (port, _) = spawn_ws_server("");

        let result = run_check_path(port, "/chat?api_key=secret", &[]);

        assert!(
            result
                .warnings()
                .iter()
                .any(|w| w.contains("query string") && w.contains("could not be verified")),
            "warnings: {:?}",
            result.warnings()
        );
    }

    #[test]
    fn test_no_query_warning_without_query() {
        let (port, _) = spawn_ws_server("");

        let result = run_check_path(port, "/chat", &[]);

        assert!(
            result.warnings().is_empty(),
            "warnings: {:?}",
            result.warnings()
        );
    }

    #[test]
    fn test_find_headers_end_respects_start_offset() {
        let buf = b"HTTP/1.1 101\r\n\r\nbody";
        assert_eq!(find_headers_end(buf, 0), Some(16));
        assert_eq!(find_headers_end(buf, 12), Some(16));
        assert_eq!(find_headers_end(buf, 13), None);
        assert_eq!(find_headers_end(buf, 100), None);
    }

    /// Returns the given chunks one per `read` call.
    struct ChunkedReader(Vec<&'static [u8]>);

    impl Read for ChunkedReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() {
                return Ok(0);
            }
            let chunk = self.0.remove(0);
            buf[..chunk.len()].copy_from_slice(chunk);
            Ok(chunk.len())
        }
    }

    #[test]
    fn test_read_headers_block_finds_terminator_split_across_reads() {
        let mut reader = ChunkedReader(vec![b"HTTP/1.1 101 OK\r", b"\n\r", b"\nextra"]);

        let headers = read_headers_block(&mut reader).unwrap();

        assert_eq!(headers, "HTTP/1.1 101 OK\r\n\r\n");
    }

    #[test]
    fn test_read_headers_block_rejects_oversized_headers() {
        let chunk: &'static [u8] = &[b'a'; 1024];
        let mut reader = ChunkedReader(vec![chunk; 70]);

        let error = read_headers_block(&mut reader).unwrap_err();

        assert!(error.to_string().contains("too large"), "error: {error}");
    }

    fn connection_header_result(value: &str) -> CheckResult {
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let headers = vec![
            ("upgrade".to_string(), "websocket".to_string()),
            ("connection".to_string(), value.to_string()),
            (
                "sec-websocket-accept".to_string(),
                WssChecker::compute_accept(key),
            ),
        ];
        let mut out = CheckResult::new("test");
        validate_headers(&headers, key, &[], &mut out);
        out
    }

    #[test]
    fn test_connection_header_accepts_upgrade_token() {
        for value in [
            "Upgrade",
            "upgrade",
            "keep-alive, Upgrade",
            " UPGRADE ,close",
        ] {
            let result = connection_header_result(value);
            assert!(!result.has_errors(), "{value:?}: {:?}", result.errors());
        }
    }

    #[test]
    fn test_connection_header_rejects_upgrade_substring() {
        for value in ["no-upgrade", "upgraded", "keep-alive", ""] {
            let result = connection_header_result(value);
            assert!(
                result.errors().iter().any(|e| e.contains("Connection")),
                "{value:?} should be rejected"
            );
        }
    }

    #[test]
    fn test_slow_drip_response_is_bounded_by_timeout() {
        // The server answers one byte every 100 ms. Each read finishes long
        // before the 1 s timeout, so only the overall deadline stops it.
        let ca = make_ca("Test CA");
        let leaf = make_leaf(&ca, "localhost", &["127.0.0.1"], Validity::CURRENT);
        let port = spawn_tls_server(std::slice::from_ref(&leaf.cert), &leaf.key, |tls| {
            read_request_head(tls);
            for byte in b"HTTP/1.1 101 Switching Protocols\r\nX-Slow: "
                .iter()
                .cycle()
            {
                if tls.write_all(&[*byte]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        let url = url::Url::parse(&format!("wss://127.0.0.1:{port}/")).unwrap();
        let checker = WssChecker::new(WssConfig::new(Duration::from_secs(1), "/"));

        let start = std::time::Instant::now();
        let result = checker.check(&CheckContext { url: &url });

        assert!(result.has_errors(), "a dripping server must fail the check");
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn test_server_closing_during_handshake_is_explained() {
        let port = spawn_closing_server();
        let url = url::Url::parse(&format!("wss://127.0.0.1:{port}/")).unwrap();
        let checker = WssChecker::new(WssConfig::new(Duration::from_secs(5), "/"));

        let result = checker.check(&CheckContext { url: &url });

        assert_eq!(result.errors().len(), 1, "{:?}", result.errors());
        assert!(
            result.errors()[0].ends_with(CLOSED_DURING_HANDSHAKE_HINT),
            "hint missing: {}",
            result.errors()[0]
        );
    }
}
