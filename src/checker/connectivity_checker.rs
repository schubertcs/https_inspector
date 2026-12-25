use crate::checker::utils::{
    describe_connection_error, error_chain_to_string, is_unsupported_protocol_error,
};
use crate::types::check_result::CheckResult;
use crate::types::checker::{CheckContext, Checker};
use reqwest::StatusCode;
use reqwest::blocking::Client;
use reqwest::header::{HeaderMap, LOCATION};
use reqwest::redirect::Policy;
use std::time::Duration;

pub struct ConnectionChecker {
    config: ConnectionConfig,
}

pub struct ConnectionConfig {
    timeout: Duration,
}

impl ConnectionConfig {
    pub fn new(timeout: Duration) -> Self {
        Self { timeout }
    }
}

impl ConnectionChecker {
    pub fn new(config: ConnectionConfig) -> Self {
        Self { config }
    }
}

impl Checker for ConnectionChecker {
    fn check(&self, ctx: &CheckContext) -> CheckResult {
        let mut out = CheckResult::new("Basic Connection");

        let http_client = match Client::builder()
            .timeout(self.config.timeout)
            .danger_accept_invalid_certs(true)
            // Report redirects instead of following them silently, so the
            // result always refers to the host that was asked for.
            .redirect(Policy::none())
            .build()
        {
            Ok(client) => client,
            Err(e) => {
                return out
                    .fail_with_error("Failed to build HTTP client: ", &error_chain_to_string(&e));
            }
        };

        let response = match http_client.get(ctx.url.as_str()).send() {
            Ok(response) => {
                out.add_note("TLS Handshake was successful");
                response
            }
            Err(e) => {
                // Check if the error is due to unsupported protocol
                if is_unsupported_protocol_error(&e) {
                    out.add_note(
                        "Connection check skipped: Server requires an old/unsupported TLS version. \
                        See TLS Protocol Version check for details.",
                    );
                    return out;
                }

                // For other connection failures, report as error
                return out.fail_with_error(
                    "HTTPS/TLS connection failed: ",
                    &describe_connection_error(&e),
                );
            }
        };

        let status_code = response.status();
        if status_code.is_success() {
            out.add_note(format!("HTTP status code: {status_code}"));
        } else if status_code.is_redirection() {
            report_redirect(status_code, response.headers(), &mut out);
        } else {
            out.add_error(format!("Unexpected HTTP status code: {status_code}"));
        }

        out
    }
}

fn report_redirect(status: StatusCode, headers: &HeaderMap, out: &mut CheckResult) {
    let Some(location) = headers.get(LOCATION).and_then(|v| v.to_str().ok()) else {
        out.add_warning(format!(
            "Server redirects ({status}) without a valid Location header"
        ));
        return;
    };

    if location.to_ascii_lowercase().starts_with("http://") {
        out.add_warning(format!(
            "Server redirects ({status}) to plaintext HTTP: {location}"
        ));
    } else {
        out.add_note(format!("Server redirects ({status}) to {location}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checker::cert_chain_checker::test_utils::{Validity, make_ca, make_leaf};
    use crate::checker::test_server::{
        read_request_head, respond_ok, spawn_closing_server, spawn_tls_server,
        spawn_tls_server_with_max_version, spawn_tls12_server_with_ciphers,
    };
    use crate::checker::utils::CLOSED_DURING_HANDSHAKE_HINT;
    use openssl::ssl::SslVersion;
    use std::io::Write;
    use std::net::TcpListener;
    use url::Url;

    #[test]
    fn test_connection_error_includes_root_cause() {
        let port = {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let url = Url::parse(&format!("https://127.0.0.1:{port}/")).unwrap();
        let checker = ConnectionChecker::new(ConnectionConfig::new(Duration::from_secs(2)));

        let result = checker.check(&CheckContext { url: &url });

        assert_eq!(result.errors().len(), 1);
        assert!(
            result.errors()[0].contains("Connection refused"),
            "root cause missing: {}",
            result.errors()[0]
        );
    }

    #[test]
    fn test_legacy_tls_note_refers_to_connection_check() {
        let ca = make_ca("Test CA");
        let leaf = make_leaf(&ca, "localhost", &["localhost"], Validity::CURRENT);
        let port = spawn_tls_server_with_max_version(
            std::slice::from_ref(&leaf.cert),
            &leaf.key,
            Some(SslVersion::TLS1),
            respond_ok,
        );
        let url = Url::parse(&format!("https://127.0.0.1:{port}/")).unwrap();
        let checker = ConnectionChecker::new(ConnectionConfig::new(Duration::from_secs(5)));

        let result = checker.check(&CheckContext { url: &url });

        assert_eq!(result.notes().len(), 1, "notes: {:?}", result.notes());
        assert!(
            result.notes()[0].starts_with("Connection check skipped"),
            "got: {}",
            result.notes()[0]
        );
    }

    #[test]
    fn test_connects_to_tls12_server_with_legacy_cbc_cipher() {
        // The connection check must use the same TLS library (OpenSSL) as
        // the other checks. rustls, for example, does not support CBC cipher
        // suites and would report such a server as unreachable.
        let ca = make_ca("Test CA");
        let leaf = make_leaf(&ca, "localhost", &["127.0.0.1"], Validity::CURRENT);
        let port = spawn_tls12_server_with_ciphers(
            std::slice::from_ref(&leaf.cert),
            &leaf.key,
            "ECDHE-ECDSA-AES128-SHA256",
            respond_ok,
        );
        let url = Url::parse(&format!("https://127.0.0.1:{port}/")).unwrap();
        let checker = ConnectionChecker::new(ConnectionConfig::new(Duration::from_secs(5)));

        let result = checker.check(&CheckContext { url: &url });

        assert!(!result.has_errors(), "errors: {:?}", result.errors());
        assert!(
            result.notes().contains(&"HTTP status code: 200 OK"),
            "notes: {:?}",
            result.notes()
        );
    }

    fn check_redirect_to(location: &'static str) -> CheckResult {
        let ca = make_ca("Test CA");
        let leaf = make_leaf(&ca, "localhost", &["127.0.0.1"], Validity::CURRENT);
        let port = spawn_tls_server(std::slice::from_ref(&leaf.cert), &leaf.key, move |tls| {
            read_request_head(tls);
            let response = format!(
                "HTTP/1.1 301 Moved Permanently\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = tls.write_all(response.as_bytes());
            let _ = tls.shutdown();
        });
        let url = Url::parse(&format!("https://127.0.0.1:{port}/")).unwrap();
        ConnectionChecker::new(ConnectionConfig::new(Duration::from_secs(5)))
            .check(&CheckContext { url: &url })
    }

    #[test]
    fn test_redirect_is_reported_not_followed() {
        let result = check_redirect_to("https://www.example.invalid/start");

        assert!(!result.has_errors(), "errors: {:?}", result.errors());
        assert!(
            result.notes().contains(
                &"Server redirects (301 Moved Permanently) to https://www.example.invalid/start"
            ),
            "notes: {:?}",
            result.notes()
        );
    }

    #[test]
    fn test_redirect_to_plaintext_http_is_a_warning() {
        let result = check_redirect_to("http://www.example.invalid/");

        assert!(
            result
                .warnings()
                .iter()
                .any(|w| w.contains("plaintext") && w.contains("http://www.example.invalid/")),
            "warnings: {:?}",
            result.warnings()
        );
    }

    #[test]
    fn test_server_closing_during_handshake_is_explained() {
        let port = spawn_closing_server();
        let url = Url::parse(&format!("https://127.0.0.1:{port}/")).unwrap();
        let checker = ConnectionChecker::new(ConnectionConfig::new(Duration::from_secs(5)));

        let result = checker.check(&CheckContext { url: &url });

        assert_eq!(result.errors().len(), 1, "{:?}", result.errors());
        assert!(
            result.errors()[0].ends_with(CLOSED_DURING_HANDSHAKE_HINT),
            "hint missing: {}",
            result.errors()[0]
        );
    }
}
