use crate::checker::utils::{error_chain_to_string, is_unsupported_protocol_error};
use crate::types::check_result::CheckResult;
use crate::types::checker::{CheckContext, Checker};
use reqwest::blocking::Client;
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
                return out
                    .fail_with_error("HTTPS/TLS connection failed: ", &error_chain_to_string(&e));
            }
        };

        let status_code = response.status();
        if status_code.is_success() {
            out.add_note(format!("HTTP status code: {status_code}"));
        } else {
            out.add_error(format!("Unexpected HTTP status code: {status_code}"));
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checker::cert_chain_checker::test_utils::{Validity, make_ca, make_leaf};
    use crate::checker::test_server::{respond_ok, spawn_tls_server_with_max_version};
    use openssl::ssl::SslVersion;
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
}
