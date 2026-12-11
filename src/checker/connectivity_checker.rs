use crate::checker::utils::error_chain_contains;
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
            Err(e) => return out.fail_with_error("Failed to build HTTP client: ", &e),
        };

        let response = match http_client.get(ctx.url.as_str()).send() {
            Ok(response) => {
                out.add_note("TLS Handshake was successful");
                response
            }
            Err(e) => {
                // Check if the error is due to unsupported protocol
                if error_chain_contains(&e, "unsupported protocol")
                    || error_chain_contains(&e, "version not supported")
                    || error_chain_contains(&e, "ssl_choose_client_version")
                {
                    out.add_note(
                        "Certificate chain check skipped: Server requires an old/unsupported TLS version. \
                        See TLS Protocol Version check for details."
                    );
                    return out;
                }

                // For other connection failures, report as error
                return out.fail_with_error("HTTPS/TLS connection failed: ", &e);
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
