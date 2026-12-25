use super::{config::CertChainConfig, fetch, report, validation};
use crate::checker::utils::{describe_connection_error, is_unsupported_protocol_error};
use crate::types::{check_result::CheckResult, checker::Checker};

pub struct CertChainChecker {
    pub config: CertChainConfig,
}

impl CertChainChecker {
    pub fn new(config: CertChainConfig) -> Self {
        Self { config }
    }
}

impl Checker for CertChainChecker {
    fn check(&self, ctx: &crate::types::checker::CheckContext) -> CheckResult {
        let mut out = CheckResult::new("Certificate Chain");

        let Some(host) = ctx.url.host_str() else {
            return out.fail_with_message("URL has no host");
        };

        let port = ctx.url.port().unwrap_or(443);

        let certs = match fetch::fetch_cert_chain(host, port, self.config.timeout) {
            Ok(c) => c,
            Err(e) => {
                // Check if the error is due to unsupported protocol
                if is_unsupported_protocol_error(e.as_ref()) {
                    out.add_note(
                        "Certificate chain check skipped: Server requires an old/unsupported TLS version. \
                        See TLS Protocol Version check for details."
                    );
                    return out;
                }

                // For other handshake failures, report as error
                out.add_error(format!(
                    "TLS handshake failed: {}",
                    describe_connection_error(e.as_ref())
                ));
                return out;
            }
        };

        if certs.is_empty() {
            out.add_error("No peer certificate retrieved");
            return out;
        }

        out.add_note(report::format_cert_chain(&certs, self.config.verbose));
        validation::run_all(&certs, host, &mut out);

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checker::cert_chain_checker::config::CertChainConfig;
    use crate::checker::test_server::spawn_closing_server;
    use crate::checker::utils::CLOSED_DURING_HANDSHAKE_HINT;
    use crate::types::checker::CheckContext;
    use std::time::Duration;

    #[test]
    fn test_server_closing_during_handshake_is_explained() {
        let port = spawn_closing_server();
        let url = url::Url::parse(&format!("https://127.0.0.1:{port}/")).unwrap();
        let checker = CertChainChecker::new(CertChainConfig::new(Duration::from_secs(5), false));

        let result = checker.check(&CheckContext { url: &url });

        assert_eq!(result.errors().len(), 1, "{:?}", result.errors());
        assert!(
            result.errors()[0].ends_with(CLOSED_DURING_HANDSHAKE_HINT),
            "hint missing: {}",
            result.errors()[0]
        );
    }
}
