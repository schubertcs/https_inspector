use super::config::ProtocolVersionConfig;
use crate::checker::net;
use crate::checker::utils::{describe_connection_error, is_unsupported_protocol_error};
use crate::types::{check_result::CheckResult, checker::Checker};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};

pub struct ProtocolVersionChecker {
    config: ProtocolVersionConfig,
}

impl ProtocolVersionChecker {
    pub fn new(config: ProtocolVersionConfig) -> Self {
        Self { config }
    }
}

impl Checker for ProtocolVersionChecker {
    fn check(&self, ctx: &crate::types::checker::CheckContext) -> CheckResult {
        let mut out = CheckResult::new("TLS Protocol Version");

        let Some(host) = ctx.url.host_str() else {
            return out.fail_with_message("URL has no host");
        };

        let port = ctx.url.port().unwrap_or(443);

        match detect_protocol_version(host, port, self.config.timeout) {
            Ok(version) => {
                evaluate_protocol_version(&version, &mut out);
            }
            Err(e) => {
                // Try to infer old protocol version from error message
                if let Some(inferred_version) = infer_old_protocol_from_error(&e) {
                    evaluate_protocol_version(&inferred_version, &mut out);
                } else {
                    out.add_error(format!(
                        "Failed to determine TLS protocol version: {}",
                        describe_connection_error(e.as_ref())
                    ));
                }
            }
        }

        out
    }
}

fn detect_protocol_version(
    host: &str,
    port: u16,
    timeout: std::time::Duration,
) -> anyhow::Result<String> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    builder.set_verify(SslVerifyMode::NONE);
    let connector = builder.build();

    let stream = net::connect(host, port, timeout)?;

    let ssl_stream = connector.connect(net::tls_server_name(host), stream)?;
    let ssl_ref = ssl_stream.ssl();

    Ok(ssl_ref.version_str().to_string())
}

/// Attempts to infer old TLS protocol versions from OpenSSL error messages.
/// Modern OpenSSL doesn't allow negotiating old protocols, so we detect them by error.
fn infer_old_protocol_from_error(error: &anyhow::Error) -> Option<String> {
    if is_unsupported_protocol_error(error.as_ref()) {
        // We can't determine the exact version from the error alone,
        // but we know it's an old protocol that our client doesn't support
        return Some("UNSUPPORTED_OLD_PROTOCOL".to_string());
    }

    None
}

fn evaluate_protocol_version(version_str: &str, out: &mut CheckResult) {
    match version_str {
        "SSLv3" => {
            out.add_error(
                "Server uses SSLv3, which is completely insecure and has been deprecated since 2014. \
                Upgrade to TLS 1.2 or TLS 1.3 immediately."
            );
        }
        "TLSv1" => {
            out.add_error(
                "Server uses TLS 1.0, which has been deprecated and should no longer be used. \
                Upgrade to TLS 1.2 or TLS 1.3.",
            );
        }
        "TLSv1.1" => {
            out.add_error(
                "Server uses TLS 1.1, which has been deprecated by IETF and removed by major browsers. \
                Upgrade to TLS 1.2 or TLS 1.3."
            );
        }
        "TLSv1.2" => {
            // TLS 1.2 is fine per Mozilla's "intermediate" profile and NIST
            // SP 800-52r2, so it is informational rather than a warning.
            out.add_note(
                "Server uses TLS 1.2, which is secure. Enabling TLS 1.3 is recommended for \
                better performance and security.",
            );
        }
        "TLSv1.3" => {
            out.add_note(format!(
                "Server uses modern and secure protocol version: {version_str}"
            ));
        }
        "UNSUPPORTED_OLD_PROTOCOL" => {
            out.add_error(
                "Server requires a deprecated TLS version that is not supported by modern OpenSSL clients \
                (likely SSLv3, TLS 1.0, or TLS 1.1). This is a critical security issue and should be upgraded immediately. \
                Upgrade the server to use TLS 1.2 or TLS 1.3."
            );
        }
        _ => {
            out.add_warning(format!("Unknown TLS version detected: {version_str}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checker::cert_chain_checker::test_utils::{Validity, make_ca, make_leaf};
    use crate::checker::test_server::{
        respond_ok, spawn_closing_server, spawn_tls_server_ipv6, spawn_tls_server_with_max_version,
    };
    use crate::checker::utils::CLOSED_DURING_HANDSHAKE_HINT;
    use crate::types::checker::CheckContext;
    use openssl::ssl::SslVersion;
    use std::time::Duration;

    #[test]
    fn test_detects_server_that_only_speaks_tls10() {
        let ca = make_ca("Test CA");
        let leaf = make_leaf(&ca, "localhost", &["localhost"], Validity::CURRENT);
        let port = spawn_tls_server_with_max_version(
            std::slice::from_ref(&leaf.cert),
            &leaf.key,
            Some(SslVersion::TLS1),
            respond_ok,
        );
        let url = url::Url::parse(&format!("https://127.0.0.1:{port}/")).unwrap();
        let checker =
            ProtocolVersionChecker::new(ProtocolVersionConfig::new(Duration::from_secs(5)));

        let result = checker.check(&CheckContext { url: &url });

        assert_eq!(result.errors().len(), 1);
        assert!(
            result.errors()[0].contains("deprecated TLS version"),
            "got: {}",
            result.errors()[0]
        );
    }

    #[test]
    fn test_detects_version_of_ipv6_literal_host() {
        let ca = make_ca("Test CA");
        let leaf = make_leaf(&ca, "localhost", &["::1"], Validity::CURRENT);
        let port = spawn_tls_server_ipv6(std::slice::from_ref(&leaf.cert), &leaf.key, respond_ok);
        let url = url::Url::parse(&format!("https://[::1]:{port}/")).unwrap();
        let checker =
            ProtocolVersionChecker::new(ProtocolVersionConfig::new(Duration::from_secs(5)));

        let result = checker.check(&CheckContext { url: &url });

        assert!(result.errors().is_empty(), "{:?}", result.errors());
    }

    #[test]
    fn test_evaluate_protocol_version_ssl3() {
        let mut result = CheckResult::new("Test");
        evaluate_protocol_version("SSLv3", &mut result);

        assert!(!result.errors().is_empty());
        assert!(result.errors()[0].contains("SSLv3"));
    }

    #[test]
    fn test_evaluate_protocol_version_tls10() {
        let mut result = CheckResult::new("Test");
        evaluate_protocol_version("TLSv1", &mut result);

        assert!(!result.errors().is_empty());
        assert!(result.errors()[0].contains("TLS 1.0"));
    }

    #[test]
    fn test_evaluate_protocol_version_tls11() {
        let mut result = CheckResult::new("Test");
        evaluate_protocol_version("TLSv1.1", &mut result);

        assert!(!result.errors().is_empty());
        assert!(result.errors()[0].contains("TLS 1.1"));
    }

    #[test]
    fn test_evaluate_protocol_version_tls12() {
        let mut result = CheckResult::new("Test");
        evaluate_protocol_version("TLSv1.2", &mut result);

        assert!(result.errors().is_empty());
        assert!(result.warnings().is_empty(), "TLS 1.2 is not a problem");
        assert_eq!(
            result.notes(),
            [
                "Server uses TLS 1.2, which is secure. Enabling TLS 1.3 is recommended for better performance and security."
            ]
        );
    }

    #[test]
    fn test_evaluate_protocol_version_tls13() {
        let mut result = CheckResult::new("Test");
        evaluate_protocol_version("TLSv1.3", &mut result);

        assert!(result.errors().is_empty());
        assert!(result.warnings().is_empty());
        assert!(!result.notes().is_empty());
    }

    #[test]
    fn test_evaluate_protocol_version_unsupported_old() {
        let mut result = CheckResult::new("Test");
        evaluate_protocol_version("UNSUPPORTED_OLD_PROTOCOL", &mut result);

        assert!(!result.errors().is_empty());
        assert!(result.errors()[0].contains("deprecated TLS version"));
        assert!(result.errors()[0].contains("SSLv3, TLS 1.0, or TLS 1.1"));
    }

    #[test]
    fn test_infer_old_protocol_from_error() {
        let error = anyhow::anyhow!(
            "the handshake failed: error:0A000102:SSL routines:ssl_choose_client_version:unsupported protocol"
        );
        let inferred = infer_old_protocol_from_error(&error);

        assert!(inferred.is_some());
        assert_eq!(inferred.unwrap(), "UNSUPPORTED_OLD_PROTOCOL");
    }

    #[test]
    fn test_infer_old_protocol_version_not_supported() {
        let error = anyhow::anyhow!("the handshake failed: version not supported");
        let inferred = infer_old_protocol_from_error(&error);

        assert!(inferred.is_some());
        assert_eq!(inferred.unwrap(), "UNSUPPORTED_OLD_PROTOCOL");
    }

    #[test]
    fn test_server_closing_during_handshake_is_explained() {
        let port = spawn_closing_server();
        let url = url::Url::parse(&format!("https://127.0.0.1:{port}/")).unwrap();
        let checker =
            ProtocolVersionChecker::new(ProtocolVersionConfig::new(Duration::from_secs(5)));

        let result = checker.check(&CheckContext { url: &url });

        assert_eq!(result.errors().len(), 1, "{:?}", result.errors());
        assert!(
            result.errors()[0].ends_with(CLOSED_DURING_HANDSHAKE_HINT),
            "hint missing: {}",
            result.errors()[0]
        );
    }
}
