use super::{config::CertChainConfig, fetch, report, validation};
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

        let host = match ctx.url.host_str() {
            Some(h) => h,
            None => return out.fail_with_message("URL has no host"),
        };

        let port = ctx.url.port().unwrap_or(443);

        let certs = match fetch::fetch_cert_chain(host, port, self.config.timeout) {
            Ok(c) => c,
            Err(e) => {
                out.add_error(format!("TLS handshake failed: {e:?}"));
                return out;
            }
        };

        out.add_note(report::format_cert_chain(&certs, self.config.verbose));
        validation::run_all(&certs, host, &mut out);

        out
    }
}
