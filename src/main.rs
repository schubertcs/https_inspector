mod checker;
mod types;

use crate::checker::cert_chain_checker::checker::CertChainChecker;
use crate::checker::cert_chain_checker::config::CertChainConfig;
use crate::checker::connectivity_checker::{ConnectionChecker, ConnectionConfig};
use crate::checker::protocol_version_checker::{ProtocolVersionChecker, ProtocolVersionConfig};
use crate::types::checker::{CheckContext, Checker};
use clap::Parser;
use std::time::Duration;
use url::Url;

/// Simple HTTPS Troubleshooting Assistant (first draft)
#[derive(Parser, Debug)]
#[command(author, version, about)]
struct Args {
    /// URL to inspect, e.g. https://example.org or example.org
    target: String,

    /// Timeout in seconds
    #[arg(short, long, default_value_t = 10)]
    timeout: u64,

    /// Print verbose execution output
    #[arg(short, long, default_value_t = false)]
    verbose: bool,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    let timeout = Duration::from_secs(args.timeout);

    let checkers: Vec<Box<dyn Checker>> = vec![
        Box::new(ConnectionChecker::new(ConnectionConfig::new(timeout))),
        Box::new(ProtocolVersionChecker::new(ProtocolVersionConfig::new(
            timeout,
        ))),
        Box::new(CertChainChecker::new(CertChainConfig::new(
            timeout,
            args.verbose,
        ))),
    ];

    let ctx = CheckContext {
        url: &normalize_url(&args.target)?,
    };

    let mut results = Vec::new();

    for checker in &checkers {
        let result = checker.check(&ctx);
        results.push(result);
    }

    for r in results {
        println!("=== {} ===", r.name);
        for e in r.errors {
            println!("ERROR: {}", e);
        }
        for w in r.warnings {
            println!("WARN: {}", w);
        }
        for n in r.notes {
            println!("NOTE: {}", n);
        }
        println!();
    }

    Ok(())
}

// Normalize target to URL
// If user passed "example.org" we build https://example.org/
fn normalize_url(target: &str) -> anyhow::Result<Url> {
    let url = if target.starts_with("http://") || target.starts_with("https://") {
        Url::parse(target)?
    } else {
        Url::parse(&format!("https://{}", target))?
    };
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_url_with_scheme() {
        let res = normalize_url("https://example.com").unwrap();
        assert_eq!(res.as_str(), "https://example.com/");
    }

    #[test]
    fn test_normalize_url_without_scheme() {
        let res = normalize_url("example.com").unwrap();
        assert_eq!(res.as_str(), "https://example.com/");
    }

    #[test]
    fn test_normalize_url_invalid() {
        let err = normalize_url(":::::").unwrap_err();
        println!("{:?}", err);
        assert_eq!(err.to_string(), "empty host");
    }
}
