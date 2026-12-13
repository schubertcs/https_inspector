use clap::Parser;
use https_inspector::checker::cert_chain_checker::checker::CertChainChecker;
use https_inspector::checker::cert_chain_checker::config::CertChainConfig;
use https_inspector::checker::connectivity_checker::{ConnectionChecker, ConnectionConfig};
use https_inspector::checker::protocol_version_checker::{
    ProtocolVersionChecker, ProtocolVersionConfig,
};
use https_inspector::checker::wss_checker::{WssChecker, WssConfig};
use https_inspector::types::check_result::CheckResult;
use https_inspector::types::checker::{CheckContext, Checker};
use https_inspector::types::text::escape_control_chars;
use std::fmt::Write as _;
use std::process::ExitCode;
use std::time::Duration;
use url::Url;

/// Simple HTTPS Troubleshooting Assistant (first draft)
#[derive(Parser, Debug)]
#[command(author, version, about)]
struct Args {
    /// URL to inspect, e.g. <https://example.org> or example.org. For `WebSockets` use wss://...
    target: String,

    /// Timeout in seconds for each connection, covering connect, TLS handshake and response
    #[arg(short, long, default_value_t = 10)]
    timeout: u64,

    /// Print verbose execution output
    #[arg(short, long, default_value_t = false)]
    verbose: bool,
}

fn main() -> anyhow::Result<ExitCode> {
    let args = Args::parse();

    let timeout = Duration::from_secs(args.timeout);

    let url = normalize_url(&args.target)?;

    let results = run_checks(&url, timeout, args.verbose);

    print!("{}", render(&results));

    Ok(ExitCode::from(exit_status(&results)))
}

/// Renders all results as text, keeping the order in which messages were
/// reported within each check.
fn render(results: &[CheckResult]) -> String {
    let mut out = String::new();
    for r in results {
        let _ = writeln!(out, "=== {} ===", r.name);
        for m in r.messages() {
            let text = escape_control_chars(&m.text, true);
            let _ = writeln!(out, "{}: {text}", m.severity.label());
        }
        out.push('\n');
    }
    out
}

/// Process exit status: 0 if no check reported an error, 1 otherwise.
fn exit_status(results: &[CheckResult]) -> u8 {
    u8::from(results.iter().any(CheckResult::has_errors))
}

const SUPPORTED_SCHEMES: [&str; 2] = ["https", "wss"];

/// Normalizes the target to a URL.
///
/// Targets without a scheme (`example.org`, `example.org:8443`) get
/// `https://` prepended. Plaintext schemes (`http`, `ws`) and any other
/// unsupported scheme are rejected.
fn normalize_url(target: &str) -> anyhow::Result<Url> {
    let url = if target.contains("://") {
        Url::parse(target)?
    } else {
        Url::parse(&format!("https://{target}"))?
    };
    let secure_alternative = match url.scheme() {
        "http" => Some("https"),
        "ws" => Some("wss"),
        _ => None,
    };
    if let Some(alternative) = secure_alternative {
        anyhow::bail!(
            "Plaintext scheme {}:// is not supported, this tool inspects TLS. Use {alternative}:// instead.",
            url.scheme()
        );
    }
    if !SUPPORTED_SCHEMES.contains(&url.scheme()) {
        anyhow::bail!("Unsupported URL scheme: {}", url.scheme());
    }
    Ok(url)
}

/// Runs all checks applicable to the URL's scheme.
fn run_checks(url: &Url, timeout: Duration, verbose: bool) -> Vec<CheckResult> {
    let mut results = Vec::new();
    match url.scheme() {
        "wss" => run_wss_checks(url, timeout, verbose, &mut results),
        "https" => run_https_checks(url, timeout, verbose, &mut results),
        other => unreachable!("scheme {other} is rejected by normalize_url"),
    }
    results
}

fn run_wss_checks(url: &Url, timeout: Duration, verbose: bool, results: &mut Vec<CheckResult>) {
    // Build path including query if present
    let mut path = url.path().to_string();
    if path.is_empty() {
        path = "/".to_string();
    }
    if let Some(q) = url.query()
        && !q.is_empty()
    {
        path.push('?');
        path.push_str(q);
    }

    // The TLS layer of a WebSocket endpoint is inspected like for HTTPS; the
    // plain HTTP request of the connectivity check is replaced by the upgrade.
    let checkers: Vec<Box<dyn Checker>> = vec![
        Box::new(ProtocolVersionChecker::new(ProtocolVersionConfig::new(
            timeout,
        ))),
        Box::new(CertChainChecker::new(CertChainConfig::new(
            timeout, verbose,
        ))),
        Box::new(WssChecker::new(WssConfig::new(timeout, path))),
    ];

    let ctx = CheckContext { url };
    results.extend(checkers.iter().map(|checker| checker.check(&ctx)));
}

fn run_https_checks(url: &Url, timeout: Duration, verbose: bool, results: &mut Vec<CheckResult>) {
    let checkers: Vec<Box<dyn Checker>> = vec![
        Box::new(ConnectionChecker::new(ConnectionConfig::new(timeout))),
        Box::new(ProtocolVersionChecker::new(ProtocolVersionConfig::new(
            timeout,
        ))),
        Box::new(CertChainChecker::new(CertChainConfig::new(
            timeout, verbose,
        ))),
    ];

    let ctx = CheckContext { url };

    for checker in &checkers {
        let result = checker.check(&ctx);
        results.push(result);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result_with(errors: &[&str], warnings: &[&str]) -> CheckResult {
        let mut r = CheckResult::new("test");
        for e in errors {
            r.add_error(*e);
        }
        for w in warnings {
            r.add_warning(*w);
        }
        r
    }

    #[test]
    fn test_render_keeps_message_order() {
        let mut r = CheckResult::new("Basic Connection");
        r.add_note("TLS Handshake was successful");
        r.add_error("Unexpected HTTP status code: 500");

        assert_eq!(
            render(&[r]),
            "=== Basic Connection ===\nNOTE: TLS Handshake was successful\nERROR: Unexpected HTTP status code: 500\n\n"
        );
    }

    #[test]
    fn test_render_escapes_control_characters() {
        let mut r = CheckResult::new("Check");
        r.add_note("evil \u{1b}[31mred\u{1b}[0m\u{7} text\nsecond line");

        assert_eq!(
            render(&[r]),
            "=== Check ===\nNOTE: evil \\u{1b}[31mred\\u{1b}[0m\\u{7} text\nsecond line\n\n"
        );
    }

    fn closed_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    }

    fn check_names(target: &str) -> Vec<&'static str> {
        let url = normalize_url(target).unwrap();
        run_checks(&url, Duration::from_secs(1), false)
            .iter()
            .map(|r| r.name)
            .collect()
    }

    #[test]
    fn test_https_runs_connection_protocol_and_chain_checks() {
        let names = check_names(&format!("https://127.0.0.1:{}/", closed_port()));
        assert_eq!(
            names,
            [
                "Basic Connection",
                "TLS Protocol Version",
                "Certificate Chain"
            ]
        );
    }

    #[test]
    fn test_wss_runs_protocol_chain_and_upgrade_checks() {
        let names = check_names(&format!("wss://127.0.0.1:{}/", closed_port()));
        assert_eq!(
            names,
            [
                "TLS Protocol Version",
                "Certificate Chain",
                "WebSocket (WSS) Connection"
            ]
        );
    }

    #[test]
    fn test_exit_status_success_without_errors() {
        let results = [result_with(&[], &["just a warning"])];
        assert_eq!(exit_status(&results), 0);
    }

    #[test]
    fn test_exit_status_failure_with_errors() {
        let results = [result_with(&[], &[]), result_with(&["broken"], &[])];
        assert_eq!(exit_status(&results), 1);
    }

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
    fn test_normalize_url_rejects_unsupported_scheme() {
        let err = normalize_url("ftp://localhost").unwrap_err();
        assert_eq!(err.to_string(), "Unsupported URL scheme: ftp");
    }

    #[test]
    fn test_normalize_url_rejects_plaintext_schemes() {
        let err = normalize_url("http://example.com").unwrap_err();
        assert_eq!(
            err.to_string(),
            "Plaintext scheme http:// is not supported, this tool inspects TLS. Use https:// instead."
        );
        let err = normalize_url("ws://example.com").unwrap_err();
        assert_eq!(
            err.to_string(),
            "Plaintext scheme ws:// is not supported, this tool inspects TLS. Use wss:// instead."
        );
    }

    #[test]
    fn test_normalize_url_scheme_is_case_insensitive() {
        let res = normalize_url("HTTPS://example.com").unwrap();
        assert_eq!(res.as_str(), "https://example.com/");
    }

    #[test]
    fn test_normalize_url_host_with_port_without_scheme() {
        let res = normalize_url("example.com:8443").unwrap();
        assert_eq!(res.as_str(), "https://example.com:8443/");
    }

    #[test]
    fn test_normalize_url_invalid() {
        let err = normalize_url(":::::").unwrap_err();
        println!("{err:?}");
        assert_eq!(err.to_string(), "empty host");
    }
}
