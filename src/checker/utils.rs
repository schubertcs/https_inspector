use std::error::Error;

/// Helper function to check if an error chain contains a specific pattern.
///
/// Walks through the entire error chain using `std::error::Error::source()`
/// and checks each level for the given pattern.
///
/// Works with any error type that implements `std::error::Error`, including
/// `anyhow::Error`, `reqwest::Error`, and standard library errors.
///
/// # Arguments
/// * `error` - The error to search through (as a trait object)
/// * `pattern` - The substring to search for in error messages
///
/// # Returns
/// `true` if any error in the chain contains the pattern, `false` otherwise
pub fn error_chain_contains(error: &(dyn Error + 'static), pattern: &str) -> bool {
    let mut current_error: Option<&(dyn Error + 'static)> = Some(error);

    while let Some(err) = current_error {
        if err.to_string().contains(pattern) {
            return true;
        }
        current_error = err.source();
    }

    false
}

/// OpenSSL error fragments indicating that client and server could not agree
/// on a protocol version, because the server only speaks versions our client
/// refuses (client-side rejection) or rejects all versions we offer
/// (server-side `protocol_version` alert).
const UNSUPPORTED_PROTOCOL_PATTERNS: [&str; 4] = [
    "unsupported protocol",
    "version not supported",
    "ssl_choose_client_version",
    "alert protocol version",
];

/// Returns true if the error chain indicates a TLS protocol version mismatch,
/// i.e. the server requires a protocol version the client does not support.
pub fn is_unsupported_protocol_error(error: &(dyn Error + 'static)) -> bool {
    UNSUPPORTED_PROTOCOL_PATTERNS
        .iter()
        .any(|pattern| error_chain_contains(error, pattern))
}

/// Error fragments (compared case-insensitively) indicating that the server
/// closed or reset the connection while the TLS handshake was in progress.
const CLOSED_DURING_HANDSHAKE_PATTERNS: [&str; 2] = ["unexpected eof", "connection reset"];

/// Explanation appended to handshake errors where the server dropped the
/// connection, so users do not mistake it for a bug in this tool.
pub const CLOSED_DURING_HANDSHAKE_HINT: &str = "The server closed the connection during the TLS \
    handshake, before it was complete. This is caused by the server or the network path to it \
    (e.g. an overloaded or rate-limiting server, a firewall or a proxy), not by https_inspector. \
    If it happens only sometimes, try again later.";

/// Returns true if the error chain indicates that the server closed or reset
/// the connection during the TLS handshake.
pub fn is_closed_during_handshake_error(error: &(dyn Error + 'static)) -> bool {
    let mut current: Option<&(dyn Error + 'static)> = Some(error);
    while let Some(err) = current {
        let msg = err.to_string().to_lowercase();
        if CLOSED_DURING_HANDSHAKE_PATTERNS
            .iter()
            .any(|pattern| msg.contains(pattern))
        {
            return true;
        }
        current = err.source();
    }
    false
}

/// Renders a connection or handshake error like [`error_chain_to_string`],
/// followed by [`CLOSED_DURING_HANDSHAKE_HINT`] if the server dropped the
/// connection during the handshake.
pub fn describe_connection_error(error: &(dyn Error + 'static)) -> String {
    let message = error_chain_to_string(error);
    if is_closed_during_handshake_error(error) {
        format!("{message}. {CLOSED_DURING_HANDSHAKE_HINT}")
    } else {
        message
    }
}

/// Renders an error and all of its sources on one line, separated by `: `.
///
/// Messages that merely repeat (or are contained in) the previous one are
/// skipped, since OpenSSL and reqwest often wrap the same text several times.
pub fn error_chain_to_string(error: &(dyn Error + 'static)) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut current: Option<&(dyn Error + 'static)> = Some(error);
    while let Some(err) = current {
        let msg = err.to_string();
        if !parts.last().is_some_and(|prev| prev.contains(&msg)) {
            parts.push(msg);
        }
        current = err.source();
    }
    parts.join(": ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::anyhow;

    #[test]
    fn test_error_chain_contains_top_level() {
        let error = anyhow!("unsupported protocol error");
        assert!(error_chain_contains(error.as_ref(), "unsupported protocol"));
    }

    #[test]
    fn test_error_chain_contains_nested() {
        let inner = anyhow!("ssl error: unsupported protocol");
        let outer = anyhow!("connection failed").context(inner);
        assert!(error_chain_contains(outer.as_ref(), "unsupported protocol"));
    }

    #[test]
    fn test_error_chain_not_contains() {
        let error = anyhow!("some other error");
        assert!(!error_chain_contains(
            error.as_ref(),
            "unsupported protocol"
        ));
    }

    #[test]
    fn test_detects_unexpected_eof_in_any_case() {
        let error = anyhow!("the handshake failed: unexpected EOF").context("TLS connect");
        assert!(is_closed_during_handshake_error(error.as_ref()));
        let error = anyhow!("error:0A000126:SSL routines::unexpected eof while reading");
        assert!(is_closed_during_handshake_error(error.as_ref()));
    }

    #[test]
    fn test_detects_connection_reset() {
        let error = anyhow!("Connection reset by peer (os error 104)");
        assert!(is_closed_during_handshake_error(error.as_ref()));
    }

    #[test]
    fn test_describe_connection_error_appends_hint_only_when_closed() {
        let closed = anyhow!("the handshake failed: unexpected EOF");
        let described = describe_connection_error(closed.as_ref());
        assert!(described.starts_with("the handshake failed: unexpected EOF. "));
        assert!(described.ends_with(CLOSED_DURING_HANDSHAKE_HINT));

        let refused = anyhow!("Connection refused (os error 111)");
        assert_eq!(
            describe_connection_error(refused.as_ref()),
            "Connection refused (os error 111)"
        );
    }

    #[test]
    fn test_error_chain_to_string_joins_sources() {
        let error = anyhow!("connection refused").context("tcp connect");
        assert_eq!(
            error_chain_to_string(error.as_ref()),
            "tcp connect: connection refused"
        );
    }

    #[test]
    fn test_error_chain_to_string_skips_repeated_messages() {
        let error = anyhow!("alert protocol version")
            .context("alert protocol version")
            .context("handshake failed: alert protocol version");
        assert_eq!(
            error_chain_to_string(error.as_ref()),
            "handshake failed: alert protocol version"
        );
    }
}
