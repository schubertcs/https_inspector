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

/// Specialized version for `anyhow::Error` that handles the conversion automatically
pub fn anyhow_error_contains(error: &anyhow::Error, pattern: &str) -> bool {
    error_chain_contains(error.as_ref(), pattern)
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
