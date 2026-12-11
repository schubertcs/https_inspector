/// Escapes control characters (ESC, BEL, CR, ...) so that text received from
/// a remote server cannot inject terminal escape sequences into the output.
///
/// With `keep_newlines`, `\n` is preserved for intentionally multi-line
/// messages; otherwise it is escaped as well.
pub fn escape_control_chars(text: &str, keep_newlines: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() && !(keep_newlines && c == '\n') {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_plain_text_is_unchanged() {
        assert_eq!(
            escape_control_chars("CN=*.example.com ← ü", false),
            "CN=*.example.com ← ü"
        );
    }

    #[test]
    fn test_newline_handling() {
        assert_eq!(escape_control_chars("a\nb\r", true), "a\nb\\r");
        assert_eq!(escape_control_chars("a\nb", false), "a\\nb");
    }
}
