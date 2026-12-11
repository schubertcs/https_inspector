#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Note,
    Warning,
    Error,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Note => "NOTE",
            Severity::Warning => "WARN",
            Severity::Error => "ERROR",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub severity: Severity,
    pub text: String,
}

/// Outcome of a single check: its name and the messages in the order they
/// were reported.
pub struct CheckResult {
    pub name: &'static str,
    messages: Vec<Message>,
}

impl CheckResult {
    pub fn new(name: &'static str) -> Self {
        Self {
            name,
            messages: Vec::new(),
        }
    }

    pub fn add_note<S: Into<String>>(&mut self, msg: S) {
        self.push(Severity::Note, msg.into());
    }

    pub fn add_warning<S: Into<String>>(&mut self, msg: S) {
        self.push(Severity::Warning, msg.into());
    }

    pub fn add_error<S: Into<String>>(&mut self, msg: S) {
        self.push(Severity::Error, msg.into());
    }

    fn push(&mut self, severity: Severity, text: String) {
        self.messages.push(Message { severity, text });
    }

    /// All messages in insertion order.
    pub fn messages(&self) -> &[Message] {
        &self.messages
    }

    pub fn notes(&self) -> Vec<&str> {
        self.texts(Severity::Note)
    }

    pub fn warnings(&self) -> Vec<&str> {
        self.texts(Severity::Warning)
    }

    pub fn errors(&self) -> Vec<&str> {
        self.texts(Severity::Error)
    }

    pub fn has_errors(&self) -> bool {
        self.messages.iter().any(|m| m.severity == Severity::Error)
    }

    fn texts(&self, severity: Severity) -> Vec<&str> {
        self.messages
            .iter()
            .filter(|m| m.severity == severity)
            .map(|m| m.text.as_str())
            .collect()
    }

    /// Appends all messages of `other` to this result.
    pub fn append(&mut self, other: CheckResult) {
        self.messages.extend(other.messages);
    }

    pub fn fail_with_message(mut self, message: &str) -> Self {
        self.add_error(message);
        self
    }

    pub fn fail_with_error<E: std::fmt::Display + ?Sized>(mut self, prefix: &str, err: &E) -> Self {
        self.add_error(format!("{prefix}{err}"));
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_messages_keep_insertion_order() {
        let mut result = CheckResult::new("test");
        result.add_note("handshake ok");
        result.add_error("status 500");
        result.add_warning("tls 1.2");

        let messages: Vec<_> = result
            .messages()
            .iter()
            .map(|m| (m.severity, m.text.as_str()))
            .collect();

        assert_eq!(
            messages,
            [
                (Severity::Note, "handshake ok"),
                (Severity::Error, "status 500"),
                (Severity::Warning, "tls 1.2"),
            ]
        );
    }

    #[test]
    fn test_filtered_views() {
        let mut result = CheckResult::new("test");
        result.add_note("n");
        result.add_error("e1");
        result.add_error("e2");

        assert_eq!(result.errors(), ["e1", "e2"]);
        assert_eq!(result.notes(), ["n"]);
        assert!(result.warnings().is_empty());
        assert!(result.has_errors());
    }
}
