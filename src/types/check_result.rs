pub struct CheckResult {
    pub name: &'static str,
    pub notes: Vec<String>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

impl CheckResult {
    pub fn new(name: &'static str) -> Self {
        Self {
            name,
            notes: Vec::new(),
            warnings: Vec::new(),
            errors: Vec::new(),
        }
    }

    pub fn add_note<S: Into<String>>(&mut self, msg: S) {
        self.notes.push(msg.into());
    }

    pub fn add_warning<S: Into<String>>(&mut self, msg: S) {
        self.warnings.push(msg.into());
    }

    pub fn add_error<S: Into<String>>(&mut self, msg: S) {
        self.errors.push(msg.into());
    }

    pub fn fail_with_message(mut self, message: &str) -> Self {
        self.errors.push(format!("{}", message));
        self
    }

    pub fn fail_with_error<E: ToString>(mut self, prefix: &str, err: E) -> Self {
        self.errors.push(format!("{}{}", prefix, err.to_string()));
        self
    }
}
