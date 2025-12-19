use std::time::Duration;

#[derive(Clone, Debug)]
pub struct WssConfig {
    pub timeout: Duration,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub subprotocols: Vec<String>,
}

impl WssConfig {
    pub fn new(timeout: Duration, path: impl Into<String>) -> Self {
        Self {
            timeout,
            path: path.into(),
            headers: Vec::new(),
            subprotocols: Vec::new(),
        }
    }
}
