use std::time::Duration;

pub struct ProtocolVersionConfig {
    pub timeout: Duration,
}

impl ProtocolVersionConfig {
    pub fn new(timeout: Duration) -> Self {
        Self { timeout }
    }
}
