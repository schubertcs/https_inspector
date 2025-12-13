use std::time::Duration;

pub struct CertChainConfig {
    pub timeout: Duration,
    pub verbose: bool,
}

impl CertChainConfig {
    pub fn new(timeout: Duration, verbose: bool) -> Self {
        Self { timeout, verbose }
    }
}
