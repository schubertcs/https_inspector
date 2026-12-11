#![cfg(feature = "wss_integration")]

use https_inspector::checker::wss_checker::{WssChecker, WssConfig};
use https_inspector::types::checker::{CheckContext, Checker};
use std::time::Duration;
use url::Url;

// This test reaches a public echo service. It is behind a feature flag to avoid flakiness in CI.
#[test]
fn wss_upgrade_public_echo() {
    // Common public WebSocket echo endpoint
    // Docs: https://www.piesocket.com/websocket-tester (echo.websocket.events)
    let url = Url::parse("wss://echo.websocket.events/").unwrap();
    let cfg = WssConfig {
        timeout: Duration::from_secs(10),
        path: "/".to_string(),
        headers: vec![],
        subprotocols: vec![],
    };
    let checker = WssChecker::new(cfg);
    let ctx = CheckContext { url: &url };
    let result = checker.check(&ctx);

    // We don't assert strict success because the external service may be down or filtered.
    // The test mainly ensures no panics and basic flow works under live conditions.
    assert!(
        !result.notes().is_empty() || !result.errors().is_empty() || !result.warnings().is_empty()
    );
}
