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

    // This test is opt-in (feature `wss_integration`) and talks to a live
    // service, so it is expected to fail if that service is unreachable.
    // Offline coverage of the upgrade flow lives in the WSS checker's unit
    // tests, which use a local TLS server.
    assert!(
        !result.has_errors(),
        "live WSS upgrade failed: {:?}",
        result.errors()
    );
    assert!(
        result
            .notes()
            .contains(&"WebSocket upgrade successful (101 Switching Protocols)")
    );
}
