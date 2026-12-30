use super::*;

#[test]
fn virtual_host_records_but_does_not_execute_network_intents() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.network_intent(NetworkIntent {
        method: "GET".into(),
        url: "https://example.invalid/payload".into(),
        origin: "unit test".into(),
        depth: 0,
    });

    let snapshot = host.snapshot();
    assert_eq!(snapshot.observables.len(), 2);
    assert_eq!(snapshot.trace[0].kind, EventKind::NetworkIntent);
    assert_eq!(snapshot.network_activity.len(), 1);
    assert_eq!(
        snapshot.network_activity[0].outcome,
        NetworkOutcome::Blocked
    );
}

#[test]
fn enabled_network_rejects_private_destinations() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.set_network_policy(NetworkPolicy::public_http());
    let response = host.network_request(NetworkIntent {
        method: "GET".into(),
        url: "http://127.0.0.1/private".into(),
        origin: "unit test".into(),
        depth: 0,
    });

    assert!(response.is_none());
    let snapshot = host.snapshot();
    assert!(snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::Unsupported
            && event.message.contains("destination is not public")));
    assert_eq!(snapshot.network_activity[0].outcome, NetworkOutcome::Failed);
    assert!(snapshot.network_activity[0]
        .error
        .as_deref()
        .is_some_and(|error| error.contains("destination is not public")));
}

#[test]
fn exact_network_fixtures_override_enabled_network() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.set_network_policy(NetworkPolicy::public_http());
    host.register_network_response(
        "GET",
        "http://127.0.0.1/fixture",
        NetworkResponse::text("fixture"),
    );

    let response = host.network_request(NetworkIntent {
        method: "GET".into(),
        url: "http://127.0.0.1/fixture".into(),
        origin: "unit test".into(),
        depth: 0,
    });

    assert_eq!(response, Some(NetworkResponse::text("fixture")));
    let activity = &host.snapshot().network_activity[0];
    assert_eq!(activity.outcome, NetworkOutcome::Fixture);
    assert_eq!(activity.status, Some(200));
    assert_eq!(activity.response_bytes, Some(7));
}

#[test]
fn virtual_host_returns_cloned_registered_network_responses() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let response = NetworkResponse {
        status: 200,
        headers: BTreeMap::from([("content-type".into(), "text/plain".into())]),
        body: b"fixture body".to_vec(),
    };
    host.register_network_response("GET", "https://example.invalid/payload", response.clone());

    let intent = NetworkIntent {
        method: "GET".into(),
        url: "https://example.invalid/payload".into(),
        origin: "unit test".into(),
        depth: 2,
    };
    let host_api: &mut dyn Host = &mut host;
    let mut first = host_api.network_request(intent.clone()).unwrap();
    first.body.clear();
    assert_eq!(host_api.network_request(intent), Some(response));

    let snapshot = host.snapshot();
    assert_eq!(snapshot.trace.len(), 2);
    assert!(snapshot
        .trace
        .iter()
        .all(|event| event.kind == EventKind::NetworkIntent));
    assert_eq!(snapshot.trace[0].data["method"], "GET");
    assert_eq!(
        snapshot.trace[0].data["url"],
        "https://example.invalid/payload"
    );
    assert_eq!(snapshot.trace[0].data["response_status"], "200");
    let observations = host
        .event_log()
        .read(event_log::EventCursor::default(), 10)
        .unwrap();
    assert_eq!(observations.events.len(), 2);
    assert!(!observations.events[0].data.contains_key("response_status"));
    assert_eq!(snapshot.observables.len(), 2);
}

#[test]
fn virtual_host_requires_an_exact_method_and_url_fixture_match() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.clear_default_network_response();
    host.register_network_response(
        "GET",
        "https://example.invalid/payload",
        NetworkResponse {
            status: 204,
            headers: BTreeMap::new(),
            body: Vec::new(),
        },
    );

    assert!(host
        .network_request(NetworkIntent {
            method: "POST".into(),
            url: "https://example.invalid/payload".into(),
            origin: "unit test".into(),
            depth: 0,
        })
        .is_none());
    assert!(host
        .network_request(NetworkIntent {
            method: "GET".into(),
            url: "https://example.invalid/other".into(),
            origin: "unit test".into(),
            depth: 0,
        })
        .is_none());

    assert_eq!(host.snapshot().trace.len(), 2);
}

#[test]
fn virtual_host_blocks_unconfigured_requests_without_synthetic_responses() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    assert!(host
        .network_request(NetworkIntent {
            method: "GET".into(),
            url: "https://example.invalid/default".into(),
            origin: "unit test".into(),
            depth: 0,
        })
        .is_none());
    assert!(host
        .network_request_detailed(NetworkRequest {
            method: "POST".into(),
            url: "https://example.invalid/default".into(),
            headers: BTreeMap::new(),
            body: b"body".to_vec(),
            origin: "unit test".into(),
            depth: 0,
        })
        .is_none());
    let snapshot = host.snapshot();
    assert_eq!(snapshot.network_activity.len(), 2);
    assert!(snapshot
        .network_activity
        .iter()
        .all(|activity| activity.outcome == NetworkOutcome::Blocked && activity.status.is_none()));
}

#[test]
fn exact_network_fixture_overrides_default_response() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.set_default_network_response_text("fallback");
    host.register_network_response(
        "GET",
        "https://example.invalid/exact",
        NetworkResponse::text("exact"),
    );

    let exact = host
        .network_request(NetworkIntent {
            method: "GET".into(),
            url: "https://example.invalid/exact".into(),
            origin: "unit test".into(),
            depth: 0,
        })
        .unwrap();
    let fallback = host
        .network_request(NetworkIntent {
            method: "GET".into(),
            url: "https://example.invalid/other".into(),
            origin: "unit test".into(),
            depth: 0,
        })
        .unwrap();

    assert_eq!(exact.body, b"exact");
    assert_eq!(fallback.body, b"fallback");
}

#[test]
fn network_responder_receives_requests_and_respects_fixture_precedence() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.set_default_network_response_text("fallback");
    host.register_network_response(
        "POST",
        "https://example.invalid/exact",
        NetworkResponse::text("exact"),
    );
    host.set_network_responder(|request: &NetworkRequest| {
        assert_ne!(request.url, "https://example.invalid/exact");
        if request.url.ends_with("/respond") {
            assert_eq!(request.method, "POST");
            assert_eq!(request.headers["x-test"], "header");
            assert_eq!(request.body, b"request body");
            Ok(Some(NetworkResponse::text("responded")))
        } else {
            Ok(None)
        }
    });
    let request = |url: &str| NetworkRequest {
        method: "POST".into(),
        url: format!("https://example.invalid/{url}"),
        headers: BTreeMap::from([("x-test".into(), "header".into())]),
        body: b"request body".to_vec(),
        origin: "test".into(),
        depth: 1,
    };
    assert_eq!(
        host.network_request_detailed(request("exact"))
            .unwrap()
            .body,
        b"exact"
    );
    assert_eq!(
        host.network_request_detailed(request("respond"))
            .unwrap()
            .body,
        b"responded"
    );
    assert_eq!(
        host.network_request_detailed(request("other"))
            .unwrap()
            .body,
        b"fallback"
    );
    let snapshot = host.snapshot();
    assert_eq!(
        snapshot.network_activity[0].outcome,
        NetworkOutcome::Fixture
    );
    assert_eq!(
        snapshot.network_activity[1].outcome,
        NetworkOutcome::Responded
    );
    assert_eq!(
        snapshot.network_activity[2].outcome,
        NetworkOutcome::Blocked
    );
    assert_eq!(snapshot.trace[1].data["request_body_bytes"], "12");
    assert_eq!(snapshot.trace[1].data["network_access"], "responder");

    let mut cloned = host.clone();
    assert_eq!(
        cloned
            .network_request_detailed(request("respond"))
            .unwrap()
            .body,
        b"responded"
    );
    cloned.clear_network_responder();
    assert_eq!(
        cloned
            .network_request_detailed(request("respond"))
            .unwrap()
            .body,
        b"fallback"
    );
}

#[test]
fn network_responder_errors_stop_fallback_and_are_recorded() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.set_default_network_response_text("fallback");
    host.set_network_responder(|_: &NetworkRequest| Err("fixture failure".into()));
    assert!(host
        .network_request(NetworkIntent {
            method: "GET".into(),
            url: "https://example.invalid/failure".into(),
            origin: "test".into(),
            depth: 0,
        })
        .is_none());
    let snapshot = host.snapshot();
    assert_eq!(snapshot.network_activity[0].outcome, NetworkOutcome::Failed);
    assert_eq!(
        snapshot.network_activity[0].error.as_deref(),
        Some("fixture failure")
    );
}
