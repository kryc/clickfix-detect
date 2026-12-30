use crate::{
    extract_url_host, network, sha256_hex, Engine, EventKind, Host, NetworkActivity, NetworkIntent,
    NetworkOutcome, NetworkPolicy, NetworkRequest, NetworkResponder, NetworkResponse, Observable,
    ObservableKind, ResponderHandle, TraceEvent, VirtualHost,
};
use std::sync::Arc;

impl VirtualHost {
    pub fn register_network_response(
        &mut self,
        method: impl Into<String>,
        url: impl Into<String>,
        response: NetworkResponse,
    ) {
        self.network_responses
            .insert((method.into(), url.into()), response);
    }

    /// Sets a virtual responder consulted after exact fixtures and before
    /// real network access or the default fixture. Cloned hosts share it.
    pub fn set_network_responder(&mut self, responder: impl NetworkResponder + 'static) {
        self.network_responder = Some(ResponderHandle(Arc::new(responder)));
    }

    pub fn clear_network_responder(&mut self) {
        self.network_responder = None;
    }

    pub fn set_default_network_response(&mut self, response: NetworkResponse) {
        self.default_network_response = Some(response);
    }

    pub fn set_default_network_response_text(&mut self, body: impl Into<String>) {
        self.set_default_network_response(NetworkResponse::text(body));
    }

    pub fn clear_default_network_response(&mut self) {
        self.default_network_response = None;
    }

    pub fn remove_network_response(&mut self, method: &str, url: &str) -> bool {
        self.network_responses
            .remove(&(method.to_owned(), url.to_owned()))
            .is_some()
    }

    pub fn set_network_policy(&mut self, policy: NetworkPolicy) {
        self.network_policy = policy;
    }

    #[must_use]
    pub const fn network_policy(&self) -> &NetworkPolicy {
        &self.network_policy
    }

    pub(super) fn record_network_intent(&mut self, intent: NetworkIntent, access: &str) -> usize {
        self.add_observable(Observable {
            kind: ObservableKind::Url,
            value: intent.url.clone(),
            source: intent.origin.clone(),
            depth: intent.depth,
        });
        if let Some(domain) = extract_url_host(&intent.url) {
            self.add_observable(Observable {
                kind: ObservableKind::Domain,
                value: domain,
                source: intent.origin.clone(),
                depth: intent.depth,
            });
        }
        let action = match access {
            "real" => "allowed network request",
            "fixture" | "responder" => "modeled network request",
            _ => "blocked network request",
        };
        let outcome = match access {
            "real" | "responder" => NetworkOutcome::Attempted,
            "fixture" => NetworkOutcome::Fixture,
            _ => NetworkOutcome::Blocked,
        };
        self.network_activity.push(NetworkActivity {
            method: intent.method.clone(),
            url: intent.url.clone(),
            final_url: None,
            redirect_urls: Vec::new(),
            origin: intent.origin.clone(),
            depth: intent.depth,
            outcome,
            status: None,
            response_bytes: None,
            error: None,
        });
        let activity_index = self.network_activity.len() - 1;
        if let Some(event_index) = self.emit_retained(
            TraceEvent::new(
                intent.depth,
                Engine::Runbox,
                EventKind::NetworkIntent,
                format!("{action}: {} {}", intent.method, intent.url),
            )
            .with_data("method", intent.method)
            .with_data("url", intent.url)
            .with_data("origin", intent.origin)
            .with_data("network_access", access),
        ) {
            self.network_trace_events
                .insert(activity_index, event_index);
        }
        activity_index
    }

    /// The retained intent event for a network activity. Metadata must never be
    /// attached to an unrelated event when the intent event was not retained.
    fn network_trace_event_mut(&mut self, activity_index: usize) -> Option<&mut TraceEvent> {
        let event_index = *self.network_trace_events.get(&activity_index)?;
        self.trace.get_mut(event_index)
    }

    fn record_network_response(
        &mut self,
        activity_index: usize,
        response: &NetworkResponse,
        outcome: NetworkOutcome,
    ) {
        if let Some(activity) = self.network_activity.get_mut(activity_index) {
            activity.outcome = outcome;
            activity.status = Some(response.status);
            activity.response_bytes = Some(response.body.len());
        }
        if let Some(event) = self.network_trace_event_mut(activity_index) {
            event
                .data
                .insert("response_status".into(), response.status.to_string());
            event
                .data
                .insert("response_bytes".into(), response.body.len().to_string());
        }
    }

    fn record_network_fetch(&mut self, activity_index: usize, fetch: &network::NetworkFetch) {
        self.record_network_response(activity_index, &fetch.response, NetworkOutcome::Fetched);
        if let Some(activity) = self.network_activity.get_mut(activity_index) {
            activity.final_url = Some(fetch.final_url.clone());
            activity.redirect_urls.clone_from(&fetch.redirects);
        }
        let depth = self
            .network_activity
            .get(activity_index)
            .map_or(0, |activity| activity.depth);
        for url in &fetch.redirects {
            self.add_observable(Observable {
                kind: ObservableKind::Url,
                value: url.clone(),
                source: "network redirect".into(),
                depth,
            });
            if let Some(domain) = extract_url_host(url) {
                self.add_observable(Observable {
                    kind: ObservableKind::Domain,
                    value: domain,
                    source: "network redirect".into(),
                    depth,
                });
            }
        }
        if let Some(event) = self.network_trace_event_mut(activity_index) {
            event
                .data
                .insert("final_url".into(), fetch.final_url.clone());
            event
                .data
                .insert("redirects".into(), fetch.redirects.len().to_string());
        }
    }

    fn record_network_failure(&mut self, activity_index: usize, error: &str) {
        if let Some(activity) = self.network_activity.get_mut(activity_index) {
            activity.outcome = NetworkOutcome::Failed;
            activity.error = Some(error.into());
        }
    }

    pub(super) fn perform_network_request(
        &mut self,
        request: &NetworkRequest,
        detailed: bool,
    ) -> Option<NetworkResponse> {
        let exact = self
            .network_responses
            .get(&(request.method.clone(), request.url.clone()))
            .cloned();
        let response = if exact.is_none() {
            self.network_responder
                .as_ref()
                .map(|responder| responder.0.respond(request))
                .transpose()
        } else {
            Ok(None)
        };
        let access = if exact.is_some() {
            "fixture"
        } else if matches!(response, Ok(Some(Some(_))) | Err(_)) {
            "responder"
        } else if self.network_policy.enabled {
            "real"
        } else {
            "blocked"
        };
        let intent = NetworkIntent {
            method: request.method.clone(),
            url: request.url.clone(),
            origin: request.origin.clone(),
            depth: request.depth,
        };
        let activity_index = self.record_network_intent(intent, access);
        if detailed {
            let body_sha256 = sha256_hex(&request.body);
            if let Some(event) = self.network_trace_event_mut(activity_index) {
                event
                    .data
                    .insert("request_body_bytes".into(), request.body.len().to_string());
                event.data.insert("request_body_sha256".into(), body_sha256);
                event
                    .data
                    .insert("request_headers".into(), request.headers.len().to_string());
            }
        }
        if let Some(response) = exact {
            self.record_network_response(activity_index, &response, NetworkOutcome::Fixture);
            return Some(response);
        }
        match response {
            Ok(Some(Some(response))) => {
                self.record_network_response(activity_index, &response, NetworkOutcome::Responded);
                return Some(response);
            }
            Err(error) => {
                self.record_network_failure(activity_index, &error);
                self.unsupported(
                    Engine::Runbox,
                    request.depth,
                    &format!("network responder failed for {}: {error}", request.url),
                );
                return None;
            }
            Ok(None | Some(None)) => {}
        }
        if self.network_policy.enabled {
            return match network::send(&self.network_policy, request) {
                Ok(fetch) => {
                    self.record_network_fetch(activity_index, &fetch);
                    Some(fetch.response)
                }
                Err(error) => {
                    self.record_network_failure(activity_index, &error);
                    self.unsupported(
                        Engine::Runbox,
                        request.depth,
                        &format!("network request failed for {}: {error}", request.url),
                    );
                    None
                }
            };
        }
        let response = self.default_network_response.clone();
        if let Some(response) = &response {
            self.record_network_response(activity_index, response, NetworkOutcome::Blocked);
        }
        response
    }
}
