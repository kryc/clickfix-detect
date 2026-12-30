use super::{
    builtins, find_switch, limited, named_or_positional, Engine, EventKind, Host,
    PowerShellEmulator, PowerShellError, TraceEvent, Value,
};
use crate::parser::ParsedSource;
use crate::{decode_utf8, parse_simple_xml, CausalEntity, CausalRelation, NetworkRequest};
use emulator_core::NetworkResponse;
use std::collections::BTreeMap;

struct WebRequestOptions {
    method: String,
    uri: String,
    body: Option<Value>,
    headers: BTreeMap<String, String>,
    session_variable: Option<String>,
    web_session: Option<String>,
}

impl PowerShellEmulator {
    pub(super) fn execute_web_request_command(
        &mut self,
        parser: &ParsedSource,
        command: &str,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        let WebRequestOptions {
            method,
            uri,
            body,
            headers,
            session_variable,
            web_session,
        } = self.prepare_web_request(parser, arguments, host, depth)?;
        emit_web_request_options(arguments, &method, body.as_ref(), &headers, host, depth);
        let response = host.network_request_detailed(NetworkRequest {
            method,
            url: uri,
            headers,
            body: body.map_or_else(Vec::new, |value| value.as_bytes()),
            origin: format!("PowerShell {command}"),
            depth,
        });
        if self.handle_web_response_error(command, arguments, response.as_ref(), host, depth)? {
            return Ok(Some(Value::Null));
        }
        self.update_web_session(session_variable.or(web_session), response.as_ref());
        let output_path = named_or_positional(arguments, &["-outfile"], usize::MAX);
        if let (Some(response), Some(output_path)) = (&response, output_path) {
            let output_path = self
                .eval_expression(parser, output_path, host, depth)?
                .as_string();
            let sources = host
                .latest_network_activity_id()
                .map(|id| vec![CausalEntity::NetworkActivity { id }])
                .unwrap_or_default();
            host.write_file_from(
                &output_path,
                &response.body,
                false,
                Engine::PowerShell,
                depth,
                &sources,
                CausalRelation::Downloaded,
            )?;
            return Ok(Some(Value::String(output_path)));
        }
        Ok(Some(web_response_value(command, response)))
    }

    fn prepare_web_request(
        &mut self,
        parser: &ParsedSource,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<WebRequestOptions, PowerShellError> {
        let uri_expression = named_or_positional(arguments, &["-uri"], 0).unwrap_or_default();
        let uri = self
            .eval_expression(parser, uri_expression, host, depth)?
            .as_string();
        let method_expression =
            named_or_positional(arguments, &["-method"], usize::MAX).unwrap_or("GET");
        let method = self
            .eval_expression(parser, method_expression, host, depth)?
            .as_string()
            .to_ascii_uppercase();
        let body_value = named_or_positional(arguments, &["-body"], usize::MAX)
            .map(|value| self.eval_expression(parser, value, host, depth))
            .transpose()?;
        let headers_value = named_or_positional(arguments, &["-headers"], usize::MAX)
            .map(|value| self.eval_expression(parser, value, host, depth))
            .transpose()?;
        let content_type = named_or_positional(arguments, &["-contenttype"], usize::MAX)
            .map(|value| self.eval_expression(parser, value, host, depth))
            .transpose()?
            .map(|value| value.as_string());
        let session_variable = named_or_positional(arguments, &["-sessionvariable"], usize::MAX)
            .map(|value| {
                value
                    .trim_matches(['\'', '"'])
                    .trim_start_matches('$')
                    .to_ascii_lowercase()
            });
        let web_session =
            named_or_positional(arguments, &["-websession"], usize::MAX).map(|value| {
                value
                    .trim_matches(['\'', '"'])
                    .trim_start_matches('$')
                    .to_ascii_lowercase()
            });
        let mut request_headers = BTreeMap::new();
        if let Some(Value::Map(headers)) = &headers_value {
            request_headers.extend(
                headers
                    .iter()
                    .map(|(name, value)| (name.clone(), value.as_string())),
            );
        }
        if let Some(user_agent) = named_or_positional(arguments, &["-useragent"], usize::MAX) {
            request_headers.insert(
                "User-Agent".into(),
                self.eval_expression(parser, user_agent, host, depth)?
                    .as_string(),
            );
        }
        if let Some(content_type) = &content_type {
            request_headers.insert("Content-Type".into(), content_type.clone());
        }
        if let Some(session_name) = &web_session {
            if let Some(session) = self.web_sessions.get(session_name) {
                if let Some(Value::String(cookie)) = session.get("Cookie") {
                    request_headers.insert("Cookie".into(), cookie.clone());
                }
            }
        }
        Ok(WebRequestOptions {
            method,
            uri,
            body: body_value,
            headers: request_headers,
            session_variable,
            web_session,
        })
    }

    fn handle_web_response_error(
        &mut self,
        command: &str,
        arguments: &[String],
        response: Option<&NetworkResponse>,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<bool, PowerShellError> {
        if response
            .as_ref()
            .is_some_and(|response| response.status < 400)
        {
            return Ok(false);
        }
        let name = if command == "invoke-restmethod" || command == "irm" {
            "Invoke-RestMethod"
        } else {
            "Invoke-WebRequest"
        };
        let message = response.map_or_else(
            || format!("{name}: network response unavailable"),
            |response| format!("{name}: HTTP status {}", response.status),
        );
        let action = named_or_positional(arguments, &["-erroraction", "-ea"], usize::MAX)
            .unwrap_or("Continue")
            .trim_matches(['\'', '"']);
        if action.eq_ignore_ascii_case("stop") {
            return Err(PowerShellError::Evaluation(message));
        }
        self.variables.insert("?".into(), Value::Bool(false));
        if !action.eq_ignore_ascii_case("ignore") {
            let errors = self
                .variables
                .entry("error".into())
                .or_insert_with(|| Value::Array(Vec::new()));
            if let Value::Array(errors) = errors {
                errors.insert(0, Value::String(message.clone()));
            }
        }
        if !action.eq_ignore_ascii_case("silentlycontinue")
            && !action.eq_ignore_ascii_case("ignore")
        {
            self.error_output
                .push(crate::StderrEntry::line(message.clone()));
            host.emit(
                TraceEvent::new(depth, Engine::PowerShell, EventKind::Output, message)
                    .with_data("stream", "stderr"),
            );
        }
        Ok(true)
    }

    fn update_web_session(
        &mut self,
        session_name: Option<String>,
        response: Option<&NetworkResponse>,
    ) {
        if let Some(session_name) = session_name {
            let mut session = self.web_sessions.remove(&session_name).unwrap_or_default();
            if let Some(response) = response {
                if let Some(cookie) = response
                    .headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("set-cookie"))
                    .map(|(_, value)| value.clone())
                {
                    session.insert("Cookie".into(), Value::String(cookie));
                }
            }

            session.insert("__type".into(), Value::String("WebRequestSession".into()));
            self.variables
                .insert(session_name.clone(), Value::Map(session.clone()));
            self.web_sessions.insert(session_name, session);
        }
    }
}

fn emit_web_request_options(
    arguments: &[String],
    method: &str,
    body: Option<&Value>,
    headers: &BTreeMap<String, String>,
    host: &mut dyn Host,
    depth: usize,
) {
    let mut event = TraceEvent::new(
        depth,
        Engine::PowerShell,
        EventKind::Command,
        "modeled PowerShell HTTP request options",
    )
    .with_data("method", method)
    .with_data(
        "use_default_credentials",
        find_switch(arguments, "-usedefaultcredentials")
            .is_some()
            .to_string(),
    )
    .with_data(
        "maximum_redirection",
        named_or_positional(arguments, &["-maximumredirection"], usize::MAX).unwrap_or("5"),
    )
    .with_data(
        "timeout_seconds",
        named_or_positional(arguments, &["-timeoutsec"], usize::MAX).unwrap_or("0"),
    );
    if let Some(body) = body {
        event = event.with_data("body", limited(&body.as_string(), 2_048));
    }
    if !headers.is_empty() {
        event = event.with_data(
            "headers",
            headers
                .iter()
                .map(|(name, value)| format!("{name}: {value}"))
                .collect::<Vec<_>>()
                .join("\n"),
        );
    }
    host.emit(event);
}

fn web_response_value(command: &str, response: Option<NetworkResponse>) -> Value {
    response.map_or_else(
        || Value::Object("BlockedNetworkResponse".into()),
        |response| {
            if command == "invoke-restmethod" {
                let text = decode_utf8(&response.body);
                if let Ok(json) = serde_json::from_str(&text) {
                    return builtins::json_to_value(json);
                }
                if text.trim_start().starts_with('<') {
                    return parse_simple_xml(&text);
                }
                Value::String(text)
            } else {
                builtins::network_response_value(response)
            }
        },
    )
}
