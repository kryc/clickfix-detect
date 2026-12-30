use super::{
    bits, builtins, content, decode_utf8, find_switch, is_quoted, is_variable, limited,
    named_or_positional, parse_number, parse_simple_xml, pipeline, providers, recon,
    security_cmdlets, split_windows_command_line, trim_url_punctuation, wildcard_match,
    ArtifactKind, CausalEntity, CausalRelation, Engine, EventKind, FlowControl, FunctionDefinition,
    Host, NetworkIntent, NetworkRequest, PowerShellEmulator, PowerShellError, TraceEvent, Value,
    URL_RE,
};
use crate::parser::ParsedSource;
use std::collections::BTreeMap;

fn splat_variable_name(argument: &str) -> Option<String> {
    let name = argument.strip_prefix('@')?;
    if name.starts_with('(') || name.starts_with('{') {
        return None;
    }
    Some(
        name.trim_start_matches('{')
            .trim_end_matches('}')
            .to_lowercase(),
    )
}

fn powershell_argument(value: &Value) -> String {
    match value {
        Value::Null => "$null".into(),
        Value::Bool(true) => "$true".into(),
        Value::Bool(false) => "$false".into(),
        Value::Number(value) | Value::Int64(value) => value.to_string(),
        Value::Float(value) => value.to_string(),
        Value::Char(value) => format!("[char]{value}"),
        Value::String(value) | Value::Object(value) => {
            format!("'{}'", value.replace('\'', "''"))
        }
        Value::Utf16String(_) => format!("'{}'", value.as_string().replace('\'', "''")),
        Value::Bytes(values) => values
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(","),
        Value::Array(_) | Value::TypedArray { .. } | Value::Map(_) | Value::Stream(_) => {
            format!("'{}'", value.as_string().replace('\'', "''"))
        }
    }
}

fn apply_end_of_parameters(arguments: Vec<String>) -> Vec<String> {
    let Some(marker) = arguments.iter().position(|argument| argument == "--") else {
        return arguments;
    };
    arguments
        .into_iter()
        .enumerate()
        .filter_map(|(index, argument)| {
            if index == marker {
                None
            } else if index > marker
                && argument
                    .chars()
                    .next()
                    .is_some_and(|character| matches!(character, '-' | '–' | '—' | '―'))
            {
                Some(powershell_argument(&Value::String(argument)))
            } else {
                Some(argument)
            }
        })
        .collect()
}

fn output_value(output: &[Value]) -> Option<Value> {
    match output {
        [] => None,
        [value] => Some(value.clone()),
        values => Some(Value::Array(values.to_vec())),
    }
}

impl PowerShellEmulator {
    #[allow(clippy::too_many_lines)]
    pub(crate) fn execute_command(
        &mut self,
        parser: &ParsedSource,
        statement: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        let ranges = crate::syntax::split_powershell_word_ranges(parser, statement);
        let Some(command) = ranges.first().copied() else {
            return Ok(None);
        };
        self.execute_command_spans(parser, statement, command, &ranges[1..], host, depth)
    }

    pub(crate) fn execute_command_spans(
        &mut self,
        parser: &ParsedSource,
        statement: &str,
        command: crate::tokenizer::Span,
        arguments: &[crate::tokenizer::Span],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        let ranges = std::iter::once(command)
            .chain(arguments.iter().copied())
            .collect::<Vec<_>>();
        let words = ranges
            .iter()
            .copied()
            .map(|range| crate::syntax::clean_line_continuations(parser.text(range)))
            .collect::<Vec<_>>();
        let _bindings = words
            .iter()
            .zip(ranges)
            .map(|(word, range)| parser.bind_external(word, range))
            .collect::<Vec<_>>();
        self.execute_command_words(parser, statement, words, host, depth)
    }

    #[allow(clippy::too_many_lines)]
    fn execute_command_words(
        &mut self,
        parser: &ParsedSource,
        statement: &str,
        words: Vec<String>,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        let mut words = words.into_iter();
        let Some(raw_command) = words.next() else {
            return Ok(None);
        };
        let command = self
            .expand_command_name(parser, &raw_command, host, depth)?
            .to_ascii_lowercase();
        let arguments =
            apply_end_of_parameters(self.expand_splat_arguments(words.collect::<Vec<_>>()));
        let arguments = arguments.as_slice();
        host.emit(
            TraceEvent::new(
                depth,
                Engine::PowerShell,
                EventKind::Command,
                format!("emulated PowerShell command {command}"),
            )
            .with_data("statement", limited(statement, 1_024)),
        );

        if let pipeline::PipelineDispatch::Handled(value) =
            self.execute_pipeline_command(parser, &command, arguments, host, depth)?
        {
            return Ok(value);
        }

        if let content::ContentDispatch::Handled(value) =
            self.execute_content_command(parser, &command, arguments, host, depth)?
        {
            return Ok(value);
        }

        if let providers::ProviderDispatch::Handled(value) =
            self.execute_provider_command(parser, &command, arguments, host, depth)?
        {
            return Ok(value);
        }

        if let security_cmdlets::SecurityDispatch::Handled(value) =
            self.execute_security_command(&command, arguments, statement, host, depth)?
        {
            return Ok(value);
        }

        if let recon::ReconDispatch::Handled(value) =
            self.execute_recon_command(&command, arguments, host, depth)
        {
            return Ok(value);
        }

        if let bits::BitsDispatch::Handled(value) =
            self.execute_bits_command(parser, &command, arguments, host, depth)?
        {
            return Ok(value);
        }

        if let builtins::BuiltinDispatch::Handled(value) =
            self.execute_extended_command(parser, &command, arguments, statement, host, depth)?
        {
            return Ok(value);
        }

        match command.as_str() {
            "write-output" | "echo" => {
                let no_enumerate_index = find_switch(arguments, "-noenumerate");
                let no_enumerate = no_enumerate_index.is_some();
                let expressions = arguments
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| Some(*index) != no_enumerate_index)
                    .map(|(_, argument)| argument)
                    .collect::<Vec<_>>();
                let mut values = Vec::new();
                for expression in expressions {
                    let value = self.eval_command_argument(parser, expression, host, depth)?;
                    if !no_enumerate {
                        match value {
                            Value::Array(items) | Value::TypedArray { values: items, .. } => {
                                values.extend(items);
                                continue;
                            }
                            value => {
                                values.push(value);
                                continue;
                            }
                        }
                    }
                    values.push(value);
                }
                if values.is_empty() {
                    let input = self.variables.get("input").cloned().unwrap_or(Value::Null);
                    match input {
                        Value::Null if self.pipeline_input_active => {}
                        Value::Array(items) | Value::TypedArray { values: items, .. }
                            if !no_enumerate =>
                        {
                            values.extend(items);
                        }
                        value => values.push(value),
                    }
                }
                for value in &values {
                    self.push_stdout(value.as_string(), true);
                }
                host.emit(
                    TraceEvent::new(
                        depth,
                        Engine::PowerShell,
                        EventKind::Output,
                        "captured PowerShell output",
                    )
                    .with_data(
                        "value",
                        limited(
                            &values
                                .iter()
                                .map(Value::as_string)
                                .collect::<Vec<_>>()
                                .join("\n"),
                            1_024,
                        ),
                    ),
                );
                Ok(Some(output_value(&values).unwrap_or(Value::Null)))
            }
            "write-host" => {
                let no_newline_index = find_switch(arguments, "-nonewline");
                let no_newline = if let Some(index) = no_newline_index {
                    if let Some((_, value)) = arguments[index].split_once(':') {
                        self.eval_expression(parser, value, host, depth)?.truthy()
                    } else {
                        true
                    }
                } else {
                    false
                };
                let output = arguments
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| Some(*index) != no_newline_index)
                    .map(|(_, argument)| {
                        self.eval_command_argument(parser, argument, host, depth)
                            .map(|value| value.as_string())
                    })
                    .collect::<Result<Vec<_>, _>>()?
                    .join(" ");
                self.push_host_stdout(output.clone(), !no_newline);
                host.emit(
                    TraceEvent::new(
                        depth,
                        Engine::PowerShell,
                        EventKind::Output,
                        "captured PowerShell host output",
                    )
                    .with_data("value", limited(&output, 1_024)),
                );
                Ok(Some(Value::Null))
            }
            "invoke-expression" | "iex" => {
                let value = self.eval_joined_arguments(parser, arguments, host, depth)?;
                let script = value.as_string();
                host.add_artifact(
                    ArtifactKind::Script,
                    "invoke-expression.ps1",
                    "text/x-powershell",
                    script.as_bytes(),
                    depth,
                );
                host.check_analysis_limit()?;
                host.emit(
                    TraceEvent::new(
                        depth,
                        Engine::PowerShell,
                        EventKind::Command,
                        "recursively emulating Invoke-Expression",
                    )
                    .with_data("script", limited(&script, 1_024)),
                );
                self.execute_invoked_source(&script, host, depth + 1)
            }
            "invoke-webrequest" | "iwr" | "invoke-restmethod" | "irm" => {
                let uri_expression =
                    named_or_positional(arguments, &["-uri"], 0).unwrap_or_default();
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
                let session_variable =
                    named_or_positional(arguments, &["-sessionvariable"], usize::MAX).map(
                        |value| {
                            value
                                .trim_matches(['\'', '"'])
                                .trim_start_matches('$')
                                .to_ascii_lowercase()
                        },
                    );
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
                if let Some(user_agent) =
                    named_or_positional(arguments, &["-useragent"], usize::MAX)
                {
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
                let mut request_event = TraceEvent::new(
                    depth,
                    Engine::PowerShell,
                    EventKind::Command,
                    "modeled PowerShell HTTP request options",
                )
                .with_data("method", &method)
                .with_data(
                    "use_default_credentials",
                    find_switch(arguments, "-usedefaultcredentials")
                        .is_some()
                        .to_string(),
                )
                .with_data(
                    "maximum_redirection",
                    named_or_positional(arguments, &["-maximumredirection"], usize::MAX)
                        .unwrap_or("5"),
                )
                .with_data(
                    "timeout_seconds",
                    named_or_positional(arguments, &["-timeoutsec"], usize::MAX).unwrap_or("0"),
                );
                if let Some(body) = &body_value {
                    request_event =
                        request_event.with_data("body", limited(&body.as_string(), 2_048));
                }
                if !request_headers.is_empty() {
                    request_event = request_event.with_data(
                        "headers",
                        request_headers
                            .iter()
                            .map(|(name, value)| format!("{name}: {value}"))
                            .collect::<Vec<_>>()
                            .join("\n"),
                    );
                }
                host.emit(request_event);
                let response = host.network_request_detailed(NetworkRequest {
                    method,
                    url: uri,
                    headers: request_headers,
                    body: body_value.map_or_else(Vec::new, |value| value.as_bytes()),
                    origin: format!("PowerShell {command}"),
                    depth,
                });
                if response
                    .as_ref()
                    .is_none_or(|response| response.status >= 400)
                {
                    let name = if command == "invoke-restmethod" || command == "irm" {
                        "Invoke-RestMethod"
                    } else {
                        "Invoke-WebRequest"
                    };
                    let message = response.as_ref().map_or_else(
                        || format!("{name}: network response unavailable"),
                        |response| format!("{name}: HTTP status {}", response.status),
                    );
                    let action =
                        named_or_positional(arguments, &["-erroraction", "-ea"], usize::MAX)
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
                    return Ok(Some(Value::Null));
                }
                if let Some(session_name) = session_variable.or(web_session) {
                    let mut session = self.web_sessions.remove(&session_name).unwrap_or_default();
                    if let Some(response) = &response {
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
                Ok(Some(response.map_or_else(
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
                )))
            }
            "start-process" | "saps" => {
                let program_expression =
                    named_or_positional(arguments, &["-filepath"], 0).unwrap_or_default();
                let program = self
                    .eval_expression(parser, program_expression, host, depth)?
                    .as_string();
                let argument_list =
                    named_or_positional(arguments, &["-argumentlist"], 1).unwrap_or_default();
                let args_value = self.eval_expression(parser, argument_list, host, depth)?;
                let args = match args_value {
                    Value::Array(values) | Value::TypedArray { values, .. } => {
                        values.into_iter().map(|value| value.as_string()).collect()
                    }
                    Value::Null => Vec::new(),
                    value => split_windows_command_line(&value.as_string()),
                };
                Ok(Some(
                    match self.request_process(
                        &program,
                        args,
                        "PowerShell Start-Process",
                        host,
                        depth,
                    )? {
                        Some(result) => self.process_result_object(&result, host, depth),
                        None => Value::Object("BlockedProcess".into()),
                    },
                ))
            }
            "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe" | "cmd" | "cmd.exe" | "mshta"
            | "mshta.exe" | "wscript" | "wscript.exe" | "cscript" | "cscript.exe" | "rundll32"
            | "rundll32.exe" | "regsvr32" | "regsvr32.exe" | "regasm" | "regasm.exe"
            | "msbuild" | "msbuild.exe" | "wmic" | "wmic.exe" | "schtasks" | "schtasks.exe"
            | "cmdkey" | "cmdkey.exe" | "certutil" | "certutil.exe" | "bitsadmin"
            | "bitsadmin.exe" | "find" | "find.exe" | "findstr" | "findstr.exe" | "more"
            | "more.com" | "sort.exe" => {
                let mut args = Vec::new();
                let mut verbatim = false;
                for argument in arguments {
                    if argument == "--%" {
                        verbatim = true;
                        continue;
                    }
                    if verbatim {
                        args.push(argument.clone());
                    } else {
                        args.push(
                            self.eval_command_argument(parser, argument, host, depth)?
                                .as_string(),
                        );
                    }
                }
                match self.request_process_with_stdin(
                    &command,
                    args,
                    "PowerShell command",
                    host,
                    depth,
                )? {
                    Some(result) => Ok(Some(self.consume_process_output(&result, host, depth))),
                    None => Ok(Some(Value::Object("BlockedProcess".into()))),
                }
            }
            _ if self.functions.contains_key(&command) => {
                if let Some(function) = self.functions.get(&command).cloned() {
                    self.execute_function(parser, &function, arguments, host, depth + 1)
                } else {
                    Ok(None)
                }
            }
            _ => {
                for url in URL_RE.find_iter(statement) {
                    host.network_intent(NetworkIntent {
                        method: "GET".into(),
                        url: trim_url_punctuation(url.as_str()),
                        origin: format!("unmodeled PowerShell command {command}"),
                        depth,
                    });
                }
                host.unsupported(
                    Engine::PowerShell,
                    depth,
                    &format!("unsupported PowerShell command: {command}"),
                );
                Ok(None)
            }
        }
    }

    pub(crate) fn execute_function(
        &mut self,
        argument_parser: &ParsedSource,
        function: &FunctionDefinition,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        let values = arguments
            .iter()
            .map(|argument| self.eval_expression(argument_parser, argument, host, depth))
            .collect::<Result<Vec<_>, _>>()?;
        let outer_variables = self.variables.clone();
        let executed = self.execute_function_body(function, &values, host, depth);
        let globals = self
            .variables
            .iter()
            .filter(|(name, _)| name.starts_with("global:"))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect::<Vec<_>>();
        self.variables = outer_variables;
        self.variables.extend(globals);
        let (result, output) = executed?;
        let flow = self.flow.take();
        match flow {
            FlowControl::Return(value) => Ok(value.or_else(|| output_value(&output)).or(result)),
            FlowControl::Exit(value) => {
                self.flow = FlowControl::Exit(value.clone());
                Ok(value.or_else(|| output_value(&output)).or(result))
            }
            FlowControl::Break | FlowControl::Continue => {
                host.unsupported(
                    Engine::PowerShell,
                    depth,
                    "break or continue escaped a function body",
                );
                Ok(output_value(&output).or(result))
            }
            FlowControl::None => Ok(output_value(&output).or(result)),
        }
    }

    fn execute_function_body(
        &mut self,
        function: &FunctionDefinition,
        values: &[Value],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<(Option<Value>, Vec<Value>), PowerShellError> {
        self.variables
            .insert("args".into(), Value::Array(values.to_vec()));
        for (index, parameter) in function.parameters.iter().enumerate() {
            let value = if let Some(value) = values.get(index).cloned() {
                value
            } else if let Some(default) = &parameter.default {
                self.eval_expression(
                    &function.parser,
                    function.parser.text(*default),
                    host,
                    depth,
                )?
            } else {
                Value::Null
            };
            self.variables.insert(parameter.name.clone(), value);
        }
        self.execute_script_collect(
            &function.parser,
            function.parser.text(function.body),
            host,
            depth,
        )
    }

    pub(crate) fn eval_joined_arguments(
        &mut self,
        parser: &ParsedSource,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Value, PowerShellError> {
        if arguments.is_empty() {
            return Ok(self.variables.get("input").cloned().unwrap_or(Value::Null));
        }
        if let [argument] = arguments {
            return self.eval_expression(parser, argument, host, depth);
        }
        let expression = arguments.join(" ");
        let expression_parser = ParsedSource::parse(&expression)
            .map_err(|diagnostic| PowerShellError::Parser(diagnostic.to_string()))?;
        self.eval_expression(&expression_parser, expression_parser.source(), host, depth)
    }

    fn eval_command_argument(
        &mut self,
        parser: &ParsedSource,
        argument: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Value, PowerShellError> {
        let argument = argument.trim();
        let expression_like = argument.starts_with(['\'', '"'])
            || is_quoted(parser, argument)
            || is_variable(parser, argument)
            || parse_number(argument).is_some()
            || argument.starts_with('(')
            || argument.starts_with('[')
            || argument.starts_with("@(")
            || argument.starts_with("@{")
            || argument.starts_with("$(")
            || (argument.starts_with('$') && argument.contains('.'));
        if expression_like {
            self.eval_expression(parser, argument, host, depth)
        } else {
            Ok(Value::String(
                self.interpolate(parser, argument, host, depth)?,
            ))
        }
    }

    pub(crate) fn expand_command_name(
        &mut self,
        parser: &ParsedSource,
        raw: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<String, PowerShellError> {
        if raw.starts_with('$') || is_quoted(parser, raw) || raw.starts_with('(') {
            let command = self.eval_expression(parser, raw, host, depth)?.as_string();
            Ok(self.resolve_command_name(&command))
        } else {
            let command = raw
                .trim_matches(|character| character == '\'' || character == '"')
                .to_ascii_lowercase();
            Ok(self.resolve_command_name(&command))
        }
    }

    pub(crate) fn resolve_command_name(&self, command: &str) -> String {
        let command = command
            .strip_prefix("CommandInfo:")
            .unwrap_or(command)
            .rsplit_once('\\')
            .map_or(command, |(_, command)| command)
            .to_ascii_lowercase();
        if let Some(resolved) = self.aliases.get(&command) {
            return resolved.clone();
        }
        if command.contains(['*', '?']) {
            let candidates = [
                "invoke-expression",
                "invoke-webrequest",
                "invoke-restmethod",
                "write-output",
                "write-host",
                "start-process",
                "set-content",
                "get-content",
                "foreach-object",
                "where-object",
            ];
            if let Some(candidate) = candidates
                .iter()
                .find(|candidate| wildcard_match(candidate, &command, false))
            {
                return (*candidate).into();
            }
        }
        command
    }

    fn expand_splat_arguments(&self, arguments: Vec<String>) -> Vec<String> {
        let mut expanded = Vec::new();
        for argument in arguments {
            let Some(name) = splat_variable_name(&argument) else {
                expanded.push(argument);
                continue;
            };
            match self.variables.get(&name) {
                Some(Value::Array(values) | Value::TypedArray { values, .. }) => {
                    expanded.extend(values.iter().map(powershell_argument));
                }
                Some(Value::Map(values)) => {
                    for (name, value) in values {
                        match value {
                            Value::Bool(false) => {}
                            Value::Bool(true) | Value::Null => {
                                expanded.push(format!("-{name}"));
                            }
                            value => {
                                expanded.push(format!("-{name}"));
                                expanded.push(powershell_argument(value));
                            }
                        }
                    }
                }
                Some(value) => expanded.push(powershell_argument(value)),
                None => expanded.push(argument),
            }
        }
        expanded
    }
}
