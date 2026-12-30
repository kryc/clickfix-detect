use super::{
    bytes_to_value, decode_candidate, extract_delimited, quote_argument, sha256_hex,
    split_windows_command_line, unescape_powershell, ArtifactKind, Engine, EventKind, Host,
    PowerShellEmulator, PowerShellError, ProcessIntent, ProcessResult, StringKind, TokenKind,
    TraceEvent, Value, VARIABLE_RE,
};
use crate::parser::ParsedSource;
use crate::tokenizer::{is_double_quote, is_single_quote};
use emulator_core::memory::MemoryReservation;
use emulator_core::HostError;
use std::collections::HashSet;

pub(crate) fn read_optional_file(
    host: &mut dyn Host,
    path: &str,
    depth: usize,
) -> Result<Option<Vec<u8>>, PowerShellError> {
    match host.try_read_file(path, Engine::PowerShell, depth) {
        Ok(bytes) => Ok(bytes),
        Err(HostError::AccessDenied | HostError::IsDirectory | HostError::NotDirectory) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn append_native_pipeline_input(
    value: &Value,
    bytes: &mut Vec<u8>,
    reservation: &mut Option<MemoryReservation>,
) -> Result<(), ()> {
    match value {
        Value::Null => {}
        Value::Array(values) | Value::TypedArray { values, .. } => {
            for value in values {
                append_native_pipeline_input(value, bytes, reservation)?;
            }
        }
        value => {
            let text = value.as_string();
            let len = text.len().checked_add(1).ok_or(())?;
            if let Some(reservation) = reservation {
                reservation.grow(len).map_err(|_| ())?;
            }
            bytes.try_reserve(len).map_err(|_| ())?;
            bytes.extend_from_slice(text.as_bytes());
            bytes.push(b'\n');
        }
    }
    Ok(())
}

impl PowerShellEmulator {
    pub(crate) fn decode_layers(
        value: Value,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Value, PowerShellError> {
        let original = value.clone();
        let mut candidate = value;
        let max_passes = host.limits().max_decode_passes;
        let mut seen = HashSet::new();
        for pass in 0..max_passes {
            let text = candidate.as_string();
            if !seen.insert(text.clone()) {
                break;
            }
            let Some((label, bytes, _reservation)) = decode_candidate(
                &text,
                host.limits().max_artifact_bytes,
                host.memory_budget(),
            )
            .map_err(|error| Self::decompression_error(&error, host, depth))?
            else {
                break;
            };
            Self::record_decode(label, &bytes, host, depth)?;
            host.emit(
                TraceEvent::new(
                    depth,
                    Engine::PowerShell,
                    EventKind::Decode,
                    format!("decoded {label} layer {}", pass + 1),
                )
                .with_data("input_bytes", text.len().to_string())
                .with_data("output_bytes", bytes.len().to_string()),
            );
            candidate = bytes_to_value(&bytes);
        }
        Ok(original)
    }

    pub(crate) fn decompression_error(
        error: &crate::transforms::DecompressionError,
        host: &mut dyn Host,
        depth: usize,
    ) -> PowerShellError {
        if !matches!(error, crate::transforms::DecompressionError::Io(_)) {
            host.record_resource_limit(Engine::PowerShell, depth, &error.to_string());
        }
        PowerShellError::Evaluation(error.to_string())
    }

    pub(crate) fn record_decode(
        label: &str,
        bytes: &[u8],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<(), PowerShellError> {
        host.emit(
            TraceEvent::new(
                depth,
                Engine::PowerShell,
                EventKind::Decode,
                format!("decoded {label} content"),
            )
            .with_data("output_bytes", bytes.len().to_string())
            .with_data("output_sha256", sha256_hex(bytes))
            .with_data("transform", label),
        );
        let media_type = if std::str::from_utf8(bytes).is_ok() {
            "text/plain"
        } else {
            "application/octet-stream"
        };
        let kind = if media_type == "text/plain" {
            ArtifactKind::DecodedText
        } else {
            ArtifactKind::Binary
        };
        host.add_artifact(kind, &format!("decoded-{label}"), media_type, bytes, depth);
        host.check_analysis_limit()?;
        Ok(())
    }

    pub(crate) fn parse_string(
        &mut self,
        parser: &ParsedSource,
        expression: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<String, PowerShellError> {
        let Some(opening_quote) = expression.chars().next() else {
            return Ok(String::new());
        };
        let Some(closing_quote) = expression.chars().next_back() else {
            return Ok(expression.into());
        };
        let same_family = is_single_quote(opening_quote) && is_single_quote(closing_quote)
            || is_double_quote(opening_quote) && is_double_quote(closing_quote);
        if !same_family {
            return Ok(expression.into());
        }
        let inner = &expression
            [opening_quote.len_utf8()..expression.len().saturating_sub(closing_quote.len_utf8())];
        if is_single_quote(opening_quote) {
            Ok(collapse_doubled_quotes(inner, is_single_quote))
        } else {
            let collapsed = collapse_doubled_quotes(inner, is_double_quote);
            if collapsed == inner {
                self.interpolate(parser, inner, host, depth)
            } else {
                let generated = ParsedSource::parse(&collapsed)
                    .map_err(|diagnostic| PowerShellError::Parser(diagnostic.to_string()))?;
                self.interpolate(&generated, generated.source(), host, depth)
            }
        }
    }

    pub(crate) fn parse_here_string(
        &mut self,
        parser: &ParsedSource,
        expression: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<String>, PowerShellError> {
        let tokens = parser
            .window(expression)
            .into_iter()
            .flat_map(|window| window.tokens().iter().copied())
            .filter(|token| !token.kind.is_trivia() && token.kind != TokenKind::NewLine)
            .collect::<Vec<_>>();
        let Some(token) = tokens.first().copied() else {
            return Ok(None);
        };
        let kind = match token.kind {
            TokenKind::HereString(kind) if tokens.len() == 1 => kind,
            _ => return Ok(None),
        };
        let lexeme = token.text(parser.source());
        let Some(opening_newline) = lexeme.find('\n') else {
            return Ok(None);
        };
        let Some(closing_quote) = lexeme[..lexeme.len().saturating_sub(1)].chars().next_back()
        else {
            return Ok(None);
        };
        let Some(body_end) = lexeme
            .len()
            .checked_sub('@'.len_utf8() + closing_quote.len_utf8())
        else {
            return Ok(None);
        };
        let Some(mut body) = lexeme.get(opening_newline + 1..body_end) else {
            return Ok(None);
        };
        body = body
            .strip_suffix("\r\n")
            .or_else(|| body.strip_suffix('\n'))
            .unwrap_or(body);
        Ok(Some(match kind {
            StringKind::Literal => body.into(),
            StringKind::Expandable => self.interpolate(parser, body, host, depth)?,
        }))
    }

    pub(crate) fn interpolate(
        &mut self,
        parser: &ParsedSource,
        input: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<String, PowerShellError> {
        let mut expanded = String::with_capacity(input.len());
        let mut cursor = 0;
        while let Some(relative_start) = input[cursor..].find("$(") {
            let start = cursor + relative_start;
            expanded.push_str(&unescape_powershell(&input[cursor..start]));
            let delimited = &input[start + 1..];
            let Some((inner, remainder)) = extract_delimited(parser, delimited, '(', ')') else {
                expanded.push_str(&input[start..]);
                cursor = input.len();
                break;
            };
            let value = if [
                "if", "foreach", "for", "while", "switch", "do", "try", "return", "throw",
            ]
            .iter()
            .any(|keyword| crate::syntax::starts_word(inner, keyword))
            {
                let (result, mut output) =
                    self.execute_script_collect(parser, inner, host, depth + 1)?;
                if output.is_empty() {
                    result.unwrap_or(Value::Null)
                } else if output.len() == 1 {
                    output.pop().unwrap_or(Value::Null)
                } else {
                    Value::Array(output)
                }
            } else if self.looks_like_command_expression(parser, inner) {
                self.execute_statement(parser, inner, host, depth + 1)?
                    .unwrap_or(Value::Null)
            } else {
                self.eval_expression(parser, inner, host, depth + 1)?
            };
            expanded.push_str(&value.as_string());
            let consumed = delimited.len().saturating_sub(remainder.len());
            cursor = start + 1 + consumed;
        }
        expanded.push_str(&unescape_powershell(&input[cursor..]));
        Ok(VARIABLE_RE
            .replace_all(&expanded, |captures: &regex::Captures<'_>| {
                let name = captures
                    .get(1)
                    .or_else(|| captures.get(2))
                    .map_or("", |capture| capture.as_str());
                if let Some(environment_name) = name
                    .strip_prefix("env:")
                    .or_else(|| name.strip_prefix("ENV:"))
                {
                    host.environment(environment_name).unwrap_or("").to_owned()
                } else {
                    self.variables
                        .get(&name.to_lowercase())
                        .map_or_else(String::new, Value::as_string)
                }
            })
            .into_owned())
    }

    pub(crate) fn request_command_line(
        &self,
        command_line: &str,
        origin: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<ProcessResult>, PowerShellError> {
        let words = split_windows_command_line(command_line);
        let Some(program) = words.first() else {
            return Ok(Some(ProcessResult::default()));
        };
        self.request_process(program, words[1..].to_vec(), origin, host, depth)
    }

    pub(crate) fn spawn(
        &self,
        program: &str,
        args: Vec<String>,
        origin: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<(), PowerShellError> {
        let command_line = std::iter::once(program.to_owned())
            .chain(args.iter().map(|argument| quote_argument(argument)))
            .collect::<Vec<_>>()
            .join(" ");
        host.process_intent(ProcessIntent {
            program: program.into(),
            args,
            command_line,
            origin: origin.into(),
            depth: depth + 1,
            stdin: Vec::new(),
            current_directory: self.current_location.clone(),
            causes: Vec::new(),
        })?;
        Ok(())
    }

    pub(crate) fn request_process(
        &self,
        program: &str,
        args: Vec<String>,
        origin: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<ProcessResult>, PowerShellError> {
        let intent = self.process_request_intent(program, args, origin, depth, Vec::new());
        Ok(host.process_request(intent)?)
    }

    pub(crate) fn request_process_with_stdin(
        &mut self,
        program: &str,
        args: Vec<String>,
        origin: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<ProcessResult>, PowerShellError> {
        if self.pipeline_input_active {
            let mut input = Vec::new();
            let reservation = host
                .memory_budget()
                .map(|budget| budget.reserve(0))
                .transpose();
            let Ok(mut reservation) = reservation else {
                host.record_resource_limit(
                    Engine::PowerShell,
                    depth,
                    "pipeline input memory limit reached",
                );
                return Err(HostError::MemoryLimit.into());
            };
            if self.variables.get("input").is_some_and(|value| {
                append_native_pipeline_input(value, &mut input, &mut reservation).is_err()
            }) {
                host.record_resource_limit(
                    Engine::PowerShell,
                    depth,
                    "pipeline input memory limit reached",
                );
                return Err(HostError::MemoryLimit.into());
            }
            let intent = self.process_request_intent(program, args, origin, depth, input);
            return Ok(host.process_request(intent)?);
        }

        let remaining = self.stdin.len() - self.stdin_position;
        let reservation = host
            .memory_budget()
            .map(|budget| budget.reserve(remaining))
            .transpose();
        let Ok(_reservation) = reservation else {
            host.record_resource_limit(
                Engine::PowerShell,
                depth,
                "inherited stdin memory limit reached",
            );
            return Err(HostError::MemoryLimit.into());
        };
        let mut stdin = Vec::new();
        if stdin.try_reserve_exact(remaining).is_err() {
            host.record_resource_limit(
                Engine::PowerShell,
                depth,
                "inherited stdin memory limit reached",
            );
            return Err(HostError::MemoryLimit.into());
        }
        stdin.extend_from_slice(&self.stdin[self.stdin_position..]);
        let intent = self.process_request_intent(program, args, origin, depth, stdin);
        let result = host.process_request(intent)?;
        match result.as_ref().and_then(|result| result.stdin_consumed) {
            Some(consumed) => self.stdin_position += consumed.min(remaining),
            None if remaining > 0 => {
                self.stdin_position = self.stdin.len();
                self.stdin_consumption_unknown = true;
            }
            None => {}
        }
        Ok(result)
    }

    fn process_request_intent(
        &self,
        program: &str,
        args: Vec<String>,
        origin: &str,
        depth: usize,
        stdin: Vec<u8>,
    ) -> ProcessIntent {
        let command_line = std::iter::once(program.to_owned())
            .chain(args.iter().map(|argument| quote_argument(argument)))
            .collect::<Vec<_>>()
            .join(" ");
        ProcessIntent {
            program: program.into(),
            args,
            command_line,
            origin: origin.into(),
            depth: depth + 1,
            stdin,
            current_directory: self.current_location.clone(),
            causes: Vec::new(),
        }
    }

    pub(crate) fn consume_process_output(
        &mut self,
        result: &ProcessResult,
        host: &mut dyn Host,
        depth: usize,
    ) -> Value {
        self.record_process_status(result, host, depth);
        match result.stdout_lines().as_slice() {
            [] => Value::Null,
            [line] => Value::String(line.clone()),
            lines => Value::Array(lines.iter().cloned().map(Value::String).collect()),
        }
    }

    pub(crate) fn process_result_object(
        &mut self,
        result: &ProcessResult,
        host: &mut dyn Host,
        depth: usize,
    ) -> Value {
        self.record_process_status(result, host, depth);
        let stdout = result.stdout_lines().join("\n");
        let stderr = result.stderr_lines().join("\n");
        Value::Map(
            [
                ("__type".into(), Value::String("ModeledProcess".into())),
                (
                    "ExitCode".into(),
                    Value::Number(i64::from(result.exit_code)),
                ),
                ("HasExited".into(), Value::Bool(true)),
                ("StandardOutput".into(), Value::String(stdout.clone())),
                ("StandardError".into(), Value::String(stderr.clone())),
                ("StdOut".into(), Value::String(stdout)),
                ("StdErr".into(), Value::String(stderr)),
            ]
            .into_iter()
            .collect(),
        )
    }

    pub(crate) fn record_process_status(
        &mut self,
        result: &ProcessResult,
        host: &mut dyn Host,
        depth: usize,
    ) {
        self.variables.insert(
            "lastexitcode".into(),
            Value::Number(i64::from(result.exit_code)),
        );
        self.variables
            .insert("?".into(), Value::Bool(result.exit_code == 0));
        let stderr = result.stderr_lines();
        self.error_output.extend(
            result
                .stderr
                .split_inclusive(|byte| *byte == b'\n')
                .map(crate::StderrEntry::native),
        );
        for line in &stderr {
            host.emit(
                TraceEvent::new(depth, Engine::PowerShell, EventKind::Output, line.clone())
                    .with_data("stream", "stderr")
                    .with_data("exit_code", result.exit_code.to_string()),
            );
        }
    }
}

fn collapse_doubled_quotes(input: &str, is_quote: fn(char) -> bool) -> String {
    let mut output = String::with_capacity(input.len());
    let mut characters = input.chars().peekable();
    while let Some(character) = characters.next() {
        if is_quote(character) && characters.peek().copied().is_some_and(is_quote) {
            characters.next();
        }
        output.push(character);
    }
    output
}
