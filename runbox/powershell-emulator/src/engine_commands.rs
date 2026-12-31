use super::{
    bits, builtins, content, find_switch, is_quoted, is_variable, limited, named_or_positional,
    parse_number, pipeline, providers, recon, security_cmdlets, split_windows_command_line,
    trim_url_punctuation, wildcard_match, ArtifactKind, Engine, EventKind, FlowControl,
    FunctionDefinition, Host, NetworkIntent, PowerShellEmulator, PowerShellError, TraceEvent,
    Value, URL_RE,
};
use crate::parser::ParsedSource;

mod dispatch;
mod functions;
mod web_request;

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
