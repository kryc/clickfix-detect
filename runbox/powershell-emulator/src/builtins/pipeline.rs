use super::{numeric_argument, BuiltinDispatch};
use crate::parser::ParsedSource;
use crate::syntax::{extract_delimited, named_or_positional};
use crate::{PowerShellEmulator, PowerShellError, Value};
use emulator_core::{Engine, EventKind, Host, TraceEvent};

impl PowerShellEmulator {
    pub(super) fn execute_pipeline_builtins(
        &mut self,
        parser: &ParsedSource,
        command: &str,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<BuiltinDispatch, PowerShellError> {
        let value = match command {
            "foreach-object" => {
                let body = script_block(parser, arguments).ok_or_else(|| {
                    PowerShellError::Evaluation("ForEach-Object requires a script block".into())
                })?;
                let values = pipeline_values(self.variables.get("input").cloned());
                let mut output = Vec::new();
                for (index, value) in values.into_iter().enumerate() {
                    if index >= host.limits().max_loop_iterations {
                        host.emit(TraceEvent::new(
                            depth,
                            Engine::PowerShell,
                            EventKind::LimitReached,
                            "ForEach-Object iteration limit reached",
                        ));
                        break;
                    }
                    self.variables.insert("_".into(), value.clone());
                    self.variables.insert("psitem".into(), value);
                    let (_, values) = self.execute_script_collect(parser, body, host, depth + 1)?;
                    output.extend(values);
                }
                Some(Value::Array(output))
            }
            "where-object" => {
                let body = script_block(parser, arguments).ok_or_else(|| {
                    PowerShellError::Evaluation("Where-Object requires a script block".into())
                })?;
                let values = pipeline_values(self.variables.get("input").cloned());
                let mut output = Vec::new();
                for value in values {
                    self.variables.insert("_".into(), value.clone());
                    self.variables.insert("psitem".into(), value.clone());
                    let (result, _) = self.execute_script_collect(parser, body, host, depth + 1)?;
                    if result.is_some_and(|result| result.truthy()) {
                        output.push(value);
                    }
                }
                Some(Value::Array(output))
            }
            "select-object" => {
                let values = pipeline_values(self.variables.get("input").cloned());
                if let Some(property) =
                    named_or_positional(arguments, &["-expandproperty"], usize::MAX)
                {
                    let property = property.trim_matches(['\'', '"']);
                    let expanded = values
                        .into_iter()
                        .map(|value| Self::read_member(value, property))
                        .collect::<Vec<_>>();
                    if expanded.len() == 1 {
                        expanded.into_iter().next()
                    } else {
                        Some(Value::Array(expanded))
                    }
                } else {
                    let skip = numeric_argument(arguments, &["-skip"]).unwrap_or_default();
                    let first = numeric_argument(arguments, &["-first"]);
                    let last = numeric_argument(arguments, &["-last"]);
                    let mut selected = values.into_iter().skip(skip).collect::<Vec<_>>();
                    if let Some(first) = first {
                        selected.truncate(first);
                    }
                    if let Some(last) = last {
                        let start = selected.len().saturating_sub(last);
                        selected = selected.split_off(start);
                    }
                    Some(Value::Array(selected))
                }
            }
            "measure-object" => {
                let values = pipeline_values(self.variables.get("input").cloned());
                Some(Value::Map(
                    [(
                        "Count".into(),
                        Value::Number(i64::try_from(values.len()).unwrap_or(i64::MAX)),
                    )]
                    .into_iter()
                    .collect(),
                ))
            }
            "out-string" => Some(Value::String(
                self.variables
                    .get("input")
                    .map_or_else(String::new, Value::as_string),
            )),
            _ => return Ok(BuiltinDispatch::NotHandled),
        };
        Ok(BuiltinDispatch::Handled(value))
    }
}

fn pipeline_values(value: Option<Value>) -> Vec<Value> {
    match value.unwrap_or(Value::Null) {
        Value::Array(values) | Value::TypedArray { values, .. } => values,
        Value::Null => Vec::new(),
        value => vec![value],
    }
}

fn script_block<'a>(parser: &'a ParsedSource, arguments: &[String]) -> Option<&'a str> {
    let expression = arguments.first()?;
    extract_delimited(parser, expression.trim(), '{', '}').map(|(body, _)| body)
}
