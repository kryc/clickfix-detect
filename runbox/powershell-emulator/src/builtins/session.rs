use crate::parser::ParsedSource;
use crate::syntax::{find_switch, named_or_positional};
use crate::{PowerShellEmulator, PowerShellError, Value};
use emulator_core::{Engine, EventKind, Host, TraceEvent};

use super::{numeric_argument, BuiltinDispatch};

impl PowerShellEmulator {
    pub(super) fn execute_session_builtins(
        &mut self,
        parser: &ParsedSource,
        command: &str,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<BuiltinDispatch, PowerShellError> {
        let value = match command {
            "start-sleep" | "sleep" => {
                let duration = named_or_positional(arguments, &["-seconds", "-milliseconds"], 0)
                    .unwrap_or_default();
                host.emit(
                    TraceEvent::new(
                        depth,
                        Engine::PowerShell,
                        EventKind::Command,
                        "fast-forwarded PowerShell sleep",
                    )
                    .with_data("requested_duration", duration),
                );
                Some(Value::Null)
            }
            "get-random" => self.execute_get_random(arguments, host, depth)?,
            "get-date" => Some(Value::String(host.virtual_time().iso8601)),
            "get-command" => {
                let requested = arguments
                    .first()
                    .map(|argument| argument.trim_matches(['\'', '"']).to_ascii_lowercase())
                    .unwrap_or_default();
                let resolved = self.aliases.get(&requested).cloned().unwrap_or(requested);
                Some(Value::Object(format!("CommandInfo:{resolved}")))
            }
            "get-alias" => {
                let alias = arguments
                    .first()
                    .map(|argument| argument.trim_matches(['\'', '"']).to_ascii_lowercase())
                    .unwrap_or_default();
                Some(
                    self.aliases
                        .get(&alias)
                        .cloned()
                        .map_or(Value::Null, Value::String),
                )
            }
            "set-alias" | "new-alias" => {
                let alias = named_or_positional(arguments, &["-name"], 0)
                    .unwrap_or_default()
                    .trim_matches(['\'', '"'])
                    .to_ascii_lowercase();
                let target = named_or_positional(arguments, &["-value"], 1)
                    .unwrap_or_default()
                    .trim_matches(['\'', '"'])
                    .to_ascii_lowercase();
                self.aliases.insert(alias, target.clone());
                Some(Value::String(target))
            }
            "get-variable" => {
                let name = named_or_positional(arguments, &["-name"], 0)
                    .unwrap_or_default()
                    .trim_matches(['\'', '"'])
                    .trim_start_matches('$')
                    .to_ascii_lowercase();
                let value = self.variables.get(&name).cloned().unwrap_or(Value::Null);
                if find_switch(arguments, "-valueonly").is_some() {
                    Some(value)
                } else {
                    Some(Value::Map(
                        [
                            ("Name".into(), Value::String(name)),
                            ("Value".into(), value),
                        ]
                        .into_iter()
                        .collect(),
                    ))
                }
            }
            "set-variable" | "new-variable" => {
                let name = named_or_positional(arguments, &["-name"], 0)
                    .unwrap_or_default()
                    .trim_matches(['\'', '"'])
                    .trim_start_matches('$')
                    .to_ascii_lowercase();
                let value_expression =
                    named_or_positional(arguments, &["-value"], 1).unwrap_or_default();
                let value = self.eval_expression(parser, value_expression, host, depth)?;
                self.variables.insert(name, value.clone());
                Some(value)
            }
            _ => return Ok(BuiltinDispatch::NotHandled),
        };
        Ok(BuiltinDispatch::Handled(value))
    }

    fn execute_get_random(
        &mut self,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        let minimum = numeric_argument(arguments, &["-minimum"]).unwrap_or_default();
        let maximum = numeric_argument(arguments, &["-maximum"]).unwrap_or(2_147_483_647);
        let count = numeric_argument(arguments, &["-count"]).unwrap_or(1);
        let accepted = count.min(host.limits().max_loop_iterations);
        if accepted < count {
            host.record_resource_limit(
                Engine::PowerShell,
                depth,
                "Get-Random count exceeds the iteration limit",
            );
        }
        let mut values = Vec::new();
        if values.try_reserve_exact(accepted).is_err() {
            host.record_resource_limit(
                Engine::PowerShell,
                depth,
                "Get-Random could not allocate its result",
            );
            return Err(PowerShellError::Evaluation(
                "Get-Random could not allocate its result".into(),
            ));
        }
        for _ in 0..accepted {
            let (random, from_host) = self.next_random(host)?;
            let width = maximum.saturating_sub(minimum).max(1);
            let offset = if from_host {
                usize::try_from(random % u64::try_from(width).unwrap_or(u64::MAX))
                    .unwrap_or_default()
            } else {
                usize::try_from(random).unwrap_or_default() % width
            };
            let value = minimum + offset;
            values.push(Value::Number(i64::try_from(value).unwrap_or(i64::MAX)));
        }
        Ok(if count == 1 {
            values.into_iter().next()
        } else {
            Some(Value::Array(values))
        })
    }
}
