use super::BuiltinDispatch;
use crate::parser::ParsedSource;
use crate::{PowerShellEmulator, PowerShellError, Value};
use emulator_core::{Engine, EventKind, Host, TraceEvent};

impl PowerShellEmulator {
    pub(super) fn execute_output_builtins(
        &mut self,
        parser: &ParsedSource,
        command: &str,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<BuiltinDispatch, PowerShellError> {
        let value = match command {
            "write-error" => {
                let message = self
                    .eval_joined_arguments(parser, arguments, host, depth)?
                    .as_string();
                self.error_output
                    .push(crate::StderrEntry::line(message.clone()));
                self.variables
                    .entry("error".into())
                    .or_insert_with(|| Value::Array(Vec::new()));
                if let Some(Value::Array(errors)) = self.variables.get_mut("error") {
                    errors.insert(0, Value::String(message.clone()));
                }
                host.emit(
                    TraceEvent::new(
                        depth,
                        Engine::PowerShell,
                        EventKind::Output,
                        "captured PowerShell error output",
                    )
                    .with_data("value", message),
                );
                Some(Value::Null)
            }
            "write-warning" | "write-verbose" | "write-information" | "write-debug" => {
                let message = self
                    .eval_joined_arguments(parser, arguments, host, depth)?
                    .as_string();
                host.emit(
                    TraceEvent::new(
                        depth,
                        Engine::PowerShell,
                        EventKind::Output,
                        format!("captured {command} output"),
                    )
                    .with_data("value", message.clone()),
                );
                Some(Value::String(message))
            }
            "write-progress" => {
                host.emit(
                    TraceEvent::new(
                        depth,
                        Engine::PowerShell,
                        EventKind::Output,
                        "captured PowerShell progress output",
                    )
                    .with_data("arguments", arguments.join(" ")),
                );
                Some(Value::Null)
            }
            _ => return Ok(BuiltinDispatch::NotHandled),
        };
        Ok(BuiltinDispatch::Handled(value))
    }
}
