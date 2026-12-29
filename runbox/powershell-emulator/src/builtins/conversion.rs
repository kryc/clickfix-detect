use super::{json_to_value, value_to_json, BuiltinDispatch};
use crate::parser::ParsedSource;
use crate::{Host, PowerShellEmulator, PowerShellError, Value};

impl PowerShellEmulator {
    pub(super) fn execute_conversion_builtins(
        &mut self,
        parser: &ParsedSource,
        command: &str,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<BuiltinDispatch, PowerShellError> {
        let value = match command {
            "convertfrom-json" => {
                let input = if arguments.is_empty() {
                    self.variables
                        .get("input")
                        .map_or_else(String::new, Value::as_string)
                } else {
                    self.eval_joined_arguments(parser, arguments, host, depth)?
                        .as_string()
                };
                Some(
                    serde_json::from_str::<serde_json::Value>(&input)
                        .map(json_to_value)
                        .map_err(|error| PowerShellError::Evaluation(error.to_string()))?,
                )
            }
            "convertto-json" => {
                let input = if arguments.is_empty() {
                    self.variables.get("input").cloned().unwrap_or(Value::Null)
                } else {
                    self.eval_joined_arguments(parser, arguments, host, depth)?
                };
                Some(Value::String(
                    serde_json::to_string(&value_to_json(&input))
                        .map_err(|error| PowerShellError::Evaluation(error.to_string()))?,
                ))
            }
            "convertto-securestring" => {
                let value = self
                    .eval_joined_arguments(parser, arguments, host, depth)?
                    .as_string();
                Some(Value::Map(
                    [
                        ("__type".into(), Value::String("SecureString".into())),
                        ("data".into(), Value::String(value)),
                    ]
                    .into_iter()
                    .collect(),
                ))
            }
            "convertfrom-securestring" => {
                let value = self.eval_joined_arguments(parser, arguments, host, depth)?;
                Some(match value {
                    Value::Map(values) => values.get("data").cloned().unwrap_or(Value::Null),
                    value => value,
                })
            }
            _ => return Ok(BuiltinDispatch::NotHandled),
        };
        Ok(BuiltinDispatch::Handled(value))
    }
}
