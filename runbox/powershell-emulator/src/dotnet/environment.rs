use super::{expand_environment_variables, Host, PowerShellEmulator, Value};

impl PowerShellEmulator {
    pub(super) fn eval_static_environment_call(
        type_name: &str,
        method: &str,
        args: &[Value],
        host: &mut dyn Host,
    ) -> Option<Value> {
        let value = match (type_name, method) {
            ("environment", "getenvironmentvariable") => {
                let name = args.first().map_or_else(String::new, Value::as_string);
                host.environment(&name)
                    .map_or(Value::Null, |value| Value::String(value.into()))
            }
            ("environment", "getenvironmentvariables") => Value::Map(
                host.environment_entries()
                    .into_iter()
                    .map(|(name, value)| (name, Value::String(value)))
                    .collect(),
            ),
            ("environment", "setenvironmentvariable") => {
                let name = args.first().map_or_else(String::new, Value::as_string);
                let value = args.get(1).cloned().unwrap_or(Value::Null);
                if matches!(value, Value::Null) {
                    host.remove_environment(&name);
                } else {
                    host.set_environment(&name, &value.as_string());
                }
                Value::Null
            }
            ("environment", "expandenvironmentvariables") => {
                Value::String(expand_environment_variables(
                    &args.first().map_or_else(String::new, Value::as_string),
                    host,
                ))
            }
            ("environment", "getfolderpath") => {
                let folder = args.first().map_or_else(String::new, Value::as_string);
                let path = match folder.to_ascii_lowercase().as_str() {
                    "applicationdata" => host.environment("APPDATA").unwrap_or_default().into(),
                    "localapplicationdata" => {
                        host.environment("LOCALAPPDATA").unwrap_or_default().into()
                    }
                    "commonapplicationdata" => {
                        host.environment("PROGRAMDATA").unwrap_or_default().into()
                    }
                    "programfiles" => host.environment("ProgramFiles").unwrap_or_default().into(),
                    "programfilesx86" => host
                        .environment("ProgramFiles(x86)")
                        .unwrap_or_default()
                        .into(),
                    "commonprogramfiles" => host
                        .environment("CommonProgramFiles")
                        .unwrap_or_default()
                        .into(),
                    "startup" => format!(
                        r"{}\Microsoft\Windows\Start Menu\Programs\Startup",
                        host.environment("APPDATA").unwrap_or_default()
                    ),
                    _ => host.environment("USERPROFILE").unwrap_or_default().into(),
                };
                Value::String(path)
            }
            _ => return None,
        };
        Some(value)
    }
}
