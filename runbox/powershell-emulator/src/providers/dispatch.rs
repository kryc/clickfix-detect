use super::{
    find_switch, named_or_positional, Engine, EventKind, Host, PowerShellEmulator, ProcessIntent,
    Provider, ProviderDispatch, TraceEvent, Value,
};
use crate::parser::ParsedSource;
use crate::PowerShellError;
use emulator_core::HostError;

impl PowerShellEmulator {
    #[allow(clippy::too_many_lines)]
    pub(crate) fn execute_provider_command(
        &mut self,
        parser: &ParsedSource,
        command: &str,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<ProviderDispatch, PowerShellError> {
        let value = match command {
            "get-item" | "gi" => {
                let path = self.provider_argument(
                    parser,
                    arguments,
                    &["-path", "-literalpath"],
                    0,
                    host,
                    depth,
                )?;
                if let Some(expression) = named_or_positional(arguments, &["-stream"], usize::MAX) {
                    let name = self
                        .eval_expression(parser, expression, host, depth)?
                        .as_string();
                    Some(self.get_provider_streams(&path, &name, arguments, host, depth)?)
                } else {
                    self.get_provider_item(&path, host, depth)?
                }
            }
            "set-item" | "si" => {
                let path = self.provider_argument(
                    parser,
                    arguments,
                    &["-path", "-literalpath"],
                    0,
                    host,
                    depth,
                )?;
                let value = self.provider_value_argument(parser, arguments, 1, host, depth)?;
                self.set_provider_item(&path, value, host, depth)?
            }
            "remove-item" | "del" | "erase" | "rm" | "rmdir" | "ri" => {
                let path = self.provider_argument(
                    parser,
                    arguments,
                    &["-path", "-literalpath"],
                    0,
                    host,
                    depth,
                )?;
                let recurse = find_switch(arguments, "-recurse").is_some();
                let force = find_switch(arguments, "-force").is_some();
                let removed = if let Some(expression) =
                    named_or_positional(arguments, &["-stream"], usize::MAX)
                {
                    let name = self
                        .eval_expression(parser, expression, host, depth)?
                        .as_string();
                    self.remove_provider_stream(&path, &name, recurse, arguments, host, depth)?
                } else {
                    self.remove_provider_item(&path, recurse, force, host, depth)
                };
                host.check_analysis_limit()?;
                Some(Value::Bool(removed))
            }
            "get-itemproperty" | "gp" => {
                let path = self.provider_argument(
                    parser,
                    arguments,
                    &["-path", "-literalpath"],
                    0,
                    host,
                    depth,
                )?;
                let name = named_or_positional(arguments, &["-name"], 1)
                    .map(|name| self.eval_expression(parser, name, host, depth))
                    .transpose()?
                    .map(|name| name.as_string());
                self.get_item_property(&path, name.as_deref(), host, depth)?
            }
            "get-itempropertyvalue" => {
                let path = self.provider_argument(
                    parser,
                    arguments,
                    &["-path", "-literalpath"],
                    0,
                    host,
                    depth,
                )?;
                let name = named_or_positional(arguments, &["-name"], 1).unwrap_or_default();
                let name = self.eval_expression(parser, name, host, depth)?.as_string();
                self.get_item_property(&path, Some(&name), host, depth)?
                    .map(|value| Self::read_member(value, &name))
            }
            "set-itemproperty" | "new-itemproperty" | "sp" => {
                let path = self.provider_argument(
                    parser,
                    arguments,
                    &["-path", "-literalpath"],
                    0,
                    host,
                    depth,
                )?;
                let name =
                    named_or_positional(arguments, &["-name"], usize::MAX).unwrap_or_default();
                let name = self.eval_expression(parser, name, host, depth)?.as_string();
                let value = self.provider_value_argument(parser, arguments, 2, host, depth)?;
                Some(self.set_item_property(&path, &name, value, host, depth))
            }
            "remove-itemproperty" | "rp" => {
                let path = self.provider_argument(
                    parser,
                    arguments,
                    &["-path", "-literalpath"],
                    0,
                    host,
                    depth,
                )?;
                let name = named_or_positional(arguments, &["-name"], 1).unwrap_or_default();
                let name = self.eval_expression(parser, name, host, depth)?.as_string();
                Some(Value::Bool(
                    self.remove_item_property(&path, &name, host, depth),
                ))
            }
            "get-childitem" | "gci" | "dir" | "ls" => {
                let path = self.provider_argument(
                    parser,
                    arguments,
                    &["-path", "-literalpath"],
                    0,
                    host,
                    depth,
                )?;
                let target = self.resolve_provider_path(&path);
                if target.provider == Provider::FileSystem {
                    match host.access_directory_for_read(&target.path, false) {
                        Ok(_) => {}
                        Err(HostError::AccessDenied) => {
                            self.file_operation_error(
                                format!("Get-ChildItem: access denied: {}", target.path),
                                arguments,
                                host,
                                depth,
                            )?;
                            return Ok(ProviderDispatch::Handled(Some(Value::Array(Vec::new()))));
                        }
                        Err(HostError::NotDirectory) => {
                            self.file_operation_error(
                                format!("Get-ChildItem: not a directory: {}", target.path),
                                arguments,
                                host,
                                depth,
                            )?;
                            return Ok(ProviderDispatch::Handled(Some(Value::Array(Vec::new()))));
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
                Some(self.get_provider_children(&path, arguments, host, depth)?)
            }
            "clear-content" | "clc" => {
                let path = self.provider_argument(
                    parser,
                    arguments,
                    &["-path", "-literalpath"],
                    0,
                    host,
                    depth,
                )?;
                let target = self.resolve_provider_path(&path);
                if let Some(expression) = named_or_positional(arguments, &["-stream"], usize::MAX) {
                    let name = self
                        .eval_expression(parser, expression, host, depth)?
                        .as_string();
                    if target.provider != Provider::FileSystem
                        || !crate::content::is_default_stream(host, &name)
                    {
                        self.clear_provider_stream(&target, &name, arguments, host, depth)?;
                        return Ok(ProviderDispatch::Handled(Some(Value::Null)));
                    }
                }
                if target.provider == Provider::FileSystem {
                    if let Err(error) = host.check_path_search(&target.path) {
                        match error {
                            HostError::AccessDenied
                            | HostError::NotDirectory
                            | HostError::NotFound => {
                                self.file_operation_error(
                                    format!("Clear-Content: {error}: {}", target.path),
                                    arguments,
                                    host,
                                    depth,
                                )?;
                                return Ok(ProviderDispatch::Handled(Some(Value::Null)));
                            }
                            error => return Err(error.into()),
                        }
                    }
                    if host.directory_exists(&target.path) {
                        self.file_operation_error(
                            format!("Clear-Content: path is a directory: {}", target.path),
                            arguments,
                            host,
                            depth,
                        )?;
                        return Ok(ProviderDispatch::Handled(Some(Value::Null)));
                    }
                    if host.virtual_file_size(&target.path).is_none()
                        && self
                            .read_content_file(
                                "Clear-Content",
                                &target.path,
                                arguments,
                                host,
                                depth,
                            )?
                            .is_none()
                    {
                        return Ok(ProviderDispatch::Handled(Some(Value::Null)));
                    }
                    if let Err(error) =
                        host.write_file(&target.path, b"", false, Engine::PowerShell, depth)
                    {
                        match error {
                            HostError::AccessDenied
                            | HostError::IsDirectory
                            | HostError::NotDirectory => {
                                self.file_operation_error(
                                    format!("Clear-Content: {error}: {}", target.path),
                                    arguments,
                                    host,
                                    depth,
                                )?;
                                return Ok(ProviderDispatch::Handled(Some(Value::Null)));
                            }
                            error => return Err(error.into()),
                        }
                    }
                    self.get_provider_item(&target.path, host, depth)?
                } else {
                    host.unsupported(
                        Engine::PowerShell,
                        depth,
                        "Clear-Content is modeled only for the virtual filesystem",
                    );
                    Some(Value::Null)
                }
            }
            "new-temporaryfile" => {
                let temp = if host.platform() == emulator_core::HostPlatform::Windows {
                    format!(
                        "{}\\",
                        host.environment("temp")
                            .unwrap_or(r"C:\Users\analysis\AppData\Local\Temp")
                            .trim_end_matches(['\\', '/'])
                    )
                } else {
                    crate::dotnet::temporary_path(host)
                };
                loop {
                    self.temporary_file_counter =
                        self.temporary_file_counter.checked_add(1).ok_or_else(|| {
                            PowerShellError::Evaluation("temporary file counter exhausted".into())
                        })?;
                    let path = format!("{temp}emulator-{:04}.tmp", self.temporary_file_counter);
                    match host.create_empty_file_exclusive(&path, Engine::PowerShell, depth)? {
                        Some(true) => break Some(Self::file_item(&path, 0, false)),
                        Some(false) => host.consume_step(
                            Engine::PowerShell,
                            depth,
                            "finding an unused temporary file name",
                        )?,
                        None => {
                            host.unsupported(
                                Engine::PowerShell,
                                depth,
                                "exclusive temporary-file creation is unavailable",
                            );
                            return Err(PowerShellError::Evaluation(
                                "exclusive temporary-file creation is unavailable".into(),
                            ));
                        }
                    }
                }
            }
            "invoke-item" | "ii" => {
                let path = self.provider_argument(
                    parser,
                    arguments,
                    &["-path", "-literalpath"],
                    0,
                    host,
                    depth,
                )?;
                let target = self.resolve_provider_path(&path);
                if target.provider == Provider::FileSystem {
                    host.process_intent(ProcessIntent {
                        program: target.path.clone(),
                        args: Vec::new(),
                        command_line: target.path.clone(),
                        origin: "PowerShell Invoke-Item shell association".into(),
                        depth: depth + 1,
                        stdin: Vec::new(),
                        current_directory: self.current_location.clone(),
                        causes: Vec::new(),
                    })?;
                    Some(Value::Object("BlockedShellAssociation".into()))
                } else {
                    host.unsupported(
                        Engine::PowerShell,
                        depth,
                        "Invoke-Item requires a virtual filesystem item",
                    );
                    Some(Value::Null)
                }
            }
            "get-location" | "pwd" | "gl" => Some(self.location_value()),
            "set-location" | "cd" | "chdir" | "sl" => {
                let path = self.provider_argument(
                    parser,
                    arguments,
                    &["-path", "-literalpath"],
                    0,
                    host,
                    depth,
                )?;
                self.set_current_location(&path);
                find_switch(arguments, "-passthru")
                    .is_some()
                    .then(|| self.location_value())
            }
            "push-location" | "pushd" => {
                self.location_stack.push(self.current_location.clone());
                let path = self.provider_argument(
                    parser,
                    arguments,
                    &["-path", "-literalpath"],
                    0,
                    host,
                    depth,
                )?;
                self.set_current_location(&path);
                find_switch(arguments, "-passthru")
                    .is_some()
                    .then(|| self.location_value())
            }
            "pop-location" | "popd" => {
                if let Some(path) = self.location_stack.pop() {
                    self.current_location = path;
                    self.sync_pwd();
                }
                find_switch(arguments, "-passthru")
                    .is_some()
                    .then(|| self.location_value())
            }
            "new-item" | "ni" | "mkdir" | "md" => {
                let path = self.provider_argument(parser, arguments, &["-path"], 0, host, depth)?;
                let item_type = if matches!(command, "mkdir" | "md") {
                    "directory".into()
                } else {
                    named_or_positional(arguments, &["-itemtype", "-type"], usize::MAX)
                        .unwrap_or_default()
                        .trim_matches(['\'', '"'])
                        .to_ascii_lowercase()
                };
                let value = self.provider_value_argument(parser, arguments, 1, host, depth)?;
                match self.new_provider_item(&path, &item_type, value, host, depth) {
                    Ok(value) => value,
                    Err(PowerShellError::Host(HostError::NotDirectory)) => {
                        self.file_operation_error(
                            format!("New-Item: path component is not a directory: {path}"),
                            arguments,
                            host,
                            depth,
                        )?;
                        Some(Value::Null)
                    }
                    Err(error) => return Err(error),
                }
            }
            "unblock-file" => {
                let path = self.provider_argument(
                    parser,
                    arguments,
                    &["-path", "-literalpath"],
                    0,
                    host,
                    depth,
                )?;
                let target = self.resolve_provider_path(&path);
                host.emit(
                    TraceEvent::new(
                        depth,
                        Engine::PowerShell,
                        EventKind::Command,
                        "removed virtual file zone metadata",
                    )
                    .with_data("path", target.path.clone())
                    .with_data("metadata", "Zone.Identifier"),
                );
                self.get_provider_item(&target.path, host, depth)?
            }
            "get-authenticodesignature" => {
                self.get_authenticode_signature(parser, arguments, host, depth)?
            }
            _ => return Ok(ProviderDispatch::NotHandled),
        };
        Ok(ProviderDispatch::Handled(value))
    }
}
