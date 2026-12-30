use super::BuiltinDispatch;
use crate::parser::ParsedSource;
use crate::syntax::{find_switch, named_or_positional};
use crate::{PowerShellEmulator, PowerShellError, Value};
use emulator_core::{Engine, Host, HostPlatform};

fn virtual_file_exists(
    host: &mut dyn Host,
    path: &str,
    depth: usize,
) -> Result<bool, PowerShellError> {
    if host.virtual_file_size(path).is_some() {
        return Ok(true);
    }
    Ok(host
        .try_read_file(path, Engine::PowerShell, depth)?
        .is_some())
}

impl PowerShellEmulator {
    pub(super) fn execute_path_builtins(
        &mut self,
        parser: &ParsedSource,
        command: &str,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<BuiltinDispatch, PowerShellError> {
        let value = match command {
            "join-path" => {
                let parent = named_or_positional(arguments, &["-path"], 0).unwrap_or_default();
                let child = named_or_positional(arguments, &["-childpath"], 1).unwrap_or_default();
                let parent = self
                    .eval_expression(parser, parent, host, depth)?
                    .as_string();
                let child = self
                    .eval_expression(parser, child, host, depth)?
                    .as_string();
                let path = if host.platform() == HostPlatform::Windows {
                    format!(
                        "{}\\{}",
                        parent.trim_end_matches(['\\', '/']),
                        child.trim_start_matches(['\\', '/'])
                    )
                } else {
                    format!(
                        "{}/{}",
                        parent.trim_end_matches('/'),
                        child.trim_start_matches('/')
                    )
                };
                Some(Value::String(path))
            }
            "split-path" => {
                let path = named_or_positional(arguments, &["-path"], 0).unwrap_or_default();
                let path = self.eval_expression(parser, path, host, depth)?.as_string();
                let windows = host.platform() == HostPlatform::Windows;
                let parts = path.rsplit_once(|ch| ch == '/' || (windows && ch == '\\'));
                if find_switch(arguments, "-leaf").is_some() {
                    Some(Value::String(
                        parts.map_or(path.as_str(), |(_, leaf)| leaf).into(),
                    ))
                } else {
                    let parent = parts.map_or("", |(parent, _)| parent);
                    Some(Value::String(
                        if !windows && path.starts_with('/') && parent.is_empty() {
                            "/".into()
                        } else {
                            parent.into()
                        },
                    ))
                }
            }
            "resolve-path" => {
                let path = named_or_positional(arguments, &["-path", "-literalpath"], 0)
                    .unwrap_or_default();
                let path = self.eval_expression(parser, path, host, depth)?.as_string();
                Some(Value::Map(
                    [("Path".into(), Value::String(path))].into_iter().collect(),
                ))
            }
            "test-path" => {
                let path = named_or_positional(arguments, &["-path", "-literalpath"], 0)
                    .unwrap_or_default();
                let path = self.eval_expression(parser, path, host, depth)?.as_string();
                let path = self.resolve_provider_path(&path).path;
                let exists = host.can_search_path(&path)
                    && (host.directory_exists(&path) || virtual_file_exists(host, &path, depth)?);
                Some(Value::Bool(exists))
            }
            "copy-item" | "copy" | "cp" | "move-item" | "move" | "mv" => {
                let source = named_or_positional(arguments, &["-path", "-literalpath"], 0)
                    .unwrap_or_default();
                let destination =
                    named_or_positional(arguments, &["-destination"], 1).unwrap_or_default();
                let source = self
                    .eval_expression(parser, source, host, depth)?
                    .as_string();
                let destination = self
                    .eval_expression(parser, destination, host, depth)?
                    .as_string();
                let result = self.copy_filesystem_item(
                    &source,
                    &destination,
                    command.starts_with("move") || command == "mv",
                    find_switch(arguments, "-recurse").is_some(),
                    arguments,
                    host,
                    depth,
                )?;
                let value = if find_switch(arguments, "-passthru").is_some() {
                    result.unwrap_or(Value::Null)
                } else {
                    Value::Null
                };
                return Ok(BuiltinDispatch::Handled(Some(value)));
            }
            "rename-item" | "ren" => {
                Some(self.rename_path_builtin(parser, arguments, host, depth)?)
            }
            _ => return Ok(BuiltinDispatch::NotHandled),
        };
        Ok(BuiltinDispatch::Handled(value))
    }

    fn rename_path_builtin(
        &mut self,
        parser: &ParsedSource,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Value, PowerShellError> {
        let source =
            named_or_positional(arguments, &["-path", "-literalpath"], 0).unwrap_or_default();
        let new_name = named_or_positional(arguments, &["-newname"], 1).unwrap_or_default();
        let source = self
            .eval_expression(parser, source, host, depth)?
            .as_string();
        let source = self.resolve_provider_path(&source).path;
        let new_name = self
            .eval_expression(parser, new_name, host, depth)?
            .as_string();
        let destination = if host.platform() == HostPlatform::Windows {
            let parent = source
                .rsplit_once(['\\', '/'])
                .map_or("", |(parent, _)| parent);
            if parent.is_empty() {
                new_name
            } else {
                format!("{parent}\\{new_name}")
            }
        } else {
            let parent = source.rsplit_once('/').map_or("", |(parent, _)| parent);
            format!("{parent}/{new_name}")
        };
        if host.can_search_path(&source)
            && (host.is_symbolic_link(&source) || virtual_file_exists(host, &source, depth)?)
        {
            if host.same_directory_entry(&source, &destination) != Some(true)
                && (host.directory_exists(&destination)
                    || host.virtual_file_size(&destination).is_some()
                    || host.is_symbolic_link(&destination))
            {
                self.file_operation_error(
                    format!("Rename-Item: destination already exists: {destination}"),
                    arguments,
                    host,
                    depth,
                )?;
                return Ok(Value::Null);
            }
            if !host.move_file(&source, &destination, Engine::PowerShell, depth)? {
                return Err(PowerShellError::Evaluation(
                    "virtual file rename failed".into(),
                ));
            }
            Ok(Value::String(destination))
        } else if host.directory_exists(&source) {
            if host.same_directory_entry(&source, &destination) == Some(true) {
                if host.move_directory(&source, &destination, Engine::PowerShell, depth)? {
                    return Ok(Value::String(destination));
                }
                return Ok(Value::Null);
            }
            if host.directory_exists(&destination)
                || host.virtual_file_size(&destination).is_some()
                || host.is_symbolic_link(&destination)
            {
                self.file_operation_error(
                    format!("Rename-Item: destination already exists: {destination}"),
                    arguments,
                    host,
                    depth,
                )?;
                return Ok(Value::Null);
            }
            Ok(self
                .copy_filesystem_item(&source, &destination, true, true, arguments, host, depth)?
                .unwrap_or(Value::Null))
        } else {
            Ok(Value::Null)
        }
    }
}
