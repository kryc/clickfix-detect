use super::{
    find_switch, named_or_positional, wildcard_regex, Engine, EventKind, FunctionDefinition, Host,
    PowerShellEmulator, PowerShellError, ProcessIntent, TraceEvent, Value,
};
use crate::parser::ParsedSource;
use crate::provider_paths::{
    add_filesystem_child, display_provider_path, is_absolute_windows_path, item_base,
    join_provider_path, member_bool, member_string, named_value_item, parent_path,
    parse_explicit_provider_path, positional_argument, provider_name, registry_property_path,
    sorted_named_values, Provider, ProviderPath,
};
use emulator_core::{
    normalize_windows_path, script_signature_extension_supported, HostError,
    ScriptSignatureInspection, ScriptSignatureStatus, ScriptSigner,
};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) enum ProviderDispatch {
    NotHandled,
    Handled(Option<Value>),
}

fn finish_move(
    host: &mut dyn Host,
    source: &str,
    destination: &str,
    depth: usize,
) -> Result<(), PowerShellError> {
    let moved = host.move_file(source, destination, Engine::PowerShell, depth)?;
    if moved {
        Ok(())
    } else {
        Err(PowerShellError::Evaluation(
            "virtual file move failed".into(),
        ))
    }
}

fn has_blocked_ancestor_with_separator(
    path: &str,
    blocked: &BTreeSet<String>,
    separator: char,
) -> bool {
    let mut parent = path;
    while let Some((ancestor, _)) = parent.rsplit_once(separator) {
        if blocked.contains(ancestor) {
            return true;
        }
        parent = ancestor;
    }
    false
}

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
                self.get_provider_item(&path, host, depth)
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
                let removed = self.remove_provider_item(&path, recurse, force, host, depth);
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
                self.get_item_property(&path, name.as_deref(), host, depth)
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
                self.get_item_property(&path, Some(&name), host, depth)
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
                if target.provider == Provider::FileSystem {
                    host.write_file(&target.path, b"", false, Engine::PowerShell, depth)?;
                    self.get_provider_item(&target.path, host, depth)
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
                self.temporary_file_counter = self.temporary_file_counter.saturating_add(1);
                let temp = host
                    .environment("temp")
                    .unwrap_or(r"C:\Users\analysis\AppData\Local\Temp");
                let path = format!(
                    "{}\\emulator-{:04}.tmp",
                    temp.trim_end_matches(['\\', '/']),
                    self.temporary_file_counter
                );
                host.write_file(&path, b"", false, Engine::PowerShell, depth)?;
                Some(Self::file_item(&path, 0, false))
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
                self.get_provider_item(&target.path, host, depth)
            }
            "get-authenticodesignature" => {
                self.get_authenticode_signature(parser, arguments, host, depth)?
            }
            _ => return Ok(ProviderDispatch::NotHandled),
        };
        Ok(ProviderDispatch::Handled(value))
    }

    fn get_authenticode_signature(
        &mut self,
        parser: &ParsedSource,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        if let Some(content) = named_or_positional(arguments, &["-content"], usize::MAX) {
            let bytes = self
                .eval_expression(parser, content, host, depth)?
                .as_bytes();
            let Some(source) =
                named_or_positional(arguments, &["-sourcepathorextension"], usize::MAX)
            else {
                return Ok(Some(authenticode_error(
                    "",
                    "UnknownError",
                    "-SourcePathOrExtension is required with -Content.",
                )));
            };
            let source = self
                .eval_expression(parser, source, host, depth)?
                .as_string();
            let name = signature_source_name(&source);
            if !signature_extension_supported(&name) {
                return Ok(Some(authenticode_error(
                    &source,
                    "NotSupportedFileFormat",
                    "The supplied source extension does not support PowerShell signatures.",
                )));
            }
            let Some(inspection) =
                host.inspect_script_signature(&name, &bytes, Engine::PowerShell, depth)
            else {
                return Ok(Some(authenticode_error(
                    &source,
                    "UnknownError",
                    "Script signature inspection was unavailable.",
                )));
            };
            return Ok(Some(authenticode_value(&source, &inspection)));
        }

        let path = self.provider_argument(
            parser,
            arguments,
            &["-filepath", "-literalpath"],
            0,
            host,
            depth,
        )?;
        let target = self.resolve_provider_path(&path);
        if target.provider != Provider::FileSystem {
            return Ok(Some(authenticode_error(
                &target.path,
                "NotSupportedFileFormat",
                "Authenticode signatures are only supported for virtual files.",
            )));
        }
        let Some(bytes) = host.read_file(&target.path, Engine::PowerShell, depth) else {
            return Ok(Some(authenticode_error(
                &target.path,
                "UnknownError",
                "The virtual file does not exist.",
            )));
        };
        if !signature_extension_supported(&target.path) {
            return Ok(Some(authenticode_error(
                &target.path,
                "NotSupportedFileFormat",
                "The virtual file extension does not support PowerShell signatures.",
            )));
        }
        let Some(inspection) =
            host.inspect_script_signature(&target.path, &bytes, Engine::PowerShell, depth)
        else {
            return Ok(Some(authenticode_error(
                &target.path,
                "UnknownError",
                "Script signature inspection was unavailable.",
            )));
        };
        Ok(Some(authenticode_value(&target.path, &inspection)))
    }

    fn provider_argument(
        &mut self,
        parser: &ParsedSource,
        arguments: &[String],
        names: &[&str],
        position: usize,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<String, PowerShellError> {
        let expression = named_or_positional(arguments, names, position).unwrap_or(".");
        if !expression.starts_with('$')
            && !expression.starts_with(['\'', '"'])
            && (expression.contains(':') || expression.starts_with(r"\\"))
        {
            return Ok(expression.into());
        }
        Ok(self
            .eval_expression(parser, expression, host, depth)?
            .as_string())
    }

    fn provider_value_argument(
        &mut self,
        parser: &ParsedSource,
        arguments: &[String],
        position: usize,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Value, PowerShellError> {
        if let Some(expression) = named_or_positional(arguments, &["-value"], usize::MAX) {
            return self.eval_expression(parser, expression, host, depth);
        }
        let expression = positional_argument(arguments, position).unwrap_or_default();
        self.eval_expression(parser, &expression, host, depth)
    }

    fn get_provider_item(
        &mut self,
        path: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Option<Value> {
        let target = self.resolve_provider_path(path);
        match target.provider {
            Provider::FileSystem => {
                let posix = host.platform() != emulator_core::HostPlatform::Windows
                    && target.path.starts_with('/');
                let normalized = normalize_filesystem_path(&target.path, posix);
                if !host.can_search_path(&target.path) {
                    None
                } else if self.directories.contains_key(&normalized)
                    || host.directory_exists(&target.path)
                {
                    Some(Self::file_item(&target.path, 0, true))
                } else {
                    host.virtual_file_size(&target.path)
                        .or_else(|| {
                            host.read_file(&target.path, Engine::PowerShell, depth)
                                .map(|bytes| bytes.len())
                        })
                        .map(|size| Self::file_item(&target.path, size, false))
                }
            }
            Provider::Environment => host.environment(&target.path).map(|value| {
                named_value_item("Environment", &target.path, Value::String(value.into()))
            }),
            Provider::Variable => self
                .variables
                .get(&target.path.to_ascii_lowercase())
                .cloned()
                .map(|value| named_value_item("Variable", &target.path, value)),
            Provider::Alias => self
                .aliases
                .get(&target.path.to_ascii_lowercase())
                .cloned()
                .map(|value| named_value_item("Alias", &target.path, Value::String(value))),
            Provider::Function => {
                self.functions
                    .get(&target.path.to_ascii_lowercase())
                    .map(|function| {
                        named_value_item(
                            "Function",
                            &target.path,
                            Value::String(function.parser.text(function.body).into()),
                        )
                    })
            }
            Provider::Registry => {
                let value = host.read_registry(&target.path, Engine::PowerShell, depth);
                let has_children = !host
                    .list_registry(&target.path, Engine::PowerShell, depth)
                    .is_empty();
                (value.is_some() || has_children).then(|| {
                    let mut properties = item_base("Registry", &target.path);
                    properties.insert("(default)".into(), value.map_or(Value::Null, Value::String));
                    Value::Map(properties)
                })
            }
        }
    }

    fn set_provider_item(
        &mut self,
        path: &str,
        value: Value,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        let target = self.resolve_provider_path(path);
        match target.provider {
            Provider::FileSystem => {
                host.write_file(
                    &target.path,
                    &value.as_bytes(),
                    false,
                    Engine::PowerShell,
                    depth,
                )?;
            }
            Provider::Environment => host.set_environment(&target.path, &value.as_string()),
            Provider::Variable => {
                self.variables
                    .insert(target.path.to_ascii_lowercase(), value.clone());
            }
            Provider::Alias => {
                self.aliases.insert(
                    target.path.to_ascii_lowercase(),
                    value.as_string().to_ascii_lowercase(),
                );
            }
            Provider::Function => {
                let text = value.as_string();
                let body = text
                    .strip_prefix("ScriptBlock:")
                    .unwrap_or(&text)
                    .to_owned();
                let parser = ParsedSource::parse(&body)
                    .map_err(|diagnostic| PowerShellError::Parser(diagnostic.to_string()))?;
                self.functions.insert(
                    target.path.to_ascii_lowercase(),
                    FunctionDefinition::parse(&parser, parser.source()),
                );
            }
            Provider::Registry => {
                host.write_registry(&target.path, &value.as_string(), Engine::PowerShell, depth);
            }
        }
        Ok(self.get_provider_item(path, host, depth).or(Some(value)))
    }

    fn remove_provider_item(
        &mut self,
        path: &str,
        recurse: bool,
        force: bool,
        host: &mut dyn Host,
        depth: usize,
    ) -> bool {
        let target = self.resolve_provider_path(path);
        match target.provider {
            Provider::FileSystem if host.check_path_search(&target.path).is_err() => false,
            Provider::FileSystem => {
                let posix = host.platform() != emulator_core::HostPlatform::Windows
                    && target.path.starts_with('/');
                let separator = if posix { '/' } else { '\\' };
                let normalized = normalize_filesystem_path(&target.path, posix);
                let prefix = format!("{}{separator}", normalized.trim_end_matches(separator));
                let listed = host.list_files(&target.path, Engine::PowerShell, depth);
                let descendants = listed
                    .into_iter()
                    .filter(|child| normalize_filesystem_path(child, posix).starts_with(&prefix))
                    .collect::<Vec<_>>();
                let has_directory_descendants = self
                    .directories
                    .keys()
                    .any(|directory| directory.starts_with(&prefix))
                    || host
                        .list_directories(&target.path, Engine::PowerShell, depth)
                        .iter()
                        .any(|directory| {
                            normalize_filesystem_path(directory, posix).starts_with(&prefix)
                        });
                let is_directory = self.directories.contains_key(&normalized)
                    || host.directory_exists(&target.path)
                    || !descendants.is_empty();
                if is_directory
                    && !recurse
                    && (!descendants.is_empty() || has_directory_descendants)
                {
                    host.unsupported(
                        Engine::PowerShell,
                        depth,
                        "Remove-Item requires -Recurse for a non-empty virtual directory",
                    );
                    return false;
                }
                let mut removed = if is_directory {
                    false
                } else if force {
                    host.delete_file_force(&target.path, Engine::PowerShell, depth)
                } else {
                    host.delete_file(&target.path, Engine::PowerShell, depth)
                };
                if host.check_analysis_limit().is_err() {
                    return removed;
                }
                if recurse {
                    let limit = virtual_traversal_limit(host);
                    if descendants.len() > limit {
                        host.emit(
                            TraceEvent::new(
                                depth,
                                Engine::PowerShell,
                                EventKind::LimitReached,
                                "bounded recursive virtual directory removal",
                            )
                            .with_data("limit", limit.to_string()),
                        );
                    }
                    for child in descendants.into_iter().take(limit) {
                        let deleted = if force {
                            host.delete_file_force(&child, Engine::PowerShell, depth)
                        } else {
                            host.delete_file(&child, Engine::PowerShell, depth)
                        };
                        if host.check_analysis_limit().is_err() {
                            return removed;
                        }
                        if !deleted {
                            return false;
                        }
                        removed = true;
                    }
                    self.directories
                        .retain(|directory, _| !directory.starts_with(&prefix));
                }
                removed |= self.directories.remove(&normalized).is_some();
                removed |= host.delete_directory(&target.path, recurse, Engine::PowerShell, depth);
                removed
            }
            Provider::Environment => host.remove_environment(&target.path),
            Provider::Variable => self
                .variables
                .remove(&target.path.to_ascii_lowercase())
                .is_some(),
            Provider::Alias => self
                .aliases
                .remove(&target.path.to_ascii_lowercase())
                .is_some(),
            Provider::Function => self
                .functions
                .remove(&target.path.to_ascii_lowercase())
                .is_some(),
            Provider::Registry => {
                host.delete_registry(&target.path, recurse, Engine::PowerShell, depth) > 0
            }
        }
    }

    fn get_item_property(
        &mut self,
        path: &str,
        name: Option<&str>,
        host: &mut dyn Host,
        depth: usize,
    ) -> Option<Value> {
        let target = self.resolve_provider_path(path);
        if target.provider != Provider::Registry {
            return self.get_provider_item(path, host, depth);
        }
        let mut properties = item_base("Registry", &target.path);
        if let Some(name) = name {
            let property_path = registry_property_path(&target.path, name);
            let value = host.read_registry(&property_path, Engine::PowerShell, depth)?;
            properties.insert(name.into(), Value::String(value));
        } else {
            let prefix = format!("{}\\", target.path.trim_end_matches('\\'));
            for (property_path, value) in
                host.list_registry(&target.path, Engine::PowerShell, depth)
            {
                if let Some(property_name) = property_path.strip_prefix(&prefix) {
                    if !property_name.contains('\\') {
                        properties.insert(property_name.into(), Value::String(value));
                    }
                }
            }
        }
        Some(Value::Map(properties))
    }

    fn set_item_property(
        &mut self,
        path: &str,
        name: &str,
        value: Value,
        host: &mut dyn Host,
        depth: usize,
    ) -> Value {
        let target = self.resolve_provider_path(path);
        if target.provider != Provider::Registry {
            host.unsupported(
                Engine::PowerShell,
                depth,
                "Set-ItemProperty is modeled only for the registry provider",
            );
            return Value::Null;
        }
        host.write_registry(
            &registry_property_path(&target.path, name),
            &value.as_string(),
            Engine::PowerShell,
            depth,
        );
        value
    }

    fn remove_item_property(
        &mut self,
        path: &str,
        name: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> bool {
        let target = self.resolve_provider_path(path);
        target.provider == Provider::Registry
            && host.delete_registry(
                &registry_property_path(&target.path, name),
                false,
                Engine::PowerShell,
                depth,
            ) > 0
    }

    fn get_provider_children(
        &mut self,
        path: &str,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Value, PowerShellError> {
        let target = self.resolve_provider_path(path);
        let recurse = find_switch(arguments, "-recurse").is_some();
        let names_only = find_switch(arguments, "-name").is_some();
        let filter = named_or_positional(arguments, &["-filter"], usize::MAX)
            .map(|filter| wildcard_regex(filter.trim_matches(['\'', '"']), false));
        let include = wildcard_patterns(arguments, "-include")
            .iter()
            .map(|pattern| wildcard_regex(pattern, false))
            .collect::<Vec<_>>();
        let exclude = wildcard_patterns(arguments, "-exclude")
            .iter()
            .map(|pattern| wildcard_regex(pattern, false))
            .collect::<Vec<_>>();
        let mut values = match target.provider {
            Provider::FileSystem => {
                self.filesystem_children(&target.path, recurse, arguments, host, depth)?
            }
            Provider::Environment => host
                .environment_entries()
                .into_iter()
                .map(|(name, value)| named_value_item("Environment", &name, Value::String(value)))
                .collect(),
            Provider::Variable => sorted_named_values("Variable", &self.variables),
            Provider::Alias => self
                .aliases
                .iter()
                .map(|(name, value)| named_value_item("Alias", name, Value::String(value.clone())))
                .collect(),
            Provider::Function => self
                .functions
                .iter()
                .map(|(name, function)| {
                    named_value_item(
                        "Function",
                        name,
                        Value::String(function.parser.text(function.body).into()),
                    )
                })
                .collect(),
            Provider::Registry => Self::registry_children(&target.path, recurse, host, depth),
        };
        values.sort_by_key(|value| member_string(value, "FullName"));
        if let Some(filter) = filter {
            values.retain(|value| {
                filter
                    .as_ref()
                    .is_some_and(|regex| regex.is_match(&member_string(value, "Name")))
            });
        }
        if !include.is_empty() {
            values.retain(|value| {
                let name = member_string(value, "Name");
                include.iter().any(|pattern| {
                    pattern
                        .as_ref()
                        .is_some_and(|pattern| pattern.is_match(&name))
                })
            });
        }
        if !exclude.is_empty() {
            values.retain(|value| {
                let name = member_string(value, "Name");
                !exclude.iter().any(|pattern| {
                    pattern
                        .as_ref()
                        .is_some_and(|pattern| pattern.is_match(&name))
                })
            });
        }
        if find_switch(arguments, "-file").is_some() {
            values.retain(|value| !member_bool(value, "PSIsContainer"));
        }
        if find_switch(arguments, "-directory").is_some() {
            values.retain(|value| member_bool(value, "PSIsContainer"));
        }
        Ok(if names_only {
            Value::Array(
                values
                    .into_iter()
                    .map(|value| Value::String(member_string(&value, "Name")))
                    .collect(),
            )
        } else {
            Value::Array(values)
        })
    }

    fn filesystem_children(
        &mut self,
        path: &str,
        recurse: bool,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Vec<Value>, PowerShellError> {
        let posix =
            host.platform() != emulator_core::HostPlatform::Windows && path.starts_with('/');
        let separator = if posix { '/' } else { '\\' };
        let normalized = if posix {
            emulator_core::normalize_posix_path(path)
        } else {
            normalize_windows_path(path)
        };
        let root = if normalized == "/" {
            normalized
        } else {
            normalized.trim_end_matches(separator).to_owned()
        };
        let mut entries = BTreeMap::<String, bool>::new();
        for file in host.list_files(&root, Engine::PowerShell, depth) {
            if recurse {
                add_filesystem_ancestors(&mut entries, &root, &file, posix);
            }
            add_filesystem_child(&mut entries, &root, &file, false, recurse, posix);
        }
        for directory in self.directories.values() {
            add_filesystem_child(&mut entries, &root, directory, true, recurse, posix);
        }
        for directory in host.list_directories(&root, Engine::PowerShell, depth) {
            add_filesystem_child(&mut entries, &root, &directory, true, recurse, posix);
        }
        let limit = virtual_traversal_limit(host);
        if entries.len() > limit {
            host.emit(
                TraceEvent::new(
                    depth,
                    Engine::PowerShell,
                    EventKind::LimitReached,
                    "bounded virtual filesystem traversal",
                )
                .with_data("limit", limit.to_string()),
            );
        }
        let mut blocked = BTreeSet::new();
        let mut values = Vec::new();
        for (path, directory) in entries.into_iter().take(limit) {
            if has_blocked_ancestor_with_separator(&path, &blocked, separator) {
                continue;
            }
            if directory && recurse {
                match host.access_directory_for_read(&path, true) {
                    Ok(_) => {}
                    Err(HostError::AccessDenied) => {
                        self.file_operation_error(
                            format!("Get-ChildItem: access denied: {path}"),
                            arguments,
                            host,
                            depth,
                        )?;
                        blocked.insert(path.clone());
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            let size = if directory {
                0
            } else {
                host.virtual_file_size(&path).unwrap_or_else(|| {
                    host.read_file(&path, Engine::PowerShell, depth)
                        .map_or(0, |bytes| bytes.len())
                })
            };
            values.push(Self::file_item(&path, size, directory));
        }
        Ok(values)
    }

    fn registry_children(
        path: &str,
        recurse: bool,
        host: &mut dyn Host,
        depth: usize,
    ) -> Vec<Value> {
        let root = path.trim_end_matches('\\');
        let prefix = format!("{root}\\");
        let mut children = BTreeSet::new();
        for (entry, _) in host.list_registry(root, Engine::PowerShell, depth) {
            let Some(remainder) = entry.strip_prefix(&prefix) else {
                continue;
            };
            let child = if recurse {
                entry
            } else {
                let first = remainder.split('\\').next().unwrap_or(remainder);
                format!("{root}\\{first}")
            };
            children.insert(child);
        }
        children
            .into_iter()
            .map(|path| Value::Map(item_base("Registry", &path)))
            .collect()
    }

    fn new_provider_item(
        &mut self,
        path: &str,
        item_type: &str,
        value: Value,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        let target = self.resolve_provider_path(path);
        if target.provider == Provider::FileSystem && matches!(item_type, "directory" | "container")
        {
            let posix = host.platform() != emulator_core::HostPlatform::Windows
                && target.path.starts_with('/');
            let normalized = normalize_filesystem_path(&target.path, posix);
            host.create_directory(&target.path, Engine::PowerShell, depth)?;
            self.directories.insert(normalized, target.path.clone());
            return Ok(Some(Self::file_item(&target.path, 0, true)));
        }
        if target.provider == Provider::Registry || item_type == "registrykey" {
            host.write_registry(&target.path, "", Engine::PowerShell, depth);
            return Ok(self.get_provider_item(path, host, depth));
        }
        self.set_provider_item(path, value, host, depth)
    }

    pub(crate) fn resolve_provider_path(&self, input: &str) -> ProviderPath {
        if self
            .host_platform
            .is_some_and(|platform| platform != emulator_core::HostPlatform::Windows)
        {
            if let Some(path) = parse_explicit_provider_path(input) {
                if path.provider != Provider::FileSystem || is_absolute_windows_path(input) {
                    return path;
                }
            }
            let path = if input.is_empty() || input == "." {
                self.current_location.clone()
            } else if input.starts_with('/') {
                input.to_owned()
            } else {
                format!("{}/{}", self.current_location.trim_end_matches('/'), input)
            };
            return ProviderPath {
                provider: Provider::FileSystem,
                path: if path.split('/').any(|component| component == "..") {
                    path
                } else {
                    emulator_core::normalize_posix_path(&path)
                },
            };
        }
        let input = input.trim().trim_matches(['\'', '"']);
        let input = if input.is_empty() || input == "." {
            self.current_location.as_str()
        } else {
            input
        };
        if let Some(path) = parse_explicit_provider_path(input) {
            return path;
        }
        if let Some(current) = parse_explicit_provider_path(&self.current_location) {
            if current.provider != Provider::FileSystem {
                return ProviderPath {
                    provider: current.provider,
                    path: join_provider_path(&current.path, input),
                };
            }
        }
        let path = if is_absolute_windows_path(input) {
            input.to_owned()
        } else if input == ".." {
            parent_path(&self.current_location)
        } else {
            format!(
                "{}\\{}",
                self.current_location.trim_end_matches(['\\', '/']),
                input.trim_start_matches(['\\', '/'])
            )
        };
        ProviderPath {
            provider: Provider::FileSystem,
            path: normalize_windows_path(&path),
        }
    }

    /// Sets the virtual starting directory without changing the host environment.
    pub fn set_current_directory(&mut self, path: &str) {
        if self.host_platform.is_none() && path.starts_with('/') {
            self.current_location = emulator_core::normalize_posix_path(path);
            self.sync_pwd();
            return;
        }
        self.set_current_location(path);
    }

    fn set_current_location(&mut self, path: &str) {
        let target = self.resolve_provider_path(path);
        self.current_location = display_provider_path(&target);
        self.sync_pwd();
    }

    pub(crate) fn sync_pwd(&mut self) {
        self.variables
            .insert("pwd".into(), Value::String(self.current_location.clone()));
    }

    fn location_value(&self) -> Value {
        let target = self.resolve_provider_path(&self.current_location);
        Value::Map(
            [
                ("Path".into(), Value::String(self.current_location.clone())),
                (
                    "Provider".into(),
                    Value::String(provider_name(target.provider).into()),
                ),
            ]
            .into_iter()
            .collect(),
        )
    }

    fn file_item(path: &str, size: usize, directory: bool) -> Value {
        let posix = path.starts_with('/');
        let separator = if posix { '/' } else { '\\' };
        let normalized = if posix {
            emulator_core::normalize_posix_path(path)
        } else {
            normalize_windows_path(path)
        };
        let name = normalized
            .trim_end_matches(separator)
            .rsplit(separator)
            .next()
            .unwrap_or(&normalized)
            .to_owned();
        let directory_name = if posix {
            normalized.rsplit_once('/').map_or_else(
                || normalized.clone(),
                |(parent, _)| {
                    if parent.is_empty() {
                        "/".into()
                    } else {
                        parent.into()
                    }
                },
            )
        } else {
            parent_path(&normalized)
        };
        let extension = if directory {
            String::new()
        } else {
            name.rsplit_once('.')
                .filter(|(stem, extension)| !stem.is_empty() && !extension.is_empty())
                .map_or_else(String::new, |(_, extension)| format!(".{extension}"))
        };
        Value::Map(
            [
                ("__type".into(), Value::String("FileSystemInfo".into())),
                ("PSProvider".into(), Value::String("FileSystem".into())),
                ("PSPath".into(), Value::String(normalized.clone())),
                ("FullName".into(), Value::String(normalized)),
                ("Name".into(), Value::String(name)),
                ("Extension".into(), Value::String(extension)),
                (
                    "Length".into(),
                    Value::Number(i64::try_from(size).unwrap_or(i64::MAX)),
                ),
                ("DirectoryName".into(), Value::String(directory_name)),
                ("PSIsContainer".into(), Value::Bool(directory)),
            ]
            .into_iter()
            .collect(),
        )
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(crate) fn copy_filesystem_item(
        &mut self,
        source: &str,
        destination: &str,
        move_item: bool,
        recurse: bool,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        let source = self.resolve_provider_path(source);
        let destination = self.resolve_provider_path(destination);
        if source.provider != Provider::FileSystem || destination.provider != Provider::FileSystem {
            host.unsupported(
                Engine::PowerShell,
                depth,
                "Copy-Item and Move-Item are modeled only for the virtual filesystem",
            );
            return Ok(Some(Value::Null));
        }
        let posix =
            host.platform() != emulator_core::HostPlatform::Windows && source.path.starts_with('/');
        let separator = if posix { '/' } else { '\\' };
        let move_source = move_item
            && host.can_search_path(&source.path)
            && host.virtual_file_size(&source.path).is_some();
        let bytes = if move_source {
            None
        } else {
            match host.try_read_file(&source.path, Engine::PowerShell, depth) {
                Ok(bytes) => bytes,
                Err(HostError::AccessDenied) => {
                    let command = if move_item { "Move-Item" } else { "Copy-Item" };
                    self.file_operation_error(
                        format!("{command}: access denied: {}", source.path),
                        arguments,
                        host,
                        depth,
                    )?;
                    return Ok(Some(Value::Null));
                }
                Err(HostError::NotDirectory) => {
                    let command = if move_item { "Move-Item" } else { "Copy-Item" };
                    self.file_operation_error(
                        format!(
                            "{command}: path component is not a directory: {}",
                            source.path
                        ),
                        arguments,
                        host,
                        depth,
                    )?;
                    return Ok(Some(Value::Null));
                }
                Err(error) => return Err(error.into()),
            }
        };
        if move_source || bytes.is_some() {
            let destination_path =
                if self.filesystem_directory_exists(&destination.path, host, depth) {
                    format!(
                        "{}{separator}{}",
                        destination.path.trim_end_matches(separator),
                        filesystem_leaf(&source.path, posix)
                    )
                } else {
                    destination.path
                };
            if move_item {
                match finish_move(host, &source.path, &destination_path, depth) {
                    Ok(()) => {}
                    Err(PowerShellError::Host(HostError::NotDirectory)) => {
                        self.file_operation_error(
                            format!(
                                "Move-Item: path component is not a directory: {destination_path}"
                            ),
                            arguments,
                            host,
                            depth,
                        )?;
                        return Ok(Some(Value::Null));
                    }
                    Err(error) => return Err(error),
                }
            } else {
                if !self.write_copy_file(
                    &destination_path,
                    bytes.as_deref().expect("copy source was read"),
                    arguments,
                    host,
                    depth,
                )? {
                    return Ok(Some(Value::Null));
                }
                if let Some(attributes) = host.file_attributes(&source.path) {
                    host.set_file_attributes(
                        &destination_path,
                        attributes,
                        Engine::PowerShell,
                        depth,
                    )?;
                }
                if let Some(mode) = host.file_mode(&source.path) {
                    host.set_file_mode(&destination_path, mode, Engine::PowerShell, depth)?;
                }
            }
            return Ok(Some(Value::String(destination_path)));
        }

        let source_root = filesystem_directory_root(&source.path, posix);
        let source_prefix = format!("{}{separator}", source_root.trim_end_matches(separator));
        let all_files = host
            .list_files(&source_root, Engine::PowerShell, depth)
            .into_iter()
            .filter(|path| normalize_filesystem_path(path, posix).starts_with(&source_prefix))
            .collect::<Vec<_>>();
        let is_directory = self.directories.contains_key(&source_root)
            || host.directory_exists(&source_root)
            || !all_files.is_empty();
        if !is_directory {
            let command = if move_item { "Move-Item" } else { "Copy-Item" };
            self.file_operation_error(
                format!("{command}: path not found: {}", source.path),
                arguments,
                host,
                depth,
            )?;
            return Ok(Some(Value::Null));
        }
        if !recurse {
            host.unsupported(
                Engine::PowerShell,
                depth,
                "Copy-Item and Move-Item require -Recurse for virtual directories",
            );
            return Ok(Some(Value::Null));
        }

        if let Err(error) = host.check_path_search(&destination.path) {
            let command = if move_item { "Move-Item" } else { "Copy-Item" };
            let message = match error {
                HostError::AccessDenied => {
                    format!("{command}: access denied: {}", destination.path)
                }
                HostError::NotDirectory => {
                    format!(
                        "{command}: path component is not a directory: {}",
                        destination.path
                    )
                }
                error => return Err(error.into()),
            };
            self.file_operation_error(message, arguments, host, depth)?;
            return Ok(Some(Value::Null));
        }

        let destination_root = if self.filesystem_directory_exists(&destination.path, host, depth) {
            format!(
                "{}{separator}{}",
                destination.path.trim_end_matches(separator),
                filesystem_leaf(&source_root, posix)
            )
        } else {
            normalize_filesystem_path(&destination.path, posix)
        };
        let normalized_destination = normalize_filesystem_path(&destination_root, posix);
        if move_item
            && (normalized_destination == source_root
                || normalized_destination.starts_with(&source_prefix))
        {
            return Err(PowerShellError::Evaluation(
                "cannot move a directory into itself".into(),
            ));
        }
        let limit = virtual_traversal_limit(host);
        let mut files_incomplete = all_files.len() > limit;
        if files_incomplete {
            host.record_resource_limit(
                Engine::PowerShell,
                depth,
                &format!("recursive virtual directory copy limited to {limit} files"),
            );
        }
        let mut files = all_files.into_iter().take(limit).collect::<Vec<_>>();
        let mut directories = self
            .directories
            .keys()
            .filter(|directory| **directory == source_root || directory.starts_with(&source_prefix))
            .cloned()
            .collect::<BTreeSet<_>>();
        directories.extend(
            host.list_directories(&source_root, Engine::PowerShell, depth)
                .into_iter()
                .filter(|directory| {
                    let normalized = normalize_filesystem_path(directory, posix);
                    normalized == source_root || normalized.starts_with(&source_prefix)
                })
                .map(|directory| normalize_filesystem_path(&directory, posix)),
        );
        directories.insert(source_root.clone());
        if directories.len() > host.limits().max_loop_iterations {
            host.record_resource_limit(
                Engine::PowerShell,
                depth,
                "virtual directory traversal limit reached",
            );
            return Ok(Some(Value::Null));
        }
        let command = if move_item { "Move-Item" } else { "Copy-Item" };
        let mut blocked = BTreeSet::new();
        let mut accessible = BTreeSet::new();
        for directory in directories {
            if has_blocked_ancestor_with_separator(&directory, &blocked, separator) {
                continue;
            }
            match host.access_directory_for_read(&directory, true) {
                Ok(_) => {
                    accessible.insert(directory);
                }
                Err(HostError::AccessDenied) => {
                    self.file_operation_error(
                        format!("{command}: access denied: {directory}"),
                        arguments,
                        host,
                        depth,
                    )?;
                    blocked.insert(directory);
                    files_incomplete = true;
                }
                Err(error) => return Err(error.into()),
            }
        }
        let directories = accessible;
        files.retain(|file| {
            !has_blocked_ancestor_with_separator(
                &normalize_filesystem_path(file, posix),
                &blocked,
                separator,
            )
        });
        for directory in &directories {
            let suffix = filesystem_relative_suffix(directory, &source_root);
            let target = format!("{destination_root}{suffix}");
            match host.create_directory(&target, Engine::PowerShell, depth) {
                Ok(()) => {}
                Err(HostError::NotDirectory) => {
                    let command = if move_item { "Move-Item" } else { "Copy-Item" };
                    self.file_operation_error(
                        format!("{command}: path component is not a directory: {target}"),
                        arguments,
                        host,
                        depth,
                    )?;
                    return Ok(Some(Value::Null));
                }
                Err(error) => return Err(error.into()),
            }
            self.directories.insert(target.clone(), target);
        }
        for file in &files {
            let normalized = normalize_filesystem_path(file, posix);
            let suffix = filesystem_relative_suffix(&normalized, &source_root);
            let target = format!("{destination_root}{suffix}");
            if move_item {
                finish_move(host, file, &target, depth)?;
            } else if let Some(bytes) =
                self.read_content_file("Copy-Item", file, arguments, host, depth)?
            {
                if !self.write_copy_file(&target, &bytes, arguments, host, depth)? {
                    continue;
                }
                if let Some(attributes) = host.file_attributes(file) {
                    host.set_file_attributes(&target, attributes, Engine::PowerShell, depth)?;
                }
                if let Some(mode) = host.file_mode(file) {
                    host.set_file_mode(&target, mode, Engine::PowerShell, depth)?;
                }
            }
        }
        for directory in directories.iter().rev() {
            let suffix = filesystem_relative_suffix(directory, &source_root);
            let target = format!("{destination_root}{suffix}");
            if let Some(attributes) = host.directory_attributes(directory) {
                host.set_directory_attributes(&target, attributes, Engine::PowerShell, depth)?;
            }
            if let Some(mode) = host.directory_mode(directory) {
                host.set_directory_mode(&target, mode, Engine::PowerShell, depth)?;
            }
        }
        if move_item && !files_incomplete {
            for directory in directories.iter().rev() {
                if !host.directory_exists(directory)
                    || host.delete_directory(directory, false, Engine::PowerShell, depth)
                {
                    self.directories.remove(directory);
                }
            }
        }
        Ok(Some(Value::String(destination_root)))
    }

    fn write_copy_file(
        &mut self,
        path: &str,
        bytes: &[u8],
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<bool, PowerShellError> {
        match host.write_file(path, bytes, false, Engine::PowerShell, depth) {
            Ok(()) => Ok(true),
            Err(HostError::AccessDenied) => {
                self.file_operation_error(
                    format!("Copy-Item: access denied: {path}"),
                    arguments,
                    host,
                    depth,
                )?;
                Ok(false)
            }
            Err(HostError::NotDirectory) => {
                self.file_operation_error(
                    format!("Copy-Item: path component is not a directory: {path}"),
                    arguments,
                    host,
                    depth,
                )?;
                Ok(false)
            }
            Err(error) => Err(error.into()),
        }
    }

    fn filesystem_directory_exists(&self, path: &str, host: &mut dyn Host, depth: usize) -> bool {
        let posix =
            host.platform() != emulator_core::HostPlatform::Windows && path.starts_with('/');
        let separator = if posix { '/' } else { '\\' };
        let normalized = filesystem_directory_root(path, posix);
        if self.directories.contains_key(&normalized) {
            return true;
        }
        if host.directory_exists(&normalized) {
            return true;
        }
        let prefix = format!("{}{separator}", normalized.trim_end_matches(separator));
        host.list_files(&normalized, Engine::PowerShell, depth)
            .iter()
            .any(|file| normalize_filesystem_path(file, posix).starts_with(&prefix))
    }
}

fn signature_source_name(source: &str) -> String {
    let source = source.trim().trim_matches(['\'', '"']);
    if source.rsplit_once('.').is_some() {
        source.into()
    } else {
        format!("content.{}", source.trim_start_matches('.'))
    }
}

fn signature_extension_supported(name: &str) -> bool {
    name.rsplit_once('.')
        .is_some_and(|(_, extension)| script_signature_extension_supported(extension))
}

fn authenticode_error(path: &str, status: &str, message: &str) -> Value {
    Value::Map(
        [
            ("Path".into(), Value::String(path.into())),
            ("Status".into(), Value::String(status.into())),
            ("StatusMessage".into(), Value::String(message.into())),
            ("SignatureType".into(), Value::String("None".into())),
            ("IsOSBinary".into(), Value::Bool(false)),
            ("SignerCertificate".into(), Value::Null),
            ("TimeStamperCertificate".into(), Value::Null),
            ("ContentDigestValid".into(), Value::Null),
            ("CmsMessageDigestValid".into(), Value::Null),
            ("CryptographicSignatureValid".into(), Value::Null),
            ("CertificateChainValid".into(), Value::Null),
            ("TimestampCryptographicValid".into(), Value::Null),
            ("TrustStatus".into(), Value::String("NotEvaluated".into())),
            ("Issues".into(), Value::Array(Vec::new())),
        ]
        .into_iter()
        .collect(),
    )
}

fn authenticode_status(
    inspection: &ScriptSignatureInspection,
) -> (&'static str, String, &'static str) {
    match inspection.status {
        ScriptSignatureStatus::NotPresent => (
            "NotSigned",
            "The file is not digitally signed.".into(),
            "None",
        ),
        ScriptSignatureStatus::CryptographicallyValid => (
            "Valid",
            "The Authenticode content digest and signer signature are valid; certificate trust was not evaluated.".into(),
            "Authenticode",
        ),
        ScriptSignatureStatus::IntegrityValid => (
            "UnknownError",
            "The Authenticode content digest is valid, but signer verification is unavailable.".into(),
            "Authenticode",
        ),
        ScriptSignatureStatus::Invalid
            if inspection.content_digest_valid == Some(false) =>
        {
            (
                "HashMismatch",
                "The file contents have changed since the signature was applied.".into(),
                "Authenticode",
            )
        }
        ScriptSignatureStatus::Invalid => (
            "UnknownError",
            if inspection.issues.is_empty() {
                "The Authenticode signature is malformed or cryptographically invalid.".into()
            } else {
                inspection.issues.join("; ")
            },
            "Authenticode",
        ),
        ScriptSignatureStatus::Unsupported => (
            "NotSupportedFileFormat",
            if inspection.issues.is_empty() {
                "The file format or signature algorithm is not supported.".into()
            } else {
                inspection.issues.join("; ")
            },
            "None",
        ),
        ScriptSignatureStatus::Limited => (
            "UnknownError",
            if inspection.issues.is_empty() {
                "Authenticode verification stopped at a configured inspection limit.".into()
            } else {
                inspection.issues.join("; ")
            },
            "Authenticode",
        ),
        ScriptSignatureStatus::Parsed => (
            "UnknownError",
            "The Authenticode signature was parsed but not fully validated.".into(),
            "Authenticode",
        ),
    }
}

fn authenticode_value(path: &str, inspection: &ScriptSignatureInspection) -> Value {
    let (status, message, signature_type) = authenticode_status(inspection);
    Value::Map(
        [
            ("Path".into(), Value::String(path.into())),
            ("Status".into(), Value::String(status.into())),
            ("StatusMessage".into(), Value::String(message)),
            ("SignatureType".into(), Value::String(signature_type.into())),
            ("IsOSBinary".into(), Value::Bool(false)),
            (
                "SignerCertificate".into(),
                certificate_value(inspection.signers.first()),
            ),
            (
                "TimeStamperCertificate".into(),
                certificate_value(inspection.timestamp.signers.first()),
            ),
            (
                "ContentDigestValid".into(),
                optional_bool(inspection.content_digest_valid),
            ),
            (
                "CmsMessageDigestValid".into(),
                optional_bool(inspection.cms_message_digest_valid),
            ),
            (
                "CryptographicSignatureValid".into(),
                optional_bool(inspection.cryptographic_signature_valid),
            ),
            (
                "CertificateChainValid".into(),
                optional_bool(inspection.certificate_chain_valid),
            ),
            (
                "TimestampCryptographicValid".into(),
                optional_bool(inspection.timestamp.cryptographic_valid),
            ),
            ("TrustStatus".into(), Value::String("NotEvaluated".into())),
            (
                "DigestAlgorithm".into(),
                inspection
                    .digest_algorithm
                    .clone()
                    .map_or(Value::Null, Value::String),
            ),
            (
                "Encoding".into(),
                Value::String(format!("{:?}", inspection.encoding)),
            ),
            (
                "SignatureBlockStyle".into(),
                Value::String(format!("{:?}", inspection.block_style)),
            ),
            (
                "Timestamp".into(),
                inspection
                    .timestamp
                    .signing_time
                    .clone()
                    .map_or(Value::Null, Value::String),
            ),
            (
                "Issues".into(),
                Value::Array(
                    inspection
                        .issues
                        .iter()
                        .cloned()
                        .map(Value::String)
                        .collect(),
                ),
            ),
        ]
        .into_iter()
        .collect(),
    )
}

fn certificate_value(signer: Option<&ScriptSigner>) -> Value {
    signer.map_or(Value::Null, |signer| {
        Value::Map(
            [
                ("__type".into(), Value::String("X509Certificate2".into())),
                ("Subject".into(), Value::String(signer.subject.clone())),
                ("Issuer".into(), Value::String(signer.issuer.clone())),
                (
                    "SerialNumber".into(),
                    Value::String(signer.serial_number.clone()),
                ),
                (
                    "Thumbprint".into(),
                    signer
                        .sha256_thumbprint
                        .as_ref()
                        .map_or(Value::Null, |thumbprint| {
                            Value::String(thumbprint.to_ascii_uppercase())
                        }),
                ),
                (
                    "DigestAlgorithm".into(),
                    Value::String(signer.digest_algorithm.clone()),
                ),
                (
                    "SignatureAlgorithm".into(),
                    Value::String(signer.signature_algorithm.clone()),
                ),
                (
                    "SigningTime".into(),
                    signer
                        .signing_time
                        .clone()
                        .map_or(Value::Null, Value::String),
                ),
            ]
            .into_iter()
            .collect(),
        )
    })
}

fn optional_bool(value: Option<bool>) -> Value {
    value.map_or(Value::Null, Value::Bool)
}

fn wildcard_patterns(arguments: &[String], name: &str) -> Vec<String> {
    named_or_positional(arguments, &[name], usize::MAX)
        .map(|patterns| {
            patterns
                .trim()
                .trim_start_matches("@(")
                .trim_end_matches(')')
                .split(',')
                .map(|pattern| pattern.trim().trim_matches(['\'', '"']).to_owned())
                .filter(|pattern| !pattern.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn add_filesystem_ancestors(
    entries: &mut BTreeMap<String, bool>,
    root: &str,
    path: &str,
    posix: bool,
) {
    let path = if posix {
        emulator_core::normalize_posix_path(path)
    } else {
        normalize_windows_path(path)
    };
    let separator = if posix { '/' } else { '\\' };
    let prefix = format!("{}{separator}", root.trim_end_matches(separator));
    let Some(remainder) = path.strip_prefix(&prefix) else {
        return;
    };
    let mut current = root.trim_end_matches(separator).to_owned();
    let mut components = remainder.split(separator).peekable();
    while let Some(component) = components.next() {
        if components.peek().is_none() {
            break;
        }
        current.push(separator);
        current.push_str(component);
        entries.insert(current.clone(), true);
    }
}

fn normalize_filesystem_path(path: &str, posix: bool) -> String {
    if posix {
        emulator_core::normalize_posix_path(path)
    } else {
        normalize_windows_path(path)
    }
}

fn filesystem_directory_root(path: &str, posix: bool) -> String {
    let normalized = normalize_filesystem_path(path, posix);
    if posix && normalized == "/" {
        normalized
    } else {
        let separator = if posix { '/' } else { '\\' };
        normalized.trim_end_matches(separator).to_owned()
    }
}

fn filesystem_relative_suffix<'a>(path: &'a str, root: &str) -> &'a str {
    if root == "/" {
        path
    } else {
        path.strip_prefix(root).unwrap_or_default()
    }
}

fn filesystem_leaf(path: &str, posix: bool) -> &str {
    let separator = if posix { '/' } else { '\\' };
    path.trim_end_matches(separator)
        .rsplit(separator)
        .next()
        .unwrap_or(path)
}

fn virtual_traversal_limit(host: &dyn Host) -> usize {
    host.limits()
        .max_virtual_files
        .min(host.limits().max_loop_iterations)
}
