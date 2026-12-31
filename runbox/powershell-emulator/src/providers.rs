use super::{
    find_switch, named_or_positional, wildcard_regex, Engine, EventKind, FunctionDefinition, Host,
    PowerShellEmulator, PowerShellError, ProcessIntent, TraceEvent, Value,
};
use crate::parser::ParsedSource;
use crate::provider_paths::{
    add_filesystem_child, display_provider_path, item_base, join_provider_path, member_bool,
    member_string, named_value_item, parent_path, positional_argument, provider_name,
    registry_property_path, sorted_named_values, Provider, ProviderPath,
};
use emulator_core::{normalize_windows_path, HostError};
use std::collections::{BTreeMap, BTreeSet};

mod authenticode;
mod copy;
mod dispatch;
mod enumeration;
mod location;

pub(crate) enum ProviderDispatch {
    NotHandled,
    Handled(Option<Value>),
}

fn stream_item(path: &str, name: &str, size: usize) -> Value {
    let mut properties = BTreeMap::new();
    properties.insert("FileName".into(), Value::String(path.into()));
    properties.insert("Stream".into(), Value::String(name.into()));
    properties.insert(
        "Length".into(),
        Value::Number(i64::try_from(size).unwrap_or(i64::MAX)),
    );
    Value::Map(properties)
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
    ) -> Result<Option<Value>, PowerShellError> {
        let target = self.resolve_provider_path(path);
        let item = match target.provider {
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
                    let size = match host.virtual_file_size(&target.path) {
                        Some(size) => Some(size),
                        None => host
                            .try_read_file(&target.path, Engine::PowerShell, depth)?
                            .map(|bytes| bytes.len()),
                    };
                    size.map(|size| Self::file_item(&target.path, size, false))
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
        };
        Ok(item)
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
        Ok(self.get_provider_item(path, host, depth)?.or(Some(value)))
    }

    fn get_provider_streams(
        &mut self,
        path: &str,
        pattern: &str,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Value, PowerShellError> {
        let target = self.resolve_provider_path(path);
        let result = if target.provider == Provider::FileSystem {
            host.list_alternate_streams_reserved(&target.path, depth)
        } else {
            Err(HostError::UnsupportedOperation)
        };
        let (names, _reservation) = match result {
            Ok(Some(names)) => names,
            Ok(None) | Err(HostError::NotFound) => {
                self.file_operation_error(
                    format!("Get-Item: path not found: {}", target.path),
                    arguments,
                    host,
                    depth,
                )?;
                return Ok(Value::Null);
            }
            Err(
                HostError::AccessDenied
                | HostError::NotDirectory
                | HostError::UnsupportedPlatform
                | HostError::UnsupportedOperation,
            ) => {
                self.file_operation_error(
                    format!(
                        "Get-Item: named stream operation unavailable: {}",
                        target.path
                    ),
                    arguments,
                    host,
                    depth,
                )?;
                return Ok(Value::Null);
            }
            Err(error) => return Err(error.into()),
        };
        let Some(matcher) = wildcard_regex(pattern, false) else {
            return Ok(Value::Array(Vec::new()));
        };
        let mut streams = Vec::new();
        if matcher.is_match(":$DATA") {
            if let Some(size) = host.virtual_file_size(&target.path) {
                streams.push(stream_item(&target.path, ":$DATA", size));
            }
        }
        for name in names {
            if matcher.is_match(&name) {
                if let Some(size) = host.alternate_stream_size(&target.path, &name)? {
                    streams.push(stream_item(&target.path, &name, size));
                }
            }
        }
        if streams.is_empty() {
            self.file_operation_error(
                format!("Get-Item: stream not found: {}:{pattern}", target.path),
                arguments,
                host,
                depth,
            )?;
        }
        Ok(Value::Array(streams))
    }

    fn clear_provider_stream(
        &mut self,
        target: &ProviderPath,
        name: &str,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<(), PowerShellError> {
        let result = if target.provider == Provider::FileSystem {
            match host.alternate_stream_size(&target.path, name) {
                Ok(Some(_)) => {
                    host.set_alternate_stream(&target.path, name, b"", Engine::PowerShell, depth)
                }
                Ok(None) => Ok(false),
                Err(error) => Err(error),
            }
        } else {
            Err(HostError::UnsupportedOperation)
        };
        let reason = match result {
            Ok(true) => return Ok(()),
            Ok(false) | Err(HostError::NotFound) => "stream or path not found",
            Err(HostError::AccessDenied) => "access denied",
            Err(HostError::NotDirectory) => "path component is not a directory",
            Err(HostError::InvalidAlternateStreamName) => "invalid stream name",
            Err(HostError::UnsupportedPlatform | HostError::UnsupportedOperation) => {
                "named stream operation unsupported"
            }
            Err(error) => return Err(error.into()),
        };
        self.file_operation_error(
            format!("Clear-Content: {reason}: {}:{name}", target.path),
            arguments,
            host,
            depth,
        )
    }

    fn remove_provider_stream(
        &mut self,
        path: &str,
        name: &str,
        recurse: bool,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<bool, PowerShellError> {
        let target = self.resolve_provider_path(path);
        let result = if target.provider != Provider::FileSystem || recurse {
            Err(HostError::UnsupportedOperation)
        } else {
            host.remove_alternate_stream(&target.path, name, Engine::PowerShell, depth)
        };
        let reason = match result {
            Ok(true) => return Ok(true),
            Ok(false) | Err(HostError::NotFound) => "stream or path not found",
            Err(HostError::AccessDenied) => "access denied",
            Err(HostError::NotDirectory) => "path component is not a directory",
            Err(HostError::InvalidAlternateStreamName) => "invalid stream name",
            Err(HostError::UnsupportedPlatform | HostError::UnsupportedOperation) => {
                "named stream operation unsupported"
            }
            Err(error) => return Err(error.into()),
        };
        self.file_operation_error(
            format!("Remove-Item: {reason}: {}:{name}", target.path),
            arguments,
            host,
            depth,
        )?;
        Ok(false)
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
    ) -> Result<Option<Value>, PowerShellError> {
        let target = self.resolve_provider_path(path);
        if target.provider != Provider::Registry {
            return self.get_provider_item(path, host, depth);
        }
        let mut properties = item_base("Registry", &target.path);
        if let Some(name) = name {
            let property_path = registry_property_path(&target.path, name);
            let Some(value) = host.read_registry(&property_path, Engine::PowerShell, depth) else {
                return Ok(None);
            };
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
        Ok(Some(Value::Map(properties)))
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
            return self.get_provider_item(path, host, depth);
        }
        self.set_provider_item(path, value, host, depth)
    }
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
