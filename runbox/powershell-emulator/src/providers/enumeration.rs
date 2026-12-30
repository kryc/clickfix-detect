use super::{
    add_filesystem_ancestors, add_filesystem_child, find_switch,
    has_blocked_ancestor_with_separator, item_base, member_bool, member_string,
    named_or_positional, named_value_item, normalize_windows_path, sorted_named_values,
    virtual_traversal_limit, wildcard_patterns, wildcard_regex, BTreeMap, BTreeSet, Engine,
    EventKind, Host, HostError, PowerShellEmulator, PowerShellError, Provider, TraceEvent, Value,
};

fn rebase_child(path: String, physical_root: &str, root: &str, separator: char) -> Option<String> {
    if physical_root == root {
        return Some(path);
    }
    let prefix = format!("{}{separator}", physical_root.trim_end_matches(separator));
    let suffix = path.strip_prefix(&prefix)?;
    Some(format!(
        "{}{separator}{suffix}",
        root.trim_end_matches(separator)
    ))
}

fn add_symbolic_link_children(
    entries: &mut BTreeMap<String, bool>,
    root: &str,
    physical_root: &str,
    recurse: bool,
    posix: bool,
    host: &mut dyn Host,
    depth: usize,
) {
    let separator = if posix { '/' } else { '\\' };
    for link in host.list_symbolic_links(physical_root, Engine::PowerShell, depth) {
        let directory = host.directory_exists(&link);
        let Some(link) = rebase_child(link, physical_root, root, separator) else {
            continue;
        };
        add_filesystem_child(entries, root, &link, directory, recurse, posix);
    }
}

fn filesystem_roots(
    path: &str,
    host: &dyn Host,
) -> Result<Option<(String, String, bool)>, PowerShellError> {
    let posix = host.platform() != emulator_core::HostPlatform::Windows && path.starts_with('/');
    let separator = if posix { '/' } else { '\\' };
    let normalize = |path: &str| {
        let value = if posix {
            emulator_core::normalize_posix_path(path)
        } else {
            normalize_windows_path(path)
        };
        if value == "/" {
            value
        } else {
            value.trim_end_matches(separator).to_owned()
        }
    };
    let resolved = match host.resolve_symbolic_links(path) {
        Ok(path) => path,
        Err(HostError::NotFound) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    Ok(Some((normalize(path), normalize(&resolved), posix)))
}

impl PowerShellEmulator {
    pub(super) fn get_provider_children(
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
        let Some((root, physical_root, posix)) = filesystem_roots(path, host)? else {
            return Ok(Vec::new());
        };
        let separator = if posix { '/' } else { '\\' };
        let mut entries = BTreeMap::<String, bool>::new();
        for file in host.list_files(&physical_root, Engine::PowerShell, depth) {
            let Some(file) = rebase_child(file, &physical_root, &root, separator) else {
                continue;
            };
            if recurse {
                add_filesystem_ancestors(&mut entries, &root, &file, posix);
            }
            add_filesystem_child(&mut entries, &root, &file, false, recurse, posix);
        }
        for directory in self.directories.values() {
            add_filesystem_child(&mut entries, &root, directory, true, recurse, posix);
        }
        for directory in host.list_directories(&physical_root, Engine::PowerShell, depth) {
            let Some(directory) = rebase_child(directory, &physical_root, &root, separator) else {
                continue;
            };
            add_filesystem_child(&mut entries, &root, &directory, true, recurse, posix);
        }
        add_symbolic_link_children(
            &mut entries,
            &root,
            &physical_root,
            recurse,
            posix,
            host,
            depth,
        );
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
            if directory && recurse && !host.is_symbolic_link(&path) {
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
                    Err(HostError::NotDirectory) => {
                        self.file_operation_error(
                            format!("Get-ChildItem: not a directory: {path}"),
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
            } else if let Some(size) = host.virtual_file_size(&path) {
                size
            } else {
                host.try_read_file(&path, Engine::PowerShell, depth)?
                    .map_or(0, |bytes| bytes.len())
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
}
