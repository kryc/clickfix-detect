use super::{
    filesystem_directory_root, filesystem_leaf, filesystem_relative_suffix,
    has_blocked_ancestor_with_separator, normalize_filesystem_path, virtual_traversal_limit,
    Engine, Host, HostError, PowerShellEmulator, PowerShellError, Provider, Value,
};
use std::collections::BTreeSet;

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

impl PowerShellEmulator {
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
        if matches!(
            host.check_path_search(&source.path),
            Err(HostError::NotFound)
        ) {
            let command = if move_item { "Move-Item" } else { "Copy-Item" };
            self.file_operation_error(
                format!("{command}: path not found: {}", source.path),
                arguments,
                host,
                depth,
            )?;
            return Ok(Some(Value::Null));
        }
        let posix =
            host.platform() != emulator_core::HostPlatform::Windows && source.path.starts_with('/');
        let separator = if posix { '/' } else { '\\' };
        let move_source = move_item
            && host.can_search_path(&source.path)
            && (host.is_symbolic_link(&source.path)
                || host.virtual_file_size(&source.path).is_some());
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
            if matches!(
                host.check_path_search(&destination.path),
                Err(HostError::NotFound)
            ) {
                let command = if move_item { "Move-Item" } else { "Copy-Item" };
                self.file_operation_error(
                    format!("{command}: path not found: {}", destination.path),
                    arguments,
                    host,
                    depth,
                )?;
                return Ok(Some(Value::Null));
            }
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
                emulator_core::copy_file_alternate_streams(
                    host,
                    &source.path,
                    &destination_path,
                    Engine::PowerShell,
                    depth,
                )?;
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
        if !recurse && !move_item {
            host.unsupported(
                Engine::PowerShell,
                depth,
                "Copy-Item requires -Recurse for virtual directories",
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
                HostError::NotFound => {
                    format!("{command}: path not found: {}", destination.path)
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
        if move_item
            && (self.filesystem_directory_exists(&destination_root, host, depth)
                || host.virtual_file_size(&destination_root).is_some()
                || host.is_symbolic_link(&destination_root))
        {
            self.file_operation_error(
                format!("Move-Item: destination already exists: {destination_root}"),
                arguments,
                host,
                depth,
            )?;
            return Ok(Some(Value::Null));
        }
        if move_item {
            match host.move_directory(&source.path, &destination_root, Engine::PowerShell, depth) {
                Ok(true) => {
                    self.update_moved_directories(
                        &source_root,
                        &source_prefix,
                        &normalized_destination,
                    );
                    return Ok(Some(Value::String(destination_root)));
                }
                Ok(false) | Err(HostError::UnsupportedOperation) => {}
                Err(HostError::AccessDenied) => {
                    self.file_operation_error(
                        format!("Move-Item: access denied: {source_root}"),
                        arguments,
                        host,
                        depth,
                    )?;
                    return Ok(Some(Value::Null));
                }
                Err(error) => return Err(error.into()),
            }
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
                Err(HostError::NotDirectory) => {
                    self.file_operation_error(
                        format!("{command}: not a directory: {directory}"),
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
            if move_item {
                emulator_core::copy_file_alternate_streams(
                    host,
                    directory,
                    &target,
                    Engine::PowerShell,
                    depth,
                )?;
            }
            self.directories.insert(target.clone(), target);
        }
        if move_item {
            let links = host
                .list_symbolic_links(&source_root, Engine::PowerShell, depth)
                .into_iter()
                .filter(|link| {
                    let normalized = normalize_filesystem_path(link, posix);
                    normalized.starts_with(&source_prefix)
                        && !has_blocked_ancestor_with_separator(&normalized, &blocked, separator)
                })
                .collect::<Vec<_>>();
            if links.len() > limit {
                files_incomplete = true;
                host.record_resource_limit(
                    Engine::PowerShell,
                    depth,
                    "recursive virtual directory move exceeded link limit",
                );
            }
            for link in links.into_iter().take(limit) {
                let normalized = normalize_filesystem_path(&link, posix);
                let suffix = filesystem_relative_suffix(&normalized, &source_root);
                finish_move(host, &link, &format!("{destination_root}{suffix}"), depth)?;
            }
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
                emulator_core::copy_file_alternate_streams(
                    host,
                    file,
                    &target,
                    Engine::PowerShell,
                    depth,
                )?;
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
            Err(HostError::NotFound) => {
                self.file_operation_error(
                    format!("Copy-Item: path not found: {path}"),
                    arguments,
                    host,
                    depth,
                )?;
                Ok(false)
            }
            Err(error) => Err(error.into()),
        }
    }

    fn update_moved_directories(&mut self, source: &str, prefix: &str, destination: &str) {
        let paths = self
            .directories
            .keys()
            .filter(|path| path.as_str() == source || path.starts_with(prefix))
            .map(|path| format!("{destination}{}", &path[source.len()..]))
            .collect::<Vec<_>>();
        self.directories
            .retain(|path, _| path != source && !path.starts_with(prefix));
        self.directories
            .insert(destination.to_owned(), destination.to_owned());
        for path in paths {
            self.directories.insert(path.clone(), path);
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
