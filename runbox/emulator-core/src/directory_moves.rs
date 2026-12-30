use crate::virtual_host::read_file_staging;
use crate::{
    content, probe_format, script_extension_supported, Engine, EventKind, Host, HostError,
    Observable, ObservableKind, TraceEvent, VirtualHost,
};

struct DirectoryMovePath {
    old: String,
    new: String,
    display: String,
    denied: Option<String>,
}

struct FileMovePath {
    old: String,
    ids_key: String,
    display_key: String,
    display: String,
    link: String,
    observable: String,
    canonical: Option<(String, String, String)>,
    promote: bool,
    binary_inspection: bool,
    script_inspection: bool,
    cached_digest: Option<String>,
    inspection_bytes: Option<(Vec<u8>, crate::memory::MemoryReservation)>,
}

struct LinkMovePath {
    old: String,
    new: String,
    typed: Option<String>,
}

fn join_move_path(prefix: &str, suffix: &str) -> Result<String, std::collections::TryReserveError> {
    let mut path = String::new();
    path.try_reserve_exact(prefix.len().saturating_add(suffix.len()))?;
    path.push_str(prefix);
    path.push_str(suffix);
    Ok(path)
}

fn windows_volume(path: &str) -> Option<&str> {
    if let Some(unc) = path.strip_prefix("\\\\") {
        let server_end = unc.find('\\')?;
        let share = &unc[server_end + 1..];
        let share_end = share.find('\\').unwrap_or(share.len());
        return path.get(..2 + server_end + 1 + share_end);
    }
    (path.as_bytes().get(1) == Some(&b':'))
        .then(|| path.get(..2))
        .flatten()
}

impl VirtualHost {
    pub(super) fn move_directory_impl(
        &mut self,
        source: &str,
        destination: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        self.reject_stream_path(source)?;
        self.reject_stream_path(destination)?;
        let source = self.resolve_symbolic_link_path(source, false)?;
        let destination = self.resolve_symbolic_link_path(destination, false)?;
        let key = self.normalize_path(&source);
        let destination_key = self.normalize_path(&destination);
        if key != destination_key {
            return self.move_directory_tree(
                &source,
                &key,
                &destination,
                &destination_key,
                engine,
                depth,
            );
        }
        if self.move_permission_denied(&source, &destination) {
            return Err(HostError::AccessDenied);
        }
        let Some(directory) = self.directories.get(&key) else {
            return Ok(false);
        };
        if self.parent_directory_key(&key).as_deref() == Some(&key) {
            return Ok(false);
        }
        if self.platform != crate::HostPlatform::Windows {
            return Ok(true);
        }
        let old_display = directory.display_path.clone();
        let new_display = self.display_path(&destination);
        if old_display == new_display {
            return Ok(true);
        }
        if old_display.len() != new_display.len() {
            return Err(HostError::UnsupportedOperation);
        }
        let prefix = format!("{}\\", key.trim_end_matches('\\'));
        let under = |path: &str| path == key || path.starts_with(&prefix);
        let compatible = |display: &str| display.starts_with(&old_display);
        if self
            .directories
            .iter()
            .any(|(path, entry)| under(path) && !compatible(&entry.display_path))
            || self
                .file_display_paths_by_path
                .iter()
                .any(|(path, display)| under(path) && !compatible(display))
            || self
                .files
                .iter()
                .any(|(path, file)| under(path) && !compatible(&file.display_path))
        {
            return Err(HostError::UnsupportedOperation);
        }
        for (path, directory) in &mut self.directories {
            if under(path) {
                directory
                    .display_path
                    .replace_range(..old_display.len(), &new_display);
                directory.baseline = false;
            }
        }
        for (path, display) in &mut self.file_display_paths_by_path {
            if under(path) {
                display.replace_range(..old_display.len(), &new_display);
            }
        }
        for (path, file) in &mut self.files {
            if under(path) {
                file.display_path
                    .replace_range(..old_display.len(), &new_display);
            }
        }
        self.mark_parent_directory_modified(&key);
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileDelete,
                "renamed virtual directory",
            )
            .with_data("path", key)
            .with_data("found", "true")
            .with_data("entry_type", "directory")
            .with_data("destination", new_display),
        );
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    fn move_directory_tree(
        &mut self,
        source: &str,
        source_key: &str,
        destination: &str,
        destination_key: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        if self.platform == crate::HostPlatform::Windows
            && (windows_volume(source_key).is_none()
                || windows_volume(source_key) != windows_volume(destination_key))
        {
            return Err(HostError::UnsupportedOperation);
        }
        if !self.existing_posix_parents(source)? || !self.existing_posix_parents(destination)? {
            return Ok(false);
        }
        if self.parent_is_file(source) || self.parent_is_file(destination) {
            return Err(HostError::NotDirectory);
        }
        if self.move_permission_denied(source, destination) {
            return Err(HostError::AccessDenied);
        }
        if !self.directories.contains_key(source_key) {
            return Ok(false);
        }
        if self.parent_directory_key(source_key).as_deref() == Some(source_key) {
            return Ok(false);
        }
        if self.directories.contains_key(destination_key)
            || self.is_file_path(destination_key)
            || self.symbolic_links.contains_key(destination_key)
        {
            return Err(HostError::AlreadyExists);
        }
        let Some(parent) = self.parent_directory_key(destination_key) else {
            return Err(HostError::UnsupportedOperation);
        };
        if !self.directories.contains_key(&parent) {
            return Ok(false);
        }
        let separator = self.path_separator();
        let prefix = format!("{}{separator}", source_key.trim_end_matches(separator));
        if destination_key.starts_with(&prefix) {
            return Err(HostError::UnsupportedOperation);
        }
        let (plan, _reservation) = self.stage_directory_tree_move(
            source_key,
            destination,
            destination_key,
            &prefix,
            engine,
            depth,
        )?;
        let (files, _file_reservation) = self.stage_directory_file_move(
            source_key,
            destination,
            destination_key,
            &prefix,
            engine,
            depth,
        )?;
        let (links, _link_staging, link_paths) =
            self.stage_directory_link_move(source_key, destination_key, &prefix, engine, depth)?;
        for path in plan {
            let mut directory = self
                .directories
                .remove(&path.old)
                .expect("source directory exists");
            directory.display_path = path.display;
            directory.baseline = false;
            self.directories.insert(path.new, directory);
            if self.denied_search_directories.remove(&path.old) {
                self.denied_search_directories
                    .insert(path.denied.expect("denied path staged"));
            }
        }
        self.commit_directory_file_move(files, engine, depth);
        self.commit_directory_link_move(links, link_paths);
        self.mark_parent_directory_modified(source_key);
        self.mark_parent_directory_modified(destination_key);
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileDelete,
                "moved virtual directory",
            )
            .with_data("path", source_key)
            .with_data("found", "true")
            .with_data("entry_type", "directory")
            .with_data("destination", destination_key),
        );
        Ok(true)
    }

    fn commit_directory_link_move(
        &mut self,
        links: Vec<LinkMovePath>,
        link_paths: crate::memory::MemoryReservation,
    ) {
        for path in links {
            let target = self
                .symbolic_links
                .remove(&path.old)
                .expect("source symbolic link exists");
            self.symbolic_link_index.remove(&path.old);
            self.symbolic_link_index.insert(&path.new);
            self.symbolic_links.insert(path.new, target);
            let old_len = path.old.len();
            if let Some(typed) = path.typed {
                let kind = self
                    .windows_symbolic_link_types
                    .remove(&path.old)
                    .expect("source symbolic link type exists");
                self.windows_symbolic_link_types.insert(typed, kind);
                self.memory_budget.release_retained(old_len);
            }
            self.memory_budget.release_retained(old_len);
        }
        self.memory_budget.retain(link_paths);
    }

    fn commit_directory_file_move(
        &mut self,
        files: Vec<FileMovePath>,
        engine: Engine,
        depth: usize,
    ) {
        for path in files {
            let id = self
                .file_ids_by_path
                .remove(&path.old)
                .expect("source file entry exists");
            self.file_ids_by_path.insert(path.ids_key, id);
            self.file_display_paths_by_path.remove(&path.old);
            self.file_display_paths_by_path
                .insert(path.display_key, path.display);
            let links = self
                .file_links_by_id
                .get_mut(&id)
                .expect("file links exist");
            links.remove(&path.old);
            links.insert(path.link);
            if let Some((storage_key, canonical_path, display)) = path.canonical {
                let mut file = self.files.remove(&path.old).expect("file data exists");
                file.display_path = display;
                if path.promote {
                    file.baseline = false;
                    self.retained_file_count += 1;
                    self.retained_file_bytes += file.content.len();
                }
                self.files.insert(storage_key, file);
                self.file_paths_by_id.insert(id, canonical_path);
            }
            if let Some((bytes, _reservation)) = path.inspection_bytes {
                let binary = path
                    .binary_inspection
                    .then(|| self.inspect_binary_bytes(&path.observable, &bytes, engine, depth));
                let script = path.script_inspection.then(|| {
                    self.inspect_script_signature_bytes(&path.observable, &bytes, engine, depth)
                });
                let file = self
                    .file_at_mut(&path.observable)
                    .expect("moved file exists");
                if let Some(binary) = binary {
                    file.binary_inspection_sha256 = binary;
                }
                if let Some(script) = script {
                    file.script_signature_sha256 = script;
                }
            } else if path.binary_inspection || path.script_inspection {
                self.reuse_directory_file_inspections(
                    &path.observable,
                    path.binary_inspection,
                    path.script_inspection,
                    path.cached_digest.as_deref().expect("cached digest exists"),
                    engine,
                    depth,
                );
            }
            self.add_observable(Observable {
                kind: ObservableKind::FilePath,
                value: path.observable,
                source: format!("{engine:?} directory move"),
                depth,
            });
        }
    }

    fn reuse_directory_file_inspections(
        &mut self,
        path: &str,
        binary_inspection: bool,
        script_inspection: bool,
        sha256: &str,
        engine: Engine,
        depth: usize,
    ) {
        if binary_inspection {
            let reused = self.reuse_binary_inspection(sha256, path, engine, depth);
            debug_assert!(reused);
        }
        if script_inspection {
            let reused = self.reuse_script_inspection(sha256, path, engine, depth);
            debug_assert!(reused);
        }
        let file = self.file_at_mut(path).expect("moved file exists");
        if binary_inspection {
            file.binary_inspection_sha256 = Some(sha256.to_owned());
        }
        if script_inspection {
            file.script_signature_sha256 = Some(sha256.to_owned());
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn stage_directory_tree_move(
        &mut self,
        source_key: &str,
        destination: &str,
        destination_key: &str,
        prefix: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<(Vec<DirectoryMovePath>, crate::memory::MemoryReservation), HostError> {
        let source_display = &self.directories[source_key].display_path;
        let destination_display = self.display_path(destination);
        let directories = self
            .directories
            .iter()
            .filter(|(path, _)| path.as_str() == source_key || path.starts_with(prefix));
        if directories
            .clone()
            .any(|(_, directory)| !directory.display_path.starts_with(source_display))
        {
            return Err(HostError::UnsupportedOperation);
        }
        let (count, allocation) =
            directories
                .clone()
                .fold((0usize, 0usize), |(count, bytes), (path, directory)| {
                    let suffix = path.len().saturating_sub(source_key.len());
                    let display_suffix = directory
                        .display_path
                        .len()
                        .saturating_sub(source_display.len());
                    let new_len = destination_key.len().saturating_add(suffix);
                    let display_len = destination_display.len().saturating_add(display_suffix);
                    (
                        count.saturating_add(1),
                        bytes
                            .saturating_add(std::mem::size_of::<DirectoryMovePath>())
                            .saturating_add(path.len())
                            .saturating_add(new_len.saturating_mul(2))
                            .saturating_add(display_len),
                    )
                });
        if count > self.limits.max_loop_iterations {
            return Err(HostError::UnsupportedOperation);
        }
        let Ok(reservation) = self.memory_budget.reserve(allocation) else {
            self.record_limit(
                engine,
                depth,
                "directory move exceeds accounted memory limit",
            );
            return Err(HostError::MemoryLimit);
        };
        let mut plan = Vec::new();
        let staged = (|| {
            plan.try_reserve_exact(count)?;
            for (path, directory) in directories {
                let new = join_move_path(destination_key, &path[source_key.len()..])?;
                let denied = self
                    .denied_search_directories
                    .contains(path)
                    .then(|| join_move_path(&new, ""))
                    .transpose()?;
                plan.push(DirectoryMovePath {
                    old: join_move_path(path, "")?,
                    new,
                    display: join_move_path(
                        &destination_display,
                        &directory.display_path[source_display.len()..],
                    )?,
                    denied,
                });
            }
            Ok::<_, std::collections::TryReserveError>(())
        })();
        if staged.is_err() {
            self.record_limit(engine, depth, "directory move path allocation failed");
            return Err(HostError::MemoryLimit);
        }
        Ok((plan, reservation))
    }

    fn stage_directory_link_move(
        &mut self,
        source_key: &str,
        destination_key: &str,
        prefix: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<
        (
            Vec<LinkMovePath>,
            crate::memory::MemoryReservation,
            crate::memory::MemoryReservation,
        ),
        HostError,
    > {
        let links = self
            .symbolic_links
            .keys()
            .filter(|path| path.starts_with(prefix));
        if self.platform != crate::HostPlatform::Windows
            && links.clone().next().is_some()
            && self.directories.iter().any(|(path, directory)| {
                (path == source_key || path.starts_with(prefix))
                    && directory.posix_mode & 0o500 != 0o500
            })
        {
            return Err(HostError::UnsupportedOperation);
        }
        let (count, temporary, retained) = links.clone().fold(
            (0usize, 0usize, 0usize),
            |(count, temporary, retained), path| {
                let new_len = destination_key
                    .len()
                    .saturating_add(path.len().saturating_sub(source_key.len()));
                let copies = 1 + usize::from(self.windows_symbolic_link_types.contains_key(path));
                (
                    count.saturating_add(1),
                    temporary
                        .saturating_add(std::mem::size_of::<LinkMovePath>())
                        .saturating_add(path.len()),
                    retained.saturating_add(new_len.saturating_mul(copies)),
                )
            },
        );
        if count
            > self
                .limits
                .max_loop_iterations
                .min(self.limits.max_virtual_files)
        {
            return Err(HostError::UnsupportedOperation);
        }
        let Ok(staging) = self.memory_budget.reserve(temporary) else {
            self.record_limit(
                engine,
                depth,
                "link move paths exceed accounted memory limit",
            );
            return Err(HostError::MemoryLimit);
        };
        let Ok(paths) = self.memory_budget.reserve(retained) else {
            self.record_limit(
                engine,
                depth,
                "link move paths exceed accounted memory limit",
            );
            return Err(HostError::MemoryLimit);
        };
        let mut plan = Vec::new();
        let staged = (|| {
            plan.try_reserve_exact(count)?;
            for path in links {
                let suffix = &path[source_key.len()..];
                plan.push(LinkMovePath {
                    old: join_move_path(path, "")?,
                    new: join_move_path(destination_key, suffix)?,
                    typed: self
                        .windows_symbolic_link_types
                        .contains_key(path)
                        .then(|| join_move_path(destination_key, suffix))
                        .transpose()?,
                });
            }
            Ok::<_, std::collections::TryReserveError>(())
        })();
        if staged.is_err() {
            self.record_limit(engine, depth, "link move path allocation failed");
            return Err(HostError::MemoryLimit);
        }
        Ok((plan, staging, paths))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn stage_directory_file_move(
        &mut self,
        source_key: &str,
        destination: &str,
        destination_key: &str,
        prefix: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<(Vec<FileMovePath>, crate::memory::MemoryReservation), HostError> {
        let files = self
            .file_ids_by_path
            .iter()
            .filter(|(path, _)| path.starts_with(prefix));
        if self.platform != crate::HostPlatform::Windows
            && files.clone().next().is_some()
            && self.directories.iter().any(|(path, directory)| {
                (path == source_key || path.starts_with(prefix))
                    && directory.posix_mode & 0o500 != 0o500
            })
        {
            return Err(HostError::UnsupportedOperation);
        }
        let source_display = &self.directories[source_key].display_path;
        let destination_display = self.display_path(destination);
        let mut allocation = 0usize;
        let mut count = 0usize;
        let mut promotion_count = 0usize;
        let mut promotion_bytes = 0usize;
        for (path, id) in files.clone() {
            let file = &self.files[&self.file_paths_by_id[id]];
            let display = &self.file_display_paths_by_path[path];
            let binary = probe_format(&file.prefix).is_some();
            let script = path
                .rsplit_once('.')
                .map(|(_, extension)| extension)
                .filter(|extension| script_extension_supported(extension));
            if !display.starts_with(source_display) {
                return Err(HostError::UnsupportedOperation);
            }
            if file.baseline {
                if self.file_links_by_id[id].len() != 1 {
                    return Err(HostError::UnsupportedOperation);
                }
                if file.content.len() > self.limits.max_artifact_bytes {
                    self.record_limit(engine, depth, "file move exceeds virtual file budget");
                    return Err(HostError::DiskFull);
                }
                promotion_count = promotion_count.saturating_add(1);
                promotion_bytes = promotion_bytes.saturating_add(file.content.len());
            }
            count = count.saturating_add(1);
            let new_len = destination_key
                .len()
                .saturating_add(path.len().saturating_sub(source_key.len()));
            let display_len = destination_display
                .len()
                .saturating_add(display.len().saturating_sub(source_display.len()));
            allocation = allocation
                .saturating_add(std::mem::size_of::<FileMovePath>())
                .saturating_add(path.len())
                .saturating_add(new_len.saturating_mul(6))
                .saturating_add(display_len.saturating_mul(2))
                .saturating_add(if binary || script.is_some() { 256 } else { 0 });
        }
        if self
            .retained_virtual_entry_count()
            .saturating_add(promotion_count)
            > self.limits.max_virtual_files
        {
            self.record_limit(engine, depth, "virtual file limit reached");
            return Err(HostError::FileLimit);
        }
        if self.retained_file_bytes.saturating_add(promotion_bytes)
            > self.limits.max_total_virtual_file_bytes
        {
            self.record_limit(engine, depth, "file move exceeds virtual file budget");
            return Err(HostError::DiskFull);
        }
        if count
            > self
                .limits
                .max_virtual_files
                .min(self.limits.max_loop_iterations)
        {
            return Err(HostError::UnsupportedOperation);
        }
        let Ok(reservation) = self.memory_budget.reserve(allocation) else {
            self.record_limit(
                engine,
                depth,
                "file move paths exceed accounted memory limit",
            );
            return Err(HostError::MemoryLimit);
        };
        let mut plan = Vec::new();
        let staged = (|| -> Result<(), HostError> {
            plan.try_reserve_exact(count)
                .map_err(|_| HostError::MemoryLimit)?;
            for (path, id) in files {
                let suffix = &path[source_key.len()..];
                let display_suffix = &self.file_display_paths_by_path[path][source_display.len()..];
                let canonical = if self.file_paths_by_id[id] == *path {
                    Some((
                        join_move_path(destination_key, suffix)
                            .map_err(|_| HostError::MemoryLimit)?,
                        join_move_path(destination_key, suffix)
                            .map_err(|_| HostError::MemoryLimit)?,
                        join_move_path(&destination_display, display_suffix)
                            .map_err(|_| HostError::MemoryLimit)?,
                    ))
                } else {
                    None
                };
                let file = &self.files[&self.file_paths_by_id[id]];
                let binary_inspection = probe_format(&file.prefix).is_some();
                let extension = path
                    .rsplit_once('.')
                    .map(|(_, extension)| extension)
                    .filter(|extension| script_extension_supported(extension));
                let script_inspection = extension.is_some();
                let digest = (binary_inspection || script_inspection).then(|| file.sha256());
                let binary_cached = !binary_inspection
                    || digest
                        .as_ref()
                        .is_some_and(|sha256| self.binary_inspections.contains_key(sha256));
                let script_cached = extension.is_none_or(|extension| {
                    digest.as_ref().is_some_and(|sha256| {
                        self.script_signatures.keys().any(|key| {
                            key.strip_prefix(sha256.as_str())
                                .and_then(|suffix| suffix.strip_prefix(':'))
                                .is_some_and(|cached| cached.eq_ignore_ascii_case(extension))
                        })
                    })
                });
                let inspection_bytes = if binary_cached && script_cached {
                    None
                } else {
                    Some(read_file_staging(file, &self.memory_budget).map_err(
                        |error| match error {
                            content::ContentStoreError::MemoryLimit
                            | content::ContentStoreError::Allocation => {
                                HostError::UnsupportedOperation
                            }
                            error => error.into(),
                        },
                    )?)
                };
                plan.push(FileMovePath {
                    old: join_move_path(path, "").map_err(|_| HostError::MemoryLimit)?,
                    ids_key: join_move_path(destination_key, suffix)
                        .map_err(|_| HostError::MemoryLimit)?,
                    display_key: join_move_path(destination_key, suffix)
                        .map_err(|_| HostError::MemoryLimit)?,
                    display: join_move_path(&destination_display, display_suffix)
                        .map_err(|_| HostError::MemoryLimit)?,
                    link: join_move_path(destination_key, suffix)
                        .map_err(|_| HostError::MemoryLimit)?,
                    observable: join_move_path(destination_key, suffix)
                        .map_err(|_| HostError::MemoryLimit)?,
                    canonical,
                    promote: file.baseline,
                    binary_inspection,
                    script_inspection,
                    cached_digest: if binary_cached && script_cached {
                        digest
                    } else {
                        None
                    },
                    inspection_bytes,
                });
            }
            Ok(())
        })();
        if let Err(error) = staged {
            if matches!(error, HostError::MemoryLimit) {
                self.record_limit(engine, depth, "file move path allocation failed");
            }
            return Err(error);
        }
        Ok((plan, reservation))
    }
}
