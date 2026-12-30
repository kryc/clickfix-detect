use crate::virtual_host::read_file_staging;
use crate::{
    content, display_path_for, probe_format, script_extension_supported, DisplacedFile,
    DisplacedSymbolicLink, Engine, EventKind, Host, HostError, Observable, ObservableKind,
    OrphanedFile, TraceEvent, VirtualFile, VirtualFileId, VirtualHost,
};

struct PendingDisplacement {
    file_id: VirtualFileId,
    content_id: content::ContentId,
    size: usize,
    metadata: DisplacedFile,
}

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
        engine: Engine,
        depth: usize,
    ) {
        if binary_inspection {
            let sha256 = self
                .file_at(path)
                .unwrap()
                .binary_inspection_sha256
                .clone()
                .unwrap();
            let reused = self.reuse_binary_inspection(&sha256, path, engine, depth);
            debug_assert!(reused);
        }
        if script_inspection {
            let sha256 = self
                .file_at(path)
                .unwrap()
                .script_signature_sha256
                .clone()
                .unwrap();
            let reused = self.reuse_script_inspection(&sha256, path, engine, depth);
            debug_assert!(reused);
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
                .saturating_add(if binary || script.is_some() { 128 } else { 0 });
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
                let binary_cached = !binary_inspection
                    || file
                        .binary_inspection_sha256
                        .as_ref()
                        .is_some_and(|sha256| self.binary_inspections.contains_key(sha256));
                let script_cached = extension.is_none_or(|extension| {
                    file.script_signature_sha256.as_ref().is_some_and(|sha256| {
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

    fn retain_move_destination(
        &mut self,
        destination: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<Option<PendingDisplacement>, HostError> {
        let Some(file) = self.file_at(destination) else {
            return Ok(None);
        };
        let file_id = file.id;
        let size = file.content.len();
        let mut metadata = DisplacedFile::new(self.displaced_files.len() + 1, destination, file);
        let (bytes, _reservation) = match read_file_staging(file, &self.memory_budget) {
            Ok(staging) => staging,
            Err(content::ContentStoreError::MemoryLimit) => {
                self.record_limit(engine, depth, "file move exceeds accounted memory limit");
                return Err(HostError::MemoryLimit);
            }
            Err(error) => return Err(error.into()),
        };
        let content_id = self
            .evidence
            .retain(&bytes)
            .map_err(|_| HostError::EvidenceLimit)?;
        if self.evidence.is_exhausted() {
            metadata.move_completed = false;
            self.displaced_files.push(metadata);
            self.displaced_file_content.push(content_id);
            self.record_evidence_limit(depth);
            return Err(HostError::EvidenceLimit);
        }
        Ok(Some(PendingDisplacement {
            file_id,
            content_id,
            size,
            metadata,
        }))
    }

    fn move_symbolic_link_entry(
        &mut self,
        source: &str,
        destination: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        if source == destination {
            return Ok(true);
        }
        if self.directories.contains_key(destination) {
            return Err(HostError::IsDirectory);
        }
        if self
            .parent_directory_key(destination)
            .is_some_and(|parent| !self.directories.contains_key(&parent))
        {
            return Ok(false);
        }
        let reservation = self.memory_budget.reserve(destination.len()).map_err(|_| {
            self.record_limit(
                engine,
                depth,
                "symbolic link move exceeds accounted memory limit",
            );
            HostError::MemoryLimit
        })?;
        let mut stored_path = String::new();
        if stored_path.try_reserve_exact(destination.len()).is_err() {
            self.record_limit(engine, depth, "symbolic link path allocation failed");
            return Err(HostError::MemoryLimit);
        }
        stored_path.push_str(destination);
        let typed_entry = if let Some(&kind) = self.windows_symbolic_link_types.get(source) {
            let reservation = self.memory_budget.reserve(destination.len()).map_err(|_| {
                self.record_limit(
                    engine,
                    depth,
                    "typed link move exceeds accounted memory limit",
                );
                HostError::MemoryLimit
            })?;
            let mut path = String::new();
            path.try_reserve_exact(destination.len()).map_err(|_| {
                self.record_limit(engine, depth, "typed link path allocation failed");
                HostError::MemoryLimit
            })?;
            path.push_str(destination);
            Some((path, kind, reservation))
        } else {
            None
        };
        self.retain_and_remove_move_link_destination(destination, depth)?;
        let displacement = self.retain_move_destination(destination, engine, depth)?;
        if let Some(displaced) = displacement {
            self.remove_displaced_file_entry(destination, &displaced);
            self.displaced_files.push(displaced.metadata);
            self.displaced_file_content.push(displaced.content_id);
        }
        let target = self
            .symbolic_links
            .remove(source)
            .expect("source link exists");
        self.symbolic_link_index.remove(source);
        self.symbolic_links.insert(stored_path, target);
        self.symbolic_link_index.insert(destination);
        if let Some((path, kind, reservation)) = typed_entry {
            self.windows_symbolic_link_types.remove(source);
            self.windows_symbolic_link_types.insert(path, kind);
            self.memory_budget.retain(reservation);
            self.memory_budget.release_retained(source.len());
        }
        self.memory_budget.retain(reservation);
        self.memory_budget.release_retained(source.len());
        self.mark_parent_directory_modified(source);
        self.mark_parent_directory_modified(destination);
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileDelete,
                format!("moved virtual symbolic link {source}"),
            )
            .with_data("found", "true")
            .with_data("entry_type", "symbolic_link")
            .with_data("destination", destination),
        );
        Ok(true)
    }

    fn retain_and_remove_move_link_destination(
        &mut self,
        destination: &str,
        depth: usize,
    ) -> Result<(), HostError> {
        let Some(target) = self.symbolic_links.get(destination) else {
            return Ok(());
        };
        let mut metadata = DisplacedSymbolicLink {
            id: self.displaced_symbolic_links.len() + 1,
            path: destination.to_owned(),
            size: target.len(),
            sha256: crate::sha256_hex(target.as_bytes()),
            move_completed: true,
        };
        let Ok(content_id) = self.evidence.retain(target.as_bytes()) else {
            self.record_evidence_limit(depth);
            return Err(HostError::EvidenceLimit);
        };
        if self.evidence.is_exhausted() {
            metadata.move_completed = false;
            self.displaced_symbolic_links.push(metadata);
            self.displaced_symbolic_link_content.push(content_id);
            self.record_evidence_limit(depth);
            return Err(HostError::EvidenceLimit);
        }
        let removed = self
            .symbolic_links
            .remove(destination)
            .expect("destination link exists");
        self.symbolic_link_index.remove(destination);
        if self
            .windows_symbolic_link_types
            .remove(destination)
            .is_some()
        {
            self.memory_budget
                .release_retained(destination.len() + crate::links::TYPED_LINK_ENTRY_BYTES);
        }
        self.retained_file_bytes -= removed.len();
        self.volume_used_bytes -= removed.len();
        self.memory_budget.release_retained(
            removed.len() + destination.len() + crate::links::SYMBOLIC_LINK_INDEX_BYTES,
        );
        self.displaced_symbolic_links.push(metadata);
        self.displaced_symbolic_link_content.push(content_id);
        Ok(())
    }

    fn remove_displaced_file_entry(&mut self, destination: &str, displaced: &PendingDisplacement) {
        let id = displaced.file_id;
        let canonical = self.file_paths_by_id[&id].clone();
        let file = &self.files[&canonical];
        let target_len = file.logical_bytes();
        let baseline = file.baseline;
        let prune = file.content.has_shared_chunks();
        let paths = self
            .file_links_by_id
            .get_mut(&id)
            .expect("target has links");
        paths.remove(destination);
        if paths.is_empty() {
            self.file_links_by_id.remove(&id);
            self.file_paths_by_id.remove(&id);
            let removed = self.files.remove(&canonical).expect("target data exists");
            self.memory_budget
                .release_retained(removed.attribute_metadata_bytes());
            drop(removed);
            if self.open_file_counts.contains_key(&id) {
                self.orphaned_file_content.insert(
                    id,
                    OrphanedFile {
                        content_id: displaced.content_id,
                        path: destination.to_owned(),
                        size: displaced.size,
                    },
                );
            }
            self.volume_used_bytes -= target_len;
            if !baseline {
                self.retained_file_count -= 1;
                self.retained_file_bytes -= target_len;
            }
            if prune {
                self.live_chunks.prune();
            }
        } else if canonical == destination {
            let new_canonical = paths.iter().next().expect("remaining target link").clone();
            let mut file = self.files.remove(destination).expect("target data exists");
            file.display_path
                .clone_from(&self.file_display_paths_by_path[&new_canonical]);
            self.files.insert(new_canonical.clone(), file);
            self.file_paths_by_id.insert(id, new_canonical);
        }
        self.file_ids_by_path.remove(destination);
        self.file_display_paths_by_path.remove(destination);
    }

    #[allow(clippy::too_many_lines)]
    fn move_linked_entry(
        &mut self,
        source: &str,
        destination: &str,
        destination_display: &str,
        engine: Engine,
        depth: usize,
        emit_file_write: bool,
    ) -> Result<bool, HostError> {
        let source_id = *self.file_ids_by_path.get(source).expect("source exists");
        let source_canonical = self.file_paths_by_id[&source_id].clone();
        let source_file = self
            .files
            .get(&source_canonical)
            .expect("source data exists");
        let source_len = source_file.content.len();
        let source_baseline = source_file.baseline;
        let target_id = self.file_ids_by_path.get(destination).copied();
        let destination_link_bytes = self.symbolic_links.get(destination).map(String::len);
        let destination_file = target_id.map(|id| {
            let canonical = &self.file_paths_by_id[&id];
            let file = &self.files[canonical];
            (
                id,
                file.logical_bytes(),
                file.baseline,
                file.content.has_shared_chunks(),
            )
        });
        if target_id == Some(source_id) {
            return Ok(true);
        }
        let source_last = self.file_links_by_id[&source_id].len() == 1;
        let destination_last = target_id.is_some_and(|id| self.file_links_by_id[&id].len() == 1);
        let source_promotion = source_baseline && source_last;
        let removed_retained_target = destination_file
            .filter(|(_, _, baseline, _)| destination_last && !baseline)
            .map_or(0, |(_, len, _, _)| len);
        let retained_count = self.retained_virtual_entry_count() + usize::from(source_promotion)
            - usize::from(
                destination_file
                    .as_ref()
                    .is_some_and(|(_, _, baseline, _)| destination_last && !baseline),
            )
            - usize::from(destination_link_bytes.is_some());
        let retained_bytes = self
            .retained_file_bytes
            .saturating_add(if source_promotion { source_len } else { 0 })
            .saturating_sub(removed_retained_target)
            .saturating_sub(destination_link_bytes.unwrap_or_default());
        if retained_count > self.limits.max_virtual_files {
            self.record_limit(engine, depth, "virtual file limit reached");
            return Err(HostError::FileLimit);
        }
        if retained_bytes > self.limits.max_total_virtual_file_bytes
            || source_len > self.limits.max_artifact_bytes
        {
            self.record_limit(engine, depth, "file move exceeds virtual file budget");
            return Err(HostError::DiskFull);
        }
        let needs_inspection = emit_file_write
            && (probe_format(&source_file.prefix).is_some()
                || destination
                    .rsplit_once('.')
                    .is_some_and(|(_, extension)| script_extension_supported(extension)));
        let _inspection_reservation = if needs_inspection {
            let Ok(reservation) = self.memory_budget.reserve(source_len) else {
                self.record_limit(engine, depth, "file move exceeds accounted memory limit");
                return Err(HostError::MemoryLimit);
            };
            Some(reservation)
        } else {
            None
        };
        let inspection_bytes = if needs_inspection {
            match source_file.content.read_range_with_budget(
                0,
                usize::MAX,
                Some(&self.memory_budget),
            ) {
                Ok(bytes) => Some(bytes),
                Err(content::ContentStoreError::MemoryLimit) => {
                    self.record_limit(engine, depth, "file move exceeds accounted memory limit");
                    return Err(HostError::MemoryLimit);
                }
                Err(error) => return Err(error.into()),
            }
        } else {
            None
        };
        let displacement = self.retain_move_destination(destination, engine, depth)?;
        let target_canonical = target_id.map(|id| self.file_paths_by_id[&id].clone());
        let prune_overwritten =
            destination_file.is_some_and(|(_, _, _, has_shared_chunks)| has_shared_chunks);
        self.ensure_parent_directories(destination_display)?;
        self.retain_and_remove_move_link_destination(destination, depth)?;
        if let Some((id, target_len, target_baseline, _)) = destination_file {
            let paths = self
                .file_links_by_id
                .get_mut(&id)
                .expect("target has links");
            paths.remove(destination);
            if destination_last {
                self.file_links_by_id.remove(&id);
                self.file_paths_by_id.remove(&id);
                let removed = self
                    .files
                    .remove(target_canonical.as_ref().expect("target storage path"))
                    .expect("target data exists");
                self.memory_budget
                    .release_retained(removed.attribute_metadata_bytes());
                if let Some(displaced) = displacement
                    .as_ref()
                    .filter(|item| self.open_file_counts.contains_key(&item.file_id))
                {
                    self.orphaned_file_content.insert(
                        id,
                        OrphanedFile {
                            content_id: displaced.content_id,
                            path: destination.to_owned(),
                            size: displaced.size,
                        },
                    );
                }
                self.volume_used_bytes -= target_len;
                if !target_baseline {
                    self.retained_file_count -= 1;
                    self.retained_file_bytes -= target_len;
                }
            } else if target_canonical.as_deref() == Some(destination) {
                let new_canonical = paths.iter().next().expect("remaining target link").clone();
                let mut data = self.files.remove(destination).expect("target data exists");
                data.display_path
                    .clone_from(&self.file_display_paths_by_path[&new_canonical]);
                self.files.insert(new_canonical.clone(), data);
                self.file_paths_by_id.insert(id, new_canonical);
            }
            self.file_ids_by_path.remove(destination);
            self.file_display_paths_by_path.remove(destination);
        }
        if let Some(displaced) = displacement {
            self.displaced_files.push(displaced.metadata);
            self.displaced_file_content.push(displaced.content_id);
        }
        let source_new_canonical = {
            let source_paths = self
                .file_links_by_id
                .get_mut(&source_id)
                .expect("source has links");
            source_paths.remove(source);
            source_paths.insert(destination.to_owned());
            if source_canonical == source {
                if source_last {
                    destination.to_owned()
                } else {
                    source_paths
                        .iter()
                        .next()
                        .expect("remaining source link")
                        .clone()
                }
            } else {
                source_canonical.clone()
            }
        };
        self.file_ids_by_path.remove(source);
        self.file_display_paths_by_path.remove(source);
        if source_canonical == source {
            let mut data = self.files.remove(source).expect("source data exists");
            if source_last {
                data.baseline = false;
                data.binary_inspection_sha256 = None;
                data.script_signature_sha256 = None;
                destination_display.clone_into(&mut data.display_path);
            } else if source_new_canonical == destination {
                destination_display.clone_into(&mut data.display_path);
            } else {
                data.display_path
                    .clone_from(&self.file_display_paths_by_path[&source_new_canonical]);
            }
            self.files.insert(source_new_canonical.clone(), data);
            self.file_paths_by_id
                .insert(source_id, source_new_canonical);
        }
        self.file_ids_by_path
            .insert(destination.to_owned(), source_id);
        self.file_display_paths_by_path
            .insert(destination.to_owned(), destination_display.to_owned());
        self.retained_file_count += usize::from(source_promotion);
        self.retained_file_bytes += if source_promotion { source_len } else { 0 };
        self.mark_parent_directory_modified(source);
        self.mark_parent_directory_modified(destination);
        if prune_overwritten {
            self.live_chunks.prune();
        }
        if emit_file_write {
            let final_sha256 = self
                .file_at(destination)
                .expect("moved file exists")
                .sha256();
            let binary_inspection_sha256 = inspection_bytes
                .as_deref()
                .and_then(|bytes| self.inspect_binary_bytes(destination, bytes, engine, depth));
            let script_signature_sha256 = inspection_bytes.as_deref().and_then(|bytes| {
                self.inspect_script_signature_bytes(destination, bytes, engine, depth)
            });
            if let Some(file) = self.file_at_mut(destination) {
                file.binary_inspection_sha256 =
                    binary_inspection_sha256.filter(|sha256| sha256 == &final_sha256);
                file.script_signature_sha256 =
                    script_signature_sha256.filter(|sha256| sha256 == &final_sha256);
            }
        }
        if emit_file_write {
            let final_sha256 = self
                .file_at(destination)
                .expect("moved file exists")
                .sha256();
            self.add_observable(Observable {
                kind: ObservableKind::FilePath,
                value: destination.to_owned(),
                source: format!("{engine:?} file write"),
                depth,
            });
            self.emit(
                TraceEvent::new(
                    depth,
                    engine,
                    EventKind::FileWrite,
                    format!("wrote virtual file {destination}"),
                )
                .with_data("path", destination)
                .with_data("bytes", source_len.to_string())
                .with_data("append", "false")
                .with_data("sha256", final_sha256),
            );
        }
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileDelete,
                format!("moved virtual file {source}"),
            )
            .with_data("found", "true")
            .with_data("destination", destination),
        );
        Ok(true)
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn move_file_impl(
        &mut self,
        source: &str,
        destination: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        // Resolve linked parents before mutating, keeping final entries unfollowed.
        let requested_destination = destination;
        let (source, destination) = match (
            self.resolve_symbolic_link_path(source, false),
            self.resolve_symbolic_link_path(destination, false),
        ) {
            (Ok(source), Ok(destination)) => (source, destination),
            (Err(HostError::NotFound), _) | (_, Err(HostError::NotFound)) => return Ok(false),
            (Err(error), _) | (_, Err(error)) => return Err(error),
        };
        let (source, destination) = (source.as_str(), destination.as_str());
        // A dangling linked parent must not be created implicitly by the move.
        if destination != requested_destination
            && destination.rsplit_once('/').is_some_and(|(parent, _)| {
                !parent.is_empty() && !self.directories.contains_key(&self.normalize_path(parent))
            })
        {
            return Ok(false);
        }
        if !self.existing_posix_parents(source)? || !self.existing_posix_parents(destination)? {
            return Ok(false);
        }
        let source_key = self.normalize_path(source);
        let destination_key = self.normalize_path(destination);
        if self.parent_is_file(source) || self.parent_is_file(destination) {
            return Err(HostError::NotDirectory);
        }
        if self.move_permission_denied(source, destination) {
            return Err(HostError::AccessDenied);
        }
        if self.symbolic_links.contains_key(&source_key) {
            if requested_destination.ends_with('/') {
                return Ok(false);
            }
            return self.move_symbolic_link_entry(&source_key, &destination_key, engine, depth);
        }
        let Some(source_file) = self.file_at(&source_key) else {
            return Ok(false);
        };
        let source_len = source_file.content.len();
        let needs_inspection = probe_format(&source_file.prefix).is_some()
            || destination_key
                .rsplit_once('.')
                .is_some_and(|(_, extension)| script_extension_supported(extension));
        if self.directories.contains_key(&destination_key) {
            return Err(HostError::IsDirectory);
        }
        if source_key == destination_key {
            return Ok(self.finish_file_move(source, destination, engine, depth));
        }
        if self.write_protected_path(destination) {
            return Err(HostError::AccessDenied);
        }

        let target_file = self.file_at(&destination_key);
        let destination_link_bytes = self.symbolic_links.get(&destination_key).map(String::len);
        if self
            .file_links_by_id
            .get(&source_file.id)
            .is_some_and(|links| links.len() > 1)
            || target_file.is_some_and(|file| {
                self.file_links_by_id
                    .get(&file.id)
                    .is_some_and(|links| links.len() > 1)
            })
        {
            let display = self.display_path(destination);
            return self.move_linked_entry(
                &source_key,
                &destination_key,
                &display,
                engine,
                depth,
                true,
            );
        }
        let target_len = target_file.map_or(0, VirtualFile::logical_bytes);
        let source_count = usize::from(!source_file.baseline);
        let target_count = usize::from(target_file.is_some_and(|file| !file.baseline));
        let count = self.retained_file_count - source_count - target_count + 1;
        let link_count = self.symbolic_links.len() - usize::from(destination_link_bytes.is_some());
        if count.saturating_add(link_count) > self.limits.max_virtual_files {
            self.record_limit(engine, depth, "virtual file limit reached");
            return Err(HostError::FileLimit);
        }
        let retained_without_files = self.retained_file_bytes
            - if source_file.baseline { 0 } else { source_len }
            - target_file
                .filter(|file| !file.baseline)
                .map_or(0, VirtualFile::logical_bytes)
            - destination_link_bytes.unwrap_or_default();
        let Some(total_bytes) = retained_without_files
            .checked_add(source_len)
            .filter(|total| {
                source_len <= self.limits.max_artifact_bytes
                    && *total <= self.limits.max_total_virtual_file_bytes
            })
        else {
            self.record_limit(
                engine,
                depth,
                format!("virtual file {destination_key} exceeds the remaining virtual file budget"),
            );
            return Err(HostError::DiskFull);
        };
        let _reservation = if needs_inspection {
            let Ok(reservation) = self.memory_budget.reserve(source_len) else {
                self.record_limit(engine, depth, "file move exceeds accounted memory limit");
                return Err(HostError::MemoryLimit);
            };
            Some(reservation)
        } else {
            None
        };
        let bytes = if needs_inspection {
            match source_file.content.read_range_with_budget(
                0,
                usize::MAX,
                Some(&self.memory_budget),
            ) {
                Ok(bytes) => Some(bytes),
                Err(content::ContentStoreError::MemoryLimit) => {
                    self.record_limit(engine, depth, "file move exceeds accounted memory limit");
                    return Err(HostError::MemoryLimit);
                }
                Err(error) => return Err(error.into()),
            }
        } else {
            None
        };
        let displacement = self.retain_move_destination(&destination_key, engine, depth)?;
        let display = display_path_for(self.platform, destination);
        self.ensure_parent_directories(&display)?;
        self.retain_and_remove_move_link_destination(&destination_key, depth)?;
        let display = self.display_path(&display);
        let mut file = self.files.remove(&source_key).expect("source exists");
        let overwritten = self.files.remove(&destination_key);
        self.file_links_by_id
            .get_mut(&file.id)
            .expect("source has links")
            .remove(&source_key);
        self.file_links_by_id
            .entry(file.id)
            .or_default()
            .insert(destination_key.clone());
        if let Some(overwritten) = &overwritten {
            self.file_links_by_id.remove(&overwritten.id);
        }
        self.file_paths_by_id.remove(&file.id);
        if let Some(overwritten) = &overwritten {
            self.file_paths_by_id.remove(&overwritten.id);
        }
        self.file_ids_by_path.remove(&source_key);
        self.file_display_paths_by_path.remove(&source_key);
        self.file_ids_by_path.remove(&destination_key);
        self.file_display_paths_by_path.remove(&destination_key);
        if let Some(displaced) = displacement {
            if self.open_file_counts.contains_key(&displaced.file_id) {
                self.orphaned_file_content.insert(
                    displaced.file_id,
                    OrphanedFile {
                        content_id: displaced.content_id,
                        path: destination_key.clone(),
                        size: displaced.size,
                    },
                );
            }
            self.displaced_files.push(displaced.metadata);
            self.displaced_file_content.push(displaced.content_id);
        }
        let prune_overwritten = overwritten
            .as_ref()
            .is_some_and(|file| file.content.has_shared_chunks());
        if let Some(overwritten) = &overwritten {
            self.memory_budget
                .release_retained(overwritten.attribute_metadata_bytes());
        }
        drop(overwritten);
        file.baseline = false;
        file.display_path.clone_from(&display);
        file.binary_inspection_sha256 = None;
        file.script_signature_sha256 = None;
        let final_sha256 = file.sha256();
        self.file_paths_by_id
            .insert(file.id, destination_key.clone());
        self.file_ids_by_path
            .insert(destination_key.clone(), file.id);
        self.file_display_paths_by_path
            .insert(destination_key.clone(), display);
        self.files.insert(destination_key.clone(), file);
        self.mark_parent_directory_modified(&source_key);
        self.mark_parent_directory_modified(&destination_key);
        self.retained_file_count = count;
        self.retained_file_bytes = total_bytes;
        self.volume_used_bytes -= target_len;
        if prune_overwritten {
            self.live_chunks.prune();
        }
        let binary_inspection_sha256 = bytes
            .as_deref()
            .and_then(|bytes| self.inspect_binary_bytes(&destination_key, bytes, engine, depth));
        let script_signature_sha256 = bytes.as_deref().and_then(|bytes| {
            self.inspect_script_signature_bytes(&destination_key, bytes, engine, depth)
        });
        if let Some(file) = self.files.get_mut(&destination_key) {
            file.binary_inspection_sha256 =
                binary_inspection_sha256.filter(|sha256| sha256 == &final_sha256);
            file.script_signature_sha256 =
                script_signature_sha256.filter(|sha256| sha256 == &final_sha256);
        }
        self.add_observable(Observable {
            kind: ObservableKind::FilePath,
            value: destination_key.clone(),
            source: format!("{engine:?} file write"),
            depth,
        });
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileWrite,
                format!("wrote virtual file {destination_key}"),
            )
            .with_data("path", &destination_key)
            .with_data("bytes", source_len.to_string())
            .with_data("append", "false")
            .with_data("sha256", final_sha256),
        );
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileDelete,
                format!("moved virtual file {source_key}"),
            )
            .with_data("found", "true")
            .with_data("destination", destination_key),
        );
        Ok(true)
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn finish_file_move_impl(
        &mut self,
        source: &str,
        destination: &str,
        engine: Engine,
        depth: usize,
    ) -> bool {
        if self.evidence.is_exhausted() {
            self.record_evidence_limit(depth);
            return false;
        }
        if !matches!(self.existing_posix_parents(source), Ok(true))
            || !matches!(self.existing_posix_parents(destination), Ok(true))
        {
            return false;
        }
        if self.move_permission_denied(source, destination) {
            return false;
        }
        let destination_display = self.display_path(destination);
        let source = self.normalize_path(source);
        let destination = self.normalize_path(destination);
        let same_bytes = match self.files_have_equal_content(&source, &destination) {
            Ok(same_bytes) => same_bytes,
            Err(content::ContentStoreError::MemoryLimit) => {
                self.record_limit(engine, depth, "file move exceeds accounted memory limit");
                return false;
            }
            Err(error) => panic!("virtual file decompression failed: {error}"),
        };
        if !same_bytes || (source != destination && self.write_protected_path(&destination)) {
            return false;
        }
        if source == destination {
            if self.is_file_path(&source) {
                self.file_display_paths_by_path
                    .insert(source, destination_display);
            }
            return true;
        }
        let destination_file = self.file_at(&destination).expect("destination exists");
        if self
            .file_links_by_id
            .get(&self.file_ids_by_path[&source])
            .is_some_and(|links| links.len() > 1)
            || self
                .file_links_by_id
                .get(&destination_file.id)
                .is_some_and(|links| links.len() > 1)
        {
            return self
                .move_linked_entry(
                    &source,
                    &destination,
                    &destination_display,
                    engine,
                    depth,
                    false,
                )
                .unwrap_or(false);
        }
        let destination_id = destination_file.id;
        let Ok(Some(displacement)) = self.retain_move_destination(&destination, engine, depth)
        else {
            return false;
        };
        if self.open_file_counts.contains_key(&destination_id) {
            self.orphaned_file_content.insert(
                destination_id,
                OrphanedFile {
                    content_id: displacement.content_id,
                    path: destination.clone(),
                    size: displacement.size,
                },
            );
        }
        self.displaced_files.push(displacement.metadata);
        self.displaced_file_content.push(displacement.content_id);
        if let Some(mut file) = self.files.remove(&source) {
            self.file_ids_by_path.remove(&source);
            self.file_display_paths_by_path.remove(&source);
            self.file_ids_by_path.remove(&destination);
            self.file_links_by_id.remove(&file.id);
            self.file_links_by_id.remove(&destination_id);
            self.file_paths_by_id.remove(&file.id);
            self.file_paths_by_id.remove(&destination_id);
            self.file_paths_by_id.insert(file.id, destination.clone());
            self.file_links_by_id
                .entry(file.id)
                .or_default()
                .insert(destination.clone());
            self.file_ids_by_path.insert(destination.clone(), file.id);
            self.file_display_paths_by_path
                .insert(destination.clone(), destination_display.clone());
            if let Some(destination_file) = self.files.get_mut(&destination) {
                let old_attributes = destination_file.associated_data_bytes();
                self.memory_budget
                    .release_retained(destination_file.attribute_metadata_bytes());
                self.volume_used_bytes -= old_attributes;
                if !destination_file.baseline {
                    self.retained_file_bytes -= old_attributes;
                }
                destination_file.id = file.id;
                destination_file.executable = file.executable;
                destination_file.attributes = file.attributes;
                destination_file.extended_attributes =
                    std::mem::take(&mut file.extended_attributes);
                destination_file.alternate_streams = std::mem::take(&mut file.alternate_streams);
                destination_file.posix_mode = file.posix_mode;
                destination_file.timestamps = file.timestamps;
            }
            self.volume_used_bytes -= file.content.len();
            if !file.baseline {
                self.retained_file_count -= 1;
                self.retained_file_bytes -= file.content.len();
            }
            let prune_removed = file.content.has_shared_chunks();
            drop(file);
            if prune_removed {
                self.live_chunks.prune();
            }
            self.mark_parent_directory_modified(&source);
            self.mark_parent_directory_modified(&destination);
            self.emit(
                TraceEvent::new(
                    depth,
                    engine,
                    EventKind::FileDelete,
                    format!("moved virtual file {source}"),
                )
                .with_data("found", "true")
                .with_data("destination", destination),
            );
            true
        } else {
            false
        }
    }
}
