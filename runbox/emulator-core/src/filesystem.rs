use super::inspections::WriteInspection;
use super::{
    content, display_path_for, virtual_host, DeletedFile, DeletedSymbolicLink, Engine, EventKind,
    Host, HostError, HostPlatform, Observable, ObservableKind, OrphanedFile, TraceEvent,
    VirtualFile, VirtualHost,
};
use std::collections::BTreeMap;

const SUBTREE_SKIP_THRESHOLD: usize = 16;
const SUBTREE_SAMPLE_SIZE: usize = 128;

fn direct_paths<T>(
    entries: &BTreeMap<String, T>,
    prefix: String,
    separator: char,
) -> impl Iterator<Item = &str> {
    let mut range = entries.range(prefix.clone()..);
    let mut subtree = None;
    let mut skipped = 0;
    let mut examined = 0;
    let mut skip_subtrees = true;
    std::iter::from_fn(move || loop {
        if !skip_subtrees {
            return range
                .by_ref()
                .take_while(|(path, _)| path.starts_with(&prefix))
                .find(|(path, _)| {
                    let name = &path[prefix.len()..];
                    !name.is_empty() && name != "." && name != ".." && !name.contains(separator)
                })
                .map(|(path, _)| path.as_str());
        }
        let (path, _) = range.next()?;
        let name = path.strip_prefix(&prefix)?;
        if let Some(separator_index) = name.find(separator) {
            let subtree_path = &path[..prefix.len() + separator_index];
            if subtree == Some(subtree_path) {
                skipped += 1;
            } else {
                subtree = Some(subtree_path);
                skipped = 1;
            }
            if skipped == SUBTREE_SKIP_THRESHOLD {
                // Skip the rest of this subtree, whose separator is ASCII.
                let mut upper = subtree_path.to_owned();
                upper.push(if separator == '/' { '0' } else { ']' });
                range = entries.range(upper..);
                subtree = None;
                skipped = 0;
                examined = 0;
            } else {
                examined += 1;
                if examined == SUBTREE_SAMPLE_SIZE {
                    skip_subtrees = false;
                }
            }
        } else if !name.is_empty() && name != "." && name != ".." {
            return Some(path.as_str());
        }
    })
}

impl VirtualHost {
    pub(super) fn read_file_path_reserved(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<Option<crate::ReservedFileRead>, HostError> {
        let Some(file) = self.file_at(path) else {
            return Ok(None);
        };
        let result = self
            .memory_budget
            .reserve(file.content.len())
            .map_err(|_| content::ContentStoreError::MemoryLimit)
            .and_then(|mut reservation| {
                let bytes = file.content.read_range_with_budget(
                    0,
                    usize::MAX,
                    Some(&self.memory_budget),
                )?;
                reservation
                    .grow(bytes.capacity().saturating_sub(file.content.len()))
                    .map_err(|_| content::ContentStoreError::MemoryLimit)?;
                Ok((bytes, Some(reservation)))
            });
        match result {
            Ok(bytes) => Ok(Some(bytes)),
            Err(content::ContentStoreError::MemoryLimit) => {
                self.record_limit(engine, depth, "file read exceeds accounted memory limit");
                Err(HostError::MemoryLimit)
            }
            Err(error) => Err(error.into()),
        }
    }

    fn child_path_prefix(&self, directory: &str) -> (String, char) {
        let separator = if self.platform == HostPlatform::Windows {
            '\\'
        } else {
            '/'
        };
        let mut prefix = self.normalize_path(directory);
        if self.platform != HostPlatform::Windows && prefix == "." {
            prefix.clear();
        } else if !prefix.ends_with(separator) {
            prefix.push(separator);
        }
        (prefix, separator)
    }

    /// Iterate over normalized paths of immediate file children without cloning them.
    ///
    /// The caller is responsible for checking directory access.
    pub fn direct_virtual_file_paths(&self, directory: &str) -> impl Iterator<Item = &str> {
        let (prefix, separator) = self.child_path_prefix(directory);
        direct_paths(&self.file_ids_by_path, prefix, separator)
    }

    /// Iterate over normalized paths of immediate directory children without cloning them.
    ///
    /// The caller is responsible for checking directory access.
    pub fn direct_virtual_directory_paths(&self, directory: &str) -> impl Iterator<Item = &str> {
        let (prefix, separator) = self.child_path_prefix(directory);
        direct_paths(&self.directories, prefix, separator)
    }

    /// Iterate over normalized paths of immediate symbolic-link children.
    ///
    /// The caller is responsible for checking directory access.
    pub fn direct_virtual_symbolic_link_paths(
        &self,
        directory: &str,
    ) -> impl Iterator<Item = &str> {
        let (prefix, separator) = self.child_path_prefix(directory);
        direct_paths(&self.symbolic_links, prefix, separator)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) fn write_file_internal(
        &mut self,
        path: &str,
        bytes: &[u8],
        append: bool,
        engine: Engine,
        depth: usize,
        existing_handle: bool,
    ) -> Result<(), HostError> {
        let resolved_path = self.resolve_symbolic_link_path(path, true)?;
        if !existing_handle && !self.existing_posix_parents(&resolved_path)? {
            return Err(HostError::NotFound);
        }
        if !existing_handle && self.parent_is_file(&resolved_path) {
            return Err(HostError::NotDirectory);
        }
        if !existing_handle
            && (self.content_write_protected_path(&resolved_path)
                || (!self.is_file_path(&self.normalize_path(&resolved_path))
                    && self.parent_write_denied(&resolved_path)))
        {
            return Err(HostError::AccessDenied);
        }
        let normalized = self.normalize_path(&resolved_path);
        if self.directories.contains_key(&normalized) {
            return Err(HostError::IsDirectory);
        }
        let existing_id = self.file_ids_by_path.get(&normalized).copied();
        let consumes_slot = self.file_at(&normalized).is_none_or(|file| file.baseline);
        if consumes_slot && self.retained_virtual_entry_count() >= self.limits.max_virtual_files {
            self.record_limit(engine, depth, "virtual file limit reached");
            return Err(HostError::FileLimit);
        }

        let existing = self.file_at(&normalized);
        let prune_replaced =
            !append && existing.is_some_and(|file| file.content.has_shared_chunks());
        let retained_without_target = self.retained_file_bytes.saturating_sub(
            existing
                .filter(|file| !file.baseline)
                .map_or(0, |file| file.content.len()),
        );
        let previous_len = if append {
            existing.map_or(0, |file| file.content.len())
        } else {
            0
        };
        let total_remaining = self
            .limits
            .max_total_virtual_file_bytes
            .saturating_sub(retained_without_target);
        let Some(new_len) = previous_len.checked_add(bytes.len()).filter(|&length| {
            length <= self.limits.max_artifact_bytes && length <= total_remaining
        }) else {
            self.record_limit(
                engine,
                depth,
                format!("virtual file {normalized} exceeds the remaining virtual file budget"),
            );
            return Err(HostError::DiskFull);
        };
        let old_len = existing.map_or(0, |file| file.content.len());
        let volume_used = self.volume_after_write(old_len, new_len, engine, depth)?;
        let inspection_stage =
            self.prepare_write_inspection(&normalized, bytes, append, new_len, engine, depth)?;
        let new_id = existing_id
            .is_none()
            .then(|| self.allocate_file_id(engine, depth))
            .transpose()?;
        let storage_key = existing_id
            .and_then(|id| self.file_paths_by_id.get(&id).cloned())
            .unwrap_or_else(|| normalized.clone());
        let display = self.display_path(&display_path_for(self.platform, &resolved_path));
        self.ensure_parent_directories(&display)?;
        let now = self.virtual_time().unix_millis;
        if let Some(id) = new_id {
            let mut file = VirtualFile::new(id, Vec::new(), false, false, display.clone(), now);
            if let Some(mask) = self.creation_umask() {
                file.posix_mode = 0o666 & !mask;
            }
            self.files.insert(storage_key.clone(), file);
            self.file_paths_by_id.insert(id, normalized.clone());
            self.file_links_by_id
                .entry(id)
                .or_default()
                .insert(normalized.clone());
            self.file_ids_by_path.insert(normalized.clone(), id);
            self.file_display_paths_by_path
                .insert(normalized.clone(), display);
        }
        let file = self.files.get_mut(&storage_key).expect("file data exists");
        file.baseline = false;
        file.timestamps.modified_millis = now;
        if !append {
            file.content = content::ContentBuilder::new(true);
            file.prefix.clear();
            file.truncated = false;
            file.binary_inspection_sha256 = None;
            file.script_signature_sha256 = None;
        }
        file.borrowed_bytes.take();
        file.prefix
            .extend(bytes.iter().copied().take(4 - file.prefix.len()));
        file.content.append_shared(bytes, &mut self.live_chunks);
        let final_sha256 = file.sha256();
        let inspection_bytes = match &inspection_stage {
            WriteInspection::None => None,
            WriteInspection::Input => Some(bytes),
            WriteInspection::Staged(staged, _reservation) => Some(staged.as_slice()),
        };
        if prune_replaced {
            self.live_chunks.prune();
        }
        self.retained_file_count += usize::from(consumes_slot);
        self.retained_file_bytes = retained_without_target + new_len;
        self.volume_used_bytes = volume_used;
        if new_id.is_some() {
            self.mark_parent_directory_modified(&normalized);
        }
        let binary_inspection_sha256 = inspection_bytes
            .and_then(|bytes| self.inspect_binary_bytes(&normalized, bytes, engine, depth));
        let script_signature_sha256 = inspection_bytes.and_then(|bytes| {
            self.inspect_script_signature_bytes(&normalized, bytes, engine, depth)
        });
        if let Some(file) = self.files.get_mut(&storage_key) {
            file.binary_inspection_sha256 =
                binary_inspection_sha256.filter(|sha256| sha256 == &final_sha256);
            file.script_signature_sha256 =
                script_signature_sha256.filter(|sha256| sha256 == &final_sha256);
        }
        self.add_observable(Observable {
            kind: ObservableKind::FilePath,
            value: normalized.clone(),
            source: format!("{engine:?} file write"),
            depth,
        });
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileWrite,
                format!("wrote virtual file {normalized}"),
            )
            .with_data("path", &normalized)
            .with_data("bytes", bytes.len().to_string())
            .with_data("append", append.to_string())
            .with_data("sha256", final_sha256),
        );
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn delete_file_internal(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
        force: bool,
    ) -> Result<bool, HostError> {
        self.reject_unlink_directory_syntax(path)?;
        let resolved_path = match self.resolve_symbolic_link_path(path, false) {
            Ok(path) => path,
            Err(HostError::NotFound) => return Ok(false),
            Err(error) => return Err(error),
        };
        if !self.existing_posix_parents(&resolved_path)? {
            return Ok(false);
        }
        if self.parent_search_denied(&resolved_path)
            || self.parent_write_denied(&resolved_path)
            || (!force && self.write_protected_path(&resolved_path))
        {
            return Ok(false);
        }
        let normalized = self.normalize_path(&resolved_path);
        if let Some(target) = self.symbolic_links.get(&normalized) {
            if self.evidence.is_exhausted() {
                self.record_evidence_limit(depth);
                return Ok(false);
            }
            let target_len = target.len();
            let sha256 = crate::sha256_hex(target.as_bytes());
            let Ok(content_id) = self.evidence.retain(target.as_bytes()) else {
                self.record_evidence_limit(depth);
                return Ok(false);
            };
            let removed_target = self
                .symbolic_links
                .remove(&normalized)
                .expect("symbolic link exists");
            self.symbolic_link_index.remove(&normalized);
            if self
                .windows_symbolic_link_types
                .remove(&normalized)
                .is_some()
            {
                self.memory_budget
                    .release_retained(normalized.len() + crate::links::TYPED_LINK_ENTRY_BYTES);
            }
            drop(removed_target);
            self.retained_file_bytes -= target_len;
            self.volume_used_bytes -= target_len;
            self.memory_budget.release_retained(
                target_len + normalized.len() + crate::links::SYMBOLIC_LINK_INDEX_BYTES,
            );
            self.deleted_symbolic_links.push(DeletedSymbolicLink {
                id: self.deleted_symbolic_links.len() + 1,
                path: normalized.clone(),
                size: target_len,
                sha256,
            });
            self.deleted_symbolic_link_content.push(content_id);
            self.mark_parent_directory_modified(&normalized);
            self.emit(
                TraceEvent::new(
                    depth,
                    engine,
                    EventKind::FileDelete,
                    format!("deleted virtual symbolic link {normalized}"),
                )
                .with_data("found", "true")
                .with_data("entry_type", "symbolic_link"),
            );
            if self.evidence.is_exhausted() {
                self.record_evidence_limit(depth);
            }
            return Ok(true);
        }
        if self.evidence.is_exhausted() {
            self.record_evidence_limit(depth);
            return Ok(false);
        }
        let removed_file = self.file_at(&normalized).cloned();
        let content_id = if let Some(file) = &removed_file {
            let (bytes, _reservation) =
                match virtual_host::read_file_staging(file, &self.memory_budget) {
                    Ok(staging) => staging,
                    Err(content::ContentStoreError::MemoryLimit) => {
                        self.record_limit(
                            engine,
                            depth,
                            "file deletion exceeds accounted memory limit",
                        );
                        return Err(HostError::MemoryLimit);
                    }
                    Err(error) => return Err(error.into()),
                };
            if let Ok(id) = self.evidence.retain(&bytes) {
                Some(id)
            } else {
                self.record_evidence_limit(depth);
                return Ok(false);
            }
        } else {
            None
        };
        let mut removed_data = None;
        if let Some(file) = &removed_file {
            let canonical_path = self
                .file_paths_by_id
                .get(&file.id)
                .cloned()
                .expect("linked file has storage path");
            let paths = self
                .file_links_by_id
                .get_mut(&file.id)
                .expect("live file has links");
            paths.remove(&normalized);
            let last_link = paths.is_empty();
            if last_link {
                self.file_links_by_id.remove(&file.id);
                self.file_paths_by_id.remove(&file.id);
            } else if canonical_path == normalized {
                let new_canonical = paths.iter().next().expect("remaining link").clone();
                let data = self
                    .files
                    .remove(&canonical_path)
                    .expect("file data exists");
                self.files.insert(new_canonical.clone(), data);
                self.file_paths_by_id.insert(file.id, new_canonical);
            }
            self.file_ids_by_path.remove(&normalized);
            self.file_display_paths_by_path.remove(&normalized);
            if last_link {
                removed_data = self.files.remove(&canonical_path);
            }
            if last_link && self.open_file_counts.contains_key(&file.id) {
                if let Some(id) = content_id {
                    self.orphaned_file_content.insert(
                        file.id,
                        OrphanedFile {
                            content_id: id,
                            path: normalized.clone(),
                            size: file.content.len(),
                        },
                    );
                }
            }
            if last_link {
                self.volume_used_bytes -= file.logical_bytes();
                let metadata = removed_data
                    .as_ref()
                    .map_or(0, VirtualFile::attribute_metadata_bytes);
                self.memory_budget.release_retained(metadata);
                if !file.baseline {
                    self.retained_file_count -= 1;
                    self.retained_file_bytes -= file.logical_bytes();
                }
            }
            self.deleted_files.push(DeletedFile {
                id: self.deleted_files.len() + 1,
                path: normalized.clone(),
                size: file.content.len(),
                sha256: file.sha256(),
                executable: file.executable,
                timestamps: file.timestamps,
                attributes: file.attributes,
                posix_mode: Some(file.posix_mode),
            });
            if let Some(content_id) = content_id {
                self.deleted_file_content.push(content_id);
            }
        }
        let removed = removed_file.is_some();
        if removed {
            self.mark_parent_directory_modified(&normalized);
        }
        let prune_removed = removed_data
            .as_ref()
            .is_some_and(|file| file.content.has_shared_chunks());
        drop(removed_data);
        drop(removed_file);
        if prune_removed {
            self.live_chunks.prune();
        }
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileDelete,
                format!("deleted virtual file {normalized}"),
            )
            .with_data("found", removed.to_string()),
        );
        if self.evidence.is_exhausted() {
            self.record_evidence_limit(depth);
        }
        Ok(removed)
    }
}
