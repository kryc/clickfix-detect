use super::{
    content, display_path_for, probe_format, read_file_staging, CausalEdge, CausalEntity,
    CausalRelation, Engine, EventKind, Host, HostError, TraceEvent, VirtualFile, VirtualHost,
};

impl VirtualHost {
    #[allow(clippy::too_many_lines)]
    pub(super) fn register_executable_inner(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<(), HostError> {
        let path = self.default_stream_owner(path)?;
        if !self.existing_posix_parents(path)? {
            return Err(HostError::NotFound);
        }
        let normalized = self.normalize_path(path);
        if self.parent_is_file(path) {
            return Err(HostError::NotDirectory);
        }
        if self.parent_search_denied(path)
            || (!self.is_file_path(&normalized) && self.parent_write_denied(path))
        {
            return Err(HostError::AccessDenied);
        }
        if self.directories.contains_key(&normalized) {
            return Err(HostError::IsDirectory);
        }
        let existing_id = self.file_ids_by_path.get(&normalized).copied();
        let consumes_slot = self.file_at(&normalized).is_none_or(|file| file.baseline);
        if consumes_slot && self.retained_virtual_entry_count() >= self.limits.max_virtual_files {
            self.record_limit(engine, depth, "virtual file limit reached");
            return Err(HostError::FileLimit);
        }
        let promoted_len = self.reserve_baseline_promotion(&normalized, engine, depth)?;
        let inspection = if let Some(file) = self
            .file_at(&normalized)
            .filter(|file| probe_format(&file.prefix).is_some())
        {
            match read_file_staging(file, &self.memory_budget) {
                Ok(staging) => Some(staging),
                Err(content::ContentStoreError::MemoryLimit) => {
                    self.record_limit(
                        engine,
                        depth,
                        "executable registration exceeds accounted memory limit",
                    );
                    return Err(HostError::MemoryLimit);
                }
                Err(error) => return Err(error.into()),
            }
        } else {
            None
        };
        let new_id = existing_id
            .is_none()
            .then(|| self.allocate_file_id(engine, depth))
            .transpose()?;
        let storage_key = existing_id
            .and_then(|id| self.file_paths_by_id.get(&id).cloned())
            .unwrap_or_else(|| normalized.clone());
        let display = display_path_for(self.platform, path);
        self.ensure_parent_directories(&display)?;
        let display = self.display_path(&display);
        let now = self.virtual_time().unix_millis;
        if let Some(id) = new_id {
            self.files.insert(
                storage_key.clone(),
                VirtualFile::new(id, Vec::new(), true, false, display.clone(), now),
            );
            self.file_ids_by_path.insert(normalized.clone(), id);
            self.file_display_paths_by_path
                .insert(normalized.clone(), display);
        }
        if let Some(id) = new_id {
            self.file_paths_by_id.insert(id, normalized.clone());
            self.file_links_by_id
                .entry(id)
                .or_default()
                .insert(normalized.clone());
        }
        let file = self.files.get_mut(&storage_key).expect("file data exists");
        file.executable = true;
        file.posix_mode |= 0o111;
        file.baseline = false;
        self.retained_file_count += usize::from(consumes_slot);
        self.retained_file_bytes += promoted_len;
        if new_id.is_some() {
            self.mark_parent_directory_modified(&normalized);
        }
        let binary_inspection_sha256 = inspection
            .as_ref()
            .and_then(|(bytes, _)| self.inspect_binary_bytes(&normalized, bytes, engine, depth));
        if let Some(file) = self.files.get_mut(&storage_key) {
            file.binary_inspection_sha256 = binary_inspection_sha256;
        }
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileWrite,
                format!("registered virtual executable {normalized}"),
            )
            .with_data("path", &normalized)
            .with_data("entry_type", "executable"),
        );
        if let Some(sequence) = self.trace.last().map(|event| event.sequence) {
            self.push_causal_edge(CausalEdge {
                from: CausalEntity::VirtualFile {
                    path: normalized.clone(),
                },
                to: CausalEntity::TraceEvent { sequence },
                relation: CausalRelation::MarkedExecutable,
                depth,
            });
        }
        Ok(())
    }
}
