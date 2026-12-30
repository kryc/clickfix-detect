use crate::{
    display_path_for, Engine, EventKind, Host, HostError, HostPlatform, TraceEvent, VirtualHost,
};

impl VirtualHost {
    /// Creates a second directory entry for the same virtual file.
    ///
    /// Hard links share file identity, content, and metadata. Linking an
    /// already-retained file consumes no additional file or byte quota;
    /// linking a baseline file promotes its identity under the normal quotas.
    ///
    /// # Errors
    ///
    /// Returns access, path-type, file-count, byte, or analysis-limit errors.
    /// Returns [`HostError::AlreadyExists`] when the destination is occupied.
    pub fn create_hard_link(&mut self, source: &str, destination: &str) -> Result<bool, HostError> {
        self.create_hard_link_from(source, destination, Engine::Runbox, 0)
    }

    pub(crate) fn create_hard_link_from(
        &mut self,
        source: &str,
        destination: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        if !self.existing_posix_parents(source)? || !self.existing_posix_parents(destination)? {
            return Ok(false);
        }
        if self.parent_is_file(source) || self.parent_is_file(destination) {
            return Err(HostError::NotDirectory);
        }
        if self.parent_search_denied(source) {
            return Err(HostError::AccessDenied);
        }
        let source_key = self.normalize_path(source);
        let destination_key = self.normalize_path(destination);
        let Some(source_file) = self.file_at(&source_key) else {
            return Ok(false);
        };
        let file_id = source_file.id;
        let source_baseline = source_file.baseline;
        if self.parent_search_denied(destination) {
            return Err(HostError::AccessDenied);
        }
        if self.directories.contains_key(&destination_key) {
            return Err(HostError::IsDirectory);
        }
        if self.is_file_path(&destination_key) {
            return Err(HostError::AlreadyExists);
        }
        if self.parent_write_denied(destination) {
            return Err(HostError::AccessDenied);
        }
        if let Some(parent) = self.parent_directory_key(&destination_key) {
            if !self.directories.contains_key(&parent) {
                return Ok(false);
            }
        }
        let hard_link_count = self
            .file_ids_by_path
            .len()
            .saturating_sub(self.file_links_by_id.len());
        if hard_link_count >= self.limits.max_virtual_hard_links {
            self.record_limit(engine, depth, "virtual hard-link limit reached");
            return Err(HostError::HardLinkLimit);
        }
        let promoted_len = if source_baseline {
            if self.retained_file_count >= self.limits.max_virtual_files {
                self.record_limit(engine, depth, "virtual file limit reached");
                return Err(HostError::FileLimit);
            }
            self.reserve_baseline_promotion(&source_key, engine, depth)?
        } else {
            0
        };
        let display = self.display_path(&display_path_for(self.platform, destination));
        self.file_links_by_id
            .entry(file_id)
            .or_default()
            .insert(destination_key.clone());
        self.file_ids_by_path
            .insert(destination_key.clone(), file_id);
        self.file_display_paths_by_path
            .insert(destination_key.clone(), display);
        if source_baseline {
            self.file_at_mut(&source_key)
                .expect("source file remains linked")
                .baseline = false;
            self.retained_file_count += 1;
            self.retained_file_bytes += promoted_len;
        }
        self.mark_parent_directory_modified(&destination_key);
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileWrite,
                format!("created hard link {destination_key}"),
            )
            .with_data("path", destination_key)
            .with_data("source", source_key),
        );
        Ok(true)
    }

    fn parent_directory_key(&self, path: &str) -> Option<String> {
        let separator = self.path_separator();
        let (parent, _) = path.rsplit_once(separator)?;
        if self.platform == HostPlatform::Windows && parent.ends_with(':') {
            Some(format!("{parent}{separator}"))
        } else if parent.is_empty() {
            Some(separator.to_string())
        } else {
            Some(parent.to_owned())
        }
    }
}
