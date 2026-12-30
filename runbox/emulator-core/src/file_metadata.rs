use crate::{
    content, Engine, EventKind, Host, HostError, TraceEvent, VirtualDirectoryAttributes,
    VirtualFileAttributes, VirtualFileId, VirtualHost, VirtualTimestamps,
};

impl VirtualHost {
    /// Returns a host-local identity that stays stable while the file is moved.
    #[must_use]
    pub fn virtual_file_id(&self, path: &str) -> Option<VirtualFileId> {
        let path = self.resolve_symbolic_link_path(path, true).ok()?;
        self.file_ids_by_path
            .get(&self.normalize_path(&path))
            .copied()
    }

    /// Returns metadata attributes for a live virtual file.
    #[must_use]
    pub fn virtual_file_attributes(&self, path: &str) -> Option<VirtualFileAttributes> {
        let path = self.resolve_symbolic_link_path(path, true).ok()?;
        self.file_at(&self.normalize_path(&path))
            .map(|file| file.attributes)
    }

    /// Returns the POSIX permission and special-mode bits of a live file.
    #[must_use]
    pub fn virtual_file_mode(&self, path: &str) -> Option<u16> {
        let path = self.resolve_symbolic_link_path(path, true).ok()?;
        self.file_at(&self.normalize_path(&path))
            .map(|file| file.posix_mode)
    }

    /// Returns timestamps for a live virtual file without changing its access time.
    #[must_use]
    pub fn virtual_file_timestamps(&self, path: &str) -> Option<VirtualTimestamps> {
        let path = self.resolve_symbolic_link_path(path, true).ok()?;
        self.file_at(&self.normalize_path(&path))
            .map(|file| file.timestamps)
    }

    /// Sets virtual file timestamps, returning false if the file is absent.
    ///
    /// # Errors
    ///
    /// Returns an access or host limit error.
    pub fn set_virtual_file_timestamps(
        &mut self,
        path: &str,
        timestamps: VirtualTimestamps,
    ) -> Result<bool, HostError> {
        self.set_virtual_file_timestamps_from(path, timestamps, Engine::Runbox, 0)
    }

    pub(super) fn set_virtual_file_timestamps_from(
        &mut self,
        path: &str,
        timestamps: VirtualTimestamps,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        let path = match self.resolve_symbolic_link_path(path, true) {
            Ok(path) => path,
            Err(HostError::NotFound) => return Ok(false),
            Err(error) => return Err(error),
        };
        if !self.existing_posix_parents(&path)? {
            return Ok(false);
        }
        self.check_path_search(&path)?;
        let normalized = self.normalize_path(&path);
        let Some(file) = self.file_at(&normalized) else {
            return Ok(false);
        };
        if file.timestamps == timestamps {
            return Ok(true);
        }
        let baseline = file.baseline;
        if baseline && self.retained_virtual_entry_count() >= self.limits.max_virtual_files {
            self.record_limit(engine, depth, "virtual file limit reached");
            return Err(HostError::FileLimit);
        }
        let promoted_len = self.reserve_baseline_promotion(&normalized, engine, depth)?;
        let file = self.file_at_mut(&normalized).expect("file exists");
        file.timestamps = timestamps;
        file.baseline = false;
        self.retained_file_count += usize::from(baseline);
        self.retained_file_bytes += promoted_len;
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileWrite,
                "set virtual file timestamps",
            )
            .with_data("path", normalized),
        );
        Ok(true)
    }

    /// Sets POSIX file mode metadata, updating modeled executable status.
    ///
    /// Returns false if the file does not exist.
    ///
    /// # Errors
    ///
    /// Returns an access or host limit error, or [`HostError::InvalidFileMode`].
    pub fn set_virtual_file_mode(&mut self, path: &str, mode: u16) -> Result<bool, HostError> {
        self.set_virtual_file_mode_from(path, mode, Engine::Runbox, 0)
    }

    /// Sets a file mode and records the originating engine and depth.
    ///
    /// # Errors
    ///
    /// Returns an access or host limit error, or [`HostError::InvalidFileMode`].
    pub fn set_virtual_file_mode_from(
        &mut self,
        path: &str,
        mode: u16,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        if mode > 0o7777 {
            return Err(HostError::InvalidFileMode);
        }
        let path = match self.resolve_symbolic_link_path(path, true) {
            Ok(path) => path,
            Err(HostError::NotFound) => return Ok(false),
            Err(error) => return Err(error),
        };
        if !self.existing_posix_parents(&path)? {
            return Ok(false);
        }
        self.check_path_search(&path)?;
        let normalized = self.normalize_path(&path);
        let Some(file) = self.file_at(&normalized) else {
            return Ok(false);
        };
        if file.posix_mode == mode {
            return Ok(true);
        }
        let becoming_executable = !file.executable && mode & 0o111 != 0;
        if becoming_executable {
            self.register_executable(&path, engine, depth)?;
        } else {
            let baseline = file.baseline;
            if baseline && self.retained_virtual_entry_count() >= self.limits.max_virtual_files {
                self.record_limit(engine, depth, "virtual file limit reached");
                return Err(HostError::FileLimit);
            }
            let promoted_len = self.reserve_baseline_promotion(&normalized, engine, depth)?;
            if let Some(file) = self.file_at_mut(&normalized) {
                file.baseline = false;
            }
            self.retained_file_count += usize::from(baseline);
            self.retained_file_bytes += promoted_len;
        }
        let Some(file) = self.file_at_mut(&normalized) else {
            return Ok(false);
        };
        file.posix_mode = mode;
        file.executable = mode & 0o111 != 0;
        self.emit(
            TraceEvent::new(depth, engine, EventKind::FileWrite, "set virtual file mode")
                .with_data("path", normalized)
                .with_data("mode", format!("{mode:04o}")),
        );
        Ok(true)
    }

    /// Sets Windows-style metadata attributes on a live file.
    ///
    /// Returns false if the file does not exist.
    ///
    /// # Errors
    ///
    /// Returns an access or host limit error, or an error for a file-valued
    /// parent.
    pub fn set_virtual_file_attributes(
        &mut self,
        path: &str,
        attributes: VirtualFileAttributes,
    ) -> Result<bool, HostError> {
        self.set_virtual_file_attributes_from(path, attributes, Engine::Runbox, 0)
    }

    /// Sets attributes and records the originating engine and depth.
    ///
    /// # Errors
    ///
    /// Returns an access or host limit error, or an error for a file-valued
    /// parent.
    pub fn set_virtual_file_attributes_from(
        &mut self,
        path: &str,
        attributes: VirtualFileAttributes,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        let path = match self.resolve_symbolic_link_path(path, true) {
            Ok(path) => path,
            Err(HostError::NotFound) => return Ok(false),
            Err(error) => return Err(error),
        };
        if !self.existing_posix_parents(&path)? {
            return Ok(false);
        }
        self.check_path_search(&path)?;
        let normalized = self.normalize_path(&path);
        let Some(file) = self.file_at(&normalized) else {
            return Ok(false);
        };
        if file.attributes == attributes {
            return Ok(true);
        }
        let baseline = file.baseline;
        if baseline && self.retained_virtual_entry_count() >= self.limits.max_virtual_files {
            self.record_limit(engine, depth, "virtual file limit reached");
            return Err(HostError::FileLimit);
        }
        let promoted_len = self.reserve_baseline_promotion(&normalized, engine, depth)?;
        let Some(file) = self.file_at_mut(&normalized) else {
            return Ok(false);
        };
        file.attributes = attributes;
        file.baseline = false;
        self.retained_file_count += usize::from(baseline);
        self.retained_file_bytes += promoted_len;
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileWrite,
                "set virtual file attributes",
            )
            .with_data("path", normalized)
            .with_data("entry_type", "attributes")
            .with_data("read_only", attributes.read_only.to_string())
            .with_data("hidden", attributes.hidden.to_string())
            .with_data("system", attributes.system.to_string())
            .with_data("archive", attributes.archive.to_string()),
        );
        Ok(true)
    }

    /// Reads a bounded range of a live virtual file without caching the
    /// complete decompressed file.
    ///
    /// # Errors
    ///
    /// Returns a memory-limit, allocation or invalid-chunk error. This
    /// read-only accessor returns the limit error without recording an event.
    pub fn virtual_file_content_range(
        &self,
        path: &str,
        offset: usize,
        length: usize,
    ) -> Result<Option<Vec<u8>>, content::ContentStoreError> {
        let Some(file) = self.file_at(&self.normalize_path(path)) else {
            return Ok(None);
        };
        let read_len = length.min(file.content.len().saturating_sub(offset));
        let _reservation = self
            .memory_budget
            .reserve(read_len)
            .map_err(|_| content::ContentStoreError::MemoryLimit)?;
        file.content
            .read_range_with_budget(offset, length, Some(&self.memory_budget))
            .map(Some)
    }

    #[must_use]
    pub fn virtual_file_paths(&self) -> Vec<String> {
        self.file_ids_by_path.keys().cloned().collect()
    }

    /// Returns the case-preserving path spelling of a live virtual file.
    #[must_use]
    pub fn virtual_file_display_path(&self, path: &str) -> Option<&str> {
        self.file_display_paths_by_path
            .get(&self.normalize_path(path))
            .map(String::as_str)
    }

    #[must_use]
    pub fn virtual_directory_paths(&self) -> Vec<String> {
        self.directories.keys().cloned().collect()
    }

    /// Returns the case-preserving path spelling of a virtual directory.
    #[must_use]
    pub fn virtual_directory_display_path(&self, path: &str) -> Option<&str> {
        self.directories
            .get(&self.normalize_path(path))
            .map(|directory| directory.display_path.as_str())
    }

    /// Returns metadata attributes for a live virtual directory.
    #[must_use]
    pub fn virtual_directory_attributes(&self, path: &str) -> Option<VirtualDirectoryAttributes> {
        let path = self.resolve_symbolic_link_path(path, true).ok()?;
        self.directories
            .get(&self.normalize_path(&path))
            .map(|directory| directory.attributes)
    }

    /// Returns the POSIX mode of a live directory.
    #[must_use]
    pub fn virtual_directory_mode(&self, path: &str) -> Option<u16> {
        let path = self.resolve_symbolic_link_path(path, true).ok()?;
        self.directories
            .get(&self.normalize_path(&path))
            .map(|directory| directory.posix_mode)
    }

    /// Returns timestamps for a virtual directory.
    #[must_use]
    pub fn virtual_directory_timestamps(&self, path: &str) -> Option<VirtualTimestamps> {
        let path = self.resolve_symbolic_link_path(path, true).ok()?;
        self.directories
            .get(&self.normalize_path(&path))
            .map(|directory| directory.timestamps)
    }

    /// Sets directory timestamps, returning false if the directory is absent.
    ///
    /// # Errors
    ///
    /// Returns an access or host limit error.
    pub fn set_virtual_directory_timestamps(
        &mut self,
        path: &str,
        timestamps: VirtualTimestamps,
    ) -> Result<bool, HostError> {
        self.set_virtual_directory_timestamps_from(path, timestamps, Engine::Runbox, 0)
    }

    pub(super) fn set_virtual_directory_timestamps_from(
        &mut self,
        path: &str,
        timestamps: VirtualTimestamps,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        let path = match self.resolve_symbolic_link_path(path, true) {
            Ok(path) => path,
            Err(HostError::NotFound) => return Ok(false),
            Err(error) => return Err(error),
        };
        if !self.existing_posix_parents(&path)? {
            return Ok(false);
        }
        self.check_path_search(&path)?;
        let normalized = self.normalize_path(&path);
        let Some(directory) = self.directories.get_mut(&normalized) else {
            return Ok(false);
        };
        if directory.timestamps == timestamps {
            return Ok(true);
        }
        directory.timestamps = timestamps;
        directory.baseline = false;
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileWrite,
                "set virtual directory timestamps",
            )
            .with_data("path", normalized),
        );
        Ok(true)
    }

    /// Sets directory mode metadata.
    ///
    /// # Errors
    ///
    /// Returns an access or host limit error, or [`HostError::InvalidFileMode`].
    pub fn set_virtual_directory_mode(&mut self, path: &str, mode: u16) -> Result<bool, HostError> {
        self.set_virtual_directory_mode_from(path, mode, Engine::Runbox, 0)
    }

    /// Sets directory mode metadata and records the originating engine and depth.
    ///
    /// # Errors
    ///
    /// Returns an access or host limit error, or [`HostError::InvalidFileMode`].
    pub fn set_virtual_directory_mode_from(
        &mut self,
        path: &str,
        mode: u16,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        if mode > 0o7777 {
            return Err(HostError::InvalidFileMode);
        }
        let path = match self.resolve_symbolic_link_path(path, true) {
            Ok(path) => path,
            Err(HostError::NotFound) => return Ok(false),
            Err(error) => return Err(error),
        };
        if !self.existing_posix_parents(&path)? {
            return Ok(false);
        }
        self.check_path_search(&path)?;
        let normalized = self.normalize_path(&path);
        let Some(directory) = self.directories.get_mut(&normalized) else {
            return Ok(false);
        };
        if directory.posix_mode == mode {
            return Ok(true);
        }
        directory.posix_mode = mode;
        directory.baseline = false;
        if mode & 0o100 == 0 {
            self.denied_search_directories.insert(normalized.clone());
        } else {
            self.denied_search_directories.remove(&normalized);
        }
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileWrite,
                "set virtual directory mode",
            )
            .with_data("path", normalized)
            .with_data("entry_type", "directory_mode")
            .with_data("mode", format!("{mode:04o}")),
        );
        Ok(true)
    }

    /// Sets directory attributes without enforcing the attributes themselves.
    ///
    /// Returns false if the directory does not exist.
    ///
    /// # Errors
    ///
    /// Returns an access error, an error for a file-valued parent, or an
    /// analysis-limit error.
    pub fn set_virtual_directory_attributes(
        &mut self,
        path: &str,
        attributes: VirtualDirectoryAttributes,
    ) -> Result<bool, HostError> {
        self.set_virtual_directory_attributes_from(path, attributes, Engine::Runbox, 0)
    }

    /// Sets directory attributes and records the originating engine and depth.
    ///
    /// # Errors
    ///
    /// Returns an access error, an error for a file-valued parent, or an
    /// analysis-limit error.
    pub fn set_virtual_directory_attributes_from(
        &mut self,
        path: &str,
        attributes: VirtualDirectoryAttributes,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        let path = match self.resolve_symbolic_link_path(path, true) {
            Ok(path) => path,
            Err(HostError::NotFound) => return Ok(false),
            Err(error) => return Err(error),
        };
        if !self.existing_posix_parents(&path)? {
            return Ok(false);
        }
        self.check_path_search(&path)?;
        let normalized = self.normalize_path(&path);
        let Some(directory) = self.directories.get_mut(&normalized) else {
            return Ok(false);
        };
        if directory.attributes == attributes {
            return Ok(true);
        }
        directory.attributes = attributes;
        directory.baseline = false;
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileWrite,
                "set virtual directory attributes",
            )
            .with_data("path", normalized)
            .with_data("entry_type", "directory_attributes")
            .with_data("read_only", attributes.read_only.to_string())
            .with_data("hidden", attributes.hidden.to_string())
            .with_data("system", attributes.system.to_string())
            .with_data("archive", attributes.archive.to_string()),
        );
        Ok(true)
    }
}
