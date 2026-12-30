use crate::{
    content, ArtifactKind, Engine, EventKind, Host, HostError, TraceEvent,
    VirtualExtendedAttributeSnapshot, VirtualHost,
};

#[derive(Debug, Clone)]
pub(super) struct StoredAttribute {
    artifact_id: usize,
    pub(super) size: usize,
}

impl StoredAttribute {
    pub(super) fn snapshot(&self, name: &str) -> VirtualExtendedAttributeSnapshot {
        VirtualExtendedAttributeSnapshot {
            name: name.into(),
            size: self.size,
            artifact_id: self.artifact_id,
        }
    }
}

impl VirtualHost {
    /// Lists the names of extended attributes on a live file or directory.
    ///
    /// # Errors
    ///
    /// Returns an access, path, or analysis-limit error.
    pub fn list_extended_attributes(&self, path: &str) -> Result<Option<Vec<String>>, HostError> {
        self.check_analysis_limit()?;
        self.check_path_search(path)?;
        let key = self.normalize_path(path);
        self.check_extended_attribute_access(&key, false)?;
        Ok(self
            .file_at(&key)
            .map(|file| file.extended_attributes.keys().cloned().collect())
            .or_else(|| {
                self.directories
                    .get(&key)
                    .map(|directory| directory.extended_attributes.keys().cloned().collect())
            }))
    }

    /// Reads the complete retained value of an extended attribute.
    ///
    /// # Errors
    ///
    /// Returns an access, path, allocation, or analysis-limit error.
    pub fn read_extended_attribute(
        &mut self,
        path: &str,
        name: &str,
    ) -> Result<Option<Vec<u8>>, HostError> {
        self.check_analysis_limit()?;
        self.check_path_search(path)?;
        let key = self.normalize_path(path);
        self.check_extended_attribute_access(&key, false)?;
        let attribute = self
            .file_at(&key)
            .and_then(|file| file.extended_attributes.get(name))
            .or_else(|| {
                self.directories
                    .get(&key)
                    .and_then(|directory| directory.extended_attributes.get(name))
            });
        let Some(attribute) = attribute else {
            return Ok(None);
        };
        let id = self.artifact_content[attribute.artifact_id - 1];
        let reservation = self.memory_budget.reserve(attribute.size);
        let Ok(_reservation) = reservation else {
            self.record_limit(
                Engine::Runbox,
                0,
                "extended attribute read memory limit reached",
            );
            return Err(HostError::MemoryLimit);
        };
        match self
            .evidence
            .read_range_with_budget(id, 0, usize::MAX, &self.memory_budget)
        {
            Ok(value) => Ok(value),
            Err(content::ContentStoreError::MemoryLimit) => {
                self.record_limit(
                    Engine::Runbox,
                    0,
                    "extended attribute read memory limit reached",
                );
                Err(HostError::MemoryLimit)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Sets an extended attribute on a live file or directory.
    ///
    /// Complete values are retained as artifacts. The value that exhausts the
    /// evidence budget remains available even though subsequent work stops.
    ///
    /// # Errors
    ///
    /// Returns a path, access, capacity, artifact, or analysis-limit error.
    pub fn set_extended_attribute(
        &mut self,
        path: &str,
        name: &str,
        value: &[u8],
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        self.check_path_search(path)?;
        if name.is_empty() || name.contains('\0') {
            return Err(HostError::InvalidExtendedAttributeName);
        }
        let key = self.normalize_path(path);
        let file = self.file_at(&key);
        let directory = self.directories.get(&key);
        if file.is_none() && directory.is_none() {
            return Ok(false);
        }
        self.check_extended_attribute_access(&key, true)?;
        let baseline = file.is_some_and(|file| file.baseline);
        if baseline && self.retained_file_count >= self.limits.max_virtual_files {
            self.record_limit(engine, depth, "virtual file limit reached");
            return Err(HostError::FileLimit);
        }
        let old_size = file
            .and_then(|file| file.extended_attributes.get(name))
            .or_else(|| directory.and_then(|directory| directory.extended_attributes.get(name)))
            .map_or(0, |attribute| attribute.size);
        let promoted_len = self.reserve_baseline_promotion(&key, engine, depth)?;
        let retained = self
            .retained_file_bytes
            .saturating_sub(old_size)
            .checked_add(promoted_len)
            .and_then(|bytes| bytes.checked_add(value.len()))
            .filter(|bytes| {
                *bytes <= self.limits.max_total_virtual_file_bytes
                    && value.len() <= self.limits.max_artifact_bytes
            });
        let Some(retained) = retained else {
            self.record_limit(
                engine,
                depth,
                "extended attribute exceeds virtual file budget",
            );
            return Err(HostError::DiskFull);
        };
        let volume = self.volume_after_write(old_size, value.len(), engine, depth)?;
        if self.artifacts.len() >= self.limits.max_artifacts {
            self.record_limit(engine, depth, "artifact count limit reached");
            return Err(HostError::ArtifactLimit);
        }
        let artifact_id = self.add_artifact(
            ArtifactKind::ExtendedAttribute,
            &format!("{key}:xattr:{name}"),
            "application/octet-stream",
            value,
            depth,
        );
        if artifact_id == 0 {
            return Err(HostError::EvidenceLimit);
        }
        let attribute = StoredAttribute {
            artifact_id,
            size: value.len(),
        };
        if let Some(file) = self.file_at_mut(&key) {
            file.extended_attributes.insert(name.into(), attribute);
            file.baseline = false;
        } else if let Some(directory) = self.directories.get_mut(&key) {
            directory.extended_attributes.insert(name.into(), attribute);
            directory.baseline = false;
        }
        self.retained_file_count += usize::from(baseline);
        self.retained_file_bytes = retained;
        self.volume_used_bytes = volume;
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileWrite,
                "set extended attribute",
            )
            .with_data("path", key)
            .with_data("name", name)
            .with_data("artifact_id", artifact_id.to_string()),
        );
        Ok(true)
    }

    /// Removes an extended attribute, leaving its previously retained value queryable.
    ///
    /// # Errors
    ///
    /// Returns an access, path, or analysis-limit error.
    pub fn remove_extended_attribute(
        &mut self,
        path: &str,
        name: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        self.check_path_search(path)?;
        let key = self.normalize_path(path);
        self.check_extended_attribute_access(&key, true)?;
        let attribute = if let Some(file) = self.file_at_mut(&key) {
            file.extended_attributes.remove(name)
        } else {
            self.directories
                .get_mut(&key)
                .and_then(|directory| directory.extended_attributes.remove(name))
        };
        let Some(attribute) = attribute else {
            return Ok(false);
        };
        self.retained_file_bytes -= attribute.size;
        self.volume_used_bytes -= attribute.size;
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileWrite,
                "removed extended attribute",
            )
            .with_data("path", key)
            .with_data("name", name),
        );
        Ok(true)
    }

    fn check_extended_attribute_access(&self, key: &str, write: bool) -> Result<(), HostError> {
        let bit = if write { 0o200 } else { 0o400 };
        let mode = self.file_at(key).map(|file| file.posix_mode).or_else(|| {
            self.directories
                .get(key)
                .map(|directory| directory.posix_mode)
        });
        if mode.is_some_and(|mode| mode & bit == 0) {
            Err(HostError::AccessDenied)
        } else {
            Ok(())
        }
    }
}
