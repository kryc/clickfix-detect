use crate::{
    content, ArtifactKind, Engine, EventKind, Host, HostError, TraceEvent,
    VirtualAlternateStreamSnapshot, VirtualExtendedAttributeSnapshot, VirtualHost,
};
use std::collections::BTreeMap;

pub(super) const ATTRIBUTE_ENTRY_BYTES: usize = std::mem::size_of::<(String, StoredAttribute)>();

pub(super) fn attribute_metadata_bytes(attributes: &BTreeMap<String, StoredAttribute>) -> usize {
    attributes
        .values()
        .map(|attribute| attribute.metadata_bytes)
        .sum()
}

/// Attribute names and their shared-memory reservation.
#[derive(Debug)]
pub struct AccountedAttributeNames {
    names: Vec<String>,
    _reservation: crate::memory::MemoryReservation,
}

impl AccountedAttributeNames {
    #[must_use]
    pub fn as_slice(&self) -> &[String] {
        &self.names
    }
}

/// An extended attribute value and its shared-memory reservation.
#[derive(Debug)]
pub struct AccountedAttributeValue {
    pub(super) value: Vec<u8>,
    pub(super) _reservation: crate::memory::MemoryReservation,
}

impl AccountedAttributeValue {
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.value
    }
}

#[derive(Debug, Clone)]
pub(super) struct StoredAttribute {
    pub(super) artifact_id: usize,
    pub(super) size: usize,
    pub(super) metadata_bytes: usize,
}

impl StoredAttribute {
    pub(super) fn snapshot(&self, name: &str) -> VirtualExtendedAttributeSnapshot {
        VirtualExtendedAttributeSnapshot {
            name: name.into(),
            size: self.size,
            artifact_id: self.artifact_id,
        }
    }

    pub(super) fn stream_snapshot(&self, name: &str) -> VirtualAlternateStreamSnapshot {
        VirtualAlternateStreamSnapshot {
            name: name.into(),
            size: self.size,
            artifact_id: self.artifact_id,
        }
    }
}

fn store_attribute(
    attributes: &mut BTreeMap<String, StoredAttribute>,
    name: &str,
    new_name: Option<String>,
    attribute: StoredAttribute,
) {
    if let Some(name) = new_name {
        attributes.insert(name, attribute);
    } else {
        *attributes.get_mut(name).expect("attribute exists") = attribute;
    }
}

impl VirtualHost {
    fn prepare_extended_attribute_name(
        &mut self,
        name: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<(String, crate::memory::MemoryReservation), HostError> {
        self.prepare_attribute_name(
            name,
            engine,
            depth,
            "extended attribute metadata memory limit reached",
        )
    }

    pub(super) fn prepare_attribute_name(
        &mut self,
        name: &str,
        engine: Engine,
        depth: usize,
        limit_message: &str,
    ) -> Result<(String, crate::memory::MemoryReservation), HostError> {
        let result = (|| {
            let size = name
                .len()
                .checked_add(ATTRIBUTE_ENTRY_BYTES)
                .ok_or(HostError::MemoryLimit)?;
            let mut reservation = self
                .memory_budget
                .reserve(size)
                .map_err(|_| HostError::MemoryLimit)?;
            let mut key = String::new();
            key.try_reserve_exact(name.len())
                .map_err(|_| HostError::MemoryLimit)?;
            reservation
                .grow(key.capacity() - name.len())
                .map_err(|_| HostError::MemoryLimit)?;
            key.push_str(name);
            Ok((key, reservation))
        })();
        if result.is_err() {
            self.record_limit(engine, depth, limit_message);
        }
        result
    }

    /// Lists extended attribute names while accounting for the returned allocation.
    ///
    /// # Errors
    ///
    /// Returns an access, path, analysis-limit, or memory-limit error.
    pub fn list_extended_attributes_accounted(
        &mut self,
        path: &str,
        depth: usize,
    ) -> Result<Option<AccountedAttributeNames>, HostError> {
        self.check_analysis_limit()?;
        let Some(key) = self.extended_attribute_key(path)? else {
            return Ok(None);
        };
        self.check_extended_attribute_access(&key, false)?;
        let attributes = self
            .file_at(&key)
            .map(|file| &file.extended_attributes)
            .or_else(|| {
                self.directories
                    .get(&key)
                    .map(|directory| &directory.extended_attributes)
            });
        let Some(attributes) = attributes else {
            return Ok(None);
        };
        let result = copy_accounted_names(attributes, &self.memory_budget).map(Some);
        if matches!(result, Err(HostError::MemoryLimit)) {
            self.record_limit(
                Engine::Runbox,
                depth,
                "extended attribute name memory limit reached",
            );
        }
        result
    }

    /// Lists the names of extended attributes on a live file or directory.
    ///
    /// The returned allocation is not budgeted; use
    /// [`Self::list_extended_attributes_accounted`] when enforcing the shared budget.
    ///
    /// # Errors
    ///
    /// Returns an access, path, or analysis-limit error.
    pub fn list_extended_attributes(&self, path: &str) -> Result<Option<Vec<String>>, HostError> {
        self.check_analysis_limit()?;
        let Some(key) = self.extended_attribute_key(path)? else {
            return Ok(None);
        };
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

    /// Reads the complete retained value while accounting for the returned allocation.
    ///
    /// # Errors
    ///
    /// Returns an access, path, allocation, or analysis-limit error.
    pub fn read_extended_attribute_accounted(
        &mut self,
        path: &str,
        name: &str,
        depth: usize,
    ) -> Result<Option<AccountedAttributeValue>, HostError> {
        self.check_analysis_limit()?;
        let Some(key) = self.extended_attribute_key(path)? else {
            return Ok(None);
        };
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
        self.read_accounted_attribute(
            attribute.artifact_id,
            attribute.size,
            depth,
            "extended attribute read memory limit reached",
        )
    }

    pub(super) fn read_accounted_attribute(
        &mut self,
        artifact_id: usize,
        size: usize,
        depth: usize,
        limit_message: &str,
    ) -> Result<Option<AccountedAttributeValue>, HostError> {
        let id = self.artifact_content[artifact_id - 1];
        let reservation = self.memory_budget.reserve(size);
        let Ok(mut reservation) = reservation else {
            self.record_limit(Engine::Runbox, depth, limit_message);
            return Err(HostError::MemoryLimit);
        };
        match self
            .evidence
            .read_range_with_budget(id, 0, usize::MAX, &self.memory_budget)
        {
            Ok(Some(value)) => {
                if reservation
                    .grow(value.capacity().saturating_sub(size))
                    .is_err()
                {
                    self.record_limit(Engine::Runbox, depth, limit_message);
                    return Err(HostError::MemoryLimit);
                }
                Ok(Some(AccountedAttributeValue {
                    value,
                    _reservation: reservation,
                }))
            }
            Ok(None) => Ok(None),
            Err(content::ContentStoreError::MemoryLimit) => {
                self.record_limit(Engine::Runbox, depth, limit_message);
                Err(HostError::MemoryLimit)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Reads the complete retained value of an extended attribute.
    ///
    /// The returned allocation is not budgeted; use
    /// [`Self::read_extended_attribute_accounted`] when enforcing the shared budget.
    ///
    /// # Errors
    ///
    /// Returns an access, path, allocation, or analysis-limit error.
    pub fn read_extended_attribute(
        &mut self,
        path: &str,
        name: &str,
    ) -> Result<Option<Vec<u8>>, HostError> {
        Ok(self
            .read_extended_attribute_accounted(path, name, 0)?
            .map(|attribute| attribute.value))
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
        let Some(key) = self.extended_attribute_key(path)? else {
            return Ok(false);
        };
        if name.is_empty() || name.contains('\0') {
            return Err(HostError::InvalidExtendedAttributeName);
        }
        let file = self.file_at(&key);
        let directory = self.directories.get(&key);
        if file.is_none() && directory.is_none() {
            return Ok(false);
        }
        self.check_extended_attribute_access(&key, true)?;
        let baseline = file.is_some_and(|file| file.baseline);
        if baseline && self.retained_virtual_entry_count() >= self.limits.max_virtual_files {
            self.record_limit(engine, depth, "virtual file limit reached");
            return Err(HostError::FileLimit);
        }
        let old_attribute = file
            .and_then(|file| file.extended_attributes.get(name))
            .or_else(|| directory.and_then(|directory| directory.extended_attributes.get(name)));
        let old_size = old_attribute.map_or(0, |attribute| attribute.size);
        let metadata_bytes = old_attribute.map_or(0, |attribute| attribute.metadata_bytes);
        let exists = old_attribute.is_some();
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
        let (new_name, name_reservation) = if exists {
            (None, None)
        } else {
            let (name, reservation) = self.prepare_extended_attribute_name(name, engine, depth)?;
            (Some(name), Some(reservation))
        };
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
            metadata_bytes: new_name.as_ref().map_or(metadata_bytes, |name| {
                name.capacity() + ATTRIBUTE_ENTRY_BYTES
            }),
        };
        if let Some(file) = self.file_at_mut(&key) {
            store_attribute(&mut file.extended_attributes, name, new_name, attribute);
            file.baseline = false;
        } else if let Some(directory) = self.directories.get_mut(&key) {
            store_attribute(
                &mut directory.extended_attributes,
                name,
                new_name,
                attribute,
            );
            directory.baseline = false;
        }
        if let Some(reservation) = name_reservation {
            self.memory_budget.retain(reservation);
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
        let Some(key) = self.extended_attribute_key(path)? else {
            return Ok(false);
        };
        self.check_extended_attribute_access(&key, true)?;
        let attribute = if let Some(file) = self.file_at_mut(&key) {
            file.extended_attributes.remove_entry(name)
        } else {
            self.directories
                .get_mut(&key)
                .and_then(|directory| directory.extended_attributes.remove_entry(name))
        };
        let Some((name, attribute)) = attribute else {
            return Ok(false);
        };
        self.memory_budget
            .release_retained(attribute.metadata_bytes);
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

    pub(super) fn extended_attribute_key(&self, path: &str) -> Result<Option<String>, HostError> {
        let resolved = match self.resolve_symbolic_link_path(path, true) {
            Ok(path) => path,
            Err(HostError::NotFound) => return Ok(None),
            Err(error) => return Err(error),
        };
        if !self.existing_posix_parents(&resolved)? {
            return Ok(None);
        }
        self.check_path_search(&resolved)?;
        Ok(Some(self.normalize_path(&resolved)))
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

pub(super) fn copy_accounted_names(
    attributes: &BTreeMap<String, StoredAttribute>,
    budget: &crate::memory::MemoryBudget,
) -> Result<AccountedAttributeNames, HostError> {
    let allocated = attributes
        .len()
        .checked_mul(std::mem::size_of::<String>())
        .and_then(|bytes| {
            attributes
                .keys()
                .try_fold(bytes, |total, name| total.checked_add(name.len()))
        });
    let reservation = budget
        .reserve(allocated.ok_or(HostError::MemoryLimit)?)
        .map_err(|_| HostError::MemoryLimit)?;
    let mut names = Vec::new();
    names
        .try_reserve_exact(attributes.len())
        .map_err(|_| HostError::MemoryLimit)?;
    for name in attributes.keys() {
        let mut copy = String::new();
        copy.try_reserve_exact(name.len())
            .map_err(|_| HostError::MemoryLimit)?;
        copy.push_str(name);
        names.push(copy);
    }
    Ok(AccountedAttributeNames {
        names,
        _reservation: reservation,
    })
}
