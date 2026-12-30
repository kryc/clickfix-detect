use crate::{
    extended_attributes::{copy_accounted_names, AccountedAttributeNames, AccountedAttributeValue},
    Engine, EventKind, Host, HostError, HostPlatform, TraceEvent, VirtualHost,
};
use std::collections::BTreeMap;

use crate::extended_attributes::StoredAttribute;

/// Named-stream names and their shared-memory reservation.
pub type AccountedAlternateStreamNames = AccountedAttributeNames;

/// Named-stream bytes and their shared-memory reservation.
pub type AccountedAlternateStreamValue = AccountedAttributeValue;

/// Stream bytes and the reservation held while they are in use.
pub type ReservedAlternateStreamRead = (Vec<u8>, Option<crate::memory::MemoryReservation>);

/// Stream names and the reservation held while they are in use.
pub type ReservedAlternateStreamNames = (Vec<String>, Option<crate::memory::MemoryReservation>);

/// Copies named streams after a file's default content has been copied.
///
/// Existing destination streams absent from the source are removed after the
/// source streams have been written. The operation is not atomic.
///
/// # Errors
///
/// Returns path, access, capacity, memory, or evidence errors.
pub fn copy_file_alternate_streams(
    host: &mut dyn Host,
    source: &str,
    destination: &str,
    engine: Engine,
    depth: usize,
) -> Result<(), HostError> {
    if host.platform() != HostPlatform::Windows
        || crate::windows::split_windows_stream_path(source)?.is_some()
        || crate::windows::split_windows_stream_path(destination)?.is_some()
    {
        return Ok(());
    }
    let (names, _names_reservation) = match host.list_alternate_streams_reserved(source, depth) {
        Ok(Some(names)) => names,
        Ok(None) => return Err(HostError::NotFound),
        Err(HostError::UnsupportedOperation) => {
            host.unsupported(
                engine,
                depth,
                "alternate stream copying is unavailable on this host",
            );
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    for name in &names {
        let (value, _value_reservation) = host
            .read_alternate_stream_reserved(source, name, depth)?
            .ok_or(HostError::NotFound)?;
        if !host.set_alternate_stream(destination, name, &value, engine, depth)? {
            return Err(HostError::NotFound);
        }
    }
    let (destination_names, _destination_reservation) = host
        .list_alternate_streams_reserved(destination, depth)?
        .ok_or(HostError::NotFound)?;
    for name in destination_names {
        if !names
            .iter()
            .any(|source_name| source_name.eq_ignore_ascii_case(&name))
        {
            host.remove_alternate_stream(destination, &name, engine, depth)?;
        }
    }
    Ok(())
}

fn validate_name(name: &str) -> Result<(), HostError> {
    if name.is_empty() || name.contains(['\0', ':', '\\', '/']) {
        Err(HostError::InvalidAlternateStreamName)
    } else {
        Ok(())
    }
}

fn find_stream<'a>(
    streams: &'a BTreeMap<String, StoredAttribute>,
    name: &str,
) -> Option<&'a StoredAttribute> {
    streams
        .iter()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
        .map(|(_, stream)| stream)
}

impl VirtualHost {
    pub(super) fn reject_stream_path(&self, path: &str) -> Result<(), HostError> {
        if self.platform == HostPlatform::Windows
            && crate::windows::split_windows_stream_path(path)?.is_some()
        {
            return Err(HostError::UnsupportedOperation);
        }
        Ok(())
    }

    pub(super) fn default_stream_owner<'a>(&self, path: &'a str) -> Result<&'a str, HostError> {
        if self.platform == HostPlatform::Windows {
            if let Some(stream) = crate::windows::split_windows_stream_path(path)? {
                return match stream.stream {
                    crate::windows::WindowsStreamName::Default => Ok(stream.owner),
                    crate::windows::WindowsStreamName::Named(_) => {
                        Err(HostError::UnsupportedOperation)
                    }
                };
            }
        }
        Ok(path)
    }

    fn alternate_stream_key(&self, path: &str) -> Result<Option<String>, HostError> {
        if self.platform != HostPlatform::Windows {
            return Err(HostError::UnsupportedPlatform);
        }
        self.extended_attribute_key(path)
    }

    fn alternate_streams(&self, key: &str) -> Option<&BTreeMap<String, StoredAttribute>> {
        self.file_at(key)
            .map(|file| &file.alternate_streams)
            .or_else(|| {
                self.directories
                    .get(key)
                    .map(|directory| &directory.alternate_streams)
            })
    }

    fn alternate_streams_mut(
        &mut self,
        key: &str,
    ) -> Option<&mut BTreeMap<String, StoredAttribute>> {
        if self.file_at(key).is_some() {
            self.file_at_mut(key)
                .map(|file| &mut file.alternate_streams)
        } else {
            self.directories
                .get_mut(key)
                .map(|directory| &mut directory.alternate_streams)
        }
    }

    fn check_alternate_stream_access(&self, key: &str, write: bool) -> Result<(), HostError> {
        if if write {
            self.content_write_protected_path(key)
        } else {
            self.content_read_protected_path(key)
        } {
            Err(HostError::AccessDenied)
        } else {
            Ok(())
        }
    }

    fn store_alternate_stream(
        &mut self,
        key: &str,
        name: &str,
        new_name: Option<String>,
        stream: StoredAttribute,
    ) {
        let streams = self
            .alternate_streams_mut(key)
            .expect("stream owner exists");
        if let Some(new_name) = new_name {
            streams.insert(new_name, stream);
        } else {
            let (_, existing) = streams
                .iter_mut()
                .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
                .expect("stream exists");
            *existing = stream;
        }
    }

    pub(super) fn write_alternate_stream_path(
        &mut self,
        path: &str,
        name: &str,
        bytes: &[u8],
        append: bool,
        engine: Engine,
        depth: usize,
    ) -> Result<(), HostError> {
        self.check_analysis_limit()?;
        validate_name(name)?;
        let Some(key) = self.alternate_stream_key(path)? else {
            return Err(HostError::NotFound);
        };
        let prior = self
            .alternate_streams(&key)
            .and_then(|streams| find_stream(streams, name))
            .map(|stream| (stream.artifact_id, stream.size));
        if !append || prior.is_none() {
            return self
                .set_alternate_stream(&key, name, bytes, engine, depth)?
                .then_some(())
                .ok_or(HostError::NotFound);
        }
        self.check_alternate_stream_access(&key, true)?;
        let (artifact_id, size) = prior.expect("checked stream existence");
        let total = size.checked_add(bytes.len()).ok_or(HostError::DiskFull)?;
        if total > self.limits.max_artifact_bytes {
            self.record_limit(engine, depth, "alternate stream exceeds artifact limit");
            return Err(HostError::DiskFull);
        }
        let mut previous = self
            .read_accounted_attribute(
                artifact_id,
                size,
                depth,
                "alternate stream append memory limit reached",
            )?
            .ok_or(HostError::NotFound)?;
        let capacity = previous.value.capacity();
        let growth = total.saturating_sub(capacity);
        if previous.reservation.grow(growth).is_err()
            || previous.value.try_reserve_exact(bytes.len()).is_err()
            || previous
                .reservation
                .grow(previous.value.capacity().saturating_sub(capacity + growth))
                .is_err()
        {
            self.record_limit(
                engine,
                depth,
                "alternate stream append memory limit reached",
            );
            return Err(HostError::MemoryLimit);
        }
        previous.value.extend_from_slice(bytes);
        self.set_alternate_stream(&key, name, &previous.value, engine, depth)?
            .then_some(())
            .ok_or(HostError::NotFound)
    }

    pub(super) fn create_alternate_stream_exclusive(
        &mut self,
        path: &str,
        name: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        validate_name(name)?;
        let key = self
            .alternate_stream_key(path)?
            .ok_or(HostError::NotFound)?;
        let streams = self.alternate_streams(&key).ok_or(HostError::NotFound)?;
        if find_stream(streams, name).is_some() {
            return Ok(false);
        }
        self.set_alternate_stream(&key, name, &[], engine, depth)?
            .then_some(true)
            .ok_or(HostError::NotFound)
    }

    /// Lists named streams on a Windows file or directory.
    ///
    /// The returned allocation is unaccounted; use
    /// [`Self::list_alternate_streams_accounted`] with a shared memory budget.
    ///
    /// # Errors
    ///
    /// Returns a platform, access, path, or analysis-limit error.
    pub fn list_alternate_streams(&self, path: &str) -> Result<Option<Vec<String>>, HostError> {
        self.check_analysis_limit()?;
        let Some(key) = self.alternate_stream_key(path)? else {
            return Ok(None);
        };
        self.check_alternate_stream_access(&key, false)?;
        Ok(self
            .alternate_streams(&key)
            .map(|streams| streams.keys().cloned().collect()))
    }

    /// Returns the size of a named stream, or `None` if it or its owner is absent.
    ///
    /// # Errors
    ///
    /// Returns a platform, name, access, path, or analysis-limit error.
    pub fn alternate_stream_size(
        &self,
        path: &str,
        name: &str,
    ) -> Result<Option<usize>, HostError> {
        self.check_analysis_limit()?;
        validate_name(name)?;
        let Some(key) = self.alternate_stream_key(path)? else {
            return Ok(None);
        };
        self.check_alternate_stream_access(&key, false)?;
        Ok(self
            .alternate_streams(&key)
            .and_then(|streams| find_stream(streams, name))
            .map(|stream| stream.size))
    }

    /// Lists named streams while reserving the returned allocation.
    ///
    /// # Errors
    ///
    /// Returns a platform, access, path, analysis-limit, or memory-limit error.
    pub fn list_alternate_streams_accounted(
        &mut self,
        path: &str,
        depth: usize,
    ) -> Result<Option<AccountedAlternateStreamNames>, HostError> {
        self.check_analysis_limit()?;
        let Some(key) = self.alternate_stream_key(path)? else {
            return Ok(None);
        };
        self.check_alternate_stream_access(&key, false)?;
        let Some(streams) = self.alternate_streams(&key) else {
            return Ok(None);
        };
        let result = copy_accounted_names(streams, &self.memory_budget).map(Some);
        if matches!(result, Err(HostError::MemoryLimit)) {
            self.record_limit(
                Engine::Runbox,
                depth,
                "alternate stream name memory limit reached",
            );
        }
        result
    }

    /// Reads a complete named stream with its returned allocation reserved.
    ///
    /// # Errors
    ///
    /// Returns a platform, name, access, path, allocation, or analysis-limit error.
    pub fn read_alternate_stream_accounted(
        &mut self,
        path: &str,
        name: &str,
        depth: usize,
    ) -> Result<Option<AccountedAlternateStreamValue>, HostError> {
        self.read_alternate_stream_accounted_from(path, name, Engine::Runbox, depth)
    }

    pub(super) fn read_alternate_stream_accounted_from(
        &mut self,
        path: &str,
        name: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<Option<AccountedAlternateStreamValue>, HostError> {
        self.check_analysis_limit()?;
        validate_name(name)?;
        let Some(key) = self.alternate_stream_key(path)? else {
            return Ok(None);
        };
        self.check_alternate_stream_access(&key, false)?;
        let Some(stream) = self
            .alternate_streams(&key)
            .and_then(|streams| find_stream(streams, name))
        else {
            return Ok(None);
        };
        let result = self.read_accounted_attribute(
            stream.artifact_id,
            stream.size,
            depth,
            "alternate stream read memory limit reached",
        )?;
        if result.is_some() {
            self.emit(
                TraceEvent::new(depth, engine, EventKind::FileRead, "read alternate stream")
                    .with_data("path", key)
                    .with_data("name", name),
            );
        }
        Ok(result)
    }

    /// Reads complete named-stream bytes without retaining their memory reservation.
    ///
    /// # Errors
    ///
    /// Returns a platform, name, access, path, allocation, or analysis-limit error.
    pub fn read_alternate_stream(
        &mut self,
        path: &str,
        name: &str,
    ) -> Result<Option<Vec<u8>>, HostError> {
        Ok(self
            .read_alternate_stream_accounted(path, name, 0)?
            .map(|value| value.value))
    }

    /// Replaces a named stream, retaining its complete value as evidence.
    ///
    /// # Errors
    ///
    /// Returns a platform, name, access, capacity, artifact, or analysis-limit error.
    pub fn set_alternate_stream(
        &mut self,
        path: &str,
        name: &str,
        value: &[u8],
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        validate_name(name)?;
        let Some(key) = self.alternate_stream_key(path)? else {
            return Ok(false);
        };
        let Some(streams) = self.alternate_streams(&key) else {
            return Ok(false);
        };
        self.check_alternate_stream_access(&key, true)?;
        let baseline = self.file_at(&key).is_some_and(|file| file.baseline);
        if baseline && self.retained_virtual_entry_count() >= self.limits.max_virtual_files {
            self.record_limit(engine, depth, "virtual file limit reached");
            return Err(HostError::FileLimit);
        }
        let old_stream = find_stream(streams, name);
        let old_size = old_stream.map_or(0, |stream| stream.size);
        let metadata_bytes = old_stream.map_or(0, |stream| stream.metadata_bytes);
        let exists = old_stream.is_some();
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
                "alternate stream exceeds virtual file budget",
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
            let (name, reservation) = self.prepare_attribute_name(
                name,
                engine,
                depth,
                "alternate stream metadata memory limit reached",
            )?;
            (Some(name), Some(reservation))
        };
        let artifact_id = self.add_artifact(
            crate::ArtifactKind::AlternateDataStream,
            &format!("{key}:{name}:$DATA"),
            "application/octet-stream",
            value,
            depth,
        );
        if artifact_id == 0 {
            return Err(HostError::EvidenceLimit);
        }
        let stream = StoredAttribute {
            artifact_id,
            size: value.len(),
            metadata_bytes: new_name.as_ref().map_or(metadata_bytes, |name| {
                name.capacity() + crate::extended_attributes::ATTRIBUTE_ENTRY_BYTES
            }),
        };
        self.store_alternate_stream(&key, name, new_name, stream);
        if let Some(file) = self.file_at_mut(&key) {
            file.baseline = false;
        } else if let Some(directory) = self.directories.get_mut(&key) {
            directory.baseline = false;
        }
        if let Some(reservation) = name_reservation {
            self.memory_budget.retain(reservation);
        }
        self.retained_file_count += usize::from(baseline);
        self.retained_file_bytes = retained;
        self.volume_used_bytes = volume;
        self.emit(
            TraceEvent::new(depth, engine, EventKind::FileWrite, "set alternate stream")
                .with_data("path", key)
                .with_data("name", name)
                .with_data("artifact_id", artifact_id.to_string()),
        );
        Ok(true)
    }

    /// Removes a named stream while preserving prior evidence.
    ///
    /// # Errors
    ///
    /// Returns a platform, name, access, path, or analysis-limit error.
    pub fn remove_alternate_stream(
        &mut self,
        path: &str,
        name: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.remove_alternate_stream_internal(path, name, engine, depth, false)
    }

    pub(super) fn remove_alternate_stream_internal(
        &mut self,
        path: &str,
        name: &str,
        engine: Engine,
        depth: usize,
        force: bool,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        validate_name(name)?;
        let Some(key) = self.alternate_stream_key(path)? else {
            return Ok(false);
        };
        self.check_alternate_stream_access(&key, !force)?;
        let Some(streams) = self.alternate_streams_mut(&key) else {
            return Ok(false);
        };
        let mut removed = None;
        streams.retain(|candidate, stream| {
            if candidate.eq_ignore_ascii_case(name) {
                removed = Some((stream.size, stream.metadata_bytes));
                false
            } else {
                true
            }
        });
        let Some((size, metadata_bytes)) = removed else {
            return Ok(false);
        };
        self.memory_budget.release_retained(metadata_bytes);
        self.retained_file_bytes -= size;
        self.volume_used_bytes -= size;
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileWrite,
                "removed alternate stream",
            )
            .with_data("path", key)
            .with_data("name", name),
        );
        Ok(true)
    }
}
