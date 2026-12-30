use crate::{
    allocate_virtual_handle_id, content, Engine, Host, HostError, ReadHandleState,
    UnlinkedFileWrite, VirtualFileId, VirtualHost, VirtualReadHandle, VirtualWriteHandle,
    WriteHandleState,
};

/// File-handle bytes and the reservation held while they are in use.
pub type ReservedFileHandleRead = (Vec<u8>, Option<crate::memory::MemoryReservation>);

impl VirtualHost {
    /// Opens a read-only handle with its own position.
    ///
    /// # Errors
    ///
    /// Returns an access, path-type, or host limit error.
    pub fn open_virtual_file_read(
        &mut self,
        path: &str,
    ) -> Result<Option<VirtualReadHandle>, HostError> {
        let path = self.default_stream_owner(path)?;
        self.check_analysis_limit()?;
        if !self.existing_posix_parents(path)? {
            return Ok(None);
        }
        if self.parent_is_file(path) {
            return Err(HostError::NotDirectory);
        }
        if self.content_read_protected_path(path) {
            return Err(HostError::AccessDenied);
        }
        let Some(file_id) = self.virtual_file_id(path) else {
            return Ok(None);
        };
        let next = self.reserve_virtual_file_handle_id()?;
        let handle = VirtualReadHandle(next);
        self.open_read_handles.insert(
            handle,
            ReadHandleState {
                file_id,
                position: 0,
                lease: None,
            },
        );
        *self.open_file_counts.entry(file_id).or_default() += 1;
        Ok(Some(handle))
    }

    pub(super) fn reserve_virtual_file_handle_id(&mut self) -> Result<u64, HostError> {
        self.collect_released_virtual_file_handles();
        self.check_analysis_limit()?;
        let next = (self.open_read_handles.len() + self.open_write_handles.len()
            < self.limits.max_open_virtual_files)
            .then(allocate_virtual_handle_id)
            .and_then(Result::ok);
        let Some(next) = next else {
            self.record_limit(Engine::Runbox, 0, "virtual file handle limit reached");
            return Err(HostError::FileHandleLimit);
        };
        Ok(next)
    }

    fn collect_released_virtual_file_handles(&mut self) {
        let released = self
            .open_read_handles
            .iter()
            .filter_map(|(&handle, state)| {
                state.lease.as_ref().and_then(|lease| {
                    if lease.strong_count() == 0 {
                        Some(handle)
                    } else {
                        None
                    }
                })
            })
            .collect::<Vec<_>>();
        for handle in released {
            self.close_virtual_file_handle(handle);
        }
        let released = self
            .open_write_handles
            .iter()
            .filter_map(|(&handle, state)| {
                state
                    .lease
                    .as_ref()
                    .and_then(|lease| (lease.strong_count() == 0).then_some(handle))
            })
            .collect::<Vec<_>>();
        for handle in released {
            self.close_virtual_file_write_handle(handle);
        }
    }

    /// Reads from an open handle and advances it by the number of bytes read.
    /// The returned allocation is not reserved after this call returns.
    ///
    /// # Errors
    ///
    /// Returns a memory-limit, allocation, or invalid-chunk error.
    pub fn read_virtual_file_handle(
        &mut self,
        handle: VirtualReadHandle,
        length: usize,
    ) -> Result<Option<Vec<u8>>, content::ContentStoreError> {
        Ok(self
            .read_virtual_file_handle_reserved(handle, length)?
            .map(|(bytes, _reservation)| bytes))
    }

    /// Reads from an open handle, retaining the returned buffer's reservation.
    ///
    /// The caller must keep the reservation alive while the buffer is in use.
    ///
    /// # Errors
    ///
    /// Returns a memory-limit, allocation, or invalid-chunk error.
    pub fn read_virtual_file_handle_reserved(
        &mut self,
        handle: VirtualReadHandle,
        length: usize,
    ) -> Result<Option<(Vec<u8>, crate::memory::MemoryReservation)>, content::ContentStoreError>
    {
        let Some(state) = self.open_read_handles.get(&handle).cloned() else {
            return Ok(None);
        };
        let (bytes, reservation) =
            self.read_file_id_at_reserved(state.file_id, state.position, length)?;
        if let Some(state) = self.open_read_handles.get_mut(&handle) {
            state.position = state.position.saturating_add(bytes.len());
        }
        Ok(Some((bytes, reservation)))
    }

    pub(super) fn read_file_id_at(
        &mut self,
        file_id: VirtualFileId,
        position: usize,
        length: usize,
    ) -> Result<Vec<u8>, content::ContentStoreError> {
        self.read_file_id_at_reserved(file_id, position, length)
            .map(|(bytes, _reservation)| bytes)
    }

    fn read_file_id_at_reserved(
        &mut self,
        file_id: VirtualFileId,
        position: usize,
        length: usize,
    ) -> Result<(Vec<u8>, crate::memory::MemoryReservation), content::ContentStoreError> {
        let size = if let Some(path) = self.file_paths_by_id.get(&file_id) {
            self.files
                .get(path)
                .ok_or(content::ContentStoreError::InvalidChunk)?
                .content
                .len()
        } else if let Some(orphan) = self.orphaned_file_content.get(&file_id) {
            orphan.size
        } else {
            return Err(content::ContentStoreError::InvalidChunk);
        };
        let read_len = length.min(size.saturating_sub(position));
        let Ok(mut reservation) = self.memory_budget.reserve(read_len) else {
            self.record_limit(
                Engine::Runbox,
                0,
                "file handle read exceeds accounted memory limit",
            );
            return Err(content::ContentStoreError::MemoryLimit);
        };
        let bytes = if let Some(path) = self.file_paths_by_id.get(&file_id) {
            self.files
                .get(path)
                .ok_or(content::ContentStoreError::InvalidChunk)?
                .content
                .read_range_with_budget(position, length, Some(&self.memory_budget))
        } else if let Some(orphan) = self.orphaned_file_content.get(&file_id) {
            self.evidence
                .read_range_with_budget(orphan.content_id, position, length, &self.memory_budget)
                .and_then(|bytes| bytes.ok_or(content::ContentStoreError::InvalidChunk))
        } else {
            return Err(content::ContentStoreError::InvalidChunk);
        };
        let bytes = match bytes {
            Err(content::ContentStoreError::MemoryLimit) => {
                self.record_limit(
                    Engine::Runbox,
                    0,
                    "file handle read exceeds accounted memory limit",
                );
                return Err(content::ContentStoreError::MemoryLimit);
            }
            other => other?,
        };
        if reservation
            .grow(bytes.capacity().saturating_sub(read_len))
            .is_err()
        {
            self.record_limit(
                Engine::Runbox,
                0,
                "file handle read exceeds accounted memory limit",
            );
            return Err(content::ContentStoreError::MemoryLimit);
        }
        if !bytes.is_empty() {
            let now = self.virtual_time().unix_millis;
            if let Some(path) = self.file_paths_by_id.get(&file_id) {
                if let Some(file) = self.files.get_mut(path) {
                    file.timestamps.accessed_millis = now;
                }
            }
        }
        Ok((bytes, reservation))
    }

    /// Moves an open handle's position to an absolute byte offset.
    pub fn seek_virtual_file_handle(&mut self, handle: VirtualReadHandle, offset: usize) -> bool {
        let Some(state) = self.open_read_handles.get_mut(&handle) else {
            return false;
        };
        state.position = offset;
        true
    }

    /// Closes a handle and releases its reference to any unlinked file.
    pub fn close_virtual_file_handle(&mut self, handle: VirtualReadHandle) -> bool {
        let Some(state) = self.open_read_handles.remove(&handle) else {
            return false;
        };
        self.release_open_file(state.file_id);
        true
    }

    fn release_open_file(&mut self, file_id: VirtualFileId) {
        if let Some(count) = self.open_file_counts.get_mut(&file_id) {
            *count -= 1;
            if *count == 0 {
                self.open_file_counts.remove(&file_id);
                self.orphaned_file_content.remove(&file_id);
            }
        }
    }

    /// Opens a write-only handle with an independent byte position.
    ///
    /// Append handles write at the current end of the file.
    ///
    /// # Errors
    ///
    /// Returns an access, path-type, or host limit error.
    pub fn open_virtual_file_write(
        &mut self,
        path: &str,
        append: bool,
    ) -> Result<Option<VirtualWriteHandle>, HostError> {
        let path = self.default_stream_owner(path)?;
        self.check_analysis_limit()?;
        if !self.existing_posix_parents(path)? {
            return Ok(None);
        }
        if self.parent_is_file(path) {
            return Err(HostError::NotDirectory);
        }
        if self.content_write_protected_path(path) {
            return Err(HostError::AccessDenied);
        }
        let Some(file_id) = self.virtual_file_id(path) else {
            return Ok(None);
        };
        let next = self.reserve_virtual_file_handle_id()?;
        let handle = VirtualWriteHandle(next);
        self.open_write_handles.insert(
            handle,
            WriteHandleState {
                file_id,
                position: 0,
                append,
                readable: false,
                lease: None,
            },
        );
        *self.open_file_counts.entry(file_id).or_default() += 1;
        Ok(Some(handle))
    }

    /// Sets a write handle's absolute byte position.
    pub fn seek_virtual_file_write_handle(
        &mut self,
        handle: VirtualWriteHandle,
        offset: usize,
    ) -> bool {
        let Some(state) = self.open_write_handles.get_mut(&handle) else {
            return false;
        };
        state.position = offset;
        true
    }

    /// Closes a write handle.
    pub fn close_virtual_file_write_handle(&mut self, handle: VirtualWriteHandle) -> bool {
        let Some(state) = self.open_write_handles.remove(&handle) else {
            return false;
        };
        self.release_open_file(state.file_id);
        true
    }

    /// Writes at a handle's position, retaining writes to unlinked files as evidence.
    ///
    /// Returns false for an unknown handle. A write that fills the evidence
    /// budget is retained in full before [`HostError::EvidenceLimit`] is returned.
    ///
    /// # Errors
    ///
    /// Returns virtual storage, evidence, or allocation limit errors.
    pub fn write_virtual_file_handle(
        &mut self,
        handle: VirtualWriteHandle,
        bytes: &[u8],
    ) -> Result<bool, HostError> {
        self.write_virtual_file_handle_with_context(handle, bytes, Engine::Runbox, 0)
    }

    /// Resizes the file referenced by a write handle without moving its position.
    ///
    /// Returns false for an unknown handle. Changes to unlinked files are
    /// retained as evidence, including the change that exhausts that budget.
    ///
    /// # Errors
    ///
    /// Returns virtual storage, evidence, or allocation limit errors.
    pub fn set_virtual_file_write_handle_len(
        &mut self,
        handle: VirtualWriteHandle,
        length: usize,
    ) -> Result<bool, HostError> {
        self.set_virtual_file_write_handle_len_with_context(handle, length, Engine::Runbox, 0)
    }

    pub(super) fn set_virtual_file_write_handle_len_with_context(
        &mut self,
        handle: VirtualWriteHandle,
        length: usize,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        let Some(state) = self.open_write_handles.get(&handle).cloned() else {
            return Ok(false);
        };
        let path = self.file_paths_by_id.get(&state.file_id).cloned();
        let (old_len, orphan_path) = if let Some(path) = &path {
            let file = self
                .files
                .get(path)
                .ok_or(content::ContentStoreError::InvalidChunk)?;
            (file.content.len(), None)
        } else {
            let orphan = self
                .orphaned_file_content
                .get(&state.file_id)
                .ok_or(content::ContentStoreError::InvalidChunk)?;
            (orphan.size, Some(orphan.path.clone()))
        };
        if length == old_len {
            return Ok(true);
        }
        if length > self.limits.max_artifact_bytes {
            self.record_limit(engine, depth, "file resize exceeds virtual file limit");
            return Err(HostError::DiskFull);
        }
        if let Some(path) = &path {
            let file = self
                .files
                .get(path)
                .ok_or(content::ContentStoreError::InvalidChunk)?;
            let retained_without_target =
                self.retained_file_bytes - if file.baseline { 0 } else { old_len };
            if length
                > self
                    .limits
                    .max_total_virtual_file_bytes
                    .saturating_sub(retained_without_target)
            {
                self.record_limit(engine, depth, "file resize exceeds virtual file budget");
                return Err(HostError::DiskFull);
            }
            self.volume_after_write(old_len, length, engine, depth)?;
        }
        let (current, _reservation) =
            self.stage_resized_file(state.file_id, path.as_deref(), length, engine, depth)?;
        if let Some(path) = &path {
            self.write_file_internal(path, &current, false, engine, depth, true)?;
        } else if let Some(path) = orphan_path {
            let content_id = self
                .evidence
                .retain(&current)
                .map_err(|_| HostError::EvidenceLimit)?;
            self.unlinked_file_writes.push(UnlinkedFileWrite {
                id: self.unlinked_file_writes.len() + 1,
                path,
                size: current.len(),
                sha256: content_id.to_hex(),
            });
            self.unlinked_file_write_content.push(content_id);
            if let Some(orphan) = self.orphaned_file_content.get_mut(&state.file_id) {
                orphan.content_id = content_id;
                orphan.size = length;
            }
        }
        if self.evidence.is_exhausted() {
            self.record_evidence_limit(depth);
            return Err(HostError::EvidenceLimit);
        }
        Ok(true)
    }

    fn stage_resized_file(
        &mut self,
        file_id: VirtualFileId,
        path: Option<&str>,
        length: usize,
        engine: Engine,
        depth: usize,
    ) -> Result<(Vec<u8>, crate::memory::MemoryReservation), HostError> {
        let Ok(reservation) = self.memory_budget.reserve(length) else {
            self.record_limit(engine, depth, "file resize exceeds accounted memory limit");
            return Err(HostError::MemoryLimit);
        };
        let current = if let Some(path) = path {
            self.files
                .get(path)
                .ok_or(content::ContentStoreError::InvalidChunk)?
                .content
                .read_range_with_budget(0, length, Some(&self.memory_budget))
        } else {
            let orphan = self
                .orphaned_file_content
                .get(&file_id)
                .ok_or(content::ContentStoreError::InvalidChunk)?;
            self.evidence
                .read_range_with_budget(orphan.content_id, 0, length, &self.memory_budget)
                .and_then(|bytes| bytes.ok_or(content::ContentStoreError::InvalidChunk))
        };
        let mut current = match current {
            Err(content::ContentStoreError::MemoryLimit) => {
                self.record_limit(engine, depth, "file resize exceeds accounted memory limit");
                return Err(HostError::MemoryLimit);
            }
            other => other?,
        };
        current
            .try_reserve_exact(length.saturating_sub(current.len()))
            .map_err(|_| content::ContentStoreError::Allocation)?;
        current.resize(length, 0);
        Ok((current, reservation))
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn write_virtual_file_handle_with_context(
        &mut self,
        handle: VirtualWriteHandle,
        bytes: &[u8],
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        let Some(state) = self.open_write_handles.get(&handle).cloned() else {
            return Ok(false);
        };
        if bytes.is_empty() {
            return Ok(true);
        }
        let path = self.file_paths_by_id.get(&state.file_id).cloned();
        if let Some(path) = &path {
            let current_len = self
                .files
                .get(path)
                .ok_or(content::ContentStoreError::InvalidChunk)?
                .content
                .len();
            if state.append || state.position == current_len {
                let Some(end) = current_len.checked_add(bytes.len()) else {
                    self.record_limit(engine, depth, "positioned write exceeds virtual file limit");
                    return Err(HostError::DiskFull);
                };
                self.write_file_internal(path, bytes, true, engine, depth, true)?;
                if let Some(state) = self.open_write_handles.get_mut(&handle) {
                    state.position = end;
                }
                return Ok(true);
            }
        }
        let (old_len, orphan_path) = if let Some(path) = &path {
            let file = self
                .files
                .get(path)
                .ok_or(content::ContentStoreError::InvalidChunk)?;
            (file.content.len(), None)
        } else {
            let orphan = self
                .orphaned_file_content
                .get(&state.file_id)
                .ok_or(content::ContentStoreError::InvalidChunk)?;
            (orphan.size, Some(orphan.path.clone()))
        };
        let offset = if state.append {
            old_len
        } else {
            state.position
        };
        let Some(end) = offset.checked_add(bytes.len()) else {
            self.record_limit(engine, depth, "positioned write exceeds virtual file limit");
            return Err(HostError::DiskFull);
        };
        let new_len = old_len.max(end);
        if new_len > self.limits.max_artifact_bytes {
            self.record_limit(engine, depth, "positioned write exceeds virtual file limit");
            return Err(HostError::DiskFull);
        }
        if let Some(path) = &path {
            let file = self
                .files
                .get(path)
                .ok_or(content::ContentStoreError::InvalidChunk)?;
            let retained_without_target =
                self.retained_file_bytes - if file.baseline { 0 } else { old_len };
            if new_len
                > self
                    .limits
                    .max_total_virtual_file_bytes
                    .saturating_sub(retained_without_target)
            {
                self.record_limit(
                    engine,
                    depth,
                    "positioned write exceeds virtual file budget",
                );
                return Err(HostError::DiskFull);
            }
            self.volume_after_write(old_len, new_len, engine, depth)?;
        }
        let Ok(_reservation) = self.memory_budget.reserve(new_len) else {
            self.record_limit(
                engine,
                depth,
                "positioned write exceeds accounted memory limit",
            );
            return Err(HostError::MemoryLimit);
        };
        let current = if let Some(path) = &path {
            self.files
                .get(path)
                .ok_or(content::ContentStoreError::InvalidChunk)?
                .content
                .read_range_with_budget(0, usize::MAX, Some(&self.memory_budget))
        } else {
            let orphan = self
                .orphaned_file_content
                .get(&state.file_id)
                .ok_or(content::ContentStoreError::InvalidChunk)?;
            self.evidence
                .read_range_with_budget(orphan.content_id, 0, usize::MAX, &self.memory_budget)
                .and_then(|bytes| bytes.ok_or(content::ContentStoreError::InvalidChunk))
        };
        let mut current = match current {
            Err(content::ContentStoreError::MemoryLimit) => {
                self.record_limit(
                    engine,
                    depth,
                    "positioned write exceeds accounted memory limit",
                );
                return Err(HostError::MemoryLimit);
            }
            other => other?,
        };
        current
            .try_reserve(new_len - current.len())
            .map_err(|_| content::ContentStoreError::Allocation)?;
        current.resize(new_len, 0);
        current[offset..end].copy_from_slice(bytes);
        if let Some(path) = &path {
            self.write_file_internal(path, &current, false, engine, depth, true)?;
        } else if let Some(path) = orphan_path {
            let content_id = self
                .evidence
                .retain(&current)
                .map_err(|_| HostError::EvidenceLimit)?;
            self.unlinked_file_writes.push(UnlinkedFileWrite {
                id: self.unlinked_file_writes.len() + 1,
                path,
                size: current.len(),
                sha256: content_id.to_hex(),
            });
            self.unlinked_file_write_content.push(content_id);
            if let Some(orphan) = self.orphaned_file_content.get_mut(&state.file_id) {
                orphan.content_id = content_id;
                orphan.size = new_len;
            }
        }
        if let Some(state) = self.open_write_handles.get_mut(&handle) {
            state.position = end;
        }
        if self.evidence.is_exhausted() {
            self.record_evidence_limit(depth);
            return Err(HostError::EvidenceLimit);
        }
        Ok(true)
    }
}
