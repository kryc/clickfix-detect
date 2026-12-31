use super::{
    content, display_path_for, memory, probe_format, sha256_hex, AnalysisLimits, Arc, Artifact,
    ArtifactKind, BTreeMap, CausalEdge, CausalEntity, CausalRelation, ClockSource, Engine,
    EnvironmentSnapshot, EventKind, ExecutionCounter, Host, HostError, HostPlatform, NetworkIntent,
    NetworkRequest, NetworkResponse, Observable, ProcessId, ProcessIntent, ProcessState,
    RandomSource, ReadHandleState, RetentionLimit, ScriptSignatureInspection, TraceEvent,
    VirtualDirectory, VirtualDirectoryAttributes, VirtualFile, VirtualFileAttributes, VirtualHost,
    VirtualReadHandle, VirtualReadLease, VirtualTime, VirtualTimestamps, VirtualVolume,
    VirtualWriteHandle, VirtualWriteLease, WriteHandleState,
};
use std::sync::atomic::Ordering;

pub(super) fn read_file_staging(
    file: &VirtualFile,
    budget: &memory::MemoryBudget,
) -> Result<(Vec<u8>, memory::MemoryReservation), content::ContentStoreError> {
    let reservation = budget
        .reserve(file.content.len())
        .map_err(|_| content::ContentStoreError::MemoryLimit)?;
    let bytes = file
        .content
        .read_range_with_budget(0, usize::MAX, Some(budget))?;
    Ok((bytes, reservation))
}

impl VirtualHost {
    fn delete_stream_path(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
        force: bool,
    ) -> Option<Result<bool, HostError>> {
        if self.platform != HostPlatform::Windows {
            return None;
        }
        let stream = match crate::windows::split_windows_stream_path(path) {
            Ok(Some(stream)) => stream,
            Ok(None) => return None,
            Err(error) => return Some(Err(error)),
        };
        Some(match stream.stream {
            crate::windows::WindowsStreamName::Default => Err(HostError::UnsupportedOperation),
            crate::windows::WindowsStreamName::Named(name) => {
                self.remove_alternate_stream_internal(stream.owner, name, engine, depth, force)
            }
        })
    }

    fn remove_directory_descendants(
        &mut self,
        prefix: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        let files = self
            .file_ids_by_path
            .keys()
            .filter(|candidate| candidate.starts_with(prefix))
            .cloned()
            .collect::<Vec<_>>();
        for file in files {
            let removed = self.delete_file_internal(&file, engine, depth, false)?;
            if self.evidence.is_exhausted() || !removed {
                return Ok(false);
            }
        }
        let symbolic_links = self
            .symbolic_links
            .keys()
            .filter(|candidate| candidate.starts_with(prefix))
            .cloned()
            .collect::<Vec<_>>();
        for link in symbolic_links {
            let removed = self.delete_file_internal(&link, engine, depth, false)?;
            if self.evidence.is_exhausted() || !removed {
                return Ok(false);
            }
        }
        let removed_bytes: usize = self
            .directories
            .iter()
            .filter(|(candidate, _)| candidate.starts_with(prefix))
            .map(|(_, directory)| directory.associated_data_bytes())
            .sum();
        let removed_metadata: usize = self
            .directories
            .iter()
            .filter(|(candidate, _)| candidate.starts_with(prefix))
            .map(|(_, directory)| directory.attribute_metadata_bytes())
            .sum();
        self.directories
            .retain(|candidate, _| !candidate.starts_with(prefix));
        self.denied_search_directories
            .retain(|candidate| !candidate.starts_with(prefix));
        self.retained_file_bytes -= removed_bytes;
        self.volume_used_bytes -= removed_bytes;
        self.memory_budget.release_retained(removed_metadata);
        Ok(true)
    }
}

impl Host for VirtualHost {
    fn creation_umask(&self) -> Option<u16> {
        if self.platform == HostPlatform::Windows {
            return None;
        }
        Some(
            self.active_processes
                .last()
                .and_then(|id| self.process_umasks.get(id))
                .copied()
                .unwrap_or(self.session_umask),
        )
    }

    fn set_creation_umask(&mut self, mask: u16) -> bool {
        if self.platform == HostPlatform::Windows || mask > 0o777 {
            return false;
        }
        if let Some(id) = self.active_processes.last() {
            self.process_umasks.insert(*id, mask);
        } else {
            self.session_umask = mask;
        }
        true
    }

    fn memory_budget(&self) -> Option<&memory::MemoryBudget> {
        Some(&self.memory_budget)
    }

    fn platform(&self) -> HostPlatform {
        self.platform
    }

    fn virtual_time(&self) -> VirtualTime {
        match self.clock_source {
            ClockSource::Deterministic => VirtualTime::deterministic(),
            ClockSource::Host => VirtualTime::host(),
        }
    }

    fn host_random_u64(&self) -> Result<Option<u64>, HostError> {
        if self.random_source == RandomSource::Deterministic {
            return Ok(None);
        }
        let mut bytes = [0_u8; 8];
        getrandom::getrandom(&mut bytes).map_err(|_| HostError::RandomUnavailable)?;
        Ok(Some(u64::from_le_bytes(bytes)))
    }

    fn open_virtual_file_count(&self) -> Option<usize> {
        Some(self.open_read_handles.len() + self.open_write_handles.len())
    }

    fn is_virtual_write_handle_open(&self, handle: VirtualWriteHandle) -> bool {
        self.open_write_handles.contains_key(&handle)
    }

    fn lease_virtual_file_write(
        &mut self,
        path: &str,
        append: bool,
        truncate: bool,
        create: bool,
        engine: Engine,
        depth: usize,
    ) -> Result<Option<VirtualWriteLease>, HostError> {
        let path = self.default_stream_owner(path)?;
        if !self.existing_posix_parents(path)? {
            return Ok(None);
        }
        if self.parent_is_file(path) {
            return Err(HostError::NotDirectory);
        }
        if self.content_write_protected_path(path) {
            return Err(HostError::AccessDenied);
        }
        let exists = self.virtual_file_id(path).is_some();
        if !exists && !create {
            return Ok(None);
        }
        let handle = VirtualWriteHandle(self.reserve_virtual_file_handle_id()?);
        if !exists || truncate {
            self.write_file(path, b"", false, engine, depth)?;
        }
        let file_id = self.virtual_file_id(path).expect("opened file must exist");
        let lifetime = Arc::new(());
        self.open_write_handles.insert(
            handle,
            WriteHandleState {
                file_id,
                position: 0,
                append,
                readable: false,
                lease: Some(Arc::downgrade(&lifetime)),
            },
        );
        *self.open_file_counts.entry(file_id).or_default() += 1;
        Ok(Some(VirtualWriteLease { handle, lifetime }))
    }

    fn lease_virtual_file_read_write(
        &mut self,
        path: &str,
        truncate: bool,
        create: bool,
        engine: Engine,
        depth: usize,
    ) -> Result<Option<VirtualWriteLease>, HostError> {
        let path = self.default_stream_owner(path)?;
        if !self.existing_posix_parents(path)? {
            return Ok(None);
        }
        if self.parent_is_file(path) {
            return Err(HostError::NotDirectory);
        }
        if self.content_read_protected_path(path) {
            return Err(HostError::AccessDenied);
        }
        let lease =
            Host::lease_virtual_file_write(self, path, false, truncate, create, engine, depth)?;
        if let Some(lease) = &lease {
            self.open_write_handles
                .get_mut(&lease.handle())
                .expect("opened handle exists")
                .readable = true;
        }
        Ok(lease)
    }

    fn virtual_write_handle_size(&self, handle: VirtualWriteHandle) -> Option<usize> {
        let state = self.open_write_handles.get(&handle)?;
        if let Some(path) = self.file_paths_by_id.get(&state.file_id) {
            self.files.get(path).map(|file| file.content.len())
        } else {
            self.orphaned_file_content
                .get(&state.file_id)
                .map(|file| file.size)
        }
    }

    fn read_virtual_file_write_handle(
        &mut self,
        handle: VirtualWriteHandle,
        length: usize,
    ) -> Result<Option<Vec<u8>>, HostError> {
        Host::read_virtual_file_write_handle_reserved(self, handle, length)
            .map(|result| result.map(|(bytes, _reservation)| bytes))
    }

    fn read_virtual_file_write_handle_reserved(
        &mut self,
        handle: VirtualWriteHandle,
        length: usize,
    ) -> Result<Option<crate::ReservedFileHandleRead>, HostError> {
        let Some(state) = self.open_write_handles.get(&handle).cloned() else {
            return Ok(None);
        };
        if !state.readable {
            return Err(HostError::AccessDenied);
        }
        let (bytes, reservation) = self
            .read_file_id_at_reserved(state.file_id, state.position, length)
            .map_err(|error| match error {
                content::ContentStoreError::MemoryLimit => HostError::MemoryLimit,
                other => other.into(),
            })?;
        if let Some(state) = self.open_write_handles.get_mut(&handle) {
            state.position = state.position.saturating_add(bytes.len());
        }
        Ok(Some((bytes, Some(reservation))))
    }

    fn seek_virtual_file_write_handle(
        &mut self,
        handle: VirtualWriteHandle,
        offset: usize,
    ) -> bool {
        VirtualHost::seek_virtual_file_write_handle(self, handle, offset)
    }

    fn write_virtual_file_handle(
        &mut self,
        handle: VirtualWriteHandle,
        bytes: &[u8],
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.write_virtual_file_handle_with_context(handle, bytes, engine, depth)
    }

    fn set_virtual_file_write_handle_len(
        &mut self,
        handle: VirtualWriteHandle,
        length: usize,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.set_virtual_file_write_handle_len_with_context(handle, length, engine, depth)
    }

    fn close_virtual_file_write_handle(&mut self, handle: VirtualWriteHandle) -> bool {
        VirtualHost::close_virtual_file_write_handle(self, handle)
    }

    fn lease_virtual_file_read(
        &mut self,
        path: &str,
        create: bool,
        engine: Engine,
        depth: usize,
    ) -> Result<Option<VirtualReadLease>, HostError> {
        let path = self.default_stream_owner(path)?;
        if !self.existing_posix_parents(path)? {
            return Ok(None);
        }
        if self.parent_is_file(path) {
            return Err(HostError::NotDirectory);
        }
        let handle = if self.virtual_file_id(path).is_none() && create {
            let handle = VirtualReadHandle(self.reserve_virtual_file_handle_id()?);
            self.write_file(path, b"", false, engine, depth)?;
            let file_id = self.virtual_file_id(path).expect("created file must exist");
            self.open_read_handles.insert(
                handle,
                ReadHandleState {
                    file_id,
                    position: 0,
                    lease: None,
                },
            );
            *self.open_file_counts.entry(file_id).or_default() += 1;
            handle
        } else {
            let Some(handle) = VirtualHost::open_virtual_file_read(self, path)? else {
                return Ok(None);
            };
            handle
        };
        let lifetime = Arc::new(());
        self.open_read_handles.get_mut(&handle).unwrap().lease = Some(Arc::downgrade(&lifetime));
        Ok(Some(VirtualReadLease { handle, lifetime }))
    }

    fn virtual_read_handle_size(&self, handle: VirtualReadHandle) -> Option<usize> {
        let state = self.open_read_handles.get(&handle)?;
        if let Some(path) = self.file_paths_by_id.get(&state.file_id) {
            self.files.get(path).map(|file| file.content.len())
        } else {
            self.orphaned_file_content
                .get(&state.file_id)
                .map(|file| file.size)
        }
    }

    fn read_virtual_file_handle(
        &mut self,
        handle: VirtualReadHandle,
        length: usize,
    ) -> Result<Option<Vec<u8>>, HostError> {
        VirtualHost::read_virtual_file_handle(self, handle, length).map_err(|error| match error {
            content::ContentStoreError::MemoryLimit => HostError::MemoryLimit,
            other => other.into(),
        })
    }

    fn read_virtual_file_handle_reserved(
        &mut self,
        handle: VirtualReadHandle,
        length: usize,
    ) -> Result<Option<crate::ReservedFileHandleRead>, HostError> {
        VirtualHost::read_virtual_file_handle_reserved(self, handle, length)
            .map(|result| result.map(|(bytes, reservation)| (bytes, Some(reservation))))
            .map_err(|error| match error {
                content::ContentStoreError::MemoryLimit => HostError::MemoryLimit,
                other => other.into(),
            })
    }

    fn seek_virtual_file_handle(&mut self, handle: VirtualReadHandle, offset: usize) -> bool {
        VirtualHost::seek_virtual_file_handle(self, handle, offset)
    }

    fn close_virtual_file_handle(&mut self, handle: VirtualReadHandle) -> bool {
        VirtualHost::close_virtual_file_handle(self, handle)
    }

    fn limits(&self) -> &AnalysisLimits {
        &self.limits
    }

    fn begin_execution(&mut self) {
        if self.execution_depth == 0 {
            self.execution_steps = ExecutionCounter::default();
        }
        self.execution_depth = self.execution_depth.saturating_add(1);
    }

    fn end_execution(&mut self) {
        self.execution_depth = self.execution_depth.saturating_sub(1);
    }

    fn check_analysis_limit(&self) -> Result<(), HostError> {
        if self.evidence.is_exhausted() {
            Err(HostError::EvidenceLimit)
        } else {
            Ok(())
        }
    }

    fn consume_step(
        &mut self,
        engine: Engine,
        depth: usize,
        operation: &str,
    ) -> Result<(), HostError> {
        if self.evidence.is_exhausted() {
            self.record_evidence_limit(depth);
            return Err(HostError::EvidenceLimit);
        }
        if depth > self.limits.max_depth {
            self.record_limit(
                engine,
                depth,
                format!(
                    "depth limit reached while {operation}: {} > {}",
                    depth, self.limits.max_depth
                ),
            );
            return Err(HostError::DepthLimit {
                depth,
                limit: self.limits.max_depth,
            });
        }
        if self.steps_used >= self.limits.max_steps {
            self.record_limit(
                engine,
                depth,
                format!("step limit reached while {operation}"),
            );
            return Err(HostError::StepLimit);
        }
        if self.execution_depth > 0
            && self
                .limits
                .max_execution_steps
                .is_some_and(|limit| self.execution_steps.0.load(Ordering::Relaxed) >= limit)
        {
            self.record_limit(
                engine,
                depth,
                format!("execution step limit reached while {operation}"),
            );
            return Err(HostError::ExecutionStepLimit);
        }
        self.steps_used += 1;
        if self.execution_depth > 0 {
            self.execution_steps.0.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    fn record_resource_limit(&mut self, engine: Engine, depth: usize, message: &str) {
        self.record_limit(engine, depth, message);
    }

    fn emit(&mut self, event: TraceEvent) {
        self.emit_retained(event);
    }

    fn add_observable(&mut self, observable: Observable) {
        if !self
            .observables
            .iter()
            .any(|existing| existing.kind == observable.kind && existing.value == observable.value)
        {
            if self.observables.len() >= self.limits.max_observables {
                if self
                    .retention_limits_reached
                    .insert(RetentionLimit::Observable)
                {
                    self.limits_reached += 1;
                    self.push_bounded_warning("observable limit reached".into());
                }

                return;
            }
            self.observables.push(observable);
        }
    }

    fn add_causal_edge(&mut self, edge: CausalEdge) {
        self.push_causal_edge(edge);
    }

    fn add_artifact(
        &mut self,
        kind: ArtifactKind,
        name: &str,
        media_type: &str,
        bytes: &[u8],
        depth: usize,
    ) -> usize {
        if self.evidence.is_exhausted() {
            self.record_evidence_limit(depth);
            return 0;
        }
        if self.artifacts.len() >= self.limits.max_artifacts {
            if self
                .retention_limits_reached
                .insert(RetentionLimit::Artifact)
            {
                self.record_limit(Engine::Runbox, depth, "artifact count limit reached");
            }
            return 0;
        }
        let retained_bytes = self
            .artifacts
            .iter()
            .filter_map(|artifact| artifact.text.as_ref())
            .map(String::len)
            .sum::<usize>();
        let retained_limit = self
            .limits
            .max_total_artifact_bytes
            .saturating_sub(retained_bytes)
            .min(self.limits.max_artifact_bytes)
            .min(bytes.len());
        let stored = &bytes[..retained_limit];
        let truncated = retained_limit < bytes.len();
        let id = self.artifacts.len() + 1;
        let Ok(content_id) = self.evidence.retain(bytes) else {
            self.record_evidence_limit(depth);
            return 0;
        };
        let binary_inspection_sha256 =
            self.inspect_binary_bytes(name, bytes, Engine::Runbox, depth);
        let script_signature_sha256 =
            self.inspect_script_signature_bytes(name, bytes, Engine::Runbox, depth);
        self.artifacts.push(Artifact {
            id,
            kind,
            name: name.into(),
            media_type: media_type.into(),
            size: bytes.len(),
            sha256: sha256_hex(bytes),
            text: String::from_utf8(stored.to_vec()).ok(),
            truncated,
            binary_inspection_sha256,
            script_signature_sha256,
        });
        self.artifact_content.push(content_id);
        self.emit(
            TraceEvent::new(
                depth,
                Engine::Runbox,
                EventKind::Artifact,
                format!("captured artifact {name}"),
            )
            .with_data("artifact_id", id.to_string())
            .with_data("sha256", sha256_hex(bytes)),
        );
        if truncated {
            self.record_limit(
                Engine::Runbox,
                depth,
                format!("artifact {name} text preview was truncated by report limits"),
            );
        }
        if self.evidence.is_exhausted() {
            self.record_evidence_limit(depth);
        }
        id
    }

    fn write_file(
        &mut self,
        path: &str,
        bytes: &[u8],
        append: bool,
        engine: Engine,
        depth: usize,
    ) -> Result<(), HostError> {
        if self.platform == HostPlatform::Windows {
            if let Some(stream) = crate::windows::split_windows_stream_path(path)? {
                return match stream.stream {
                    crate::windows::WindowsStreamName::Default => {
                        self.write_file(stream.owner, bytes, append, engine, depth)
                    }
                    crate::windows::WindowsStreamName::Named(name) => self
                        .write_alternate_stream_path(
                            stream.owner,
                            name,
                            bytes,
                            append,
                            engine,
                            depth,
                        ),
                };
            }
        }
        self.write_file_internal(path, bytes, append, engine, depth, false)
    }

    fn create_empty_file_exclusive(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<Option<bool>, HostError> {
        if self.platform == HostPlatform::Windows {
            if let Some(stream) = crate::windows::split_windows_stream_path(path)? {
                return match stream.stream {
                    crate::windows::WindowsStreamName::Default => {
                        self.create_empty_file_exclusive(stream.owner, engine, depth)
                    }
                    crate::windows::WindowsStreamName::Named(name) => self
                        .create_alternate_stream_exclusive(stream.owner, name, engine, depth)
                        .map(Some),
                };
            }
        }
        self.check_analysis_limit()?;
        let path = self.resolve_symbolic_link_path(path, false)?;
        if !self.existing_posix_parents(&path)? {
            return Err(HostError::NotFound);
        }
        self.check_path_search(&path)?;
        let normalized = self.normalize_path(&path);
        if self.is_file_path(&normalized)
            || self.directories.contains_key(&normalized)
            || self.symbolic_links.contains_key(&normalized)
        {
            return Ok(Some(false));
        }
        self.write_file_internal(&path, &[], false, engine, depth, false)?;
        Ok(Some(true))
    }

    fn read_file(&mut self, path: &str, engine: Engine, depth: usize) -> Option<Vec<u8>> {
        self.try_read_file(path, engine, depth).ok().flatten()
    }

    fn list_alternate_streams(&mut self, path: &str) -> Result<Option<Vec<String>>, HostError> {
        VirtualHost::list_alternate_streams(self, path)
    }

    fn list_alternate_streams_reserved(
        &mut self,
        path: &str,
        depth: usize,
    ) -> Result<Option<crate::ReservedAlternateStreamNames>, HostError> {
        Ok(self
            .list_alternate_streams_accounted(path, depth)?
            .map(|names| (names.names, Some(names.reservation))))
    }

    fn alternate_stream_size(&self, path: &str, name: &str) -> Result<Option<usize>, HostError> {
        VirtualHost::alternate_stream_size(self, path, name)
    }

    fn read_alternate_stream(
        &mut self,
        path: &str,
        name: &str,
    ) -> Result<Option<Vec<u8>>, HostError> {
        VirtualHost::read_alternate_stream(self, path, name)
    }

    fn read_alternate_stream_reserved(
        &mut self,
        path: &str,
        name: &str,
        depth: usize,
    ) -> Result<Option<crate::ReservedAlternateStreamRead>, HostError> {
        Ok(self
            .read_alternate_stream_accounted(path, name, depth)?
            .map(|value| (value.value, Some(value.reservation))))
    }

    fn set_alternate_stream(
        &mut self,
        path: &str,
        name: &str,
        value: &[u8],
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        VirtualHost::set_alternate_stream(self, path, name, value, engine, depth)
    }

    fn remove_alternate_stream(
        &mut self,
        path: &str,
        name: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        VirtualHost::remove_alternate_stream(self, path, name, engine, depth)
    }

    fn try_read_file(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<Option<Vec<u8>>, HostError> {
        self.try_read_file_reserved(path, engine, depth)
            .map(|result| result.map(|(bytes, _reservation)| bytes))
    }

    fn try_read_file_reserved(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<Option<crate::ReservedFileRead>, HostError> {
        if self.platform == HostPlatform::Windows {
            if let Some(stream) = crate::windows::split_windows_stream_path(path)? {
                return match stream.stream {
                    crate::windows::WindowsStreamName::Default => {
                        self.try_read_file_reserved(stream.owner, engine, depth)
                    }
                    crate::windows::WindowsStreamName::Named(name) => Ok(self
                        .read_alternate_stream_accounted_from(stream.owner, name, engine, depth)?
                        .map(|value| (value.value, Some(value.reservation)))),
                };
            }
        }
        let resolved_path = match self.resolve_symbolic_link_path(path, true) {
            Ok(path) => path,
            Err(HostError::NotFound) => {
                self.emit(
                    TraceEvent::new(
                        depth,
                        engine,
                        EventKind::FileRead,
                        format!("read virtual file {}", self.normalize_path(path)),
                    )
                    .with_data("found", "false"),
                );
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let normalized = self.normalize_path(&resolved_path);
        let traversal = self.existing_posix_parents(&resolved_path);
        if !matches!(traversal, Ok(true)) {
            let mut event = TraceEvent::new(
                depth,
                engine,
                EventKind::FileRead,
                format!("read virtual file {normalized}"),
            )
            .with_data("found", "false");
            if matches!(traversal, Err(HostError::NotDirectory)) {
                event = event.with_data("not_directory", "true");
            } else if matches!(traversal, Err(HostError::AccessDenied)) {
                event = event.with_data("access_denied", "true");
            }
            self.emit(event);
            return traversal.map(|_| None);
        }
        let not_directory = self.parent_is_file(&resolved_path);
        let denied = self.content_read_protected_path(&resolved_path);
        let bytes = if denied {
            None
        } else {
            self.read_file_path_reserved(&normalized, engine, depth)?
        };
        if bytes.is_some() {
            let now = self.virtual_time().unix_millis;
            if let Some(file) = self.file_at_mut(&normalized) {
                file.timestamps.accessed_millis = now;
            }
        }
        let mut event = TraceEvent::new(
            depth,
            engine,
            EventKind::FileRead,
            format!("read virtual file {normalized}"),
        )
        .with_data("found", bytes.is_some().to_string());
        if denied {
            event = event.with_data("access_denied", "true");
        }
        if not_directory {
            event = event.with_data("not_directory", "true");
        }
        self.emit(event);
        if not_directory {
            Err(HostError::NotDirectory)
        } else if denied {
            Err(HostError::AccessDenied)
        } else {
            Ok(bytes)
        }
    }

    fn inspect_script_signature(
        &mut self,
        name: &str,
        bytes: &[u8],
        engine: Engine,
        depth: usize,
    ) -> Option<ScriptSignatureInspection> {
        self.inspect_script_signature_for_bytes(name, bytes, engine, depth)
    }

    fn delete_file(&mut self, path: &str, engine: Engine, depth: usize) -> bool {
        if let Some(result) = self.delete_stream_path(path, engine, depth, false) {
            return result.unwrap_or(false);
        }
        if self.is_junction(path) || self.is_directory_symbolic_link(path) {
            return false;
        }
        self.delete_file_internal(path, engine, depth, false)
            .unwrap_or(false)
    }

    fn try_delete_file(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        if let Some(result) = self.delete_stream_path(path, engine, depth, false) {
            return result;
        }
        self.reject_unlink_directory_syntax(path)?;
        if self.is_junction(path) || self.is_directory_symbolic_link(path) {
            return Err(HostError::IsDirectory);
        }
        let path = match self.resolve_symbolic_link_path(path, false) {
            Ok(path) => path,
            Err(HostError::NotFound) => return Ok(false),
            Err(error) => return Err(error),
        };
        if !self.existing_posix_parents(&path)? {
            return Ok(false);
        }
        if self.parent_is_file(&path) {
            return Err(HostError::NotDirectory);
        }
        if self.parent_search_denied(&path)
            || (self.is_file_path(&self.normalize_path(&path)) && self.parent_write_denied(&path))
        {
            return Err(HostError::AccessDenied);
        }
        self.delete_file_internal(&path, engine, depth, false)
    }

    fn delete_file_force(&mut self, path: &str, engine: Engine, depth: usize) -> bool {
        if let Some(result) = self.delete_stream_path(path, engine, depth, true) {
            return result.unwrap_or(false);
        }
        if self.is_junction(path) || self.is_directory_symbolic_link(path) {
            return false;
        }
        self.delete_file_internal(path, engine, depth, true)
            .unwrap_or(false)
    }

    fn same_directory_entry(&self, first: &str, second: &str) -> Option<bool> {
        let first = self.resolve_symbolic_link_path(first, false).ok()?;
        let second = self.resolve_symbolic_link_path(second, false).ok()?;
        if !self.existing_posix_parents(&first).ok()?
            || !self.existing_posix_parents(&second).ok()?
            || self.parent_search_denied(&first)
            || self.parent_search_denied(&second)
        {
            return None;
        }
        Some(self.normalize_path(&first) == self.normalize_path(&second))
    }

    fn create_hard_link(
        &mut self,
        source: &str,
        destination: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.create_hard_link_from(source, destination, engine, depth)
    }

    fn create_symbolic_link(
        &mut self,
        target: &str,
        link_path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.create_symbolic_link_from(target, link_path, engine, depth)
    }

    fn create_junction(
        &mut self,
        target: &str,
        link_path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.create_junction_from(target, link_path, engine, depth)
    }

    fn create_directory_symbolic_link(
        &mut self,
        target: &str,
        link_path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.create_directory_symbolic_link_from(target, link_path, engine, depth)
    }

    fn create_file_symbolic_link(
        &mut self,
        target: &str,
        link_path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.create_file_symbolic_link_from(target, link_path, engine, depth)
    }

    fn is_symbolic_link(&self, path: &str) -> bool {
        self.resolve_symbolic_link_path(path, false)
            .is_ok_and(|path| {
                self.symbolic_links
                    .contains_key(&self.normalize_path(&path))
            })
    }

    fn is_junction(&self, path: &str) -> bool {
        VirtualHost::is_junction(self, path)
    }

    fn is_directory_symbolic_link(&self, path: &str) -> bool {
        VirtualHost::is_directory_symbolic_link(self, path)
    }

    fn symbolic_link_target(&self, path: &str) -> Option<&str> {
        VirtualHost::symbolic_link_target(self, path)
    }

    fn resolve_symbolic_links(&self, path: &str) -> Result<String, HostError> {
        self.resolve_symbolic_link_path(path, true)
    }

    fn list_symbolic_links(&mut self, prefix: &str, engine: Engine, depth: usize) -> Vec<String> {
        let normalized = self.normalize_path(prefix);
        let links = self
            .symbolic_links
            .range(normalized.clone()..)
            .take_while(|(path, _)| path.starts_with(&normalized))
            .map(|(path, _)| path.clone())
            .collect::<Vec<_>>();
        if !links.is_empty() {
            self.emit(
                TraceEvent::new(
                    depth,
                    engine,
                    EventKind::FileRead,
                    format!("listed virtual symbolic links under {normalized}"),
                )
                .with_data("count", links.len().to_string())
                .with_data("entry_type", "symbolic_link"),
            );
        }
        links
    }

    fn move_file(
        &mut self,
        source: &str,
        destination: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        if self.platform == HostPlatform::Windows
            && (crate::windows::split_windows_stream_path(source)?.is_some()
                || crate::windows::split_windows_stream_path(destination)?.is_some())
        {
            return Err(HostError::UnsupportedOperation);
        }
        self.move_file_impl(source, destination, engine, depth)
    }

    fn move_directory(
        &mut self,
        source: &str,
        destination: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.move_directory_impl(source, destination, engine, depth)
    }

    fn finish_file_move(
        &mut self,
        source: &str,
        destination: &str,
        engine: Engine,
        depth: usize,
    ) -> bool {
        if self.platform == HostPlatform::Windows
            && (!matches!(crate::windows::split_windows_stream_path(source), Ok(None))
                || !matches!(
                    crate::windows::split_windows_stream_path(destination),
                    Ok(None)
                ))
        {
            return false;
        }
        self.finish_file_move_impl(source, destination, engine, depth)
    }

    fn virtual_volume(&self) -> Option<VirtualVolume> {
        Some(VirtualHost::virtual_volume(self))
    }

    fn virtual_file_size(&self, path: &str) -> Option<usize> {
        if self.platform == HostPlatform::Windows {
            if let Some(stream) = crate::windows::split_windows_stream_path(path).ok()? {
                return match stream.stream {
                    crate::windows::WindowsStreamName::Default => {
                        self.virtual_file_size(stream.owner)
                    }
                    crate::windows::WindowsStreamName::Named(name) => self
                        .alternate_stream_size(stream.owner, name)
                        .ok()
                        .flatten(),
                };
            }
        }
        let path = self.resolve_symbolic_link_path(path, true).ok()?;
        if !matches!(self.existing_posix_parents(&path), Ok(true)) {
            return None;
        }
        self.file_at(&self.normalize_path(&path))
            .map(|file| file.content.len())
    }

    fn file_attributes(&self, path: &str) -> Option<VirtualFileAttributes> {
        if !matches!(self.existing_posix_parents(path), Ok(true)) {
            return None;
        }
        self.virtual_file_attributes(path)
    }

    fn file_mode(&self, path: &str) -> Option<u16> {
        if !matches!(self.existing_posix_parents(path), Ok(true)) {
            return None;
        }
        self.virtual_file_mode(path)
    }

    fn file_timestamps(&self, path: &str) -> Option<VirtualTimestamps> {
        if !matches!(self.existing_posix_parents(path), Ok(true)) {
            return None;
        }
        self.virtual_file_timestamps(path)
    }

    fn set_file_timestamps(
        &mut self,
        path: &str,
        timestamps: VirtualTimestamps,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.set_virtual_file_timestamps_from(path, timestamps, engine, depth)
    }

    fn set_file_mode(
        &mut self,
        path: &str,
        mode: u16,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.set_virtual_file_mode_from(path, mode, engine, depth)
    }

    fn set_file_attributes(
        &mut self,
        path: &str,
        attributes: VirtualFileAttributes,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.set_virtual_file_attributes_from(path, attributes, engine, depth)
    }

    fn list_files(&mut self, prefix: &str, engine: Engine, depth: usize) -> Vec<String> {
        let normalized = self.normalize_path(prefix);
        let files = self
            .file_ids_by_path
            .range(normalized.clone()..)
            .take_while(|(path, _)| path.starts_with(&normalized))
            .map(|(path, _)| path.clone())
            .collect::<Vec<_>>();
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileRead,
                format!("listed virtual files under {normalized}"),
            )
            .with_data("count", files.len().to_string()),
        );
        files
    }

    fn create_directory(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<(), HostError> {
        self.reject_stream_path(path)?;
        let resolved = self.resolve_symbolic_link_path(path, false)?;
        if resolved != path
            && resolved.rsplit_once('/').is_some_and(|(parent, _)| {
                !parent.is_empty() && !self.directories.contains_key(&self.normalize_path(parent))
            })
        {
            return Err(HostError::NotFound);
        }
        let path = resolved.as_str();
        if !self.existing_posix_parents(path)? {
            return Err(HostError::NotFound);
        }
        let normalized = self.normalize_path(path);
        if self.parent_is_file(path) {
            return Err(HostError::NotDirectory);
        }
        if self.parent_search_denied(path)
            || (!self.directories.contains_key(&normalized) && self.parent_write_denied(path))
        {
            return Err(HostError::AccessDenied);
        }
        if self.is_file_path(&normalized) || self.symbolic_links.contains_key(&normalized) {
            return Err(HostError::AlreadyExists);
        }
        let is_new = !self.directories.contains_key(&normalized);
        let display = display_path_for(self.platform, path);
        self.ensure_parent_directories(&display)?;
        let display = self.display_path(&display);
        let now = self.virtual_time().unix_millis;
        let mode = 0o777 & !self.creation_umask().unwrap_or(0o022);
        self.directories
            .entry(normalized.clone())
            .or_insert(VirtualDirectory {
                baseline: false,
                display_path: display,
                attributes: VirtualDirectoryAttributes::default(),
                extended_attributes: BTreeMap::new(),
                alternate_streams: BTreeMap::new(),
                posix_mode: mode,
                timestamps: VirtualTimestamps::at(now),
            });
        if is_new {
            if mode & 0o100 == 0 {
                self.denied_search_directories.insert(normalized.clone());
            }
            self.mark_parent_directory_modified(&normalized);
        }
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileWrite,
                format!("created virtual directory {normalized}"),
            )
            .with_data("path", normalized)
            .with_data("entry_type", "directory"),
        );
        Ok(())
    }

    fn directory_exists(&self, path: &str) -> bool {
        let Ok(path) = self.resolve_symbolic_link_path(path, true) else {
            return false;
        };
        matches!(self.existing_posix_parents(&path), Ok(true))
            && self.directories.contains_key(&self.normalize_path(&path))
    }

    fn directory_timestamps(&self, path: &str) -> Option<VirtualTimestamps> {
        let path = self.resolve_symbolic_link_path(path, true).ok()?;
        if !matches!(self.existing_posix_parents(&path), Ok(true)) {
            return None;
        }
        self.virtual_directory_timestamps(&path)
    }

    fn set_directory_timestamps(
        &mut self,
        path: &str,
        timestamps: VirtualTimestamps,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.set_virtual_directory_timestamps_from(path, timestamps, engine, depth)
    }

    fn can_search_path(&self, path: &str) -> bool {
        let Ok(path) = self.resolve_symbolic_link_path(path, false) else {
            return false;
        };
        matches!(self.existing_posix_parents(&path), Ok(true)) && !self.parent_search_denied(&path)
    }

    fn check_path_search(&self, path: &str) -> Result<(), HostError> {
        let path = self.resolve_symbolic_link_path(path, false)?;
        if !self.existing_posix_parents(&path)? {
            Err(HostError::NotFound)
        } else if self.parent_is_file(&path) {
            Err(HostError::NotDirectory)
        } else if self.parent_search_denied(&path) {
            Err(HostError::AccessDenied)
        } else {
            Ok(())
        }
    }

    fn check_directory_access(
        &self,
        path: &str,
        read: bool,
        search: bool,
    ) -> Result<bool, HostError> {
        let path = match self.resolve_symbolic_link_path(path, true) {
            Ok(path) => path,
            Err(HostError::NotFound) => return Ok(false),
            Err(error) => return Err(error),
        };
        if !self.existing_posix_parents(&path)? {
            return Ok(false);
        }
        if self.parent_is_file(&path) {
            return Err(HostError::NotDirectory);
        }
        if self.parent_search_denied(&path) {
            return Err(HostError::AccessDenied);
        }
        let Some(directory) = self.directories.get(&self.normalize_path(&path)) else {
            return Ok(false);
        };
        if self.platform != HostPlatform::Windows
            && ((read && directory.posix_mode & 0o400 == 0)
                || (search && directory.posix_mode & 0o100 == 0))
        {
            return Err(HostError::AccessDenied);
        }
        Ok(true)
    }

    fn access_directory_for_read(&mut self, path: &str, search: bool) -> Result<bool, HostError> {
        if !self.check_directory_access(path, true, search)? {
            return Ok(false);
        }
        let resolved = self.resolve_symbolic_link_path(path, true)?;
        let normalized = self.normalize_path(&resolved);
        let now = self.virtual_time().unix_millis;
        if let Some(directory) = self.directories.get_mut(&normalized) {
            if directory.timestamps.accessed_millis != now {
                directory.timestamps.accessed_millis = now;
                directory.baseline = false;
            }
        }
        Ok(true)
    }

    fn directory_attributes(&self, path: &str) -> Option<VirtualDirectoryAttributes> {
        let path = self.resolve_symbolic_link_path(path, true).ok()?;
        if !matches!(self.existing_posix_parents(&path), Ok(true)) {
            return None;
        }
        self.virtual_directory_attributes(&path)
    }

    fn directory_mode(&self, path: &str) -> Option<u16> {
        let path = self.resolve_symbolic_link_path(path, true).ok()?;
        if !matches!(self.existing_posix_parents(&path), Ok(true)) {
            return None;
        }
        self.virtual_directory_mode(&path)
    }

    fn set_directory_mode(
        &mut self,
        path: &str,
        mode: u16,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.set_virtual_directory_mode_from(path, mode, engine, depth)
    }

    fn set_directory_attributes(
        &mut self,
        path: &str,
        attributes: VirtualDirectoryAttributes,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.set_virtual_directory_attributes_from(path, attributes, engine, depth)
    }

    fn list_directories(&mut self, prefix: &str, engine: Engine, depth: usize) -> Vec<String> {
        let normalized = self.normalize_path(prefix);
        let directories = self
            .directories
            .range(normalized.clone()..)
            .take_while(|(path, _)| path.starts_with(&normalized))
            .map(|(path, _)| path.clone())
            .collect::<Vec<_>>();
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileRead,
                format!("listed virtual directories under {normalized}"),
            )
            .with_data("count", directories.len().to_string())
            .with_data("entry_type", "directory"),
        );
        directories
    }

    fn delete_directory(
        &mut self,
        path: &str,
        recurse: bool,
        engine: Engine,
        depth: usize,
    ) -> bool {
        self.try_delete_directory(path, recurse, engine, depth)
            .unwrap_or(false)
    }

    fn try_delete_directory(
        &mut self,
        path: &str,
        recurse: bool,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        let final_dot_component = self.platform != HostPlatform::Windows
            && matches!(
                path.trim_end_matches('/').rsplit('/').next(),
                Some("." | "..")
            );
        let linux_link_with_separator = self.platform == HostPlatform::Linux
            && path.ends_with('/')
            && self
                .symbolic_link_target(path.trim_end_matches('/'))
                .is_some();
        let resolved = match self.resolve_symbolic_link_path(path, false) {
            Ok(path) => path,
            Err(HostError::NotFound) => return Ok(false),
            Err(error) => return Err(error),
        };
        let path = resolved.as_str();
        if !self.existing_posix_parents(path)? {
            return Ok(false);
        }
        if self.parent_is_file(path) {
            return Err(HostError::NotDirectory);
        }
        if self.directory_removal_denied(path, recurse) {
            return Err(HostError::AccessDenied);
        }
        if self.evidence.is_exhausted() {
            self.record_evidence_limit(depth);
            return Ok(false);
        }
        if final_dot_component {
            return Ok(false);
        }
        let normalized = self.normalize_path(path);
        if matches!(
            self.windows_symbolic_link_types.get(&normalized),
            Some(
                crate::links::WindowsSymbolicLinkKind::Directory
                    | crate::links::WindowsSymbolicLinkKind::Junction
            )
        ) {
            return self.delete_file_internal(path, engine, depth, false);
        }
        if self.is_file_path(&normalized)
            || self.symbolic_links.contains_key(&normalized)
            || linux_link_with_separator
        {
            return Err(HostError::NotDirectory);
        }
        let separator = self.path_separator();
        let prefix = format!("{}{separator}", normalized.trim_end_matches(separator));
        let has_children = self
            .directories
            .keys()
            .any(|candidate| candidate.starts_with(&prefix))
            || self
                .file_ids_by_path
                .keys()
                .any(|candidate| candidate.starts_with(&prefix))
            || self
                .symbolic_links
                .keys()
                .any(|candidate| candidate.starts_with(&prefix));
        if has_children && !recurse {
            return Ok(false);
        }
        if recurse && !self.remove_directory_descendants(&prefix, engine, depth)? {
            return Ok(false);
        }
        let removed = self.directories.remove(&normalized);
        self.denied_search_directories.remove(&normalized);
        if let Some(directory) = &removed {
            let bytes = directory.associated_data_bytes();
            self.retained_file_bytes -= bytes;
            self.volume_used_bytes -= bytes;
            self.memory_budget
                .release_retained(directory.attribute_metadata_bytes());
        }
        let removed = removed.is_some();
        if removed {
            self.mark_parent_directory_modified(&normalized);
        }
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileDelete,
                format!("deleted virtual directory {normalized}"),
            )
            .with_data("found", removed.to_string())
            .with_data("recurse", recurse.to_string()),
        );
        Ok(removed)
    }

    #[allow(clippy::too_many_lines)]
    fn register_executable(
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

    fn is_executable(&self, path: &str) -> bool {
        self.file_at(&self.normalize_path(path))
            .is_some_and(|file| file.executable)
    }

    fn can_execute_path(&self, path: &str) -> bool {
        if self.parent_search_denied(path) {
            return false;
        }
        if self.platform == HostPlatform::Windows {
            return self.is_executable(path);
        }
        let normalized = self.normalize_path(path);
        self.file_at(&normalized)
            .is_some_and(|file| file.posix_mode & 0o100 != 0)
            || self
                .directories
                .get(&normalized)
                .is_some_and(|directory| directory.posix_mode & 0o100 != 0)
    }

    fn set_environment(&mut self, name: &str, value: &str) {
        let name = self.environment_name(name);
        self.current_environment_mut().insert(name, value.into());
    }

    fn environment(&self, name: &str) -> Option<&str> {
        self.current_environment()
            .get(&self.environment_name(name))
            .map(String::as_str)
    }

    fn environment_entries(&self) -> Vec<(String, String)> {
        self.current_environment()
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect()
    }

    fn snapshot_environment(&self) -> EnvironmentSnapshot {
        EnvironmentSnapshot {
            entries: Arc::clone(self.current_environment()),
            platform: Some(self.platform),
        }
    }

    fn swap_environment(&mut self, snapshot: &mut EnvironmentSnapshot) {
        if snapshot.platform == Some(self.platform) {
            std::mem::swap(self.current_environment_handle_mut(), &mut snapshot.entries);
        } else {
            let current = self.snapshot_environment();
            self.replace_environment(&snapshot.entries());
            *snapshot = current;
        }
    }

    fn remove_environment(&mut self, name: &str) -> bool {
        let name = self.environment_name(name);
        self.current_environment_mut().remove(&name).is_some()
    }

    fn write_registry(&mut self, path: &str, value: &str, engine: Engine, depth: usize) {
        self.write_registry_internal(path, value, engine, depth);
    }

    fn read_registry(&mut self, path: &str, engine: Engine, depth: usize) -> Option<String> {
        self.read_registry_internal(path, engine, depth)
    }

    fn list_registry(
        &mut self,
        prefix: &str,
        engine: Engine,
        depth: usize,
    ) -> Vec<(String, String)> {
        self.list_registry_internal(prefix, engine, depth)
    }

    fn delete_registry(
        &mut self,
        path: &str,
        recurse: bool,
        engine: Engine,
        depth: usize,
    ) -> usize {
        self.delete_registry_internal(path, recurse, engine, depth)
    }

    fn network_intent(&mut self, intent: NetworkIntent) {
        self.record_network_intent(intent, "blocked");
    }

    fn network_request(&mut self, intent: NetworkIntent) -> Option<NetworkResponse> {
        let request = NetworkRequest {
            method: intent.method,
            url: intent.url,
            headers: BTreeMap::new(),
            body: Vec::new(),
            origin: intent.origin,
            depth: intent.depth,
        };
        self.perform_network_request(&request, false)
    }

    fn network_request_detailed(&mut self, request: NetworkRequest) -> Option<NetworkResponse> {
        self.perform_network_request(&request, true)
    }

    fn latest_network_activity_id(&self) -> Option<usize> {
        VirtualHost::latest_network_activity_id(self)
    }

    fn process_intent(&mut self, intent: ProcessIntent) -> Result<(), HostError> {
        self.spawn_process(intent).map(|_| ())
    }

    fn spawn_process(&mut self, intent: ProcessIntent) -> Result<Option<ProcessId>, HostError> {
        let id = self.register_process_request(&intent)?;
        self.process_intents.push_back((id, intent));
        self.queued_process_ids.insert(id);
        Ok(Some(id))
    }

    fn process_state(&self, id: ProcessId) -> Option<ProcessState> {
        let index = usize::try_from(id.0.checked_sub(1)?).ok()?;
        self.processes.get(index).map(|record| record.state.clone())
    }

    fn register_pipeline_stage(
        &mut self,
        intent: &ProcessIntent,
    ) -> Result<Option<ProcessId>, HostError> {
        self.register_process_request(intent).map(Some)
    }

    fn begin_pipeline_stage(&mut self, id: ProcessId) -> bool {
        VirtualHost::begin_process(self, id)
    }

    fn suspend_pipeline_stage(&mut self, id: ProcessId) -> bool {
        VirtualHost::suspend_process(self, id)
    }

    fn resume_pipeline_stage(&mut self, id: ProcessId) -> bool {
        VirtualHost::resume_process(self, id)
    }

    fn finish_pipeline_stage(&mut self, id: ProcessId, exit_code: Option<i32>) -> bool {
        VirtualHost::finish_process(self, id, exit_code)
    }

    fn process_completion_order(&self, id: ProcessId) -> Option<usize> {
        self.process_completion_order.get(&id).copied()
    }

    fn unsupported(&mut self, engine: Engine, depth: usize, operation: &str) {
        self.unsupported_operations += 1;
        self.emit(TraceEvent::new(
            depth,
            engine,
            EventKind::Unsupported,
            operation,
        ));
    }

    fn warning(&mut self, warning: String) {
        self.push_bounded_warning(warning);
    }
}
