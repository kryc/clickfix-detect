use super::{
    content, display_path_for, memory, probe_format, script_extension_supported, sha256_hex,
    AnalysisLimits, Arc, Artifact, ArtifactKind, BTreeMap, CausalEdge, CausalEntity,
    CausalRelation, ClockSource, DisplacedFile, Engine, EnvironmentSnapshot, EventKind,
    ExecutionCounter, Host, HostError, HostPlatform, NetworkIntent, NetworkRequest,
    NetworkResponse, Observable, ObservableKind, Ordering, OrphanedFile, ProcessId, ProcessIntent,
    ProcessState, RandomSource, ReadHandleState, RetentionLimit, ScriptSignatureInspection,
    TraceEvent, VirtualDirectory, VirtualDirectoryAttributes, VirtualFile, VirtualFileAttributes,
    VirtualHost, VirtualReadHandle, VirtualReadLease, VirtualTime, VirtualTimestamps,
    VirtualVolume, VirtualWriteHandle, VirtualWriteLease, WriteHandleState,
};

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
        let destination_file = target_id.map(|id| {
            let canonical = &self.file_paths_by_id[&id];
            let file = &self.files[canonical];
            (
                id,
                file.content.len() + file.extended_attribute_bytes(),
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
        let retained_count = self.retained_file_count + usize::from(source_promotion)
            - usize::from(
                destination_file
                    .as_ref()
                    .is_some_and(|(_, _, baseline, _)| destination_last && !baseline),
            );
        let retained_bytes = self
            .retained_file_bytes
            .saturating_add(if source_promotion { source_len } else { 0 })
            .saturating_sub(removed_retained_target);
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
        let target_orphan = if let Some((id, _, _, _)) = destination_file
            .as_ref()
            .filter(|(id, _, _, _)| destination_last && self.open_file_counts.contains_key(id))
        {
            let canonical = self.file_paths_by_id[id].clone();
            let file = self.files.get(&canonical).expect("target data exists");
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
                let mut displaced = DisplacedFile::new(
                    self.displaced_files.len() + 1,
                    destination,
                    self.file_at(destination).expect("open target exists"),
                );
                displaced.move_completed = false;
                self.displaced_files.push(displaced);
                self.displaced_file_content.push(content_id);
                self.record_limit(engine, depth, "file move exhausts evidence budget");
                return Err(HostError::EvidenceLimit);
            }
            Some((*id, content_id, bytes.len()))
        } else {
            None
        };
        let target_canonical = target_id.map(|id| self.file_paths_by_id[&id].clone());
        let prune_overwritten =
            destination_file.is_some_and(|(_, _, _, has_shared_chunks)| has_shared_chunks);
        self.ensure_parent_directories(destination_display)?;
        if let Some((id, target_len, target_baseline, _)) = destination_file {
            let paths = self
                .file_links_by_id
                .get_mut(&id)
                .expect("target has links");
            paths.remove(destination);
            if destination_last {
                self.file_links_by_id.remove(&id);
                self.file_paths_by_id.remove(&id);
                self.files
                    .remove(target_canonical.as_ref().expect("target storage path"))
                    .expect("target data exists");
                if let Some((_, content_id, size)) = target_orphan {
                    self.orphaned_file_content.insert(
                        id,
                        OrphanedFile {
                            content_id,
                            path: destination.to_owned(),
                            size,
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

    fn legacy_move_staging(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Option<(Vec<u8>, memory::MemoryReservation)> {
        let file = self.file_at(path).expect("destination exists");
        match read_file_staging(file, &self.memory_budget) {
            Ok(staging) => Some(staging),
            Err(content::ContentStoreError::MemoryLimit) => {
                self.record_limit(engine, depth, "file move exceeds accounted memory limit");
                None
            }
            Err(error) => panic!("virtual file decompression failed: {error}"),
        }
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
        let Some(state) = self.open_write_handles.get(&handle).cloned() else {
            return Ok(None);
        };
        if !state.readable {
            return Err(HostError::AccessDenied);
        }
        let bytes = self
            .read_file_id_at(state.file_id, state.position, length)
            .map_err(|error| match error {
                content::ContentStoreError::MemoryLimit => HostError::MemoryLimit,
                other => other.into(),
            })?;
        if let Some(state) = self.open_write_handles.get_mut(&handle) {
            state.position = state.position.saturating_add(bytes.len());
        }
        Ok(Some(bytes))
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
        self.write_file_internal(path, bytes, append, engine, depth, false)
    }

    fn create_empty_file_exclusive(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<Option<bool>, HostError> {
        self.check_analysis_limit()?;
        if !self.existing_posix_parents(path)? {
            return Err(HostError::NotFound);
        }
        self.check_path_search(path)?;
        let normalized = self.normalize_path(path);
        if self.is_file_path(&normalized) || self.directories.contains_key(&normalized) {
            return Ok(Some(false));
        }
        self.write_file_internal(path, &[], false, engine, depth, false)?;
        Ok(Some(true))
    }

    fn read_file(&mut self, path: &str, engine: Engine, depth: usize) -> Option<Vec<u8>> {
        self.try_read_file(path, engine, depth).ok().flatten()
    }

    fn try_read_file(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<Option<Vec<u8>>, HostError> {
        let normalized = self.normalize_path(path);
        let traversal = self.existing_posix_parents(path);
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
        let not_directory = self.parent_is_file(path);
        let denied = self.content_read_protected_path(path);
        let bytes = if denied {
            None
        } else if let Some(file) = self.file_at(&normalized) {
            let result = self
                .memory_budget
                .reserve(file.content.len())
                .map_err(|_| content::ContentStoreError::MemoryLimit)
                .and_then(|_reservation| {
                    file.content
                        .read_range_with_budget(0, usize::MAX, Some(&self.memory_budget))
                });
            match result {
                Ok(bytes) => Some(bytes),
                Err(content::ContentStoreError::MemoryLimit) => {
                    self.record_limit(engine, depth, "file read exceeds accounted memory limit");
                    return Err(HostError::MemoryLimit);
                }
                Err(error) => return Err(error.into()),
            }
        } else {
            None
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
        self.delete_file_internal(path, engine, depth, false)
            .unwrap_or(false)
    }

    fn try_delete_file(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        if !self.existing_posix_parents(path)? {
            return Ok(false);
        }
        if self.parent_is_file(path) {
            return Err(HostError::NotDirectory);
        }
        if self.parent_search_denied(path)
            || (self.is_file_path(&self.normalize_path(path)) && self.parent_write_denied(path))
        {
            return Err(HostError::AccessDenied);
        }
        self.delete_file_internal(path, engine, depth, false)
    }

    fn delete_file_force(&mut self, path: &str, engine: Engine, depth: usize) -> bool {
        self.delete_file_internal(path, engine, depth, true)
            .unwrap_or(false)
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

    #[allow(clippy::too_many_lines)]
    fn move_file(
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
        let source_key = self.normalize_path(source);
        let destination_key = self.normalize_path(destination);
        if self.parent_is_file(source) || self.parent_is_file(destination) {
            return Err(HostError::NotDirectory);
        }
        if self.move_permission_denied(source, destination) {
            return Err(HostError::AccessDenied);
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
        let target_len = target_file.map_or(0, |file| {
            file.content.len() + file.extended_attribute_bytes()
        });
        let source_count = usize::from(!source_file.baseline);
        let target_count = usize::from(target_file.is_some_and(|file| !file.baseline));
        let count = self.retained_file_count - source_count - target_count + 1;
        if count > self.limits.max_virtual_files {
            self.record_limit(engine, depth, "virtual file limit reached");
            return Err(HostError::FileLimit);
        }
        let retained_without_files = self.retained_file_bytes
            - if source_file.baseline { 0 } else { source_len }
            - target_file.filter(|file| !file.baseline).map_or(0, |file| {
                file.content.len() + file.extended_attribute_bytes()
            });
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
        let open_target = if let Some(file) =
            target_file.filter(|file| self.open_file_counts.contains_key(&file.id))
        {
            let (bytes, reservation) = match read_file_staging(file, &self.memory_budget) {
                Ok(staging) => staging,
                Err(content::ContentStoreError::MemoryLimit) => {
                    self.record_limit(engine, depth, "file move exceeds accounted memory limit");
                    return Err(HostError::MemoryLimit);
                }
                Err(error) => return Err(error.into()),
            };
            Some((file.id, bytes, reservation))
        } else {
            None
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
        let orphan_target = if let Some((id, bytes, _reservation)) = open_target {
            let content_id = self
                .evidence
                .retain(&bytes)
                .map_err(|_| HostError::EvidenceLimit)?;
            if self.evidence.is_exhausted() {
                let mut retained = DisplacedFile::new(
                    self.displaced_files.len() + 1,
                    &destination_key,
                    self.files
                        .get(&destination_key)
                        .expect("open target exists"),
                );
                retained.move_completed = false;
                self.displaced_files.push(retained);
                self.displaced_file_content.push(content_id);
                self.record_evidence_limit(depth);
                return Err(HostError::EvidenceLimit);
            }
            Some((id, content_id))
        } else {
            None
        };
        let display = display_path_for(self.platform, destination);
        self.ensure_parent_directories(&display)?;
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
        if let Some((id, content_id)) = orphan_target {
            let displaced = DisplacedFile::new(
                self.displaced_files.len() + 1,
                &destination_key,
                overwritten.as_ref().expect("displaced file exists"),
            );
            self.displaced_files.push(displaced);
            self.displaced_file_content.push(content_id);
            self.orphaned_file_content.insert(
                id,
                OrphanedFile {
                    content_id,
                    path: destination_key.clone(),
                    size: overwritten
                        .as_ref()
                        .expect("displaced file exists")
                        .content
                        .len(),
                },
            );
        }
        let prune_overwritten = overwritten
            .as_ref()
            .is_some_and(|file| file.content.has_shared_chunks());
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
    fn finish_file_move(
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
        if self.open_file_counts.contains_key(&destination_id) {
            let mut displaced = DisplacedFile::new(
                self.displaced_files.len() + 1,
                &destination,
                destination_file,
            );
            let Some((bytes, _reservation)) = self.legacy_move_staging(&destination, engine, depth)
            else {
                return false;
            };
            let Ok(content_id) = self.evidence.retain(&bytes) else {
                self.record_evidence_limit(depth);
                return false;
            };
            if self.evidence.is_exhausted() {
                displaced.move_completed = false;
                self.displaced_files.push(displaced);
                self.displaced_file_content.push(content_id);
                self.record_evidence_limit(depth);
                return false;
            }
            self.displaced_files.push(displaced);
            self.displaced_file_content.push(content_id);
            self.orphaned_file_content.insert(
                destination_id,
                OrphanedFile {
                    content_id,
                    path: destination.clone(),
                    size: bytes.len(),
                },
            );
        }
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
                let old_attributes = destination_file.extended_attribute_bytes();
                self.volume_used_bytes -= old_attributes;
                if !destination_file.baseline {
                    self.retained_file_bytes -= old_attributes;
                }
                destination_file.id = file.id;
                destination_file.executable = file.executable;
                destination_file.attributes = file.attributes;
                destination_file.extended_attributes =
                    std::mem::take(&mut file.extended_attributes);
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

    fn virtual_volume(&self) -> Option<VirtualVolume> {
        Some(VirtualHost::virtual_volume(self))
    }

    fn virtual_file_size(&self, path: &str) -> Option<usize> {
        if !matches!(self.existing_posix_parents(path), Ok(true)) {
            return None;
        }
        self.file_at(&self.normalize_path(path))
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
        if self.is_file_path(&normalized) {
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
                posix_mode: mode,
                timestamps: VirtualTimestamps::at(now),
            });
        if is_new {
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
        matches!(self.existing_posix_parents(path), Ok(true))
            && self.directories.contains_key(&self.normalize_path(path))
    }

    fn directory_timestamps(&self, path: &str) -> Option<VirtualTimestamps> {
        if !matches!(self.existing_posix_parents(path), Ok(true)) {
            return None;
        }
        self.virtual_directory_timestamps(path)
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
        matches!(self.existing_posix_parents(path), Ok(true)) && !self.parent_search_denied(path)
    }

    fn check_path_search(&self, path: &str) -> Result<(), HostError> {
        if !self.existing_posix_parents(path)? {
            Err(HostError::NotFound)
        } else if self.parent_is_file(path) {
            Err(HostError::NotDirectory)
        } else if self.parent_search_denied(path) {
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
        if !self.existing_posix_parents(path)? {
            return Ok(false);
        }
        if self.parent_is_file(path) {
            return Err(HostError::NotDirectory);
        }
        if self.parent_search_denied(path) {
            return Err(HostError::AccessDenied);
        }
        let Some(directory) = self.directories.get(&self.normalize_path(path)) else {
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
        let normalized = self.normalize_path(path);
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
        if !matches!(self.existing_posix_parents(path), Ok(true)) {
            return None;
        }
        self.virtual_directory_attributes(path)
    }

    fn directory_mode(&self, path: &str) -> Option<u16> {
        if !matches!(self.existing_posix_parents(path), Ok(true)) {
            return None;
        }
        self.virtual_directory_mode(path)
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
        let normalized = self.normalize_path(path);
        let separator = self.path_separator();
        let prefix = format!("{}{separator}", normalized.trim_end_matches(separator));
        let has_children = self
            .directories
            .keys()
            .any(|candidate| candidate.starts_with(&prefix))
            || self
                .file_ids_by_path
                .keys()
                .any(|candidate| candidate.starts_with(&prefix));
        if has_children && !recurse {
            return Ok(false);
        }
        if recurse {
            let files = self
                .file_ids_by_path
                .keys()
                .filter(|candidate| candidate.starts_with(&prefix))
                .cloned()
                .collect::<Vec<_>>();
            for file in files {
                let removed = self.delete_file_internal(&file, engine, depth, false)?;
                if self.evidence.is_exhausted() {
                    return Ok(false);
                }
                if !removed {
                    return Ok(false);
                }
            }
            let removed_bytes: usize = self
                .directories
                .iter()
                .filter(|(candidate, _)| candidate.starts_with(&prefix))
                .map(|(_, directory)| directory.extended_attribute_bytes())
                .sum();
            self.directories
                .retain(|candidate, _| !candidate.starts_with(&prefix));
            self.retained_file_bytes -= removed_bytes;
            self.volume_used_bytes -= removed_bytes;
        }
        let removed = self.directories.remove(&normalized);
        if let Some(directory) = &removed {
            let bytes = directory.extended_attribute_bytes();
            self.retained_file_bytes -= bytes;
            self.volume_used_bytes -= bytes;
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
        if consumes_slot && self.retained_file_count >= self.limits.max_virtual_files {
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
        let normalized = path.to_ascii_lowercase();
        self.registry.insert(normalized.clone(), value.into());
        self.add_observable(Observable {
            kind: ObservableKind::RegistryPath,
            value: path.into(),
            source: format!("{engine:?} registry write"),
            depth,
        });
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::RegistryWrite,
                format!("wrote virtual registry value {path}"),
            )
            .with_data("value", value),
        );
    }

    fn read_registry(&mut self, path: &str, engine: Engine, depth: usize) -> Option<String> {
        let value = self.registry.get(&path.to_ascii_lowercase()).cloned();
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::RegistryRead,
                format!("read virtual registry value {path}"),
            )
            .with_data("found", value.is_some().to_string()),
        );
        value
    }

    fn list_registry(
        &mut self,
        prefix: &str,
        engine: Engine,
        depth: usize,
    ) -> Vec<(String, String)> {
        let normalized = prefix.trim_end_matches('\\').to_ascii_lowercase();
        let child_prefix = format!("{normalized}\\");
        let values = self
            .registry
            .iter()
            .filter(|(path, _)| path.as_str() == normalized || path.starts_with(&child_prefix))
            .map(|(path, value)| (path.clone(), value.clone()))
            .collect::<Vec<_>>();
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::RegistryRead,
                format!("listed virtual registry values under {prefix}"),
            )
            .with_data("count", values.len().to_string()),
        );
        values
    }

    fn delete_registry(
        &mut self,
        path: &str,
        recurse: bool,
        engine: Engine,
        depth: usize,
    ) -> usize {
        let normalized = path.to_ascii_lowercase();
        let prefix = format!("{}\\", normalized.trim_end_matches('\\'));
        let keys = self
            .registry
            .keys()
            .filter(|candidate| {
                candidate.as_str() == normalized
                    || (recurse && candidate.starts_with(prefix.as_str()))
            })
            .cloned()
            .collect::<Vec<_>>();
        for key in &keys {
            self.registry.remove(key);
        }
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::RegistryWrite,
                format!("deleted virtual registry item {path}"),
            )
            .with_data("removed", keys.len().to_string())
            .with_data("recurse", recurse.to_string()),
        );
        keys.len()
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
