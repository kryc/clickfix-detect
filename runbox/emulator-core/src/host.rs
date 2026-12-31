use super::{
    AnalysisLimits, ArtifactKind, CausalEdge, CausalEntity, CausalRelation, CooperativeTask,
    Engine, EnvironmentSnapshot, EventKind, HostError, HostPlatform, NetworkIntent, NetworkRequest,
    NetworkResponse, Observable, ProcessId, ProcessIntent, ProcessResult, ProcessState,
    ScriptSignatureInspection, TraceEvent, VirtualDirectoryAttributes, VirtualFileAttributes,
    VirtualReadHandle, VirtualReadLease, VirtualTime, VirtualTimestamps, VirtualVolume,
    VirtualWriteHandle, VirtualWriteLease,
};

#[doc(hidden)]
pub trait AsDynHost {
    fn as_dyn_host(&mut self) -> &mut dyn Host;
}

impl<T: Host> AsDynHost for T {
    fn as_dyn_host(&mut self) -> &mut dyn Host {
        self
    }
}

pub trait Host: AsDynHost {
    fn limits(&self) -> &AnalysisLimits;

    /// Shared budget for explicitly accounted allocations, when supported.
    fn memory_budget(&self) -> Option<&crate::memory::MemoryBudget> {
        None
    }

    /// Create a byte pipe subject to the profile's per-pipe capacity and the
    /// host's shared accounted-memory limit.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::PipeLimit`] for zero or excessive capacity, or
    /// [`HostError::MemoryLimit`] when its buffer cannot be allocated.
    fn create_pipe(
        &mut self,
        capacity: usize,
        engine: Engine,
        depth: usize,
    ) -> Result<(crate::pipe::PipeReader, crate::pipe::PipeWriter), HostError> {
        self.check_analysis_limit()?;
        if capacity == 0 || capacity > self.limits().max_pipe_buffer_bytes {
            self.record_resource_limit(engine, depth, "pipe buffer capacity limit reached");
            return Err(HostError::PipeLimit);
        }
        crate::pipe::byte_pipe(capacity, self.memory_budget()).map_err(|_| {
            self.record_resource_limit(engine, depth, "pipe buffer memory limit reached");
            HostError::MemoryLimit
        })
    }

    /// Platform whose virtual filesystem semantics this host models.
    fn platform(&self) -> HostPlatform {
        HostPlatform::Windows
    }

    #[must_use]
    fn virtual_time(&self) -> VirtualTime {
        VirtualTime::deterministic()
    }

    /// Return host randomness when enabled, or `None` for deterministic models.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::RandomUnavailable`] if the enabled source fails.
    fn host_random_u64(&self) -> Result<Option<u64>, HostError> {
        Ok(None)
    }

    /// Starts an execution scope, nesting within any existing scope.
    fn begin_execution(&mut self) {}

    /// Ends an execution scope started with [`Host::begin_execution`].
    fn end_execution(&mut self) {}

    /// Checks the configured input size before parsing or emulation.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InputLimit`] when `length` exceeds the limit.
    fn check_input_size(
        &mut self,
        length: usize,
        engine: Engine,
        depth: usize,
    ) -> Result<(), HostError> {
        let limit = self.limits().max_input_bytes;
        if length > limit {
            self.record_resource_limit(engine, depth, "input byte limit reached");
            return Err(HostError::InputLimit { limit });
        }
        Ok(())
    }

    /// Check whether an analysis-wide resource limit has stopped execution.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::EvidenceLimit`] when retained evidence fills its budget.
    fn check_analysis_limit(&self) -> Result<(), HostError> {
        Ok(())
    }

    /// Consume one operation from the analysis budget.
    ///
    /// # Errors
    ///
    /// Returns an error when the step, depth, or evidence budget is exhausted.
    fn consume_step(
        &mut self,
        engine: Engine,
        depth: usize,
        operation: &str,
    ) -> Result<(), HostError>;
    fn emit(&mut self, event: TraceEvent);
    /// Record a resource limit detected by an interpreter before allocation.
    fn record_resource_limit(&mut self, engine: Engine, depth: usize, message: &str) {
        self.emit(TraceEvent::new(
            depth,
            engine,
            EventKind::LimitReached,
            message,
        ));
    }

    fn add_observable(&mut self, observable: Observable);
    fn add_artifact(
        &mut self,
        kind: ArtifactKind,
        name: &str,
        media_type: &str,
        bytes: &[u8],
        depth: usize,
    ) -> usize;

    /// Create or append to a file in the virtual filesystem.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::FileLimit`] when no additional virtual file can be
    /// created, or [`HostError::DiskFull`] if the complete write exceeds a
    /// virtual-file byte limit. Failed writes leave file contents unchanged.
    fn write_file(
        &mut self,
        path: &str,
        bytes: &[u8],
        append: bool,
        engine: Engine,
        depth: usize,
    ) -> Result<(), HostError>;

    /// Atomically create an empty file without replacing an existing entry.
    ///
    /// Returns `Some(false)` if a file or directory already occupies the path,
    /// or `None` if the host does not support exclusive creation.
    ///
    /// # Errors
    ///
    /// Returns path, access, or resource errors without replacing an entry.
    fn create_empty_file_exclusive(
        &mut self,
        _path: &str,
        _engine: Engine,
        _depth: usize,
    ) -> Result<Option<bool>, HostError> {
        Ok(None)
    }
    /// Writes a virtual file and records typed causal edges from its sources.
    ///
    /// # Errors
    ///
    /// Returns the same virtual-host limit errors as [`Host::write_file`].
    #[allow(clippy::too_many_arguments)]
    fn write_file_from(
        &mut self,
        path: &str,
        bytes: &[u8],
        append: bool,
        engine: Engine,
        depth: usize,
        sources: &[CausalEntity],
        relation: CausalRelation,
    ) -> Result<(), HostError> {
        self.write_file(path, bytes, append, engine, depth)?;
        let target = CausalEntity::VirtualFile { path: path.into() };
        for source in sources {
            self.add_causal_edge(CausalEdge {
                from: source.clone(),
                to: target.clone(),
                relation,
                depth,
            });
        }
        Ok(())
    }
    fn read_file(&mut self, path: &str, engine: Engine, depth: usize) -> Option<Vec<u8>>;

    /// Reads a virtual file, distinguishing access errors from missing files.
    ///
    /// The returned allocation is not reserved after this call returns.
    ///
    /// # Errors
    ///
    /// Returns an access, resource, or content-storage error when a read fails.
    fn try_read_file(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<Option<Vec<u8>>, HostError> {
        Ok(self.read_file(path, engine, depth))
    }

    /// Reads a virtual file with a reservation held while its bytes are in use.
    ///
    /// Hosts without a memory budget may return no reservation.
    ///
    /// # Errors
    ///
    /// Returns an unsupported-operation, access, resource, or storage error.
    fn try_read_file_reserved(
        &mut self,
        _path: &str,
        _engine: Engine,
        _depth: usize,
    ) -> Result<Option<crate::ReservedFileRead>, HostError> {
        Err(HostError::UnsupportedOperation)
    }

    /// List named streams on a file or directory, or return `None` if it is absent.
    ///
    /// # Errors
    ///
    /// Returns an unsupported-operation, platform, access, or resource error.
    fn list_alternate_streams(&mut self, _path: &str) -> Result<Option<Vec<String>>, HostError> {
        Err(HostError::UnsupportedOperation)
    }

    /// List named streams with a reservation held while the names are in use.
    ///
    /// Hosts without a shared memory budget may return no reservation.
    ///
    /// # Errors
    ///
    /// Returns an unsupported-operation, platform, access, or resource error.
    fn list_alternate_streams_reserved(
        &mut self,
        _path: &str,
        _depth: usize,
    ) -> Result<Option<crate::ReservedAlternateStreamNames>, HostError> {
        Err(HostError::UnsupportedOperation)
    }

    /// Return a named stream's size, or `None` if it or its owner is absent.
    ///
    /// # Errors
    ///
    /// Returns an unsupported-operation, platform, name, access, or resource error.
    fn alternate_stream_size(&self, _path: &str, _name: &str) -> Result<Option<usize>, HostError> {
        Err(HostError::UnsupportedOperation)
    }

    /// Read a complete named stream, or return `None` if it or its owner is absent.
    ///
    /// Returned bytes do not retain a shared-memory reservation.
    ///
    /// # Errors
    ///
    /// Returns an unsupported-operation, platform, name, access, or resource error.
    fn read_alternate_stream(
        &mut self,
        _path: &str,
        _name: &str,
    ) -> Result<Option<Vec<u8>>, HostError> {
        Err(HostError::UnsupportedOperation)
    }

    /// Read a named stream with its returned allocation reserved while in use.
    ///
    /// Hosts without a shared memory budget may return no reservation. Callers
    /// must keep any returned reservation alive while using the bytes.
    ///
    /// # Errors
    ///
    /// Returns an unsupported-operation, platform, name, access, or resource error.
    fn read_alternate_stream_reserved(
        &mut self,
        _path: &str,
        _name: &str,
        _depth: usize,
    ) -> Result<Option<crate::ReservedAlternateStreamRead>, HostError> {
        Err(HostError::UnsupportedOperation)
    }

    /// Replace a named stream, returning `false` if its owner is absent.
    ///
    /// # Errors
    ///
    /// Returns an unsupported-operation, platform, name, access, or resource error.
    fn set_alternate_stream(
        &mut self,
        _path: &str,
        _name: &str,
        _value: &[u8],
        _engine: Engine,
        _depth: usize,
    ) -> Result<bool, HostError> {
        Err(HostError::UnsupportedOperation)
    }

    /// Remove a named stream, returning `false` if it or its owner is absent.
    ///
    /// # Errors
    ///
    /// Returns an unsupported-operation, platform, name, access, or resource error.
    fn remove_alternate_stream(
        &mut self,
        _path: &str,
        _name: &str,
        _engine: Engine,
        _depth: usize,
    ) -> Result<bool, HostError> {
        Err(HostError::UnsupportedOperation)
    }

    /// Open a stable read handle, or return `None` if unavailable.
    ///
    /// # Errors
    ///
    /// Returns a host resource-limit error when opening fails.
    fn lease_virtual_file_read(
        &mut self,
        _path: &str,
        _create: bool,
        _engine: Engine,
        _depth: usize,
    ) -> Result<Option<VirtualReadLease>, HostError> {
        Ok(None)
    }

    /// Return the current length of the file referenced by a read handle.
    fn virtual_read_handle_size(&self, _handle: VirtualReadHandle) -> Option<usize> {
        None
    }

    /// Return the number of open virtual file handles, when available.
    fn open_virtual_file_count(&self) -> Option<usize> {
        None
    }

    /// Read bytes from a stable handle, advancing its position.
    ///
    /// The returned allocation is not reserved after this call returns.
    ///
    /// # Errors
    ///
    /// Returns a content-storage error when reading fails.
    fn read_virtual_file_handle(
        &mut self,
        _handle: VirtualReadHandle,
        _length: usize,
    ) -> Result<Option<Vec<u8>>, HostError> {
        Ok(None)
    }

    /// Read bytes from a stable handle with a reservation held by the caller.
    ///
    /// The reservation must be retained for as long as the bytes are used.
    /// Hosts without a memory budget may return no reservation.
    ///
    /// # Errors
    ///
    /// Returns an unsupported-operation or content-storage error.
    fn read_virtual_file_handle_reserved(
        &mut self,
        _handle: VirtualReadHandle,
        _length: usize,
    ) -> Result<Option<crate::ReservedFileHandleRead>, HostError> {
        Err(HostError::UnsupportedOperation)
    }

    /// Set a read handle's absolute byte position.
    fn seek_virtual_file_handle(&mut self, _handle: VirtualReadHandle, _offset: usize) -> bool {
        false
    }

    /// Release a read handle after its final lease is dropped.
    fn close_virtual_file_handle(&mut self, _handle: VirtualReadHandle) -> bool {
        false
    }

    /// Open a stable write lease, optionally creating or truncating the file.
    ///
    /// # Errors
    ///
    /// Returns host resource-limit errors without truncating on handle exhaustion.
    fn lease_virtual_file_write(
        &mut self,
        _path: &str,
        _append: bool,
        _truncate: bool,
        _create: bool,
        _engine: Engine,
        _depth: usize,
    ) -> Result<Option<VirtualWriteLease>, HostError> {
        Ok(None)
    }

    /// Open one stable handle for both reading and writing at a shared position.
    ///
    /// # Errors
    ///
    /// Returns access or host resource-limit errors.
    fn lease_virtual_file_read_write(
        &mut self,
        _path: &str,
        _truncate: bool,
        _create: bool,
        _engine: Engine,
        _depth: usize,
    ) -> Result<Option<VirtualWriteLease>, HostError> {
        Ok(None)
    }

    /// Return the current length of a file referenced by a write handle.
    fn virtual_write_handle_size(&self, _handle: VirtualWriteHandle) -> Option<usize> {
        None
    }

    /// Read through a read-write handle, advancing its shared position.
    ///
    /// The returned allocation is not reserved after this call returns.
    ///
    /// # Errors
    ///
    /// Returns access, resource, or storage errors.
    fn read_virtual_file_write_handle(
        &mut self,
        _handle: VirtualWriteHandle,
        _length: usize,
    ) -> Result<Option<Vec<u8>>, HostError> {
        Ok(None)
    }

    /// Read through a read-write handle with a reservation held by the caller.
    ///
    /// The reservation must be retained for as long as the bytes are used.
    /// Hosts without a memory budget may return no reservation.
    ///
    /// # Errors
    ///
    /// Returns an unsupported-operation, access, resource, or storage error.
    fn read_virtual_file_write_handle_reserved(
        &mut self,
        _handle: VirtualWriteHandle,
        _length: usize,
    ) -> Result<Option<crate::ReservedFileHandleRead>, HostError> {
        Err(HostError::UnsupportedOperation)
    }

    /// Set a write handle's absolute byte position.
    fn seek_virtual_file_write_handle(
        &mut self,
        _handle: VirtualWriteHandle,
        _offset: usize,
    ) -> bool {
        false
    }

    /// Return whether a write handle belongs to this host and is open.
    fn is_virtual_write_handle_open(&self, _handle: VirtualWriteHandle) -> bool {
        false
    }

    /// Write through a stable handle.
    ///
    /// # Errors
    ///
    /// Returns host resource or storage errors.
    fn write_virtual_file_handle(
        &mut self,
        _handle: VirtualWriteHandle,
        _bytes: &[u8],
        _engine: Engine,
        _depth: usize,
    ) -> Result<bool, HostError> {
        Ok(false)
    }

    /// Resize a file through a stable write handle without changing its position.
    ///
    /// # Errors
    ///
    /// Returns host resource, storage, or evidence errors.
    fn set_virtual_file_write_handle_len(
        &mut self,
        _handle: VirtualWriteHandle,
        _length: usize,
        _engine: Engine,
        _depth: usize,
    ) -> Result<bool, HostError> {
        Ok(false)
    }

    /// Release a write handle no longer needed by its final lease.
    fn close_virtual_file_write_handle(&mut self, _handle: VirtualWriteHandle) -> bool {
        false
    }

    fn inspect_script_signature(
        &mut self,
        name: &str,
        bytes: &[u8],
        engine: Engine,
        depth: usize,
    ) -> Option<ScriptSignatureInspection>;
    fn delete_file(&mut self, path: &str, engine: Engine, depth: usize) -> bool;

    /// Delete a file, distinguishing access errors from missing files.
    ///
    /// # Errors
    ///
    /// Returns an access error when a parent directory denies removal, a
    /// not-directory error for a file-valued parent, or a resource error when
    /// a host cannot stage file evidence.
    fn try_delete_file(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        Ok(self.delete_file(path, engine, depth))
    }

    /// Delete a file while overriding its read-only attribute when supported.
    fn delete_file_force(&mut self, path: &str, engine: Engine, depth: usize) -> bool {
        self.delete_file(path, engine, depth)
    }

    /// Moves a virtual file, returning false if the source cannot be moved.
    ///
    /// # Errors
    ///
    /// Returns host resource-limit errors. The default refuses distinct paths;
    /// hosts must override this method to support moves safely.
    fn move_file(
        &mut self,
        source: &str,
        destination: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        Ok(source == destination && self.read_file(source, engine, depth).is_some())
    }

    /// Moves a directory entry without copying its contents. Implementations
    /// may return an unsupported-operation error for unmodeled move shapes.
    ///
    /// # Errors
    ///
    /// Returns an unsupported-operation, access, or resource-limit error.
    fn move_directory(
        &mut self,
        _source: &str,
        _destination: &str,
        _engine: Engine,
        _depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        Err(HostError::UnsupportedOperation)
    }

    /// Compare directory entries without following their final symbolic links.
    ///
    /// Returns `None` when identity cannot be determined safely.
    fn same_directory_entry(&self, _first: &str, _second: &str) -> Option<bool> {
        None
    }

    /// Creates a hard link without copying file data.
    ///
    /// Returns false when the source or destination parent is unavailable.
    /// Hosts must preserve the identity and metadata of the linked file.
    ///
    /// # Errors
    ///
    /// Returns path-type, access, or host resource errors.
    fn create_hard_link(
        &mut self,
        _source: &str,
        _destination: &str,
        _engine: Engine,
        _depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        Ok(false)
    }

    /// Create a symbolic link whose target is retained as written.
    ///
    /// Relative targets are resolved from the link's parent when followed.
    /// Returns false when the host does not support symbolic links or the
    /// destination parent is unavailable.
    ///
    /// # Errors
    ///
    /// Returns path, access, or host resource errors.
    fn create_symbolic_link(
        &mut self,
        _target: &str,
        _link_path: &str,
        _engine: Engine,
        _depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        Ok(false)
    }

    /// Create a Windows directory symbolic link, which may have a dangling target.
    ///
    /// # Errors
    ///
    /// Returns path, access, or host resource errors.
    fn create_directory_symbolic_link(
        &mut self,
        _target: &str,
        _link_path: &str,
        _engine: Engine,
        _depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        Ok(false)
    }

    /// Create a Windows file symbolic link, which may have a dangling target.
    ///
    /// # Errors
    ///
    /// Returns path, access, or host resource errors.
    fn create_file_symbolic_link(
        &mut self,
        _target: &str,
        _link_path: &str,
        _engine: Engine,
        _depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        Ok(false)
    }

    /// Create a Windows directory junction.
    ///
    /// Junction targets are resolved as absolute or relative directory paths.
    /// The target directory must exist at creation time. Relative targets are
    /// anchored to the resolved parent of the junction when it is created.
    ///
    /// # Errors
    ///
    /// Returns path, access, or host resource errors.
    fn create_junction(
        &mut self,
        _target: &str,
        _link_path: &str,
        _engine: Engine,
        _depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        Ok(false)
    }

    /// Returns whether the path's final directory entry is a symbolic link.
    fn is_symbolic_link(&self, _path: &str) -> bool {
        false
    }

    /// Returns whether the final entry is a Windows directory symbolic link.
    fn is_directory_symbolic_link(&self, _path: &str) -> bool {
        false
    }

    /// Returns whether the path is a Windows directory junction.
    fn is_junction(&self, _path: &str) -> bool {
        false
    }

    /// Returns the uninterpreted target of a symbolic-link entry, if present.
    fn symbolic_link_target(&self, _path: &str) -> Option<&str> {
        None
    }

    /// Follow every symbolic link in the path, including its final entry. The
    /// result may name a missing entry when a link dangles.
    ///
    /// # Errors
    ///
    /// Returns traversal errors such as denied search or too many links.
    fn resolve_symbolic_links(&self, path: &str) -> Result<String, HostError> {
        Ok(path.to_owned())
    }

    /// List symbolic-link paths beginning with `prefix` without following them.
    fn list_symbolic_links(
        &mut self,
        _prefix: &str,
        _engine: Engine,
        _depth: usize,
    ) -> Vec<String> {
        Vec::new()
    }

    /// Remove a source after its complete contents have been copied to a
    /// destination as part of a move. Hosts must override this to identify
    /// distinct files safely; the default refuses moves between different paths.
    fn finish_file_move(
        &mut self,
        source: &str,
        destination: &str,
        engine: Engine,
        depth: usize,
    ) -> bool {
        let Some(source_bytes) = self.read_file(source, engine, depth) else {
            return false;
        };
        if self.read_file(destination, engine, depth).as_deref() != Some(source_bytes.as_slice()) {
            return false;
        }
        source == destination
    }

    fn list_files(&mut self, prefix: &str, engine: Engine, depth: usize) -> Vec<String>;
    /// Returns the logical size of a live file when metadata is available.
    fn virtual_file_size(&self, _path: &str) -> Option<usize> {
        None
    }

    /// Checks whether a file exists, using metadata before a fallible read.
    ///
    /// Hosts that do not expose file sizes fall back to reading the file.
    ///
    /// # Errors
    ///
    /// Returns access, resource, or content-storage errors from the fallback read.
    fn try_file_exists(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        if self.virtual_file_size(path).is_some() {
            return Ok(true);
        }
        Ok(self.try_read_file(path, engine, depth)?.is_some())
    }

    /// Returns file attributes if the host supports them.
    fn file_attributes(&self, _path: &str) -> Option<VirtualFileAttributes> {
        None
    }

    /// Returns POSIX file mode bits if the host supports them.
    fn file_mode(&self, _path: &str) -> Option<u16> {
        None
    }

    /// Returns timestamps for a live virtual file, when supported.
    fn file_timestamps(&self, _path: &str) -> Option<VirtualTimestamps> {
        None
    }

    /// Sets timestamps on a live virtual file.
    ///
    /// # Errors
    ///
    /// Returns an access or host limit error.
    fn set_file_timestamps(
        &mut self,
        _path: &str,
        _timestamps: VirtualTimestamps,
        _engine: Engine,
        _depth: usize,
    ) -> Result<bool, HostError> {
        Ok(false)
    }

    /// Sets POSIX file mode bits when supported by the host.
    ///
    /// # Errors
    ///
    /// Returns a host resource-limit or invalid-mode error.
    fn set_file_mode(
        &mut self,
        _path: &str,
        _mode: u16,
        _engine: Engine,
        _depth: usize,
    ) -> Result<bool, HostError> {
        Ok(false)
    }

    /// Sets file attributes when supported by the host.
    ///
    /// # Errors
    ///
    /// Returns a host resource-limit error when the operation cannot proceed.
    fn set_file_attributes(
        &mut self,
        _path: &str,
        _attributes: VirtualFileAttributes,
        _engine: Engine,
        _depth: usize,
    ) -> Result<bool, HostError> {
        Ok(false)
    }

    /// Returns virtual volume information when the host exposes it.
    fn virtual_volume(&self) -> Option<VirtualVolume> {
        None
    }

    /// Create a directory in the virtual filesystem.
    ///
    /// # Errors
    ///
    /// Returns a host resource-limit error when the environment cannot accept the entry.
    fn create_directory(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<(), HostError>;
    fn directory_exists(&self, path: &str) -> bool;

    /// Returns timestamps for a virtual directory, when supported.
    fn directory_timestamps(&self, _path: &str) -> Option<VirtualTimestamps> {
        None
    }

    /// Sets timestamps on a virtual directory.
    ///
    /// # Errors
    ///
    /// Returns an access or host limit error.
    fn set_directory_timestamps(
        &mut self,
        _path: &str,
        _timestamps: VirtualTimestamps,
        _engine: Engine,
        _depth: usize,
    ) -> Result<bool, HostError> {
        Ok(false)
    }

    /// Return whether the path's parent directories are searchable.
    fn can_search_path(&self, _path: &str) -> bool {
        true
    }

    /// Check whether the path's parent directories can be traversed.
    ///
    /// # Errors
    ///
    /// Returns an access error, a not-found error, or an error for a
    /// non-directory path component.
    fn check_path_search(&self, path: &str) -> Result<(), HostError> {
        if self.can_search_path(path) {
            Ok(())
        } else {
            Err(HostError::AccessDenied)
        }
    }

    /// Check directory access without exposing virtual-host internals.
    ///
    /// # Errors
    ///
    /// Returns an access error when a parent or requested directory permission denies access,
    /// or a not-directory error for a file-valued parent.
    fn check_directory_access(
        &self,
        path: &str,
        _read: bool,
        _search: bool,
    ) -> Result<bool, HostError> {
        Ok(self.directory_exists(path))
    }

    /// Check read access and record a directory read when supported.
    ///
    /// # Errors
    ///
    /// Returns an access error when the requested directory cannot be read,
    /// or a not-directory error for a file-valued parent.
    fn access_directory_for_read(&mut self, path: &str, search: bool) -> Result<bool, HostError> {
        self.check_directory_access(path, true, search)
    }

    /// Returns directory attributes if the host supports them.
    fn directory_attributes(&self, _path: &str) -> Option<VirtualDirectoryAttributes> {
        None
    }

    /// Returns POSIX directory mode bits if the host supports them.
    fn directory_mode(&self, _path: &str) -> Option<u16> {
        None
    }

    /// Sets POSIX directory mode bits when supported by the host.
    ///
    /// # Errors
    ///
    /// Returns a host resource-limit or invalid-mode error.
    fn set_directory_mode(
        &mut self,
        _path: &str,
        _mode: u16,
        _engine: Engine,
        _depth: usize,
    ) -> Result<bool, HostError> {
        Ok(false)
    }

    /// Sets directory attributes when supported by the host.
    ///
    /// # Errors
    ///
    /// Returns a host resource-limit error when the operation cannot proceed.
    fn set_directory_attributes(
        &mut self,
        _path: &str,
        _attributes: VirtualDirectoryAttributes,
        _engine: Engine,
        _depth: usize,
    ) -> Result<bool, HostError> {
        Ok(false)
    }

    fn list_directories(&mut self, prefix: &str, engine: Engine, depth: usize) -> Vec<String>;
    fn delete_directory(&mut self, path: &str, recurse: bool, engine: Engine, depth: usize)
        -> bool;

    /// Delete a directory, distinguishing access errors from unsuccessful removal.
    ///
    /// # Errors
    ///
    /// Returns an access error when a directory denies removal or a
    /// not-directory error for a file-valued parent.
    fn try_delete_directory(
        &mut self,
        path: &str,
        recurse: bool,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        Ok(self.delete_directory(path, recurse, engine, depth))
    }

    /// Register an executable file in the virtual filesystem.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::FileLimit`] when the virtual file count is reached,
    /// or [`HostError::DiskFull`] when the complete file exceeds a byte limit.
    fn register_executable(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<(), HostError>;
    fn is_executable(&self, path: &str) -> bool;

    /// Return whether the modeled user can execute a file or search a directory.
    fn can_execute_path(&self, path: &str) -> bool {
        self.is_executable(path)
    }

    fn set_environment(&mut self, name: &str, value: &str);
    fn environment(&self, name: &str) -> Option<&str>;
    fn environment_entries(&self) -> Vec<(String, String)>;
    fn remove_environment(&mut self, name: &str) -> bool;

    /// Return the current process's POSIX creation mask, if modeled.
    fn creation_umask(&self) -> Option<u16> {
        None
    }

    /// Set the current process's POSIX creation mask, returning false if unsupported or invalid.
    fn set_creation_umask(&mut self, _mask: u16) -> bool {
        false
    }

    /// Capture the current virtual environment.
    fn snapshot_environment(&self) -> EnvironmentSnapshot {
        EnvironmentSnapshot::from_entries(self.environment_entries())
    }

    /// Exchange the current environment with a captured environment.
    fn swap_environment(&mut self, snapshot: &mut EnvironmentSnapshot) {
        let current = self.snapshot_environment();
        self.replace_environment(&snapshot.entries());
        *snapshot = current;
    }

    /// Replace the current environment with a previously captured set of entries.
    fn replace_environment(&mut self, entries: &[(String, String)]) {
        let wanted: std::collections::BTreeMap<_, _> = entries.iter().cloned().collect();
        for (name, value) in self.environment_entries() {
            match wanted.get(&name) {
                Some(target) if target == &value => {}
                Some(target) => self.set_environment(&name, target),
                None => {
                    self.remove_environment(&name);
                }
            }
        }
        for (name, value) in wanted {
            if self.environment(&name).is_none() {
                self.set_environment(&name, &value);
            }
        }
    }
    fn write_registry(&mut self, path: &str, value: &str, engine: Engine, depth: usize);
    fn read_registry(&mut self, path: &str, engine: Engine, depth: usize) -> Option<String>;
    fn list_registry(
        &mut self,
        prefix: &str,
        engine: Engine,
        depth: usize,
    ) -> Vec<(String, String)>;
    fn delete_registry(&mut self, path: &str, recurse: bool, engine: Engine, depth: usize)
        -> usize;
    fn network_intent(&mut self, intent: NetworkIntent);
    fn network_request(&mut self, intent: NetworkIntent) -> Option<NetworkResponse> {
        self.network_intent(intent);
        None
    }
    fn network_request_detailed(&mut self, request: NetworkRequest) -> Option<NetworkResponse> {
        self.network_request(request.into())
    }
    fn latest_network_activity_id(&self) -> Option<usize> {
        None
    }
    fn add_causal_edge(&mut self, edge: CausalEdge);

    /// Queue a process intent for recursive runbox dispatch.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::ChildProcessLimit`] when the configured child
    /// process budget has been exhausted.
    fn process_intent(&mut self, intent: ProcessIntent) -> Result<(), HostError>;

    /// Queue a process and return its identifier when the host tracks it.
    ///
    /// Hosts without process identifiers still queue the intent and return
    /// `None`. Runbox-managed queued children share their launch execution's
    /// step budget when they are later dispatched by Runbox.
    ///
    /// # Errors
    ///
    /// Returns host resource-limit errors when registration fails.
    fn spawn_process(&mut self, intent: ProcessIntent) -> Result<Option<ProcessId>, HostError> {
        self.process_intent(intent)?;
        Ok(None)
    }

    /// Spawn a resumable child task in the current execution context.
    ///
    /// Returns `None` without scheduling the task if the host or current
    /// context does not support cooperative children. The default cancels
    /// rejected tasks so they can release virtual resources.
    ///
    /// # Errors
    ///
    /// Returns host resource-limit or scheduler-state errors on failure.
    fn spawn_task(
        &mut self,
        _intent: ProcessIntent,
        mut task: Box<dyn CooperativeTask>,
    ) -> Result<Option<ProcessId>, HostError> {
        task.cancel(self.as_dyn_host());
        Ok(None)
    }

    /// Requests synchronous modeled process execution when the host supports
    /// it, otherwise queues the process intent and returns `None`.
    ///
    /// # Errors
    ///
    /// Returns host resource-limit errors when a request or its synchronous
    /// execution exhausts an analysis budget.
    fn process_request(
        &mut self,
        intent: ProcessIntent,
    ) -> Result<Option<ProcessResult>, HostError> {
        self.process_intent(intent)?;
        Ok(None)
    }

    /// Return the state of a registered process, when available.
    fn process_state(&self, _id: ProcessId) -> Option<ProcessState> {
        None
    }

    /// Register a pipeline stage that the interpreter executes cooperatively.
    ///
    /// Hosts that model process records return an identifier without queuing
    /// the stage for separate dispatch. Other hosts may leave it unmodeled.
    ///
    /// # Errors
    ///
    /// Returns the host's process or resource limit errors.
    fn register_pipeline_stage(
        &mut self,
        _intent: &ProcessIntent,
    ) -> Result<Option<ProcessId>, HostError> {
        Ok(None)
    }

    /// Enter a registered pipeline stage as the innermost active process.
    fn begin_pipeline_stage(&mut self, _id: ProcessId) -> bool {
        false
    }

    /// Suspend an active pipeline stage between cooperative slices.
    fn suspend_pipeline_stage(&mut self, _id: ProcessId) -> bool {
        false
    }

    /// Resume a suspended pipeline stage.
    fn resume_pipeline_stage(&mut self, _id: ProcessId) -> bool {
        false
    }

    /// Finish an active pipeline stage; `None` marks it interrupted.
    fn finish_pipeline_stage(&mut self, _id: ProcessId, _exit_code: Option<i32>) -> bool {
        false
    }

    /// Return the session-local termination order of a completed process.
    fn process_completion_order(&self, _id: ProcessId) -> Option<usize> {
        None
    }

    fn unsupported(&mut self, engine: Engine, depth: usize, operation: &str);
    fn warning(&mut self, warning: String);
}

/// Runs an operation within an execution scope, closing it on success or error.
///
/// # Errors
///
/// Returns any error from `operation`.
pub fn with_execution<T, E>(
    host: &mut dyn Host,
    operation: impl FnOnce(&mut dyn Host) -> Result<T, E>,
) -> Result<T, E> {
    host.begin_execution();
    let result = operation(host);
    host.end_execution();
    result
}
