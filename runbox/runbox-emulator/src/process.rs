use emulator_core::{
    AnalysisLimits, ArtifactKind, CausalEdge, CausalEntity, CausalRelation, Engine, Host,
    HostError, HostPlatform, NetworkIntent, NetworkRequest, NetworkResponse, Observable,
    ProcessIntent, ProcessResult, ScriptSignatureInspection, TraceEvent, VirtualReadHandle,
    VirtualReadLease, VirtualTime, VirtualWriteHandle, VirtualWriteLease,
};

use crate::command_line::quote_argument;
use crate::{BashError, CmdError, PowerShellError, Runbox, RunboxError, ScriptError};

impl Runbox {
    pub(crate) fn stage_process_script(
        &mut self,
        input: &[u8],
        engine: Engine,
        depth: usize,
        message: &str,
    ) -> Result<(String, Option<emulator_core::memory::MemoryReservation>), RunboxError> {
        let length = input.utf8_chunks().try_fold(0usize, |total, chunk| {
            total
                .checked_add(chunk.valid().len())?
                .checked_add(if chunk.invalid().is_empty() { 0 } else { 3 })
        });
        let (mut script, reservation) =
            self.allocate_process_script(length, engine, depth, message)?;
        for chunk in input.utf8_chunks() {
            script.push_str(chunk.valid());
            if !chunk.invalid().is_empty() {
                script.push('\u{fffd}');
            }
        }
        Ok((script, reservation))
    }

    pub(crate) fn stage_process_command<'a>(
        &mut self,
        arguments: impl Iterator<Item = &'a str> + Clone,
        engine: Engine,
        depth: usize,
        message: &str,
    ) -> Result<(String, Option<emulator_core::memory::MemoryReservation>), RunboxError> {
        let length = arguments
            .clone()
            .enumerate()
            .try_fold(0usize, |total, (index, argument)| {
                total
                    .checked_add(usize::from(index != 0))?
                    .checked_add(argument.len())
            });
        let (mut script, reservation) =
            self.allocate_process_script(length, engine, depth, message)?;
        for (index, argument) in arguments.enumerate() {
            if index != 0 {
                script.push(' ');
            }
            script.push_str(argument);
        }
        Ok((script, reservation))
    }

    pub(crate) fn stage_process_utf16le(
        &mut self,
        input: &[u8],
        engine: Engine,
        depth: usize,
        message: &str,
    ) -> Result<(String, Option<emulator_core::memory::MemoryReservation>), RunboxError> {
        let characters = || {
            std::char::decode_utf16(
                input
                    .chunks_exact(2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]])),
            )
            .map(|result| result.unwrap_or(std::char::REPLACEMENT_CHARACTER))
        };
        let length = characters().try_fold(0usize, |total, character| {
            total.checked_add(character.len_utf8())
        });
        let (mut script, reservation) =
            self.allocate_process_script(length, engine, depth, message)?;
        script.extend(characters());
        Ok((script, reservation))
    }

    fn allocate_process_script(
        &mut self,
        length: Option<usize>,
        engine: Engine,
        depth: usize,
        message: &str,
    ) -> Result<(String, Option<emulator_core::memory::MemoryReservation>), RunboxError> {
        let Some(length) = length else {
            self.host.record_resource_limit(engine, depth, message);
            return Err(HostError::MemoryLimit.into());
        };
        let reservation = self
            .host
            .memory_budget()
            .map(|budget| budget.reserve(length))
            .transpose();
        let Ok(reservation) = reservation else {
            self.host.record_resource_limit(engine, depth, message);
            return Err(HostError::MemoryLimit.into());
        };
        let mut script = String::new();
        if script.try_reserve_exact(length).is_err() {
            self.host.record_resource_limit(engine, depth, message);
            return Err(HostError::MemoryLimit.into());
        }
        Ok((script, reservation))
    }

    pub(crate) fn stage_process_stdin(
        &mut self,
        stdin: &[u8],
        engine: Engine,
        depth: usize,
        message: &str,
    ) -> Result<(Vec<u8>, Option<emulator_core::memory::MemoryReservation>), RunboxError> {
        self.stage_process_stdin_with_reservation(stdin, engine, depth, message, None)
    }

    pub(crate) fn stage_process_stdin_with_reservation(
        &mut self,
        stdin: &[u8],
        engine: Engine,
        depth: usize,
        message: &str,
        reservation: Option<emulator_core::memory::MemoryReservation>,
    ) -> Result<(Vec<u8>, Option<emulator_core::memory::MemoryReservation>), RunboxError> {
        let reservation = if let Some(mut reservation) = reservation {
            reservation.grow(stdin.len()).map(|()| Some(reservation))
        } else {
            self.host
                .memory_budget()
                .map(|budget| budget.reserve(stdin.len()))
                .transpose()
        };
        let Ok(reservation) = reservation else {
            self.host.record_resource_limit(engine, depth, message);
            return Err(HostError::MemoryLimit.into());
        };
        let mut staged = Vec::new();
        if staged.try_reserve_exact(stdin.len()).is_err() {
            self.host.record_resource_limit(engine, depth, message);
            return Err(HostError::MemoryLimit.into());
        }
        staged.extend_from_slice(stdin);
        Ok((staged, reservation))
    }

    pub(crate) fn queue_process(
        &mut self,
        program: &str,
        args: Vec<String>,
        origin: &str,
        depth: usize,
    ) -> Result<(), RunboxError> {
        let command_line = std::iter::once(program.to_owned())
            .chain(args.iter().map(|argument| quote_argument(argument)))
            .collect::<Vec<_>>()
            .join(" ");
        self.process_intent(ProcessIntent {
            program: program.into(),
            args,
            command_line,
            origin: origin.into(),
            depth: depth + 1,
            stdin: Vec::new(),
            current_directory: String::new(),
            causes: Vec::new(),
        })?;
        Ok(())
    }
}

impl Host for Runbox {
    fn creation_umask(&self) -> Option<u16> {
        self.host.creation_umask()
    }

    fn set_creation_umask(&mut self, mask: u16) -> bool {
        self.host.set_creation_umask(mask)
    }

    fn create_empty_file_exclusive(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<Option<bool>, HostError> {
        self.host.create_empty_file_exclusive(path, engine, depth)
    }

    fn memory_budget(&self) -> Option<&emulator_core::memory::MemoryBudget> {
        self.host.memory_budget()
    }

    fn platform(&self) -> HostPlatform {
        self.host.platform()
    }

    fn virtual_time(&self) -> VirtualTime {
        self.host.virtual_time()
    }

    fn host_random_u64(&self) -> Result<Option<u64>, HostError> {
        self.host.host_random_u64()
    }

    fn open_virtual_file_count(&self) -> Option<usize> {
        Host::open_virtual_file_count(&self.host)
    }

    fn is_virtual_write_handle_open(&self, handle: VirtualWriteHandle) -> bool {
        Host::is_virtual_write_handle_open(&self.host, handle)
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
        Host::lease_virtual_file_write(
            &mut self.host,
            path,
            append,
            truncate,
            create,
            engine,
            depth,
        )
    }

    fn lease_virtual_file_read_write(
        &mut self,
        path: &str,
        truncate: bool,
        create: bool,
        engine: Engine,
        depth: usize,
    ) -> Result<Option<VirtualWriteLease>, HostError> {
        Host::lease_virtual_file_read_write(&mut self.host, path, truncate, create, engine, depth)
    }

    fn virtual_write_handle_size(&self, handle: VirtualWriteHandle) -> Option<usize> {
        Host::virtual_write_handle_size(&self.host, handle)
    }

    fn read_virtual_file_write_handle(
        &mut self,
        handle: VirtualWriteHandle,
        length: usize,
    ) -> Result<Option<Vec<u8>>, HostError> {
        Host::read_virtual_file_write_handle(&mut self.host, handle, length)
    }

    fn read_virtual_file_write_handle_reserved(
        &mut self,
        handle: VirtualWriteHandle,
        length: usize,
    ) -> Result<Option<emulator_core::ReservedFileHandleRead>, HostError> {
        Host::read_virtual_file_write_handle_reserved(&mut self.host, handle, length)
    }

    fn seek_virtual_file_write_handle(
        &mut self,
        handle: VirtualWriteHandle,
        offset: usize,
    ) -> bool {
        self.host.seek_virtual_file_write_handle(handle, offset)
    }

    fn write_virtual_file_handle(
        &mut self,
        handle: VirtualWriteHandle,
        bytes: &[u8],
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        Host::write_virtual_file_handle(&mut self.host, handle, bytes, engine, depth)
    }

    fn set_virtual_file_write_handle_len(
        &mut self,
        handle: VirtualWriteHandle,
        length: usize,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        Host::set_virtual_file_write_handle_len(&mut self.host, handle, length, engine, depth)
    }

    fn close_virtual_file_write_handle(&mut self, handle: VirtualWriteHandle) -> bool {
        self.host.close_virtual_file_write_handle(handle)
    }

    fn lease_virtual_file_read(
        &mut self,
        path: &str,
        create: bool,
        engine: Engine,
        depth: usize,
    ) -> Result<Option<VirtualReadLease>, HostError> {
        Host::lease_virtual_file_read(&mut self.host, path, create, engine, depth)
    }

    fn virtual_read_handle_size(&self, handle: VirtualReadHandle) -> Option<usize> {
        Host::virtual_read_handle_size(&self.host, handle)
    }

    fn read_virtual_file_handle(
        &mut self,
        handle: VirtualReadHandle,
        length: usize,
    ) -> Result<Option<Vec<u8>>, HostError> {
        Host::read_virtual_file_handle(&mut self.host, handle, length)
    }

    fn read_virtual_file_handle_reserved(
        &mut self,
        handle: emulator_core::VirtualReadHandle,
        length: usize,
    ) -> Result<Option<emulator_core::ReservedFileHandleRead>, HostError> {
        Host::read_virtual_file_handle_reserved(&mut self.host, handle, length)
    }

    fn seek_virtual_file_handle(&mut self, handle: VirtualReadHandle, offset: usize) -> bool {
        self.host.seek_virtual_file_handle(handle, offset)
    }

    fn close_virtual_file_handle(&mut self, handle: VirtualReadHandle) -> bool {
        self.host.close_virtual_file_handle(handle)
    }

    fn limits(&self) -> &AnalysisLimits {
        self.host.limits()
    }

    fn begin_execution(&mut self) {
        self.host.begin_execution();
    }

    fn end_execution(&mut self) {
        self.host.end_execution();
    }

    fn check_analysis_limit(&self) -> Result<(), HostError> {
        self.host.check_analysis_limit()
    }

    fn consume_step(
        &mut self,
        engine: Engine,
        depth: usize,
        operation: &str,
    ) -> Result<(), HostError> {
        self.host.consume_step(engine, depth, operation)
    }

    fn emit(&mut self, event: TraceEvent) {
        self.host.emit(event);
    }

    fn record_resource_limit(&mut self, engine: Engine, depth: usize, message: &str) {
        self.host.record_resource_limit(engine, depth, message);
    }

    fn add_observable(&mut self, observable: Observable) {
        self.host.add_observable(observable);
    }

    fn add_causal_edge(&mut self, edge: CausalEdge) {
        self.host.add_causal_edge(edge);
    }

    fn add_artifact(
        &mut self,
        kind: ArtifactKind,
        name: &str,
        media_type: &str,
        bytes: &[u8],
        depth: usize,
    ) -> usize {
        self.host.add_artifact(kind, name, media_type, bytes, depth)
    }

    fn write_file(
        &mut self,
        path: &str,
        bytes: &[u8],
        append: bool,
        engine: Engine,
        depth: usize,
    ) -> Result<(), HostError> {
        self.host.write_file(path, bytes, append, engine, depth)
    }

    fn read_file(&mut self, path: &str, engine: Engine, depth: usize) -> Option<Vec<u8>> {
        self.host.read_file(path, engine, depth)
    }

    fn try_read_file(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<Option<Vec<u8>>, HostError> {
        self.host.try_read_file(path, engine, depth)
    }

    fn try_read_file_reserved(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<Option<emulator_core::ReservedFileRead>, HostError> {
        self.host.try_read_file_reserved(path, engine, depth)
    }

    fn list_alternate_streams(&mut self, path: &str) -> Result<Option<Vec<String>>, HostError> {
        self.host.list_alternate_streams(path)
    }

    fn list_alternate_streams_reserved(
        &mut self,
        path: &str,
        depth: usize,
    ) -> Result<Option<emulator_core::ReservedAlternateStreamNames>, HostError> {
        Host::list_alternate_streams_reserved(&mut self.host, path, depth)
    }

    fn alternate_stream_size(&self, path: &str, name: &str) -> Result<Option<usize>, HostError> {
        self.host.alternate_stream_size(path, name)
    }

    fn read_alternate_stream(
        &mut self,
        path: &str,
        name: &str,
    ) -> Result<Option<Vec<u8>>, HostError> {
        self.host.read_alternate_stream(path, name)
    }

    fn read_alternate_stream_reserved(
        &mut self,
        path: &str,
        name: &str,
        depth: usize,
    ) -> Result<Option<emulator_core::ReservedAlternateStreamRead>, HostError> {
        Host::read_alternate_stream_reserved(&mut self.host, path, name, depth)
    }

    fn set_alternate_stream(
        &mut self,
        path: &str,
        name: &str,
        value: &[u8],
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.host
            .set_alternate_stream(path, name, value, engine, depth)
    }

    fn remove_alternate_stream(
        &mut self,
        path: &str,
        name: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.host.remove_alternate_stream(path, name, engine, depth)
    }

    fn inspect_script_signature(
        &mut self,
        name: &str,
        bytes: &[u8],
        engine: Engine,
        depth: usize,
    ) -> Option<ScriptSignatureInspection> {
        self.host
            .inspect_script_signature_for_bytes(name, bytes, engine, depth)
    }

    fn delete_file(&mut self, path: &str, engine: Engine, depth: usize) -> bool {
        self.host.delete_file(path, engine, depth)
    }

    fn try_delete_file(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.host.try_delete_file(path, engine, depth)
    }

    fn delete_file_force(&mut self, path: &str, engine: Engine, depth: usize) -> bool {
        self.host.delete_file_force(path, engine, depth)
    }

    fn move_file(
        &mut self,
        source: &str,
        destination: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.host.move_file(source, destination, engine, depth)
    }

    fn move_directory(
        &mut self,
        source: &str,
        destination: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.host.move_directory(source, destination, engine, depth)
    }

    fn same_directory_entry(&self, first: &str, second: &str) -> Option<bool> {
        Host::same_directory_entry(&self.host, first, second)
    }

    fn create_hard_link(
        &mut self,
        source: &str,
        destination: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        Host::create_hard_link(&mut self.host, source, destination, engine, depth)
    }

    fn create_symbolic_link(
        &mut self,
        target: &str,
        link_path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        Host::create_symbolic_link(&mut self.host, target, link_path, engine, depth)
    }

    fn create_junction(
        &mut self,
        target: &str,
        link_path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        Host::create_junction(&mut self.host, target, link_path, engine, depth)
    }

    fn create_directory_symbolic_link(
        &mut self,
        target: &str,
        link_path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        Host::create_directory_symbolic_link(&mut self.host, target, link_path, engine, depth)
    }

    fn create_file_symbolic_link(
        &mut self,
        target: &str,
        link_path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        Host::create_file_symbolic_link(&mut self.host, target, link_path, engine, depth)
    }

    fn is_symbolic_link(&self, path: &str) -> bool {
        Host::is_symbolic_link(&self.host, path)
    }

    fn is_junction(&self, path: &str) -> bool {
        Host::is_junction(&self.host, path)
    }

    fn is_directory_symbolic_link(&self, path: &str) -> bool {
        Host::is_directory_symbolic_link(&self.host, path)
    }

    fn symbolic_link_target(&self, path: &str) -> Option<&str> {
        Host::symbolic_link_target(&self.host, path)
    }

    fn resolve_symbolic_links(&self, path: &str) -> Result<String, HostError> {
        Host::resolve_symbolic_links(&self.host, path)
    }

    fn list_symbolic_links(&mut self, prefix: &str, engine: Engine, depth: usize) -> Vec<String> {
        self.host.list_symbolic_links(prefix, engine, depth)
    }

    fn finish_file_move(
        &mut self,
        source: &str,
        destination: &str,
        engine: Engine,
        depth: usize,
    ) -> bool {
        self.host
            .finish_file_move(source, destination, engine, depth)
    }

    fn list_files(&mut self, prefix: &str, engine: Engine, depth: usize) -> Vec<String> {
        self.host.list_files(prefix, engine, depth)
    }

    fn virtual_volume(&self) -> Option<emulator_core::VirtualVolume> {
        Some(self.host.virtual_volume())
    }

    fn virtual_file_size(&self, path: &str) -> Option<usize> {
        self.host.virtual_file_size(path)
    }

    fn file_attributes(&self, path: &str) -> Option<emulator_core::VirtualFileAttributes> {
        self.host.file_attributes(path)
    }

    fn file_mode(&self, path: &str) -> Option<u16> {
        self.host.file_mode(path)
    }

    fn file_timestamps(&self, path: &str) -> Option<emulator_core::VirtualTimestamps> {
        self.host.file_timestamps(path)
    }

    fn set_file_timestamps(
        &mut self,
        path: &str,
        timestamps: emulator_core::VirtualTimestamps,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.host
            .set_file_timestamps(path, timestamps, engine, depth)
    }

    fn set_file_mode(
        &mut self,
        path: &str,
        mode: u16,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.host.set_file_mode(path, mode, engine, depth)
    }

    fn set_file_attributes(
        &mut self,
        path: &str,
        attributes: emulator_core::VirtualFileAttributes,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.host
            .set_file_attributes(path, attributes, engine, depth)
    }

    fn create_directory(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<(), HostError> {
        self.host.create_directory(path, engine, depth)
    }

    fn directory_exists(&self, path: &str) -> bool {
        self.host.directory_exists(path)
    }

    fn directory_timestamps(&self, path: &str) -> Option<emulator_core::VirtualTimestamps> {
        self.host.directory_timestamps(path)
    }

    fn set_directory_timestamps(
        &mut self,
        path: &str,
        timestamps: emulator_core::VirtualTimestamps,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.host
            .set_directory_timestamps(path, timestamps, engine, depth)
    }

    fn can_search_path(&self, path: &str) -> bool {
        self.host.can_search_path(path)
    }

    fn check_path_search(&self, path: &str) -> Result<(), HostError> {
        self.host.check_path_search(path)
    }

    fn check_directory_access(
        &self,
        path: &str,
        read: bool,
        search: bool,
    ) -> Result<bool, HostError> {
        self.host.check_directory_access(path, read, search)
    }

    fn access_directory_for_read(&mut self, path: &str, search: bool) -> Result<bool, HostError> {
        self.host.access_directory_for_read(path, search)
    }

    fn directory_mode(&self, path: &str) -> Option<u16> {
        self.host.directory_mode(path)
    }

    fn set_directory_mode(
        &mut self,
        path: &str,
        mode: u16,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.host.set_directory_mode(path, mode, engine, depth)
    }

    fn directory_attributes(
        &self,
        path: &str,
    ) -> Option<emulator_core::VirtualDirectoryAttributes> {
        self.host.directory_attributes(path)
    }

    fn set_directory_attributes(
        &mut self,
        path: &str,
        attributes: emulator_core::VirtualDirectoryAttributes,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.host
            .set_directory_attributes(path, attributes, engine, depth)
    }

    fn list_directories(&mut self, prefix: &str, engine: Engine, depth: usize) -> Vec<String> {
        self.host.list_directories(prefix, engine, depth)
    }

    fn delete_directory(
        &mut self,
        path: &str,
        recurse: bool,
        engine: Engine,
        depth: usize,
    ) -> bool {
        self.host.delete_directory(path, recurse, engine, depth)
    }

    fn try_delete_directory(
        &mut self,
        path: &str,
        recurse: bool,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.host.try_delete_directory(path, recurse, engine, depth)
    }

    fn register_executable(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<(), HostError> {
        self.host.register_executable(path, engine, depth)
    }

    fn is_executable(&self, path: &str) -> bool {
        self.host.is_executable(path)
    }

    fn can_execute_path(&self, path: &str) -> bool {
        self.host.can_execute_path(path)
    }

    fn set_environment(&mut self, name: &str, value: &str) {
        self.host.set_environment(name, value);
    }

    fn environment(&self, name: &str) -> Option<&str> {
        self.host.environment(name)
    }

    fn environment_entries(&self) -> Vec<(String, String)> {
        self.host.environment_entries()
    }

    fn snapshot_environment(&self) -> emulator_core::EnvironmentSnapshot {
        self.host.snapshot_environment()
    }

    fn swap_environment(&mut self, snapshot: &mut emulator_core::EnvironmentSnapshot) {
        self.host.swap_environment(snapshot);
    }

    fn remove_environment(&mut self, name: &str) -> bool {
        self.host.remove_environment(name)
    }

    fn write_registry(&mut self, path: &str, value: &str, engine: Engine, depth: usize) {
        self.host.write_registry(path, value, engine, depth);
    }

    fn read_registry(&mut self, path: &str, engine: Engine, depth: usize) -> Option<String> {
        self.host.read_registry(path, engine, depth)
    }

    fn list_registry(
        &mut self,
        prefix: &str,
        engine: Engine,
        depth: usize,
    ) -> Vec<(String, String)> {
        self.host.list_registry(prefix, engine, depth)
    }

    fn delete_registry(
        &mut self,
        path: &str,
        recurse: bool,
        engine: Engine,
        depth: usize,
    ) -> usize {
        self.host.delete_registry(path, recurse, engine, depth)
    }

    fn network_intent(&mut self, intent: NetworkIntent) {
        self.host.network_intent(intent);
    }

    fn network_request(&mut self, intent: NetworkIntent) -> Option<NetworkResponse> {
        self.host.network_request(intent)
    }

    fn network_request_detailed(&mut self, request: NetworkRequest) -> Option<NetworkResponse> {
        self.host.network_request_detailed(request)
    }

    fn latest_network_activity_id(&self) -> Option<usize> {
        self.host.latest_network_activity_id()
    }

    fn process_intent(&mut self, intent: ProcessIntent) -> Result<(), HostError> {
        self.spawn_process(intent).map(|_| ())
    }

    fn spawn_process(
        &mut self,
        intent: ProcessIntent,
    ) -> Result<Option<emulator_core::ProcessId>, HostError> {
        let scope = self.host.capture_execution_scope();
        let id = self.host.spawn_process(intent)?;
        if let (Some(id), Some(scope)) = (id, scope) {
            self.scheduler.remember_pending_scope(id, scope);
        }
        Ok(id)
    }

    fn spawn_task(
        &mut self,
        intent: ProcessIntent,
        task: Box<dyn emulator_core::CooperativeTask>,
    ) -> Result<Option<emulator_core::ProcessId>, HostError> {
        self.spawn_cooperative_task(intent, task)
    }

    fn process_state(&self, id: emulator_core::ProcessId) -> Option<emulator_core::ProcessState> {
        self.host.process_state(id)
    }

    fn register_pipeline_stage(
        &mut self,
        intent: &ProcessIntent,
    ) -> Result<Option<emulator_core::ProcessId>, HostError> {
        self.host.register_process_request(intent).map(Some)
    }

    fn begin_pipeline_stage(&mut self, id: emulator_core::ProcessId) -> bool {
        self.host.begin_process(id)
    }

    fn suspend_pipeline_stage(&mut self, id: emulator_core::ProcessId) -> bool {
        self.host.suspend_process(id)
    }

    fn resume_pipeline_stage(&mut self, id: emulator_core::ProcessId) -> bool {
        self.host.resume_process(id)
    }

    fn finish_pipeline_stage(
        &mut self,
        id: emulator_core::ProcessId,
        exit_code: Option<i32>,
    ) -> bool {
        self.host.finish_process(id, exit_code)
    }

    fn process_completion_order(&self, id: emulator_core::ProcessId) -> Option<usize> {
        self.host.process_completion_order(id)
    }

    fn process_request(
        &mut self,
        intent: ProcessIntent,
    ) -> Result<Option<ProcessResult>, HostError> {
        self.host.begin_execution();
        let result = self.process_request_inner(intent);
        self.host.end_execution();
        result
    }

    fn unsupported(&mut self, engine: Engine, depth: usize, operation: &str) {
        self.host.unsupported(engine, depth, operation);
    }

    fn warning(&mut self, warning: String) {
        self.host.warning(warning);
    }
}

impl Runbox {
    fn process_request_inner(
        &mut self,
        intent: ProcessIntent,
    ) -> Result<Option<ProcessResult>, HostError> {
        let process_id = self.host.register_process_request(&intent)?;
        let started = self.host.begin_process(process_id);
        debug_assert!(started);
        let start = self.host.checkpoint();
        let (network_start, artifact_start) = (start.network_activities, start.artifacts);
        self.process_frames.push(ProcessResult::default());
        let dispatched = self.dispatch_process(&intent);
        let mut result = self.process_frames.pop().unwrap_or_default();
        let fatal_error = match dispatched {
            Err(
                RunboxError::Host(error)
                | RunboxError::Cmd(CmdError::Host(error))
                | RunboxError::Bash(BashError::Host(error))
                | RunboxError::PowerShell(PowerShellError::Host(error))
                | RunboxError::WindowsScript(ScriptError::Host(error)),
            ) if matches!(
                error,
                HostError::StepLimit
                    | HostError::ExecutionStepLimit
                    | HostError::DepthLimit { .. }
                    | HostError::CmdNativeCallLimit { .. }
                    | HostError::InputLimit { .. }
                    | HostError::ChildProcessLimit
                    | HostError::ProcessRecordLimit
                    | HostError::PipeLimit
                    | HostError::SchedulerState
                    | HostError::EvidenceLimit
                    | HostError::OutputLimit
                    | HostError::MemoryLimit
            ) =>
            {
                Some(error)
            }
            Err(
                RunboxError::Cmd(CmdError::InputTooLarge)
                | RunboxError::Bash(BashError::InputTooLarge)
                | RunboxError::WindowsScript(ScriptError::InputTooLarge),
            ) => Some(HostError::InputLimit {
                limit: self.host.limits().max_input_bytes,
            }),
            Err(error) => {
                result.exit_code = 1;
                crate::append_process_stream(&mut result.stderr, &[error.to_string()], None);
                None
            }
            Ok(()) => None,
        };
        let end = self.host.checkpoint();
        let (network_end, artifact_end) = (end.network_activities, end.artifacts);
        let process = CausalEntity::Process {
            command_line: intent.command_line.clone(),
        };
        for id in network_start + 1..=network_end {
            self.host.add_causal_edge(CausalEdge {
                from: CausalEntity::NetworkActivity { id },
                to: process.clone(),
                relation: CausalRelation::Derived,
                depth: intent.depth,
            });
        }
        for id in artifact_start + 1..=artifact_end {
            self.host.add_causal_edge(CausalEdge {
                from: process.clone(),
                to: CausalEntity::Artifact { id },
                relation: CausalRelation::Derived,
                depth: intent.depth,
            });
        }
        result.causes.extend(intent.causes);
        result.causes.extend(
            (network_start + 1..=network_end)
                .map(|id| emulator_core::CausalEntity::NetworkActivity { id }),
        );
        result.causes.extend(
            (artifact_start + 1..=artifact_end)
                .map(|id| emulator_core::CausalEntity::Artifact { id }),
        );
        result.causes.sort();
        result.causes.dedup();
        let finished = self.host.finish_process(
            process_id,
            fatal_error
                .as_ref()
                .map_or(Some(result.exit_code), |_| None),
        );
        debug_assert!(finished);
        if let Some(error) = fatal_error {
            return Err(error);
        }
        Ok(Some(result))
    }
}
