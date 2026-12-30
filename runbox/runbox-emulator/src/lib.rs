mod archive_utilities;
mod artifacts;
mod bash;
mod cmd;
mod command_line;
mod extensions;
mod launcher_utilities;
mod linux;
mod lolbins;
mod macos;
mod powershell;
mod process;
mod scheduler;
mod scripts;
mod system_utilities;

use bash_emulator::BashError;
use cmd_emulator::CmdError;
use emulator_core::{
    AnalysisLimits, Engine, EventKind, Host, HostError, HostPlatform, HostSnapshot, NetworkPolicy,
    ProcessIntent, ProcessResult, TraceEvent, VirtualHost,
};
use powershell_emulator::PowerShellError;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use windows_script_emulator::ScriptError;

pub use emulator_core::CooperativeTask;
pub use emulator_core::RunboxProfile;
pub use extensions::CommandHandler;
pub use scheduler::ProcessSlice;

use std::collections::BTreeMap;
use std::sync::Arc;

use command_line::{
    basename, expand_environment_variables, has_script_extension, limited,
    split_windows_command_line,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "content", rename_all = "snake_case")]
pub enum RunboxInput {
    RawCommand(String),
    PowerShellScript(String),
    BashScript(String),
    LinuxShellScript(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunboxResult {
    pub snapshot: HostSnapshot,
}

#[derive(Debug, Error)]
pub enum RunboxError {
    #[error(transparent)]
    Host(#[from] HostError),
    #[error(transparent)]
    PowerShell(#[from] PowerShellError),
    #[error(transparent)]
    Cmd(#[from] CmdError),
    #[error(transparent)]
    Bash(#[from] BashError),
    #[error(transparent)]
    WindowsScript(#[from] ScriptError),
    #[error("the host execution context is already active")]
    SchedulerBusy,
    #[error("a scheduled process has an invalid lifecycle state")]
    SchedulerState,
}

#[derive(Debug)]
pub struct Runbox {
    host: VirtualHost,
    /// Results of in-progress synchronous child processes, innermost last.
    process_frames: Vec<ProcessResult>,
    scheduler: scheduler::Scheduler,
    command_handlers: BTreeMap<String, extensions::CommandHandlerHandle>,
}

impl Default for Runbox {
    fn default() -> Self {
        Self::new(AnalysisLimits::default())
    }
}

impl Runbox {
    #[must_use]
    pub fn from_profile(profile: RunboxProfile) -> Self {
        Self {
            host: VirtualHost::from_profile(profile),
            process_frames: Vec::new(),
            scheduler: scheduler::Scheduler::default(),
            command_handlers: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn new(limits: AnalysisLimits) -> Self {
        Self {
            host: VirtualHost::new(limits),
            process_frames: Vec::new(),
            scheduler: scheduler::Scheduler::default(),
            command_handlers: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn new_macos(limits: AnalysisLimits) -> Self {
        Self {
            host: VirtualHost::macos(limits),
            process_frames: Vec::new(),
            scheduler: scheduler::Scheduler::default(),
            command_handlers: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn new_linux(limits: AnalysisLimits) -> Self {
        Self {
            host: VirtualHost::linux(limits),
            process_frames: Vec::new(),
            scheduler: scheduler::Scheduler::default(),
            command_handlers: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn host(&self) -> &VirtualHost {
        &self.host
    }

    pub fn host_mut(&mut self) -> &mut VirtualHost {
        self.scheduler.mark_scopes_dirty();
        &mut self.host
    }

    /// Register a command or interpreter model, replacing any previous handler.
    ///
    /// Names use the dispatcher's ASCII-insensitive basename matching, on all
    /// platforms. A handler takes precedence over built-in models, but does not
    /// bypass the virtual native-binary execution check.
    pub fn register_command<H: CommandHandler + 'static>(&mut self, name: &str, handler: H) {
        self.command_handlers.insert(
            basename(name).to_ascii_lowercase(),
            extensions::CommandHandlerHandle(Arc::new(handler)),
        );
    }

    /// Remove a registered model and restore normal dispatch for its name.
    pub fn unregister_command(&mut self, name: &str) -> bool {
        self.command_handlers
            .remove(&basename(name).to_ascii_lowercase())
            .is_some()
    }

    /// Dispatch process intents queued by nested emulator activity.
    ///
    /// # Errors
    ///
    /// Returns an error when a queued child emulator reaches a host resource
    /// limit or cannot complete its modeled execution.
    pub fn drain_pending_processes(&mut self) -> Result<(), RunboxError> {
        self.scheduler.retain_queued_scopes(&self.host);
        if self.scheduler.is_active() {
            while self.run_next_process_slice()?.is_some() {}
            return Ok(());
        }
        self.host.begin_execution();
        let result = self.drain_process_intents();
        self.host.end_execution();
        result
    }

    /// Run one queued process to completion, returning false if the queue is empty.
    ///
    /// # Errors
    ///
    /// Returns an error when dispatch reaches a host resource limit.
    pub fn run_next_process(&mut self) -> Result<bool, RunboxError> {
        self.scheduler.retain_queued_scopes(&self.host);
        if self.scheduler.is_active() {
            while let Some(slice) = self.run_next_process_slice()? {
                if slice.result.is_some() {
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        self.host.begin_execution();
        let result = self.dispatch_next_process();
        self.host.end_execution();
        result
    }

    #[must_use]
    pub fn with_network_policy(mut self, policy: NetworkPolicy) -> Self {
        self.host.set_network_policy(policy);
        self
    }

    /// Emulate one command or `PowerShell` script and return a host snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error when a nested emulator fails or a configured host
    /// resource limit rejects an operation, or when suspended processes or
    /// queued children from a previous execution need to be dispatched first.
    pub fn emulate(&mut self, input: RunboxInput) -> Result<RunboxResult, RunboxError> {
        self.scheduler.retain_queued_scopes(&self.host);
        if self.scheduler.is_active() {
            return Err(RunboxError::SchedulerBusy);
        }
        self.host.begin_execution();
        let result = self.emulate_entry(input);
        self.host.end_execution();
        result
    }

    fn emulate_entry(&mut self, input: RunboxInput) -> Result<RunboxResult, RunboxError> {
        let input_len = match &input {
            RunboxInput::RawCommand(input)
            | RunboxInput::PowerShellScript(input)
            | RunboxInput::BashScript(input)
            | RunboxInput::LinuxShellScript(input) => input.len(),
        };
        self.host.check_input_size(input_len, Engine::Runbox, 0)?;
        let entry = match &input {
            RunboxInput::RawCommand(command) => {
                let expanded =
                    expand_environment_variables(command, &self.host.environment_entries());
                split_windows_command_line(&expanded)
                    .first()
                    .map(|program| (program.clone(), expanded))
            }
            RunboxInput::PowerShellScript(_) => {
                Some(("powershell".into(), "powershell <submitted script>".into()))
            }
            RunboxInput::BashScript(_) | RunboxInput::LinuxShellScript(_) => {
                Some(("bash".into(), "bash <submitted script>".into()))
            }
        };
        let Some((program, command_line)) = entry else {
            self.emulate_inner(input)?;
            return self.finish_submission();
        };
        let id = self.host.register_entry_process(&program, &command_line)?;
        let started = self.host.begin_process(id);
        debug_assert!(started);
        self.process_frames.push(ProcessResult::default());
        let result = self
            .emulate_inner(input)
            .and_then(|()| self.host.check_analysis_limit().map_err(RunboxError::from));
        let frame = self.process_frames.pop().unwrap_or_default();
        let exit_code = match &result {
            Ok(()) => Some(frame.exit_code),
            Err(
                RunboxError::Host(_)
                | RunboxError::Cmd(CmdError::Host(_))
                | RunboxError::Bash(BashError::Host(_))
                | RunboxError::PowerShell(PowerShellError::Host(_))
                | RunboxError::WindowsScript(ScriptError::Host(_)),
            ) => None,
            Err(_) => Some(1),
        };
        let finished = self.host.finish_process(id, exit_code);
        debug_assert!(finished);
        result?;
        self.finish_submission()
    }

    fn emulate_inner(&mut self, input: RunboxInput) -> Result<(), RunboxError> {
        match input {
            RunboxInput::RawCommand(command) => {
                self.host.emit(
                    TraceEvent::new(
                        0,
                        Engine::Runbox,
                        EventKind::Input,
                        "received raw command input",
                    )
                    .with_data("command", limited(&command, 2_048)),
                );
                self.dispatch_command_line(&command, 0, "analysis input")?;
            }
            RunboxInput::PowerShellScript(script) => {
                self.host.emit(
                    TraceEvent::new(
                        0,
                        Engine::Runbox,
                        EventKind::Input,
                        "received PowerShell script input",
                    )
                    .with_data("bytes", script.len().to_string()),
                );
                self.emulate_powershell(&script, "", 0)?;
            }
            RunboxInput::BashScript(script) => {
                self.host.emit(
                    TraceEvent::new(
                        0,
                        Engine::Runbox,
                        EventKind::Input,
                        "received Bash script input",
                    )
                    .with_data("bytes", script.len().to_string()),
                );
                self.emulate_bash(&script, 0)?;
            }
            RunboxInput::LinuxShellScript(script) => {
                self.host.emit(
                    TraceEvent::new(
                        0,
                        Engine::Runbox,
                        EventKind::Input,
                        "received Linux shell script input",
                    )
                    .with_data("bytes", script.len().to_string()),
                );
                self.emulate_bash(&script, 0)?;
            }
        }
        Ok(())
    }

    fn finish_submission(&mut self) -> Result<RunboxResult, RunboxError> {
        self.host.check_analysis_limit()?;
        self.drain_process_intents()?;
        self.host.check_analysis_limit()?;
        Ok(RunboxResult {
            snapshot: self.host.snapshot(),
        })
    }

    fn drain_process_intents(&mut self) -> Result<(), RunboxError> {
        while self.dispatch_next_process()? {}
        Ok(())
    }

    fn dispatch_next_process(&mut self) -> Result<bool, RunboxError> {
        if let Some((id, intent)) = self.host.pop_scheduled_process() {
            self.scheduler.forget_pending_scope(id);
            let started = self.host.begin_process(id);
            debug_assert!(started);
            self.process_frames.push(ProcessResult::default());
            let dispatched = self
                .dispatch_process(&intent)
                .map_err(|error| self.normalize_process_error(error));
            let result = self.process_frames.pop().unwrap_or_default();
            let exit_code = match &dispatched {
                Ok(()) => Some(result.exit_code),
                Err(
                    RunboxError::Host(_)
                    | RunboxError::Cmd(CmdError::Host(_))
                    | RunboxError::Bash(BashError::Host(_))
                    | RunboxError::PowerShell(PowerShellError::Host(_))
                    | RunboxError::WindowsScript(ScriptError::Host(_)),
                ) => None,
                Err(_) => Some(1),
            };
            let finished = self.host.finish_process(id, exit_code);
            debug_assert!(finished);
            if let Err(error) = dispatched {
                match error {
                    RunboxError::Host(error)
                    | RunboxError::Cmd(CmdError::Host(error))
                    | RunboxError::Bash(BashError::Host(error))
                    | RunboxError::PowerShell(PowerShellError::Host(error))
                    | RunboxError::WindowsScript(ScriptError::Host(error)) => {
                        return Err(error.into());
                    }
                    error => self.host.unsupported(
                        Engine::Runbox,
                        intent.depth,
                        &format!(
                            "child process emulation failed for {}: {error}",
                            intent.command_line
                        ),
                    ),
                }
            }
            return Ok(true);
        }
        Ok(false)
    }

    fn normalize_process_error(&self, error: RunboxError) -> RunboxError {
        match error {
            RunboxError::Cmd(CmdError::InputTooLarge)
            | RunboxError::Bash(BashError::InputTooLarge)
            | RunboxError::WindowsScript(ScriptError::InputTooLarge) => HostError::InputLimit {
                limit: self.host.limits().max_input_bytes,
            }
            .into(),
            other => other,
        }
    }

    fn dispatch_command_line(
        &mut self,
        command_line: &str,
        depth: usize,
        origin: &str,
    ) -> Result<(), RunboxError> {
        self.host
            .consume_step(Engine::Runbox, depth, "dispatching command line")?;
        let command_line =
            expand_environment_variables(command_line, &self.host.environment_entries());
        let arguments = split_windows_command_line(&command_line);
        let Some(program) = arguments.first() else {
            return Ok(());
        };
        let intent = ProcessIntent {
            program: program.clone(),
            args: arguments[1..].to_vec(),
            command_line,
            origin: origin.into(),
            depth,
            stdin: Vec::new(),
            current_directory: String::new(),
            causes: Vec::new(),
        };
        if depth == 0 {
            self.dispatch_process(&intent)
        } else {
            self.dispatch_child_process(&intent).map(|_| ())
        }
    }

    fn dispatch_child_process(
        &mut self,
        intent: &ProcessIntent,
    ) -> Result<Option<usize>, RunboxError> {
        let id = self.host.register_process_request(intent)?;
        let started = self.host.begin_process(id);
        debug_assert!(started);
        self.process_frames.push(ProcessResult::default());
        let dispatched = self.dispatch_process(intent);
        let result = self.process_frames.pop().unwrap_or_default();
        let exit_code = match &dispatched {
            Ok(()) => Some(result.exit_code),
            Err(
                RunboxError::Host(_)
                | RunboxError::Cmd(CmdError::Host(_))
                | RunboxError::Bash(BashError::Host(_))
                | RunboxError::PowerShell(PowerShellError::Host(_))
                | RunboxError::WindowsScript(ScriptError::Host(_)),
            ) => None,
            Err(_) => Some(1),
        };
        let finished = self.host.finish_process(id, exit_code);
        debug_assert!(finished);
        if let Some(frame) = self.process_frames.last_mut() {
            frame.stdout.extend_from_slice(&result.stdout);
            frame.stderr.extend_from_slice(&result.stderr);
            frame.exit_code = result.exit_code;
        }
        dispatched.map(|()| result.stdin_consumed)
    }

    fn dispatch_preamble(&mut self, intent: &ProcessIntent) -> Result<Option<String>, RunboxError> {
        self.host
            .consume_step(Engine::Runbox, intent.depth, "dispatching virtual process")?;
        let program = basename(&intent.program).to_ascii_lowercase();
        self.host.emit(
            TraceEvent::new(
                intent.depth,
                Engine::Runbox,
                EventKind::Command,
                format!("dispatching virtual executable {program}"),
            )
            .with_data("origin", &intent.origin)
            .with_data("command_line", limited(&intent.command_line, 2_048)),
        );
        if self.block_inaccessible_virtual_execution(intent)
            || self.block_virtual_binary_execution(intent)
        {
            return Ok(None);
        }
        if let Some(handler) = self.command_handlers.get(&program).cloned() {
            let result = handler.0.execute(intent, self)?;
            self.host.check_analysis_limit()?;
            self.record_process_result_with_stream_bytes(
                &[],
                Some(&result.stdout),
                &[],
                Some(&result.stderr),
                result.exit_code,
            );
            if let Some(frame) = self.process_frames.last_mut() {
                frame.stdin_consumed = result.stdin_consumed;
                frame.causes.extend(result.causes);
                frame.causes.extend(intent.causes.iter().cloned());
                frame.causes.sort();
                frame.causes.dedup();
            }
            for (stream, bytes) in [("stdout", &result.stdout), ("stderr", &result.stderr)] {
                for line in String::from_utf8_lossy(bytes).lines() {
                    self.host.emit(
                        TraceEvent::new(intent.depth, Engine::Runbox, EventKind::Output, line)
                            .with_data("stream", stream)
                            .with_data("exit_code", result.exit_code.to_string()),
                    );
                }
            }
            self.host.emit(
                TraceEvent::new(
                    intent.depth,
                    Engine::Runbox,
                    EventKind::Command,
                    "registered command completed",
                )
                .with_data("exit_code", result.exit_code.to_string()),
            );
            return Ok(None);
        }
        if let Some(result) = self.dispatch_extended_utility(&program, intent) {
            result?;
            return Ok(None);
        }
        if self.dispatch_lolbin_utility(&program, intent) {
            return Ok(None);
        }
        match self.host.platform() {
            HostPlatform::MacOs if self.dispatch_macos_utility(&program, intent)? => {
                return Ok(None);
            }
            HostPlatform::Linux if self.dispatch_linux_utility(&program, intent)? => {
                return Ok(None);
            }
            HostPlatform::Windows | HostPlatform::MacOs | HostPlatform::Linux => {}
        }
        Ok(Some(program))
    }

    #[allow(clippy::too_many_lines)]
    fn dispatch_process(&mut self, intent: &ProcessIntent) -> Result<(), RunboxError> {
        let Some(program) = self.dispatch_preamble(intent)? else {
            return Ok(());
        };
        self.dispatch_remaining_process(&program, intent)
    }

    #[allow(clippy::too_many_lines)]
    fn dispatch_remaining_process(
        &mut self,
        program: &str,
        intent: &ProcessIntent,
    ) -> Result<(), RunboxError> {
        match program {
            "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe" => {
                self.dispatch_powershell_arguments(intent)
            }
            "cmd" | "cmd.exe" => self.emulate_cmd(intent),
            "bash" | "sh" | "zsh" => self.dispatch_bash_arguments(program, intent),
            "mshta" | "mshta.exe" => {
                self.emulate_mshta(&intent.args, &intent.current_directory, intent.depth)
            }
            "wscript" | "wscript.exe" | "cscript" | "cscript.exe" => {
                self.emulate_wscript(program, intent)
            }
            "rundll32" | "rundll32.exe" => self.emulate_rundll32(&intent.args, intent.depth),
            "regsvr32" | "regsvr32.exe" => self.emulate_regsvr32(&intent.args, intent.depth),
            "curl" | "curl.exe" | "wget" | "wget.exe" => {
                self.emulate_downloader(program, &intent.args, intent.depth)
            }
            "bitsadmin" | "bitsadmin.exe" => self.emulate_bitsadmin(&intent.args, intent.depth),
            "certutil" | "certutil.exe" => self.emulate_certutil(&intent.args, intent.depth),
            "reg" | "reg.exe" => {
                self.emulate_reg(&intent.args, intent.depth);
                Ok(())
            }
            "find" | "find.exe" => self.emulate_find(intent, false),
            "findstr" | "findstr.exe" => self.emulate_find(intent, true),
            "more" | "more.com" => self.emulate_more(intent),
            "sort" | "sort.exe" => self.emulate_sort(intent),
            "xcopy" | "xcopy.exe" | "robocopy" | "robocopy.exe" => {
                self.emulate_copy_utility(program, intent)
            }
            "attrib" | "attrib.exe" => self.emulate_attrib(intent),
            "chcp" | "chcp.com" => {
                self.emulate_chcp(intent);
                Ok(())
            }
            "schtasks" | "schtasks.exe" => self.emulate_schtasks(&intent.args, intent.depth),
            "sc" | "sc.exe" => self.emulate_sc(&intent.args, intent.depth),
            "netsh" | "netsh.exe" => {
                self.emulate_netsh(&intent.args, intent.depth);
                Ok(())
            }
            "wmic" | "wmic.exe" => self.emulate_wmic(&intent.args, intent.depth),
            "wevtutil" | "wevtutil.exe" | "auditpol" | "auditpol.exe" | "cmdkey" | "cmdkey.exe" => {
                self.emulate_system_audit_utility(program, &intent.args, intent.depth);
                Ok(())
            }
            "msiexec" | "msiexec.exe" => {
                self.emulate_msiexec(&intent.args, intent.depth)?;
                Ok(())
            }
            _ if has_script_extension(&intent.program) => self.emulate_shell_association(intent),
            _ => {
                self.record_urls(
                    &intent.command_line,
                    &format!("unmodeled process {program}"),
                    intent.depth,
                );
                self.unsupported_executable(
                    intent.depth,
                    &format!("unsupported executable: {program}"),
                );
                Ok(())
            }
        }
    }

    /// Record output and status for the innermost synchronous child process.
    /// The trace is an observation log; it is never used to rebuild results.
    pub(crate) fn record_process_result(
        &mut self,
        stdout: &[String],
        stderr: &[String],
        exit_code: i32,
    ) {
        self.record_process_result_with_stdout_bytes(stdout, None, stderr, exit_code);
    }

    pub(crate) fn record_process_result_with_stdout_bytes(
        &mut self,
        stdout: &[String],
        stdout_bytes: Option<&[u8]>,
        stderr: &[String],
        exit_code: i32,
    ) {
        self.record_process_result_with_stream_bytes(stdout, stdout_bytes, stderr, None, exit_code);
    }

    pub(crate) fn record_process_result_with_stream_bytes(
        &mut self,
        stdout: &[String],
        stdout_bytes: Option<&[u8]>,
        stderr: &[String],
        stderr_bytes: Option<&[u8]>,
        exit_code: i32,
    ) {
        if let Some(frame) = self.process_frames.last_mut() {
            append_process_stream(&mut frame.stdout, stdout, stdout_bytes);
            append_process_stream(&mut frame.stderr, stderr, stderr_bytes);
            frame.exit_code = exit_code;
        }
    }

    fn unsupported_executable(&mut self, depth: usize, message: &str) {
        self.record_process_result(&[], &[message.to_owned()], 1);
        self.host.unsupported(Engine::Runbox, depth, message);
    }

    fn record_process_error(&mut self, engine: Engine, depth: usize, message: &str, code: i32) {
        self.record_process_result(&[], &[message.to_owned()], code);
        self.host.emit(
            TraceEvent::new(depth, engine, EventKind::Output, message)
                .with_data("stream", "stderr")
                .with_data("exit_code", code.to_string()),
        );
    }

    fn block_inaccessible_virtual_execution(&mut self, intent: &ProcessIntent) -> bool {
        if self.host.platform() == HostPlatform::Windows {
            return false;
        }
        let denied_parent = intent.program.contains('/')
            && !self.host.can_search_path(
                &self.resolve_launch_access_path(&intent.current_directory, &intent.program),
            );
        let denied_file = self
            .virtual_program_path(intent)
            .is_some_and(|path| !self.host.can_execute_path(&path));
        if !denied_parent && !denied_file {
            return false;
        }
        let message = format!("{}: Permission denied", intent.program);
        self.record_process_error(Engine::Runbox, intent.depth, &message, 126);
        true
    }

    fn block_virtual_binary_execution(&mut self, intent: &ProcessIntent) -> bool {
        let Some(path) = self.virtual_program_path(intent) else {
            return false;
        };
        if self
            .host
            .inspect_virtual_binary(&path, Engine::Runbox, intent.depth)
            .is_none()
        {
            return false;
        }
        self.record_urls(
            &intent.command_line,
            &format!("attempted virtual binary execution {path}"),
            intent.depth,
        );
        self.unsupported_executable(
            intent.depth,
            &format!(
                "unsupported executable: native binary execution intentionally not performed: {path}"
            ),
        );
        true
    }

    /// Resolve a script path named by a launched process against the caller's
    /// virtual working directory. Absolute paths and launches without a
    /// directory are returned unchanged.
    pub(crate) fn resolve_launch_path(&self, current_directory: &str, path: &str) -> String {
        let path = path.trim_matches('"');
        if current_directory.is_empty() || is_absolute_path(path) {
            return path.into();
        }
        let separator = match self.host.platform() {
            HostPlatform::Windows => '\\',
            HostPlatform::MacOs | HostPlatform::Linux => '/',
        };
        let mut parts = current_directory
            .trim_end_matches(['/', '\\'])
            .split(['/', '\\'])
            .collect::<Vec<_>>();
        for part in path.split(['/', '\\']) {
            match part {
                "" | "." => {}
                ".." => {
                    if parts.len() > 1 {
                        parts.pop();
                    }
                }
                _ => parts.push(part),
            }
        }
        parts.join(&separator.to_string())
    }

    pub(crate) fn resolve_launch_access_path(&self, current_directory: &str, path: &str) -> String {
        let path = path.trim_matches('"');
        if self.host.platform() == HostPlatform::Windows
            || current_directory.is_empty()
            || is_absolute_path(path)
        {
            return self.resolve_launch_path(current_directory, path);
        }
        format!("{}/{}", current_directory.trim_end_matches('/'), path)
    }

    fn virtual_program_path(&self, intent: &ProcessIntent) -> Option<String> {
        if self.host.virtual_file_id(&intent.program).is_some() {
            return Some(intent.program.clone());
        }
        if intent.current_directory.is_empty() || is_absolute_path(&intent.program) {
            return None;
        }
        let separator = match self.host.platform() {
            HostPlatform::Windows => '\\',
            HostPlatform::MacOs | HostPlatform::Linux => '/',
        };
        let candidate = format!(
            "{}{separator}{}",
            intent.current_directory.trim_end_matches(['/', '\\']),
            intent.program
        );
        self.host
            .virtual_file_id(&candidate)
            .is_some()
            .then_some(candidate)
    }
}

fn append_process_stream(bytes: &mut Vec<u8>, new_lines: &[String], new_bytes: Option<&[u8]>) {
    if let Some(new_bytes) = new_bytes {
        bytes.extend_from_slice(new_bytes);
    } else if !new_lines.is_empty() {
        bytes.extend_from_slice(format!("{}\n", new_lines.join("\n")).as_bytes());
    }
}

fn is_absolute_path(path: &str) -> bool {
    path.starts_with(['/', '\\'])
        || path
            .as_bytes()
            .get(1)
            .is_some_and(|separator| *separator == b':')
}

#[cfg(test)]
mod tests;
