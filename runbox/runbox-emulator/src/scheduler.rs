use std::collections::{BTreeMap, VecDeque};

use bash_emulator::{BashEmulator, BashExecution, BashResult};
use emulator_core::memory::MemoryReservation;
use emulator_core::{
    Engine, EventKind, Host, ProcessId, ProcessIntent, ProcessResult, ProcessState,
    SuspendedExecution, TraceEvent,
};

use crate::{
    BashError, CmdError, CooperativeTask, PowerShellError, Runbox, RunboxError, ScriptError,
};

/// The result of one scheduled process slice.
#[derive(Debug)]
pub struct ProcessSlice {
    pub id: ProcessId,
    /// Present when the process has finished.
    pub result: Option<ProcessResult>,
}

#[derive(Debug, Default)]
pub(crate) struct Scheduler {
    suspended: VecDeque<SuspendedProcess>,
    pending_scopes: BTreeMap<ProcessId, SuspendedExecution>,
    scopes_dirty: bool,
    prefer_pending: bool,
}

#[derive(Debug)]
struct SuspendedProcess {
    id: ProcessId,
    intent: ProcessIntent,
    execution: ScheduledExecution,
    frame: ProcessResult,
    scope: SuspendedExecution,
}

enum ScheduledExecution {
    Bash {
        execution: BashExecution,
        stdin_consumed: Option<usize>,
        stdin_reservation: Option<MemoryReservation>,
    },
    Task(Box<dyn CooperativeTask>),
}

impl std::fmt::Debug for ScheduledExecution {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Bash { .. } => "Bash",
            Self::Task(_) => "CooperativeTask",
        })
    }
}

impl ScheduledExecution {
    fn cancel(self, host: &mut dyn Host) {
        match self {
            Self::Bash { execution, .. } => execution.cancel(host),
            Self::Task(mut task) => task.cancel(host),
        }
    }
}

enum Outcome {
    Complete,
    Yield(ScheduledExecution),
}

impl Scheduler {
    pub(crate) fn is_active(&self) -> bool {
        !self.suspended.is_empty() || !self.pending_scopes.is_empty()
    }

    pub(crate) fn retain_queued_scopes(&mut self, host: &emulator_core::VirtualHost) {
        if self.scopes_dirty {
            self.pending_scopes
                .retain(|id, _| host.process_state(*id) == Some(ProcessState::Queued));
            self.scopes_dirty = false;
        }
    }

    pub(crate) fn mark_scopes_dirty(&mut self) {
        self.scopes_dirty = true;
    }

    pub(crate) fn remember_pending_scope(&mut self, id: ProcessId, scope: SuspendedExecution) {
        self.pending_scopes.insert(id, scope);
    }

    pub(crate) fn forget_pending_scope(&mut self, id: ProcessId) {
        self.pending_scopes.remove(&id);
    }
}

impl Runbox {
    pub(crate) fn spawn_cooperative_task(
        &mut self,
        intent: ProcessIntent,
        mut task: Box<dyn CooperativeTask>,
    ) -> Result<Option<ProcessId>, emulator_core::HostError> {
        let Some(scope) = self.host.fork_execution_scope() else {
            task.cancel(self);
            return Ok(None);
        };
        let id = match self.host.register_process_request(&intent) {
            Ok(id) => id,
            Err(error) => {
                task.cancel(self);
                return Err(error);
            }
        };
        if !self.host.begin_process(id) {
            task.cancel(self);
            return Err(emulator_core::HostError::SchedulerState);
        }
        if !self.host.suspend_process(id) {
            task.cancel(self);
            self.host.finish_process(id, None);
            return Err(emulator_core::HostError::SchedulerState);
        }
        self.scheduler.suspended.push_back(SuspendedProcess {
            id,
            intent,
            execution: ScheduledExecution::Task(task),
            frame: ProcessResult::default(),
            scope,
        });
        Ok(Some(id))
    }

    /// Register a resumable virtual process for round-robin scheduling.
    ///
    /// Tasks can exchange data through host-created byte pipes. Each slice
    /// consumes an execution step, including slices that cannot yet progress.
    ///
    /// # Errors
    ///
    /// Returns an error when the host context is busy, registration exceeds
    /// a process limit, or the process cannot enter a suspended state.
    pub fn schedule_task<T: CooperativeTask + 'static>(
        &mut self,
        intent: ProcessIntent,
        mut task: T,
    ) -> Result<ProcessId, RunboxError> {
        if self.host.execution_context_active() {
            task.cancel(self);
            return Err(RunboxError::SchedulerBusy);
        }
        self.host.begin_execution();
        let id = match self.host.register_process_request(&intent) {
            Ok(id) => id,
            Err(error) => {
                task.cancel(self);
                self.host.end_execution();
                return Err(error.into());
            }
        };
        if !self.host.begin_process(id) {
            task.cancel(self);
            self.host.end_execution();
            return Err(RunboxError::SchedulerState);
        }
        if !self.host.suspend_process(id) {
            task.cancel(self);
            self.host.finish_process(id, None);
            self.host.end_execution();
            return Err(RunboxError::SchedulerState);
        }
        let Some(scope) = self.host.suspend_execution_scope() else {
            let resumed = self.host.resume_process(id);
            task.cancel(self);
            if resumed {
                self.host.finish_process(id, None);
            }
            self.host.end_execution();
            return Err(RunboxError::SchedulerState);
        };
        self.scheduler.suspended.push_back(SuspendedProcess {
            id,
            intent,
            execution: ScheduledExecution::Task(Box::new(task)),
            frame: ProcessResult::default(),
            scope,
        });
        Ok(id)
    }

    /// Interrupt a suspended process without executing its remaining commands.
    ///
    /// Returns `false` if the process is not owned by the scheduler.
    ///
    /// # Errors
    ///
    /// Returns an error if another execution owns the host context or the
    /// process lifecycle state has been changed externally.
    pub fn interrupt_suspended_process(&mut self, id: ProcessId) -> Result<bool, RunboxError> {
        if self.host.execution_context_active() {
            return Err(RunboxError::SchedulerBusy);
        }
        let Some(index) = self
            .scheduler
            .suspended
            .iter()
            .position(|process| process.id == id)
        else {
            return Ok(false);
        };
        let Some(mut process) = self.scheduler.suspended.remove(index) else {
            return Err(RunboxError::SchedulerState);
        };
        if let Err(scope) = self.host.resume_execution_scope(process.scope) {
            process.scope = scope;
            self.scheduler.suspended.insert(index, process);
            return Err(RunboxError::SchedulerBusy);
        }
        if !self.host.resume_process(id) {
            let finished = self
                .host
                .processes()
                .iter()
                .find(|record| record.id == id)
                .is_none_or(|record| {
                    matches!(
                        record.state,
                        ProcessState::Exited(_)
                            | ProcessState::Interrupted
                            | ProcessState::HandedOff
                    )
                });
            if finished {
                process.execution.cancel(&mut self.host);
                self.host.end_execution();
                return Err(RunboxError::SchedulerState);
            }
            if let Some(scope) = self.host.suspend_execution_scope() {
                process.scope = scope;
                self.scheduler.suspended.insert(index, process);
            } else {
                process.execution.cancel(&mut self.host);
                self.host.end_execution();
            }
            return Err(RunboxError::SchedulerState);
        }
        process.execution.cancel(&mut self.host);
        let finished = self.host.finish_process(id, None);
        self.host.end_execution();
        if !finished {
            return Err(RunboxError::SchedulerState);
        }
        Ok(true)
    }

    /// Execute one cooperative slice of queued work.
    ///
    /// Bash submissions yield between top-level pipelines and within
    /// standalone brace groups, subshell groups, loops, `if`/`case`
    /// statements, and literal function calls without output redirection.
    /// Output-redirected groups containing only supported literal, unshadowed
    /// builtins also yield and write incrementally. A supported simple
    /// producer builtin or group piped to `cat [-]`, optionally redirected
    /// to a file, streams within the Bash process. Unredirected output is
    /// returned when the pipeline finishes. Other pipeline stages execute
    /// sequentially with buffered output. Other process models run synchronously.
    /// Newly queued processes alternate with suspended processes.
    ///
    /// # Errors
    ///
    /// Returns an error when the host context is busy or execution reaches a
    /// resource limit. Other queued and suspended processes remain available.
    pub fn run_next_process_slice(&mut self) -> Result<Option<ProcessSlice>, RunboxError> {
        if self.host.execution_context_active() {
            return Err(RunboxError::SchedulerBusy);
        }
        self.scheduler.retain_queued_scopes(&self.host);

        let pending = if self.scheduler.prefer_pending || self.scheduler.suspended.is_empty() {
            self.host.pop_scheduled_process()
        } else {
            None
        };
        let (id, intent, outcome) = if let Some((id, intent)) = pending {
            self.scheduler.prefer_pending = self.scheduler.suspended.is_empty();
            if let Some(scope) = self.scheduler.pending_scopes.remove(&id) {
                if self.host.resume_execution_scope(scope).is_err() {
                    self.host.begin_execution();
                    if self.host.begin_process(id) {
                        self.host.finish_process(id, None);
                    }
                    self.host.end_execution();
                    return Err(RunboxError::SchedulerState);
                }
            } else {
                self.host.begin_execution();
            }
            if !self.host.begin_process(id) {
                self.host.end_execution();
                return Err(RunboxError::SchedulerState);
            }
            self.process_frames.push(ProcessResult::default());
            let outcome = self.start_scheduled_process(&intent);
            (id, intent, outcome)
        } else if let Some(process) = self.scheduler.suspended.pop_front() {
            self.scheduler.prefer_pending = true;
            let SuspendedProcess {
                id,
                intent,
                execution,
                frame,
                scope,
            } = process;
            if let Err(scope) = self.host.resume_execution_scope(scope) {
                self.scheduler.suspended.push_front(SuspendedProcess {
                    id,
                    intent,
                    execution,
                    frame,
                    scope,
                });
                return Err(RunboxError::SchedulerBusy);
            }
            if !self.host.resume_process(id) {
                execution.cancel(&mut self.host);
                self.host.end_execution();
                return Err(RunboxError::SchedulerState);
            }
            self.process_frames.push(frame);
            let outcome = self.step_scheduled_execution(execution, intent.depth);
            (id, intent, outcome)
        } else {
            return Ok(None);
        };

        let frame = self.process_frames.pop().unwrap_or_default();
        let outcome = outcome.map_err(|error| self.normalize_process_error(error));
        match outcome {
            Ok(Outcome::Yield(execution)) => {
                if !self.host.suspend_process(id) {
                    execution.cancel(&mut self.host);
                    self.host.finish_process(id, None);
                    self.host.end_execution();
                    return Err(RunboxError::SchedulerState);
                }
                let Some(scope) = self.host.suspend_execution_scope() else {
                    let resumed = self.host.resume_process(id);
                    execution.cancel(&mut self.host);
                    if resumed {
                        self.host.finish_process(id, None);
                    }
                    self.host.end_execution();
                    return Err(RunboxError::SchedulerState);
                };
                self.scheduler.suspended.push_back(SuspendedProcess {
                    id,
                    intent,
                    execution,
                    frame,
                    scope,
                });
                Ok(Some(ProcessSlice { id, result: None }))
            }
            Ok(Outcome::Complete) => self.finish_scheduled_process(id, &intent, frame, Ok(())),
            Err(error) => self.finish_scheduled_process(id, &intent, frame, Err(error)),
        }
    }

    fn step_scheduled_execution(
        &mut self,
        execution: ScheduledExecution,
        depth: usize,
    ) -> Result<Outcome, RunboxError> {
        match execution {
            ScheduledExecution::Bash {
                execution,
                stdin_consumed,
                stdin_reservation,
            } => self.step_scheduled_bash(execution, stdin_consumed, stdin_reservation, depth),
            ScheduledExecution::Task(mut task) => {
                let result = self
                    .host
                    .consume_step(Engine::Runbox, depth, "executing cooperative task")
                    .and_then(|()| task.step(self));
                match result {
                    Ok(Some(result)) => {
                        *self
                            .process_frames
                            .last_mut()
                            .ok_or(RunboxError::SchedulerState)? = result;
                        Ok(Outcome::Complete)
                    }
                    Ok(None) => Ok(Outcome::Yield(ScheduledExecution::Task(task))),
                    Err(error) => {
                        task.cancel(self);
                        Err(error.into())
                    }
                }
            }
        }
    }

    fn finish_scheduled_process(
        &mut self,
        id: ProcessId,
        intent: &ProcessIntent,
        mut frame: ProcessResult,
        outcome: Result<(), RunboxError>,
    ) -> Result<Option<ProcessSlice>, RunboxError> {
        let exit_code = match &outcome {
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
        self.host.end_execution();
        if !finished {
            return Err(RunboxError::SchedulerState);
        }
        if let Err(error) = outcome {
            match error {
                RunboxError::Host(error)
                | RunboxError::Cmd(CmdError::Host(error))
                | RunboxError::Bash(BashError::Host(error))
                | RunboxError::PowerShell(PowerShellError::Host(error))
                | RunboxError::WindowsScript(ScriptError::Host(error)) => {
                    return Err(error.into());
                }
                error => {
                    frame.exit_code = 1;
                    self.host.unsupported(
                        Engine::Runbox,
                        intent.depth,
                        &format!(
                            "child process emulation failed for {}: {error}",
                            intent.command_line
                        ),
                    );
                }
            }
        }
        Ok(Some(ProcessSlice {
            id,
            result: Some(frame),
        }))
    }

    fn start_scheduled_process(&mut self, intent: &ProcessIntent) -> Result<Outcome, RunboxError> {
        let Some(program) = self.dispatch_preamble(intent)? else {
            return Ok(Outcome::Complete);
        };
        if matches!(program.as_str(), "bash" | "sh" | "zsh") {
            if let Some(launch) = self.prepare_bash_launch(&program, intent)? {
                let mut emulator = BashEmulator::new();
                if !intent.current_directory.is_empty() {
                    emulator.set_current_directory(&intent.current_directory);
                }
                emulator.set_stdin(launch.stdin);
                let execution = emulator.start_execution(
                    &launch.script,
                    &launch.name,
                    &launch.arguments,
                    self,
                    intent.depth,
                )?;
                let mut execution = execution;
                execution.enable_cooperative_background();
                return self.step_scheduled_bash(
                    execution,
                    launch.stdin_consumed,
                    launch.stdin_reservation,
                    intent.depth,
                );
            }
            return Ok(Outcome::Complete);
        }
        self.dispatch_remaining_process(&program, intent)?;
        Ok(Outcome::Complete)
    }

    fn step_scheduled_bash(
        &mut self,
        mut execution: BashExecution,
        stdin_consumed: Option<usize>,
        stdin_reservation: Option<MemoryReservation>,
        depth: usize,
    ) -> Result<Outcome, RunboxError> {
        let result = execution.step(self)?;
        for mut background in execution.take_background() {
            let Some(scope) = self.host.fork_execution_scope() else {
                return Err(RunboxError::SchedulerState);
            };
            let intent = ProcessIntent {
                program: "bash".into(),
                args: Vec::new(),
                command_line: background.command,
                origin: "Bash background pipeline".into(),
                depth: depth.saturating_add(1),
                stdin: Vec::new(),
                current_directory: background.current_directory,
                causes: Vec::new(),
            };
            self.host.swap_environment(&mut background.environment);
            let parent_umask = self.host.creation_umask();
            if let Some(mask) = background.creation_umask {
                self.host.set_creation_umask(mask);
            }
            let registered = self.host.register_process_request(&intent);
            if let Some(mask) = parent_umask {
                self.host.set_creation_umask(mask);
            }
            self.host.swap_environment(&mut background.environment);
            let id = registered?;
            if !self.host.begin_process(id) || !self.host.suspend_process(id) {
                return Err(RunboxError::SchedulerState);
            }
            execution.set_last_background_pid(id.0);
            self.scheduler.suspended.push_back(SuspendedProcess {
                id,
                intent,
                execution: ScheduledExecution::Bash {
                    execution: background.execution,
                    stdin_consumed: None,
                    stdin_reservation: None,
                },
                frame: ProcessResult::default(),
                scope,
            });
        }
        let Some(mut result) = result else {
            return Ok(Outcome::Yield(ScheduledExecution::Bash {
                execution,
                stdin_consumed,
                stdin_reservation,
            }));
        };
        if let Some(consumed) = stdin_consumed {
            result.stdin_consumed = consumed;
        }
        self.record_scheduled_bash_result(&result, depth);
        Ok(Outcome::Complete)
    }

    fn record_scheduled_bash_result(&mut self, result: &BashResult, depth: usize) {
        self.record_process_result_with_stream_bytes(
            &result.stdout,
            result.stdout_bytes.as_deref(),
            &result.stderr,
            result.stderr_bytes.as_deref(),
            result.exit_code,
        );
        if let Some(frame) = self.process_frames.last_mut() {
            frame.stdin_consumed = Some(result.stdin_consumed);
        }
        self.host.emit(
            TraceEvent::new(depth, Engine::Bash, EventKind::Command, "Bash completed")
                .with_data("exit_code", result.exit_code.to_string()),
        );
    }
}
