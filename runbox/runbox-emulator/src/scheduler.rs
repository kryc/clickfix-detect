use std::collections::VecDeque;

use bash_emulator::{BashEmulator, BashExecution, BashResult};
use emulator_core::{
    Engine, EventKind, Host, ProcessId, ProcessIntent, ProcessResult, SuspendedExecution,
    TraceEvent,
};

use crate::{BashError, CmdError, PowerShellError, Runbox, RunboxError, ScriptError};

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
    prefer_pending: bool,
}

#[derive(Debug)]
struct SuspendedProcess {
    id: ProcessId,
    intent: ProcessIntent,
    execution: BashExecution,
    frame: ProcessResult,
    scope: SuspendedExecution,
}

enum Outcome {
    Complete,
    Yield(BashExecution),
}

impl Scheduler {
    pub(crate) fn is_active(&self) -> bool {
        !self.suspended.is_empty()
    }
}

impl Runbox {
    /// Execute one cooperative slice of queued work.
    ///
    /// Bash `-c` submissions yield between top-level pipelines. Compound
    /// commands, pipeline stages, and other process models run synchronously.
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

        let pending = if self.scheduler.prefer_pending || self.scheduler.suspended.is_empty() {
            self.host.pop_scheduled_process()
        } else {
            None
        };
        let (id, intent, outcome) = if let Some((id, intent)) = pending {
            self.scheduler.prefer_pending = self.scheduler.suspended.is_empty();
            self.host.begin_execution();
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
                self.host.end_execution();
                return Err(RunboxError::SchedulerState);
            }
            self.process_frames.push(frame);
            let outcome = self.step_scheduled_bash(execution, intent.depth);
            (id, intent, outcome)
        } else {
            return Ok(None);
        };

        let frame = self.process_frames.pop().unwrap_or_default();
        match outcome {
            Ok(Outcome::Yield(execution)) => {
                if !self.host.suspend_process(id) {
                    self.host.end_execution();
                    return Err(RunboxError::SchedulerState);
                }
                let Some(scope) = self.host.suspend_execution_scope() else {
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
        let command = intent.args.iter().position(|argument| {
            argument == "-c"
                || argument.starts_with('-')
                    && !argument.starts_with("--")
                    && argument.chars().skip(1).any(|flag| flag == 'c')
        });
        if matches!(program.as_str(), "bash" | "sh" | "zsh") {
            if let Some((index, script)) =
                command.and_then(|index| intent.args.get(index + 1).map(|script| (index, script)))
            {
                let mut emulator = BashEmulator::new();
                if !intent.current_directory.is_empty() {
                    emulator.set_current_directory(&intent.current_directory);
                }
                emulator.set_stdin(intent.stdin.clone());
                let execution = emulator.start_execution(
                    script,
                    &program,
                    &intent.args[index + 2..],
                    self,
                    intent.depth,
                )?;
                return self.step_scheduled_bash(execution, intent.depth);
            }
        }
        self.dispatch_remaining_process(&program, intent)?;
        Ok(Outcome::Complete)
    }

    fn step_scheduled_bash(
        &mut self,
        mut execution: BashExecution,
        depth: usize,
    ) -> Result<Outcome, RunboxError> {
        let Some(result) = execution.step(self)? else {
            return Ok(Outcome::Yield(execution));
        };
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
