use super::{
    BashBackground, BashEmulator, BashError, BashExecution, BashResult, CommandOutput, Engine,
    EnvironmentSnapshot, FlowControl, Host, ListItem, ListOperator, PipelineContinuation, Program,
    Repetition,
};

impl BashExecution {
    /// Enable background extraction and cooperative top-level `wait`.
    ///
    /// The caller must register extracted jobs with their captured environment,
    /// assign their process IDs, and provide their states through
    /// [`Host::process_state`].
    pub fn enable_cooperative_background(&mut self) {
        self.cooperative_background = true;
    }

    /// Take background pipelines created by the most recent steps.
    pub fn take_background(&mut self) -> Vec<BashBackground> {
        std::mem::take(&mut self.background)
    }

    /// Record the process identifier assigned to the most recent background job.
    pub fn set_last_background_pid(&mut self, pid: u64) {
        if let Some(group) = &mut self.group {
            group.execution.set_last_background_pid(pid);
            return;
        }
        self.emulator.runtime.last_background_pid = Some(pid);
        self.emulator.runtime.background_jobs.push(pid);
    }

    /// Run at most one pipeline stage or nested pipeline, returning a result
    /// when complete.
    ///
    /// With cooperative background enabled, standalone brace and subshell
    /// groups, loops, `if`/`case` statements, and literal function calls
    /// without output redirection can yield within their bodies. Output-
    /// redirected groups containing only supported literal, unshadowed
    /// builtins also yield and write incrementally. A supported simple
    /// producer builtin or supported compound command piped to `cat [-]`,
    /// optionally redirected to a file, streams through a bounded pipe within
    /// this execution.
    /// Unredirected output is returned when the pipeline finishes. Other
    /// pipelines execute sequentially with buffered output. Individual simple
    /// commands and other compound commands remain synchronous.
    ///
    /// # Errors
    ///
    /// Returns an error when a command or configured host limit fails.
    pub fn step(&mut self, host: &mut dyn Host) -> Result<Option<BashResult>, BashError> {
        if let Some(mut environment) = self.environment.take() {
            host.swap_environment(&mut environment);
            let parent_umask = host.creation_umask();
            if let Some(umask) = self.creation_umask {
                host.set_creation_umask(umask);
            }
            let result = self.step_inner(host);
            self.creation_umask = host.creation_umask();
            if let Some(umask) = parent_umask {
                host.set_creation_umask(umask);
            }
            host.swap_environment(&mut environment);
            self.environment = Some(environment);
            return result;
        }
        self.step_inner(host)
    }

    fn step_inner(&mut self, host: &mut dyn Host) -> Result<Option<BashResult>, BashError> {
        if self.failed {
            return Err(BashError::ExecutionStopped);
        }
        if let Some(result) = &self.result {
            return Ok(Some(result.clone()));
        }
        if !self.resume_group(host)? {
            return Ok(None);
        }
        if !self.resume_wait(host)? {
            return Ok(None);
        }
        while let Some(item) = self.document.program().items.get(self.next_item) {
            if !matches!(self.emulator.runtime.flow, FlowControl::None) {
                break;
            }
            if let Some(end) = self.background_list_end() {
                self.schedule_background(end, host)?;
                if self.next_item < self.document.program().items.len() {
                    return Ok(None);
                }
                break;
            }
            self.next_item += 1;
            if item.background {
                host.unsupported(
                    Engine::Bash,
                    self.depth,
                    "background command was emulated synchronously",
                );
            }
            let should_run = match item.operator {
                ListOperator::Always => true,
                ListOperator::OnSuccess => self.aggregate.code == 0,
                ListOperator::OnFailure => self.aggregate.code != 0,
            };
            if !should_run {
                continue;
            }
            if self.cooperative_background && item.pipeline.commands.len() > 1 {
                let pipeline = item.pipeline.clone();
                self.start_cooperative_pipeline(pipeline, host)?;
                if !self.step_started_control(host)? {
                    return Ok(None);
                }
                break;
            }
            if let Some(control) = self.cooperative_control(item) {
                self.start_control(control, host)?;
                if !self.step_started_control(host)? {
                    return Ok(None);
                }
                break;
            }
            if let Some(command) = self.cooperative_wait_command(&item.pipeline) {
                if let Err(error) = self.start_wait(&command, host) {
                    self.failed = true;
                    return Err(error);
                }
                if !self.poll_wait_checked(host)?
                    || self.next_item < self.document.program().items.len()
                {
                    return Ok(None);
                }
                break;
            }
            let output = match self.emulator.execute_pipeline(
                &self.document,
                &item.pipeline,
                host,
                self.depth,
            ) {
                Ok(output) => output,
                Err(error) => {
                    self.failed = true;
                    return Err(error);
                }
            };
            self.accept_output(output);
            if self.next_item < self.document.program().items.len()
                && matches!(self.emulator.runtime.flow, FlowControl::None)
            {
                return Ok(None);
            }
            break;
        }

        let result = self.finish_result();
        self.result = Some(result.clone());
        Ok(Some(result))
    }

    fn finish_result(&mut self) -> BashResult {
        let exited = matches!(self.emulator.runtime.flow, FlowControl::Exit(_));
        let exit_code = match self.emulator.runtime.flow {
            FlowControl::Exit(code) | FlowControl::Return(code) => code,
            _ => self.aggregate.code,
        };
        self.emulator.runtime.last_status = exit_code;
        let stdin_after = self
            .emulator
            .stdin
            .as_ref()
            .map_or(0, |input| input.remaining().len());
        BashResult {
            stdout: self.aggregate.stdout.clone(),
            stderr: self.aggregate.stderr.clone(),
            exit_code,
            exited,
            stdout_bytes: self.aggregate.raw_stdout.clone(),
            stderr_bytes: self.aggregate.raw_stderr.clone(),
            stdin_consumed: self.stdin_before.saturating_sub(stdin_after),
        }
    }

    pub(super) fn accept_output(&mut self, mut output: CommandOutput) {
        self.aggregate.append_stdout(&mut output);
        self.aggregate.append_stderr(&mut output);
        self.aggregate.causes.append(&mut output.causes);
        self.aggregate.causes.sort();
        self.aggregate.causes.dedup();
        self.aggregate.code = output.code;
        self.emulator.runtime.last_status = output.code;
    }

    fn background_list_end(&self) -> Option<usize> {
        let items = &self.document.program().items;
        if !self.cooperative_background
            || !matches!(items.get(self.next_item)?.operator, ListOperator::Always)
        {
            return None;
        }
        let mut end = self.next_item;
        while items
            .get(end + 1)
            .is_some_and(|item| !matches!(item.operator, ListOperator::Always))
        {
            end += 1;
        }
        items[end].background.then_some(end)
    }

    fn schedule_background(&mut self, end: usize, host: &mut dyn Host) -> Result<(), BashError> {
        if let Err(error) =
            host.consume_step(Engine::Bash, self.depth, "scheduling background pipeline")
        {
            self.failed = true;
            return Err(error.into());
        }
        let items = self.document.program().items[self.next_item..=end].to_vec();
        self.next_item = end + 1;
        self.spawn_background(items, host.snapshot_environment(), host.creation_umask());
        self.aggregate.code = 0;
        self.emulator.runtime.last_status = 0;
        Ok(())
    }

    /// Abandon execution and close any redirections held across a suspension.
    pub fn cancel(mut self, host: &mut dyn Host) {
        if let Some(mut group) = self.group.take() {
            let mut canceled_pipeline = None;
            match group.repetition.take() {
                Some(Repetition::OutputGroup(output)) => output.redirections.close(host),
                Some(Repetition::Pipeline(mut pipeline)) => {
                    if let Some(stream) = pipeline.stream.take() {
                        stream.close(host);
                    }
                    canceled_pipeline = Some(pipeline);
                }
                _ => {}
            }
            group.execution.cancel(host);
            if let Some(mut pipeline) = canceled_pipeline {
                Self::interrupt_pipeline_stages(&mut pipeline, host);
            }
        }
        self.close_wait_redirections(host);
    }

    fn interrupt_pipeline_stages(pipeline: &mut PipelineContinuation, host: &mut dyn Host) {
        if pipeline.stream_sink_process.is_running() {
            let interrupted = pipeline.stream_sink_process.interrupt(host);
            debug_assert!(interrupted);
        }
        if pipeline.stage_process.is_running() {
            let interrupted = pipeline.stage_process.interrupt(host);
            debug_assert!(interrupted);
        }
        let sink_interrupted = pipeline.stream_sink_process.interrupt(host);
        let stage_interrupted = pipeline.stage_process.interrupt(host);
        debug_assert!(sink_interrupted && stage_interrupted);
    }

    pub(super) fn close_wait_redirections(&mut self, host: &mut dyn Host) {
        if let Some(input) = self.wait_input.take() {
            input.close(host);
        }
        if let Some(redirections) = self.wait_redirections.take() {
            redirections.close(host);
        }
    }

    fn spawn_background(
        &mut self,
        mut items: Vec<ListItem>,
        environment: EnvironmentSnapshot,
        creation_umask: Option<u16>,
    ) {
        let span = items
            .first()
            .and_then(|item| item.pipeline.span)
            .zip(items.last().and_then(|item| item.pipeline.span));
        let command = span
            .and_then(|(first, last)| self.document.source().get(first.start..last.end))
            .unwrap_or("<background pipeline>")
            .trim()
            .to_owned();
        if let Some(item) = items.last_mut() {
            item.background = false;
        }
        let document = self.document.with_program(Program { items });
        let mut emulator = self.emulator.clone();
        emulator.set_stdin(Vec::new());
        emulator.runtime.background_jobs.clear();
        emulator.runtime.waited_background_jobs.clear();
        self.background.push(BashBackground {
            command,
            current_directory: emulator.current_directory().to_owned(),
            environment,
            creation_umask,
            execution: BashExecution {
                emulator,
                environment: None,
                creation_umask: None,
                document,
                next_item: 0,
                aggregate: CommandOutput::default(),
                stdin_before: 0,
                depth: self.depth.saturating_add(1),
                result: None,
                failed: false,
                cooperative_background: true,
                background: Vec::new(),
                group: None,
                waiting: None,
                wait_variable: None,
                wait_input: None,
                wait_redirections: None,
            },
        });
    }

    /// Recover the emulator state, abandoning any remaining commands.
    #[must_use]
    pub fn into_emulator(mut self) -> BashEmulator {
        if let Some(group) = self.group.take() {
            let mut child = group.execution.into_emulator();
            match group.repetition {
                Some(Repetition::Function(function)) => {
                    child.runtime.positional = function.positional;
                    child.runtime.flow = function.flow;
                    child.pipe_causes = function.pipe_causes;
                    function.previous_input.restore(&mut child);
                }
                Some(Repetition::InputCompound(input)) => input.restore(&mut child),
                Some(Repetition::OutputGroup(output)) => output.input.restore(&mut child),
                Some(Repetition::Pipeline(pipeline)) => {
                    if pipeline.stage == 0 {
                        self.emulator.stdin = child.stdin;
                    }
                    self.emulator.pipe_causes = pipeline.previous_causes;
                    return self.emulator;
                }
                _ => {}
            }
            if group.subshell {
                self.emulator.stdin = child.stdin;
            } else {
                self.emulator = child;
            }
        }
        self.emulator
    }
}
