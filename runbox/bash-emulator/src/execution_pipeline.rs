use super::{
    ActiveGroup, BashEmulator, BashError, BashExecution, Command, CommandOutput, Host, InputStream,
    ListItem, ListOperator, Pipeline, PipelineContinuation, PipelineSink, PipelineStream, Program,
    RedirectKind, Redirection, Repetition,
};
use emulator_core::pipe::{PipeRead, PipeWrite};
use emulator_core::{Engine, EventKind, HostError, TraceEvent};
use std::sync::Arc;

enum StreamStep {
    Pending,
    Complete,
    Buffered(CommandOutput),
}

impl BashExecution {
    pub(super) fn start_cooperative_pipeline(
        &mut self,
        pipeline: Pipeline,
        host: &mut dyn Host,
    ) -> Result<(), BashError> {
        let stream = match self.pipeline_stream_redirections(&pipeline) {
            Some((redirections, _))
                if redirections.is_empty()
                    && host
                        .limits()
                        .max_accounted_memory_bytes
                        .zip(host.memory_budget())
                        .is_some_and(|(limit, budget)| budget.used() >= limit) =>
            {
                None
            }
            Some((redirections, arguments)) => {
                match self.open_pipeline_stream(&redirections, arguments, host) {
                    Ok(stream) => Some(stream),
                    Err(error) => {
                        self.failed = true;
                        return Err(error);
                    }
                }
            }
            None => None,
        };
        let previous_causes = std::mem::take(&mut self.emulator.pipe_causes);
        self.emulator.pipe_causes.clone_from(&previous_causes);
        let mut remaining = pipeline.commands.into_iter();
        let first = remaining.next().expect("pipeline has stages");
        let mut emulator = self.emulator.clone();
        emulator.pipe_causes = std::mem::take(&mut self.emulator.pipe_causes);
        let environment = host.snapshot_environment();
        let creation_umask = host.creation_umask();
        let mut execution = self.pipeline_stage(emulator, first);
        execution.environment = Some(environment.clone());
        execution.creation_umask = creation_umask;
        self.group = Some(ActiveGroup {
            execution: Box::new(execution),
            negated: pipeline.negated,
            subshell: false,
            repetition: Some(Repetition::Pipeline(PipelineContinuation {
                remaining,
                previous_causes,
                environment,
                creation_umask,
                stderr: CommandOutput::default(),
                stage: 0,
                stream,
            })),
        });
        Ok(())
    }

    fn pipeline_stream_redirections(
        &self,
        pipeline: &Pipeline,
    ) -> Option<(Vec<Redirection>, &'static str)> {
        let [producer, Command::Simple(sink)] = pipeline.commands.as_slice() else {
            return None;
        };
        let supported = match producer {
            Command::Group { body, .. } => {
                self.emulator.can_stream_output_group(&self.document, body)
            }
            Command::Simple(command) => self
                .emulator
                .can_stream_output_simple(&self.document, command),
            _ => false,
        };
        if !supported || self.emulator.runtime.functions.contains_key("cat") {
            return None;
        }
        let (word, arguments) = match sink.words.as_slice() {
            [word] => (word, ""),
            [word, argument] => {
                let [span] = argument.fragments.as_slice() else {
                    return None;
                };
                if self.document.source().get(span.start..span.end)? != "-" {
                    return None;
                }
                (word, "-")
            }
            _ => return None,
        };
        let [span] = word.fragments.as_slice() else {
            return None;
        };
        if self.document.source().get(span.start..span.end)? != "cat" {
            return None;
        }
        match sink.redirections.as_slice() {
            [] => {}
            [redirection] => {
                if redirection.fd != 1
                    || !matches!(
                        redirection.kind,
                        RedirectKind::Output | RedirectKind::Append
                    )
                {
                    return None;
                }
                let target = redirection.target.as_ref()?;
                for span in &target.fragments {
                    let fragment = self.document.source().get(span.start..span.end)?;
                    if fragment.starts_with("<(") || fragment.starts_with(">(") {
                        return None;
                    }
                }
            }
            _ => return None,
        }
        Some((sink.redirections.clone(), arguments))
    }

    fn open_pipeline_stream(
        &mut self,
        redirections: &[Redirection],
        arguments: &str,
        host: &mut dyn Host,
    ) -> Result<PipelineStream, BashError> {
        if !redirections.is_empty() {
            host.consume_step(Engine::Bash, self.depth, "executing Bash command")?;
        }
        let mut capacity = host.limits().max_pipe_buffer_bytes.min(4096);
        if let Some(limit) = host.limits().max_accounted_memory_bytes {
            let used = host
                .memory_budget()
                .map_or(0, emulator_core::memory::MemoryBudget::used);
            // Leave room for the producer's output and the consumer's write buffer.
            capacity = capacity.min((limit.saturating_sub(used) / 4).max(1));
        }
        let used_before = host
            .memory_budget()
            .map_or(0, emulator_core::memory::MemoryBudget::used);
        let (reader, writer) = host.create_pipe(capacity, Engine::Bash, self.depth)?;
        let pipe_bytes = host
            .memory_budget()
            .map_or(0, emulator_core::memory::MemoryBudget::used)
            .saturating_sub(used_before);
        let sink = if redirections.is_empty() {
            let reservation = host
                .memory_budget()
                .map(|budget| budget.reserve(0))
                .transpose()
                .map_err(|_| HostError::MemoryLimit)?;
            PipelineSink::Captured {
                bytes: Vec::new(),
                reservation,
                arguments: arguments.into(),
            }
        } else {
            let mut emulator = self.emulator.clone();
            let prepared = super::with_isolated_environment(host, |host| {
                emulator.prepare_redirections(&self.document, redirections, host, self.depth)
            })?;
            match prepared {
                Ok((_, output)) => {
                    Self::emit_stream_cat_command(host, self.depth, arguments);
                    PipelineSink::Redirected(output)
                }
                Err(output) => PipelineSink::Failed(output),
            }
        };
        Ok(PipelineStream {
            reader,
            writer,
            sink,
            pending: None,
            causes: Vec::new(),
            all_causes: Vec::new(),
            pipe_bytes,
            producer_finished: false,
        })
    }

    fn emit_stream_cat_command(host: &mut dyn Host, depth: usize, arguments: &str) {
        host.emit(
            TraceEvent::new(
                depth,
                Engine::Bash,
                EventKind::Command,
                "emulating Bash command cat",
            )
            .with_data("arguments", arguments),
        );
    }

    fn take_stream_stdout(&mut self) -> CommandOutput {
        let mut output = CommandOutput {
            stdout: std::mem::take(&mut self.aggregate.stdout),
            raw_stdout: self.aggregate.raw_stdout.take(),
            causes: std::mem::take(&mut self.aggregate.causes),
            ..CommandOutput::default()
        };
        if let Some(group) = &mut self.group {
            let mut child = group.execution.take_stream_stdout();
            if output.stdout.is_empty() && output.raw_stdout.is_none() {
                output.stdout = std::mem::take(&mut child.stdout);
                output.raw_stdout = child.raw_stdout.take();
            } else {
                output.append_stdout(&mut child);
            }
            output.causes.append(&mut child.causes);
        }
        output
    }

    pub(super) fn step_streamed_pipeline(
        &mut self,
        host: &mut dyn Host,
    ) -> Result<bool, BashError> {
        let mut active = self.group.take().expect("pipeline is active");
        let Some(Repetition::Pipeline(mut pipeline)) = active.repetition.take() else {
            unreachable!("pipeline is active");
        };
        let mut stream = pipeline.stream.take().expect("stream is active");
        let result = stream.step(&mut active.execution, host, self.depth);
        match result {
            Ok(StreamStep::Pending) => {
                pipeline.stream = Some(stream);
                active.repetition = Some(Repetition::Pipeline(pipeline));
                self.group = Some(active);
                Ok(false)
            }
            Ok(StreamStep::Buffered(mut output)) => {
                output.causes.append(&mut stream.all_causes);
                stream.close(host);
                active.execution.aggregate.append_stdout(&mut output);
                active.execution.aggregate.causes.append(&mut output.causes);
                active.execution.aggregate.causes.sort();
                active.execution.aggregate.causes.dedup();
                active.repetition = Some(Repetition::Pipeline(pipeline));
                self.finish_pipeline_stage(active, host)
            }
            Err(error) => {
                stream.close(host);
                active.execution.cancel(host);
                self.emulator.pipe_causes = pipeline.previous_causes;
                self.failed = true;
                Err(error)
            }
            Ok(StreamStep::Complete) => {
                let mut output = match &mut stream.sink {
                    PipelineSink::Redirected(redirections) => {
                        let mut output = CommandOutput {
                            causes: std::mem::take(&mut stream.all_causes),
                            ..CommandOutput::default()
                        };
                        let result = BashEmulator::write_output_redirections(
                            redirections,
                            &mut output,
                            host,
                            self.depth,
                            true,
                        );
                        if let Err(error) = result {
                            stream.close(host);
                            active.execution.cancel(host);
                            self.emulator.pipe_causes = pipeline.previous_causes;
                            self.failed = true;
                            return Err(error);
                        }
                        output
                    }
                    PipelineSink::Captured {
                        bytes, arguments, ..
                    } => {
                        if let Err(error) =
                            host.consume_step(Engine::Bash, self.depth, "executing Bash command")
                        {
                            stream.close(host);
                            active.execution.cancel(host);
                            self.emulator.pipe_causes = pipeline.previous_causes;
                            self.failed = true;
                            return Err(error.into());
                        }
                        let bytes = std::mem::take(bytes);
                        let output = CommandOutput {
                            stdout: super::bytes_to_lines(&bytes),
                            raw_stdout: Some(bytes),
                            causes: std::mem::take(&mut stream.all_causes),
                            ..CommandOutput::default()
                        };
                        Self::emit_stream_cat_command(host, self.depth, arguments);
                        BashEmulator::emit_command_output(&output, host, self.depth);
                        output
                    }
                    PipelineSink::Failed(output) => std::mem::take(output),
                };
                stream.close(host);
                let mut stage = *active.execution;
                self.emulator.stdin = stage.emulator.stdin;
                pipeline.stderr.append_stderr(&mut stage.aggregate);
                pipeline.stderr.append_stderr(&mut output);
                output.stderr = pipeline.stderr.stderr;
                output.raw_stderr = pipeline.stderr.raw_stderr;
                self.emulator.pipe_causes = pipeline.previous_causes;
                if active.negated {
                    output.code = i32::from(output.code == 0);
                }
                self.accept_output(output);
                Ok(true)
            }
        }
    }

    fn pipeline_stage(&self, emulator: BashEmulator, command: Command) -> Self {
        let program = Arc::new(Program {
            items: vec![ListItem {
                operator: ListOperator::Always,
                pipeline: Pipeline {
                    commands: vec![command],
                    negated: false,
                    span: None,
                },
                background: false,
            }],
        });
        let mut execution = self.group_execution(emulator, program);
        execution.depth = self.depth;
        execution
    }

    pub(super) fn finish_pipeline_stage(
        &mut self,
        mut active: ActiveGroup,
        host: &mut dyn Host,
    ) -> Result<bool, BashError> {
        let Some(Repetition::Pipeline(mut pipeline)) = active.repetition.take() else {
            unreachable!("pipeline is active");
        };
        let stage = *active.execution;
        if pipeline.stage == 0 {
            self.emulator.stdin = stage.emulator.stdin;
        }
        let mut output = stage.aggregate;
        pipeline.stderr.append_stderr(&mut output);
        if let Some(next) = pipeline.remaining.next() {
            let input: InputStream = match output.take_pipeline_input(host, self.depth) {
                Ok(input) => input,
                Err(error) => {
                    self.emulator.pipe_causes = pipeline.previous_causes;
                    self.failed = true;
                    return Err(error);
                }
            };
            self.emulator.pipe_causes = std::mem::take(&mut output.causes);
            let mut emulator = self.emulator.clone();
            emulator.stdin = Some(input);
            emulator.pipe_causes = std::mem::take(&mut self.emulator.pipe_causes);
            pipeline.stage += 1;
            let mut execution = self.pipeline_stage(emulator, next);
            execution.environment = Some(pipeline.environment.clone());
            execution.creation_umask = pipeline.creation_umask;
            active.execution = Box::new(execution);
            active.repetition = Some(Repetition::Pipeline(pipeline));
            self.group = Some(active);
            return Ok(false);
        }
        self.emulator.pipe_causes = pipeline.previous_causes;
        output.stderr = pipeline.stderr.stderr;
        output.raw_stderr = pipeline.stderr.raw_stderr;
        if active.negated {
            output.code = i32::from(output.code == 0);
        }
        self.accept_output(output);
        Ok(true)
    }
}

impl PipelineStream {
    fn step(
        &mut self,
        execution: &mut BashExecution,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<StreamStep, BashError> {
        if !self.producer_finished && self.pending.is_none() {
            self.producer_finished = execution.step(host)?.is_some();
            if self.producer_finished {
                // The pipeline uses the stage state, not its cached result copy.
                execution.result = None;
            }
            let mut output = execution.take_stream_stdout();
            if self.needs_buffered_fallback(&output, host) {
                return Ok(StreamStep::Buffered(output));
            }
            self.causes = std::mem::take(&mut output.causes);
            if !matches!(self.sink, PipelineSink::Failed(_)) {
                self.all_causes.extend(self.causes.iter().cloned());
                self.all_causes.sort();
                self.all_causes.dedup();
                let input = output.take_pipeline_input(host, depth)?;
                if !input.remaining().is_empty() {
                    self.pending = Some(input);
                }
            }
        }
        self.transfer(host, depth)?;
        Ok(if self.producer_finished && self.pending.is_none() {
            StreamStep::Complete
        } else {
            StreamStep::Pending
        })
    }

    fn needs_buffered_fallback(&self, output: &CommandOutput, host: &dyn Host) -> bool {
        if !self.producer_finished
            || !matches!(&self.sink, PipelineSink::Captured { bytes, .. } if bytes.is_empty())
        {
            return false;
        }
        let (Some(limit), Some(budget), Some(length)) = (
            host.limits().max_accounted_memory_bytes,
            host.memory_budget(),
            output.pipeline_input_len(),
        ) else {
            return false;
        };
        let used = budget.used();
        used.checked_add(length).is_none_or(|total| total > limit)
            && used
                .saturating_sub(self.pipe_bytes)
                .checked_add(length)
                .is_some_and(|total| total <= limit)
    }

    fn transfer(&mut self, host: &mut dyn Host, depth: usize) -> Result<(), BashError> {
        let Some(input) = &mut self.pending else {
            return Ok(());
        };
        host.consume_step(Engine::Bash, depth, "streaming Bash pipeline")?;
        let bytes = input.remaining();
        let count = match self.writer.try_write(&bytes[..bytes.len().min(4096)]) {
            PipeWrite::Written(count) => count,
            PipeWrite::Pending => return Ok(()),
            PipeWrite::Broken => return Err(HostError::SchedulerState.into()),
        };
        let mut buffer = [0; 4096];
        let PipeRead::Data(read) = self.reader.try_read(&mut buffer[..count]) else {
            return Err(HostError::SchedulerState.into());
        };
        input.consume(read);
        match &mut self.sink {
            PipelineSink::Redirected(redirections) => {
                let reservation = host
                    .memory_budget()
                    .map(|budget| budget.reserve(read))
                    .transpose()
                    .map_err(|_| Self::memory_error(host, depth))?;
                let mut bytes = Vec::new();
                bytes
                    .try_reserve_exact(read)
                    .map_err(|_| Self::memory_error(host, depth))?;
                bytes.extend_from_slice(&buffer[..read]);
                let mut output = CommandOutput {
                    raw_stdout: Some(bytes),
                    causes: self.causes.clone(),
                    ..CommandOutput::default()
                };
                BashEmulator::write_output_redirections(
                    redirections,
                    &mut output,
                    host,
                    depth,
                    false,
                )?;
                drop(reservation);
            }
            PipelineSink::Captured {
                bytes, reservation, ..
            } => {
                if let Some(reservation) = reservation {
                    reservation
                        .grow(read)
                        .map_err(|_| Self::memory_error(host, depth))?;
                }
                bytes
                    .try_reserve_exact(read)
                    .map_err(|_| Self::memory_error(host, depth))?;
                bytes.extend_from_slice(&buffer[..read]);
            }
            PipelineSink::Failed(_) => return Err(HostError::SchedulerState.into()),
        }
        if input.remaining().is_empty() {
            self.pending = None;
        }
        Ok(())
    }

    fn memory_error(host: &mut dyn Host, depth: usize) -> HostError {
        host.record_resource_limit(Engine::Bash, depth, "Bash pipeline memory limit reached");
        HostError::MemoryLimit
    }

    pub(super) fn close(self, host: &mut dyn Host) {
        if let PipelineSink::Redirected(redirections) = self.sink {
            redirections.close(host);
        }
    }
}
