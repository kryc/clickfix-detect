use super::{
    ActiveGroup, BashEmulator, BashError, BashExecution, Command, CommandOutput, Host, InputStream,
    ListItem, ListOperator, Pipeline, PipelineContinuation, PipelineSink, PipelineStream, Program,
    RedirectKind, Redirection, Repetition,
};
use emulator_core::pipe::{PipeRead, PipeWrite};
use emulator_core::{Engine, EventKind, HostError, TraceEvent};
use std::sync::Arc;

impl BashExecution {
    pub(super) fn start_cooperative_pipeline(
        &mut self,
        pipeline: Pipeline,
        host: &mut dyn Host,
    ) -> Result<(), BashError> {
        let stream = match self.pipeline_stream_redirections(&pipeline) {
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
        if stream.is_some() {
            remaining.next();
        }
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
        let [redirection] = sink.redirections.as_slice() else {
            return None;
        };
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
        Some((sink.redirections.clone(), arguments))
    }

    fn open_pipeline_stream(
        &mut self,
        redirections: &[Redirection],
        arguments: &str,
        host: &mut dyn Host,
    ) -> Result<PipelineStream, BashError> {
        host.consume_step(Engine::Bash, self.depth, "executing Bash command")?;
        let mut capacity = host.limits().max_pipe_buffer_bytes.min(4096);
        if let Some(limit) = host.limits().max_accounted_memory_bytes {
            let used = host
                .memory_budget()
                .map_or(0, emulator_core::memory::MemoryBudget::used);
            // Leave room for the producer's output and the consumer's write buffer.
            capacity = capacity.min((limit.saturating_sub(used) / 4).max(1));
        }
        let (reader, writer) = host.create_pipe(capacity, Engine::Bash, self.depth)?;
        let mut emulator = self.emulator.clone();
        let prepared = super::with_isolated_environment(host, |host| {
            emulator.prepare_redirections(&self.document, redirections, host, self.depth)
        })?;
        let sink = match prepared {
            Ok((_, output)) => {
                host.emit(
                    TraceEvent::new(
                        self.depth,
                        Engine::Bash,
                        EventKind::Command,
                        "emulating Bash command cat",
                    )
                    .with_data("arguments", arguments),
                );
                PipelineSink::Redirected(output)
            }
            Err(output) => PipelineSink::Failed(output),
        };
        Ok(PipelineStream {
            reader,
            writer,
            sink,
            pending: None,
            causes: Vec::new(),
            all_causes: Vec::new(),
            producer_finished: false,
        })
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
            Ok(false) => {
                pipeline.stream = Some(stream);
                active.repetition = Some(Repetition::Pipeline(pipeline));
                self.group = Some(active);
                Ok(false)
            }
            Err(error) => {
                stream.close(host);
                active.execution.cancel(host);
                self.emulator.pipe_causes = pipeline.previous_causes;
                self.failed = true;
                Err(error)
            }
            Ok(true) => {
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
    ) -> Result<bool, BashError> {
        if !self.producer_finished && self.pending.is_none() {
            self.producer_finished = execution.step(host)?.is_some();
            if self.producer_finished {
                // The pipeline uses the stage state, not its cached result copy.
                execution.result = None;
            }
            let mut output = execution.take_stream_stdout();
            self.causes = std::mem::take(&mut output.causes);
            if matches!(self.sink, PipelineSink::Redirected(_)) {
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
        Ok(self.producer_finished && self.pending.is_none())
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
        let reservation = host
            .memory_budget()
            .map(|budget| budget.reserve(read))
            .transpose()
            .map_err(|_| {
                host.record_resource_limit(
                    Engine::Bash,
                    depth,
                    "Bash pipeline memory limit reached",
                );
                HostError::MemoryLimit
            })?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(read).map_err(|_| {
            host.record_resource_limit(Engine::Bash, depth, "Bash pipeline memory limit reached");
            HostError::MemoryLimit
        })?;
        bytes.extend_from_slice(&buffer[..read]);
        let mut output = CommandOutput {
            raw_stdout: Some(bytes),
            causes: self.causes.clone(),
            ..CommandOutput::default()
        };
        if let PipelineSink::Redirected(redirections) = &mut self.sink {
            BashEmulator::write_output_redirections(redirections, &mut output, host, depth, false)?;
        }
        drop(reservation);
        if input.remaining().is_empty() {
            self.pending = None;
        }
        Ok(())
    }

    pub(super) fn close(self, host: &mut dyn Host) {
        if let PipelineSink::Redirected(redirections) = self.sink {
            redirections.close(host);
        }
    }
}
