use super::{
    ActiveGroup, BashEmulator, BashError, BashExecution, Command, CommandOutput, Host, Pipeline,
    PipelineConsumer, PipelineContinuation, PipelineProcess, PipelineSink, PipelineStream, Program,
    RedirectKind, Redirection, Repetition, WcMode,
};
use crate::pipeline::pipeline_stage_intent;
use emulator_core::memory::MemoryReservation;
use emulator_core::pipe::{PipeRead, PipeWrite};
use emulator_core::{Engine, EventKind, HostError, TraceEvent};

enum StreamStep {
    Buffered(CommandOutput),
    BufferedSink,
}

impl BashExecution {
    pub(super) fn pipeline_stream_redirections(
        &self,
        pipeline: &Pipeline,
    ) -> Option<(Vec<Redirection>, PipelineConsumer)> {
        let [producer, Command::Simple(sink)] = pipeline.commands.as_slice() else {
            return None;
        };
        if !self.can_stream_pipeline_producer(producer) {
            return None;
        }
        let literal = |word: &super::ast::Word| {
            let [span] = word.fragments.as_slice() else {
                return None;
            };
            self.document.source().get(span.start..span.end)
        };
        let (word, operands) = sink.words.split_first()?;
        let command = literal(word)?;
        let mut arguments = Vec::new();
        for operand in operands {
            arguments.push(literal(operand)?);
        }
        let argument_text = arguments.join(" ");
        let consumer = match command {
            "cat" if !self.emulator.runtime.functions.contains_key("cat") => {
                if arguments
                    .iter()
                    .enumerate()
                    .any(|(index, value)| *value != "-" && !(index == 0 && *value == "--"))
                {
                    return None;
                }
                PipelineConsumer::Cat {
                    arguments: argument_text,
                }
            }
            "wc" if !self.emulator.runtime.functions.contains_key("wc") => {
                let mode = match arguments.as_slice() {
                    ["-c"] => WcMode::Bytes,
                    ["-l"] => WcMode::Lines,
                    ["-w"] => WcMode::Words,
                    _ => return None,
                };
                PipelineConsumer::Wc {
                    mode,
                    arguments: argument_text,
                }
            }
            _ => return None,
        };
        if sink.redirections.len() > 2
            || [1, 2].into_iter().any(|fd| {
                sink.redirections
                    .iter()
                    .filter(|redirection| redirection.fd == fd)
                    .count()
                    > 1
            })
        {
            return None;
        }
        for redirection in &sink.redirections {
            if !matches!(redirection.fd, 1 | 2)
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
        Some((sink.redirections.clone(), consumer))
    }

    fn can_stream_pipeline_producer(&self, producer: &Command) -> bool {
        let mut pending = vec![(producer, false)];
        while let Some((command, in_loop)) = pending.pop() {
            match command {
                Command::Simple(command) => {
                    if !(self
                        .emulator
                        .can_stream_output_simple(&self.document, command)
                        || in_loop && self.can_stream_loop_control(command))
                    {
                        return false;
                    }
                }
                Command::Group { body, .. } => {
                    if !Self::push_stream_program(&mut pending, body, in_loop) {
                        return false;
                    }
                }
                Command::For { body, .. } | Command::ForArithmetic { body, .. } => {
                    if !Self::push_stream_program(&mut pending, body, true) {
                        return false;
                    }
                }
                Command::While {
                    condition, body, ..
                } => {
                    if !Self::push_stream_program(&mut pending, condition, false)
                        || !Self::push_stream_program(&mut pending, body, true)
                    {
                        return false;
                    }
                }
                Command::If {
                    branches,
                    else_body,
                } => {
                    for (condition, body) in branches {
                        if !Self::push_stream_program(&mut pending, condition, false)
                            || !Self::push_stream_program(&mut pending, body, in_loop)
                        {
                            return false;
                        }
                    }
                    if let Some(body) = else_body {
                        if !Self::push_stream_program(&mut pending, body, in_loop) {
                            return false;
                        }
                    }
                }
                Command::Case { arms, .. } => {
                    for arm in arms {
                        if !Self::push_stream_program(&mut pending, &arm.body, in_loop) {
                            return false;
                        }
                    }
                }
                Command::Redirected {
                    command,
                    redirections,
                } if self.can_stream_stderr_group(command, redirections) => {
                    pending.push((command, in_loop));
                }
                Command::Redirected {
                    command,
                    redirections,
                } if matches!(
                    command.as_ref(),
                    Command::Group { .. }
                        | Command::For { .. }
                        | Command::ForArithmetic { .. }
                        | Command::While { .. }
                        | Command::If { .. }
                        | Command::Case { .. }
                ) && redirections.iter().all(|redirection| {
                    redirection.fd == 0
                        && matches!(
                            redirection.kind,
                            RedirectKind::Input | RedirectKind::HereDoc | RedirectKind::HereString
                        )
                }) =>
                {
                    pending.push((command, in_loop));
                }
                Command::Arithmetic { .. } | Command::Conditional { .. } => {}
                _ => return false,
            }
        }
        true
    }

    fn can_stream_stderr_group(&self, command: &Command, redirections: &[Redirection]) -> bool {
        matches!(
            command,
            Command::Group { body, .. }
                if self.emulator.can_stream_output_group(&self.document, body)
        ) && redirections.iter().any(|redirection| redirection.fd == 2)
            && redirections.iter().all(|redirection| match redirection.fd {
                0 => matches!(
                    redirection.kind,
                    RedirectKind::Input | RedirectKind::HereDoc | RedirectKind::HereString
                ),
                2 => matches!(
                    redirection.kind,
                    RedirectKind::Output | RedirectKind::Append
                ),
                _ => false,
            })
    }

    fn can_stream_loop_control(&self, command: &super::SimpleCommand) -> bool {
        let Some([span]) = command
            .words
            .iter()
            .find(|word| !super::is_assignment_word(&self.document, word))
            .map(|word| word.fragments.as_slice())
        else {
            return false;
        };
        let Some(name) = self.document.source().get(span.start..span.end) else {
            return false;
        };
        matches!(name, "break" | "continue") && !self.emulator.runtime.functions.contains_key(name)
    }

    fn push_stream_program<'a>(
        pending: &mut Vec<(&'a Command, bool)>,
        body: &'a Program,
        in_loop: bool,
    ) -> bool {
        for item in &body.items {
            let [command] = item.pipeline.commands.as_slice() else {
                return false;
            };
            if item.background {
                return false;
            }
            pending.push((command, in_loop));
        }
        true
    }

    pub(super) fn open_pipeline_stream(
        &mut self,
        redirections: &[Redirection],
        consumer: PipelineConsumer,
        host: &mut dyn Host,
    ) -> Result<PipelineStream, BashError> {
        let (arguments, wc_mode) = match consumer {
            PipelineConsumer::Cat { arguments } => (arguments, None),
            PipelineConsumer::Wc { mode, arguments } => (arguments, Some(mode)),
        };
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
        let prepared = if redirections.is_empty() {
            None
        } else {
            let mut emulator = self.emulator.clone();
            Some(super::with_isolated_environment(host, |host| {
                emulator.prepare_redirections(&self.document, redirections, host, self.depth)
            })?)
        };
        let sink = if let Some(Err(output)) = prepared {
            PipelineSink::Failed(output)
        } else if let Some(mode) = wc_mode {
            let redirections = prepared.map(|result| {
                let Ok((_, output)) = result else {
                    unreachable!("failed redirection was handled")
                };
                Self::emit_stream_wc_command(host, self.depth, &arguments);
                output
            });
            PipelineSink::CountWc {
                count: 0,
                mode,
                word_counter: super::WcWordCounter::default(),
                arguments,
                redirections,
            }
        } else if redirections.iter().any(|redirection| redirection.fd == 1) {
            let Some(Ok((_, output))) = prepared else {
                unreachable!("stdout redirection was prepared")
            };
            Self::emit_stream_cat_command(host, self.depth, &arguments);
            PipelineSink::Redirected(output)
        } else {
            let reservation = host
                .memory_budget()
                .map(|budget| budget.reserve(0))
                .transpose();
            let Ok(reservation) = reservation else {
                if let Some(Ok((_, output))) = prepared {
                    output.close(host);
                }
                return Err(HostError::MemoryLimit.into());
            };
            let redirections = prepared.map(|result| {
                let Ok((_, output)) = result else {
                    unreachable!("failed redirection was handled")
                };
                Self::emit_stream_cat_command(host, self.depth, &arguments);
                output
            });
            PipelineSink::Captured {
                bytes: Vec::new(),
                reservation,
                arguments,
                redirections,
                buffered: None,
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

    fn emit_stream_wc_command(host: &mut dyn Host, depth: usize, arguments: &str) {
        host.emit(
            TraceEvent::new(
                depth,
                Engine::Bash,
                EventKind::Command,
                "emulating Bash command wc",
            )
            .with_data("arguments", arguments),
        );
    }

    fn take_stream_stdout(&mut self) -> CommandOutput {
        let mut output = Self::take_stdout(&mut self.aggregate);
        if let Some(group) = &mut self.group {
            let completed = match &mut group.repetition {
                Some(Repetition::For(repetition)) => Some(&mut repetition.output),
                Some(Repetition::While(repetition)) => Some(&mut repetition.output),
                Some(Repetition::Arithmetic(repetition)) => Some(&mut repetition.output),
                Some(Repetition::If(continuation)) => Some(&mut continuation.output),
                Some(Repetition::OutputGroup(output)) => Some(&mut output.output),
                _ => None,
            };
            if let Some(completed) = completed {
                let mut completed = Self::take_stdout(completed);
                output.append_stdout(&mut completed);
                output.causes.append(&mut completed.causes);
            }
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

    fn take_stdout(output: &mut CommandOutput) -> CommandOutput {
        CommandOutput {
            stdout: std::mem::take(&mut output.stdout),
            raw_stdout: output.raw_stdout.take(),
            causes: std::mem::take(&mut output.causes),
            ..CommandOutput::default()
        }
    }

    fn finish_captured_stream(
        bytes: &mut Vec<u8>,
        arguments: &str,
        redirections: &mut Option<super::OutputRedirections>,
        buffered: &mut Option<CommandOutput>,
        causes: &mut Vec<emulator_core::CausalEntity>,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, BashError> {
        if let Some(redirections) = redirections {
            BashEmulator::write_output_redirections(
                redirections,
                &mut CommandOutput::default(),
                host,
                depth,
                true,
            )?;
        } else {
            host.consume_step(Engine::Bash, depth, "executing Bash command")?;
            Self::emit_stream_cat_command(host, depth, arguments);
        }
        let output = if let Some(mut output) = buffered.take() {
            output.code = 0;
            output
        } else {
            let bytes = std::mem::take(bytes);
            CommandOutput {
                stdout: super::bytes_to_lines(&bytes),
                raw_stdout: Some(bytes),
                causes: std::mem::take(causes),
                ..CommandOutput::default()
            }
        };
        BashEmulator::emit_command_output(&output, host, depth);
        Ok(output)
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
        let step_producer = !stream.producer_finished && stream.pending.is_none();
        if step_producer && !pipeline.stage_process.enter(host) {
            return self.fail_streamed_pipeline(
                active,
                pipeline,
                stream,
                HostError::SchedulerState.into(),
                host,
            );
        }
        let result = if step_producer {
            stream.produce(&mut active.execution, host, self.depth)
        } else {
            Ok(None)
        };
        match result {
            Ok(Some(StreamStep::Buffered(mut output))) => {
                output.causes.append(&mut stream.all_causes);
                stream.close(host);
                active.execution.aggregate.append_stdout(&mut output);
                active.execution.aggregate.causes.append(&mut output.causes);
                active.execution.aggregate.causes.sort();
                active.execution.aggregate.causes.dedup();
                active.repetition = Some(Repetition::Pipeline(pipeline));
                self.finish_pipeline_stage(active, host)
            }
            Ok(Some(StreamStep::BufferedSink)) => {
                self.finish_buffered_stream_sink(active, pipeline, stream, host)
            }
            Err(error) => self.fail_streamed_pipeline(active, pipeline, stream, error, host),
            Ok(None) => {
                if step_producer {
                    if stream.producer_finished {
                        if !pipeline
                            .stage_process
                            .finish(host, Some(active.execution.aggregate.code))
                        {
                            return self.fail_streamed_pipeline(
                                active,
                                pipeline,
                                stream,
                                HostError::SchedulerState.into(),
                                host,
                            );
                        }
                    } else if !pipeline.stage_process.suspend(host) {
                        return self.fail_streamed_pipeline(
                            active,
                            pipeline,
                            stream,
                            HostError::SchedulerState.into(),
                            host,
                        );
                    }
                }

                if stream.pending.is_some() || stream.producer_finished {
                    if let Err(error) =
                        self.ensure_stream_sink_process(&mut pipeline, &active, host)
                    {
                        return self.fail_streamed_pipeline(active, pipeline, stream, error, host);
                    }
                    if !pipeline.stream_sink_process.enter(host) {
                        return self.fail_streamed_pipeline(
                            active,
                            pipeline,
                            stream,
                            HostError::SchedulerState.into(),
                            host,
                        );
                    }
                    if let Err(error) = stream.transfer(host, self.depth) {
                        return self.fail_streamed_pipeline(active, pipeline, stream, error, host);
                    }
                    if stream.producer_finished && stream.pending.is_none() {
                        return self.finish_streamed_pipeline(active, pipeline, stream, host);
                    }
                    if !pipeline.stream_sink_process.suspend(host) {
                        return self.fail_streamed_pipeline(
                            active,
                            pipeline,
                            stream,
                            HostError::SchedulerState.into(),
                            host,
                        );
                    }
                }
                pipeline.stream = Some(stream);
                active.repetition = Some(Repetition::Pipeline(pipeline));
                self.group = Some(active);
                Ok(false)
            }
        }
    }

    fn finish_buffered_stream_sink(
        &mut self,
        active: ActiveGroup,
        mut pipeline: PipelineContinuation,
        stream: PipelineStream,
        host: &mut dyn Host,
    ) -> Result<bool, BashError> {
        if !pipeline
            .stage_process
            .finish(host, Some(active.execution.aggregate.code))
        {
            return self.fail_streamed_pipeline(
                active,
                pipeline,
                stream,
                HostError::SchedulerState.into(),
                host,
            );
        }
        if let Err(error) = self.ensure_stream_sink_process(&mut pipeline, &active, host) {
            return self.fail_streamed_pipeline(active, pipeline, stream, error, host);
        }
        if !pipeline.stream_sink_process.enter(host) {
            return self.fail_streamed_pipeline(
                active,
                pipeline,
                stream,
                HostError::SchedulerState.into(),
                host,
            );
        }
        self.finish_streamed_pipeline(active, pipeline, stream, host)
    }

    fn ensure_stream_sink_process(
        &self,
        pipeline: &mut PipelineContinuation,
        active: &ActiveGroup,
        host: &mut dyn Host,
    ) -> Result<(), BashError> {
        if pipeline.stream_sink_process.is_unregistered() {
            let command = pipeline
                .remaining
                .as_slice()
                .first()
                .ok_or(HostError::SchedulerState)?;
            let intent = pipeline_stage_intent(
                &self.document,
                command,
                pipeline.stage.saturating_add(1),
                self.depth,
                &active.execution.emulator,
            );
            pipeline.stream_sink_process = PipelineProcess::register(host, &intent)?;
        }
        Ok(())
    }

    fn finish_streamed_pipeline(
        &mut self,
        active: ActiveGroup,
        mut pipeline: PipelineContinuation,
        mut stream: PipelineStream,
        host: &mut dyn Host,
    ) -> Result<bool, BashError> {
        let mut output = match Self::finish_stream_sink(&mut stream, host, self.depth) {
            Ok(output) => output,
            Err(error) => {
                return self.fail_streamed_pipeline(active, pipeline, stream, error, host)
            }
        };
        stream.close(host);
        if !pipeline.stream_sink_process.finish(host, Some(output.code)) {
            self.failed = true;
            return Err(HostError::SchedulerState.into());
        }
        let mut stage = *active.execution;
        self.emulator.stdin = stage.emulator.stdin;
        let mut stderr = pipeline.stderr;
        stderr.append_stderr(&mut stage.aggregate);
        stderr.append_stderr(&mut output);
        output.stderr = stderr.stderr;
        output.raw_stderr = stderr.raw_stderr;
        self.emulator.pipe_causes = pipeline.previous_causes;
        if active.negated {
            output.code = i32::from(output.code == 0);
        }
        self.accept_output(output);
        Ok(true)
    }

    fn finish_stream_sink(
        stream: &mut PipelineStream,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, BashError> {
        match &mut stream.sink {
            PipelineSink::Redirected(redirections) => {
                let mut output = CommandOutput {
                    causes: std::mem::take(&mut stream.all_causes),
                    ..CommandOutput::default()
                };
                BashEmulator::write_output_redirections(
                    redirections,
                    &mut output,
                    host,
                    depth,
                    true,
                )?;
                Ok(output)
            }
            PipelineSink::Captured {
                bytes,
                arguments,
                redirections,
                buffered,
                ..
            } => Self::finish_captured_stream(
                bytes,
                arguments,
                redirections,
                buffered,
                &mut stream.all_causes,
                host,
                depth,
            ),
            PipelineSink::CountWc {
                count,
                word_counter,
                arguments,
                redirections,
                ..
            } => {
                let trailing_words = word_counter.finish();
                let Some(count) = count.checked_add(trailing_words) else {
                    host.record_resource_limit(Engine::Bash, depth, "wc count overflow");
                    return Err(HostError::DiskFull.into());
                };
                let (stdout, _reservation) = PipelineStream::format_wc_count(count, host, depth)?;
                let mut output = CommandOutput {
                    stdout,
                    causes: std::mem::take(&mut stream.all_causes),
                    ..CommandOutput::default()
                };
                if let Some(redirections) = redirections {
                    BashEmulator::write_output_redirections(
                        redirections,
                        &mut output,
                        host,
                        depth,
                        true,
                    )?;
                } else {
                    Self::emit_stream_wc_command(host, depth, arguments);
                    BashEmulator::emit_command_output(&output, host, depth);
                }
                Ok(output)
            }
            PipelineSink::Failed(output) => Ok(std::mem::take(output)),
        }
    }

    fn fail_streamed_pipeline(
        &mut self,
        active: ActiveGroup,
        mut pipeline: PipelineContinuation,
        stream: PipelineStream,
        error: BashError,
        host: &mut dyn Host,
    ) -> Result<bool, BashError> {
        stream.close(host);
        if pipeline.stream_sink_process.is_running()
            && !pipeline.stream_sink_process.interrupt(host)
        {
            self.failed = true;
            return Err(HostError::SchedulerState.into());
        }
        if pipeline.stage_process.is_running() && !pipeline.stage_process.interrupt(host) {
            self.failed = true;
            return Err(HostError::SchedulerState.into());
        }
        if !pipeline.stream_sink_process.interrupt(host) || !pipeline.stage_process.interrupt(host)
        {
            self.failed = true;
            return Err(HostError::SchedulerState.into());
        }
        active.execution.cancel(host);
        self.emulator.pipe_causes = pipeline.previous_causes;
        self.failed = true;
        Err(error)
    }
}

impl PipelineStream {
    fn produce(
        &mut self,
        execution: &mut BashExecution,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<StreamStep>, BashError> {
        if !self.producer_finished && self.pending.is_none() {
            self.producer_finished = execution.step(host)?.is_some();
            if self.producer_finished {
                // The pipeline uses the stage state, not its cached result copy.
                execution.result = None;
            }
            let mut output = execution.take_stream_stdout();
            if self.needs_buffered_fallback(&output, host) {
                if let PipelineSink::Captured {
                    redirections: Some(_),
                    buffered,
                    ..
                } = &mut self.sink
                {
                    *buffered = Some(output);
                    return Ok(Some(StreamStep::BufferedSink));
                }
                return Ok(Some(StreamStep::Buffered(output)));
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
        Ok(None)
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
            PipelineSink::CountWc {
                count,
                mode,
                word_counter,
                ..
            } => {
                let increment = match mode {
                    WcMode::Bytes => read,
                    WcMode::Lines => count_newlines(&buffer[..read]),
                    WcMode::Words => word_counter.count_words(&buffer[..read]),
                };
                let Some(total) = count.checked_add(increment) else {
                    host.record_resource_limit(Engine::Bash, depth, "wc count overflow");
                    return Err(HostError::DiskFull.into());
                };
                *count = total;
            }
            PipelineSink::Failed(_) => return Err(HostError::SchedulerState.into()),
        }
        if input.remaining().is_empty() {
            self.pending = None;
        }
        Ok(())
    }

    fn format_wc_count(
        count: usize,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<(Vec<String>, Option<MemoryReservation>), BashError> {
        let mut digits = [0; 20];
        let mut start = digits.len();
        let mut value = count;
        loop {
            start -= 1;
            digits[start] = b'0'
                + u8::try_from(value % 10).expect("remainder of division by ten fits in a digit");
            value /= 10;
            if value == 0 {
                break;
            }
        }

        let line_len = digits.len() - start;
        let required = std::mem::size_of::<String>()
            .checked_add(line_len)
            .ok_or_else(|| Self::wc_output_memory_error(host, depth))?;
        let mut reservation = None;
        Self::reserve_wc_output_memory(&mut reservation, required, host, depth)?;

        let mut stdout = Vec::new();
        stdout
            .try_reserve_exact(1)
            .map_err(|_| Self::wc_output_memory_error(host, depth))?;
        let mut line = String::new();
        line.try_reserve_exact(line_len)
            .map_err(|_| Self::wc_output_memory_error(host, depth))?;
        let actual = stdout
            .capacity()
            .checked_mul(std::mem::size_of::<String>())
            .and_then(|bytes| bytes.checked_add(line.capacity()))
            .ok_or_else(|| Self::wc_output_memory_error(host, depth))?;
        if actual > required {
            Self::reserve_wc_output_memory(&mut reservation, actual - required, host, depth)?;
        }
        line.push_str(
            std::str::from_utf8(&digits[start..]).expect("wc byte count digits are valid UTF-8"),
        );
        stdout.push(line);
        Ok((stdout, reservation))
    }

    fn reserve_wc_output_memory(
        reservation: &mut Option<MemoryReservation>,
        additional: usize,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<(), HostError> {
        if additional == 0 {
            return Ok(());
        }
        if let Some(reservation) = reservation {
            reservation
                .grow(additional)
                .map_err(|_| Self::wc_output_memory_error(host, depth))?;
        } else if let Some(budget) = host.memory_budget() {
            *reservation = Some(
                budget
                    .reserve(additional)
                    .map_err(|_| Self::wc_output_memory_error(host, depth))?,
            );
        }
        Ok(())
    }

    fn wc_output_memory_error(host: &mut dyn Host, depth: usize) -> HostError {
        host.record_resource_limit(Engine::Bash, depth, "wc output memory limit reached");
        HostError::MemoryLimit
    }

    fn memory_error(host: &mut dyn Host, depth: usize) -> HostError {
        host.record_resource_limit(Engine::Bash, depth, "Bash pipeline memory limit reached");
        HostError::MemoryLimit
    }

    pub(super) fn close(self, host: &mut dyn Host) {
        match self.sink {
            PipelineSink::Redirected(redirections)
            | PipelineSink::Captured {
                redirections: Some(redirections),
                ..
            }
            | PipelineSink::CountWc {
                redirections: Some(redirections),
                ..
            } => redirections.close(host),
            PipelineSink::Captured {
                redirections: None, ..
            }
            | PipelineSink::CountWc {
                redirections: None, ..
            }
            | PipelineSink::Failed(_) => {}
        }
    }
}

impl super::WcWordCounter {
    fn count_words(&mut self, bytes: &[u8]) -> usize {
        let mut combined = [0; 4099];
        let len = self.pending_len + bytes.len();
        combined[..self.pending_len].copy_from_slice(&self.pending[..self.pending_len]);
        combined[self.pending_len..len].copy_from_slice(bytes);
        self.pending_len = 0;

        let mut cursor = 0;
        let mut words = 0;
        while cursor < len {
            match std::str::from_utf8(&combined[cursor..len]) {
                Ok(text) => {
                    words += self.count_text_words(text);
                    break;
                }
                Err(error) => {
                    let valid = error.valid_up_to();
                    if valid > 0 {
                        let text = std::str::from_utf8(&combined[cursor..cursor + valid])
                            .expect("UTF-8 validation returned a valid prefix");
                        words += self.count_text_words(text);
                        cursor += valid;
                    }
                    if let Some(invalid) = error.error_len() {
                        words += self.count_character('\u{fffd}');
                        cursor += invalid;
                    } else {
                        let pending_len = len - cursor;
                        self.pending[..pending_len].copy_from_slice(&combined[cursor..len]);
                        self.pending_len = pending_len;
                        break;
                    }
                }
            }
        }
        words
    }

    fn finish(&mut self) -> usize {
        if self.pending_len == 0 {
            return 0;
        }
        self.pending_len = 0;
        self.count_character('\u{fffd}')
    }

    fn count_text_words(&mut self, text: &str) -> usize {
        text.chars()
            .map(|character| self.count_character(character))
            .sum()
    }

    fn count_character(&mut self, character: char) -> usize {
        if character.is_whitespace() {
            self.in_word = false;
            0
        } else if self.in_word {
            0
        } else {
            self.in_word = true;
            1
        }
    }
}

// Pipe reads are capped at 4096 bytes, so avoid adding a separate byte-scan dependency.
#[allow(clippy::naive_bytecount)]
fn count_newlines(bytes: &[u8]) -> usize {
    bytes.iter().filter(|byte| **byte == b'\n').count()
}
