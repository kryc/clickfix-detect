use super::{
    ast, batch_call_candidate, emit_group_command, plain_batch_call, render_core, syntax,
    unquote_and_unescape, BatchAction, BatchCallCandidate, BatchCallStart, BatchContinuation,
    BatchResume, ChainOperator, CmdEmulator, CmdError, Command, CommandKind, CommandOutput, Engine,
    EventKind, GroupTrace, Host, ParsedDocument, PendingBatchCall, PipeInput, Program,
    SecondBatchExpansion, TraceEvent, VecDeque,
};

impl CmdEmulator {
    /// Executes batch lines until the call stack drops below `floor`.
    pub(super) fn run_batch_frames(
        &mut self,
        host: &mut dyn Host,
        floor: usize,
    ) -> Result<CommandOutput, CmdError> {
        let mut result = CommandOutput {
            code: if floor == 0 {
                0
            } else {
                self.runtime.error_level
            },
            ..CommandOutput::default()
        };
        let mut pending = Vec::new();
        while let Some(context) = self.batch.as_ref() {
            if context.call_depth() < floor {
                break;
            }
            if context.pc >= context.lines.len() {
                if context.call_depth() == 0 {
                    break;
                }
                self.batch
                    .as_mut()
                    .expect("batch context exists")
                    .return_from_call();
                self.finish_plain_batch_calls(&mut pending, &mut result, host)?;
                if result.exited {
                    break;
                }
                continue;
            }
            let execution_depth = context.depth.saturating_add(context.call_depth());
            host.consume_step(
                Engine::Cmd,
                execution_depth,
                "executing batch program counter",
            )?;
            let line = context.lines[context.pc].clone();
            self.batch.as_mut().expect("batch context exists").pc += 1;
            let trimmed = line.source().trim();
            if trimmed.is_empty() || line.is_non_executable() {
                continue;
            }
            let chained = self.start_continuable_batch_call(
                &line,
                line.program(),
                execution_depth,
                &mut result,
                &mut pending,
                host,
            )?;
            let started = if matches!(chained, BatchCallStart::NotHandled) {
                self.start_plain_batch_call(
                    &line,
                    execution_depth,
                    (result.stdout.len(), result.stderr.len()),
                    &mut pending,
                    host,
                )?
            } else {
                chained
            };
            let line_output = match started {
                BatchCallStart::Started => continue,
                BatchCallStart::Completed(output) => {
                    self.runtime.error_level = output.code;
                    output
                }
                BatchCallStart::NotHandled => {
                    self.execute_program(&line, line.program(), host, execution_depth)?
                }
            };
            result.stdout.extend(line_output.stdout);
            result.stderr.extend(line_output.stderr);
            result.code = line_output.code;
            result.exited = line_output.exited;
            let action = self
                .batch
                .as_mut()
                .expect("batch context exists")
                .action
                .take();
            self.apply_batch_action(action, &mut result);
            self.finish_plain_batch_calls(&mut pending, &mut result, host)?;
            if result.exited {
                break;
            }
        }
        Ok(result)
    }

    fn start_continuable_batch_call(
        &mut self,
        document: &ParsedDocument,
        program: &Program,
        depth: usize,
        result: &mut CommandOutput,
        pending: &mut Vec<PendingBatchCall>,
        host: &mut dyn Host,
    ) -> Result<BatchCallStart, CmdError> {
        let piped = self.start_piped_batch_call(document, program, depth, result, pending, host)?;
        if !matches!(piped, BatchCallStart::NotHandled) {
            return Ok(piped);
        }
        let prefix =
            self.start_call_before_pipeline(document, program, depth, result, pending, host)?;
        if !matches!(prefix, BatchCallStart::NotHandled) {
            return Ok(prefix);
        }
        self.start_chained_batch_call(document, program, depth, result, pending, host)
    }

    fn start_call_before_pipeline(
        &mut self,
        document: &ParsedDocument,
        program: &Program,
        depth: usize,
        result: &mut CommandOutput,
        pending: &mut Vec<PendingBatchCall>,
        host: &mut dyn Host,
    ) -> Result<BatchCallStart, CmdError> {
        let parts = &program.parts;
        if parts.len() < 3
            || parts[0].operator != ChainOperator::Always
            || parts[1].operator == ChainOperator::Pipe
            || !parts
                .iter()
                .any(|part| part.operator == ChainOperator::Pipe)
        {
            return Ok(BatchCallStart::NotHandled);
        }
        let Some(candidate) = batch_call_candidate(document, &parts[0].command) else {
            return Ok(BatchCallStart::NotHandled);
        };
        if render_core(document, candidate.call).contains(['%', '!'])
            || !self.batch_call_has_label(document, candidate.call)
            || candidate.operator != ChainOperator::Always
            || candidate.prelude.as_ref().is_some_and(|prelude| {
                prelude.parts.iter().any(|part| {
                    !matches!(&part.command.kind, CommandKind::Simple { command, .. }
                        if unquote_and_unescape(document.text(*command)).eq_ignore_ascii_case("echo"))
                })
            })
        {
            return Ok(BatchCallStart::NotHandled);
        }
        let started = if candidate.groups.is_empty() {
            let call = ParsedDocument::parse(&render_core(document, candidate.call));
            self.start_plain_batch_call(
                &call,
                depth,
                (result.stdout.len(), result.stderr.len()),
                pending,
                host,
            )?
        } else {
            self.start_chained_batch_call(
                document,
                &Program {
                    parts: parts[..1].to_vec(),
                },
                depth,
                result,
                pending,
                host,
            )?
        };
        if matches!(started, BatchCallStart::Started) {
            pending
                .last_mut()
                .expect("pending call exists")
                .continuations
                .push_back(BatchResume::Program(BatchContinuation {
                    document: document.clone(),
                    program: Program {
                        parts: parts[1..].to_vec(),
                    },
                    depth,
                }));
        }
        Ok(started)
    }

    fn start_piped_batch_call(
        &mut self,
        document: &ParsedDocument,
        program: &Program,
        depth: usize,
        result: &mut CommandOutput,
        pending: &mut Vec<PendingBatchCall>,
        host: &mut dyn Host,
    ) -> Result<BatchCallStart, CmdError> {
        let mut parts = program.parts.as_slice();
        loop {
            let Some((pipeline_start, call_index, end)) =
                self.find_pipeline_call(document, parts, host)
            else {
                if parts.len() == program.parts.len() {
                    return Ok(BatchCallStart::NotHandled);
                }
                return self
                    .finish_skipped_pipelines(document, parts, depth, result, pending, host);
            };
            let command = &parts[call_index].command;
            let mut prefix =
                self.execute_program_parts(document, &parts[..pipeline_start], host, depth)?;
            if prefix.exited || self.has_batch_action() {
                return Ok(BatchCallStart::Completed(prefix));
            }
            if !Self::chain_operator_runs(parts[pipeline_start].operator, prefix.code) {
                Self::append_command_output(result, prefix);
                parts = &parts[end..];
                continue;
            }
            let mut prelude = if call_index == pipeline_start {
                CommandOutput::default()
            } else {
                self.execute_program_parts(
                    document,
                    &parts[pipeline_start..call_index],
                    host,
                    depth,
                )?
            };
            if prelude.exited || self.has_batch_action() {
                Self::append_command_output(&mut prefix, prelude);
                return Ok(BatchCallStart::Completed(prefix));
            }
            let previous_pipe = (call_index > pipeline_start)
                .then(|| PipeInput::from_output(std::mem::take(&mut prelude.stdout), host, depth))
                .transpose()?
                .map(|pipe| self.pipe_input.replace(pipe));
            let call = ParsedDocument::parse(&render_core(document, command));
            let started = self.start_plain_batch_call(
                &call,
                depth,
                (
                    result.stdout.len() + prefix.stdout.len(),
                    result.stderr.len() + prefix.stderr.len() + prelude.stderr.len(),
                ),
                pending,
                host,
            );
            if !matches!(started, Ok(BatchCallStart::Started)) {
                if let Some(previous) = previous_pipe {
                    self.pipe_input = previous;
                }
                return started.map(|start| match start {
                    BatchCallStart::Completed(mut output) => {
                        prelude.stderr.append(&mut output.stderr);
                        output.stderr = prelude.stderr;
                        Self::append_command_output(&mut prefix, output);
                        BatchCallStart::Completed(prefix)
                    }
                    other => other,
                });
            }
            result.stdout.extend(prefix.stdout);
            result.stderr.extend(prefix.stderr);
            result.stderr.extend(prelude.stderr);
            if let Ok(BatchCallStart::Started) = started {
                let pending = pending.last_mut().expect("pending call exists");
                if call_index + 1 < end {
                    pending.continuations.push_back(BatchResume::Pipe(
                        BatchContinuation {
                            document: document.clone(),
                            program: Program {
                                parts: parts[call_index + 1..end].to_vec(),
                            },
                            depth,
                        },
                        result.stdout.len(),
                    ));
                }
                if let Some(previous) = previous_pipe {
                    pending
                        .continuations
                        .push_back(BatchResume::RestorePipe(previous));
                }
                pending
                    .continuations
                    .push_back(BatchResume::Program(BatchContinuation {
                        document: document.clone(),
                        program: Program {
                            parts: parts[end..].to_vec(),
                        },
                        depth,
                    }));
            }
            return Ok(BatchCallStart::Started);
        }
    }

    fn finish_skipped_pipelines(
        &mut self,
        document: &ParsedDocument,
        parts: &[ast::ChainPart],
        depth: usize,
        result: &mut CommandOutput,
        pending: &mut Vec<PendingBatchCall>,
        host: &mut dyn Host,
    ) -> Result<BatchCallStart, CmdError> {
        let remaining = Program {
            parts: parts.to_vec(),
        };
        let prefix =
            self.start_call_before_pipeline(document, &remaining, depth, result, pending, host)?;
        if !matches!(prefix, BatchCallStart::NotHandled) {
            return Ok(prefix);
        }
        let chained =
            self.start_chained_batch_call(document, &remaining, depth, result, pending, host)?;
        if matches!(chained, BatchCallStart::NotHandled) {
            self.execute_program(document, &remaining, host, depth)
                .map(BatchCallStart::Completed)
        } else {
            Ok(chained)
        }
    }

    fn find_pipeline_call(
        &self,
        document: &ParsedDocument,
        parts: &[ast::ChainPart],
        host: &dyn Host,
    ) -> Option<(usize, usize, usize)> {
        let start = parts
            .windows(2)
            .position(|window| window[1].operator == ChainOperator::Pipe)?;
        if !Self::pipeline_stages_supported(document, &parts[..start], usize::MAX) {
            return None;
        }
        let end = parts[start + 1..]
            .iter()
            .position(|part| part.operator != ChainOperator::Pipe)
            .map_or(parts.len(), |index| index + start + 1);
        let relative = parts[start..end]
            .iter()
            .position(|part| batch_call_candidate(document, &part.command).is_some())?;
        let index = start + relative;
        let command = &parts[index].command;
        let candidate = batch_call_candidate(document, command)?;
        let expanded = render_core(document, command).contains(['%', '!']);
        let safe_expansion = expanded
            && parts[..index].iter().all(|part| {
                part.command.group.is_none()
                    && part.command.redirections.is_empty()
                    && !render_core(document, &part.command).contains(['%', '!'])
                    && matches!(&part.command.kind, CommandKind::Simple { command, .. }
                        if unquote_and_unescape(document.text(*command)).eq_ignore_ascii_case("echo"))
            })
            && self.safe_pipeline_call_arguments(document, candidate.call, host);
        if !candidate.groups.is_empty()
            || (expanded && !safe_expansion)
            || (!safe_expansion && !self.batch_call_has_label(document, candidate.call))
            || !self.pipeline_call_stages_supported(
                document,
                &parts[start..end],
                safe_expansion.then_some(relative),
            )
        {
            return None;
        }
        Some((start, index, end))
    }

    fn pipeline_stages_supported(
        document: &ParsedDocument,
        parts: &[ast::ChainPart],
        call_index: usize,
    ) -> bool {
        parts.iter().enumerate().all(|(index, part)| {
            index == call_index
                || (part.command.group.is_none()
                    && matches!(&part.command.kind, CommandKind::Simple { command, .. }
                        if !unquote_and_unescape(document.text(*command)).eq_ignore_ascii_case("call")))
        })
    }

    fn pipeline_call_stages_supported(
        &self,
        document: &ParsedDocument,
        parts: &[ast::ChainPart],
        safe_expansion_index: Option<usize>,
    ) -> bool {
        parts.iter().enumerate().all(|(index, part)| {
            if part.command.group.is_some() {
                return false;
            }
            let CommandKind::Simple { command, .. } = &part.command.kind else {
                return false;
            };
            if !unquote_and_unescape(document.text(*command)).eq_ignore_ascii_case("call") {
                return true;
            }
            batch_call_candidate(document, &part.command).is_some_and(|candidate| {
                candidate.groups.is_empty()
                    && (Some(index) == safe_expansion_index
                        || (!render_core(document, candidate.call).contains(['%', '!'])
                            && self.batch_call_has_label(document, candidate.call)))
            })
        })
    }

    fn safe_pipeline_call_arguments(
        &self,
        document: &ParsedDocument,
        command: &Command,
        host: &dyn Host,
    ) -> bool {
        let CommandKind::Simple { arguments, .. } = &command.kind else {
            return false;
        };
        let Some((label, arguments)) = arguments.split_first() else {
            return false;
        };
        let Some(batch) = &self.batch else {
            return false;
        };
        let Some(label) = document.text(*label).strip_prefix(':') else {
            return false;
        };
        let label = if label.contains(['%', '!']) {
            let Some(value) = self.safe_pipeline_variable(label, host) else {
                return false;
            };
            value
        } else {
            label.to_owned()
        };
        if !batch.labels.contains_key(&label.to_ascii_lowercase()) {
            return false;
        }
        arguments.iter().all(|argument| {
            let argument = document.text(*argument);
            if !argument.contains(['%', '!']) {
                return true;
            }
            self.safe_pipeline_variable(argument, host).is_some()
        })
    }

    fn safe_pipeline_variable(&self, expression: &str, host: &dyn Host) -> Option<String> {
        let value = if let Some(digit) = expression.strip_prefix('%').filter(|s| s.len() == 1) {
            let index = digit.chars().next()?.to_digit(10)?;
            self.batch.as_ref()?.argument(index as usize)
        } else {
            let name = expression.strip_prefix('%')?.strip_suffix('%')?;
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                || name.as_bytes()[0].is_ascii_digit()
                || ["CD", "ERRORLEVEL", "RANDOM", "DATE", "TIME"]
                    .iter()
                    .any(|special| name.eq_ignore_ascii_case(special))
                || self
                    .loop_variables
                    .contains_key(&name.chars().next()?.to_ascii_uppercase())
            {
                return None;
            }
            host.environment(name)?.to_owned()
        };
        (!value.is_empty() && value.bytes().all(|byte| byte.is_ascii_alphanumeric()))
            .then_some(value)
    }

    fn execute_program_parts(
        &mut self,
        document: &ParsedDocument,
        parts: &[ast::ChainPart],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, CmdError> {
        self.execute_program(
            document,
            &Program {
                parts: parts.to_vec(),
            },
            host,
            depth,
        )
    }

    fn start_chained_batch_call(
        &mut self,
        document: &ParsedDocument,
        program: &Program,
        depth: usize,
        result: &mut CommandOutput,
        pending: &mut Vec<PendingBatchCall>,
        host: &mut dyn Host,
    ) -> Result<BatchCallStart, CmdError> {
        let parts = &program.parts;
        if parts.is_empty()
            || parts
                .iter()
                .any(|part| part.operator == ChainOperator::Pipe)
        {
            return Ok(BatchCallStart::NotHandled);
        }
        let is_call =
            |part: &ast::ChainPart| batch_call_candidate(document, &part.command).is_some();
        if self.has_unresolved_grouped_call(document, parts) {
            return Ok(BatchCallStart::NotHandled);
        }
        if !parts.iter().any(is_call) {
            return Ok(BatchCallStart::NotHandled);
        }
        let mut output = CommandOutput {
            code: self.runtime.error_level,
            ..CommandOutput::default()
        };
        let mut offset = 0;
        while offset < parts.len() {
            let next_call = parts[offset..].iter().position(is_call);
            let end = next_call.map_or(parts.len(), |index| offset + index);
            let prelude = self.execute_program(
                document,
                &Program {
                    parts: parts[offset..end].to_vec(),
                },
                host,
                depth,
            )?;
            Self::append_command_output(&mut output, prelude);
            if output.exited || self.has_batch_action() || next_call.is_none() {
                break;
            }
            let part = &parts[end];
            offset = end + 1;
            if !Self::chain_operator_runs(part.operator, output.code) {
                continue;
            }
            let candidate =
                batch_call_candidate(document, &part.command).expect("selected call exists");
            let group = GroupTrace {
                depth,
                count: candidate.groups.len(),
                stdout_start: output.stdout.len(),
                stderr_start: output.stderr.len(),
            };
            if !self.prepare_grouped_batch_call(document, &candidate, &group, &mut output, host)? {
                break;
            }
            if !Self::chain_operator_runs(candidate.operator, output.code) {
                self.finish_skipped_group_call(document, &candidate, &group, &mut output, host)?;
                if output.exited || self.has_batch_action() {
                    break;
                }
                continue;
            }
            let call_document = ParsedDocument::parse(&render_core(document, candidate.call));
            match self.start_plain_batch_call(
                &call_document,
                depth.saturating_add(group.count),
                (
                    result.stdout.len() + output.stdout.len(),
                    result.stderr.len() + output.stderr.len(),
                ),
                pending,
                host,
            )? {
                BatchCallStart::Started => {
                    let group_traces =
                        group.pending_traces((result.stdout.len(), result.stderr.len()));
                    result.stdout.extend(output.stdout);
                    result.stderr.extend(output.stderr);
                    result.code = output.code;
                    let pending = pending.last_mut().expect("pending call exists");
                    Self::set_batch_continuations(
                        pending,
                        candidate.postlude,
                        &group,
                        group_traces,
                        document,
                        &parts[offset..],
                    );
                    return Ok(BatchCallStart::Started);
                }
                BatchCallStart::Completed(call_output) => {
                    self.runtime.error_level = call_output.code;
                    Self::append_command_output(&mut output, call_output);
                    Self::emit_group_output(&output, &group, host)?;
                    if output.exited || self.has_batch_action() {
                        break;
                    }
                }
                BatchCallStart::NotHandled => unreachable!("selected call must be handled"),
            }
        }
        Ok(BatchCallStart::Completed(output))
    }

    fn chain_operator_runs(operator: ChainOperator, code: i32) -> bool {
        match operator {
            ChainOperator::Always | ChainOperator::Pipe => true,
            ChainOperator::OnSuccess => code == 0,
            ChainOperator::OnFailure => code != 0,
        }
    }

    fn append_command_output(output: &mut CommandOutput, next: CommandOutput) {
        output.stdout.extend(next.stdout);
        output.stderr.extend(next.stderr);
        output.code = next.code;
        output.exited = next.exited;
    }

    fn has_unresolved_grouped_call(
        &self,
        document: &ParsedDocument,
        parts: &[ast::ChainPart],
    ) -> bool {
        parts.iter().any(|part| {
            batch_call_candidate(document, &part.command).is_some_and(|candidate| {
                candidate.postlude.is_some() && !self.batch_call_has_label(document, candidate.call)
            })
        })
    }

    fn set_batch_continuations(
        pending: &mut PendingBatchCall,
        postlude: Option<Program>,
        group: &GroupTrace,
        group_traces: Vec<(usize, usize, usize)>,
        document: &ParsedDocument,
        remaining: &[ast::ChainPart],
    ) {
        if let Some(program) = postlude {
            pending
                .continuations
                .push_back(BatchResume::Program(BatchContinuation {
                    document: document.clone(),
                    program,
                    depth: group.depth.saturating_add(group.count),
                }));
        }
        pending
            .continuations
            .push_back(BatchResume::GroupTraces(group_traces));
        pending
            .continuations
            .push_back(BatchResume::Program(BatchContinuation {
                document: document.clone(),
                program: Program {
                    parts: remaining.to_vec(),
                },
                depth: group.depth,
            }));
    }

    fn batch_call_has_label(&self, document: &ParsedDocument, command: &Command) -> bool {
        let CommandKind::Simple { arguments, .. } = &command.kind else {
            return false;
        };
        arguments
            .first()
            .and_then(|argument| document.text(*argument).strip_prefix(':'))
            .is_some_and(|label| {
                self.batch
                    .as_ref()
                    .is_some_and(|batch| batch.labels.contains_key(&label.to_ascii_lowercase()))
            })
    }

    fn prepare_grouped_batch_call(
        &mut self,
        document: &ParsedDocument,
        candidate: &BatchCallCandidate<'_>,
        group: &GroupTrace,
        output: &mut CommandOutput,
        host: &mut dyn Host,
    ) -> Result<bool, CmdError> {
        for (index, command) in candidate.groups.iter().enumerate() {
            emit_group_command(document, command, host, group.depth.saturating_add(index))?;
        }
        if let Some(prelude) = &candidate.prelude {
            let prelude = self.execute_program(
                document,
                prelude,
                host,
                group.depth.saturating_add(group.count),
            )?;
            output.stdout.extend(prelude.stdout);
            output.stderr.extend(prelude.stderr);
            output.code = prelude.code;
            output.exited = prelude.exited;
            if output.exited || self.has_batch_action() {
                Self::emit_group_output(output, group, host)?;
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn finish_skipped_group_call(
        &mut self,
        document: &ParsedDocument,
        candidate: &BatchCallCandidate<'_>,
        group: &GroupTrace,
        output: &mut CommandOutput,
        host: &mut dyn Host,
    ) -> Result<(), CmdError> {
        if let Some(postlude) = &candidate.postlude {
            let postlude = self.execute_program(
                document,
                postlude,
                host,
                group.depth.saturating_add(group.count),
            )?;
            output.stdout.extend(postlude.stdout);
            output.stderr.extend(postlude.stderr);
            output.code = postlude.code;
            output.exited = postlude.exited;
        }
        Self::emit_group_output(output, group, host)
    }

    fn emit_group_output(
        output: &CommandOutput,
        group: &GroupTrace,
        host: &mut dyn Host,
    ) -> Result<(), CmdError> {
        if group.count == 0 {
            return Ok(());
        }
        let group_output = CommandOutput {
            stdout: output.stdout[group.stdout_start..].to_vec().into(),
            stderr: output.stderr[group.stderr_start..].to_vec().into(),
            code: output.code,
            exited: output.exited,
        };
        for index in (0..group.count).rev() {
            host.check_analysis_limit()?;
            Self::emit_command_output(&group_output, host, group.depth.saturating_add(index));
        }
        Ok(())
    }

    fn start_plain_batch_call(
        &mut self,
        document: &ParsedDocument,
        depth: usize,
        output_start: (usize, usize),
        pending: &mut Vec<PendingBatchCall>,
        host: &mut dyn Host,
    ) -> Result<BatchCallStart, CmdError> {
        let [part] = document.program().parts.as_slice() else {
            return Ok(BatchCallStart::NotHandled);
        };
        let command = &part.command;
        if command.group.is_some() || !command.redirections.is_empty() {
            return Ok(BatchCallStart::NotHandled);
        }
        let CommandKind::Simple { command: name, .. } = &command.kind else {
            return Ok(BatchCallStart::NotHandled);
        };
        if !unquote_and_unescape(document.text(*name)).eq_ignore_ascii_case("call") {
            return Ok(BatchCallStart::NotHandled);
        }
        let raw = render_core(document, command);
        let expanded = self.expand(&raw, host)?;
        let expanded_document = (raw != expanded).then(|| ParsedDocument::parse(&expanded));
        let mut target = expanded_document.as_ref().unwrap_or(document);
        let mut second_document = None;
        let mut trace_layers = usize::from(raw != expanded) + 1;
        if raw != expanded && expanded.contains(['%', '!']) {
            match self.prepare_second_batch_expansion(target, host, depth)? {
                SecondBatchExpansion::NotHandled => {
                    return self
                        .execute_expanded_ast_command(
                            document, command, &raw, &expanded, host, depth,
                        )
                        .map(BatchCallStart::Completed);
                }
                SecondBatchExpansion::Completed(output) => {
                    return Ok(BatchCallStart::Completed(output));
                }
                SecondBatchExpansion::Ready(parsed) => {
                    trace_layers += usize::from(parsed.is_some());
                    second_document = parsed;
                }
            }
        }
        if let Some(second) = &second_document {
            target = second;
        }
        let candidate = plain_batch_call(target);
        if (raw == expanded && expanded.contains(['%', '!'])) || candidate.is_none() {
            return self
                .execute_expanded_ast_command(document, command, &raw, &expanded, host, depth)
                .map(BatchCallStart::Completed);
        }
        let (candidate, arguments) = candidate.expect("candidate exists");
        let rest = arguments
            .iter()
            .map(|argument| target.text(*argument))
            .collect::<Vec<_>>()
            .join(" ");
        let words = rest
            .trim()
            .strip_prefix(':')
            .map(syntax::split_words)
            .unwrap_or_default();
        let batch = self.batch.as_ref().expect("batch context exists");
        if !words
            .first()
            .is_some_and(|label| batch.labels.contains_key(&label.to_ascii_lowercase()))
        {
            return self
                .execute_expanded_ast_command(document, command, &raw, &expanded, host, depth)
                .map(BatchCallStart::Completed);
        }
        let label = &words[0];
        let call_depth = batch.call_depth() + 1;
        let call_step_depth = batch.depth.saturating_add(call_depth);
        host.consume_step(Engine::Cmd, depth, "executing cmd command")?;
        host.emit(
            TraceEvent::new(
                depth,
                Engine::Cmd,
                EventKind::Command,
                "emulated cmd command",
            )
            .with_data("command", render_core(target, candidate)),
        );
        host.consume_step(Engine::Cmd, call_step_depth, "calling batch subroutine")?;
        self.batch
            .as_mut()
            .expect("batch context exists")
            .call(label, words[1..].to_vec());
        pending.push(PendingBatchCall {
            call_depth,
            execution_depth: depth,
            stdout_start: output_start.0,
            stderr_start: output_start.1,
            trace_layers,
            continuations: VecDeque::new(),
        });
        Ok(BatchCallStart::Started)
    }

    fn prepare_second_batch_expansion(
        &mut self,
        target: &ParsedDocument,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<SecondBatchExpansion, CmdError> {
        let [part] = target.program().parts.as_slice() else {
            return Ok(SecondBatchExpansion::NotHandled);
        };
        if part.command.group.is_some() || !part.command.redirections.is_empty() {
            return Ok(SecondBatchExpansion::NotHandled);
        }
        let raw = render_core(target, &part.command);
        let expanded = self.expand(&raw, host)?;
        let parsed = (expanded != raw).then(|| ParsedDocument::parse(&expanded));
        let final_target = parsed.as_ref().unwrap_or(target);
        let valid_label = match final_target.program().parts.as_slice() {
            [part] if part.command.group.is_none() && part.command.redirections.is_empty() => {
                if let CommandKind::Simple { command, arguments } = &part.command.kind {
                    let label = arguments
                        .first()
                        .and_then(|argument| final_target.text(*argument).strip_prefix(':'));
                    unquote_and_unescape(final_target.text(*command)).eq_ignore_ascii_case("call")
                        && label.is_some_and(|label| {
                            label.chars().all(|ch| {
                                ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.')
                            }) && self
                                .batch
                                .as_ref()
                                .expect("batch context exists")
                                .labels
                                .contains_key(&label.to_ascii_lowercase())
                        })
                } else {
                    false
                }
            }
            _ => false,
        };
        if valid_label && (expanded == raw || !expanded.contains(['%', '!'])) {
            return Ok(SecondBatchExpansion::Ready(parsed));
        }
        let output =
            self.execute_expanded_ast_command(target, &part.command, &raw, &expanded, host, depth)?;
        host.check_analysis_limit()?;
        Self::emit_command_output(&output, host, depth);
        Ok(SecondBatchExpansion::Completed(output))
    }

    fn finish_plain_batch_calls(
        &mut self,
        pending: &mut Vec<PendingBatchCall>,
        result: &mut CommandOutput,
        host: &mut dyn Host,
    ) -> Result<(), CmdError> {
        while pending.last().is_some_and(|call| {
            result.exited
                || call.call_depth
                    > self
                        .batch
                        .as_ref()
                        .expect("batch context exists")
                        .call_depth()
        }) {
            let call = pending.pop().expect("pending call exists");
            Self::emit_batch_traces(
                std::iter::repeat((call.execution_depth, call.stdout_start, call.stderr_start))
                    .take(call.trace_layers),
                result,
                host,
            )?;
            if self.resume_batch_continuations(call.continuations, pending, result, host)? {
                continue;
            }
        }
        Ok(())
    }

    fn emit_batch_traces(
        traces: impl IntoIterator<Item = (usize, usize, usize)>,
        result: &CommandOutput,
        host: &mut dyn Host,
    ) -> Result<(), CmdError> {
        for (depth, stdout_start, stderr_start) in traces {
            host.check_analysis_limit()?;
            for (stream, lines) in [
                ("stdout", &result.stdout[stdout_start..]),
                ("stderr", &result.stderr[stderr_start..]),
            ] {
                for line in lines {
                    host.emit(
                        TraceEvent::new(depth, Engine::Cmd, EventKind::Output, line.clone())
                            .with_data("stream", stream)
                            .with_data("exit_code", result.code.to_string()),
                    );
                }
            }
        }
        Ok(())
    }

    fn resume_batch_continuations(
        &mut self,
        mut continuations: VecDeque<BatchResume>,
        pending: &mut Vec<PendingBatchCall>,
        result: &mut CommandOutput,
        host: &mut dyn Host,
    ) -> Result<bool, CmdError> {
        let mut resumed = false;
        while let Some(frame) = continuations.pop_front() {
            match frame {
                BatchResume::GroupTraces(traces) => Self::emit_batch_traces(traces, result, host)?,
                BatchResume::RestorePipe(previous) => self.pipe_input = previous,
                BatchResume::Program(_) | BatchResume::Pipe(_, _)
                    if result.exited || self.has_batch_action() => {}
                BatchResume::Pipe(continuation, stdout_start) => {
                    resumed = true;
                    let input = result.stdout.split_off(stdout_start);
                    let input = PipeInput::from_output(input, host, continuation.depth)?;
                    let previous = self.pipe_input.replace(input);
                    let mut program = continuation.program.clone();
                    if let Some(first) = program.parts.first_mut() {
                        first.operator = ChainOperator::Always;
                    }
                    let started = self.start_continuable_batch_call(
                        &continuation.document,
                        &program,
                        continuation.depth,
                        result,
                        pending,
                        host,
                    );
                    if matches!(started, Ok(BatchCallStart::Started)) {
                        let call = pending.last_mut().expect("pending call exists");
                        call.continuations
                            .push_back(BatchResume::RestorePipe(previous));
                        call.continuations.append(&mut continuations);
                        return Ok(true);
                    }
                    let output = match started {
                        Ok(BatchCallStart::Completed(output)) => Ok(output),
                        Ok(BatchCallStart::NotHandled) => self.execute_program(
                            &continuation.document,
                            &continuation.program,
                            host,
                            continuation.depth,
                        ),
                        Ok(BatchCallStart::Started) => unreachable!("started call returned"),
                        Err(error) => Err(error),
                    };
                    self.pipe_input = previous;
                    Self::append_command_output(result, output?);
                }
                BatchResume::Program(continuation) => {
                    resumed = true;
                    match self.start_continuable_batch_call(
                        &continuation.document,
                        &continuation.program,
                        continuation.depth,
                        result,
                        pending,
                        host,
                    )? {
                        BatchCallStart::Started => {
                            pending
                                .last_mut()
                                .expect("pending call exists")
                                .continuations
                                .append(&mut continuations);
                            return Ok(true);
                        }
                        BatchCallStart::Completed(output) => {
                            self.runtime.error_level = output.code;
                            result.stdout.extend(output.stdout);
                            result.stderr.extend(output.stderr);
                            result.code = output.code;
                            result.exited = output.exited;
                        }
                        BatchCallStart::NotHandled => {
                            self.resume_batch_continuation(&continuation, result, host)?;
                        }
                    }
                }
            }
        }
        if resumed {
            let action = self
                .batch
                .as_mut()
                .expect("batch context exists")
                .action
                .take();
            self.apply_batch_action(action, result);
        }
        Ok(false)
    }

    fn resume_batch_continuation(
        &mut self,
        continuation: &BatchContinuation,
        result: &mut CommandOutput,
        host: &mut dyn Host,
    ) -> Result<(), CmdError> {
        let output = self.execute_program(
            &continuation.document,
            &continuation.program,
            host,
            continuation.depth,
        )?;
        result.stdout.extend(output.stdout);
        result.stderr.extend(output.stderr);
        result.code = output.code;
        result.exited = output.exited;
        Ok(())
    }

    fn apply_batch_action(&mut self, action: Option<BatchAction>, result: &mut CommandOutput) {
        match action {
            Some(BatchAction::Goto(label)) => {
                if !self
                    .batch
                    .as_mut()
                    .expect("batch context exists")
                    .jump(&label)
                {
                    result.stderr.push(format!(
                        "The system cannot find the batch label specified - {label}"
                    ));
                    result.code = 1;
                    self.runtime.error_level = 1;
                }
            }
            Some(BatchAction::Return(code)) => {
                self.runtime.error_level = code;
                result.code = code;
                self.batch
                    .as_mut()
                    .expect("batch context exists")
                    .return_from_call();
            }
            None => {}
        }
    }
}
