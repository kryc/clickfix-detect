use super::{
    ast, batch_call_candidate, render_core, unquote_and_unescape, BatchCallStart,
    BatchContinuation, BatchResume, ChainOperator, CmdEmulator, CmdError, Command, CommandKind,
    CommandOutput, Host, ParsedDocument, PendingBatchCall, PipeInput, Program,
};

impl CmdEmulator {
    pub(super) fn start_call_before_pipeline(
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
        let grouped = self
            .start_expanded_group_before_pipeline(document, parts, depth, result, pending, host)?;
        if !matches!(grouped, BatchCallStart::NotHandled) {
            return Ok(grouped);
        }
        let Some(candidate) = batch_call_candidate(document, &parts[0].command) else {
            return Ok(BatchCallStart::NotHandled);
        };
        let expanded = render_core(document, candidate.call).contains(['%', '!']);
        let safe_expansion = expanded
            && candidate.groups.is_empty()
            && self.safe_pipeline_call_arguments(document, candidate.call, host);
        if (expanded && !safe_expansion)
            || (!expanded && !self.batch_call_has_label(document, candidate.call))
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

    fn start_expanded_group_before_pipeline(
        &mut self,
        document: &ParsedDocument,
        parts: &[ast::ChainPart],
        depth: usize,
        result: &mut CommandOutput,
        pending: &mut Vec<PendingBatchCall>,
        host: &mut dyn Host,
    ) -> Result<BatchCallStart, CmdError> {
        if let Some(call) = Self::expanded_group_call(document, &parts[0].command) {
            let group = render_core(document, &parts[0].command);
            if group.contains(['%', '!'])
                && self.safe_pipeline_call_arguments(document, call, host)
                && self.safe_expanded_group_arguments(document, &parts[0].command, call, host)
            {
                let expanded = self.expand(&group, host)?;
                let expanded_document = ParsedDocument::parse(&expanded);
                let start = (result.stdout.len(), result.stderr.len());
                let started = self.start_chained_batch_call(
                    &expanded_document,
                    expanded_document.program(),
                    depth,
                    result,
                    pending,
                    host,
                )?;
                if matches!(started, BatchCallStart::Started) {
                    let pending = pending.last_mut().expect("pending call exists");
                    pending
                        .continuations
                        .push_back(BatchResume::GroupTraces(vec![(depth, start.0, start.1)]));
                    pending
                        .continuations
                        .push_back(BatchResume::Program(BatchContinuation {
                            document: document.clone(),
                            program: Program {
                                parts: parts[1..].to_vec(),
                            },
                            depth,
                        }));
                    return Ok(started);
                }
                if let BatchCallStart::Completed(mut output) = started {
                    host.check_analysis_limit()?;
                    Self::emit_command_output(&output, host, depth);
                    if !output.exited && !self.has_batch_action() {
                        self.runtime.error_level = output.code;
                        let remaining = self.execute_program(
                            document,
                            &Program {
                                parts: parts[1..].to_vec(),
                            },
                            host,
                            depth,
                        )?;
                        Self::append_command_output(&mut output, remaining);
                    }
                    return Ok(BatchCallStart::Completed(output));
                }
            }
        }
        Ok(BatchCallStart::NotHandled)
    }

    fn safe_expanded_group_arguments(
        &self,
        document: &ParsedDocument,
        group: &Command,
        call: &Command,
        host: &dyn Host,
    ) -> bool {
        let mut accounted = render_core(document, call).matches(['%', '!']).count();
        let mut commands = vec![group];
        while let Some(command) = commands.pop() {
            if let Some(group) = &command.group {
                commands.extend(group.parts.iter().map(|part| &part.command));
            } else if !std::ptr::eq(command, call) {
                let CommandKind::Simple { arguments, .. } = &command.kind else {
                    return false;
                };
                for argument in arguments {
                    let argument = document.text(*argument);
                    if argument.contains(['%', '!']) {
                        if self.safe_pipeline_variable(argument, host).is_none() {
                            return false;
                        }
                        accounted += argument.matches(['%', '!']).count();
                    }
                }
            }
        }
        render_core(document, group).matches(['%', '!']).count() == accounted
    }

    fn expanded_group_call<'a>(
        document: &ParsedDocument,
        command: &'a Command,
    ) -> Option<&'a Command> {
        let mut current = command;
        let mut grouped = false;
        while let Some(group) = &current.group {
            if !current.redirections.is_empty() {
                return None;
            }
            let part = match group.parts.as_slice() {
                [part] => part,
                parts => {
                    let index = parts.iter().position(|part| {
                        matches!(&part.command.kind, CommandKind::Simple { command, .. }
                            if unquote_and_unescape(document.text(*command))
                                .eq_ignore_ascii_case("call"))
                            && part.command.group.is_none()
                    })?;
                    if parts[..index].iter().any(|part| {
                        part.operator == ChainOperator::Pipe
                            || part.command.group.is_some()
                            || !matches!(&part.command.kind, CommandKind::Simple { command, .. }
                                if unquote_and_unescape(document.text(*command))
                                    .eq_ignore_ascii_case("echo"))
                    }) || parts[index + 1..].iter().any(|part| {
                        part.operator == ChainOperator::Pipe
                            || part.command.group.is_some()
                            || !matches!(&part.command.kind, CommandKind::Simple { command, .. }
                                if unquote_and_unescape(document.text(*command))
                                    .eq_ignore_ascii_case("echo"))
                    }) {
                        return None;
                    }
                    &parts[index]
                }
            };
            if part.operator != ChainOperator::Always {
                return None;
            }
            current = &part.command;
            grouped = true;
        }
        if !grouped || !current.redirections.is_empty() {
            return None;
        }
        match &current.kind {
            CommandKind::Simple { command, .. }
                if unquote_and_unescape(document.text(*command)).eq_ignore_ascii_case("call") =>
            {
                Some(current)
            }
            _ => None,
        }
    }

    pub(super) fn start_piped_batch_call(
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
            host.environment(name).unwrap_or_default().to_owned()
        };
        value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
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
}
