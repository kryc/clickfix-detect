use super::{
    ast, batch_call_candidate, emit_group_command, plain_batch_call, render_core, syntax,
    unquote_and_unescape, BatchAction, BatchCallCandidate, BatchCallStart, BatchContinuation,
    BatchForContinuation, BatchResume, ChainOperator, CmdEmulator, CmdError, Command, CommandKind,
    CommandOutput, Engine, EventKind, GroupTrace, Host, ParsedDocument, PendingBatchCall,
    PipeInput, Program, SecondBatchExpansion, TraceEvent, VecDeque,
};

mod pipeline;

struct ExpandedIfCall<'a> {
    source_document: &'a ParsedDocument,
    source_command: &'a Command,
    raw: &'a str,
    expanded: &'a str,
    active_document: &'a ParsedDocument,
    active_command: &'a Command,
}

impl CmdEmulator {
    /// Executes batch lines until the call stack drops below `floor`.
    pub(super) fn run_batch_frames(
        &mut self,
        host: &mut dyn Host,
        floor: usize,
    ) -> Result<CommandOutput, CmdError> {
        let previous_loop_variables = self.loop_variables.clone();
        let output = self.run_batch_frames_inner(host, floor);
        if output.is_err() {
            self.loop_variables = previous_loop_variables;
        }
        output
    }

    fn run_batch_frames_inner(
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

    fn can_resume_batch_program(&self, document: &ParsedDocument, branch: &Program) -> bool {
        !branch.parts.is_empty()
            && !branch
                .parts
                .iter()
                .any(|part| part.operator == ChainOperator::Pipe)
            && branch
                .parts
                .iter()
                .any(|part| batch_call_candidate(document, &part.command).is_some())
            && !self.has_unresolved_grouped_call(document, &branch.parts)
    }

    fn start_if_batch_call(
        &mut self,
        document: &ParsedDocument,
        program: &Program,
        depth: usize,
        result: &mut CommandOutput,
        pending: &mut Vec<PendingBatchCall>,
        host: &mut dyn Host,
    ) -> Result<BatchCallStart, CmdError> {
        let [part] = program.parts.as_slice() else {
            return Ok(BatchCallStart::NotHandled);
        };
        if part.command.group.is_some() || !part.command.redirections.is_empty() {
            return Ok(BatchCallStart::NotHandled);
        }
        let CommandKind::If(statement) = &part.command.kind else {
            return Ok(BatchCallStart::NotHandled);
        };
        if !self.can_resume_batch_program(document, &statement.then_program)
            && !statement
                .else_program
                .as_deref()
                .is_some_and(|branch| self.can_resume_batch_program(document, branch))
        {
            return Ok(BatchCallStart::NotHandled);
        }

        let raw = render_core(document, &part.command);
        let expanded = self.expand(&raw, host)?;
        let expanded_document = (expanded != raw).then(|| ParsedDocument::parse(&expanded));
        let active_document = expanded_document.as_ref().unwrap_or(document);
        let active_command = if expanded == raw {
            &part.command
        } else {
            let [active_part] = active_document.program().parts.as_slice() else {
                return self
                    .execute_expanded_ast_command(
                        document,
                        &part.command,
                        &raw,
                        &expanded,
                        host,
                        depth,
                    )
                    .map(BatchCallStart::Completed);
            };
            &active_part.command
        };
        self.start_expanded_if_batch_call(
            &ExpandedIfCall {
                source_document: document,
                source_command: &part.command,
                raw: &raw,
                expanded: &expanded,
                active_document,
                active_command,
            },
            depth,
            result,
            pending,
            host,
        )
    }

    fn start_expanded_if_batch_call(
        &mut self,
        call: &ExpandedIfCall<'_>,
        depth: usize,
        result: &mut CommandOutput,
        pending: &mut Vec<PendingBatchCall>,
        host: &mut dyn Host,
    ) -> Result<BatchCallStart, CmdError> {
        let CommandKind::If(statement) = &call.active_command.kind else {
            return self.execute_if_fallback(call, host, depth);
        };
        let active_raw = render_core(call.active_document, call.active_command);
        if call.active_command.group.is_some()
            || !call.active_command.redirections.is_empty()
            || active_raw.contains(['%', '!'])
            || (!self.can_resume_batch_program(call.active_document, &statement.then_program)
                && !statement.else_program.as_deref().is_some_and(|branch| {
                    self.can_resume_batch_program(call.active_document, branch)
                }))
        {
            return self.execute_if_fallback(call, host, depth);
        }

        host.consume_step(Engine::Cmd, depth, "executing cmd command")?;
        let output_layers = 1 + usize::from(call.expanded != call.raw);
        let command = if call.expanded == call.raw {
            call.raw
        } else {
            active_raw.as_str()
        };
        host.emit(
            TraceEvent::new(
                depth,
                Engine::Cmd,
                EventKind::Command,
                "emulated cmd command",
            )
            .with_data("command", command),
        );
        let selected =
            if self.evaluate_ast_if_condition(call.active_document, statement, host, depth)? {
                Some(statement.then_program.as_ref())
            } else {
                statement.else_program.as_deref()
            };
        let Some(branch) = selected else {
            for _ in 0..output_layers {
                host.check_analysis_limit()?;
            }
            return Ok(BatchCallStart::Completed(CommandOutput {
                code: self.runtime.error_level,
                ..CommandOutput::default()
            }));
        };
        if !self.can_resume_batch_program(call.active_document, branch) {
            let output =
                self.execute_program(call.active_document, branch, host, depth.saturating_add(1))?;
            for _ in 0..output_layers {
                host.check_analysis_limit()?;
                Self::emit_command_output(&output, host, depth);
            }
            return Ok(BatchCallStart::Completed(output));
        }
        let output_start = (result.stdout.len(), result.stderr.len());
        match self.start_chained_batch_call(
            call.active_document,
            branch,
            depth.saturating_add(1),
            result,
            pending,
            host,
        )? {
            BatchCallStart::Started => {
                let call = pending
                    .last_mut()
                    .expect("started call has a pending frame");
                for _ in 0..output_layers {
                    call.continuations.push_back(BatchResume::GroupTraces(vec![(
                        depth,
                        output_start.0,
                        output_start.1,
                    )]));
                }
                Ok(BatchCallStart::Started)
            }
            BatchCallStart::Completed(output) => {
                for _ in 0..output_layers {
                    host.check_analysis_limit()?;
                    Self::emit_command_output(&output, host, depth);
                }
                Ok(BatchCallStart::Completed(output))
            }
            BatchCallStart::NotHandled => unreachable!("validated IF call must be handled"),
        }
    }

    fn execute_if_fallback(
        &mut self,
        call: &ExpandedIfCall<'_>,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<BatchCallStart, CmdError> {
        self.execute_expanded_ast_command(
            call.source_document,
            call.source_command,
            call.raw,
            call.expanded,
            host,
            depth,
        )
        .map(BatchCallStart::Completed)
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
        let conditional =
            self.start_if_batch_call(document, program, depth, result, pending, host)?;
        if !matches!(conditional, BatchCallStart::NotHandled) {
            return Ok(conditional);
        }
        let piped = self.start_piped_batch_call(document, program, depth, result, pending, host)?;
        if !matches!(piped, BatchCallStart::NotHandled) {
            return Ok(piped);
        }
        let prefix =
            self.start_call_before_pipeline(document, program, depth, result, pending, host)?;
        if !matches!(prefix, BatchCallStart::NotHandled) {
            return Ok(prefix);
        }
        let for_loop =
            self.start_for_batch_call(document, program, depth, result, pending, host)?;
        if !matches!(for_loop, BatchCallStart::NotHandled) {
            return Ok(for_loop);
        }
        self.start_chained_batch_call(document, program, depth, result, pending, host)
    }

    fn start_for_batch_call(
        &mut self,
        document: &ParsedDocument,
        program: &Program,
        depth: usize,
        result: &mut CommandOutput,
        pending: &mut Vec<PendingBatchCall>,
        host: &mut dyn Host,
    ) -> Result<BatchCallStart, CmdError> {
        let [part] = program.parts.as_slice() else {
            return Ok(BatchCallStart::NotHandled);
        };
        if part.command.group.is_some() || !part.command.redirections.is_empty() {
            return Ok(BatchCallStart::NotHandled);
        }
        let CommandKind::For(statement) = &part.command.kind else {
            return Ok(BatchCallStart::NotHandled);
        };
        if !Self::program_contains_batch_call(document, &statement.body) {
            return Ok(BatchCallStart::NotHandled);
        }

        host.consume_step(Engine::Cmd, depth, "executing cmd command")?;
        host.emit(
            TraceEvent::new(
                depth,
                Engine::Cmd,
                EventKind::Command,
                "emulated cmd command",
            )
            .with_data("command", render_core(document, &part.command)),
        );
        let set = document.text(statement.set);
        let mut prelude = CommandOutput {
            code: self.runtime.error_level,
            ..CommandOutput::default()
        };
        let values: Box<dyn Iterator<Item = Vec<String>>> = match &statement.mode {
            ast::ForMode::Simple => Box::new(
                syntax::split_words(set)
                    .into_iter()
                    .map(|value| vec![value]),
            ),
            ast::ForMode::Linear => Box::new(super::control::linear_values(set)),
            ast::ForMode::Recursive { root } => Box::new(
                super::control::recursive_values(
                    self,
                    root.map(|root| document.text(root).trim_matches('"'))
                        .unwrap_or_default(),
                    set,
                    host,
                    depth,
                )
                .into_iter(),
            ),
            ast::ForMode::Text { options } => Box::new(
                super::control::text_values(self, set, options, host, depth, &mut prelude)?
                    .into_iter(),
            ),
        };

        result.code = prelude.code;
        result.stdout.extend(prelude.stdout);
        result.stderr.extend(prelude.stderr);

        let started = self.resume_for_batch_loop(
            BatchForContinuation {
                document: document.clone(),
                statement: statement.clone(),
                values,
                next_index: 0,
                depth,
                previous: Vec::new(),
            },
            result,
            pending,
            host,
        )?;
        if started {
            Ok(BatchCallStart::Started)
        } else {
            Ok(BatchCallStart::Completed(CommandOutput {
                code: result.code,
                exited: result.exited,
                ..CommandOutput::default()
            }))
        }
    }

    fn resume_for_batch_loop(
        &mut self,
        mut continuation: BatchForContinuation,
        result: &mut CommandOutput,
        pending: &mut Vec<PendingBatchCall>,
        host: &mut dyn Host,
    ) -> Result<bool, CmdError> {
        Self::restore_loop_variables(
            &mut self.loop_variables,
            std::mem::take(&mut continuation.previous),
        );

        let limit = host.limits().max_loop_iterations;
        while let Some(value) = continuation.values.next() {
            let index = continuation.next_index;
            let depth = continuation.depth;
            if index >= limit {
                host.emit(
                    TraceEvent::new(
                        depth,
                        Engine::Cmd,
                        EventKind::LimitReached,
                        "cmd FOR iteration limit reached",
                    )
                    .with_data("limit", limit.to_string()),
                );
                return Err(CmdError::LoopLimit { limit });
            }
            host.consume_step(Engine::Cmd, depth, "executing cmd FOR iteration")?;
            continuation.next_index = index + 1;
            let assignments =
                super::control::assignments_for(continuation.statement.variable, value);
            let previous = assignments
                .iter()
                .map(|(name, _)| (*name, self.loop_variables.get(name).cloned()))
                .collect::<Vec<_>>();
            self.loop_variables.extend(assignments);

            let started = self.start_continuable_batch_call(
                &continuation.document,
                &continuation.statement.body,
                depth.saturating_add(1),
                result,
                pending,
                host,
            );
            let started = match started {
                Ok(started) => started,
                Err(error) => {
                    Self::restore_loop_variables(&mut self.loop_variables, previous);
                    return Err(error);
                }
            };
            match started {
                BatchCallStart::Started => {
                    let pending = pending.last_mut().expect("pending call exists");
                    continuation.previous = previous;
                    pending
                        .continuations
                        .push_back(BatchResume::For(continuation));
                    return Ok(true);
                }
                BatchCallStart::Completed(output) => {
                    result.stdout.extend(output.stdout);
                    result.stderr.extend(output.stderr);
                    result.code = output.code;
                    result.exited = output.exited;
                    self.runtime.error_level = output.code;
                    Self::restore_loop_variables(&mut self.loop_variables, previous);
                }
                BatchCallStart::NotHandled => {
                    let output = self.execute_program(
                        &continuation.document,
                        &continuation.statement.body,
                        host,
                        depth.saturating_add(1),
                    );
                    Self::restore_loop_variables(&mut self.loop_variables, previous);
                    let output = output?;
                    result.stdout.extend(output.stdout);
                    result.stderr.extend(output.stderr);
                    result.code = output.code;
                    result.exited = output.exited;
                    self.runtime.error_level = output.code;
                }
            }
            if result.exited || self.has_batch_action() {
                break;
            }
        }
        Ok(false)
    }

    fn program_contains_batch_call(document: &ParsedDocument, program: &Program) -> bool {
        let mut programs = vec![program];
        while let Some(program) = programs.pop() {
            for part in &program.parts {
                let command = &part.command;
                if batch_call_candidate(document, command).is_some() {
                    return true;
                }
                if let Some(group) = &command.group {
                    programs.push(group);
                }
                match &command.kind {
                    CommandKind::If(statement) => {
                        programs.push(&statement.then_program);
                        if let Some(branch) = &statement.else_program {
                            programs.push(branch);
                        }
                    }
                    CommandKind::For(statement) => programs.push(&statement.body),
                    CommandKind::Simple { .. } => {}
                }
            }
        }
        false
    }

    fn restore_loop_variables(
        loop_variables: &mut std::collections::BTreeMap<char, String>,
        previous: Vec<(char, Option<String>)>,
    ) {
        for (name, value) in previous {
            if let Some(value) = value {
                loop_variables.insert(name, value);
            } else {
                loop_variables.remove(&name);
            }
        }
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
                BatchResume::For(continuation) => {
                    resumed = true;
                    if result.exited || self.has_batch_action() {
                        Self::restore_loop_variables(
                            &mut self.loop_variables,
                            continuation.previous,
                        );
                        continue;
                    }
                    let started =
                        self.resume_for_batch_loop(continuation, result, pending, host)?;
                    if started {
                        pending
                            .last_mut()
                            .expect("pending call exists")
                            .continuations
                            .append(&mut continuations);
                        return Ok(true);
                    }
                }
                BatchResume::RestorePipe(previous) => self.pipe_input = previous,
                BatchResume::Program(_) | BatchResume::Pipe(_, _)
                    if result.exited || self.has_batch_action() => {}
                BatchResume::Pipe(continuation, stdout_start) => {
                    resumed = true;
                    if self.resume_batch_pipe(
                        &continuation,
                        stdout_start,
                        &mut continuations,
                        result,
                        pending,
                        host,
                    )? {
                        return Ok(true);
                    }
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

    fn resume_batch_pipe(
        &mut self,
        continuation: &BatchContinuation,
        stdout_start: usize,
        continuations: &mut VecDeque<BatchResume>,
        result: &mut CommandOutput,
        pending: &mut Vec<PendingBatchCall>,
        host: &mut dyn Host,
    ) -> Result<bool, CmdError> {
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
            call.continuations.append(continuations);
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
