use super::{
    ast, batch_call_candidate, literal_redirected_call, render_core, syntax, BatchCallStart,
    BatchForContinuation, BatchResume, CmdEmulator, CmdError, CommandKind, CommandOutput, Engine,
    EventKind, Host, ParsedDocument, PendingBatchCall, Program, TraceEvent,
};

fn for_trace_command(raw: String, variable: char, active: bool) -> (String, usize) {
    let upper = format!("%%{}", variable.to_ascii_uppercase());
    let lower = format!("%%{}", variable.to_ascii_lowercase());
    let remaining = raw.replace(&upper, "").replace(&lower, "");
    let safe_expansion = [&upper, &lower].into_iter().all(|marker| {
        raw.match_indices(marker).all(|(index, _)| {
            raw[index + marker.len()..]
                .chars()
                .next()
                .is_none_or(|next| {
                    !next.is_ascii_alphanumeric() && !matches!(next, '_' | ':' | '~' | '%')
                })
        })
    });
    if safe_expansion && !remaining.contains(['%', '!']) && !active {
        let normalized = raw
            .replace(&upper, &format!("%{}", variable.to_ascii_uppercase()))
            .replace(&lower, &format!("%{}", variable.to_ascii_lowercase()));
        let layers = usize::from(raw != normalized) + 1;
        (normalized, layers)
    } else {
        (raw, 0)
    }
}

fn single_redirect_target<'a>(
    document: &'a ParsedDocument,
    statement: &ast::ForCommand,
    allow_input: bool,
) -> Option<&'a str> {
    let [part] = statement.body.parts.as_slice() else {
        return None;
    };
    if !literal_redirected_call(document, &part.command, allow_input) {
        return None;
    }
    let [redirection] = part.command.redirections.as_slice() else {
        return None;
    };
    if redirection.merge_to.is_some() {
        return None;
    }
    redirection.target.map(|target| document.text(target))
}

fn static_redirected_call(document: &ParsedDocument, statement: &ast::ForCommand) -> bool {
    let [part] = statement.body.parts.as_slice() else {
        return false;
    };
    let redirections = &part.command.redirections;
    let safe_simple_set = !matches!(statement.mode, ast::ForMode::Simple)
        || document.text(statement.set).bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b' ' | b'\t' | b'_' | b'-' | b'.')
        });
    safe_simple_set
        && literal_redirected_call(document, &part.command, true)
        && redirections
            .iter()
            .all(|redirection| redirection.merge_to.is_none() && redirection.target.is_some())
        && redirections.iter().enumerate().all(|(index, redirection)| {
            redirections[..index]
                .iter()
                .all(|earlier| earlier.stream != redirection.stream)
        })
}

fn simple_dynamic_redirect(document: &ParsedDocument, statement: &ast::ForCommand) -> bool {
    if !statement.variable.is_ascii_alphabetic()
        || !matches!(statement.mode, ast::ForMode::Simple)
        || !document.text(statement.set).bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b' ' | b'\t' | b'_' | b'-' | b'.')
        })
    {
        return false;
    }
    let Some(target) = single_redirect_target(document, statement, true) else {
        return false;
    };
    let Ok(variable) = u8::try_from(u32::from(statement.variable.to_ascii_uppercase())) else {
        return false;
    };
    let mut remaining = target.as_bytes();
    let mut found = false;
    while let Some((&byte, rest)) = remaining.split_first() {
        if remaining.starts_with(b"%%")
            && remaining
                .get(2)
                .is_some_and(|byte| byte.to_ascii_uppercase() == variable)
        {
            found = true;
            remaining = &remaining[3..];
        } else if byte.is_ascii_alphanumeric()
            || matches!(byte, b':' | b'\\' | b'/' | b'.' | b'_' | b'-')
        {
            remaining = rest;
        } else {
            return false;
        }
    }
    found
}

impl CmdEmulator {
    pub(super) fn start_for_batch_call(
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
        let static_redirected_call = static_redirected_call(document, statement);
        let variable = statement.variable;
        let (command, trace_layers) = for_trace_command(
            render_core(document, &part.command),
            variable,
            self.loop_variables.contains_key(&variable),
        );
        let redirected_expansion =
            trace_layers != 0 && simple_dynamic_redirect(document, statement);
        if !(Self::program_contains_batch_call(document, &statement.body)
            || static_redirected_call && trace_layers != 0
            || redirected_expansion)
        {
            return Ok(BatchCallStart::NotHandled);
        }
        let stdout_start = result.stdout.len();
        let stderr_start = result.stderr.len();
        host.consume_step(Engine::Cmd, depth, "executing cmd command")?;
        host.emit(
            TraceEvent::new(
                depth,
                Engine::Cmd,
                EventKind::Command,
                "emulated cmd command",
            )
            .with_data("command", command),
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
            ast::ForMode::Linear => Box::new(crate::control::linear_values(set)),
            ast::ForMode::Recursive { root } => Box::new(
                crate::control::recursive_values(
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
                crate::control::text_values(self, set, options, host, depth, &mut prelude)?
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
                stdout_start,
                stderr_start,
                trace_layers,
                redirected_expansion,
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

    pub(super) fn resume_for_batch_loop(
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
                crate::control::assignments_for(continuation.statement.variable, value);
            let previous = assignments
                .iter()
                .map(|(name, _)| (*name, self.loop_variables.get(name).cloned()))
                .collect::<Vec<_>>();
            self.loop_variables.extend(assignments);

            let stdout_start = result.stdout.len();
            let stderr_start = result.stderr.len();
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
                    if continuation.redirected_expansion {
                        pending
                            .continuations
                            .push_back(BatchResume::GroupTraces(vec![(
                                depth.saturating_add(1),
                                stdout_start,
                                stderr_start,
                            )]));
                    }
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
                    if continuation.redirected_expansion {
                        let trace = (depth.saturating_add(1), stdout_start, stderr_start);
                        Self::emit_batch_traces([trace], result, host)?;
                    }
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
        Self::finish_for_batch_loop(&continuation, result, host)?;
        Ok(false)
    }

    pub(super) fn finish_for_batch_loop(
        continuation: &BatchForContinuation,
        result: &CommandOutput,
        host: &mut dyn Host,
    ) -> Result<(), CmdError> {
        Self::emit_batch_traces(
            std::iter::repeat((
                continuation.depth,
                continuation.stdout_start,
                continuation.stderr_start,
            ))
            .take(continuation.trace_layers),
            result,
            host,
        )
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

    pub(super) fn restore_loop_variables(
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
}
