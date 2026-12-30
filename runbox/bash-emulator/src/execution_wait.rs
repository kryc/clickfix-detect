use super::{
    BashEmulator, BashError, BashExecution, Command, CommandOutput, Engine, EventKind, Host,
    Pipeline, ProcessId, ProcessState, SimpleCommand, TraceEvent, WaitOptionError, WaitOptions,
    WaitRequest, WaitTarget,
};

impl BashExecution {
    pub(super) fn resume_wait(&mut self, host: &mut dyn Host) -> Result<bool, BashError> {
        if self.waiting.is_none() {
            return Ok(true);
        }
        if let Err(error) = host.check_analysis_limit() {
            self.close_wait_redirections(host);
            self.failed = true;
            return Err(error.into());
        }
        Ok(self.poll_wait_checked(host)? && self.next_item >= self.document.program().items.len())
    }

    pub(super) fn cooperative_wait_command(&self, pipeline: &Pipeline) -> Option<SimpleCommand> {
        if !self.cooperative_background
            || pipeline.negated
            || pipeline.commands.len() != 1
            || self.emulator.runtime.functions.contains_key("wait")
        {
            return None;
        }
        let Command::Simple(command) = &pipeline.commands[0] else {
            return None;
        };
        let Some([span]) = command.words.first().map(|word| word.fragments.as_slice()) else {
            return None;
        };
        (self.document.source().get(span.start..span.end) == Some("wait")).then(|| command.clone())
    }

    pub(super) fn start_wait(
        &mut self,
        command: &SimpleCommand,
        host: &mut dyn Host,
    ) -> Result<(), BashError> {
        host.consume_step(Engine::Bash, self.depth, "executing Bash command")?;
        let mut arguments = Vec::new();
        for word in &command.words[1..] {
            arguments.extend(self.emulator.expand_word_values(
                &self.document,
                word,
                host,
                self.depth,
            )?);
        }
        match self.emulator.open_redirections(
            &self.document,
            &command.redirections,
            host,
            self.depth,
            false,
        )? {
            Ok((input, redirections)) => {
                self.wait_input = input;
                self.wait_redirections = Some(redirections);
            }
            Err(output) => {
                self.waiting = Some(WaitRequest::Immediate(output));
                return Ok(());
            }
        }
        host.emit(
            TraceEvent::new(
                self.depth,
                Engine::Bash,
                EventKind::Command,
                "emulating Bash command wait",
            )
            .with_data("arguments", arguments.join(" ")),
        );
        let options = match Self::parse_wait_options(&arguments) {
            Ok(options) => options,
            Err(WaitOptionError::Unsupported) => {
                host.unsupported(Engine::Bash, self.depth, "wait options are not modeled");
                self.waiting = Some(WaitRequest::Invalid(
                    2,
                    "bash: wait: unsupported arguments".into(),
                ));
                return Ok(());
            }
            Err(WaitOptionError::Invalid(code, message)) => {
                self.waiting = Some(WaitRequest::Invalid(code, message));
                return Ok(());
            }
        };
        let option_count = options.count;
        let wait_next = options.next;
        if let Some(name) = &options.variable {
            self.emulator.runtime.variables.remove(name);
            self.emulator.runtime.arrays.remove(name);
            if self.emulator.runtime.exported.remove(name) {
                host.remove_environment(name);
            }
        }
        self.wait_variable = options.variable;
        let options_ended = arguments
            .get(option_count)
            .is_some_and(|argument| argument == "--");
        let operands = if options_ended {
            &arguments[option_count + 1..]
        } else {
            &arguments[option_count..]
        };
        self.waiting = Some(match operands {
            [] if wait_next => WaitRequest::Next(
                self.emulator
                    .runtime
                    .background_jobs
                    .iter()
                    .filter(|id| !self.emulator.runtime.waited_background_jobs.contains(id))
                    .copied()
                    .map(WaitTarget::Process)
                    .collect(),
            ),
            [] => WaitRequest::All(self.emulator.runtime.background_jobs.clone()),
            arguments
                if !options_ended && arguments.iter().any(|argument| argument.starts_with('-')) =>
            {
                host.unsupported(Engine::Bash, self.depth, "wait options are not modeled");
                WaitRequest::Invalid(2, "bash: wait: unsupported arguments".into())
            }
            arguments => {
                let targets = self.wait_targets(arguments, wait_next);
                if wait_next {
                    WaitRequest::Next(targets)
                } else {
                    WaitRequest::Processes(targets)
                }
            }
        });
        Ok(())
    }

    fn wait_targets(&self, arguments: &[String], wait_next: bool) -> Vec<WaitTarget> {
        arguments
            .iter()
            .map(|argument| match argument.parse::<u64>() {
                Ok(pid)
                    if self.emulator.runtime.background_jobs.contains(&pid)
                        && (!wait_next
                            || !self.emulator.runtime.waited_background_jobs.contains(&pid)) =>
                {
                    WaitTarget::Process(pid)
                }
                Ok(_) => WaitTarget::Invalid(
                    127,
                    format!("bash: wait: {argument}: not a child of this shell"),
                ),
                Err(_) => WaitTarget::Invalid(
                    1,
                    format!("bash: wait: {argument}: numeric argument required"),
                ),
            })
            .collect()
    }

    fn parse_wait_options(arguments: &[String]) -> Result<WaitOptions, WaitOptionError> {
        let mut options = WaitOptions {
            count: 0,
            next: false,
            variable: None,
        };
        while let Some(argument) = arguments.get(options.count) {
            let Some(flags) = argument.strip_prefix('-') else {
                break;
            };
            if flags.is_empty() || flags == "-" {
                break;
            }
            options.count += 1;
            for (index, flag) in flags.char_indices() {
                match flag {
                    'f' => {}
                    'n' => options.next = true,
                    'p' => {
                        let inline = &flags[index + 1..];
                        let name = if inline.is_empty() {
                            let Some(name) = arguments.get(options.count) else {
                                return Err(WaitOptionError::Invalid(
                                    2,
                                    "bash: wait: -p: option requires an argument".into(),
                                ));
                            };
                            options.count += 1;
                            name.as_str()
                        } else {
                            inline
                        };
                        let mut characters = name.chars();
                        if !characters
                            .next()
                            .is_some_and(|ch| ch == '_' || ch.is_ascii_alphabetic())
                            || !characters.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
                        {
                            return Err(WaitOptionError::Invalid(
                                1,
                                format!("bash: wait: {name}: not a valid identifier"),
                            ));
                        }
                        options.variable = Some(name.into());
                        break;
                    }
                    _ => return Err(WaitOptionError::Unsupported),
                }
            }
        }
        Ok(options)
    }

    fn poll_wait(&mut self, host: &mut dyn Host) -> Result<bool, BashError> {
        let Some(waiting) = &self.waiting else {
            return Ok(true);
        };
        let mut completed = Vec::new();
        let mut selected = None;
        let (code, messages) = match waiting {
            WaitRequest::All(ids) if ids.iter().any(|id| Self::process_is_pending(host, *id)) => {
                return Ok(false);
            }
            WaitRequest::All(ids)
                if ids.iter().any(|id| {
                    matches!(
                        host.process_state(ProcessId(*id)),
                        None | Some(ProcessState::HandedOff)
                    )
                }) =>
            {
                (127, vec!["bash: wait: process status unavailable".into()])
            }
            WaitRequest::All(ids) => {
                completed.extend(ids.iter().copied());
                (0, Vec::new())
            }
            WaitRequest::Processes(targets) => {
                if targets
                    .iter()
                    .any(|target| matches!(target, WaitTarget::Process(id) if Self::process_is_pending(host, *id)))
                {
                    return Ok(false);
                }
                let mut code = 0;
                let mut messages = Vec::new();
                for target in targets {
                    match target {
                        WaitTarget::Process(id) => {
                            completed.push(*id);
                            code = match host.process_state(ProcessId(*id)) {
                                Some(ProcessState::Exited(code)) => {
                                    selected = Some(*id);
                                    code
                                }
                                Some(ProcessState::Interrupted) => {
                                    selected = Some(*id);
                                    1
                                }
                                _ => {
                                    selected = None;
                                    messages.push(format!(
                                        "bash: wait: {id}: process status unavailable"
                                    ));
                                    127
                                }
                            };
                        }
                        WaitTarget::Invalid(status, message) => {
                            selected = None;
                            code = *status;
                            messages.push(message.clone());
                        }
                    }
                }
                (code, messages)
            }
            WaitRequest::Next(targets) => {
                let Some((code, messages, id)) = Self::poll_wait_next(targets, host) else {
                    return Ok(false);
                };
                if let Some(id) = id {
                    completed.push(id);
                    selected = Some(id);
                }
                (code, messages)
            }
            WaitRequest::Invalid(code, message) => (*code, vec![message.clone()]),
            WaitRequest::Immediate(output) => (output.code, output.stderr.clone()),
        };
        self.emulator
            .runtime
            .waited_background_jobs
            .extend(completed);
        if let (Some(name), Some(id)) = (self.wait_variable.take(), selected) {
            self.emulator
                .assign_variable(&name, &id.to_string(), host, self.depth);
        }
        let output = if let WaitRequest::Immediate(output) = waiting {
            output.clone()
        } else {
            CommandOutput {
                stderr: messages,
                code,
                ..CommandOutput::default()
            }
        };
        self.finish_wait_output(output, host)?;
        self.waiting = None;
        self.aggregate.code = code;
        self.emulator.runtime.last_status = code;
        Ok(true)
    }

    pub(super) fn poll_wait_checked(&mut self, host: &mut dyn Host) -> Result<bool, BashError> {
        self.poll_wait(host).inspect_err(|_| self.failed = true)
    }

    fn process_is_pending(host: &dyn Host, id: u64) -> bool {
        matches!(
            host.process_state(ProcessId(id)),
            Some(ProcessState::Queued | ProcessState::Running | ProcessState::Suspended)
        )
    }

    fn finish_wait_output(
        &mut self,
        mut output: CommandOutput,
        host: &mut dyn Host,
    ) -> Result<(), BashError> {
        if let Some(input) = self.wait_input.take() {
            input.close(host);
        }
        if let Some(redirections) = self.wait_redirections.take() {
            BashEmulator::apply_output_redirections(redirections, &mut output, host, self.depth)?;
        }
        self.aggregate.append_stdout(&mut output);
        self.aggregate.append_stderr(&mut output);
        Ok(())
    }

    fn poll_wait_next(
        targets: &[WaitTarget],
        host: &dyn Host,
    ) -> Option<(i32, Vec<String>, Option<u64>)> {
        let mut messages = Vec::new();
        let mut pending_child = false;
        let mut result = None;
        for target in targets {
            match target {
                WaitTarget::Process(id) => match host.process_state(ProcessId(*id)) {
                    Some(ProcessState::Exited(code)) => {
                        let order = host
                            .process_completion_order(ProcessId(*id))
                            .unwrap_or(usize::MAX);
                        if result
                            .as_ref()
                            .is_none_or(|(_, _, previous)| order < *previous)
                        {
                            result = Some((*id, code, order));
                        }
                    }
                    Some(ProcessState::Interrupted) => {
                        let order = host
                            .process_completion_order(ProcessId(*id))
                            .unwrap_or(usize::MAX);
                        if result
                            .as_ref()
                            .is_none_or(|(_, _, previous)| order < *previous)
                        {
                            result = Some((*id, 1, order));
                        }
                    }
                    Some(
                        ProcessState::Queued | ProcessState::Running | ProcessState::Suspended,
                    ) => {
                        pending_child = true;
                    }
                    _ => {}
                },
                WaitTarget::Invalid(_, message) => messages.push(message.clone()),
            }
        }
        if let Some((id, code, _)) = result {
            Some((code, messages, Some(id)))
        } else if pending_child {
            None
        } else {
            Some((127, messages, None))
        }
    }
}
