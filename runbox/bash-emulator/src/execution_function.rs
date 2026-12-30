use super::{
    is_assignment_word, is_declaration_word, parse_assignment, ActiveGroup, BashEmulator,
    BashError, BashExecution, BashFunction, Command, Engine, EventKind, FlowControl,
    FunctionContinuation, Host, ListItem, Repetition, SavedFunctionInput, SimpleCommand,
    TraceEvent,
};

impl BashExecution {
    pub(super) fn cooperative_function(
        &self,
        item: &ListItem,
    ) -> Option<(SimpleCommand, BashFunction, bool)> {
        if !self.cooperative_background || item.background {
            return None;
        }

        let [Command::Simple(command)] = item.pipeline.commands.as_slice() else {
            return None;
        };
        if command
            .redirections
            .iter()
            .any(|redirection| redirection.fd != 0)
        {
            return None;
        }
        let assignment_count = command
            .words
            .iter()
            .take_while(|word| is_assignment_word(&self.document, word))
            .count();
        let [span] = command.words.get(assignment_count)?.fragments.as_slice() else {
            return None;
        };
        let name = self.document.source().get(span.start..span.end)?;
        let function = self.emulator.runtime.functions.get(name)?;
        if !matches!(
            function.body,
            Command::Group {
                subshell: false,
                ..
            }
        ) {
            return None;
        }
        Some((command.clone(), function.clone(), item.pipeline.negated))
    }

    pub(super) fn start_function(
        &mut self,
        command: &SimpleCommand,
        function: &BashFunction,
        negated: bool,
        host: &mut dyn Host,
    ) -> Result<(), BashError> {
        let result = (|| {
            host.consume_step(Engine::Bash, self.depth, "executing Bash command")?;
            let assignment_count = command
                .words
                .iter()
                .take_while(|word| is_assignment_word(&self.document, word))
                .count();
            let arguments = self.expand_function_arguments(command, assignment_count, host)?;
            let name = self
                .document
                .source()
                .get(
                    command.words[assignment_count].fragments[0].start
                        ..command.words[assignment_count].fragments[0].end,
                )
                .expect("function name span is valid");
            let pipe_causes = std::mem::take(&mut self.emulator.pipe_causes);
            let prepared = self.emulator.prepare_redirections(
                &self.document,
                &command.redirections,
                host,
                self.depth,
            );
            let (redirected, _) = match prepared {
                Ok(Ok(prepared)) => prepared,
                Ok(Err(mut output)) => {
                    self.emulator.pipe_causes = pipe_causes;
                    if negated {
                        output.code = i32::from(output.code == 0);
                    }
                    self.accept_output(output);
                    return Ok(());
                }
                Err(error) => {
                    self.emulator.pipe_causes = pipe_causes;
                    return Err(error);
                }
            };
            let previous_input = redirected.map_or(SavedFunctionInput::Inherited, |input| {
                SavedFunctionInput::Redirected(self.emulator.stdin.replace(input))
            });
            host.emit(
                TraceEvent::new(
                    self.depth,
                    Engine::Bash,
                    EventKind::Command,
                    format!("emulating Bash command {name}"),
                )
                .with_data("arguments", arguments.join(" ")),
            );
            if let Err(error) = host.consume_step(
                Engine::Bash,
                self.depth.saturating_add(1),
                "executing Bash command",
            ) {
                self.emulator.pipe_causes = pipe_causes;
                previous_input.restore(&mut self.emulator);
                return Err(error.into());
            }
            let Command::Group { body, .. } = &function.body else {
                unreachable!("cooperative functions have group bodies");
            };
            let positional = std::mem::replace(&mut self.emulator.runtime.positional, arguments);
            let flow = std::mem::take(&mut self.emulator.runtime.flow);
            let emulator = std::mem::take(&mut self.emulator);
            let mut execution = self.group_execution(emulator, body.clone());
            execution.document = function.document.with_shared_program(body.clone());
            execution.depth = self.depth.saturating_add(2);
            self.group = Some(ActiveGroup {
                execution: Box::new(execution),
                negated,
                subshell: false,
                repetition: Some(Repetition::Function(FunctionContinuation {
                    positional,
                    flow,
                    pipe_causes,
                    previous_input,
                })),
            });
            Ok(())
        })();
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn expand_function_arguments(
        &mut self,
        command: &SimpleCommand,
        assignment_count: usize,
        host: &mut dyn Host,
    ) -> Result<Vec<String>, BashError> {
        let mut arguments = Vec::new();
        let declaration = is_declaration_word(&self.document, &command.words[assignment_count]);
        for word in &command.words[assignment_count + 1..] {
            if declaration && is_assignment_word(&self.document, word) {
                arguments.push(self.emulator.expand_word(
                    &self.document,
                    word,
                    host,
                    self.depth,
                )?);
            } else {
                arguments.extend(self.emulator.expand_word_values(
                    &self.document,
                    word,
                    host,
                    self.depth,
                )?);
            }
        }
        for word in &command.words[..assignment_count] {
            let word = self
                .emulator
                .expand_word(&self.document, word, host, self.depth)?;
            if let Some((name, value)) = parse_assignment(&word) {
                self.emulator.assign_variable(name, value, host, self.depth);
            }
        }
        Ok(arguments)
    }

    pub(super) fn finish_function(
        &mut self,
        mut active: ActiveGroup,
        host: &mut dyn Host,
    ) -> Result<bool, BashError> {
        let Some(Repetition::Function(function)) = active.repetition.take() else {
            unreachable!("function is active");
        };
        let mut execution = *active.execution;
        match execution.emulator.runtime.flow {
            FlowControl::Return(code) => {
                execution.aggregate.code = code;
                execution.emulator.runtime.flow = function.flow;
            }
            FlowControl::None => execution.emulator.runtime.flow = function.flow,
            FlowControl::Break | FlowControl::Continue | FlowControl::Exit(_) => {}
        }
        execution.emulator.runtime.positional = function.positional;
        execution.emulator.pipe_causes = function.pipe_causes;
        function.previous_input.restore(&mut execution.emulator);
        let result = (|| {
            host.check_analysis_limit()?;
            execution.emulator.flush_output_process_substitutions(
                &mut execution.aggregate,
                host,
                self.depth,
            )?;
            BashEmulator::emit_command_output(&execution.aggregate, host, self.depth);
            Ok(())
        })();
        active.execution = Box::new(execution);
        self.finish_group(active);
        if result.is_err() {
            self.failed = true;
        }
        result.map(|()| true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use emulator_core::{AnalysisLimits, VirtualHost};

    #[test]
    fn failed_function_restores_callers_positional_arguments() {
        for redirect in ["", " <<< redirected"] {
            let mut host = VirtualHost::linux(AnalysisLimits {
                max_execution_steps: Some(5),
                ..AnalysisLimits::default()
            });
            host.begin_execution();
            let mut emulator = BashEmulator::new();
            emulator.set_stdin(b"original".to_vec());
            let mut execution = emulator
                .start_execution(
                    &format!("f() {{ echo one; echo two; }}; f inner{redirect}"),
                    "bash",
                    &["outer"],
                    &mut host,
                    0,
                )
                .unwrap();
            execution.enable_cooperative_background();
            assert!(execution.step(&mut host).unwrap().is_none());
            assert!(execution.step(&mut host).unwrap().is_none());
            assert!(execution.step(&mut host).is_err());
            let emulator = execution.into_emulator();
            assert_eq!(emulator.runtime.positional, ["outer"]);
            assert_eq!(emulator.runtime.flow, FlowControl::None);
            assert_eq!(emulator.stdin.unwrap().remaining(), b"original");
            host.end_execution();
        }
    }
}
