use super::{
    ast, shell_pattern_matches, BashEmulator, BashError, BashFunction, Command, CommandOutput,
    Engine, FlowControl, Host, ParsedDocument, Program, Redirection,
};

impl BashEmulator {
    pub(super) fn execute_command(
        &mut self,
        document: &ParsedDocument,
        command: &Command,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, BashError> {
        host.consume_step(Engine::Bash, depth, "executing Bash command")?;
        let output = match command {
            Command::Simple(command) => self.execute_simple(document, command, host, depth)?,
            Command::If {
                branches,
                else_body,
            } => {
                let mut selected = None;
                let mut aggregate = CommandOutput::default();
                for (condition, body) in branches {
                    let mut condition_output =
                        self.execute_program(document, condition, host, depth + 1)?;
                    aggregate.append_stdout(&mut condition_output);
                    aggregate.append_stderr(&mut condition_output);
                    if condition_output.code == 0 {
                        selected = Some(body);
                        break;
                    }
                }
                if let Some(body) = selected.or(else_body.as_ref()) {
                    let mut body_output = self.execute_program(document, body, host, depth + 1)?;
                    aggregate.append_stdout(&mut body_output);
                    aggregate.append_stderr(&mut body_output);
                    aggregate.code = body_output.code;
                }
                aggregate
            }
            Command::Case { word, arms } => self.execute_case(document, word, arms, host, depth)?,
            Command::For { name, words, body } => {
                self.execute_for(document, name, words, body, host, depth)?
            }
            Command::ForArithmetic {
                initializer,
                condition,
                update,
                body,
            } => self.execute_arithmetic_for(
                document,
                (initializer, condition, update),
                body,
                host,
                depth,
            )?,
            Command::While {
                condition,
                body,
                until,
            } => self.execute_while(document, (condition, *until), body, host, depth)?,
            Command::Function { name, body } => {
                self.runtime.functions.insert(
                    name.clone(),
                    BashFunction {
                        document: document.clone(),
                        body: *body.clone(),
                    },
                );
                CommandOutput::default()
            }
            Command::Arithmetic { expression } => CommandOutput {
                code: i32::from(self.execute_arithmetic_statement(expression, host, depth) == 0),
                ..CommandOutput::default()
            },
            Command::Conditional { expression } => {
                let matched = self.evaluate_conditional(expression, host, depth)?;
                CommandOutput {
                    code: i32::from(!matched),
                    ..CommandOutput::default()
                }
            }
            Command::Group { body, subshell } => {
                if *subshell {
                    let mut nested = self.clone();
                    let result = super::with_isolated_environment(host, |host| {
                        nested.execute_program(document, body, host, depth + 1)
                    });
                    self.stdin = nested.stdin;
                    result?
                } else {
                    self.execute_program(document, body, host, depth + 1)?
                }
            }
            Command::Redirected {
                command,
                redirections,
            } => self.execute_redirected(document, command, redirections, host, depth)?,
        };
        Ok(output)
    }

    fn execute_case(
        &mut self,
        document: &ParsedDocument,
        word: &ast::Word,
        arms: &[ast::CaseArm],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, BashError> {
        let value = self.expand_word(document, word, host, depth)?;
        let mut selected = None;
        for arm in arms {
            let mut matched = false;
            for pattern in &arm.patterns {
                let pattern = self.expand_word(document, pattern, host, depth)?;
                if shell_pattern_matches(&value, &pattern) {
                    matched = true;
                    break;
                }
            }
            if matched {
                selected = Some(&arm.body);
                break;
            }
        }
        if let Some(body) = selected {
            self.execute_program(document, body, host, depth + 1)
        } else {
            Ok(CommandOutput::default())
        }
    }

    fn execute_redirected(
        &mut self,
        document: &ParsedDocument,
        command: &Command,
        redirections: &[Redirection],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, BashError> {
        let (redirected, mut output_redirections) =
            match self.prepare_redirections(document, redirections, host, depth)? {
                Ok(redirections) => redirections,
                Err(output) => return Ok(output),
            };
        let previous_input = redirected.map(|input| self.stdin.replace(input));
        let mut streamed = false;
        let result = if let Command::Group { body, subshell } = command {
            if output_redirections.redirected && self.can_stream_output_group(document, body) {
                streamed = true;
                (|| {
                    host.consume_step(
                        Engine::Bash,
                        depth.saturating_add(1),
                        "executing Bash command",
                    )?;
                    if *subshell {
                        let mut nested = self.clone();
                        let result = super::with_isolated_environment(host, |host| {
                            nested.execute_program_with_redirections(
                                document,
                                body,
                                host,
                                depth.saturating_add(2),
                                Some((&mut output_redirections, depth)),
                            )
                        });
                        self.stdin = nested.stdin;
                        result
                    } else {
                        self.execute_program_with_redirections(
                            document,
                            body,
                            host,
                            depth.saturating_add(2),
                            Some((&mut output_redirections, depth)),
                        )
                    }
                })()
            } else {
                self.execute_command(document, command, host, depth + 1)
            }
        } else {
            self.execute_command(document, command, host, depth + 1)
        };
        if let Some(previous_input) = previous_input {
            self.stdin = previous_input;
        }
        let mut output = match result {
            Ok(output) => output,
            Err(error) => {
                output_redirections.close(host);
                return Err(error);
            }
        };
        if streamed {
            let mut empty = CommandOutput {
                causes: output.causes.clone(),
                ..CommandOutput::default()
            };
            let result = Self::write_output_redirections(
                &mut output_redirections,
                &mut empty,
                host,
                depth,
                true,
            );
            output_redirections.close(host);
            result?;
        } else {
            Self::apply_output_redirections(output_redirections, &mut output, host, depth)?;
        }
        Ok(output)
    }

    fn execute_for(
        &mut self,
        document: &ParsedDocument,
        name: &str,
        words: &[ast::Word],
        body: &Program,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, BashError> {
        let values = if words.is_empty() {
            self.runtime.positional.clone()
        } else {
            let mut values = Vec::new();
            for word in words {
                values.extend(self.expand_word_values(document, word, host, depth)?);
            }
            values
        };
        let mut aggregate = CommandOutput::default();
        for (index, value) in values.into_iter().enumerate() {
            if index >= host.limits().max_loop_iterations {
                return Err(BashError::LoopLimit {
                    limit: host.limits().max_loop_iterations,
                });
            }
            self.runtime.variables.insert(name.into(), value);
            let mut iteration = self.execute_program(document, body, host, depth + 1)?;
            aggregate.append_stdout(&mut iteration);
            aggregate.append_stderr(&mut iteration);
            aggregate.code = iteration.code;
            match self.runtime.flow {
                FlowControl::Break => {
                    self.runtime.flow = FlowControl::None;
                    break;
                }
                FlowControl::Continue => self.runtime.flow = FlowControl::None,
                FlowControl::Return(_) | FlowControl::Exit(_) => break,
                FlowControl::None => {}
            }
        }
        Ok(aggregate)
    }

    fn execute_arithmetic_for(
        &mut self,
        document: &ParsedDocument,
        expressions: (&str, &str, &str),
        body: &Program,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, BashError> {
        let (initializer, condition, update) = expressions;
        self.execute_arithmetic_statement(initializer, host, depth);
        let mut aggregate = CommandOutput::default();
        for index in 0..host.limits().max_loop_iterations {
            if !condition.is_empty() && self.evaluate_arithmetic_expression(condition, host) == 0 {
                break;
            }
            let mut iteration = self.execute_program(document, body, host, depth + 1)?;
            aggregate.append_stdout(&mut iteration);
            aggregate.append_stderr(&mut iteration);
            aggregate.code = iteration.code;
            match self.runtime.flow {
                FlowControl::Break => {
                    self.runtime.flow = FlowControl::None;
                    break;
                }
                FlowControl::Continue => self.runtime.flow = FlowControl::None,
                FlowControl::Return(_) | FlowControl::Exit(_) => break,
                FlowControl::None => {}
            }
            self.execute_arithmetic_statement(update, host, depth);
            if index + 1 == host.limits().max_loop_iterations {
                return Err(BashError::LoopLimit {
                    limit: host.limits().max_loop_iterations,
                });
            }
        }
        Ok(aggregate)
    }

    fn execute_while(
        &mut self,
        document: &ParsedDocument,
        condition: (&Program, bool),
        body: &Program,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, BashError> {
        let (condition, until) = condition;
        let mut aggregate = CommandOutput::default();
        for index in 0..host.limits().max_loop_iterations {
            let mut condition_output =
                self.execute_program(document, condition, host, depth + 1)?;
            aggregate.append_stdout(&mut condition_output);
            aggregate.append_stderr(&mut condition_output);
            let selected = if until {
                condition_output.code != 0
            } else {
                condition_output.code == 0
            };
            if !selected {
                break;
            }
            let mut iteration = self.execute_program(document, body, host, depth + 1)?;
            aggregate.append_stdout(&mut iteration);
            aggregate.append_stderr(&mut iteration);
            aggregate.code = iteration.code;
            match self.runtime.flow {
                FlowControl::Break => {
                    self.runtime.flow = FlowControl::None;
                    break;
                }
                FlowControl::Continue => self.runtime.flow = FlowControl::None,
                FlowControl::Return(_) | FlowControl::Exit(_) => break,
                FlowControl::None => {}
            }
            if index + 1 == host.limits().max_loop_iterations {
                return Err(BashError::LoopLimit {
                    limit: host.limits().max_loop_iterations,
                });
            }
        }
        Ok(aggregate)
    }
}
