use super::{
    builtins, is_assignment_word, is_declaration_word, parse_assignment, BashEmulator, BashError,
    BashFunction, CommandOutput, Engine, EventKind, FlowControl, Host, InputStream, ParsedDocument,
    SimpleCommand, TraceEvent,
};

impl BashEmulator {
    pub(super) fn execute_simple(
        &mut self,
        document: &ParsedDocument,
        command: &SimpleCommand,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, BashError> {
        let assignment_count = command
            .words
            .iter()
            .take_while(|word| is_assignment_word(document, word))
            .count();
        let declaration = command
            .words
            .get(assignment_count)
            .is_some_and(|word| is_declaration_word(document, word));
        let mut words = Vec::new();
        for word in &command.words[assignment_count..] {
            if declaration && is_assignment_word(document, word) {
                words.push(self.expand_word(document, word, host, depth)?);
            } else {
                words.extend(self.expand_word_values(document, word, host, depth)?);
            }
        }
        for word in &command.words[..assignment_count] {
            let word = self.expand_word(document, word, host, depth)?;
            if let Some((name, value)) = parse_assignment(&word) {
                self.assign_variable(name, value, host, depth);
            }
        }
        let arguments = words.as_slice();
        let input_causes = std::mem::take(&mut self.pipe_causes);
        let (redirected, output_redirections) =
            match self.prepare_redirections(document, &command.redirections, host, depth)? {
                Ok(redirections) => redirections,
                Err(output) => return Ok(output),
            };
        let previous_input = redirected.map(|input| self.stdin.replace(input));
        let input = self
            .stdin
            .as_ref()
            .map(InputStream::lines)
            .unwrap_or_default();
        let raw_input = self.stdin.as_ref().map(|stdin| stdin.remaining().to_vec());
        let result = (|| -> Result<CommandOutput, BashError> {
            Ok(if let Some((name, arguments)) = arguments.split_first() {
                host.emit(
                    TraceEvent::new(
                        depth,
                        Engine::Bash,
                        EventKind::Command,
                        format!("emulating Bash command {name}"),
                    )
                    .with_data("arguments", arguments.join(" ")),
                );
                if let Some(function) = self.runtime.functions.get(name).cloned() {
                    self.execute_function(&function, arguments, host, depth)?
                } else if let Some(output) = builtins::execute(
                    self,
                    name,
                    arguments,
                    &input,
                    raw_input.as_deref(),
                    &input_causes,
                    host,
                    depth,
                )? {
                    output
                } else {
                    self.execute_external(
                        name,
                        arguments,
                        raw_input.unwrap_or_default(),
                        input_causes,
                        host,
                        depth,
                    )?
                }
            } else {
                CommandOutput::default()
            })
        })();
        if let Some(previous_input) = previous_input {
            self.stdin = previous_input;
        }
        let mut output = match result.and_then(|output| {
            host.check_analysis_limit()?;
            Ok(output)
        }) {
            Ok(output) => output,
            Err(error) => {
                output_redirections.close(host);
                return Err(error);
            }
        };
        Self::apply_output_redirections(output_redirections, &mut output, host, depth)?;
        self.flush_output_process_substitutions(&mut output, host, depth)?;
        Self::emit_command_output(&output, host, depth);
        Ok(output)
    }

    pub(super) fn emit_command_output(output: &CommandOutput, host: &mut dyn Host, depth: usize) {
        for line in &output.stdout {
            host.emit(
                TraceEvent::new(depth, Engine::Bash, EventKind::Output, line.clone())
                    .with_data("stream", "stdout")
                    .with_data("exit_code", output.code.to_string()),
            );
        }
        for line in &output.stderr {
            host.emit(
                TraceEvent::new(depth, Engine::Bash, EventKind::Output, line.clone())
                    .with_data("stream", "stderr")
                    .with_data("exit_code", output.code.to_string()),
            );
        }
    }

    fn execute_function(
        &mut self,
        function: &BashFunction,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, BashError> {
        let previous = std::mem::replace(&mut self.runtime.positional, arguments.to_vec());
        let saved_flow = self.runtime.flow.clone();
        self.runtime.flow = FlowControl::None;
        let mut output =
            match self.execute_command(&function.document, &function.body, host, depth + 1) {
                Ok(output) => output,
                Err(error) => {
                    self.runtime.positional = previous;
                    self.runtime.flow = saved_flow;
                    return Err(error);
                }
            };
        match self.runtime.flow {
            FlowControl::Return(code) => {
                output.code = code;
                self.runtime.flow = saved_flow;
            }
            FlowControl::None => self.runtime.flow = saved_flow,
            FlowControl::Break | FlowControl::Continue | FlowControl::Exit(_) => {}
        }
        self.runtime.positional = previous;
        Ok(output)
    }
}
