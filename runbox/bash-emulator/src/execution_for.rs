use super::{
    ast::Word, ActiveGroup, BashError, BashExecution, Command, CommandOutput, Engine, FlowControl,
    ForRepetition, Host, ListItem, Program, Repetition,
};
use std::sync::Arc;

impl BashExecution {
    pub(super) fn cooperative_for(
        &self,
        item: &ListItem,
    ) -> Option<(String, Vec<Word>, Arc<Program>, bool)> {
        if !self.cooperative_background || item.background {
            return None;
        }
        match item.pipeline.commands.as_slice() {
            [Command::For { name, words, body }] => Some((
                name.clone(),
                words.clone(),
                body.clone(),
                item.pipeline.negated,
            )),
            _ => None,
        }
    }

    pub(super) fn start_for(
        &mut self,
        name: String,
        words: &[Word],
        body: Arc<Program>,
        negated: bool,
        host: &mut dyn Host,
    ) -> Result<bool, BashError> {
        let values = self.prepare_for_values(words, host);
        let values = match values {
            Ok(values) => values,
            Err(error) => {
                self.failed = true;
                return Err(error);
            }
        };
        let mut remaining = values.into_iter();
        let Some(first) = remaining.next() else {
            self.aggregate.code = i32::from(negated);
            self.emulator.runtime.last_status = self.aggregate.code;
            return Ok(false);
        };
        if host.limits().max_loop_iterations == 0 {
            self.failed = true;
            return Err(BashError::LoopLimit { limit: 0 });
        }
        self.emulator.runtime.variables.insert(name.clone(), first);
        let emulator = std::mem::take(&mut self.emulator);
        self.group = Some(ActiveGroup {
            execution: Box::new(self.group_execution(emulator, body.clone())),
            negated,
            subshell: false,
            repetition: Some(Repetition::For(ForRepetition {
                name,
                remaining,
                body,
                iterations: 1,
                output: CommandOutput::default(),
            })),
        });
        Ok(true)
    }

    fn prepare_for_values(
        &mut self,
        words: &[Word],
        host: &mut dyn Host,
    ) -> Result<Vec<String>, BashError> {
        host.consume_step(Engine::Bash, self.depth, "executing Bash command")?;
        if words.is_empty() {
            return Ok(self.emulator.runtime.positional.clone());
        }
        let mut values = Vec::new();
        for word in words {
            values.extend(self.emulator.expand_word_values(
                &self.document,
                word,
                host,
                self.depth,
            )?);
        }
        Ok(values)
    }

    pub(super) fn finish_for_iteration(
        &mut self,
        mut active: ActiveGroup,
        host: &mut dyn Host,
    ) -> Result<bool, BashError> {
        let Some(Repetition::For(mut repetition)) = active.repetition.take() else {
            unreachable!("for loop is active");
        };
        let mut execution = *active.execution;
        repetition.output.append_stdout(&mut execution.aggregate);
        repetition.output.append_stderr(&mut execution.aggregate);
        repetition
            .output
            .causes
            .append(&mut execution.aggregate.causes);
        repetition.output.code = execution.aggregate.code;
        let should_continue = match std::mem::take(&mut execution.emulator.runtime.flow) {
            FlowControl::None | FlowControl::Continue => true,
            FlowControl::Break => false,
            flow @ (FlowControl::Return(_) | FlowControl::Exit(_)) => {
                execution.emulator.runtime.flow = flow;
                false
            }
        };
        if let Some(value) = should_continue
            .then(|| repetition.remaining.next())
            .flatten()
        {
            let limit = host.limits().max_loop_iterations;
            if repetition.iterations >= limit {
                self.failed = true;
                return Err(BashError::LoopLimit { limit });
            }
            execution
                .emulator
                .runtime
                .variables
                .insert(repetition.name.clone(), value);
            repetition.iterations += 1;
            active.execution =
                Box::new(self.group_execution(execution.emulator, repetition.body.clone()));
            active.repetition = Some(Repetition::For(repetition));
            self.group = Some(active);
            return Ok(false);
        }
        execution.aggregate = repetition.output;
        active.execution = Box::new(execution);
        self.finish_group(active);
        Ok(true)
    }
}
