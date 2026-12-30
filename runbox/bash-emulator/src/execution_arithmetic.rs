use super::{
    ActiveGroup, ArithmeticRepetition, BashError, BashExecution, Command, CommandOutput, Engine,
    FlowControl, Host, ListItem, Program, Repetition,
};
use std::sync::Arc;

impl BashExecution {
    pub(super) fn cooperative_arithmetic(
        &self,
        item: &ListItem,
    ) -> Option<(String, String, String, Arc<Program>, bool)> {
        if !self.cooperative_background || item.background {
            return None;
        }
        match item.pipeline.commands.as_slice() {
            [Command::ForArithmetic {
                initializer,
                condition,
                update,
                body,
            }] => Some((
                initializer.clone(),
                condition.clone(),
                update.clone(),
                body.clone(),
                item.pipeline.negated,
            )),
            _ => None,
        }
    }

    pub(super) fn start_arithmetic(
        &mut self,
        initializer: &str,
        condition: String,
        update: String,
        body: Arc<Program>,
        negated: bool,
        host: &mut dyn Host,
    ) -> Result<(), BashError> {
        if let Err(error) = host.consume_step(Engine::Bash, self.depth, "executing Bash command") {
            self.failed = true;
            return Err(error.into());
        }
        self.emulator
            .execute_arithmetic_statement(initializer, host, self.depth);
        if host.limits().max_loop_iterations == 0
            || (!condition.is_empty()
                && self
                    .emulator
                    .evaluate_arithmetic_expression(&condition, host)
                    == 0)
        {
            self.aggregate.code = i32::from(negated);
            self.emulator.runtime.last_status = self.aggregate.code;
            return Ok(());
        }
        let emulator = std::mem::take(&mut self.emulator);
        self.group = Some(ActiveGroup {
            execution: Box::new(self.group_execution(emulator, body.clone())),
            negated,
            subshell: false,
            repetition: Some(Repetition::Arithmetic(ArithmeticRepetition {
                condition,
                update,
                body,
                iterations: 0,
                output: CommandOutput::default(),
            })),
        });
        Ok(())
    }

    pub(super) fn finish_arithmetic_iteration(
        &mut self,
        mut active: ActiveGroup,
        host: &mut dyn Host,
    ) -> Result<bool, BashError> {
        let Some(Repetition::Arithmetic(mut repetition)) = active.repetition.take() else {
            unreachable!("arithmetic loop is active");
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
        if should_continue {
            execution
                .emulator
                .execute_arithmetic_statement(&repetition.update, host, self.depth);
            repetition.iterations += 1;
            let limit = host.limits().max_loop_iterations;
            if repetition.iterations >= limit {
                self.failed = true;
                return Err(BashError::LoopLimit { limit });
            }
            if repetition.condition.is_empty()
                || execution
                    .emulator
                    .evaluate_arithmetic_expression(&repetition.condition, host)
                    != 0
            {
                active.execution =
                    Box::new(self.group_execution(execution.emulator, repetition.body.clone()));
                active.repetition = Some(Repetition::Arithmetic(repetition));
                self.group = Some(active);
                return Ok(false);
            }
        }
        execution.aggregate = repetition.output;
        active.execution = Box::new(execution);
        self.finish_group(active);
        Ok(true)
    }
}
