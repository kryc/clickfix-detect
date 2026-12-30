use super::{
    ActiveGroup, BashError, BashExecution, Command, CommandOutput, Engine, FlowControl, Host,
    ListItem, Program, Repetition, WhileRepetition,
};
use std::sync::Arc;

impl BashExecution {
    pub(super) fn cooperative_while(
        &self,
        item: &ListItem,
    ) -> Option<(Arc<Program>, Arc<Program>, bool, bool)> {
        if !self.cooperative_background || item.background {
            return None;
        }
        match item.pipeline.commands.as_slice() {
            [Command::While {
                condition,
                body,
                until,
            }] => Some((
                condition.clone(),
                body.clone(),
                *until,
                item.pipeline.negated,
            )),
            _ => None,
        }
    }

    pub(super) fn start_while(
        &mut self,
        condition: Arc<Program>,
        body: Arc<Program>,
        until: bool,
        negated: bool,
        host: &mut dyn Host,
    ) -> Result<(), BashError> {
        if let Err(error) = host.consume_step(Engine::Bash, self.depth, "executing Bash command") {
            self.failed = true;
            return Err(error.into());
        }
        if host.limits().max_loop_iterations == 0 {
            self.aggregate.code = i32::from(negated);
            self.emulator.runtime.last_status = self.aggregate.code;
            return Ok(());
        }
        let emulator = std::mem::take(&mut self.emulator);
        self.group = Some(ActiveGroup {
            execution: Box::new(self.group_execution(emulator, condition.clone())),
            negated,
            subshell: false,
            repetition: Some(Repetition::While(WhileRepetition {
                condition,
                body,
                until,
                in_condition: true,
                iterations: 0,
                output: CommandOutput::default(),
            })),
        });
        Ok(())
    }

    pub(super) fn finish_while_phase(
        &mut self,
        mut active: ActiveGroup,
        host: &mut dyn Host,
    ) -> Result<bool, BashError> {
        let Some(Repetition::While(mut repetition)) = active.repetition.take() else {
            unreachable!("while loop is active");
        };
        let mut execution = *active.execution;
        repetition.output.append_stdout(&mut execution.aggregate);
        repetition.output.append_stderr(&mut execution.aggregate);
        repetition
            .output
            .causes
            .append(&mut execution.aggregate.causes);
        if repetition.in_condition {
            let selected = if repetition.until {
                execution.aggregate.code != 0
            } else {
                execution.aggregate.code == 0
            };
            if selected {
                repetition.in_condition = false;
                active.execution =
                    Box::new(self.group_execution(execution.emulator, repetition.body.clone()));
                active.repetition = Some(Repetition::While(repetition));
                self.group = Some(active);
                return Ok(false);
            }
        } else {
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
                repetition.iterations += 1;
                let limit = host.limits().max_loop_iterations;
                if repetition.iterations >= limit {
                    self.failed = true;
                    return Err(BashError::LoopLimit { limit });
                }
                repetition.in_condition = true;
                active.execution = Box::new(
                    self.group_execution(execution.emulator, repetition.condition.clone()),
                );
                active.repetition = Some(Repetition::While(repetition));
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
