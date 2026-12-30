use super::{
    ast::IfBranch, ActiveGroup, BashError, BashExecution, Command, CommandOutput, Engine, Host,
    IfContinuation, ListItem, Program, Repetition,
};
use std::sync::Arc;

impl BashExecution {
    pub(super) fn cooperative_if(
        &self,
        item: &ListItem,
    ) -> Option<(Vec<IfBranch>, Option<Arc<Program>>, bool)> {
        if !self.cooperative_background || item.background {
            return None;
        }
        match item.pipeline.commands.as_slice() {
            [Command::If {
                branches,
                else_body,
            }] => Some((branches.clone(), else_body.clone(), item.pipeline.negated)),
            _ => None,
        }
    }

    pub(super) fn start_if(
        &mut self,
        branches: Vec<IfBranch>,
        else_body: Option<Arc<Program>>,
        negated: bool,
        host: &mut dyn Host,
    ) -> Result<(), BashError> {
        if let Err(error) = host.consume_step(Engine::Bash, self.depth, "executing Bash command") {
            self.failed = true;
            return Err(error.into());
        }
        let (body, in_condition) = if let Some((condition, _)) = branches.first() {
            (condition.clone(), true)
        } else if let Some(body) = &else_body {
            (body.clone(), false)
        } else {
            self.aggregate.code = i32::from(negated);
            self.emulator.runtime.last_status = self.aggregate.code;
            return Ok(());
        };
        let emulator = std::mem::take(&mut self.emulator);
        self.group = Some(ActiveGroup {
            execution: Box::new(self.group_execution(emulator, body)),
            negated,
            subshell: false,
            repetition: Some(Repetition::If(IfContinuation {
                branches,
                else_body,
                branch: 0,
                in_condition,
                output: CommandOutput::default(),
            })),
        });
        Ok(())
    }

    pub(super) fn finish_if_phase(&mut self, mut active: ActiveGroup) -> bool {
        let Some(Repetition::If(mut continuation)) = active.repetition.take() else {
            unreachable!("if statement is active");
        };
        let mut execution = *active.execution;
        continuation.output.append_stdout(&mut execution.aggregate);
        continuation.output.append_stderr(&mut execution.aggregate);
        continuation
            .output
            .causes
            .append(&mut execution.aggregate.causes);
        if continuation.in_condition {
            let next = if execution.aggregate.code == 0 {
                continuation.in_condition = false;
                Some(continuation.branches[continuation.branch].1.clone())
            } else {
                continuation.branch += 1;
                if let Some((condition, _)) = continuation.branches.get(continuation.branch) {
                    Some(condition.clone())
                } else {
                    continuation.in_condition = false;
                    continuation.else_body.take()
                }
            };
            if let Some(next) = next {
                active.execution = Box::new(self.group_execution(execution.emulator, next));
                active.repetition = Some(Repetition::If(continuation));
                self.group = Some(active);
                return false;
            }
        } else {
            continuation.output.code = execution.aggregate.code;
        }
        execution.aggregate = continuation.output;
        active.execution = Box::new(execution);
        self.finish_group(active);
        true
    }
}
