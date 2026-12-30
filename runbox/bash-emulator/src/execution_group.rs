use super::{
    BashError, BashExecution, Command, CommandOutput, Engine, FlowControl, Host, ListItem, Program,
};
use std::sync::Arc;

impl BashExecution {
    pub(super) fn cooperative_group(&self, item: &ListItem) -> Option<(Arc<Program>, bool)> {
        if !self.cooperative_background || item.background {
            return None;
        }
        match item.pipeline.commands.as_slice() {
            [Command::Group {
                body,
                subshell: false,
            }] => Some((body.clone(), item.pipeline.negated)),
            _ => None,
        }
    }

    pub(super) fn resume_group(&mut self, host: &mut dyn Host) -> Result<bool, BashError> {
        if self.group.is_none() {
            return Ok(true);
        }
        if !self.step_group(host)? {
            return Ok(false);
        }
        Ok(self.next_item >= self.document.program().items.len()
            || !matches!(self.emulator.runtime.flow, FlowControl::None))
    }

    pub(super) fn start_group(
        &mut self,
        body: Arc<Program>,
        negated: bool,
        host: &mut dyn Host,
    ) -> Result<(), BashError> {
        if let Err(error) = host.consume_step(Engine::Bash, self.depth, "executing Bash command") {
            self.failed = true;
            return Err(error.into());
        }
        let emulator = std::mem::take(&mut self.emulator);
        let stdin_before = emulator
            .stdin
            .as_ref()
            .map_or(0, |input| input.remaining().len());
        let aggregate = CommandOutput {
            code: emulator.runtime.last_status,
            ..CommandOutput::default()
        };
        self.group = Some(Box::new(Self {
            emulator,
            document: self.document.with_shared_program(body),
            next_item: 0,
            aggregate,
            stdin_before,
            depth: self.depth.saturating_add(1),
            result: None,
            failed: false,
            cooperative_background: self.cooperative_background,
            background: Vec::new(),
            group: None,
            group_negated: false,
            waiting: None,
            wait_variable: None,
            wait_input: None,
            wait_redirections: None,
        }));
        self.group_negated = negated;
        Ok(())
    }

    pub(super) fn step_group(&mut self, host: &mut dyn Host) -> Result<bool, BashError> {
        let group = self.group.as_mut().expect("group is active");
        let result = group.step(host);
        self.background.extend(group.take_background());
        let result = match result {
            Ok(result) => result,
            Err(error) => {
                self.failed = true;
                return Err(error);
            }
        };
        if result.is_none() {
            return Ok(false);
        }
        let group = *self.group.take().expect("group is active");
        self.emulator = group.emulator;
        let mut output = group.aggregate;
        if std::mem::take(&mut self.group_negated) {
            output.code = i32::from(output.code == 0);
        }
        self.aggregate.append_stdout(&mut output);
        self.aggregate.append_stderr(&mut output);
        self.aggregate.causes.append(&mut output.causes);
        self.aggregate.causes.sort();
        self.aggregate.causes.dedup();
        self.aggregate.code = output.code;
        self.emulator.runtime.last_status = output.code;
        Ok(true)
    }
}
