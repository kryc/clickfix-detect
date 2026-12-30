use super::{
    ast::{CaseArm, Word},
    shell_pattern_matches, ActiveGroup, BashError, BashExecution, Command, Engine, Host, ListItem,
    Program,
};
use std::sync::Arc;

impl BashExecution {
    pub(super) fn cooperative_case(&self, item: &ListItem) -> Option<(Word, Vec<CaseArm>, bool)> {
        if !self.cooperative_background || item.background {
            return None;
        }
        match item.pipeline.commands.as_slice() {
            [Command::Case { word, arms }] => {
                Some((word.clone(), arms.clone(), item.pipeline.negated))
            }
            _ => None,
        }
    }

    pub(super) fn start_case(
        &mut self,
        word: &Word,
        arms: &[CaseArm],
        negated: bool,
        host: &mut dyn Host,
    ) -> Result<(), BashError> {
        let selected = match self.select_case(word, arms, host) {
            Ok(selected) => selected,
            Err(error) => {
                self.failed = true;
                return Err(error);
            }
        };
        let Some(body) = selected else {
            self.aggregate.code = i32::from(negated);
            self.emulator.runtime.last_status = self.aggregate.code;
            return Ok(());
        };
        let emulator = std::mem::take(&mut self.emulator);
        self.group = Some(ActiveGroup {
            execution: Box::new(self.group_execution(emulator, body)),
            negated,
            subshell: false,
            repetition: None,
        });
        Ok(())
    }

    fn select_case(
        &mut self,
        word: &Word,
        arms: &[CaseArm],
        host: &mut dyn Host,
    ) -> Result<Option<Arc<Program>>, BashError> {
        host.consume_step(Engine::Bash, self.depth, "executing Bash command")?;
        let value = self
            .emulator
            .expand_word(&self.document, word, host, self.depth)?;
        for arm in arms {
            for pattern in &arm.patterns {
                let pattern =
                    self.emulator
                        .expand_word(&self.document, pattern, host, self.depth)?;
                if shell_pattern_matches(&value, &pattern) {
                    return Ok(Some(arm.body.clone()));
                }
            }
        }
        Ok(None)
    }
}
