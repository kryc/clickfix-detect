use super::{BashEmulator, BashError, CommandOutput, Host, ParsedDocument, Pipeline};

impl BashEmulator {
    pub(super) fn execute_pipeline(
        &mut self,
        document: &ParsedDocument,
        pipeline: &Pipeline,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, BashError> {
        let previous_causes = std::mem::take(&mut self.pipe_causes);
        self.pipe_causes.clone_from(&previous_causes);
        let result = (|| {
            let mut aggregate_stderr = CommandOutput::default();
            let mut output = CommandOutput::default();
            let mut piped = None;
            for (index, command) in pipeline.commands.iter().enumerate() {
                output = if pipeline.commands.len() > 1 {
                    let mut stage = self.clone();
                    if index > 0 {
                        stage.stdin = piped.take();
                    }
                    stage.pipe_causes = std::mem::take(&mut self.pipe_causes);
                    let output = super::with_isolated_environment(host, |host| {
                        stage.execute_command(document, command, host, depth)
                    })?;
                    if index == 0 {
                        self.stdin = stage.stdin;
                    }
                    output
                } else {
                    self.execute_command(document, command, host, depth)?
                };
                aggregate_stderr.append_stderr(&mut output);
                if index + 1 < pipeline.commands.len() {
                    piped = Some(output.take_pipeline_input(host, depth)?);
                    self.pipe_causes = std::mem::take(&mut output.causes);
                }
            }
            output.stderr = aggregate_stderr.stderr;
            output.raw_stderr = aggregate_stderr.raw_stderr;
            if pipeline.negated {
                output.code = i32::from(output.code == 0);
            }
            Ok(output)
        })();
        self.pipe_causes = previous_causes;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use emulator_core::{AnalysisLimits, CausalEntity, VirtualHost};

    #[test]
    fn pipeline_failure_restores_inherited_causes() {
        for limits in [
            AnalysisLimits {
                max_accounted_memory_bytes: Some(0),
                ..AnalysisLimits::default()
            },
            AnalysisLimits {
                max_steps: 0,
                ..AnalysisLimits::default()
            },
            AnalysisLimits {
                max_steps: 1,
                ..AnalysisLimits::default()
            },
        ] {
            let mut host = VirtualHost::linux(limits);
            let mut emulator = BashEmulator::new();
            let cause = CausalEntity::VirtualFile {
                path: "/tmp/input".into(),
            };
            emulator.pipe_causes = vec![cause.clone()];
            let document = ParsedDocument::parse("echo value | cat");
            let pipeline = &document.program().items[0].pipeline;
            assert!(emulator
                .execute_pipeline(&document, pipeline, &mut host, 0)
                .is_err());
            assert_eq!(emulator.pipe_causes, vec![cause]);
        }
    }
}
