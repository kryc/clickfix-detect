use super::{
    BashEmulator, BashError, Command, CommandOutput, Host, ParsedDocument, Pipeline,
    PipelineProcess, PipelineProcessState,
};
use emulator_core::{HostError, ProcessIntent};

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
                    let process_id = host.register_pipeline_stage(&pipeline_stage_intent(
                        document, command, index, depth, &stage,
                    ))?;
                    if let Some(id) = process_id {
                        if !host.begin_pipeline_stage(id) {
                            return Err(HostError::SchedulerState.into());
                        }
                    }
                    let result = super::with_isolated_environment(host, |host| {
                        stage.execute_command(document, command, host, depth)
                    });
                    if let Some(id) = process_id {
                        let exit_code = result.as_ref().ok().map(|output| output.code);
                        if !host.finish_pipeline_stage(id, exit_code) {
                            return Err(HostError::SchedulerState.into());
                        }
                    }
                    let output = result?;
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

impl PipelineProcess {
    pub(super) fn register(host: &mut dyn Host, intent: &ProcessIntent) -> Result<Self, HostError> {
        let id = host.register_pipeline_stage(intent)?;
        Ok(Self {
            id,
            state: if id.is_some() {
                PipelineProcessState::Queued
            } else {
                PipelineProcessState::Unmodeled
            },
        })
    }

    pub(super) fn enter(&mut self, host: &mut dyn Host) -> bool {
        let Some(id) = self.id else {
            return true;
        };
        let entered = match self.state {
            PipelineProcessState::Queued => host.begin_pipeline_stage(id),
            PipelineProcessState::Suspended => host.resume_pipeline_stage(id),
            PipelineProcessState::Running | PipelineProcessState::Unmodeled => return true,
            PipelineProcessState::Unregistered | PipelineProcessState::Finished => return false,
        };
        if entered {
            self.state = PipelineProcessState::Running;
        }
        entered
    }

    pub(super) fn suspend(&mut self, host: &mut dyn Host) -> bool {
        let Some(id) = self.id else {
            return self.state == PipelineProcessState::Unmodeled
                || self.state == PipelineProcessState::Unregistered;
        };
        match self.state {
            PipelineProcessState::Running => {
                if !host.suspend_pipeline_stage(id) {
                    return false;
                }
                self.state = PipelineProcessState::Suspended;
                true
            }
            PipelineProcessState::Suspended
            | PipelineProcessState::Finished
            | PipelineProcessState::Unmodeled => true,
            PipelineProcessState::Unregistered | PipelineProcessState::Queued => false,
        }
    }

    pub(super) fn finish(&mut self, host: &mut dyn Host, exit_code: Option<i32>) -> bool {
        let Some(id) = self.id else {
            return matches!(
                self.state,
                PipelineProcessState::Unregistered | PipelineProcessState::Unmodeled
            );
        };
        if self.state != PipelineProcessState::Running || !host.finish_pipeline_stage(id, exit_code)
        {
            return false;
        }
        self.state = PipelineProcessState::Finished;
        true
    }

    pub(super) fn is_running(&self) -> bool {
        self.state == PipelineProcessState::Running
    }

    pub(super) fn is_unregistered(&self) -> bool {
        self.state == PipelineProcessState::Unregistered
    }

    pub(super) fn interrupt(&mut self, host: &mut dyn Host) -> bool {
        if matches!(
            self.state,
            PipelineProcessState::Unregistered
                | PipelineProcessState::Unmodeled
                | PipelineProcessState::Finished
        ) {
            return true;
        }
        self.enter(host) && self.finish(host, None)
    }
}

pub(super) fn pipeline_stage_intent(
    document: &ParsedDocument,
    command: &Command,
    index: usize,
    depth: usize,
    emulator: &BashEmulator,
) -> ProcessIntent {
    let command_line = match command {
        Command::Simple(command) => {
            let spans = command
                .words
                .iter()
                .flat_map(|word| word.fragments.iter())
                .chain(
                    command
                        .redirections
                        .iter()
                        .filter_map(|redirection| redirection.target.as_ref())
                        .flat_map(|target| target.fragments.iter()),
                );
            let range: Option<(usize, usize)> = spans.fold(None, |range, span| {
                Some(range.map_or((span.start, span.end), |(start, end)| {
                    (start.min(span.start), end.max(span.end))
                }))
            });
            range
                .and_then(|(start, end)| document.source().get(start..end))
                .unwrap_or("Bash pipeline stage")
                .to_string()
        }
        _ => format!("Bash pipeline stage {}", index.saturating_add(1)),
    };
    ProcessIntent {
        program: "bash".into(),
        args: Vec::new(),
        command_line,
        origin: format!("Bash pipeline stage {}", index.saturating_add(1)),
        depth: depth.saturating_add(1),
        stdin: Vec::new(),
        current_directory: emulator.runtime.current_directory.clone(),
        causes: emulator.pipe_causes.clone(),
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
