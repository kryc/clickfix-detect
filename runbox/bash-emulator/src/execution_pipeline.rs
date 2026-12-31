use super::{
    ActiveGroup, BashEmulator, BashError, BashExecution, Command, CommandOutput, Host, InputStream,
    ListItem, ListOperator, Pipeline, PipelineContinuation, PipelineProcess, Program, Repetition,
};
use crate::pipeline::pipeline_stage_intent;
use emulator_core::HostError;
use std::sync::Arc;

impl BashExecution {
    pub(super) fn start_cooperative_pipeline(
        &mut self,
        pipeline: Pipeline,
        host: &mut dyn Host,
    ) -> Result<(), BashError> {
        let mut stream = match self.pipeline_stream_redirections(&pipeline) {
            Some((redirections, _))
                if redirections.is_empty()
                    && host
                        .limits()
                        .max_accounted_memory_bytes
                        .zip(host.memory_budget())
                        .is_some_and(|(limit, budget)| budget.used() >= limit) =>
            {
                None
            }
            Some((redirections, consumer)) => {
                match self.open_pipeline_stream(&redirections, consumer, host) {
                    Ok(stream) => Some(stream),
                    Err(error) => {
                        self.failed = true;
                        return Err(error);
                    }
                }
            }
            None => None,
        };
        let previous_causes = std::mem::take(&mut self.emulator.pipe_causes);
        self.emulator.pipe_causes.clone_from(&previous_causes);
        let mut remaining = pipeline.commands.into_iter();
        let first = remaining.next().expect("pipeline has stages");
        let mut stage_process = match PipelineProcess::register(
            host,
            &pipeline_stage_intent(&self.document, &first, 0, self.depth, &self.emulator),
        ) {
            Ok(process) => process,
            Err(error) => {
                if let Some(stream) = stream.take() {
                    stream.close(host);
                }
                self.failed = true;
                return Err(error.into());
            }
        };
        if !stage_process.enter(host) {
            if let Some(stream) = stream.take() {
                stream.close(host);
            }
            self.failed = true;
            return Err(HostError::SchedulerState.into());
        }
        let mut emulator = self.emulator.clone();
        emulator.pipe_causes = std::mem::take(&mut self.emulator.pipe_causes);
        let environment = host.snapshot_environment();
        let creation_umask = host.creation_umask();
        let mut execution = self.pipeline_stage(emulator, first);
        execution.environment = Some(environment.clone());
        execution.creation_umask = creation_umask;
        self.group = Some(ActiveGroup {
            execution: Box::new(execution),
            negated: pipeline.negated,
            subshell: false,
            repetition: Some(Repetition::Pipeline(PipelineContinuation {
                remaining,
                previous_causes,
                environment,
                creation_umask,
                stderr: CommandOutput::default(),
                stage: 0,
                stage_process,
                stream_sink_process: PipelineProcess::default(),
                stream,
            })),
        });
        Ok(())
    }

    fn pipeline_stage(&self, emulator: BashEmulator, command: Command) -> Self {
        let program = Arc::new(Program {
            items: vec![ListItem {
                operator: ListOperator::Always,
                pipeline: Pipeline {
                    commands: vec![command],
                    negated: false,
                    span: None,
                },
                background: false,
            }],
        });
        let mut execution = self.group_execution(emulator, program);
        execution.depth = self.depth;
        execution
    }

    pub(super) fn finish_pipeline_stage(
        &mut self,
        mut active: ActiveGroup,
        host: &mut dyn Host,
    ) -> Result<bool, BashError> {
        let Some(Repetition::Pipeline(mut pipeline)) = active.repetition.take() else {
            unreachable!("pipeline is active");
        };
        let stage = *active.execution;
        if !pipeline
            .stage_process
            .finish(host, Some(stage.aggregate.code))
        {
            self.failed = true;
            return Err(HostError::SchedulerState.into());
        }
        if pipeline.stage == 0 {
            self.emulator.stdin = stage.emulator.stdin;
        }
        let mut output = stage.aggregate;
        pipeline.stderr.append_stderr(&mut output);
        if let Some(next) = pipeline.remaining.next() {
            let input: InputStream = match output.take_pipeline_input(host, self.depth) {
                Ok(input) => input,
                Err(error) => {
                    self.emulator.pipe_causes = pipeline.previous_causes;
                    self.failed = true;
                    return Err(error);
                }
            };
            self.emulator.pipe_causes = std::mem::take(&mut output.causes);
            let mut emulator = self.emulator.clone();
            emulator.stdin = Some(input);
            emulator.pipe_causes = std::mem::take(&mut self.emulator.pipe_causes);
            pipeline.stage += 1;
            let next_intent =
                pipeline_stage_intent(&self.document, &next, pipeline.stage, self.depth, &emulator);
            pipeline.stage_process = match PipelineProcess::register(host, &next_intent) {
                Ok(process) => process,
                Err(error) => {
                    self.emulator.pipe_causes = pipeline.previous_causes;
                    self.failed = true;
                    return Err(error.into());
                }
            };
            let mut execution = self.pipeline_stage(emulator, next);
            execution.environment = Some(pipeline.environment.clone());
            execution.creation_umask = pipeline.creation_umask;
            active.execution = Box::new(execution);
            active.repetition = Some(Repetition::Pipeline(pipeline));
            self.group = Some(active);
            return Ok(false);
        }
        self.emulator.pipe_causes = pipeline.previous_causes;
        output.stderr = pipeline.stderr.stderr;
        output.raw_stderr = pipeline.stderr.raw_stderr;
        if active.negated {
            output.code = i32::from(output.code == 0);
        }
        self.accept_output(output);
        Ok(true)
    }
}
