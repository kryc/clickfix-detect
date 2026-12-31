use super::{
    ast::{CaseArm, IfBranch, Word},
    ActiveGroup, BashEmulator, BashError, BashExecution, BashFunction, BashResult, Command,
    CommandOutput, Engine, FlowControl, Host, ListItem, ListOperator, OutputGroup, Pipeline,
    Program, Redirection, Repetition, SavedInput, SimpleCommand,
};
use std::sync::Arc;

pub(super) enum CooperativeControl {
    Group(Arc<Program>, bool, bool),
    OutputGroup(Arc<Program>, bool, bool, Vec<Redirection>),
    InputCompound(Command, bool, Vec<Redirection>),
    For(String, Vec<Word>, Arc<Program>, bool),
    While(Arc<Program>, Arc<Program>, bool, bool),
    Arithmetic(String, String, String, Arc<Program>, bool),
    Case(Word, Vec<CaseArm>, bool),
    If(Vec<IfBranch>, Option<Arc<Program>>, bool),
    Function(SimpleCommand, BashFunction, bool),
}

impl BashExecution {
    pub(super) fn cooperative_control(&self, item: &ListItem) -> Option<CooperativeControl> {
        if let Some((body, negated, subshell, redirections)) = self.cooperative_output_group(item) {
            return Some(CooperativeControl::OutputGroup(
                body,
                negated,
                subshell,
                redirections,
            ));
        }
        if let Some((command, negated, redirections)) = self.cooperative_input_compound(item) {
            return Some(CooperativeControl::InputCompound(
                command,
                negated,
                redirections,
            ));
        }
        if let Some((body, negated, subshell)) = self.cooperative_group(item) {
            return Some(CooperativeControl::Group(body, negated, subshell));
        }
        if let Some((name, words, body, negated)) = self.cooperative_for(item) {
            return Some(CooperativeControl::For(name, words, body, negated));
        }
        if let Some((condition, body, until, negated)) = self.cooperative_while(item) {
            return Some(CooperativeControl::While(condition, body, until, negated));
        }
        if let Some((initializer, condition, update, body, negated)) =
            self.cooperative_arithmetic(item)
        {
            return Some(CooperativeControl::Arithmetic(
                initializer,
                condition,
                update,
                body,
                negated,
            ));
        }
        if let Some((word, arms, negated)) = self.cooperative_case(item) {
            return Some(CooperativeControl::Case(word, arms, negated));
        }
        if let Some((branches, else_body, negated)) = self.cooperative_if(item) {
            return Some(CooperativeControl::If(branches, else_body, negated));
        }
        self.cooperative_function(item)
            .map(|(command, function, negated)| {
                CooperativeControl::Function(command, function, negated)
            })
    }

    pub(super) fn start_control(
        &mut self,
        control: CooperativeControl,
        host: &mut dyn Host,
    ) -> Result<(), BashError> {
        match control {
            CooperativeControl::Group(body, negated, subshell) => {
                self.start_group(body, negated, subshell, host)
            }
            CooperativeControl::OutputGroup(body, negated, subshell, redirections) => {
                self.start_output_group(body, negated, subshell, &redirections, host)
            }
            CooperativeControl::InputCompound(command, negated, redirections) => {
                self.start_input_compound(command, negated, &redirections, host)
            }
            CooperativeControl::For(name, words, body, negated) => {
                self.start_for(name, &words, body, negated, host)?;
                Ok(())
            }
            CooperativeControl::While(condition, body, until, negated) => {
                self.start_while(condition, body, until, negated, host)
            }
            CooperativeControl::Arithmetic(initializer, condition, update, body, negated) => {
                self.start_arithmetic(&initializer, condition, update, body, negated, host)
            }
            CooperativeControl::Case(word, arms, negated) => {
                self.start_case(&word, &arms, negated, host)
            }
            CooperativeControl::If(branches, else_body, negated) => {
                self.start_if(branches, else_body, negated, host)
            }
            CooperativeControl::Function(command, function, negated) => {
                self.start_function(&command, &function, negated, host)
            }
        }
    }

    fn cooperative_output_group(
        &self,
        item: &ListItem,
    ) -> Option<(Arc<Program>, bool, bool, Vec<Redirection>)> {
        if !self.cooperative_background || item.background {
            return None;
        }
        let [Command::Redirected {
            command,
            redirections,
        }] = item.pipeline.commands.as_slice()
        else {
            return None;
        };
        if !redirections.iter().any(|redirection| redirection.fd != 0) {
            return None;
        }
        let Command::Group { body, subshell } = command.as_ref() else {
            return None;
        };
        if !self.emulator.can_stream_output_group(&self.document, body) {
            return None;
        }
        Some((
            body.clone(),
            item.pipeline.negated,
            *subshell,
            redirections.clone(),
        ))
    }

    fn start_output_group(
        &mut self,
        body: Arc<Program>,
        negated: bool,
        subshell: bool,
        redirections: &[Redirection],
        host: &mut dyn Host,
    ) -> Result<(), BashError> {
        let result = (|| {
            host.consume_step(Engine::Bash, self.depth, "executing Bash command")?;
            let (redirected, output) = match self.emulator.prepare_redirections(
                &self.document,
                redirections,
                host,
                self.depth,
            )? {
                Ok(prepared) => prepared,
                Err(mut output) => {
                    if negated {
                        output.code = i32::from(output.code == 0);
                    }
                    self.accept_output(output);
                    return Ok(());
                }
            };
            if let Err(error) = host.consume_step(
                Engine::Bash,
                self.depth.saturating_add(1),
                "executing Bash command",
            ) {
                output.close(host);
                return Err(error.into());
            }
            let mut emulator = if subshell {
                self.emulator.clone()
            } else {
                std::mem::take(&mut self.emulator)
            };
            let input = redirected.map_or(SavedInput::Inherited, |input| {
                SavedInput::Redirected(emulator.stdin.replace(input))
            });
            let mut execution = self.group_execution(emulator, body);
            execution.depth = self.depth.saturating_add(2);
            if subshell {
                execution.environment = Some(host.snapshot_environment());
                execution.creation_umask = host.creation_umask();
            }
            self.group = Some(ActiveGroup {
                execution: Box::new(execution),
                negated,
                subshell,
                repetition: Some(Repetition::OutputGroup(OutputGroup {
                    input,
                    redirections: output,
                    output: CommandOutput::default(),
                })),
            });
            Ok(())
        })();
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    pub(super) fn cooperative_group(&self, item: &ListItem) -> Option<(Arc<Program>, bool, bool)> {
        if !self.cooperative_background || item.background {
            return None;
        }
        match item.pipeline.commands.as_slice() {
            [Command::Group { body, subshell }] => {
                Some((body.clone(), item.pipeline.negated, *subshell))
            }
            _ => None,
        }
    }

    fn cooperative_input_compound(
        &self,
        item: &ListItem,
    ) -> Option<(Command, bool, Vec<Redirection>)> {
        if !self.cooperative_background || item.background {
            return None;
        }
        let [Command::Redirected {
            command,
            redirections,
        }] = item.pipeline.commands.as_slice()
        else {
            return None;
        };
        if redirections.iter().any(|redirection| redirection.fd != 0) {
            return None;
        }
        if !matches!(
            command.as_ref(),
            Command::Group { .. }
                | Command::For { .. }
                | Command::ForArithmetic { .. }
                | Command::While { .. }
                | Command::If { .. }
                | Command::Case { .. }
        ) {
            return None;
        }
        Some((
            *command.clone(),
            item.pipeline.negated,
            redirections.clone(),
        ))
    }

    fn start_input_compound(
        &mut self,
        command: Command,
        negated: bool,
        redirections: &[Redirection],
        host: &mut dyn Host,
    ) -> Result<(), BashError> {
        let result = (|| {
            host.consume_step(Engine::Bash, self.depth, "executing Bash command")?;
            let (redirected, _) = match self.emulator.prepare_redirections(
                &self.document,
                redirections,
                host,
                self.depth,
            )? {
                Ok(prepared) => prepared,
                Err(mut output) => {
                    if negated {
                        output.code = i32::from(output.code == 0);
                    }
                    self.accept_output(output);
                    return Ok(());
                }
            };
            let input = redirected.map_or(SavedInput::Inherited, |input| {
                SavedInput::Redirected(self.emulator.stdin.replace(input))
            });
            let body = Arc::new(Program {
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
            let emulator = std::mem::take(&mut self.emulator);
            let execution = self.group_execution(emulator, body);
            self.group = Some(ActiveGroup {
                execution: Box::new(execution),
                negated,
                subshell: false,
                repetition: Some(Repetition::InputCompound(input)),
            });
            Ok(())
        })();
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    pub(super) fn resume_group(&mut self, host: &mut dyn Host) -> Result<bool, BashError> {
        if self.group.is_none() {
            return Ok(true);
        }
        self.step_started_control(host)
    }

    pub(super) fn step_started_control(&mut self, host: &mut dyn Host) -> Result<bool, BashError> {
        if self.group.is_some() && !self.step_group(host)? {
            return Ok(false);
        }
        Ok(self.next_item >= self.document.program().items.len()
            || !matches!(self.emulator.runtime.flow, FlowControl::None))
    }

    pub(super) fn start_group(
        &mut self,
        body: Arc<Program>,
        negated: bool,
        subshell: bool,
        host: &mut dyn Host,
    ) -> Result<(), BashError> {
        if let Err(error) = host.consume_step(Engine::Bash, self.depth, "executing Bash command") {
            self.failed = true;
            return Err(error.into());
        }
        let emulator = if subshell {
            self.emulator.clone()
        } else {
            std::mem::take(&mut self.emulator)
        };
        let mut execution = self.group_execution(emulator, body);
        if subshell {
            execution.environment = Some(host.snapshot_environment());
            execution.creation_umask = host.creation_umask();
        }
        self.group = Some(ActiveGroup {
            execution: Box::new(execution),
            negated,
            subshell,
            repetition: None,
        });
        Ok(())
    }

    pub(super) fn group_execution(&self, emulator: BashEmulator, body: Arc<Program>) -> Self {
        let stdin_before = emulator
            .stdin
            .as_ref()
            .map_or(0, |input| input.remaining().len());
        let aggregate = CommandOutput {
            code: emulator.runtime.last_status,
            ..CommandOutput::default()
        };
        Self {
            emulator,
            environment: None,
            creation_umask: None,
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
            waiting: None,
            wait_variable: None,
            wait_input: None,
            wait_redirections: None,
        }
    }

    pub(super) fn step_group(&mut self, host: &mut dyn Host) -> Result<bool, BashError> {
        if self.group.as_ref().is_some_and(|group| {
            matches!(&group.repetition, Some(Repetition::Pipeline(pipeline)) if pipeline.stream.is_some())
        }) {
            return self.step_streamed_pipeline(host);
        }
        let group = self.group.as_mut().expect("group is active");
        let result = Self::step_pipeline_group(group, host);
        let background = group.execution.take_background();
        let defer_subshell_completion = (group.subshell
            || matches!(group.repetition, Some(Repetition::Pipeline(_))))
            && !background.is_empty();
        self.background.extend(background);
        let result = match result {
            Ok(result) => result,
            Err(error) => {
                self.failed = true;
                if matches!(group.repetition, Some(Repetition::OutputGroup(_))) {
                    let mut group = self.group.take().expect("group is active");
                    if let Some(Repetition::OutputGroup(output)) = group.repetition.take() {
                        output.redirections.close(host);
                    }
                    group.execution.cancel(host);
                }
                return Err(error);
            }
        };
        if let Some(Repetition::OutputGroup(output)) = &mut group.repetition {
            let aggregate = &mut group.execution.aggregate;
            let mut chunk = CommandOutput {
                stdout: std::mem::take(&mut aggregate.stdout),
                raw_stdout: aggregate.raw_stdout.take(),
                stderr: std::mem::take(&mut aggregate.stderr),
                raw_stderr: aggregate.raw_stderr.take(),
                causes: std::mem::take(&mut aggregate.causes),
                ..CommandOutput::default()
            };
            if let Err(error) = BashEmulator::write_output_redirections(
                &mut output.redirections,
                &mut chunk,
                host,
                self.depth,
                false,
            ) {
                self.failed = true;
                let mut group = self.group.take().expect("group is active");
                if let Some(Repetition::OutputGroup(output)) = group.repetition.take() {
                    output.redirections.close(host);
                }
                group.execution.cancel(host);
                return Err(error);
            }
            output.output.append_stdout(&mut chunk);
            output.output.append_stderr(&mut chunk);
            output.output.causes.append(&mut chunk.causes);
        }
        if result.is_none() || defer_subshell_completion {
            return Ok(false);
        }
        let active = self.group.take().expect("group is active");
        match active.repetition {
            Some(Repetition::For(_)) => return self.finish_for_iteration(active, host),
            Some(Repetition::While(_)) => return self.finish_while_phase(active, host),
            Some(Repetition::Arithmetic(_)) => {
                return self.finish_arithmetic_iteration(active, host);
            }
            Some(Repetition::If(_)) => return Ok(self.finish_if_phase(active)),
            Some(Repetition::Function(_)) => return self.finish_function(active, host),
            Some(Repetition::Pipeline(_)) => return self.finish_pipeline_stage(active, host),
            Some(Repetition::InputCompound(_)) => {
                let mut active = active;
                let Some(Repetition::InputCompound(input)) = active.repetition.take() else {
                    unreachable!("input-redirected compound is active");
                };
                input.restore(&mut active.execution.emulator);
                self.finish_group(active);
                return Ok(true);
            }
            Some(Repetition::OutputGroup(_)) => return self.finish_output_group(active, host),
            None => {}
        }
        self.finish_group(active);
        Ok(true)
    }

    fn step_pipeline_group(
        group: &mut ActiveGroup,
        host: &mut dyn Host,
    ) -> Result<Option<BashResult>, BashError> {
        if let Some(Repetition::Pipeline(pipeline)) = &mut group.repetition {
            if !pipeline.stage_process.enter(host) {
                return Err(emulator_core::HostError::SchedulerState.into());
            }
        }
        let result = group.execution.step(host);
        match result {
            Err(error) => {
                if let Some(Repetition::Pipeline(pipeline)) = &mut group.repetition {
                    if !pipeline.stage_process.finish(host, None) {
                        return Err(emulator_core::HostError::SchedulerState.into());
                    }
                }
                Err(error)
            }
            Ok(None) => {
                if let Some(Repetition::Pipeline(pipeline)) = &mut group.repetition {
                    if !pipeline.stage_process.suspend(host) {
                        return Err(emulator_core::HostError::SchedulerState.into());
                    }
                }
                Ok(None)
            }
            Ok(Some(result)) => Ok(Some(result)),
        }
    }

    fn finish_output_group(
        &mut self,
        mut active: ActiveGroup,
        host: &mut dyn Host,
    ) -> Result<bool, BashError> {
        let Some(Repetition::OutputGroup(mut output)) = active.repetition.take() else {
            unreachable!("output-redirected group is active");
        };
        let mut empty = CommandOutput {
            causes: output.output.causes.clone(),
            ..CommandOutput::default()
        };
        let result = BashEmulator::write_output_redirections(
            &mut output.redirections,
            &mut empty,
            host,
            self.depth,
            true,
        );
        output.redirections.close(host);
        if let Err(error) = result {
            self.failed = true;
            active.execution.cancel(host);
            return Err(error);
        }
        output.input.restore(&mut active.execution.emulator);
        output.output.code = active.execution.aggregate.code;
        active.execution.aggregate = output.output;
        self.finish_group(active);
        Ok(true)
    }

    pub(super) fn finish_group(&mut self, active: ActiveGroup) {
        let group = *active.execution;
        if active.subshell {
            self.emulator.stdin = group.emulator.stdin;
        } else {
            self.emulator = group.emulator;
        }
        let mut output = group.aggregate;
        if active.negated {
            output.code = i32::from(output.code == 0);
        }
        self.accept_output(output);
    }
}

impl BashEmulator {
    pub(super) fn can_stream_output_group(
        &self,
        document: &super::ParsedDocument,
        body: &Program,
    ) -> bool {
        body.items.iter().all(|item| {
            let [Command::Simple(command)] = item.pipeline.commands.as_slice() else {
                return false;
            };
            !item.background && self.can_stream_output_simple(document, command)
        })
    }

    pub(super) fn can_stream_output_simple(
        &self,
        document: &super::ParsedDocument,
        command: &SimpleCommand,
    ) -> bool {
        let Some(word) = command
            .words
            .iter()
            .find(|word| !super::is_assignment_word(document, word))
        else {
            return !command.words.is_empty();
        };
        let [span] = word.fragments.as_slice() else {
            return false;
        };
        let Some(name) = document.source().get(span.start..span.end) else {
            return false;
        };
        matches!(
            name,
            ":" | "true"
                | "false"
                | "["
                | "base64"
                | "cat"
                | "cd"
                | "chmod"
                | "cp"
                | "declare"
                | "echo"
                | "export"
                | "grep"
                | "gunzip"
                | "gzip"
                | "head"
                | "ls"
                | "ln"
                | "local"
                | "mkdir"
                | "mv"
                | "popd"
                | "printf"
                | "pushd"
                | "pwd"
                | "read"
                | "readonly"
                | "rm"
                | "rmdir"
                | "set"
                | "shift"
                | "sort"
                | "tail"
                | "tee"
                | "test"
                | "touch"
                | "type"
                | "typeset"
                | "umask"
                | "uniq"
                | "unset"
                | "wc"
        ) && !self.runtime.functions.contains_key(name)
    }
}
