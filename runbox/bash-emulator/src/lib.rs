mod ast;
mod builtins;
mod compound;
mod execution_arithmetic;
mod execution_case;
mod execution_for;
mod execution_function;
mod execution_group;
mod execution_if;
mod execution_pipeline;
mod execution_pipeline_stream;
mod execution_wait;
mod execution_while;
mod expansion;
mod output;
mod parser;
mod pipeline;
mod redirections;
mod runtime;
mod simple;
mod stream;

pub mod tokenizer;

use ast::{
    Command, ListItem, ListOperator, Pipeline, Program, RedirectKind, Redirection, SimpleCommand,
};
use emulator_core::{
    CausalEdge, CausalEntity, CausalRelation, Engine, EnvironmentSnapshot, EventKind, Host,
    HostError, ProcessId, ProcessIntent, ProcessState, TraceEvent, VirtualReadLease,
    VirtualWriteLease,
};
use parser::ParsedDocument;
use runtime::{BashFunction, FlowControl, Runtime};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use stream::{bytes_to_lines, lines_to_bytes, InputStream};
use thiserror::Error;

fn with_isolated_environment<T>(
    host: &mut dyn Host,
    operation: impl FnOnce(&mut dyn Host) -> T,
) -> T {
    let mut before = host.snapshot_environment();
    let umask = host.creation_umask();
    let result = operation(host);
    host.swap_environment(&mut before);
    if let Some(umask) = umask {
        host.set_creation_umask(umask);
    }
    result
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BashResult {
    pub stdout: Vec<String>,
    pub stderr: Vec<String>,
    pub exit_code: i32,
    pub exited: bool,
    #[serde(default)]
    pub stdout_bytes: Option<Vec<u8>>,
    #[serde(default)]
    pub stderr_bytes: Option<Vec<u8>>,
    #[serde(default)]
    pub stdin_consumed: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BashParseSummary {
    pub bytes: usize,
    pub tokens: usize,
    pub commands: usize,
    pub diagnostics: Vec<String>,
    pub detailed_diagnostics: Vec<BashParseDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BashParseDiagnostic {
    pub start: usize,
    pub end: usize,
    pub message: String,
    pub fatal: bool,
}

#[derive(Debug, Error)]
pub enum BashError {
    #[error(transparent)]
    Host(#[from] HostError),
    #[error("bash input exceeds the configured byte limit")]
    InputTooLarge,
    #[error("bash parsing failed: {0}")]
    Parser(String),
    #[error("bash loop iteration limit {limit} reached")]
    LoopLimit { limit: usize },
    #[error("bash execution has stopped after an error")]
    ExecutionStopped,
    #[error("bash output redirection handle was closed")]
    ClosedRedirectionHandle,
}

#[derive(Debug, Clone, Default)]
pub struct BashEmulator {
    runtime: Runtime,
    stdin: Option<InputStream>,
    pipe_causes: Vec<CausalEntity>,
}

/// A Bash submission that can yield between pipelines.
#[derive(Debug)]
pub struct BashExecution {
    emulator: BashEmulator,
    environment: Option<EnvironmentSnapshot>,
    creation_umask: Option<u16>,
    document: ParsedDocument,
    next_item: usize,
    aggregate: CommandOutput,
    stdin_before: usize,
    depth: usize,
    result: Option<BashResult>,
    failed: bool,
    cooperative_background: bool,
    background: Vec<BashBackground>,
    group: Option<ActiveGroup>,
    waiting: Option<WaitRequest>,
    wait_variable: Option<String>,
    wait_input: Option<RedirectInput>,
    wait_redirections: Option<OutputRedirections>,
}

#[derive(Debug)]
struct ActiveGroup {
    execution: Box<BashExecution>,
    negated: bool,
    subshell: bool,
    repetition: Option<Repetition>,
}

#[derive(Debug)]
enum Repetition {
    For(ForRepetition),
    While(WhileRepetition),
    Arithmetic(ArithmeticRepetition),
    If(IfContinuation),
    Function(FunctionContinuation),
    InputCompound(SavedInput),
    OutputGroup(OutputGroup),
    Pipeline(PipelineContinuation),
}

#[derive(Debug)]
struct OutputGroup {
    input: SavedInput,
    redirections: OutputRedirections,
    output: CommandOutput,
}

#[derive(Debug)]
struct ForRepetition {
    name: String,
    remaining: std::vec::IntoIter<String>,
    body: Arc<Program>,
    iterations: usize,
    output: CommandOutput,
}

#[derive(Debug)]
struct WhileRepetition {
    condition: Arc<Program>,
    body: Arc<Program>,
    until: bool,
    in_condition: bool,
    iterations: usize,
    output: CommandOutput,
}

#[derive(Debug)]
struct ArithmeticRepetition {
    condition: String,
    update: String,
    body: Arc<Program>,
    iterations: usize,
    output: CommandOutput,
}

#[derive(Debug)]
struct IfContinuation {
    branches: Vec<ast::IfBranch>,
    else_body: Option<Arc<Program>>,
    branch: usize,
    in_condition: bool,
    output: CommandOutput,
}

#[derive(Debug)]
struct FunctionContinuation {
    positional: Vec<String>,
    flow: FlowControl,
    pipe_causes: Vec<CausalEntity>,
    previous_input: SavedInput,
}

#[derive(Debug)]
struct PipelineContinuation {
    remaining: std::vec::IntoIter<Command>,
    previous_causes: Vec<CausalEntity>,
    environment: EnvironmentSnapshot,
    creation_umask: Option<u16>,
    stderr: CommandOutput,
    stage: usize,
    stream: Option<PipelineStream>,
}

#[derive(Debug)]
struct PipelineStream {
    reader: emulator_core::pipe::PipeReader,
    writer: emulator_core::pipe::PipeWriter,
    sink: PipelineSink,
    pending: Option<InputStream>,
    causes: Vec<CausalEntity>,
    all_causes: Vec<CausalEntity>,
    pipe_bytes: usize,
    producer_finished: bool,
}

#[derive(Debug)]
enum PipelineSink {
    Redirected(OutputRedirections),
    Captured {
        bytes: Vec<u8>,
        reservation: Option<emulator_core::memory::MemoryReservation>,
        arguments: String,
        redirections: Option<OutputRedirections>,
        buffered: Option<CommandOutput>,
    },
    Failed(CommandOutput),
}

#[derive(Debug)]
enum SavedInput {
    Inherited,
    Redirected(Option<InputStream>),
}

impl SavedInput {
    fn restore(self, emulator: &mut BashEmulator) {
        if let Self::Redirected(input) = self {
            emulator.stdin = input;
        }
    }
}

#[derive(Debug)]
enum WaitRequest {
    All(Vec<u64>),
    Processes(Vec<WaitTarget>),
    Next(Vec<WaitTarget>),
    Invalid(i32, String),
    Immediate(CommandOutput),
}

#[derive(Debug)]
enum WaitTarget {
    Process(u64),
    Invalid(i32, String),
}

struct WaitOptions {
    count: usize,
    next: bool,
    variable: Option<String>,
}

enum WaitOptionError {
    Unsupported,
    Invalid(i32, String),
}

/// A background pipeline and the isolated shell state captured at its launch.
#[derive(Debug)]
pub struct BashBackground {
    pub command: String,
    pub current_directory: String,
    /// Environment inherited when the job was launched.
    pub environment: EnvironmentSnapshot,
    /// Creation mask inherited when the job was launched, if modeled.
    pub creation_umask: Option<u16>,
    pub execution: BashExecution,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct CommandOutput {
    pub stdout: Vec<String>,
    pub raw_stdout: Option<Vec<u8>>,
    stdout_normalized: bool,
    pub stderr: Vec<String>,
    pub raw_stderr: Option<Vec<u8>>,
    stderr_normalized: bool,
    pub code: i32,
    pub causes: Vec<CausalEntity>,
}

#[derive(Debug, Clone, Copy)]
enum RedirectDestination {
    Stdout,
    Stderr,
    File(usize),
}

#[derive(Debug)]
struct RedirectFile {
    path: String,
    lease: Option<VirtualWriteLease>,
    bytes: Vec<u8>,
    active: bool,
    wrote: bool,
}

#[derive(Debug)]
struct OutputRedirections {
    destinations: [RedirectDestination; 2],
    files: Vec<RedirectFile>,
    redirected: bool,
}

#[derive(Debug)]
enum RedirectInput {
    Bytes(InputStream),
    File(VirtualReadLease, String),
    FallbackFile(String),
}

impl RedirectInput {
    fn close(&self, host: &mut dyn Host) {
        if let Self::File(lease, _) = self {
            host.close_virtual_file_handle(lease.handle());
        }
    }
}

impl OutputRedirections {
    fn set_destination(
        &mut self,
        fd: usize,
        destination: RedirectDestination,
        host: &mut dyn Host,
    ) {
        let previous = std::mem::replace(&mut self.destinations[fd], destination);
        if let RedirectDestination::File(index) = previous {
            let still_used = self
                .destinations
                .iter()
                .any(|destination| matches!(destination, RedirectDestination::File(other) if *other == index));
            if !still_used {
                let file = &mut self.files[index];
                file.active = false;
                if let Some(lease) = file.lease.take() {
                    host.close_virtual_file_write_handle(lease.handle());
                }
            }
        }
    }

    fn close(&self, host: &mut dyn Host) {
        for file in &self.files {
            if let Some(lease) = &file.lease {
                host.close_virtual_file_write_handle(lease.handle());
            }
        }
    }
}

impl BashExecution {
    /// Enable background extraction and cooperative top-level `wait`.
    ///
    /// The caller must register extracted jobs with their captured environment,
    /// assign their process IDs, and provide their states through
    /// [`Host::process_state`].
    pub fn enable_cooperative_background(&mut self) {
        self.cooperative_background = true;
    }

    /// Take background pipelines created by the most recent steps.
    pub fn take_background(&mut self) -> Vec<BashBackground> {
        std::mem::take(&mut self.background)
    }

    /// Record the process identifier assigned to the most recent background job.
    pub fn set_last_background_pid(&mut self, pid: u64) {
        if let Some(group) = &mut self.group {
            group.execution.set_last_background_pid(pid);
            return;
        }
        self.emulator.runtime.last_background_pid = Some(pid);
        self.emulator.runtime.background_jobs.push(pid);
    }

    /// Run at most one pipeline stage or nested pipeline, returning a result
    /// when complete.
    ///
    /// With cooperative background enabled, standalone brace and subshell
    /// groups, loops, `if`/`case` statements, and literal function calls
    /// without output redirection can yield within their bodies. Output-
    /// redirected groups containing only supported literal, unshadowed
    /// builtins also yield and write incrementally. A supported simple
    /// producer builtin or supported compound command piped to `cat [-]`,
    /// optionally redirected to a file, streams through a bounded pipe within
    /// this execution.
    /// Unredirected output is returned when the pipeline finishes. Other
    /// pipelines execute sequentially with buffered output. Individual simple
    /// commands and other compound commands remain synchronous.
    ///
    /// # Errors
    ///
    /// Returns an error when a command or configured host limit fails.
    pub fn step(&mut self, host: &mut dyn Host) -> Result<Option<BashResult>, BashError> {
        if let Some(mut environment) = self.environment.take() {
            host.swap_environment(&mut environment);
            let parent_umask = host.creation_umask();
            if let Some(umask) = self.creation_umask {
                host.set_creation_umask(umask);
            }
            let result = self.step_inner(host);
            self.creation_umask = host.creation_umask();
            if let Some(umask) = parent_umask {
                host.set_creation_umask(umask);
            }
            host.swap_environment(&mut environment);
            self.environment = Some(environment);
            return result;
        }
        self.step_inner(host)
    }

    fn step_inner(&mut self, host: &mut dyn Host) -> Result<Option<BashResult>, BashError> {
        if self.failed {
            return Err(BashError::ExecutionStopped);
        }
        if let Some(result) = &self.result {
            return Ok(Some(result.clone()));
        }
        if !self.resume_group(host)? {
            return Ok(None);
        }
        if !self.resume_wait(host)? {
            return Ok(None);
        }
        while let Some(item) = self.document.program().items.get(self.next_item) {
            if !matches!(self.emulator.runtime.flow, FlowControl::None) {
                break;
            }
            if let Some(end) = self.background_list_end() {
                self.schedule_background(end, host)?;
                if self.next_item < self.document.program().items.len() {
                    return Ok(None);
                }
                break;
            }
            self.next_item += 1;
            if item.background {
                host.unsupported(
                    Engine::Bash,
                    self.depth,
                    "background command was emulated synchronously",
                );
            }
            let should_run = match item.operator {
                ListOperator::Always => true,
                ListOperator::OnSuccess => self.aggregate.code == 0,
                ListOperator::OnFailure => self.aggregate.code != 0,
            };
            if !should_run {
                continue;
            }
            if self.cooperative_background && item.pipeline.commands.len() > 1 {
                let pipeline = item.pipeline.clone();
                self.start_cooperative_pipeline(pipeline, host)?;
                if !self.step_started_control(host)? {
                    return Ok(None);
                }
                break;
            }
            if let Some(control) = self.cooperative_control(item) {
                self.start_control(control, host)?;
                if !self.step_started_control(host)? {
                    return Ok(None);
                }
                break;
            }
            if let Some(command) = self.cooperative_wait_command(&item.pipeline) {
                if let Err(error) = self.start_wait(&command, host) {
                    self.failed = true;
                    return Err(error);
                }
                if !self.poll_wait_checked(host)?
                    || self.next_item < self.document.program().items.len()
                {
                    return Ok(None);
                }
                break;
            }
            let output = match self.emulator.execute_pipeline(
                &self.document,
                &item.pipeline,
                host,
                self.depth,
            ) {
                Ok(output) => output,
                Err(error) => {
                    self.failed = true;
                    return Err(error);
                }
            };
            self.accept_output(output);
            if self.next_item < self.document.program().items.len()
                && matches!(self.emulator.runtime.flow, FlowControl::None)
            {
                return Ok(None);
            }
            break;
        }

        let result = self.finish_result();
        self.result = Some(result.clone());
        Ok(Some(result))
    }

    fn finish_result(&mut self) -> BashResult {
        let exited = matches!(self.emulator.runtime.flow, FlowControl::Exit(_));
        let exit_code = match self.emulator.runtime.flow {
            FlowControl::Exit(code) | FlowControl::Return(code) => code,
            _ => self.aggregate.code,
        };
        self.emulator.runtime.last_status = exit_code;
        let stdin_after = self
            .emulator
            .stdin
            .as_ref()
            .map_or(0, |input| input.remaining().len());
        BashResult {
            stdout: self.aggregate.stdout.clone(),
            stderr: self.aggregate.stderr.clone(),
            exit_code,
            exited,
            stdout_bytes: self.aggregate.raw_stdout.clone(),
            stderr_bytes: self.aggregate.raw_stderr.clone(),
            stdin_consumed: self.stdin_before.saturating_sub(stdin_after),
        }
    }

    fn accept_output(&mut self, mut output: CommandOutput) {
        self.aggregate.append_stdout(&mut output);
        self.aggregate.append_stderr(&mut output);
        self.aggregate.causes.append(&mut output.causes);
        self.aggregate.causes.sort();
        self.aggregate.causes.dedup();
        self.aggregate.code = output.code;
        self.emulator.runtime.last_status = output.code;
    }

    fn background_list_end(&self) -> Option<usize> {
        let items = &self.document.program().items;
        if !self.cooperative_background
            || !matches!(items.get(self.next_item)?.operator, ListOperator::Always)
        {
            return None;
        }
        let mut end = self.next_item;
        while items
            .get(end + 1)
            .is_some_and(|item| !matches!(item.operator, ListOperator::Always))
        {
            end += 1;
        }
        items[end].background.then_some(end)
    }

    fn schedule_background(&mut self, end: usize, host: &mut dyn Host) -> Result<(), BashError> {
        if let Err(error) =
            host.consume_step(Engine::Bash, self.depth, "scheduling background pipeline")
        {
            self.failed = true;
            return Err(error.into());
        }
        let items = self.document.program().items[self.next_item..=end].to_vec();
        self.next_item = end + 1;
        self.spawn_background(items, host.snapshot_environment(), host.creation_umask());
        self.aggregate.code = 0;
        self.emulator.runtime.last_status = 0;
        Ok(())
    }

    /// Abandon execution and close any redirections held across a suspension.
    pub fn cancel(mut self, host: &mut dyn Host) {
        if let Some(mut group) = self.group.take() {
            match group.repetition.take() {
                Some(Repetition::OutputGroup(output)) => output.redirections.close(host),
                Some(Repetition::Pipeline(pipeline)) => {
                    if let Some(stream) = pipeline.stream {
                        stream.close(host);
                    }
                }
                _ => {}
            }
            group.execution.cancel(host);
        }
        self.close_wait_redirections(host);
    }

    fn close_wait_redirections(&mut self, host: &mut dyn Host) {
        if let Some(input) = self.wait_input.take() {
            input.close(host);
        }
        if let Some(redirections) = self.wait_redirections.take() {
            redirections.close(host);
        }
    }

    fn spawn_background(
        &mut self,
        mut items: Vec<ListItem>,
        environment: EnvironmentSnapshot,
        creation_umask: Option<u16>,
    ) {
        let span = items
            .first()
            .and_then(|item| item.pipeline.span)
            .zip(items.last().and_then(|item| item.pipeline.span));
        let command = span
            .and_then(|(first, last)| self.document.source().get(first.start..last.end))
            .unwrap_or("<background pipeline>")
            .trim()
            .to_owned();
        if let Some(item) = items.last_mut() {
            item.background = false;
        }
        let document = self.document.with_program(Program { items });
        let mut emulator = self.emulator.clone();
        emulator.set_stdin(Vec::new());
        emulator.runtime.background_jobs.clear();
        emulator.runtime.waited_background_jobs.clear();
        self.background.push(BashBackground {
            command,
            current_directory: emulator.current_directory().to_owned(),
            environment,
            creation_umask,
            execution: BashExecution {
                emulator,
                environment: None,
                creation_umask: None,
                document,
                next_item: 0,
                aggregate: CommandOutput::default(),
                stdin_before: 0,
                depth: self.depth.saturating_add(1),
                result: None,
                failed: false,
                cooperative_background: true,
                background: Vec::new(),
                group: None,
                waiting: None,
                wait_variable: None,
                wait_input: None,
                wait_redirections: None,
            },
        });
    }

    /// Recover the emulator state, abandoning any remaining commands.
    #[must_use]
    pub fn into_emulator(mut self) -> BashEmulator {
        if let Some(group) = self.group.take() {
            let mut child = group.execution.into_emulator();
            match group.repetition {
                Some(Repetition::Function(function)) => {
                    child.runtime.positional = function.positional;
                    child.runtime.flow = function.flow;
                    child.pipe_causes = function.pipe_causes;
                    function.previous_input.restore(&mut child);
                }
                Some(Repetition::InputCompound(input)) => input.restore(&mut child),
                Some(Repetition::OutputGroup(output)) => output.input.restore(&mut child),
                Some(Repetition::Pipeline(pipeline)) => {
                    if pipeline.stage == 0 {
                        self.emulator.stdin = child.stdin;
                    }
                    self.emulator.pipe_causes = pipeline.previous_causes;
                    return self.emulator;
                }
                _ => {}
            }
            if group.subshell {
                self.emulator.stdin = child.stdin;
            } else {
                self.emulator = child;
            }
        }
        self.emulator
    }
}

impl BashEmulator {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn current_directory(&self) -> &str {
        &self.runtime.current_directory
    }

    /// Sets the virtual starting directory without changing the host environment.
    pub fn set_current_directory(&mut self, directory: &str) {
        self.runtime.current_directory = self.runtime.resolve_path(directory);
        self.runtime.initialized_from_host = true;
    }

    /// Set the bytes available to commands reading standard input.
    pub fn set_stdin(&mut self, input: Vec<u8>) {
        self.stdin = Some(InputStream::new(input));
    }

    #[must_use]
    pub fn last_status(&self) -> i32 {
        self.runtime.last_status
    }

    pub fn set_arguments<S: AsRef<str>>(&mut self, script_name: &str, arguments: &[S]) {
        self.runtime.script_name = script_name.into();
        self.runtime.positional = arguments
            .iter()
            .map(|argument| argument.as_ref().into())
            .collect();
    }

    /// Prepare a resumable Bash submission.
    ///
    /// Callers must keep one host execution scope open for the entire
    /// submission, including every call to [`BashExecution::step`].
    ///
    /// # Errors
    ///
    /// Returns an error when parsing fails or a configured host limit is reached.
    pub fn start_execution<S: AsRef<str>>(
        mut self,
        source: &str,
        script_name: &str,
        arguments: &[S],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<BashExecution, BashError> {
        host.check_input_size(source.len(), Engine::Bash, depth)
            .map_err(|error| match error {
                HostError::InputLimit { .. } => BashError::InputTooLarge,
                other => BashError::Host(other),
            })?;
        if !self.runtime.initialized_from_host {
            if let Some(directory) = host.environment("PWD").or_else(|| host.environment("HOME")) {
                self.runtime.current_directory = directory.into();
            }
            self.runtime.initialized_from_host = true;
        }
        self.set_arguments(script_name, arguments);
        self.runtime.flow = FlowControl::None;
        let stdin_before = self
            .stdin
            .as_ref()
            .map_or(0, |input| input.remaining().len());
        let document = Self::parse_document(source, host, depth)?;
        let aggregate = CommandOutput {
            code: self.runtime.last_status,
            ..CommandOutput::default()
        };
        Ok(BashExecution {
            emulator: self,
            environment: None,
            creation_umask: None,
            document,
            next_item: 0,
            aggregate,
            stdin_before,
            depth,
            result: None,
            failed: false,
            cooperative_background: false,
            background: Vec::new(),
            group: None,
            waiting: None,
            wait_variable: None,
            wait_input: None,
            wait_redirections: None,
        })
    }

    #[must_use]
    pub fn parse(source: &str) -> BashParseSummary {
        let document = ParsedDocument::parse(source);
        BashParseSummary {
            bytes: source.len(),
            tokens: document.tokens().len(),
            commands: count_commands(document.program()),
            diagnostics: document
                .diagnostics()
                .iter()
                .map(|diagnostic| diagnostic.message.clone())
                .collect(),
            detailed_diagnostics: document
                .diagnostics()
                .iter()
                .map(|diagnostic| BashParseDiagnostic {
                    start: diagnostic.span.start,
                    end: diagnostic.span.end,
                    message: diagnostic.message.clone(),
                    fatal: diagnostic.fatal,
                })
                .collect(),
        }
    }

    /// Parse and emulate Bash source against a hermetic host.
    ///
    /// # Errors
    ///
    /// Returns an error when parsing fails or a configured host resource limit is reached.
    pub fn emulate(
        &mut self,
        source: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<BashResult, BashError> {
        self.emulate_with_args(source, "bash", &[] as &[String], host, depth)
    }

    /// Parse and emulate a Bash script with positional arguments.
    ///
    /// # Errors
    ///
    /// Returns an error when parsing fails or a configured host resource limit is reached.
    pub fn emulate_with_args<S: AsRef<str>>(
        &mut self,
        source: &str,
        script_name: &str,
        arguments: &[S],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<BashResult, BashError> {
        emulator_core::with_execution(host, |host| {
            self.emulate_with_args_inner(source, script_name, arguments, host, depth)
        })
    }

    fn emulate_with_args_inner<S: AsRef<str>>(
        &mut self,
        source: &str,
        script_name: &str,
        arguments: &[S],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<BashResult, BashError> {
        host.check_input_size(source.len(), Engine::Bash, depth)
            .map_err(|error| match error {
                HostError::InputLimit { .. } => BashError::InputTooLarge,
                other => BashError::Host(other),
            })?;
        if !self.runtime.initialized_from_host {
            if let Some(directory) = host.environment("PWD").or_else(|| host.environment("HOME")) {
                self.runtime.current_directory = directory.into();
            }
            self.runtime.initialized_from_host = true;
        }
        self.set_arguments(script_name, arguments);
        self.runtime.flow = FlowControl::None;
        let stdin_before = self
            .stdin
            .as_ref()
            .map_or(0, |input| input.remaining().len());
        let output = self.execute_source(source, host, depth)?;
        let stdin_after = self
            .stdin
            .as_ref()
            .map_or(0, |input| input.remaining().len());
        let exited = matches!(self.runtime.flow, FlowControl::Exit(_));
        let exit_code = match self.runtime.flow {
            FlowControl::Exit(code) | FlowControl::Return(code) => code,
            _ => output.code,
        };
        self.runtime.last_status = exit_code;
        Ok(BashResult {
            stdout: output.stdout,
            stderr: output.stderr,
            exit_code,
            exited,
            stdout_bytes: output.raw_stdout,
            stderr_bytes: output.raw_stderr,
            stdin_consumed: stdin_before.saturating_sub(stdin_after),
        })
    }

    pub(crate) fn execute_source(
        &mut self,
        source: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, BashError> {
        let document = Self::parse_document(source, host, depth)?;
        self.execute_program(&document, document.program(), host, depth)
    }

    fn parse_document(
        source: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<ParsedDocument, BashError> {
        host.check_input_size(source.len(), Engine::Bash, depth)?;
        host.consume_step(Engine::Bash, depth, "parsing Bash input")?;
        let document = ParsedDocument::parse(source);
        if let Some(diagnostic) = document.diagnostics().iter().find(|item| item.fatal) {
            return Err(BashError::Parser(diagnostic.message.clone()));
        }
        host.emit(
            TraceEvent::new(
                depth,
                Engine::Bash,
                EventKind::Parse,
                "tokenized Bash input",
            )
            .with_data("bytes", source.len().to_string())
            .with_data("tokens", document.tokens().len().to_string()),
        );
        for diagnostic in document.diagnostics() {
            host.unsupported(
                Engine::Bash,
                depth,
                &format!("Bash structural diagnostic: {}", diagnostic.message),
            );
        }
        Ok(document)
    }

    pub(crate) fn execute_substitution(
        &mut self,
        source: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<String, BashError> {
        let mut nested = self.clone();
        nested.runtime.flow = FlowControl::None;
        let output =
            with_isolated_environment(host, |host| nested.execute_source(source, host, depth))?;
        Ok(output.stdout.join("\n").trim_end_matches('\n').into())
    }

    fn execute_program(
        &mut self,
        document: &ParsedDocument,
        program: &Program,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, BashError> {
        self.execute_program_with_redirections(document, program, host, depth, None)
    }

    fn execute_program_with_redirections(
        &mut self,
        document: &ParsedDocument,
        program: &Program,
        host: &mut dyn Host,
        depth: usize,
        mut redirections: Option<(&mut OutputRedirections, usize)>,
    ) -> Result<CommandOutput, BashError> {
        let mut aggregate = CommandOutput {
            code: self.runtime.last_status,
            ..CommandOutput::default()
        };
        for item in &program.items {
            if !matches!(self.runtime.flow, FlowControl::None) {
                break;
            }
            if item.background {
                host.unsupported(
                    Engine::Bash,
                    depth,
                    "background command was emulated synchronously",
                );
            }
            let should_run = match item.operator {
                ListOperator::Always => true,
                ListOperator::OnSuccess => aggregate.code == 0,
                ListOperator::OnFailure => aggregate.code != 0,
            };
            if !should_run {
                continue;
            }
            let mut output = self.execute_pipeline(document, &item.pipeline, host, depth)?;
            if let Some((prepared, redirect_depth)) = &mut redirections {
                Self::write_output_redirections(
                    prepared,
                    &mut output,
                    host,
                    *redirect_depth,
                    false,
                )?;
            }
            aggregate.append_stdout(&mut output);
            aggregate.append_stderr(&mut output);
            aggregate.causes.append(&mut output.causes);
            aggregate.causes.sort();
            aggregate.causes.dedup();
            aggregate.code = output.code;
            self.runtime.last_status = output.code;
        }
        Ok(aggregate)
    }

    fn evaluate_conditional(
        &mut self,
        expression: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<bool, BashError> {
        let expression = self.expand_text(expression, host, depth)?;
        let expression = trim_condition_group(&expression);
        if let Some((left, right)) = split_condition_operator(expression, "||") {
            return Ok(self.evaluate_conditional(left, host, depth)?
                || self.evaluate_conditional(right, host, depth)?);
        }
        if let Some((left, right)) = split_condition_operator(expression, "&&") {
            return Ok(self.evaluate_conditional(left, host, depth)?
                && self.evaluate_conditional(right, host, depth)?);
        }
        let words = split_condition_words(expression);
        let result = match words.as_slice() {
            [operator, value]
                if matches!(operator.as_str(), "-n" | "-z" | "-e" | "-f" | "-d" | "-x") =>
            {
                match operator.as_str() {
                    "-n" => !value.is_empty(),
                    "-z" => value.is_empty(),
                    "-e" | "-f" | "-d" | "-x" => builtins::path_test(
                        operator,
                        &self.runtime.resolve_access_path(value),
                        host,
                        depth,
                    )?,
                    _ => false,
                }
            }
            [value] => !value.is_empty(),
            [negation, rest @ ..] if negation == "!" => {
                !self.evaluate_conditional(&rest.join(" "), host, depth)?
            }
            [left, operator, right] => match operator.as_str() {
                "=" | "==" => shell_pattern_matches(left, right),
                "!=" => !shell_pattern_matches(left, right),
                "=~" => left.contains(right),
                "-eq" => numeric_condition(left) == numeric_condition(right),
                "-ne" => numeric_condition(left) != numeric_condition(right),
                "-lt" => numeric_condition(left) < numeric_condition(right),
                "-le" => numeric_condition(left) <= numeric_condition(right),
                "-gt" => numeric_condition(left) > numeric_condition(right),
                "-ge" => numeric_condition(left) >= numeric_condition(right),
                _ => false,
            },
            _ => false,
        };
        Ok(result)
    }

    fn assign_variable(&mut self, name: &str, value: &str, host: &mut dyn Host, depth: usize) {
        if let Some(values) = parse_array_assignment_value(value) {
            self.runtime.arrays.insert(name.into(), values.clone());
            self.runtime
                .variables
                .insert(name.into(), values.first().cloned().unwrap_or_default());
        } else {
            self.runtime.arrays.remove(name);
            self.runtime.variables.insert(name.into(), value.into());
        }
        if self.runtime.exported.contains(name) {
            host.set_environment(
                name,
                self.runtime.variables.get(name).map_or("", String::as_str),
            );
        }
        host.emit(
            TraceEvent::new(
                depth,
                Engine::Bash,
                EventKind::VariableAssignment,
                format!("assigned shell variable {name}"),
            )
            .with_data("value", value),
        );
    }

    fn flush_output_process_substitutions(
        &mut self,
        output: &mut CommandOutput,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<(), BashError> {
        let substitutions = std::mem::take(&mut self.runtime.output_process_substitutions);
        for (path, command) in substitutions {
            let bytes = match host.try_read_file(&path, Engine::Bash, depth) {
                Ok(bytes) => bytes.unwrap_or_default(),
                Err(HostError::AccessDenied | HostError::IsDirectory | HostError::NotDirectory) => {
                    Vec::new()
                }
                Err(error) => return Err(error.into()),
            };
            let mut nested = self.clone();
            nested.stdin = Some(InputStream::new(bytes));
            nested.pipe_causes = vec![CausalEntity::VirtualFile { path }];
            let mut result = with_isolated_environment(host, |host| {
                nested.execute_source(&command, host, depth + 1)
            })?;
            output.append_stdout(&mut result);
            output.append_stderr(&mut result);
            output.causes.append(&mut result.causes);
            output.code = result.code;
        }
        output.causes.sort();
        output.causes.dedup();
        Ok(())
    }

    fn execute_external(
        &mut self,
        program: &str,
        arguments: &[String],
        input: &[u8],
        causes: Vec<CausalEntity>,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, BashError> {
        let command_line = std::iter::once(quote_shell(program))
            .chain(arguments.iter().map(|argument| quote_shell(argument)))
            .collect::<Vec<_>>()
            .join(" ");
        let input_len = input.len();
        let memory_error = |host: &mut dyn Host| {
            host.record_resource_limit(
                Engine::Bash,
                depth,
                "Bash child stdin memory limit reached",
            );
            BashError::Host(HostError::MemoryLimit)
        };
        let _reservation = host
            .memory_budget()
            .map(|budget| budget.reserve(input_len))
            .transpose()
            .map_err(|_| memory_error(host))?;
        let mut stdin = Vec::new();
        stdin
            .try_reserve_exact(input_len)
            .map_err(|_| memory_error(host))?;
        stdin.extend_from_slice(input);
        let intent = ProcessIntent {
            program: program.into(),
            args: arguments.to_vec(),
            command_line,
            origin: "Bash external command".into(),
            depth: depth + 1,
            stdin,
            current_directory: self.runtime.current_directory.clone(),
            causes,
        };
        match host.process_request(intent)? {
            Some(result) => {
                if let Some(stdin) = self.stdin.as_mut() {
                    stdin.consume(result.stdin_consumed.unwrap_or(input_len));
                }
                let stdout = result.stdout_lines();
                let stderr = result.stderr_lines();
                Ok(CommandOutput {
                    stdout,
                    raw_stdout: Some(result.stdout),
                    stderr,
                    raw_stderr: Some(result.stderr),
                    code: result.exit_code,
                    causes: result.causes,
                    ..CommandOutput::default()
                })
            }
            None => Ok(CommandOutput {
                stderr: vec![format!("bash: {program}: command not found")],
                code: 127,
                ..CommandOutput::default()
            }),
        }
    }

    pub(crate) fn execute_file(
        &mut self,
        path: &str,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, BashError> {
        let path = self.runtime.resolve_access_path(path);
        let bytes = match host.try_read_file(&path, Engine::Bash, depth) {
            Ok(Some(bytes)) => bytes,
            result => {
                let reason = match result {
                    Ok(None) => "No such file or directory",
                    Err(HostError::AccessDenied) => "Permission denied",
                    Err(HostError::NotDirectory) => "Not a directory",
                    Err(error) => return Err(error.into()),
                    Ok(Some(_)) => unreachable!(),
                };
                return Ok(CommandOutput {
                    stderr: vec![format!("bash: {path}: {reason}")],
                    code: 1,
                    ..CommandOutput::default()
                });
            }
        };
        let memory_error = |host: &mut dyn Host| {
            host.record_resource_limit(
                Engine::Bash,
                depth,
                "Bash sourced script memory limit reached",
            );
            BashError::Host(HostError::MemoryLimit)
        };
        let _bytes_reservation = host
            .memory_budget()
            .map(|budget| budget.reserve(bytes.len()))
            .transpose()
            .map_err(|_| memory_error(host))?;
        let (source, _source_reservation) = if let Ok(source) = std::str::from_utf8(&bytes) {
            (std::borrow::Cow::Borrowed(source), None)
        } else {
            let length = bytes
                .utf8_chunks()
                .try_fold(0usize, |total, chunk| {
                    total
                        .checked_add(chunk.valid().len())?
                        .checked_add(if chunk.invalid().is_empty() { 0 } else { 3 })
                })
                .ok_or_else(|| memory_error(host))?;
            let reservation = host
                .memory_budget()
                .map(|budget| budget.reserve(length))
                .transpose()
                .map_err(|_| memory_error(host))?;
            let mut source = String::new();
            source
                .try_reserve_exact(length)
                .map_err(|_| memory_error(host))?;
            for chunk in bytes.utf8_chunks() {
                source.push_str(chunk.valid());
                if !chunk.invalid().is_empty() {
                    source.push('\u{fffd}');
                }
            }
            (std::borrow::Cow::Owned(source), reservation)
        };
        let previous_name = std::mem::replace(&mut self.runtime.script_name, path);
        let previous_args = std::mem::replace(&mut self.runtime.positional, arguments.to_vec());
        let output = self.execute_source(&source, host, depth + 1);
        self.runtime.script_name = previous_name;
        self.runtime.positional = previous_args;
        output
    }
}

fn parse_assignment(word: &str) -> Option<(&str, &str)> {
    let (name, value) = word.split_once('=')?;
    if name.is_empty()
        || !name
            .chars()
            .enumerate()
            .all(|(index, ch)| ch == '_' || ch.is_alphanumeric() && (index > 0 || !ch.is_numeric()))
    {
        return None;
    }

    Some((name, value))
}

/// Whether a word is an assignment before expansion: its first fragment must
/// be unquoted literal text with a valid name followed by `=`.
fn is_assignment_word(document: &ParsedDocument, word: &ast::Word) -> bool {
    word.fragments
        .first()
        .is_some_and(|span| parse_assignment(&document.source()[span.start..span.end]).is_some())
}

fn is_declaration_word(document: &ParsedDocument, word: &ast::Word) -> bool {
    matches!(
        word.fragments.as_slice(),
        [span] if matches!(
            &document.source()[span.start..span.end],
            "export" | "local" | "declare" | "typeset" | "readonly"
        )
    )
}

pub(crate) fn parse_array_assignment_value(value: &str) -> Option<Vec<String>> {
    value
        .strip_prefix('(')
        .and_then(|value| value.strip_suffix(')'))
        .map(split_condition_words)
}

fn quote_shell(value: &str) -> String {
    if value.is_empty() || value.contains(|ch: char| ch.is_whitespace() || "'\"$;&|()".contains(ch))
    {
        format!("'{}'", value.replace('\'', "'\\''"))
    } else {
        value.into()
    }
}

pub(crate) fn shell_pattern_matches(value: &str, pattern: &str) -> bool {
    emulator_core::pattern::wildcard_match(value, pattern, false)
}

fn trim_condition_group(expression: &str) -> &str {
    let expression = expression.trim();
    expression
        .strip_prefix('(')
        .and_then(|value| value.strip_suffix(')'))
        .map_or(expression, str::trim)
}

fn split_condition_operator<'a>(expression: &'a str, operator: &str) -> Option<(&'a str, &'a str)> {
    let mut quote = None;
    let mut depth = 0_usize;
    let mut offset = 0;
    while offset < expression.len() {
        let ch = expression[offset..].chars().next()?;
        if let Some(delimiter) = quote {
            if ch == delimiter {
                quote = None;
            } else if ch == '\\' && delimiter != '\'' {
                offset += ch.len_utf8();
                if offset < expression.len() {
                    offset += expression[offset..].chars().next()?.len_utf8();
                    continue;
                }
            }
        } else if matches!(ch, '\'' | '"') {
            quote = Some(ch);
        } else if ch == '(' {
            depth += 1;
        } else if ch == ')' {
            depth = depth.saturating_sub(1);
        } else if depth == 0 && expression[offset..].starts_with(operator) {
            return Some((
                expression[..offset].trim(),
                expression[offset + operator.len()..].trim(),
            ));
        }
        offset += ch.len_utf8();
    }
    None
}

fn split_condition_words(expression: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    let mut escaped = false;
    for ch in expression.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if let Some(delimiter) = quote {
            if ch == delimiter {
                quote = None;
            } else {
                current.push(ch);
            }
        } else if matches!(ch, '\'' | '"') {
            quote = Some(ch);
        } else if ch.is_whitespace() {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
        } else if !matches!(ch, '(' | ')') {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

fn numeric_condition(value: &str) -> i64 {
    value.parse().unwrap_or(0)
}

fn count_commands(program: &Program) -> usize {
    program
        .items
        .iter()
        .map(|item| item.pipeline.commands.len())
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use emulator_core::{AnalysisLimits, VirtualHost};

    #[test]
    fn expands_variables_control_flow_and_command_substitution() {
        let mut host = VirtualHost::macos(AnalysisLimits::default());
        let mut emulator = BashEmulator::new();
        let result = emulator
            .emulate(
                "name=world; if true; then echo \"hello $name $(printf ok)\"; fi",
                &mut host,
                0,
            )
            .unwrap();

        assert_eq!(result.stdout, ["hello world ok"]);
        assert_eq!(result.exit_code, 0);
    }

    #[test]
    fn writes_and_reads_virtual_files_through_pipelines() {
        let mut host = VirtualHost::macos(AnalysisLimits::default());
        let mut emulator = BashEmulator::new();
        let result = emulator
            .emulate(
                "printf 'alpha\\nbeta\\n' > /tmp/data; cat /tmp/data | grep beta",
                &mut host,
                0,
            )
            .unwrap();

        assert_eq!(result.stdout, ["beta"]);
        assert_eq!(host.virtual_file("/tmp/data"), Some(&b"alpha\nbeta\n"[..]));
    }
}
