mod ast;
mod batch;
mod builtins;
mod continuations;
mod control;
mod expansion;
mod parser;
mod runtime;
mod stream;
mod syntax;

pub mod tokenizer;

use ast::{Command, CommandKind, ForMode, IfCondition, Program};
use batch::{BatchAction, BatchContext};
use emulator_core::{Engine, EventKind, Host, HostError, TraceEvent};
use parser::ParsedDocument;
use runtime::Runtime;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use stream::OutputStream;
use syntax::{unquote_and_unescape, ChainOperator, Stream};
use thiserror::Error;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CmdResult {
    pub stdout: Vec<String>,
    pub stderr: Vec<String>,
    #[serde(default)]
    pub stdout_bytes: Vec<u8>,
    #[serde(default)]
    pub stderr_bytes: Vec<u8>,
    pub exit_code: i32,
    pub exited: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CmdParseSummary {
    pub bytes: usize,
    pub tokens: usize,
    pub commands: usize,
    pub diagnostics: Vec<String>,
}

#[derive(Debug, Error)]
pub enum CmdError {
    #[error(transparent)]
    Host(#[from] HostError),
    #[error("cmd input exceeds the configured byte limit")]
    InputTooLarge,
    #[error("cmd loop iteration limit {limit} reached")]
    LoopLimit { limit: usize },
    #[error("cmd syntax error: {0}")]
    Syntax(String),
}

#[derive(Debug, Clone, Default)]
pub struct CmdEmulator {
    runtime: Runtime,
    batch: Option<BatchContext>,
    native_call_depth: usize,
    loop_variables: BTreeMap<char, String>,
    pipe_input: Option<PipeInput>,
    redirected_input_stack: Vec<Option<PipeInput>>,
    stdin: Vec<u8>,
    stdin_position: usize,
    stdin_consumption_unknown: bool,
}

#[derive(Debug, Clone)]
struct PipeInput {
    bytes: Arc<Vec<u8>>,
    position: usize,
    _reservation: Option<Arc<emulator_core::memory::MemoryReservation>>,
}

fn read_cmd_file(
    host: &mut dyn Host,
    path: &str,
    depth: usize,
) -> Result<Option<Vec<u8>>, HostError> {
    match host.try_read_file(path, Engine::Cmd, depth) {
        Err(HostError::AccessDenied | HostError::NotDirectory | HostError::IsDirectory) => Ok(None),
        result => result,
    }
}

impl PipeInput {
    fn reserve(
        size: usize,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Arc<emulator_core::memory::MemoryReservation>>, HostError> {
        let reservation = host
            .memory_budget()
            .map(|budget| budget.reserve(size))
            .transpose();
        if let Ok(reservation) = reservation {
            Ok(reservation.map(Arc::new))
        } else {
            host.record_resource_limit(Engine::Cmd, depth, "cmd pipe memory limit reached");
            Err(HostError::MemoryLimit)
        }
    }

    fn from_bytes(bytes: Vec<u8>, host: &mut dyn Host, depth: usize) -> Result<Self, HostError> {
        let reservation = Self::reserve(bytes.len(), host, depth)?;
        Ok(Self {
            bytes: Arc::new(bytes),
            position: 0,
            _reservation: reservation,
        })
    }

    fn from_output(
        output: OutputStream,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Self, HostError> {
        let size = output.byte_len().unwrap_or(usize::MAX);
        let reservation = Self::reserve(size, host, depth)?;
        let bytes = output.try_into_bytes().map_err(|_| {
            host.record_resource_limit(Engine::Cmd, depth, "cmd pipe allocation failed");
            HostError::MemoryLimit
        })?;
        Ok(Self {
            bytes: Arc::new(bytes),
            position: 0,
            _reservation: reservation,
        })
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct CommandOutput {
    pub stdout: OutputStream,
    pub stderr: OutputStream,
    pub code: i32,
    pub exited: bool,
}

struct PendingBatchCall {
    call_depth: usize,
    execution_depth: usize,
    stdout_start: usize,
    stderr_start: usize,
    trace_layers: usize,
    continuations: VecDeque<BatchResume>,
}

struct BatchContinuation {
    document: ParsedDocument,
    program: Program,
    depth: usize,
}

pub(crate) struct BatchForContinuation {
    document: ParsedDocument,
    statement: ast::ForCommand,
    values: Box<dyn Iterator<Item = Vec<String>>>,
    next_index: usize,
    depth: usize,
    previous: Vec<(char, Option<String>)>,
    stdout_start: usize,
    stderr_start: usize,
    trace_layers: usize,
    redirected_expansion: bool,
}

struct BatchRedirect {
    document: ParsedDocument,
    redirections: Vec<ast::Redirection>,
    stdout_start: usize,
    stderr_start: usize,
    depth: usize,
    restore_input: bool,
}

enum BatchResume {
    Program(BatchContinuation),
    For(BatchForContinuation),
    GroupTraces(Vec<(usize, usize, usize)>),
    Pipe(BatchContinuation, usize),
    RestorePipe(Option<PipeInput>),
    Redirect(BatchRedirect),
}

struct BatchCallCandidate<'a> {
    call: &'a Command,
    operator: ChainOperator,
    groups: Vec<&'a Command>,
    prelude: Option<Program>,
    postlude: Option<Program>,
}

struct GroupTrace {
    depth: usize,
    count: usize,
    stdout_start: usize,
    stderr_start: usize,
}

impl GroupTrace {
    fn pending_traces(&self, base: (usize, usize)) -> Vec<(usize, usize, usize)> {
        (0..self.count)
            .rev()
            .map(|index| {
                (
                    self.depth.saturating_add(index),
                    base.0 + self.stdout_start,
                    base.1 + self.stderr_start,
                )
            })
            .collect()
    }
}

enum BatchCallStart {
    NotHandled,
    Started,
    Completed(CommandOutput),
}

enum SecondBatchExpansion {
    NotHandled,
    Ready(Option<ParsedDocument>),
    Completed(CommandOutput),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OutputSink {
    Stdout,
    Stderr,
    File { path: String, append: bool },
}

enum InputRedirect {
    Inherited,
    File(PipeInput),
    Failed(CommandOutput),
}

impl CmdEmulator {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_delayed_expansion(mut self, enabled: bool) -> Self {
        self.runtime.delayed_expansion = enabled;
        self
    }

    pub fn set_delayed_expansion(&mut self, enabled: bool) {
        self.runtime.delayed_expansion = enabled;
    }

    /// Sets inherited stdin for external commands and resets its cursor.
    pub fn set_stdin(&mut self, stdin: Vec<u8>) {
        self.stdin = stdin;
        self.stdin_position = 0;
        self.stdin_consumption_unknown = false;
    }

    /// Returns inherited bytes consumed, or `None` if a child did not report it.
    #[must_use]
    pub fn stdin_consumed(&self) -> Option<usize> {
        (!self.stdin_consumption_unknown).then_some(self.stdin_position)
    }

    #[must_use]
    pub fn delayed_expansion(&self) -> bool {
        self.runtime.delayed_expansion
    }

    #[must_use]
    pub fn current_directory(&self) -> &str {
        &self.runtime.current_directory
    }

    /// Sets the virtual starting directory without changing the host environment.
    pub fn set_current_directory(&mut self, directory: &str) {
        self.runtime.current_directory = self.runtime.resolve_path(directory);
    }

    #[must_use]
    pub fn error_level(&self) -> i32 {
        self.runtime.error_level
    }

    #[must_use]
    pub fn parse(command: &str) -> CmdParseSummary {
        let document = ParsedDocument::parse(command);
        CmdParseSummary {
            bytes: command.len(),
            tokens: document.tokens().len(),
            commands: document.program().parts.len(),
            diagnostics: document
                .diagnostics()
                .iter()
                .map(|diagnostic| diagnostic.message.clone())
                .collect(),
        }
    }

    #[must_use]
    pub fn parse_batch(batch: &str) -> CmdParseSummary {
        let context = BatchContext::new(batch, "<batch>", Vec::new());
        CmdParseSummary {
            bytes: batch.len(),
            tokens: context
                .lines
                .iter()
                .map(|document| document.tokens().len())
                .sum(),
            commands: context
                .lines
                .iter()
                .map(|document| document.program().parts.len())
                .sum(),
            diagnostics: context
                .lines
                .iter()
                .flat_map(ParsedDocument::diagnostics)
                .map(|diagnostic| diagnostic.message.clone())
                .collect(),
        }
    }

    /// Emulates a command line without invoking host processes or touching the host filesystem.
    ///
    /// # Errors
    ///
    /// Returns an error when an input or host resource limit is reached.
    pub fn emulate(
        &mut self,
        command: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CmdResult, CmdError> {
        emulator_core::with_execution(host, |host| self.emulate_inner(command, host, depth))
    }

    fn emulate_inner(
        &mut self,
        command: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CmdResult, CmdError> {
        host.check_input_size(command.len(), Engine::Cmd, depth)
            .map_err(|error| match error {
                HostError::InputLimit { .. } => CmdError::InputTooLarge,
                other => CmdError::Host(other),
            })?;
        host.consume_step(Engine::Cmd, depth, "parsing cmd input")?;
        let document = ParsedDocument::parse(command);
        host.emit(
            TraceEvent::new(depth, Engine::Cmd, EventKind::Parse, "tokenized cmd input")
                .with_data("bytes", command.len().to_string())
                .with_data("tokens", document.tokens().len().to_string()),
        );
        for diagnostic in document.diagnostics() {
            host.unsupported(
                Engine::Cmd,
                depth,
                &format!("cmd tokenizer diagnostic: {}", diagnostic.message),
            );
        }
        let output = self.execute_program(&document, document.program(), host, depth)?;
        let (stdout, stdout_bytes) = output.stdout.into_parts();
        let (stderr, stderr_bytes) = output.stderr.into_parts();
        Ok(CmdResult {
            stdout,
            stderr,
            stdout_bytes,
            stderr_bytes,
            exit_code: output.code,
            exited: output.exited,
        })
    }

    /// Emulates batch text with a synthetic `<batch>` file name and no arguments.
    ///
    /// # Errors
    ///
    /// Returns an error when an input or host resource limit is reached.
    pub fn emulate_batch(
        &mut self,
        batch: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CmdResult, CmdError> {
        self.emulate_batch_with_args(batch, "<batch>", &[] as &[String], host, depth)
    }

    /// Emulates batch text with a file name and `%0`-`%9` arguments.
    ///
    /// # Errors
    ///
    /// Returns an error when an input, nesting, step, or loop resource limit is reached.
    pub fn emulate_batch_with_args<S: AsRef<str>>(
        &mut self,
        batch: &str,
        file_name: &str,
        args: &[S],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CmdResult, CmdError> {
        emulator_core::with_execution(host, |host| {
            self.emulate_batch_with_args_inner(batch, file_name, args, host, depth)
        })
    }

    fn emulate_batch_with_args_inner<S: AsRef<str>>(
        &mut self,
        batch: &str,
        file_name: &str,
        args: &[S],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CmdResult, CmdError> {
        host.check_input_size(batch.len(), Engine::Cmd, depth)
            .map_err(|error| match error {
                HostError::InputLimit { .. } => CmdError::InputTooLarge,
                other => CmdError::Host(other),
            })?;
        let arguments = args.iter().map(|value| value.as_ref().into()).collect();
        let mut context = BatchContext::new(batch, file_name, arguments);
        context.depth = depth;
        self.batch = Some(context);
        let previous_pipe = self.pipe_input.clone();
        let result = self.run_batch_frames(host, 0);
        self.pipe_input = previous_pipe;
        self.batch = None;
        result.map(|output| {
            let (stdout, stdout_bytes) = output.stdout.into_parts();
            let (stderr, stderr_bytes) = output.stderr.into_parts();
            CmdResult {
                stdout,
                stderr,
                stdout_bytes,
                stderr_bytes,
                exit_code: output.code,
                exited: output.exited,
            }
        })
    }

    /// Runs a batch subroutine to completion so the caller's command chain
    /// and loop position resume after it returns.
    pub(crate) fn call_label(
        &mut self,
        label: &str,
        args: Vec<String>,
        host: &mut dyn Host,
    ) -> Result<Option<CommandOutput>, CmdError> {
        let Some(batch) = self.batch.as_mut() else {
            return Ok(None);
        };
        let floor = batch.call_depth() + 1;
        host.consume_step(
            Engine::Cmd,
            batch.depth.saturating_add(floor),
            "calling batch subroutine",
        )?;
        if !batch.call(label, args) {
            return Ok(Some(CommandOutput {
                stderr: vec![format!(
                    "The system cannot find the batch label specified - {label}"
                )]
                .into(),
                code: 1,
                ..CommandOutput::default()
            }));
        }
        let limit = host.limits().max_cmd_native_call_depth;
        if self.native_call_depth >= limit {
            host.record_resource_limit(
                Engine::Cmd,
                batch.depth.saturating_add(floor),
                "cmd native batch call depth limit reached",
            );
            return Err(HostError::CmdNativeCallLimit { limit }.into());
        }
        self.native_call_depth += 1;
        let result = self.run_batch_frames(host, floor);
        self.native_call_depth -= 1;
        result.map(Some)
    }

    pub(crate) fn expand(&mut self, source: &str, host: &dyn Host) -> Result<String, HostError> {
        expansion::expand(
            source,
            &mut self.runtime,
            self.batch.as_ref(),
            &self.loop_variables,
            host,
        )
    }

    pub(crate) fn request_batch_action(&mut self, action: BatchAction) -> bool {
        let Some(batch) = self.batch.as_mut() else {
            return false;
        };
        batch.action = Some(action);
        true
    }

    pub(crate) fn shift_batch(&mut self) -> bool {
        let Some(batch) = self.batch.as_mut() else {
            return false;
        };
        batch.shift();
        true
    }

    pub(crate) fn has_batch_action(&self) -> bool {
        self.batch
            .as_ref()
            .is_some_and(|batch| batch.action.is_some())
    }

    pub(crate) fn execute_chain(
        &mut self,
        command: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, CmdError> {
        let document = ParsedDocument::parse(command);
        self.execute_program(&document, document.program(), host, depth)
    }

    fn execute_program(
        &mut self,
        document: &ParsedDocument,
        program: &Program,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, CmdError> {
        let parts = &program.parts;
        let mut aggregate = CommandOutput {
            code: self.runtime.error_level,
            ..CommandOutput::default()
        };
        let mut index = 0;
        while index < parts.len() {
            let part = &parts[index];
            let should_run = match part.operator {
                ChainOperator::Always | ChainOperator::Pipe => true,
                ChainOperator::OnSuccess => aggregate.code == 0,
                ChainOperator::OnFailure => aggregate.code != 0,
            };
            if !should_run {
                index += 1;
                while index < parts.len() && parts[index].operator == ChainOperator::Pipe {
                    index += 1;
                }
                continue;
            }
            let mut output = self.execute_ast_command(document, &part.command, host, depth)?;
            let previous_pipe = self.pipe_input.take();
            while index + 1 < parts.len()
                && parts[index + 1].operator == ChainOperator::Pipe
                && !output.exited
                && !self.has_batch_action()
            {
                aggregate.stderr.append(&mut output.stderr);
                let pipe = PipeInput::from_output(std::mem::take(&mut output.stdout), host, depth);
                let pipe = match pipe {
                    Ok(pipe) => pipe,
                    Err(error) => {
                        self.pipe_input = previous_pipe;
                        return Err(error.into());
                    }
                };
                self.pipe_input = Some(pipe);
                index += 1;
                output =
                    match self.execute_ast_command(document, &parts[index].command, host, depth) {
                        Ok(output) => output,
                        Err(error) => {
                            self.pipe_input = previous_pipe;
                            return Err(error);
                        }
                    };
            }
            self.pipe_input = previous_pipe;
            aggregate.stdout.append(&mut output.stdout);
            aggregate.stderr.append(&mut output.stderr);
            aggregate.code = output.code;
            aggregate.exited = output.exited;
            self.runtime.error_level = output.code;
            if output.exited || self.has_batch_action() {
                break;
            }
            index += 1;
        }
        Ok(aggregate)
    }

    fn execute_ast_command(
        &mut self,
        document: &ParsedDocument,
        command: &Command,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, CmdError> {
        let raw = render_core(document, command);
        let expanded = self.expand(&raw, host)?;
        self.execute_expanded_ast_command(document, command, &raw, &expanded, host, depth)
    }

    fn execute_expanded_ast_command(
        &mut self,
        document: &ParsedDocument,
        command: &Command,
        raw: &str,
        expanded: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, CmdError> {
        let previous =
            match self.prepare_input_redirection(document, &command.redirections, host, depth)? {
                InputRedirect::Inherited => None,
                InputRedirect::File(input) => Some(self.pipe_input.replace(input)),
                InputRedirect::Failed(mut output) => {
                    self.apply_ast_redirections(
                        &mut output,
                        document,
                        &command.redirections,
                        host,
                        depth,
                    )?;
                    Self::emit_command_output(&output, host, depth);
                    return Ok(output);
                }
            };
        let result =
            self.execute_redirected_ast_command(document, command, raw, expanded, host, depth);
        if let Some(previous) = previous {
            self.pipe_input = previous;
        }
        result
    }

    fn execute_redirected_ast_command(
        &mut self,
        document: &ParsedDocument,
        command: &Command,
        raw: &str,
        expanded: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, CmdError> {
        let mut output = if expanded == raw {
            host.consume_step(Engine::Cmd, depth, "executing cmd command")?;
            host.emit(
                TraceEvent::new(
                    depth,
                    Engine::Cmd,
                    EventKind::Command,
                    "emulated cmd command",
                )
                .with_data("command", raw),
            );
            if let Some(group) = &command.group {
                self.execute_program(document, group, host, depth + 1)?
            } else if let CommandKind::If(statement) = &command.kind {
                self.execute_ast_if(document, statement, host, depth)?
            } else if let CommandKind::For(statement) = &command.kind {
                self.execute_ast_for(document, statement, host, depth)?
            } else if let CommandKind::Simple { command, arguments } = &command.kind {
                let command = unquote_and_unescape(document.text(*command));
                let rest = arguments
                    .iter()
                    .map(|argument| document.text(*argument))
                    .collect::<Vec<_>>()
                    .join(" ");
                builtins::execute_parts(self, &command, &rest, host, depth)?
            } else {
                unreachable!("all cmd command kinds are handled")
            }
        } else {
            let expanded_document = ParsedDocument::parse(expanded);
            self.execute_program(&expanded_document, expanded_document.program(), host, depth)?
        };
        host.check_analysis_limit()?;
        self.apply_ast_redirections(&mut output, document, &command.redirections, host, depth)?;
        Self::emit_command_output(&output, host, depth);
        Ok(output)
    }

    fn prepare_input_redirection(
        &mut self,
        document: &ParsedDocument,
        redirections: &[ast::Redirection],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<InputRedirect, CmdError> {
        let mut input = InputRedirect::Inherited;
        for redirection in redirections.iter().filter(|redirection| {
            redirection.stream == Stream::Stdin && redirection.merge_to.is_none()
        }) {
            let target = redirection
                .target
                .map_or_else(String::new, |target| document.text(target).to_owned());
            let target = unquote_and_unescape(&self.expand(&target, host)?);
            let path = self.runtime.resolve_path(&target);
            match host.try_read_file(&path, Engine::Cmd, depth) {
                Ok(Some(bytes)) => {
                    input = InputRedirect::File(PipeInput::from_bytes(bytes, host, depth)?);
                }
                Ok(None)
                | Err(HostError::AccessDenied | HostError::NotDirectory | HostError::IsDirectory) =>
                {
                    return Ok(InputRedirect::Failed(CommandOutput {
                        stderr: vec![format!("Cannot open input file: {target}")].into(),
                        code: 1,
                        ..CommandOutput::default()
                    }));
                }
                Err(error) => return Err(error.into()),
            }
        }
        Ok(input)
    }

    fn emit_command_output(output: &CommandOutput, host: &mut dyn Host, depth: usize) {
        for line in &output.stdout {
            host.emit(
                TraceEvent::new(depth, Engine::Cmd, EventKind::Output, line.clone())
                    .with_data("stream", "stdout")
                    .with_data("exit_code", output.code.to_string()),
            );
        }
        for line in &output.stderr {
            host.emit(
                TraceEvent::new(depth, Engine::Cmd, EventKind::Output, line.clone())
                    .with_data("stream", "stderr")
                    .with_data("exit_code", output.code.to_string()),
            );
        }
    }

    fn execute_ast_if(
        &mut self,
        document: &ParsedDocument,
        statement: &ast::IfCommand,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, CmdError> {
        let selected = if self.evaluate_ast_if_condition(document, statement, host, depth)? {
            Some(statement.then_program.as_ref())
        } else {
            statement.else_program.as_deref()
        };
        if let Some(program) = selected {
            self.execute_program(document, program, host, depth + 1)
        } else {
            Ok(CommandOutput {
                code: self.runtime.error_level,
                ..CommandOutput::default()
            })
        }
    }

    pub(crate) fn evaluate_ast_if_condition(
        &mut self,
        document: &ParsedDocument,
        statement: &ast::IfCommand,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<bool, CmdError> {
        use std::cmp::Ordering;
        let condition = match statement.condition {
            IfCondition::ErrorLevel(value) => {
                let threshold = document
                    .text(value)
                    .trim_matches('"')
                    .parse::<i32>()
                    .unwrap_or(i32::MAX);
                self.runtime.error_level >= threshold
            }

            IfCondition::Exist(path) => {
                let path = document.text(path).trim_matches('"');
                let resolved = self.runtime.resolve_path(path);
                let normalized = emulator_core::normalize_windows_path(&resolved);
                if resolved.contains(['*', '?']) {
                    let prefix = resolved.split(['*', '?']).next().unwrap_or(&resolved);
                    host.list_files(prefix, Engine::Cmd, depth)
                        .iter()
                        .any(|file| wildcard_match(file, &resolved))
                        || self
                            .runtime
                            .directories
                            .iter()
                            .any(|directory| wildcard_match(directory, &normalized))
                        || host
                            .list_directories(prefix, Engine::Cmd, depth)
                            .iter()
                            .any(|directory| wildcard_match(directory, &normalized))
                } else {
                    self.runtime.directories.contains(&normalized)
                        || host.directory_exists(&resolved)
                        || (host.can_search_path(&resolved)
                            && (host.virtual_file_size(&resolved).is_some()
                                || read_cmd_file(host, &resolved, depth)?.is_some()))
                }
            }

            IfCondition::Defined(name) => host
                .environment(document.text(name).trim_matches('"'))
                .is_some(),
            IfCondition::Equal { left, right } => {
                compare_cmd_values(
                    document.text(left).trim_matches('"'),
                    document.text(right).trim_matches('"'),
                    statement.ignore_case,
                ) == Ordering::Equal
            }
            IfCondition::Compare {
                left,
                operator,
                right,
            } => {
                let ordering = compare_cmd_values(
                    document.text(left).trim_matches('"'),
                    document.text(right).trim_matches('"'),
                    statement.ignore_case,
                );
                match document.text(operator).to_ascii_lowercase().as_str() {
                    "equ" => ordering == Ordering::Equal,
                    "neq" => ordering != Ordering::Equal,
                    "lss" => ordering == Ordering::Less,
                    "leq" => ordering != Ordering::Greater,
                    "gtr" => ordering == Ordering::Greater,
                    "geq" => ordering != Ordering::Less,
                    _ => false,
                }
            }
        };
        let condition = if statement.negate {
            !condition
        } else {
            condition
        };
        Ok(condition)
    }

    fn execute_ast_for(
        &mut self,
        document: &ParsedDocument,
        statement: &ast::ForCommand,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, CmdError> {
        let mut prelude = CommandOutput {
            code: self.runtime.error_level,
            ..CommandOutput::default()
        };
        let set = document.text(statement.set);
        let values: Box<dyn Iterator<Item = Vec<String>>> = match &statement.mode {
            ForMode::Simple => Box::new(
                syntax::split_words(set)
                    .into_iter()
                    .map(|value| vec![value]),
            ),
            ForMode::Linear => Box::new(control::linear_values(set)),
            ForMode::Recursive { root } => Box::new(
                control::recursive_values(
                    self,
                    root.map(|root| document.text(root).trim_matches('"'))
                        .unwrap_or_default(),
                    set,
                    host,
                    depth,
                )
                .into_iter(),
            ),
            ForMode::Text { options } => Box::new(
                control::text_values(self, set, options, host, depth, &mut prelude)?.into_iter(),
            ),
        };
        let mut output = prelude;
        let limit = host.limits().max_loop_iterations;
        for (iteration, assignments) in values.enumerate() {
            if iteration >= limit {
                host.emit(
                    TraceEvent::new(
                        depth,
                        Engine::Cmd,
                        EventKind::LimitReached,
                        "cmd FOR iteration limit reached",
                    )
                    .with_data("limit", limit.to_string()),
                );
                return Err(CmdError::LoopLimit { limit });
            }
            host.consume_step(Engine::Cmd, depth, "executing cmd FOR iteration")?;
            let variables = control::assignments_for(statement.variable, assignments);
            let previous = variables
                .iter()
                .map(|(name, _)| (*name, self.loop_variables.get(name).cloned()))
                .collect::<Vec<_>>();
            self.loop_variables.extend(variables);
            let result = self.execute_program(document, &statement.body, host, depth + 1);
            for (name, value) in previous {
                if let Some(value) = value {
                    self.loop_variables.insert(name, value);
                } else {
                    self.loop_variables.remove(&name);
                }
            }
            let result = result?;
            output.stdout.extend(result.stdout);
            output.stderr.extend(result.stderr);
            output.code = result.code;
            output.exited = result.exited;
            if result.exited || self.has_batch_action() {
                break;
            }
        }
        Ok(output)
    }

    fn apply_ast_redirections(
        &mut self,
        output: &mut CommandOutput,
        document: &ParsedDocument,
        redirections: &[ast::Redirection],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<(), CmdError> {
        let redirections = redirections
            .iter()
            .filter(|redirection| {
                redirection.stream != Stream::Stdin || redirection.merge_to.is_some()
            })
            .map(|redirection| {
                let target = match redirection.target {
                    Some(target) => {
                        let expanded = self.expand(document.text(target), host)?;
                        unquote_and_unescape(&expanded)
                    }
                    None => String::new(),
                };
                Ok(syntax::Redirection {
                    stream: redirection.stream,
                    target,
                    append: redirection.append,
                    merge_to: redirection.merge_to,
                })
            })
            .collect::<Result<Vec<_>, HostError>>()?;
        self.apply_redirections(output, redirections, host, depth)
    }

    fn apply_redirections(
        &self,
        output: &mut CommandOutput,
        redirections: Vec<syntax::Redirection>,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<(), CmdError> {
        let mut stdout_sink = OutputSink::Stdout;
        let mut stderr_sink = OutputSink::Stderr;
        for redirection in redirections {
            if let Some(to) = redirection.merge_to {
                match (redirection.stream, to) {
                    (Stream::Stderr, Stream::Stdout) => stderr_sink = stdout_sink.clone(),
                    (Stream::Stdout, Stream::Stderr) => stdout_sink = stderr_sink.clone(),
                    _ => {}
                }
                continue;
            }
            let sink = OutputSink::File {
                path: self.runtime.resolve_path(&redirection.target),
                append: redirection.append,
            };
            match redirection.stream {
                Stream::Stdout => stdout_sink = sink,
                Stream::Stderr => stderr_sink = sink,
                Stream::Stdin => {}
            }
        }

        let stdout = std::mem::take(&mut output.stdout);
        let stderr = std::mem::take(&mut output.stderr);
        let mut files = BTreeMap::<String, (bool, OutputStream)>::new();
        route_output(stdout, stdout_sink, output, &mut files);
        route_output(stderr, stderr_sink, output, &mut files);
        for (path, (append, lines)) in files {
            let (_, bytes) = lines.into_parts();
            host.write_file(&path, &bytes, append, Engine::Cmd, depth)?;
        }
        Ok(())
    }
}

fn route_output(
    lines: OutputStream,
    sink: OutputSink,
    output: &mut CommandOutput,
    files: &mut BTreeMap<String, (bool, OutputStream)>,
) {
    match sink {
        OutputSink::Stdout => output.stdout.extend(lines),
        OutputSink::Stderr => output.stderr.extend(lines),
        OutputSink::File { path, append } => {
            let entry = files
                .entry(path)
                .or_insert_with(|| (append, OutputStream::default()));
            entry.1.extend(lines);
        }
    }
}

fn emit_group_command(
    document: &ParsedDocument,
    command: &Command,
    host: &mut dyn Host,
    depth: usize,
) -> Result<(), HostError> {
    host.consume_step(Engine::Cmd, depth, "executing cmd command")?;
    host.emit(
        TraceEvent::new(
            depth,
            Engine::Cmd,
            EventKind::Command,
            "emulated cmd command",
        )
        .with_data("command", render_core(document, command)),
    );
    Ok(())
}

fn batch_call_candidate<'a>(
    document: &ParsedDocument,
    command: &'a Command,
) -> Option<BatchCallCandidate<'a>> {
    let mut groups = Vec::new();
    let mut candidate = command;
    let mut prelude = None;
    let mut postlude = None;
    let mut operator = ChainOperator::Always;
    loop {
        if !candidate.redirections.is_empty() {
            return None;
        }
        let Some(group) = &candidate.group else {
            break;
        };
        if render_core(document, candidate).contains(['%', '!']) {
            return None;
        }
        let index = if group.parts.len() == 1 {
            0
        } else {
            group.parts.iter().position(|part| {
                matches!(&part.command.kind, CommandKind::Simple { command, .. }
                    if unquote_and_unescape(document.text(*command)).eq_ignore_ascii_case("call"))
                    && part.command.group.is_none()
            })?
        };
        let part = &group.parts[index];
        let prefix = &group.parts[..index];
        let suffix = &group.parts[index + 1..];
        if part.operator == ChainOperator::Pipe
            || (part.operator != ChainOperator::Always && prefix.is_empty())
        {
            return None;
        }
        if !prefix.is_empty() || !suffix.is_empty() {
            if prelude.is_some()
                || postlude.is_some()
                || part.command.group.is_some()
                || suffix.iter().any(|part| part.operator == ChainOperator::Pipe)
                || (part.operator != ChainOperator::Always
                    && suffix.iter().any(|part| {
                        part.command.group.is_some()
                            || !matches!(&part.command.kind, CommandKind::Simple { command, .. }
                                if !unquote_and_unescape(document.text(*command)).eq_ignore_ascii_case("call"))
                    }))
                || prefix.iter().any(|part| {
                    part.operator == ChainOperator::Pipe
                        || !matches!(&part.command.kind, CommandKind::Simple { command, .. }
                            if !unquote_and_unescape(document.text(*command)).eq_ignore_ascii_case("call"))
                        || part.command.group.is_some()
                })
            {
                return None;
            }
            if !prefix.is_empty() {
                prelude = Some(Program {
                    parts: prefix.to_vec(),
                });
            }
            if !suffix.is_empty() {
                postlude = Some(Program {
                    parts: suffix.to_vec(),
                });
            }
        }
        operator = part.operator;
        groups.push(candidate);
        candidate = &part.command;
    }
    match &candidate.kind {
        CommandKind::Simple { command, .. }
            if unquote_and_unescape(document.text(*command)).eq_ignore_ascii_case("call") =>
        {
            Some(BatchCallCandidate {
                call: candidate,
                operator,
                groups,
                prelude,
                postlude,
            })
        }
        _ => None,
    }
}

fn plain_batch_call(document: &ParsedDocument) -> Option<(&Command, &[tokenizer::Span])> {
    let [part] = document.program().parts.as_slice() else {
        return None;
    };
    if part.command.group.is_some() || !part.command.redirections.is_empty() {
        return None;
    }
    match &part.command.kind {
        CommandKind::Simple { command, arguments }
            if unquote_and_unescape(document.text(*command)).eq_ignore_ascii_case("call") =>
        {
            Some((&part.command, arguments))
        }
        _ => None,
    }
}

fn render_core(document: &ParsedDocument, command: &Command) -> String {
    command
        .core_ranges
        .iter()
        .map(|range| document.text(*range))
        .collect::<String>()
        .trim()
        .to_string()
}

fn compare_cmd_values(left: &str, right: &str, ignore_case: bool) -> std::cmp::Ordering {
    match (left.parse::<i64>(), right.parse::<i64>()) {
        (Ok(left), Ok(right)) => left.cmp(&right),
        _ if ignore_case => left.to_ascii_lowercase().cmp(&right.to_ascii_lowercase()),
        _ => left.cmp(right),
    }
}

fn wildcard_match(value: &str, pattern: &str) -> bool {
    emulator_core::pattern::wildcard_match(value, pattern, true)
}
