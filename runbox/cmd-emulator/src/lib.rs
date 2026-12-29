mod ast;
mod batch;
mod builtins;
mod control;
mod expansion;
mod parser;
mod runtime;
mod syntax;

pub mod tokenizer;

use ast::{Command, CommandKind, ForMode, IfCondition, Program};
use batch::{BatchAction, BatchContext};
use emulator_core::{Engine, EventKind, Host, HostError, TraceEvent};
use parser::ParsedDocument;
use runtime::Runtime;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use syntax::{unquote_and_unescape, ChainOperator, Stream};
use thiserror::Error;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CmdResult {
    pub stdout: Vec<String>,
    pub stderr: Vec<String>,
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
    loop_variables: BTreeMap<char, String>,
    pipe_input: Option<PipeInput>,
    stdin: Vec<u8>,
    stdin_position: usize,
    stdin_consumption_unknown: bool,
}

#[derive(Debug, Clone)]
struct PipeInput {
    bytes: Vec<u8>,
    position: usize,
}

impl From<Vec<String>> for PipeInput {
    fn from(lines: Vec<String>) -> Self {
        let bytes = if lines.is_empty() {
            Vec::new()
        } else {
            format!("{}\r\n", lines.join("\r\n")).into_bytes()
        };
        Self { bytes, position: 0 }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct CommandOutput {
    pub stdout: Vec<String>,
    pub stderr: Vec<String>,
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

enum BatchResume {
    Program(BatchContinuation),
    GroupTraces(Vec<(usize, usize, usize)>),
    Pipe(BatchContinuation, usize),
    RestorePipe(Option<PipeInput>),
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
        Ok(CmdResult {
            stdout: output.stdout,
            stderr: output.stderr,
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
        result.map(|output| CmdResult {
            stdout: output.stdout,
            stderr: output.stderr,
            exit_code: output.code,
            exited: output.exited,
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
                )],
                code: 1,
                ..CommandOutput::default()
            }));
        }
        self.run_batch_frames(host, floor).map(Some)
    }

    /// Executes batch lines until the call stack drops below `floor`.
    fn run_batch_frames(
        &mut self,
        host: &mut dyn Host,
        floor: usize,
    ) -> Result<CommandOutput, CmdError> {
        let mut result = CommandOutput {
            code: if floor == 0 {
                0
            } else {
                self.runtime.error_level
            },
            ..CommandOutput::default()
        };
        let mut pending = Vec::new();
        while let Some(context) = self.batch.as_ref() {
            if context.call_depth() < floor {
                break;
            }
            if context.pc >= context.lines.len() {
                if context.call_depth() == 0 {
                    break;
                }
                self.batch
                    .as_mut()
                    .expect("batch context exists")
                    .return_from_call();
                self.finish_plain_batch_calls(&mut pending, &mut result, host)?;
                if result.exited {
                    break;
                }
                continue;
            }
            let execution_depth = context.depth.saturating_add(context.call_depth());
            host.consume_step(
                Engine::Cmd,
                execution_depth,
                "executing batch program counter",
            )?;
            let line = context.lines[context.pc].clone();
            self.batch.as_mut().expect("batch context exists").pc += 1;
            let trimmed = line.source().trim();
            if trimmed.is_empty() || line.is_non_executable() {
                continue;
            }
            let chained = self.start_continuable_batch_call(
                &line,
                line.program(),
                execution_depth,
                &mut result,
                &mut pending,
                host,
            )?;
            let started = if matches!(chained, BatchCallStart::NotHandled) {
                self.start_plain_batch_call(
                    &line,
                    execution_depth,
                    (result.stdout.len(), result.stderr.len()),
                    &mut pending,
                    host,
                )?
            } else {
                chained
            };
            let line_output = match started {
                BatchCallStart::Started => continue,
                BatchCallStart::Completed(output) => {
                    self.runtime.error_level = output.code;
                    output
                }
                BatchCallStart::NotHandled => {
                    self.execute_program(&line, line.program(), host, execution_depth)?
                }
            };
            result.stdout.extend(line_output.stdout);
            result.stderr.extend(line_output.stderr);
            result.code = line_output.code;
            result.exited = line_output.exited;
            let action = self
                .batch
                .as_mut()
                .expect("batch context exists")
                .action
                .take();
            self.apply_batch_action(action, &mut result);
            self.finish_plain_batch_calls(&mut pending, &mut result, host)?;
            if result.exited {
                break;
            }
        }
        Ok(result)
    }

    fn start_continuable_batch_call(
        &mut self,
        document: &ParsedDocument,
        program: &Program,
        depth: usize,
        result: &mut CommandOutput,
        pending: &mut Vec<PendingBatchCall>,
        host: &mut dyn Host,
    ) -> Result<BatchCallStart, CmdError> {
        let piped = self.start_piped_batch_call(document, program, depth, result, pending, host)?;
        if !matches!(piped, BatchCallStart::NotHandled) {
            return Ok(piped);
        }
        let prefix =
            self.start_call_before_pipeline(document, program, depth, result, pending, host)?;
        if !matches!(prefix, BatchCallStart::NotHandled) {
            return Ok(prefix);
        }
        self.start_chained_batch_call(document, program, depth, result, pending, host)
    }

    fn start_call_before_pipeline(
        &mut self,
        document: &ParsedDocument,
        program: &Program,
        depth: usize,
        result: &mut CommandOutput,
        pending: &mut Vec<PendingBatchCall>,
        host: &mut dyn Host,
    ) -> Result<BatchCallStart, CmdError> {
        let parts = &program.parts;
        if parts.len() < 3
            || parts[0].operator != ChainOperator::Always
            || parts[1].operator == ChainOperator::Pipe
            || !parts
                .iter()
                .any(|part| part.operator == ChainOperator::Pipe)
        {
            return Ok(BatchCallStart::NotHandled);
        }
        let Some(candidate) = batch_call_candidate(document, &parts[0].command) else {
            return Ok(BatchCallStart::NotHandled);
        };
        if render_core(document, candidate.call).contains(['%', '!'])
            || !self.batch_call_has_label(document, candidate.call)
            || candidate.operator != ChainOperator::Always
            || candidate.prelude.as_ref().is_some_and(|prelude| {
                prelude.parts.iter().any(|part| {
                    !matches!(&part.command.kind, CommandKind::Simple { command, .. }
                        if unquote_and_unescape(document.text(*command)).eq_ignore_ascii_case("echo"))
                })
            })
        {
            return Ok(BatchCallStart::NotHandled);
        }
        let started = if candidate.groups.is_empty() {
            let call = ParsedDocument::parse(&render_core(document, candidate.call));
            self.start_plain_batch_call(
                &call,
                depth,
                (result.stdout.len(), result.stderr.len()),
                pending,
                host,
            )?
        } else {
            self.start_chained_batch_call(
                document,
                &Program {
                    parts: parts[..1].to_vec(),
                },
                depth,
                result,
                pending,
                host,
            )?
        };
        if matches!(started, BatchCallStart::Started) {
            pending
                .last_mut()
                .expect("pending call exists")
                .continuations
                .push_back(BatchResume::Program(BatchContinuation {
                    document: document.clone(),
                    program: Program {
                        parts: parts[1..].to_vec(),
                    },
                    depth,
                }));
        }
        Ok(started)
    }

    fn start_piped_batch_call(
        &mut self,
        document: &ParsedDocument,
        program: &Program,
        depth: usize,
        result: &mut CommandOutput,
        pending: &mut Vec<PendingBatchCall>,
        host: &mut dyn Host,
    ) -> Result<BatchCallStart, CmdError> {
        let mut parts = program.parts.as_slice();
        loop {
            let Some((pipeline_start, call_index, end)) = self.find_pipeline_call(document, parts)
            else {
                if parts.len() == program.parts.len() {
                    return Ok(BatchCallStart::NotHandled);
                }
                return self
                    .finish_skipped_pipelines(document, parts, depth, result, pending, host);
            };
            let command = &parts[call_index].command;
            let mut prefix =
                self.execute_program_parts(document, &parts[..pipeline_start], host, depth)?;
            if prefix.exited || self.has_batch_action() {
                return Ok(BatchCallStart::Completed(prefix));
            }
            if !Self::chain_operator_runs(parts[pipeline_start].operator, prefix.code) {
                Self::append_command_output(result, prefix);
                parts = &parts[end..];
                continue;
            }
            let mut prelude = if call_index == pipeline_start {
                CommandOutput::default()
            } else {
                self.execute_program_parts(
                    document,
                    &parts[pipeline_start..call_index],
                    host,
                    depth,
                )?
            };
            if prelude.exited || self.has_batch_action() {
                Self::append_command_output(&mut prefix, prelude);
                return Ok(BatchCallStart::Completed(prefix));
            }
            let previous_pipe = (call_index > pipeline_start).then(|| {
                self.pipe_input
                    .replace(std::mem::take(&mut prelude.stdout).into())
            });
            let call = ParsedDocument::parse(&render_core(document, command));
            let started = self.start_plain_batch_call(
                &call,
                depth,
                (
                    result.stdout.len() + prefix.stdout.len(),
                    result.stderr.len() + prefix.stderr.len() + prelude.stderr.len(),
                ),
                pending,
                host,
            );
            if !matches!(started, Ok(BatchCallStart::Started)) {
                if let Some(previous) = previous_pipe {
                    self.pipe_input = previous;
                }
                return started.map(|start| match start {
                    BatchCallStart::Completed(mut output) => {
                        prelude.stderr.append(&mut output.stderr);
                        output.stderr = prelude.stderr;
                        Self::append_command_output(&mut prefix, output);
                        BatchCallStart::Completed(prefix)
                    }
                    other => other,
                });
            }
            result.stdout.extend(prefix.stdout);
            result.stderr.extend(prefix.stderr);
            result.stderr.extend(prelude.stderr);
            if let Ok(BatchCallStart::Started) = started {
                let pending = pending.last_mut().expect("pending call exists");
                if call_index + 1 < end {
                    pending.continuations.push_back(BatchResume::Pipe(
                        BatchContinuation {
                            document: document.clone(),
                            program: Program {
                                parts: parts[call_index + 1..end].to_vec(),
                            },
                            depth,
                        },
                        result.stdout.len(),
                    ));
                }
                if let Some(previous) = previous_pipe {
                    pending
                        .continuations
                        .push_back(BatchResume::RestorePipe(previous));
                }
                pending
                    .continuations
                    .push_back(BatchResume::Program(BatchContinuation {
                        document: document.clone(),
                        program: Program {
                            parts: parts[end..].to_vec(),
                        },
                        depth,
                    }));
            }
            return Ok(BatchCallStart::Started);
        }
    }

    fn finish_skipped_pipelines(
        &mut self,
        document: &ParsedDocument,
        parts: &[ast::ChainPart],
        depth: usize,
        result: &mut CommandOutput,
        pending: &mut Vec<PendingBatchCall>,
        host: &mut dyn Host,
    ) -> Result<BatchCallStart, CmdError> {
        let remaining = Program {
            parts: parts.to_vec(),
        };
        let prefix =
            self.start_call_before_pipeline(document, &remaining, depth, result, pending, host)?;
        if !matches!(prefix, BatchCallStart::NotHandled) {
            return Ok(prefix);
        }
        let chained =
            self.start_chained_batch_call(document, &remaining, depth, result, pending, host)?;
        if matches!(chained, BatchCallStart::NotHandled) {
            self.execute_program(document, &remaining, host, depth)
                .map(BatchCallStart::Completed)
        } else {
            Ok(chained)
        }
    }

    fn find_pipeline_call(
        &self,
        document: &ParsedDocument,
        parts: &[ast::ChainPart],
    ) -> Option<(usize, usize, usize)> {
        let start = parts
            .windows(2)
            .position(|window| window[1].operator == ChainOperator::Pipe)?;
        if !Self::pipeline_stages_supported(document, &parts[..start], usize::MAX) {
            return None;
        }
        let end = parts[start + 1..]
            .iter()
            .position(|part| part.operator != ChainOperator::Pipe)
            .map_or(parts.len(), |index| index + start + 1);
        let relative = parts[start..end]
            .iter()
            .position(|part| batch_call_candidate(document, &part.command).is_some())?;
        let index = start + relative;
        let command = &parts[index].command;
        let candidate = batch_call_candidate(document, command)?;
        if !candidate.groups.is_empty()
            || render_core(document, command).contains(['%', '!'])
            || !self.batch_call_has_label(document, candidate.call)
            || !self.pipeline_call_stages_supported(document, &parts[start..end])
        {
            return None;
        }
        Some((start, index, end))
    }

    fn pipeline_stages_supported(
        document: &ParsedDocument,
        parts: &[ast::ChainPart],
        call_index: usize,
    ) -> bool {
        parts.iter().enumerate().all(|(index, part)| {
            index == call_index
                || (part.command.group.is_none()
                    && matches!(&part.command.kind, CommandKind::Simple { command, .. }
                        if !unquote_and_unescape(document.text(*command)).eq_ignore_ascii_case("call")))
        })
    }

    fn pipeline_call_stages_supported(
        &self,
        document: &ParsedDocument,
        parts: &[ast::ChainPart],
    ) -> bool {
        parts.iter().all(|part| {
            if part.command.group.is_some() {
                return false;
            }
            let CommandKind::Simple { command, .. } = &part.command.kind else {
                return false;
            };
            if !unquote_and_unescape(document.text(*command)).eq_ignore_ascii_case("call") {
                return true;
            }
            batch_call_candidate(document, &part.command).is_some_and(|candidate| {
                candidate.groups.is_empty()
                    && !render_core(document, candidate.call).contains(['%', '!'])
                    && self.batch_call_has_label(document, candidate.call)
            })
        })
    }

    fn execute_program_parts(
        &mut self,
        document: &ParsedDocument,
        parts: &[ast::ChainPart],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, CmdError> {
        self.execute_program(
            document,
            &Program {
                parts: parts.to_vec(),
            },
            host,
            depth,
        )
    }

    fn start_chained_batch_call(
        &mut self,
        document: &ParsedDocument,
        program: &Program,
        depth: usize,
        result: &mut CommandOutput,
        pending: &mut Vec<PendingBatchCall>,
        host: &mut dyn Host,
    ) -> Result<BatchCallStart, CmdError> {
        let parts = &program.parts;
        if parts.is_empty()
            || parts
                .iter()
                .any(|part| part.operator == ChainOperator::Pipe)
        {
            return Ok(BatchCallStart::NotHandled);
        }
        let is_call =
            |part: &ast::ChainPart| batch_call_candidate(document, &part.command).is_some();
        if self.has_unresolved_grouped_call(document, parts) {
            return Ok(BatchCallStart::NotHandled);
        }
        if !parts.iter().any(is_call) {
            return Ok(BatchCallStart::NotHandled);
        }
        let mut output = CommandOutput {
            code: self.runtime.error_level,
            ..CommandOutput::default()
        };
        let mut offset = 0;
        while offset < parts.len() {
            let next_call = parts[offset..].iter().position(is_call);
            let end = next_call.map_or(parts.len(), |index| offset + index);
            let prelude = self.execute_program(
                document,
                &Program {
                    parts: parts[offset..end].to_vec(),
                },
                host,
                depth,
            )?;
            Self::append_command_output(&mut output, prelude);
            if output.exited || self.has_batch_action() || next_call.is_none() {
                break;
            }
            let part = &parts[end];
            offset = end + 1;
            if !Self::chain_operator_runs(part.operator, output.code) {
                continue;
            }
            let candidate =
                batch_call_candidate(document, &part.command).expect("selected call exists");
            let group = GroupTrace {
                depth,
                count: candidate.groups.len(),
                stdout_start: output.stdout.len(),
                stderr_start: output.stderr.len(),
            };
            if !self.prepare_grouped_batch_call(document, &candidate, &group, &mut output, host)? {
                break;
            }
            if !Self::chain_operator_runs(candidate.operator, output.code) {
                self.finish_skipped_group_call(document, &candidate, &group, &mut output, host)?;
                if output.exited || self.has_batch_action() {
                    break;
                }
                continue;
            }
            let call_document = ParsedDocument::parse(&render_core(document, candidate.call));
            match self.start_plain_batch_call(
                &call_document,
                depth.saturating_add(group.count),
                (
                    result.stdout.len() + output.stdout.len(),
                    result.stderr.len() + output.stderr.len(),
                ),
                pending,
                host,
            )? {
                BatchCallStart::Started => {
                    let group_traces =
                        group.pending_traces((result.stdout.len(), result.stderr.len()));
                    result.stdout.extend(output.stdout);
                    result.stderr.extend(output.stderr);
                    result.code = output.code;
                    let pending = pending.last_mut().expect("pending call exists");
                    Self::set_batch_continuations(
                        pending,
                        candidate.postlude,
                        &group,
                        group_traces,
                        document,
                        &parts[offset..],
                    );
                    return Ok(BatchCallStart::Started);
                }
                BatchCallStart::Completed(call_output) => {
                    self.runtime.error_level = call_output.code;
                    Self::append_command_output(&mut output, call_output);
                    Self::emit_group_output(&output, &group, host)?;
                    if output.exited || self.has_batch_action() {
                        break;
                    }
                }
                BatchCallStart::NotHandled => unreachable!("selected call must be handled"),
            }
        }
        Ok(BatchCallStart::Completed(output))
    }

    fn chain_operator_runs(operator: ChainOperator, code: i32) -> bool {
        match operator {
            ChainOperator::Always | ChainOperator::Pipe => true,
            ChainOperator::OnSuccess => code == 0,
            ChainOperator::OnFailure => code != 0,
        }
    }

    fn append_command_output(output: &mut CommandOutput, next: CommandOutput) {
        output.stdout.extend(next.stdout);
        output.stderr.extend(next.stderr);
        output.code = next.code;
        output.exited = next.exited;
    }

    fn has_unresolved_grouped_call(
        &self,
        document: &ParsedDocument,
        parts: &[ast::ChainPart],
    ) -> bool {
        parts.iter().any(|part| {
            batch_call_candidate(document, &part.command).is_some_and(|candidate| {
                candidate.postlude.is_some() && !self.batch_call_has_label(document, candidate.call)
            })
        })
    }

    fn set_batch_continuations(
        pending: &mut PendingBatchCall,
        postlude: Option<Program>,
        group: &GroupTrace,
        group_traces: Vec<(usize, usize, usize)>,
        document: &ParsedDocument,
        remaining: &[ast::ChainPart],
    ) {
        if let Some(program) = postlude {
            pending
                .continuations
                .push_back(BatchResume::Program(BatchContinuation {
                    document: document.clone(),
                    program,
                    depth: group.depth.saturating_add(group.count),
                }));
        }
        pending
            .continuations
            .push_back(BatchResume::GroupTraces(group_traces));
        pending
            .continuations
            .push_back(BatchResume::Program(BatchContinuation {
                document: document.clone(),
                program: Program {
                    parts: remaining.to_vec(),
                },
                depth: group.depth,
            }));
    }

    fn batch_call_has_label(&self, document: &ParsedDocument, command: &Command) -> bool {
        let CommandKind::Simple { arguments, .. } = &command.kind else {
            return false;
        };
        arguments
            .first()
            .and_then(|argument| document.text(*argument).strip_prefix(':'))
            .is_some_and(|label| {
                self.batch
                    .as_ref()
                    .is_some_and(|batch| batch.labels.contains_key(&label.to_ascii_lowercase()))
            })
    }

    fn prepare_grouped_batch_call(
        &mut self,
        document: &ParsedDocument,
        candidate: &BatchCallCandidate<'_>,
        group: &GroupTrace,
        output: &mut CommandOutput,
        host: &mut dyn Host,
    ) -> Result<bool, CmdError> {
        for (index, command) in candidate.groups.iter().enumerate() {
            emit_group_command(document, command, host, group.depth.saturating_add(index))?;
        }
        if let Some(prelude) = &candidate.prelude {
            let prelude = self.execute_program(
                document,
                prelude,
                host,
                group.depth.saturating_add(group.count),
            )?;
            output.stdout.extend(prelude.stdout);
            output.stderr.extend(prelude.stderr);
            output.code = prelude.code;
            output.exited = prelude.exited;
            if output.exited || self.has_batch_action() {
                Self::emit_group_output(output, group, host)?;
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn finish_skipped_group_call(
        &mut self,
        document: &ParsedDocument,
        candidate: &BatchCallCandidate<'_>,
        group: &GroupTrace,
        output: &mut CommandOutput,
        host: &mut dyn Host,
    ) -> Result<(), CmdError> {
        if let Some(postlude) = &candidate.postlude {
            let postlude = self.execute_program(
                document,
                postlude,
                host,
                group.depth.saturating_add(group.count),
            )?;
            output.stdout.extend(postlude.stdout);
            output.stderr.extend(postlude.stderr);
            output.code = postlude.code;
            output.exited = postlude.exited;
        }
        Self::emit_group_output(output, group, host)
    }

    fn emit_group_output(
        output: &CommandOutput,
        group: &GroupTrace,
        host: &mut dyn Host,
    ) -> Result<(), CmdError> {
        if group.count == 0 {
            return Ok(());
        }
        let group_output = CommandOutput {
            stdout: output.stdout[group.stdout_start..].to_vec(),
            stderr: output.stderr[group.stderr_start..].to_vec(),
            code: output.code,
            exited: output.exited,
        };
        for index in (0..group.count).rev() {
            host.check_analysis_limit()?;
            Self::emit_command_output(&group_output, host, group.depth.saturating_add(index));
        }
        Ok(())
    }

    fn start_plain_batch_call(
        &mut self,
        document: &ParsedDocument,
        depth: usize,
        output_start: (usize, usize),
        pending: &mut Vec<PendingBatchCall>,
        host: &mut dyn Host,
    ) -> Result<BatchCallStart, CmdError> {
        let [part] = document.program().parts.as_slice() else {
            return Ok(BatchCallStart::NotHandled);
        };
        let command = &part.command;
        if command.group.is_some() || !command.redirections.is_empty() {
            return Ok(BatchCallStart::NotHandled);
        }
        let CommandKind::Simple { command: name, .. } = &command.kind else {
            return Ok(BatchCallStart::NotHandled);
        };
        if !unquote_and_unescape(document.text(*name)).eq_ignore_ascii_case("call") {
            return Ok(BatchCallStart::NotHandled);
        }
        let raw = render_core(document, command);
        let expanded = self.expand(&raw, host)?;
        let expanded_document = (raw != expanded).then(|| ParsedDocument::parse(&expanded));
        let mut target = expanded_document.as_ref().unwrap_or(document);
        let mut second_document = None;
        let mut trace_layers = usize::from(raw != expanded) + 1;
        if raw != expanded && expanded.contains(['%', '!']) {
            match self.prepare_second_batch_expansion(target, host, depth)? {
                SecondBatchExpansion::NotHandled => {
                    return self
                        .execute_expanded_ast_command(
                            document, command, &raw, &expanded, host, depth,
                        )
                        .map(BatchCallStart::Completed);
                }
                SecondBatchExpansion::Completed(output) => {
                    return Ok(BatchCallStart::Completed(output));
                }
                SecondBatchExpansion::Ready(parsed) => {
                    trace_layers += usize::from(parsed.is_some());
                    second_document = parsed;
                }
            }
        }
        if let Some(second) = &second_document {
            target = second;
        }
        let candidate = plain_batch_call(target);
        if (raw == expanded && expanded.contains(['%', '!'])) || candidate.is_none() {
            return self
                .execute_expanded_ast_command(document, command, &raw, &expanded, host, depth)
                .map(BatchCallStart::Completed);
        }
        let (candidate, arguments) = candidate.expect("candidate exists");
        let rest = arguments
            .iter()
            .map(|argument| target.text(*argument))
            .collect::<Vec<_>>()
            .join(" ");
        let words = rest
            .trim()
            .strip_prefix(':')
            .map(syntax::split_words)
            .unwrap_or_default();
        let batch = self.batch.as_ref().expect("batch context exists");
        if !words
            .first()
            .is_some_and(|label| batch.labels.contains_key(&label.to_ascii_lowercase()))
        {
            return self
                .execute_expanded_ast_command(document, command, &raw, &expanded, host, depth)
                .map(BatchCallStart::Completed);
        }
        let label = &words[0];
        let call_depth = batch.call_depth() + 1;
        let call_step_depth = batch.depth.saturating_add(call_depth);
        host.consume_step(Engine::Cmd, depth, "executing cmd command")?;
        host.emit(
            TraceEvent::new(
                depth,
                Engine::Cmd,
                EventKind::Command,
                "emulated cmd command",
            )
            .with_data("command", render_core(target, candidate)),
        );
        host.consume_step(Engine::Cmd, call_step_depth, "calling batch subroutine")?;
        self.batch
            .as_mut()
            .expect("batch context exists")
            .call(label, words[1..].to_vec());
        pending.push(PendingBatchCall {
            call_depth,
            execution_depth: depth,
            stdout_start: output_start.0,
            stderr_start: output_start.1,
            trace_layers,
            continuations: VecDeque::new(),
        });
        Ok(BatchCallStart::Started)
    }

    fn prepare_second_batch_expansion(
        &mut self,
        target: &ParsedDocument,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<SecondBatchExpansion, CmdError> {
        let [part] = target.program().parts.as_slice() else {
            return Ok(SecondBatchExpansion::NotHandled);
        };
        if part.command.group.is_some() || !part.command.redirections.is_empty() {
            return Ok(SecondBatchExpansion::NotHandled);
        }
        let raw = render_core(target, &part.command);
        let expanded = self.expand(&raw, host)?;
        let parsed = (expanded != raw).then(|| ParsedDocument::parse(&expanded));
        let final_target = parsed.as_ref().unwrap_or(target);
        let valid_label = match final_target.program().parts.as_slice() {
            [part] if part.command.group.is_none() && part.command.redirections.is_empty() => {
                if let CommandKind::Simple { command, arguments } = &part.command.kind {
                    let label = arguments
                        .first()
                        .and_then(|argument| final_target.text(*argument).strip_prefix(':'));
                    unquote_and_unescape(final_target.text(*command)).eq_ignore_ascii_case("call")
                        && label.is_some_and(|label| {
                            label.chars().all(|ch| {
                                ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.')
                            }) && self
                                .batch
                                .as_ref()
                                .expect("batch context exists")
                                .labels
                                .contains_key(&label.to_ascii_lowercase())
                        })
                } else {
                    false
                }
            }
            _ => false,
        };
        if valid_label && (expanded == raw || !expanded.contains(['%', '!'])) {
            return Ok(SecondBatchExpansion::Ready(parsed));
        }
        let output =
            self.execute_expanded_ast_command(target, &part.command, &raw, &expanded, host, depth)?;
        host.check_analysis_limit()?;
        Self::emit_command_output(&output, host, depth);
        Ok(SecondBatchExpansion::Completed(output))
    }

    fn finish_plain_batch_calls(
        &mut self,
        pending: &mut Vec<PendingBatchCall>,
        result: &mut CommandOutput,
        host: &mut dyn Host,
    ) -> Result<(), CmdError> {
        while pending.last().is_some_and(|call| {
            result.exited
                || call.call_depth
                    > self
                        .batch
                        .as_ref()
                        .expect("batch context exists")
                        .call_depth()
        }) {
            let call = pending.pop().expect("pending call exists");
            Self::emit_batch_traces(
                std::iter::repeat((call.execution_depth, call.stdout_start, call.stderr_start))
                    .take(call.trace_layers),
                result,
                host,
            )?;
            if self.resume_batch_continuations(call.continuations, pending, result, host)? {
                continue;
            }
        }
        Ok(())
    }

    fn emit_batch_traces(
        traces: impl IntoIterator<Item = (usize, usize, usize)>,
        result: &CommandOutput,
        host: &mut dyn Host,
    ) -> Result<(), CmdError> {
        for (depth, stdout_start, stderr_start) in traces {
            host.check_analysis_limit()?;
            for (stream, lines) in [
                ("stdout", &result.stdout[stdout_start..]),
                ("stderr", &result.stderr[stderr_start..]),
            ] {
                for line in lines {
                    host.emit(
                        TraceEvent::new(depth, Engine::Cmd, EventKind::Output, line.clone())
                            .with_data("stream", stream)
                            .with_data("exit_code", result.code.to_string()),
                    );
                }
            }
        }
        Ok(())
    }

    fn resume_batch_continuations(
        &mut self,
        mut continuations: VecDeque<BatchResume>,
        pending: &mut Vec<PendingBatchCall>,
        result: &mut CommandOutput,
        host: &mut dyn Host,
    ) -> Result<bool, CmdError> {
        let mut resumed = false;
        while let Some(frame) = continuations.pop_front() {
            match frame {
                BatchResume::GroupTraces(traces) => Self::emit_batch_traces(traces, result, host)?,
                BatchResume::RestorePipe(previous) => self.pipe_input = previous,
                BatchResume::Program(_) | BatchResume::Pipe(_, _)
                    if result.exited || self.has_batch_action() => {}
                BatchResume::Pipe(continuation, stdout_start) => {
                    resumed = true;
                    let input = result.stdout.split_off(stdout_start);
                    let previous = self.pipe_input.replace(input.into());
                    let mut program = continuation.program.clone();
                    if let Some(first) = program.parts.first_mut() {
                        first.operator = ChainOperator::Always;
                    }
                    let started = self.start_continuable_batch_call(
                        &continuation.document,
                        &program,
                        continuation.depth,
                        result,
                        pending,
                        host,
                    );
                    if matches!(started, Ok(BatchCallStart::Started)) {
                        let call = pending.last_mut().expect("pending call exists");
                        call.continuations
                            .push_back(BatchResume::RestorePipe(previous));
                        call.continuations.append(&mut continuations);
                        return Ok(true);
                    }
                    let output = match started {
                        Ok(BatchCallStart::Completed(output)) => Ok(output),
                        Ok(BatchCallStart::NotHandled) => self.execute_program(
                            &continuation.document,
                            &continuation.program,
                            host,
                            continuation.depth,
                        ),
                        Ok(BatchCallStart::Started) => unreachable!("started call returned"),
                        Err(error) => Err(error),
                    };
                    self.pipe_input = previous;
                    Self::append_command_output(result, output?);
                }
                BatchResume::Program(continuation) => {
                    resumed = true;
                    match self.start_continuable_batch_call(
                        &continuation.document,
                        &continuation.program,
                        continuation.depth,
                        result,
                        pending,
                        host,
                    )? {
                        BatchCallStart::Started => {
                            pending
                                .last_mut()
                                .expect("pending call exists")
                                .continuations
                                .append(&mut continuations);
                            return Ok(true);
                        }
                        BatchCallStart::Completed(output) => {
                            self.runtime.error_level = output.code;
                            result.stdout.extend(output.stdout);
                            result.stderr.extend(output.stderr);
                            result.code = output.code;
                            result.exited = output.exited;
                        }
                        BatchCallStart::NotHandled => {
                            self.resume_batch_continuation(&continuation, result, host)?;
                        }
                    }
                }
            }
        }
        if resumed {
            let action = self
                .batch
                .as_mut()
                .expect("batch context exists")
                .action
                .take();
            self.apply_batch_action(action, result);
        }
        Ok(false)
    }

    fn resume_batch_continuation(
        &mut self,
        continuation: &BatchContinuation,
        result: &mut CommandOutput,
        host: &mut dyn Host,
    ) -> Result<(), CmdError> {
        let output = self.execute_program(
            &continuation.document,
            &continuation.program,
            host,
            continuation.depth,
        )?;
        result.stdout.extend(output.stdout);
        result.stderr.extend(output.stderr);
        result.code = output.code;
        result.exited = output.exited;
        Ok(())
    }

    fn apply_batch_action(&mut self, action: Option<BatchAction>, result: &mut CommandOutput) {
        match action {
            Some(BatchAction::Goto(label)) => {
                if !self
                    .batch
                    .as_mut()
                    .expect("batch context exists")
                    .jump(&label)
                {
                    result.stderr.push(format!(
                        "The system cannot find the batch label specified - {label}"
                    ));
                    result.code = 1;
                    self.runtime.error_level = 1;
                }
            }
            Some(BatchAction::Return(code)) => {
                self.runtime.error_level = code;
                result.code = code;
                self.batch
                    .as_mut()
                    .expect("batch context exists")
                    .return_from_call();
            }
            None => {}
        }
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
                self.pipe_input = Some(std::mem::take(&mut output.stdout).into());
                index += 1;
                output = self.execute_ast_command(document, &parts[index].command, host, depth)?;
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
                    input = InputRedirect::File(PipeInput { bytes, position: 0 });
                }
                Ok(None)
                | Err(HostError::AccessDenied | HostError::NotDirectory | HostError::IsDirectory) =>
                {
                    return Ok(InputRedirect::Failed(CommandOutput {
                        stderr: vec![format!("Cannot open input file: {target}")],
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
                        || host.read_file(&resolved, Engine::Cmd, depth).is_some()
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
        let selected = if condition {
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
        let mut files = BTreeMap::<String, (bool, Vec<String>)>::new();
        route_output(stdout, stdout_sink, output, &mut files);
        route_output(stderr, stderr_sink, output, &mut files);
        for (path, (append, lines)) in files {
            let mut bytes = lines.join("\r\n").into_bytes();
            if !bytes.is_empty() {
                bytes.extend_from_slice(b"\r\n");
            }
            host.write_file(&path, &bytes, append, Engine::Cmd, depth)?;
        }
        Ok(())
    }
}

fn route_output(
    lines: Vec<String>,
    sink: OutputSink,
    output: &mut CommandOutput,
    files: &mut BTreeMap<String, (bool, Vec<String>)>,
) {
    match sink {
        OutputSink::Stdout => output.stdout.extend(lines),
        OutputSink::Stderr => output.stderr.extend(lines),
        OutputSink::File { path, append } => {
            let entry = files.entry(path).or_insert_with(|| (append, Vec::new()));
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
