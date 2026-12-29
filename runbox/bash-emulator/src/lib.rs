mod ast;
mod builtins;
mod expansion;
mod parser;
mod runtime;
mod stream;

pub mod tokenizer;

use ast::{
    Command, ListItem, ListOperator, Pipeline, Program, RedirectKind, Redirection, SimpleCommand,
};
use emulator_core::{
    CausalEdge, CausalEntity, CausalRelation, Engine, EventKind, Host, HostError, ProcessId,
    ProcessIntent, ProcessState, TraceEvent, VirtualReadLease, VirtualWriteLease,
};
use parser::ParsedDocument;
use runtime::{BashFunction, FlowControl, Runtime};
use serde::{Deserialize, Serialize};
use stream::{bytes_to_lines, lines_to_bytes, InputStream};
use thiserror::Error;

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

/// A Bash submission that can yield between top-level pipelines.
#[derive(Debug)]
pub struct BashExecution {
    emulator: BashEmulator,
    document: ParsedDocument,
    next_item: usize,
    aggregate: CommandOutput,
    stdin_before: usize,
    depth: usize,
    result: Option<BashResult>,
    failed: bool,
    cooperative_background: bool,
    background: Vec<BashBackground>,
    waiting: Option<WaitRequest>,
    wait_variable: Option<String>,
    wait_input: Option<RedirectInput>,
    wait_redirections: Option<OutputRedirections>,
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
    pub execution: BashExecution,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct CommandOutput {
    pub stdout: Vec<String>,
    pub raw_stdout: Option<Vec<u8>>,
    pub stderr: Vec<String>,
    pub raw_stderr: Option<Vec<u8>>,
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
    File(VirtualReadLease),
    FallbackFile(String),
}

impl RedirectInput {
    fn close(&self, host: &mut dyn Host) {
        if let Self::File(lease) = self {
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

impl CommandOutput {
    pub(crate) fn stdout_bytes(&self) -> Vec<u8> {
        self.raw_stdout
            .clone()
            .unwrap_or_else(|| lines_to_bytes(&self.stdout))
    }

    /// Append another command's stdout, keeping exact bytes when either side
    /// has them.
    pub(crate) fn append_stdout(&mut self, other: &mut CommandOutput) {
        if self.raw_stdout.is_none() && other.raw_stdout.is_none() {
            self.stdout.append(&mut other.stdout);
            return;
        }
        let mut bytes = self.stdout_bytes();
        bytes.extend(other.stdout_bytes());
        other.stdout.clear();
        other.raw_stdout = None;
        self.stdout = bytes_to_lines(&bytes);
        self.raw_stdout = Some(bytes);
    }

    pub(crate) fn append_stderr(&mut self, other: &mut CommandOutput) {
        if self.raw_stderr.is_none() && other.raw_stderr.is_none() {
            self.stderr.append(&mut other.stderr);
            return;
        }
        let mut bytes = self
            .raw_stderr
            .take()
            .unwrap_or_else(|| lines_to_bytes(&self.stderr));
        bytes.extend(
            other
                .raw_stderr
                .take()
                .unwrap_or_else(|| lines_to_bytes(&other.stderr)),
        );
        other.stderr.clear();
        self.stderr = bytes_to_lines(&bytes);
        self.raw_stderr = Some(bytes);
    }
}

impl BashExecution {
    /// Enable background extraction and cooperative top-level `wait`.
    ///
    /// The caller must register extracted jobs, assign their process IDs, and
    /// provide their states through [`Host::process_state`].
    pub fn enable_cooperative_background(&mut self) {
        self.cooperative_background = true;
    }

    /// Take background pipelines created by the most recent steps.
    pub fn take_background(&mut self) -> Vec<BashBackground> {
        std::mem::take(&mut self.background)
    }

    /// Record the process identifier assigned to the most recent background job.
    pub fn set_last_background_pid(&mut self, pid: u64) {
        self.emulator.runtime.last_background_pid = Some(pid);
        self.emulator.runtime.background_jobs.push(pid);
    }

    /// Run at most one top-level pipeline, returning a result when complete.
    ///
    /// Compound commands and individual pipeline stages still run to completion.
    ///
    /// # Errors
    ///
    /// Returns an error when a command or configured host limit fails.
    pub fn step(&mut self, host: &mut dyn Host) -> Result<Option<BashResult>, BashError> {
        if self.failed {
            return Err(BashError::ExecutionStopped);
        }
        if let Some(result) = &self.result {
            return Ok(Some(result.clone()));
        }
        if self.waiting.is_some() {
            if let Err(error) = host.check_analysis_limit() {
                self.close_wait_redirections(host);
                self.failed = true;
                return Err(error.into());
            }
            if !self.poll_wait_checked(host)? {
                return Ok(None);
            }
            if self.next_item < self.document.program().items.len() {
                return Ok(None);
            }
        }
        while let Some(item) = self.document.program().items.get(self.next_item) {
            if !matches!(self.emulator.runtime.flow, FlowControl::None) {
                break;
            }
            if let Some(end) = self.background_list_end() {
                if let Err(error) =
                    host.consume_step(Engine::Bash, self.depth, "scheduling background pipeline")
                {
                    self.failed = true;
                    return Err(error.into());
                }
                let items = self.document.program().items[self.next_item..=end].to_vec();
                self.next_item = end + 1;
                self.spawn_background(items);
                self.aggregate.code = 0;
                self.emulator.runtime.last_status = 0;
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
            let mut output = match self.emulator.execute_pipeline(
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
            self.aggregate.append_stdout(&mut output);
            self.aggregate.append_stderr(&mut output);
            self.aggregate.causes.append(&mut output.causes);
            self.aggregate.causes.sort();
            self.aggregate.causes.dedup();
            self.aggregate.code = output.code;
            self.emulator.runtime.last_status = output.code;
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

    fn cooperative_wait_command(&self, pipeline: &Pipeline) -> Option<SimpleCommand> {
        if !self.cooperative_background
            || pipeline.negated
            || pipeline.commands.len() != 1
            || self.emulator.runtime.functions.contains_key("wait")
        {
            return None;
        }
        let Command::Simple(command) = &pipeline.commands[0] else {
            return None;
        };
        let Some([span]) = command.words.first().map(|word| word.fragments.as_slice()) else {
            return None;
        };
        (self.document.source().get(span.start..span.end) == Some("wait")).then(|| command.clone())
    }

    fn start_wait(
        &mut self,
        command: &SimpleCommand,
        host: &mut dyn Host,
    ) -> Result<(), BashError> {
        host.consume_step(Engine::Bash, self.depth, "executing Bash command")?;
        let mut arguments = Vec::new();
        for word in &command.words[1..] {
            arguments.extend(self.emulator.expand_word_values(
                &self.document,
                word,
                host,
                self.depth,
            )?);
        }
        match self.emulator.open_redirections(
            &self.document,
            &command.redirections,
            host,
            self.depth,
            false,
        )? {
            Ok((input, redirections)) => {
                self.wait_input = input;
                self.wait_redirections = Some(redirections);
            }
            Err(output) => {
                self.waiting = Some(WaitRequest::Immediate(output));
                return Ok(());
            }
        }
        host.emit(
            TraceEvent::new(
                self.depth,
                Engine::Bash,
                EventKind::Command,
                "emulating Bash command wait",
            )
            .with_data("arguments", arguments.join(" ")),
        );
        let options = match Self::parse_wait_options(&arguments) {
            Ok(options) => options,
            Err(WaitOptionError::Unsupported) => {
                host.unsupported(Engine::Bash, self.depth, "wait options are not modeled");
                self.waiting = Some(WaitRequest::Invalid(
                    2,
                    "bash: wait: unsupported arguments".into(),
                ));
                return Ok(());
            }
            Err(WaitOptionError::Invalid(code, message)) => {
                self.waiting = Some(WaitRequest::Invalid(code, message));
                return Ok(());
            }
        };
        let option_count = options.count;
        let wait_next = options.next;
        if let Some(name) = &options.variable {
            self.emulator.runtime.variables.remove(name);
            self.emulator.runtime.arrays.remove(name);
            if self.emulator.runtime.exported.remove(name) {
                host.remove_environment(name);
            }
        }
        self.wait_variable = options.variable;
        let options_ended = arguments
            .get(option_count)
            .is_some_and(|argument| argument == "--");
        let operands = if options_ended {
            &arguments[option_count + 1..]
        } else {
            &arguments[option_count..]
        };
        self.waiting = Some(match operands {
            [] if wait_next => WaitRequest::Next(
                self.emulator
                    .runtime
                    .background_jobs
                    .iter()
                    .filter(|id| !self.emulator.runtime.waited_background_jobs.contains(id))
                    .copied()
                    .map(WaitTarget::Process)
                    .collect(),
            ),
            [] => WaitRequest::All(self.emulator.runtime.background_jobs.clone()),
            arguments
                if !options_ended && arguments.iter().any(|argument| argument.starts_with('-')) =>
            {
                host.unsupported(Engine::Bash, self.depth, "wait options are not modeled");
                WaitRequest::Invalid(2, "bash: wait: unsupported arguments".into())
            }
            arguments => {
                let targets = self.wait_targets(arguments, wait_next);
                if wait_next {
                    WaitRequest::Next(targets)
                } else {
                    WaitRequest::Processes(targets)
                }
            }
        });
        Ok(())
    }

    fn wait_targets(&self, arguments: &[String], wait_next: bool) -> Vec<WaitTarget> {
        arguments
            .iter()
            .map(|argument| match argument.parse::<u64>() {
                Ok(pid)
                    if self.emulator.runtime.background_jobs.contains(&pid)
                        && (!wait_next
                            || !self.emulator.runtime.waited_background_jobs.contains(&pid)) =>
                {
                    WaitTarget::Process(pid)
                }
                Ok(_) => WaitTarget::Invalid(
                    127,
                    format!("bash: wait: {argument}: not a child of this shell"),
                ),
                Err(_) => WaitTarget::Invalid(
                    1,
                    format!("bash: wait: {argument}: numeric argument required"),
                ),
            })
            .collect()
    }

    fn parse_wait_options(arguments: &[String]) -> Result<WaitOptions, WaitOptionError> {
        let mut options = WaitOptions {
            count: 0,
            next: false,
            variable: None,
        };
        while let Some(argument) = arguments.get(options.count) {
            let Some(flags) = argument.strip_prefix('-') else {
                break;
            };
            if flags.is_empty() || flags == "-" {
                break;
            }
            options.count += 1;
            for (index, flag) in flags.char_indices() {
                match flag {
                    'f' => {}
                    'n' => options.next = true,
                    'p' => {
                        let inline = &flags[index + 1..];
                        let name = if inline.is_empty() {
                            let Some(name) = arguments.get(options.count) else {
                                return Err(WaitOptionError::Invalid(
                                    2,
                                    "bash: wait: -p: option requires an argument".into(),
                                ));
                            };
                            options.count += 1;
                            name.as_str()
                        } else {
                            inline
                        };
                        let mut characters = name.chars();
                        if !characters
                            .next()
                            .is_some_and(|ch| ch == '_' || ch.is_ascii_alphabetic())
                            || !characters.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
                        {
                            return Err(WaitOptionError::Invalid(
                                1,
                                format!("bash: wait: {name}: not a valid identifier"),
                            ));
                        }
                        options.variable = Some(name.into());
                        break;
                    }
                    _ => return Err(WaitOptionError::Unsupported),
                }
            }
        }
        Ok(options)
    }

    fn poll_wait(&mut self, host: &mut dyn Host) -> Result<bool, BashError> {
        let Some(waiting) = &self.waiting else {
            return Ok(true);
        };
        let mut completed = Vec::new();
        let mut selected = None;
        let (code, messages) = match waiting {
            WaitRequest::All(ids) if ids.iter().any(|id| Self::process_is_pending(host, *id)) => {
                return Ok(false);
            }
            WaitRequest::All(ids)
                if ids.iter().any(|id| {
                    matches!(
                        host.process_state(ProcessId(*id)),
                        None | Some(ProcessState::HandedOff)
                    )
                }) =>
            {
                (127, vec!["bash: wait: process status unavailable".into()])
            }
            WaitRequest::All(ids) => {
                completed.extend(ids.iter().copied());
                (0, Vec::new())
            }
            WaitRequest::Processes(targets) => {
                if targets
                    .iter()
                    .any(|target| matches!(target, WaitTarget::Process(id) if Self::process_is_pending(host, *id)))
                {
                    return Ok(false);
                }
                let mut code = 0;
                let mut messages = Vec::new();
                for target in targets {
                    match target {
                        WaitTarget::Process(id) => {
                            completed.push(*id);
                            code = match host.process_state(ProcessId(*id)) {
                                Some(ProcessState::Exited(code)) => {
                                    selected = Some(*id);
                                    code
                                }
                                Some(ProcessState::Interrupted) => {
                                    selected = Some(*id);
                                    1
                                }
                                _ => {
                                    selected = None;
                                    messages.push(format!(
                                        "bash: wait: {id}: process status unavailable"
                                    ));
                                    127
                                }
                            };
                        }
                        WaitTarget::Invalid(status, message) => {
                            selected = None;
                            code = *status;
                            messages.push(message.clone());
                        }
                    }
                }
                (code, messages)
            }
            WaitRequest::Next(targets) => {
                let Some((code, messages, id)) = Self::poll_wait_next(targets, host) else {
                    return Ok(false);
                };
                if let Some(id) = id {
                    completed.push(id);
                    selected = Some(id);
                }
                (code, messages)
            }
            WaitRequest::Invalid(code, message) => (*code, vec![message.clone()]),
            WaitRequest::Immediate(output) => (output.code, output.stderr.clone()),
        };
        self.emulator
            .runtime
            .waited_background_jobs
            .extend(completed);
        if let (Some(name), Some(id)) = (self.wait_variable.take(), selected) {
            self.emulator
                .assign_variable(&name, &id.to_string(), host, self.depth);
        }
        let output = if let WaitRequest::Immediate(output) = waiting {
            output.clone()
        } else {
            CommandOutput {
                stderr: messages,
                code,
                ..CommandOutput::default()
            }
        };
        self.finish_wait_output(output, host)?;
        self.waiting = None;
        self.aggregate.code = code;
        self.emulator.runtime.last_status = code;
        Ok(true)
    }

    fn poll_wait_checked(&mut self, host: &mut dyn Host) -> Result<bool, BashError> {
        self.poll_wait(host).inspect_err(|_| self.failed = true)
    }

    fn process_is_pending(host: &dyn Host, id: u64) -> bool {
        matches!(
            host.process_state(ProcessId(id)),
            Some(ProcessState::Queued | ProcessState::Running | ProcessState::Suspended)
        )
    }

    fn finish_wait_output(
        &mut self,
        mut output: CommandOutput,
        host: &mut dyn Host,
    ) -> Result<(), BashError> {
        if let Some(input) = self.wait_input.take() {
            input.close(host);
        }
        if let Some(redirections) = self.wait_redirections.take() {
            BashEmulator::apply_output_redirections(redirections, &mut output, host, self.depth)?;
        }
        self.aggregate.append_stdout(&mut output);
        self.aggregate.append_stderr(&mut output);
        Ok(())
    }

    fn poll_wait_next(
        targets: &[WaitTarget],
        host: &dyn Host,
    ) -> Option<(i32, Vec<String>, Option<u64>)> {
        let mut messages = Vec::new();
        let mut pending_child = false;
        let mut result = None;
        for target in targets {
            match target {
                WaitTarget::Process(id) => match host.process_state(ProcessId(*id)) {
                    Some(ProcessState::Exited(code)) => {
                        let order = host
                            .process_completion_order(ProcessId(*id))
                            .unwrap_or(usize::MAX);
                        if result
                            .as_ref()
                            .is_none_or(|(_, _, previous)| order < *previous)
                        {
                            result = Some((*id, code, order));
                        }
                    }
                    Some(ProcessState::Interrupted) => {
                        let order = host
                            .process_completion_order(ProcessId(*id))
                            .unwrap_or(usize::MAX);
                        if result
                            .as_ref()
                            .is_none_or(|(_, _, previous)| order < *previous)
                        {
                            result = Some((*id, 1, order));
                        }
                    }
                    Some(
                        ProcessState::Queued | ProcessState::Running | ProcessState::Suspended,
                    ) => {
                        pending_child = true;
                    }
                    _ => {}
                },
                WaitTarget::Invalid(_, message) => messages.push(message.clone()),
            }
        }
        if let Some((id, code, _)) = result {
            Some((code, messages, Some(id)))
        } else if pending_child {
            None
        } else {
            Some((127, messages, None))
        }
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

    /// Abandon execution and close any redirections held across a suspension.
    pub fn cancel(mut self, host: &mut dyn Host) {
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

    fn spawn_background(&mut self, mut items: Vec<ListItem>) {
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
            execution: BashExecution {
                emulator,
                document,
                next_item: 0,
                aggregate: CommandOutput::default(),
                stdin_before: 0,
                depth: self.depth.saturating_add(1),
                result: None,
                failed: false,
                cooperative_background: true,
                background: Vec::new(),
                waiting: None,
                wait_variable: None,
                wait_input: None,
                wait_redirections: None,
            },
        });
    }

    /// Recover the emulator state, abandoning any remaining commands.
    #[must_use]
    pub fn into_emulator(self) -> BashEmulator {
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
            document,
            next_item: 0,
            aggregate,
            stdin_before,
            depth,
            result: None,
            failed: false,
            cooperative_background: false,
            background: Vec::new(),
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
        let output = nested.execute_source(source, host, depth)?;
        Ok(output.stdout.join("\n").trim_end_matches('\n').into())
    }

    fn execute_program(
        &mut self,
        document: &ParsedDocument,
        program: &Program,
        host: &mut dyn Host,
        depth: usize,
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

    fn execute_pipeline(
        &mut self,
        document: &ParsedDocument,
        pipeline: &Pipeline,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, BashError> {
        let previous_causes = std::mem::take(&mut self.pipe_causes);
        self.pipe_causes.clone_from(&previous_causes);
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
                let output = stage.execute_command(document, command, host, depth)?;
                if index == 0 {
                    self.stdin = stage.stdin;
                }
                output
            } else {
                self.execute_command(document, command, host, depth)?
            };
            aggregate_stderr.append_stderr(&mut output);
            if index + 1 < pipeline.commands.len() {
                piped = Some(InputStream::new(output.stdout_bytes()));
                output.stdout.clear();
                output.raw_stdout = None;
                self.pipe_causes = std::mem::take(&mut output.causes);
            }
        }
        self.pipe_causes = previous_causes;
        output.stderr = aggregate_stderr.stderr;
        output.raw_stderr = aggregate_stderr.raw_stderr;
        if pipeline.negated {
            output.code = i32::from(output.code == 0);
        }
        Ok(output)
    }

    #[allow(clippy::too_many_lines)]
    fn execute_command(
        &mut self,
        document: &ParsedDocument,
        command: &Command,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, BashError> {
        host.consume_step(Engine::Bash, depth, "executing Bash command")?;
        let output = match command {
            Command::Simple(command) => self.execute_simple(document, command, host, depth)?,
            Command::If {
                branches,
                else_body,
            } => {
                let mut selected = None;
                let mut aggregate = CommandOutput::default();
                for (condition, body) in branches {
                    let mut condition_output =
                        self.execute_program(document, condition, host, depth + 1)?;
                    aggregate.append_stdout(&mut condition_output);
                    aggregate.append_stderr(&mut condition_output);
                    if condition_output.code == 0 {
                        selected = Some(body);
                        break;
                    }
                }
                if let Some(body) = selected.or(else_body.as_ref()) {
                    let mut body_output = self.execute_program(document, body, host, depth + 1)?;
                    aggregate.append_stdout(&mut body_output);
                    aggregate.append_stderr(&mut body_output);
                    aggregate.code = body_output.code;
                }
                aggregate
            }
            Command::Case { word, arms } => {
                let value = self.expand_word(document, word, host, depth)?;
                let mut selected = None;
                for arm in arms {
                    let mut matched = false;
                    for pattern in &arm.patterns {
                        let pattern = self.expand_word(document, pattern, host, depth)?;
                        if shell_pattern_matches(&value, &pattern) {
                            matched = true;
                            break;
                        }
                    }
                    if matched {
                        selected = Some(&arm.body);
                        break;
                    }
                }
                if let Some(body) = selected {
                    self.execute_program(document, body, host, depth + 1)?
                } else {
                    CommandOutput::default()
                }
            }
            Command::For { name, words, body } => {
                let values = if words.is_empty() {
                    self.runtime.positional.clone()
                } else {
                    let mut values = Vec::new();
                    for word in words {
                        values.extend(self.expand_word_values(document, word, host, depth)?);
                    }
                    values
                };
                let mut aggregate = CommandOutput::default();
                for (index, value) in values.into_iter().enumerate() {
                    if index >= host.limits().max_loop_iterations {
                        return Err(BashError::LoopLimit {
                            limit: host.limits().max_loop_iterations,
                        });
                    }
                    self.runtime.variables.insert(name.clone(), value);
                    let mut iteration = self.execute_program(document, body, host, depth + 1)?;
                    aggregate.append_stdout(&mut iteration);
                    aggregate.append_stderr(&mut iteration);
                    aggregate.code = iteration.code;
                    match self.runtime.flow {
                        FlowControl::Break => {
                            self.runtime.flow = FlowControl::None;
                            break;
                        }
                        FlowControl::Continue => self.runtime.flow = FlowControl::None,
                        FlowControl::Return(_) | FlowControl::Exit(_) => break,
                        FlowControl::None => {}
                    }
                }
                aggregate
            }
            Command::ForArithmetic {
                initializer,
                condition,
                update,
                body,
            } => {
                self.execute_arithmetic_statement(initializer, host, depth);
                let mut aggregate = CommandOutput::default();
                for index in 0..host.limits().max_loop_iterations {
                    if !condition.is_empty()
                        && self.evaluate_arithmetic_expression(condition, host) == 0
                    {
                        break;
                    }
                    let mut iteration = self.execute_program(document, body, host, depth + 1)?;
                    aggregate.append_stdout(&mut iteration);
                    aggregate.append_stderr(&mut iteration);
                    aggregate.code = iteration.code;
                    match self.runtime.flow {
                        FlowControl::Break => {
                            self.runtime.flow = FlowControl::None;
                            break;
                        }
                        FlowControl::Continue => self.runtime.flow = FlowControl::None,
                        FlowControl::Return(_) | FlowControl::Exit(_) => break,
                        FlowControl::None => {}
                    }
                    self.execute_arithmetic_statement(update, host, depth);
                    if index + 1 == host.limits().max_loop_iterations {
                        return Err(BashError::LoopLimit {
                            limit: host.limits().max_loop_iterations,
                        });
                    }
                }
                aggregate
            }
            Command::While {
                condition,
                body,
                until,
            } => {
                let mut aggregate = CommandOutput::default();
                for index in 0..host.limits().max_loop_iterations {
                    let mut condition_output =
                        self.execute_program(document, condition, host, depth + 1)?;
                    aggregate.append_stdout(&mut condition_output);
                    aggregate.append_stderr(&mut condition_output);
                    let selected = if *until {
                        condition_output.code != 0
                    } else {
                        condition_output.code == 0
                    };
                    if !selected {
                        break;
                    }
                    let mut iteration = self.execute_program(document, body, host, depth + 1)?;
                    aggregate.append_stdout(&mut iteration);
                    aggregate.append_stderr(&mut iteration);
                    aggregate.code = iteration.code;
                    match self.runtime.flow {
                        FlowControl::Break => {
                            self.runtime.flow = FlowControl::None;
                            break;
                        }
                        FlowControl::Continue => self.runtime.flow = FlowControl::None,
                        FlowControl::Return(_) | FlowControl::Exit(_) => break,
                        FlowControl::None => {}
                    }
                    if index + 1 == host.limits().max_loop_iterations {
                        return Err(BashError::LoopLimit {
                            limit: host.limits().max_loop_iterations,
                        });
                    }
                }
                aggregate
            }
            Command::Function { name, body } => {
                self.runtime.functions.insert(
                    name.clone(),
                    BashFunction {
                        document: document.clone(),
                        body: *body.clone(),
                    },
                );
                CommandOutput::default()
            }
            Command::Arithmetic { expression } => CommandOutput {
                code: i32::from(self.execute_arithmetic_statement(expression, host, depth) == 0),
                ..CommandOutput::default()
            },
            Command::Conditional { expression } => {
                let matched = self.evaluate_conditional(expression, host, depth)?;
                CommandOutput {
                    code: i32::from(!matched),
                    ..CommandOutput::default()
                }
            }
            Command::Group { body, subshell } => {
                if *subshell {
                    let mut nested = self.clone();
                    let result = nested.execute_program(document, body, host, depth + 1);
                    self.stdin = nested.stdin;
                    result?
                } else {
                    self.execute_program(document, body, host, depth + 1)?
                }
            }
            Command::Redirected {
                command,
                redirections,
            } => {
                let (redirected, output_redirections) =
                    match self.prepare_redirections(document, redirections, host, depth)? {
                        Ok(redirections) => redirections,
                        Err(output) => return Ok(output),
                    };
                let previous_input = redirected.map(|input| self.stdin.replace(input));
                let result = self.execute_command(document, command, host, depth + 1);
                if let Some(previous_input) = previous_input {
                    self.stdin = previous_input;
                }
                let mut output = match result {
                    Ok(output) => output,
                    Err(error) => {
                        output_redirections.close(host);
                        return Err(error);
                    }
                };
                Self::apply_output_redirections(output_redirections, &mut output, host, depth)?;
                output
            }
        };
        Ok(output)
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
                    ),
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

    #[allow(clippy::too_many_lines)]
    fn execute_simple(
        &mut self,
        document: &ParsedDocument,
        command: &SimpleCommand,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, BashError> {
        let assignment_count = command
            .words
            .iter()
            .take_while(|word| is_assignment_word(document, word))
            .count();
        let declaration = command
            .words
            .get(assignment_count)
            .is_some_and(|word| is_declaration_word(document, word));
        let mut words = Vec::new();
        for word in &command.words[assignment_count..] {
            if declaration && is_assignment_word(document, word) {
                words.push(self.expand_word(document, word, host, depth)?);
            } else {
                words.extend(self.expand_word_values(document, word, host, depth)?);
            }
        }
        for word in &command.words[..assignment_count] {
            let word = self.expand_word(document, word, host, depth)?;
            if let Some((name, value)) = parse_assignment(&word) {
                self.assign_variable(name, value, host, depth);
            }
        }
        let arguments = words.as_slice();
        let input_causes = std::mem::take(&mut self.pipe_causes);
        let (redirected, output_redirections) =
            match self.prepare_redirections(document, &command.redirections, host, depth)? {
                Ok(redirections) => redirections,
                Err(output) => return Ok(output),
            };
        let previous_input = redirected.map(|input| self.stdin.replace(input));
        let input = self
            .stdin
            .as_ref()
            .map(InputStream::lines)
            .unwrap_or_default();
        let raw_input = self.stdin.as_ref().map(|stdin| stdin.remaining().to_vec());
        let result = (|| -> Result<CommandOutput, BashError> {
            Ok(if let Some((name, arguments)) = arguments.split_first() {
                host.emit(
                    TraceEvent::new(
                        depth,
                        Engine::Bash,
                        EventKind::Command,
                        format!("emulating Bash command {name}"),
                    )
                    .with_data("arguments", arguments.join(" ")),
                );
                if let Some(function) = self.runtime.functions.get(name).cloned() {
                    let previous =
                        std::mem::replace(&mut self.runtime.positional, arguments.to_vec());
                    let saved_flow = self.runtime.flow.clone();
                    self.runtime.flow = FlowControl::None;
                    let mut output = match self.execute_command(
                        &function.document,
                        &function.body,
                        host,
                        depth + 1,
                    ) {
                        Ok(output) => output,
                        Err(error) => {
                            self.runtime.positional = previous;
                            self.runtime.flow = saved_flow;
                            return Err(error);
                        }
                    };
                    match self.runtime.flow {
                        FlowControl::Return(code) => {
                            output.code = code;
                            self.runtime.flow = saved_flow;
                        }
                        FlowControl::None => self.runtime.flow = saved_flow,
                        FlowControl::Break | FlowControl::Continue | FlowControl::Exit(_) => {}
                    }
                    self.runtime.positional = previous;
                    output
                } else if let Some(output) = builtins::execute(
                    self,
                    name,
                    arguments,
                    &input,
                    raw_input.as_deref(),
                    &input_causes,
                    host,
                    depth,
                )? {
                    output
                } else {
                    self.execute_external(
                        name,
                        arguments,
                        raw_input.unwrap_or_default(),
                        input_causes,
                        host,
                        depth,
                    )?
                }
            } else {
                CommandOutput::default()
            })
        })();
        if let Some(previous_input) = previous_input {
            self.stdin = previous_input;
        }
        let mut output = match result.and_then(|output| {
            host.check_analysis_limit()?;
            Ok(output)
        }) {
            Ok(output) => output,
            Err(error) => {
                output_redirections.close(host);
                return Err(error);
            }
        };
        Self::apply_output_redirections(output_redirections, &mut output, host, depth)?;
        self.flush_output_process_substitutions(&mut output, host, depth)?;
        for line in &output.stdout {
            host.emit(
                TraceEvent::new(depth, Engine::Bash, EventKind::Output, line.clone())
                    .with_data("stream", "stdout")
                    .with_data("exit_code", output.code.to_string()),
            );
        }
        for line in &output.stderr {
            host.emit(
                TraceEvent::new(depth, Engine::Bash, EventKind::Output, line.clone())
                    .with_data("stream", "stderr")
                    .with_data("exit_code", output.code.to_string()),
            );
        }
        Ok(output)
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
            let bytes = host
                .read_file(&path, Engine::Bash, depth)
                .unwrap_or_default();
            let mut nested = self.clone();
            nested.stdin = Some(InputStream::new(bytes));
            nested.pipe_causes = vec![CausalEntity::VirtualFile { path }];
            let mut result = nested.execute_source(&command, host, depth + 1)?;
            output.append_stdout(&mut result);
            output.append_stderr(&mut result);
            output.causes.append(&mut result.causes);
            output.code = result.code;
        }
        output.causes.sort();
        output.causes.dedup();
        Ok(())
    }

    fn prepare_redirections(
        &mut self,
        document: &ParsedDocument,
        redirections: &[Redirection],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Result<(Option<InputStream>, OutputRedirections), CommandOutput>, BashError> {
        let (input, prepared) =
            match self.open_redirections(document, redirections, host, depth, true)? {
                Ok(opened) => opened,
                Err(output) => return Ok(Err(output)),
            };
        match Self::materialize_redirect_input(input.as_ref(), host, depth) {
            Ok(input) => Ok(Ok((input, prepared))),
            Err(error) => {
                prepared.close(host);
                Err(error)
            }
        }
    }

    fn open_redirections(
        &mut self,
        document: &ParsedDocument,
        redirections: &[Redirection],
        host: &mut dyn Host,
        depth: usize,
        record_input_read: bool,
    ) -> Result<Result<(Option<RedirectInput>, OutputRedirections), CommandOutput>, BashError> {
        let mut input: Option<RedirectInput> = None;
        let mut prepared = OutputRedirections {
            destinations: [RedirectDestination::Stdout, RedirectDestination::Stderr],
            files: Vec::new(),
            redirected: false,
        };
        let result = (|| -> Result<Option<CommandOutput>, BashError> {
            for redirection in redirections {
                if redirection.fd != 0 {
                    if let Some(output) = self.prepare_output_redirections(
                        document,
                        std::slice::from_ref(redirection),
                        &mut prepared,
                        host,
                        depth,
                    )? {
                        return Ok(Some(output));
                    }
                    continue;
                }
                let next_input = match redirection.kind {
                    RedirectKind::Input => {
                        let Some(target) = &redirection.target else {
                            continue;
                        };
                        let target = self.expand_word(document, target, host, depth)?;
                        let path = self.runtime.resolve_access_path(&target);
                        match Self::open_input_redirection(&path, host, depth, record_input_read)? {
                            Ok(input) => Some(input),
                            Err(output) => return Ok(Some(output)),
                        }
                    }
                    RedirectKind::HereString => {
                        let Some(target) = &redirection.target else {
                            continue;
                        };
                        let value = self.expand_word(document, target, host, depth)?;
                        Some(RedirectInput::Bytes(InputStream::new(
                            format!("{value}\n").into_bytes(),
                        )))
                    }
                    RedirectKind::HereDoc => {
                        let Some(here_doc) = &redirection.here_doc else {
                            continue;
                        };
                        let mut body = Self::extract_heredoc_body(document.source(), here_doc);
                        if here_doc.expand {
                            body = self.expand_text(&body, host, depth)?;
                        }
                        Some(RedirectInput::Bytes(InputStream::new(body.into_bytes())))
                    }
                    _ => None,
                };
                if let Some(next_input) = next_input {
                    if let Some(previous) = input.replace(next_input) {
                        previous.close(host);
                    }
                }
            }
            Ok(None)
        })();
        match result {
            Ok(None) => {}
            Ok(Some(mut output)) => {
                if let Some(input) = &input {
                    input.close(host);
                }
                Self::apply_output_redirections(prepared, &mut output, host, depth)?;
                return Ok(Err(output));
            }
            Err(error) => {
                if let Some(input) = &input {
                    input.close(host);
                }
                prepared.close(host);
                return Err(error);
            }
        }
        Ok(Ok((input, prepared)))
    }

    fn materialize_redirect_input(
        input: Option<&RedirectInput>,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<InputStream>, BashError> {
        let result = match input {
            None => Ok(None),
            Some(RedirectInput::Bytes(bytes)) => Ok(Some(bytes.clone())),
            Some(RedirectInput::FallbackFile(path)) => host
                .try_read_file(path, Engine::Bash, depth)
                .map_err(BashError::from)
                .and_then(|bytes| {
                    bytes
                        .map(InputStream::new)
                        .map(Some)
                        .ok_or(BashError::ClosedRedirectionHandle)
                }),
            Some(RedirectInput::File(lease)) => {
                let mut bytes = Vec::new();
                let result = (|| -> Result<(), BashError> {
                    loop {
                        let chunk = host
                            .read_virtual_file_handle(lease.handle(), 64 * 1024)?
                            .ok_or(BashError::ClosedRedirectionHandle)?;
                        if chunk.is_empty() {
                            break;
                        }
                        bytes.extend_from_slice(&chunk);
                    }
                    Ok(())
                })();
                result.map(|()| Some(InputStream::new(bytes)))
            }
        };
        if let Some(input) = input {
            input.close(host);
        }
        result
    }

    fn open_input_redirection(
        path: &str,
        host: &mut dyn Host,
        depth: usize,
        record_read: bool,
    ) -> Result<Result<RedirectInput, CommandOutput>, BashError> {
        let reason = match host.lease_virtual_file_read(path, false, Engine::Bash, depth) {
            Ok(Some(lease)) => {
                if record_read {
                    host.emit(
                        TraceEvent::new(
                            depth,
                            Engine::Bash,
                            EventKind::FileRead,
                            format!("read virtual file {path}"),
                        )
                        .with_data("found", "true"),
                    );
                }
                return Ok(Ok(RedirectInput::File(lease)));
            }
            Ok(None) => match host.try_read_file(path, Engine::Bash, depth) {
                Ok(Some(_)) => return Ok(Ok(RedirectInput::FallbackFile(path.into()))),
                Ok(None) => "No such file or directory",
                Err(HostError::AccessDenied) => "Permission denied",
                Err(HostError::NotDirectory) => "Not a directory",
                Err(error) => return Err(error.into()),
            },
            Err(HostError::AccessDenied) => {
                if record_read {
                    host.emit(
                        TraceEvent::new(
                            depth,
                            Engine::Bash,
                            EventKind::FileRead,
                            format!("read virtual file {path}"),
                        )
                        .with_data("found", "false")
                        .with_data("access_denied", "true"),
                    );
                }
                "Permission denied"
            }
            Err(HostError::NotDirectory) => "Not a directory",
            Err(error) => return Err(error.into()),
        };
        Ok(Err(CommandOutput {
            stderr: vec![format!("bash: {path}: {reason}")],
            code: 1,
            ..CommandOutput::default()
        }))
    }

    fn extract_heredoc_body(source: &str, here_doc: &ast::HereDoc) -> String {
        let raw = &source[here_doc.body.start..here_doc.body.end];
        let mut body = String::new();
        for line in raw.split_inclusive('\n') {
            let comparison = line
                .trim_end_matches(['\r', '\n'])
                .strip_prefix('\u{feff}')
                .unwrap_or_else(|| line.trim_end_matches(['\r', '\n']));
            let comparison = if here_doc.strip_tabs {
                comparison.trim_start_matches('\t')
            } else {
                comparison
            };
            if comparison == here_doc.delimiter {
                break;
            }
            if here_doc.strip_tabs {
                body.push_str(line.trim_start_matches('\t'));
            } else {
                body.push_str(line);
            }
        }
        body
    }

    fn prepare_output_redirections(
        &mut self,
        document: &ParsedDocument,
        redirections: &[Redirection],
        prepared: &mut OutputRedirections,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<CommandOutput>, BashError> {
        for redirection in redirections {
            if redirection.kind == RedirectKind::Merge {
                if let (1..=2, Some(source @ 1..=2)) = (redirection.fd, redirection.merge_fd) {
                    let destination = prepared.destinations[usize::from(source - 1)];
                    prepared.set_destination(usize::from(redirection.fd - 1), destination, host);
                    prepared.redirected = true;
                }
                continue;
            }
            if !matches!(
                redirection.kind,
                RedirectKind::Output | RedirectKind::Append
            ) {
                continue;
            }
            let Some(target) = &redirection.target else {
                continue;
            };
            if !matches!(redirection.fd, 1..=2) {
                continue;
            }
            let target = self.expand_word(document, target, host, depth)?;
            let path = self.runtime.resolve_access_path(&target);
            let append = redirection.kind == RedirectKind::Append;
            let opened =
                host.lease_virtual_file_write(&path, append, !append, true, Engine::Bash, depth);
            let opened = opened.and_then(|lease| {
                if lease.is_none() {
                    host.write_file(&path, &[], append, Engine::Bash, depth)?;
                }
                Ok(lease)
            });
            let lease = match opened {
                Ok(lease) => lease,
                Err(HostError::AccessDenied) => {
                    return Ok(Some(CommandOutput {
                        stderr: vec![format!("bash: {path}: Permission denied")],
                        code: 1,
                        ..CommandOutput::default()
                    }));
                }
                Err(HostError::IsDirectory) => {
                    return Ok(Some(CommandOutput {
                        stderr: vec![format!("bash: {path}: Is a directory")],
                        code: 1,
                        ..CommandOutput::default()
                    }));
                }
                Err(HostError::NotDirectory) => {
                    return Ok(Some(CommandOutput {
                        stderr: vec![format!("bash: {path}: Not a directory")],
                        code: 1,
                        ..CommandOutput::default()
                    }));
                }
                Err(error) => return Err(error.into()),
            };
            let index = prepared.files.len();
            prepared.files.push(RedirectFile {
                path,
                lease,
                bytes: Vec::new(),
                active: true,
            });
            prepared.set_destination(
                usize::from(redirection.fd - 1),
                RedirectDestination::File(index),
                host,
            );
            prepared.redirected = true;
        }
        Ok(None)
    }

    fn apply_output_redirections(
        mut prepared: OutputRedirections,
        output: &mut CommandOutput,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<(), BashError> {
        if !prepared.redirected {
            return Ok(());
        }

        let stdout = (std::mem::take(&mut output.stdout), output.raw_stdout.take());
        let stderr = (std::mem::take(&mut output.stderr), output.raw_stderr.take());
        for (destination, (lines, bytes)) in prepared.destinations.into_iter().zip([stdout, stderr])
        {
            match destination {
                RedirectDestination::Stdout => {
                    let mut stream = CommandOutput {
                        stdout: lines,
                        raw_stdout: bytes,
                        ..CommandOutput::default()
                    };
                    output.append_stdout(&mut stream);
                }
                RedirectDestination::Stderr => {
                    let mut stream = CommandOutput {
                        stderr: lines,
                        raw_stderr: bytes,
                        ..CommandOutput::default()
                    };
                    output.append_stderr(&mut stream);
                }
                RedirectDestination::File(index) => {
                    prepared.files[index]
                        .bytes
                        .extend(bytes.unwrap_or_else(|| lines_to_bytes(&lines)));
                }
            }
        }

        let result = (|| -> Result<(), BashError> {
            for file in &prepared.files {
                if !file.active {
                    continue;
                }
                if let Some(lease) = &file.lease {
                    if !host.write_virtual_file_handle(
                        lease.handle(),
                        &file.bytes,
                        Engine::Bash,
                        depth,
                    )? {
                        return Err(BashError::ClosedRedirectionHandle);
                    }
                } else {
                    host.write_file(&file.path, &file.bytes, true, Engine::Bash, depth)?;
                }
                let target = CausalEntity::VirtualFile {
                    path: file.path.clone(),
                };
                for source in &output.causes {
                    host.add_causal_edge(CausalEdge {
                        from: source.clone(),
                        to: target.clone(),
                        relation: match source {
                            CausalEntity::NetworkActivity { .. } => CausalRelation::Downloaded,
                            CausalEntity::Artifact { .. } => CausalRelation::Decoded,
                            CausalEntity::VirtualFile { .. } => CausalRelation::Copied,
                            CausalEntity::Process { .. } | CausalEntity::TraceEvent { .. } => {
                                CausalRelation::Written
                            }
                        },
                        depth,
                    });
                }
            }
            Ok(())
        })();
        prepared.close(host);
        result
    }

    fn execute_external(
        &mut self,
        program: &str,
        arguments: &[String],
        input: Vec<u8>,
        causes: Vec<CausalEntity>,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<CommandOutput, BashError> {
        let command_line = std::iter::once(quote_shell(program))
            .chain(arguments.iter().map(|argument| quote_shell(argument)))
            .collect::<Vec<_>>()
            .join(" ");
        let input_len = input.len();
        let intent = ProcessIntent {
            program: program.into(),
            args: arguments.to_vec(),
            command_line,
            origin: "Bash external command".into(),
            depth: depth + 1,
            stdin: input,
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
        let previous_name = std::mem::replace(&mut self.runtime.script_name, path);
        let previous_args = std::mem::replace(&mut self.runtime.positional, arguments.to_vec());
        let output = self.execute_source(&String::from_utf8_lossy(&bytes), host, depth + 1);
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
