use serde::{Deserialize, Serialize};

use crate::{
    CausalEdge, CausalEntity, CausalRelation, Engine, EventKind, Host, HostError, Observable,
    ObservableKind, TraceEvent, VirtualHost,
};

/// A resumable virtual process supplied by an embedder.
pub trait CooperativeTask: Send {
    /// Execute one bounded slice. Return `None` to yield.
    ///
    /// # Errors
    ///
    /// Returns host errors encountered while executing the slice.
    fn step(&mut self, host: &mut dyn Host) -> Result<Option<ProcessResult>, HostError>;

    /// Release virtual resources when execution is interrupted.
    ///
    /// Runbox also calls this if it cannot accept a task for scheduling,
    /// including when cooperative child tasks are unavailable in the current
    /// context. The default host implementation also cancels rejected tasks.
    fn cancel(&mut self, _host: &mut dyn Host) {}
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessIntent {
    pub program: String,
    pub args: Vec<String>,
    pub command_line: String,
    pub origin: String,
    pub depth: usize,
    #[serde(default)]
    pub stdin: Vec<u8>,
    #[serde(default)]
    pub current_directory: String,
    #[serde(default)]
    pub causes: Vec<CausalEntity>,
}

/// A queued process handed to an external scheduler with its launch environment.
#[derive(Debug, Clone)]
pub struct ProcessHandoff {
    pub id: ProcessId,
    pub intent: ProcessIntent,
    pub environment: Vec<(String, String)>,
    pub creation_umask: Option<u16>,
}

impl ProcessIntent {
    /// Decode stdin as lines for text-oriented process models.
    #[must_use]
    pub fn stdin_lines(&self) -> Vec<String> {
        String::from_utf8_lossy(&self.stdin)
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessResult {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
    /// Bytes consumed from stdin, or `None` when the model does not report it.
    #[serde(default)]
    pub stdin_consumed: Option<usize>,
    #[serde(default)]
    pub causes: Vec<CausalEntity>,
}

impl ProcessResult {
    /// Decode stdout as lines for text-oriented process consumers.
    #[must_use]
    pub fn stdout_lines(&self) -> Vec<String> {
        String::from_utf8_lossy(&self.stdout)
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// Decode stderr as lines for text-oriented process consumers.
    #[must_use]
    pub fn stderr_lines(&self) -> Vec<String> {
        String::from_utf8_lossy(&self.stderr)
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProcessId(pub u64);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessState {
    Queued,
    Running,
    Suspended,
    Exited(i32),
    Interrupted,
    HandedOff,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessRecord {
    pub id: ProcessId,
    pub parent: Option<ProcessId>,
    pub program: String,
    pub command_line: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub origin: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub current_directory: String,
    pub state: ProcessState,
}

impl VirtualHost {
    /// Remove one queued process for external handling, retaining its launch environment.
    pub fn pop_process_handoff(&mut self) -> Option<ProcessHandoff> {
        let id = self.process_intents.front()?.0;
        let environment = self
            .process_environments
            .remove(&id)?
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        let (_, intent) = self.process_intents.pop_front()?;
        let creation_umask = self.process_umasks.remove(&id);
        self.queued_process_ids.remove(&id);
        if let Some(record) = self.process_record_mut(id) {
            record.state = ProcessState::HandedOff;
        }
        Some(ProcessHandoff {
            id,
            intent,
            environment,
            creation_umask,
        })
    }

    /// Remove all queued processes for external handling with their launch environments.
    pub fn take_process_handoffs(&mut self) -> Vec<ProcessHandoff> {
        let mut handoffs = Vec::new();
        while let Some(handoff) = self.pop_process_handoff() {
            handoffs.push(handoff);
        }
        handoffs
    }

    /// Remove queued intents for external handling and mark them as handed off.
    pub fn take_process_intents(&mut self) -> Vec<ProcessIntent> {
        let intents = self.process_intents.drain(..).collect::<Vec<_>>();
        self.queued_process_ids.clear();
        for (id, _) in &intents {
            if let Some(record) = self.process_record_mut(*id) {
                record.state = ProcessState::HandedOff;
            }
            self.process_environments.remove(id);
            self.process_umasks.remove(id);
        }
        intents.into_iter().map(|(_, intent)| intent).collect()
    }

    /// Remove one queued intent for external handling and mark it as handed off.
    pub fn pop_process_intent(&mut self) -> Option<ProcessIntent> {
        let (id, intent) = self.process_intents.pop_front()?;
        self.queued_process_ids.remove(&id);
        if let Some(record) = self.process_record_mut(id) {
            record.state = ProcessState::HandedOff;
        }
        self.process_environments.remove(&id);
        self.process_umasks.remove(&id);
        Some(intent)
    }

    #[must_use]
    /// Return session-local records for registered process requests.
    pub fn processes(&self) -> &[ProcessRecord] {
        &self.processes
    }

    /// Remove a queued intent and its identifier for managed execution.
    pub fn pop_scheduled_process(&mut self) -> Option<(ProcessId, ProcessIntent)> {
        let process = self.process_intents.pop_front()?;
        self.queued_process_ids.remove(&process.0);
        Some(process)
    }

    fn process_record_mut(&mut self, id: ProcessId) -> Option<&mut ProcessRecord> {
        usize::try_from(id.0.checked_sub(1)?)
            .ok()
            .and_then(|index| self.processes.get_mut(index))
    }

    /// Enter a queued process; returns false for an unknown or nonqueued ID.
    pub fn begin_process(&mut self, id: ProcessId) -> bool {
        let Some(record) = self.process_record_mut(id) else {
            return false;
        };
        if record.state != ProcessState::Queued {
            return false;
        }
        record.state = ProcessState::Running;
        if self.queued_process_ids.remove(&id) {
            if let Some(position) = self
                .process_intents
                .iter()
                .position(|(queued, _)| *queued == id)
            {
                self.process_intents.remove(position);
            }
        }
        self.active_processes.push(id);
        true
    }

    /// Suspend the innermost active process without completing it.
    pub fn suspend_process(&mut self, id: ProcessId) -> bool {
        if self.active_processes.last() != Some(&id) {
            return false;
        }
        let Some(record) = self.process_record_mut(id) else {
            return false;
        };
        if record.state != ProcessState::Running {
            return false;
        }
        record.state = ProcessState::Suspended;
        self.active_processes.pop();
        true
    }

    /// Resume a suspended process as the innermost active process.
    pub fn resume_process(&mut self, id: ProcessId) -> bool {
        if self.active_processes.contains(&id) {
            return false;
        }
        let Some(record) = self.process_record_mut(id) else {
            return false;
        };
        if record.state != ProcessState::Suspended {
            return false;
        }
        record.state = ProcessState::Running;
        self.active_processes.push(id);
        true
    }

    /// Finish the innermost active process; `None` denotes interruption.
    pub fn finish_process(&mut self, id: ProcessId, exit_code: Option<i32>) -> bool {
        if self.active_processes.last() != Some(&id) {
            return false;
        }
        self.active_processes.pop();
        self.process_environments.remove(&id);
        self.process_umasks.remove(&id);
        if let Some(record) = self.process_record_mut(id) {
            record.state = exit_code.map_or(ProcessState::Interrupted, ProcessState::Exited);
            self.process_completion_order
                .insert(id, self.process_completion_order.len());
            return true;
        }
        false
    }

    /// Records a synchronous child-process request without adding it to the
    /// deferred process-intent queue.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::ChildProcessLimit`] when the configured child
    /// process budget has been exhausted.
    pub fn record_process_request(&mut self, intent: &ProcessIntent) -> Result<(), HostError> {
        let id = self.register_process_request(intent)?;
        if let Some(record) = self.process_record_mut(id) {
            record.state = ProcessState::HandedOff;
        }
        self.process_environments.remove(&id);
        self.process_umasks.remove(&id);
        Ok(())
    }

    /// Record a process launch and return its session-local identifier.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::ChildProcessLimit`] when the process budget is exhausted.
    pub fn register_process_request(
        &mut self,
        intent: &ProcessIntent,
    ) -> Result<ProcessId, HostError> {
        if self.child_processes >= self.limits.max_child_processes {
            self.record_limit(Engine::Runbox, intent.depth, "child process limit reached");
            return Err(HostError::ChildProcessLimit);
        }
        let id = self.create_process_record(intent)?;
        self.child_processes += 1;
        self.add_observable(Observable {
            kind: ObservableKind::Command,
            value: intent.command_line.clone(),
            source: intent.origin.clone(),
            depth: intent.depth,
        });
        let process = CausalEntity::Process {
            command_line: intent.command_line.clone(),
        };
        let mut causes = intent.causes.clone();
        if let Some(path) = self.process_file_path(intent) {
            causes.push(CausalEntity::VirtualFile { path });
        }
        for cause in causes {
            self.push_causal_edge(CausalEdge {
                from: cause,
                to: process.clone(),
                relation: CausalRelation::Executed,
                depth: intent.depth,
            });
        }
        self.emit(
            TraceEvent::new(
                intent.depth,
                Engine::Runbox,
                EventKind::ProcessIntent,
                format!("requested process launch: {}", intent.command_line),
            )
            .with_data("program", &intent.program)
            .with_data("command_line", &intent.command_line)
            .with_data("origin", &intent.origin),
        );
        Ok(id)
    }

    /// Record a top-level process without consuming the child-process budget.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::ProcessRecordLimit`] when the process record budget is exhausted.
    pub fn register_entry_process(
        &mut self,
        program: &str,
        command_line: &str,
    ) -> Result<ProcessId, HostError> {
        self.create_process_record(&ProcessIntent {
            program: program.into(),
            args: Vec::new(),
            command_line: command_line.into(),
            origin: "analysis input".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: String::new(),
            causes: Vec::new(),
        })
    }

    fn create_process_record(&mut self, intent: &ProcessIntent) -> Result<ProcessId, HostError> {
        if self.processes.len() >= self.limits.max_process_records {
            self.record_limit(Engine::Runbox, intent.depth, "process record limit reached");
            return Err(HostError::ProcessRecordLimit);
        }
        let id = ProcessId(
            u64::try_from(self.processes.len())
                .unwrap_or(u64::MAX)
                .saturating_add(1),
        );
        self.process_environments
            .insert(id, self.current_environment().clone());
        if let Some(mask) = self.creation_umask() {
            self.process_umasks.insert(id, mask);
        }
        self.processes.push(ProcessRecord {
            id,
            parent: self.active_processes.last().copied(),
            program: intent.program.clone(),
            command_line: intent.command_line.clone(),
            origin: intent.origin.clone(),
            current_directory: intent.current_directory.clone(),
            state: ProcessState::Queued,
        });
        Ok(id)
    }
}
