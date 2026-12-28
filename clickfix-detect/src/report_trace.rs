use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportEngine {
    Runbox,
    PowerShell,
    Cmd,
    Bash,
    Mshta,
    Wscript,
    Rundll32,
    Regsvr32,
    ShellAssociation,
}

impl From<emulator_core::Engine> for ReportEngine {
    fn from(engine: emulator_core::Engine) -> Self {
        match engine {
            emulator_core::Engine::Runbox => Self::Runbox,
            emulator_core::Engine::PowerShell => Self::PowerShell,
            emulator_core::Engine::Cmd => Self::Cmd,
            emulator_core::Engine::Bash => Self::Bash,
            emulator_core::Engine::Mshta => Self::Mshta,
            emulator_core::Engine::Wscript => Self::Wscript,
            emulator_core::Engine::Rundll32 => Self::Rundll32,
            emulator_core::Engine::Regsvr32 => Self::Regsvr32,
            emulator_core::Engine::ShellAssociation => Self::ShellAssociation,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportEventKind {
    Input,
    Parse,
    VariableAssignment,
    Decode,
    Command,
    ProcessIntent,
    NetworkIntent,
    FileRead,
    FileWrite,
    FileDelete,
    RegistryRead,
    RegistryWrite,
    Persistence,
    Output,
    Artifact,
    Unsupported,
    LimitReached,
}

impl From<emulator_core::EventKind> for ReportEventKind {
    fn from(kind: emulator_core::EventKind) -> Self {
        match kind {
            emulator_core::EventKind::Input => Self::Input,
            emulator_core::EventKind::Parse => Self::Parse,
            emulator_core::EventKind::VariableAssignment => Self::VariableAssignment,
            emulator_core::EventKind::Decode => Self::Decode,
            emulator_core::EventKind::Command => Self::Command,
            emulator_core::EventKind::ProcessIntent => Self::ProcessIntent,
            emulator_core::EventKind::NetworkIntent => Self::NetworkIntent,
            emulator_core::EventKind::FileRead => Self::FileRead,
            emulator_core::EventKind::FileWrite => Self::FileWrite,
            emulator_core::EventKind::FileDelete => Self::FileDelete,
            emulator_core::EventKind::RegistryRead => Self::RegistryRead,
            emulator_core::EventKind::RegistryWrite => Self::RegistryWrite,
            emulator_core::EventKind::Persistence => Self::Persistence,
            emulator_core::EventKind::Output => Self::Output,
            emulator_core::EventKind::Artifact => Self::Artifact,
            emulator_core::EventKind::Unsupported => Self::Unsupported,
            emulator_core::EventKind::LimitReached => Self::LimitReached,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportTraceEvent {
    pub sequence: usize,
    pub depth: usize,
    pub engine: ReportEngine,
    pub kind: ReportEventKind,
    pub message: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub data: BTreeMap<String, String>,
}

impl From<emulator_core::TraceEvent> for ReportTraceEvent {
    fn from(event: emulator_core::TraceEvent) -> Self {
        Self {
            sequence: event.sequence,
            depth: event.depth,
            engine: event.engine.into(),
            kind: event.kind.into(),
            message: event.message,
            data: event.data,
        }
    }
}

pub(crate) fn map_trace(events: Vec<emulator_core::TraceEvent>) -> Vec<ReportTraceEvent> {
    events.into_iter().map(ReportTraceEvent::from).collect()
}
