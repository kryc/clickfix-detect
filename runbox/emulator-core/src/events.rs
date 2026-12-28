use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Engine {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceEvent {
    pub sequence: usize,
    pub depth: usize,
    pub engine: Engine,
    pub kind: EventKind,
    pub message: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub data: BTreeMap<String, String>,
}

impl TraceEvent {
    #[must_use]
    pub fn new(depth: usize, engine: Engine, kind: EventKind, message: impl Into<String>) -> Self {
        Self {
            sequence: 0,
            depth,
            engine,
            kind,
            message: message.into(),
            data: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn with_data(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.data.insert(key.into(), value.into());
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservableKind {
    Url,
    Domain,
    IpAddress,
    FilePath,
    RegistryPath,
    Command,
    Sha256,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observable {
    pub kind: ObservableKind,
    pub value: String,
    pub source: String,
    pub depth: usize,
}
