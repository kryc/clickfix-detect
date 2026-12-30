use crate::{
    Artifact, ClockSource, DeletedFileSnapshot, DeletedSymbolicLinkSnapshot, DisplacedFileSnapshot,
    DisplacedSymbolicLinkSnapshot, Engine, HostPlatform, NetworkActivity, Observable,
    ProcessRecord, RandomSource, ScriptSignatureInspection, TraceEvent, UnlinkedFileWriteSnapshot,
    VirtualDirectorySnapshot, VirtualFileSnapshot, VirtualSymbolicLinkSnapshot,
};
use binary_inspector::BinaryInspection;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CausalEntity {
    NetworkActivity { id: usize },
    Artifact { id: usize },
    VirtualFile { path: String },
    Process { command_line: String },
    TraceEvent { sequence: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CausalRelation {
    Downloaded,
    Decoded,
    Written,
    Copied,
    Extracted,
    MarkedExecutable,
    Executed,
    Derived,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CausalEdge {
    pub from: CausalEntity,
    pub to: CausalEntity,
    pub relation: CausalRelation,
    pub depth: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryInspectionSource {
    pub name: String,
    pub engine: Engine,
    pub depth: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryInspectionRecord {
    pub inspection: BinaryInspection,
    pub sources: Vec<BinaryInspectionSource>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptSignatureSource {
    pub name: String,
    pub engine: Engine,
    pub depth: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptSignatureRecord {
    pub sha256: String,
    pub inspection: ScriptSignatureInspection,
    pub sources: Vec<ScriptSignatureSource>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostSnapshot {
    #[serde(default)]
    pub platform: HostPlatform,
    #[serde(default)]
    pub clock_source: ClockSource,
    #[serde(default)]
    pub random_source: RandomSource,
    pub trace: Vec<TraceEvent>,
    #[serde(alias = "iocs")]
    pub observables: Vec<Observable>,
    pub artifacts: Vec<Artifact>,
    pub virtual_files: Vec<VirtualFileSnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deleted_files: Vec<DeletedFileSnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub displaced_files: Vec<DisplacedFileSnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unlinked_file_writes: Vec<UnlinkedFileWriteSnapshot>,
    #[serde(default)]
    pub virtual_directories: Vec<VirtualDirectorySnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub virtual_symbolic_links: Vec<VirtualSymbolicLinkSnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deleted_symbolic_links: Vec<DeletedSymbolicLinkSnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub displaced_symbolic_links: Vec<DisplacedSymbolicLinkSnapshot>,
    #[serde(default)]
    pub binary_inspections: Vec<BinaryInspectionRecord>,
    #[serde(default)]
    pub script_signatures: Vec<ScriptSignatureRecord>,
    #[serde(default)]
    pub causal_edges: Vec<CausalEdge>,
    #[serde(default)]
    pub network_activity: Vec<NetworkActivity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub processes: Vec<ProcessRecord>,
    pub warnings: Vec<String>,
    pub unsupported_operations: usize,
    pub limits_reached: usize,
    pub steps_used: usize,
}

/// Evidence counts at a point in time. Comparing two checkpoints identifies
/// what an operation added without materializing a full [`HostSnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostCheckpoint {
    pub trace_events: usize,
    pub network_activities: usize,
    pub artifacts: usize,
}
