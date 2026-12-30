use binary_inspector::{probe_format, BinaryInspection};
use script_signature_inspector::extension_supported as script_extension_supported;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use thiserror::Error;

static NEXT_VIRTUAL_HANDLE_ID: AtomicU64 = AtomicU64::new(1);

fn allocate_virtual_handle_id() -> Result<u64, HostError> {
    NEXT_VIRTUAL_HANDLE_ID
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
        .map_err(|_| HostError::FileHandleLimit)
}

pub mod content;
mod environment;
pub mod event_log;
mod events;
pub mod evidence;
mod file_handles;
mod file_metadata;
mod host;
mod inspections;
pub mod memory;
mod network;
mod network_runtime;
mod paths;
pub mod pattern;
pub mod permissions;
mod platform_defaults;
pub mod process;
mod profile;
mod snapshots;
mod virtual_host;
pub mod windows;

pub use binary_inspector::{
    BinaryFormat, BinaryHardening, BinaryImport, BinaryIndicator, BinaryIndicatorKind, BinaryKind,
    BinarySection, InspectionStatus,
};
pub use environment::EnvironmentSnapshot;
pub use events::{Engine, EventKind, Observable, ObservableKind, TraceEvent};
pub use host::{with_execution, Host};
pub use network::{
    NetworkActivity, NetworkIntent, NetworkOutcome, NetworkPolicy, NetworkRequest,
    NetworkResponder, NetworkResponse,
};
use paths::display_path_for;
pub use paths::{normalize_path_for, normalize_posix_path, normalize_windows_path};
pub use process::{
    ProcessHandoff, ProcessId, ProcessIntent, ProcessRecord, ProcessResult, ProcessState,
};
pub use profile::{
    AnalysisLimits, ClockSource, HostPlatform, RandomSource, RunboxProfile, VirtualTime,
};
pub use script_signature_inspector::{
    extension_supported as script_signature_extension_supported,
    inspect as inspect_script_signature, ScriptEncoding, ScriptSignatureInspection,
    ScriptSignatureLimits, ScriptSignatureStatus, ScriptSigner, ScriptTimestamp,
    SignatureBlockStyle,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    DecodedText,
    Script,
    VirtualFile,
    Binary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Artifact {
    pub id: usize,
    pub kind: ArtifactKind,
    pub name: String,
    pub media_type: String,
    pub size: usize,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Whether the preview was limited. `VirtualHost` retains complete bytes separately.
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_inspection_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_signature_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirtualFileSnapshot {
    pub path: String,
    pub size: usize,
    pub sha256: String,
    #[serde(default)]
    pub timestamps: VirtualTimestamps,
    #[serde(default)]
    pub attributes: VirtualFileAttributes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub posix_mode: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    pub truncated: bool,
    #[serde(default)]
    pub executable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_inspection_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_signature_sha256: Option<String>,
}

/// Windows-style file attributes. These are currently metadata only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct VirtualFileAttributes {
    pub read_only: bool,
    pub hidden: bool,
    pub system: bool,
    pub archive: bool,
}

/// Windows-style directory attributes, recorded without access enforcement.
pub type VirtualDirectoryAttributes = VirtualFileAttributes;

/// Virtual file times in milliseconds since the Unix epoch.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualTimestamps {
    pub created_millis: i64,
    pub modified_millis: i64,
    pub accessed_millis: i64,
}

impl VirtualTimestamps {
    const fn at(unix_millis: i64) -> Self {
        Self {
            created_millis: unix_millis,
            modified_millis: unix_millis,
            accessed_millis: unix_millis,
        }
    }
}

/// Metadata for a file retained after its removal from the virtual filesystem.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeletedFile {
    pub id: usize,
    pub path: String,
    pub size: usize,
    pub sha256: String,
    pub executable: bool,
    #[serde(default)]
    pub timestamps: VirtualTimestamps,
    #[serde(default)]
    pub attributes: VirtualFileAttributes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub posix_mode: Option<u16>,
}

/// Metadata for an open replacement target retained during a move.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplacedFile {
    pub id: usize,
    pub path: String,
    pub size: usize,
    pub sha256: String,
    pub executable: bool,
    #[serde(default)]
    pub timestamps: VirtualTimestamps,
    #[serde(default)]
    pub attributes: VirtualFileAttributes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub posix_mode: Option<u16>,
    /// False if the evidence budget stopped the move before replacement.
    #[serde(default = "default_true")]
    pub move_completed: bool,
}

const fn default_true() -> bool {
    true
}

const fn default_file_mode() -> u16 {
    0o644
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirtualDirectorySnapshot {
    pub path: String,
    #[serde(default)]
    pub timestamps: VirtualTimestamps,
    #[serde(default)]
    pub attributes: VirtualDirectoryAttributes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub posix_mode: Option<u16>,
}

/// Logical capacity of the host's single virtual volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualVolume {
    pub capacity_bytes: u64,
    pub used_bytes: u64,
}

/// Identity of a virtual file within one host, independent of its path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VirtualFileId(u64);

/// An open read handle, valid only within the host that created it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VirtualReadHandle(u64);

/// A read handle whose host can reclaim it after its final lease is dropped.
#[derive(Debug, Clone)]
pub struct VirtualReadLease {
    handle: VirtualReadHandle,
    lifetime: Arc<()>,
}

impl VirtualReadLease {
    /// Allocate an identity for a custom host's read handle.
    ///
    /// The host must enforce its own handle limit and use [`Self::downgrade`]
    /// to reclaim its handle state after the final lease is dropped.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::FileHandleLimit`] if handle identities are exhausted.
    pub fn allocate() -> Result<Self, HostError> {
        Ok(Self {
            handle: VirtualReadHandle(allocate_virtual_handle_id()?),
            lifetime: Arc::new(()),
        })
    }

    /// Return a non-owning reference for detecting when all leases are dropped.
    #[must_use]
    pub fn downgrade(&self) -> Weak<()> {
        Arc::downgrade(&self.lifetime)
    }

    #[must_use]
    pub fn handle(&self) -> VirtualReadHandle {
        self.handle
    }

    #[must_use]
    pub fn is_last(&self) -> bool {
        Arc::strong_count(&self.lifetime) == 1
    }
}

/// An open write handle, valid only within the host that created it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VirtualWriteHandle(u64);

/// A write handle whose host can reclaim it after its final lease is dropped.
#[derive(Debug, Clone)]
pub struct VirtualWriteLease {
    handle: VirtualWriteHandle,
    lifetime: Arc<()>,
}

impl VirtualWriteLease {
    /// Allocate an identity for a custom host's write handle.
    ///
    /// The host must enforce its own handle limit and use [`Self::downgrade`]
    /// to reclaim its handle state after the final lease is dropped.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::FileHandleLimit`] if handle identities are exhausted.
    pub fn allocate() -> Result<Self, HostError> {
        Ok(Self {
            handle: VirtualWriteHandle(allocate_virtual_handle_id()?),
            lifetime: Arc::new(()),
        })
    }

    /// Return a non-owning reference for detecting when all leases are dropped.
    #[must_use]
    pub fn downgrade(&self) -> Weak<()> {
        Arc::downgrade(&self.lifetime)
    }

    #[must_use]
    pub fn handle(&self) -> VirtualWriteHandle {
        self.handle
    }

    #[must_use]
    pub fn is_last(&self) -> bool {
        Arc::strong_count(&self.lifetime) == 1
    }
}

#[derive(Debug, Clone)]
struct ReadHandleState {
    file_id: VirtualFileId,
    position: usize,
    lease: Option<Weak<()>>,
}

#[derive(Debug, Clone)]
struct WriteHandleState {
    file_id: VirtualFileId,
    position: usize,
    append: bool,
    readable: bool,
    lease: Option<Weak<()>>,
}

#[derive(Debug, Clone)]
struct OrphanedFile {
    content_id: content::ContentId,
    path: String,
    size: usize,
}

/// Metadata for a complete write to a file that has been unlinked.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlinkedFileWrite {
    pub id: usize,
    pub path: String,
    pub size: usize,
    pub sha256: String,
}

impl VirtualVolume {
    #[must_use]
    pub const fn available_bytes(self) -> u64 {
        self.capacity_bytes.saturating_sub(self.used_bytes)
    }
}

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

#[derive(Debug)]
struct VirtualFile {
    id: VirtualFileId,
    content: content::ContentBuilder,
    borrowed_bytes: std::sync::OnceLock<Vec<u8>>,
    prefix: Vec<u8>,
    display_path: String,
    truncated: bool,
    executable: bool,
    attributes: VirtualFileAttributes,
    posix_mode: u16,
    timestamps: VirtualTimestamps,
    baseline: bool,
    binary_inspection_sha256: Option<String>,
    script_signature_sha256: Option<String>,
}

impl Clone for VirtualFile {
    fn clone(&self) -> Self {
        Self {
            id: self.id,
            content: self.content.clone(),
            borrowed_bytes: std::sync::OnceLock::new(),
            prefix: self.prefix.clone(),
            display_path: self.display_path.clone(),
            truncated: self.truncated,
            executable: self.executable,
            attributes: self.attributes,
            posix_mode: self.posix_mode,
            timestamps: self.timestamps,
            baseline: self.baseline,
            binary_inspection_sha256: self.binary_inspection_sha256.clone(),
            script_signature_sha256: self.script_signature_sha256.clone(),
        }
    }
}

impl VirtualFile {
    fn new(
        id: VirtualFileId,
        bytes: Vec<u8>,
        executable: bool,
        baseline: bool,
        display_path: String,
        created_millis: i64,
    ) -> Self {
        let mut content = content::ContentBuilder::new(true);
        content.append(&bytes);
        Self {
            id,
            content,
            borrowed_bytes: std::sync::OnceLock::new(),
            prefix: bytes.into_iter().take(4).collect(),
            display_path,
            truncated: false,
            executable,
            attributes: VirtualFileAttributes::default(),
            posix_mode: if executable {
                0o755
            } else {
                default_file_mode()
            },
            timestamps: VirtualTimestamps::at(created_millis),
            baseline,
            binary_inspection_sha256: None,
            script_signature_sha256: None,
        }
    }

    fn sha256(&self) -> String {
        self.content.id().to_hex()
    }

    fn borrowed_bytes(&self) -> Result<&[u8], content::ContentStoreError> {
        if self.borrowed_bytes.get().is_none() {
            let bytes = self.content.read()?;
            let _ = self.borrowed_bytes.set(bytes);
        }
        Ok(self
            .borrowed_bytes
            .get()
            .expect("virtual file bytes initialized"))
    }
}

impl DisplacedFile {
    fn new(id: usize, path: &str, file: &VirtualFile) -> Self {
        Self {
            id,
            path: path.into(),
            size: file.content.len(),
            sha256: file.sha256(),
            executable: file.executable,
            timestamps: file.timestamps,
            attributes: file.attributes,
            posix_mode: Some(file.posix_mode),
            move_completed: true,
        }
    }
}

#[derive(Debug, Clone)]
struct VirtualDirectory {
    baseline: bool,
    display_path: String,
    attributes: VirtualDirectoryAttributes,
    posix_mode: u16,
    timestamps: VirtualTimestamps,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum RetentionLimit {
    Trace,
    Observable,
    Artifact,
    Evidence,
    Warning,
    BinaryInspection,
    ScriptSignature,
    CausalEdge,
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
    #[serde(default)]
    pub virtual_directories: Vec<VirtualDirectorySnapshot>,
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

#[derive(Debug, Error)]
pub enum HostError {
    #[error("analysis step limit reached")]
    StepLimit,
    #[error("execution step limit reached")]
    ExecutionStepLimit,
    #[error("analysis depth {depth} exceeds limit {limit}")]
    DepthLimit { depth: usize, limit: usize },
    #[error("virtual file limit reached")]
    FileLimit,
    #[error("virtual hard-link limit reached")]
    HardLinkLimit,
    #[error("invalid POSIX file mode")]
    InvalidFileMode,
    #[error("input exceeds the configured {limit}-byte limit")]
    InputLimit { limit: usize },
    #[error("virtual file handle limit reached")]
    FileHandleLimit,
    #[error("virtual disk full")]
    DiskFull,
    #[error("access denied")]
    AccessDenied,
    #[error("path is a directory")]
    IsDirectory,
    #[error("path already exists")]
    AlreadyExists,
    #[error("path component is not a directory")]
    NotDirectory,
    #[error("child process limit reached")]
    ChildProcessLimit,
    #[error("process record limit reached")]
    ProcessRecordLimit,
    #[error("host randomness unavailable")]
    RandomUnavailable,
    #[error("evidence budget exhausted")]
    EvidenceLimit,
    #[error("accounted memory limit reached")]
    MemoryLimit,
    #[error(transparent)]
    ContentStorage(#[from] content::ContentStoreError),
}

#[derive(Clone)]
struct ResponderHandle(Arc<dyn NetworkResponder>);

impl std::fmt::Debug for ResponderHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NetworkResponder")
    }
}

#[derive(Debug)]
struct ExecutionIdentity(Arc<()>);

impl Clone for ExecutionIdentity {
    fn clone(&self) -> Self {
        Self(Arc::new(()))
    }
}

/// A suspended outer execution scope and its accumulated step budget.
#[derive(Debug)]
pub struct SuspendedExecution {
    identity: Arc<()>,
    steps: Arc<AtomicUsize>,
}

#[derive(Debug, Default)]
struct ExecutionCounter(Arc<AtomicUsize>);

impl Clone for ExecutionCounter {
    fn clone(&self) -> Self {
        Self(Arc::new(AtomicUsize::new(self.0.load(Ordering::Relaxed))))
    }
}

#[derive(Debug, Clone)]
pub struct VirtualHost {
    platform: HostPlatform,
    clock_source: ClockSource,
    random_source: RandomSource,
    limits: AnalysisLimits,
    memory_budget: memory::MemoryBudget,
    trace: Vec<TraceEvent>,
    event_log: event_log::EventLog,
    observables: Vec<Observable>,
    artifacts: Vec<Artifact>,
    evidence: evidence::EvidenceStore,
    artifact_content: Vec<content::ContentId>,
    deleted_files: Vec<DeletedFile>,
    deleted_file_content: Vec<content::ContentId>,
    displaced_files: Vec<DisplacedFile>,
    displaced_file_content: Vec<content::ContentId>,
    binary_inspections: BTreeMap<String, BinaryInspectionRecord>,
    script_signatures: BTreeMap<String, ScriptSignatureRecord>,
    causal_edges: Vec<CausalEdge>,
    files: BTreeMap<String, VirtualFile>,
    file_paths_by_id: BTreeMap<VirtualFileId, String>,
    file_links_by_id: BTreeMap<VirtualFileId, BTreeSet<String>>,
    file_ids_by_path: BTreeMap<String, VirtualFileId>,
    file_display_paths_by_path: BTreeMap<String, String>,
    next_file_id: u64,
    open_read_handles: BTreeMap<VirtualReadHandle, ReadHandleState>,
    open_write_handles: BTreeMap<VirtualWriteHandle, WriteHandleState>,
    open_file_counts: BTreeMap<VirtualFileId, usize>,
    orphaned_file_content: BTreeMap<VirtualFileId, OrphanedFile>,
    unlinked_file_writes: Vec<UnlinkedFileWrite>,
    unlinked_file_write_content: Vec<content::ContentId>,
    live_chunks: content::LiveChunkPool,
    retained_file_count: usize,
    retained_file_bytes: usize,
    volume_used_bytes: usize,
    directories: BTreeMap<String, VirtualDirectory>,
    environment: Arc<BTreeMap<String, String>>,
    process_environments: BTreeMap<ProcessId, Arc<BTreeMap<String, String>>>,
    registry: BTreeMap<String, String>,
    network_responses: BTreeMap<(String, String), NetworkResponse>,
    network_responder: Option<ResponderHandle>,
    default_network_response: Option<NetworkResponse>,
    network_policy: NetworkPolicy,
    network_activity: Vec<NetworkActivity>,
    process_intents: VecDeque<(ProcessId, ProcessIntent)>,
    queued_process_ids: BTreeSet<ProcessId>,
    processes: Vec<ProcessRecord>,
    process_completion_order: BTreeMap<ProcessId, usize>,
    active_processes: Vec<ProcessId>,
    warnings: Vec<String>,
    steps_used: usize,
    execution_steps: ExecutionCounter,
    execution_depth: usize,
    execution_identity: ExecutionIdentity,
    unsupported_operations: usize,
    limits_reached: usize,
    child_processes: usize,
    retention_limits_reached: BTreeSet<RetentionLimit>,
    /// Retained trace index for each network activity's intent event, if any.
    network_trace_events: BTreeMap<usize, usize>,
}

impl VirtualHost {
    #[must_use]
    pub fn from_profile(profile: RunboxProfile) -> Self {
        let mut host = Self::with_platform(profile.limits, profile.platform);
        host.clock_source = profile.clock;
        host.random_source = profile.randomness;
        for (name, value) in profile.environment {
            if let Some(value) = value {
                host.set_environment(&name, &value);
            } else {
                host.remove_environment(&name);
            }
        }
        host
    }

    #[must_use]
    pub fn new(limits: AnalysisLimits) -> Self {
        Self::with_platform(limits, HostPlatform::Windows)
    }

    #[must_use]
    pub fn macos(limits: AnalysisLimits) -> Self {
        Self::with_platform(limits, HostPlatform::MacOs)
    }

    #[must_use]
    pub fn linux(limits: AnalysisLimits) -> Self {
        Self::with_platform(limits, HostPlatform::Linux)
    }

    /// Whether an execution scope or process currently owns the host context.
    #[must_use]
    pub fn execution_context_active(&self) -> bool {
        self.execution_depth != 0 || !self.active_processes.is_empty()
    }

    /// Create a suspended child scope that shares the active execution budget.
    ///
    /// Returns `None` unless exactly one outer execution scope is active.
    #[must_use]
    pub fn fork_execution_scope(&self) -> Option<SuspendedExecution> {
        (self.execution_depth == 1).then(|| SuspendedExecution {
            identity: Arc::clone(&self.execution_identity.0),
            steps: Arc::clone(&self.execution_steps.0),
        })
    }

    /// Suspend an outer execution scope, retaining its consumed step budget.
    ///
    /// Returns `None` if the scope is not outermost or a process is active.
    #[must_use]
    pub fn suspend_execution_scope(&mut self) -> Option<SuspendedExecution> {
        if self.execution_depth != 1 || !self.active_processes.is_empty() {
            return None;
        }
        self.execution_depth = 0;
        Some(SuspendedExecution {
            identity: Arc::clone(&self.execution_identity.0),
            steps: Arc::clone(&self.execution_steps.0),
        })
    }

    /// Resume a scope previously suspended on this host.
    ///
    /// # Errors
    ///
    /// Returns the unchanged token if another scope or process is active, or
    /// if the token belongs to a different host.
    pub fn resume_execution_scope(
        &mut self,
        suspended: SuspendedExecution,
    ) -> Result<(), SuspendedExecution> {
        if self.execution_depth != 0
            || !self.active_processes.is_empty()
            || !Arc::ptr_eq(&self.execution_identity.0, &suspended.identity)
        {
            return Err(suspended);
        }
        self.execution_steps = ExecutionCounter(suspended.steps);
        self.execution_depth = 1;
        Ok(())
    }

    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn with_platform(limits: AnalysisLimits, platform: HostPlatform) -> Self {
        let environment = match platform {
            HostPlatform::Windows => Self::windows_11_environment(),
            HostPlatform::MacOs => Self::macos_environment(),
            HostPlatform::Linux => Self::linux_environment(),
        };
        let directory_paths = match platform {
            HostPlatform::Windows => Self::windows_11_directories(),
            HostPlatform::MacOs => Self::macos_directories(),
            HostPlatform::Linux => Self::linux_directories(),
        };
        let executable_paths = match platform {
            HostPlatform::Windows => Self::windows_11_executables(),
            HostPlatform::MacOs => Self::macos_executables(),
            HostPlatform::Linux => Self::linux_executables(),
        };
        let baseline_time = VirtualTime::deterministic().unix_millis;
        let directories = directory_paths
            .into_iter()
            .map(|path| {
                (
                    normalize_path_for(platform, path),
                    VirtualDirectory {
                        baseline: true,
                        display_path: display_path_for(platform, path),
                        attributes: VirtualDirectoryAttributes::default(),
                        posix_mode: 0o755,
                        timestamps: VirtualTimestamps::at(baseline_time),
                    },
                )
            })
            .collect();
        let mut next_file_id = 1_u64;
        let mut files: BTreeMap<String, VirtualFile> = executable_paths
            .into_iter()
            .map(|path| {
                let id = VirtualFileId(next_file_id);
                next_file_id += 1;
                (
                    normalize_path_for(platform, path),
                    VirtualFile::new(
                        id,
                        Vec::new(),
                        true,
                        true,
                        display_path_for(platform, path),
                        baseline_time,
                    ),
                )
            })
            .collect();
        if platform == HostPlatform::Linux {
            for (path, bytes) in Self::linux_baseline_files() {
                let id = VirtualFileId(next_file_id);
                next_file_id += 1;
                files.insert(
                    normalize_posix_path(path),
                    VirtualFile::new(
                        id,
                        bytes.as_bytes().to_vec(),
                        false,
                        true,
                        path.into(),
                        baseline_time,
                    ),
                );
            }
        }

        let volume_used_bytes = files.values().map(|file| file.content.len()).sum();
        let file_paths_by_id = files
            .iter()
            .map(|(path, file)| (file.id, path.clone()))
            .collect();
        let file_links_by_id = files.iter().fold(
            BTreeMap::<VirtualFileId, BTreeSet<String>>::new(),
            |mut links, (path, file)| {
                links.entry(file.id).or_default().insert(path.clone());
                links
            },
        );
        let file_ids_by_path = files
            .iter()
            .map(|(path, file)| (path.clone(), file.id))
            .collect();
        let file_display_paths_by_path = files
            .iter()
            .map(|(path, file)| (path.clone(), file.display_path.clone()))
            .collect();
        let evidence = evidence::EvidenceStore::new(
            limits.max_total_evidence_bytes,
            content::ContentStoreConfig::default(),
        );
        let memory_budget = memory::MemoryBudget::new(limits.max_accounted_memory_bytes);
        Self {
            platform,
            clock_source: ClockSource::Deterministic,
            random_source: RandomSource::Deterministic,
            event_log: event_log::EventLog::with_subscriber_limits(
                limits.max_trace_events,
                limits.max_event_subscribers,
                limits.max_event_subscriber_queue,
            ),
            limits,
            memory_budget,
            trace: Vec::new(),
            observables: Vec::new(),
            artifacts: Vec::new(),
            evidence,
            artifact_content: Vec::new(),
            deleted_files: Vec::new(),
            deleted_file_content: Vec::new(),
            displaced_files: Vec::new(),
            displaced_file_content: Vec::new(),
            binary_inspections: BTreeMap::new(),
            script_signatures: BTreeMap::new(),
            causal_edges: Vec::new(),
            files,
            file_paths_by_id,
            file_links_by_id,
            file_ids_by_path,
            file_display_paths_by_path,
            next_file_id,
            open_read_handles: BTreeMap::new(),
            open_write_handles: BTreeMap::new(),
            open_file_counts: BTreeMap::new(),
            orphaned_file_content: BTreeMap::new(),
            unlinked_file_writes: Vec::new(),
            unlinked_file_write_content: Vec::new(),
            live_chunks: content::LiveChunkPool::default(),
            retained_file_count: 0,
            retained_file_bytes: 0,
            volume_used_bytes,
            directories,
            environment: Arc::new(environment),
            process_environments: BTreeMap::new(),
            registry: BTreeMap::new(),
            network_responses: BTreeMap::new(),
            network_responder: None,
            default_network_response: None,
            network_policy: NetworkPolicy::default(),
            network_activity: Vec::new(),
            process_intents: VecDeque::new(),
            queued_process_ids: BTreeSet::new(),
            processes: Vec::new(),
            process_completion_order: BTreeMap::new(),
            active_processes: Vec::new(),
            warnings: Vec::new(),
            steps_used: 0,
            execution_steps: ExecutionCounter::default(),
            execution_depth: 0,
            execution_identity: ExecutionIdentity(Arc::new(())),
            unsupported_operations: 0,
            limits_reached: 0,
            child_processes: 0,
            retention_limits_reached: BTreeSet::new(),
            network_trace_events: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn platform(&self) -> HostPlatform {
        self.platform
    }

    pub fn register_network_response(
        &mut self,
        method: impl Into<String>,
        url: impl Into<String>,
        response: NetworkResponse,
    ) {
        self.network_responses
            .insert((method.into(), url.into()), response);
    }

    /// Sets a virtual responder consulted after exact fixtures and before
    /// real network access or the default fixture. Cloned hosts share it.
    pub fn set_network_responder(&mut self, responder: impl NetworkResponder + 'static) {
        self.network_responder = Some(ResponderHandle(Arc::new(responder)));
    }

    pub fn clear_network_responder(&mut self) {
        self.network_responder = None;
    }

    pub fn set_default_network_response(&mut self, response: NetworkResponse) {
        self.default_network_response = Some(response);
    }

    pub fn set_default_network_response_text(&mut self, body: impl Into<String>) {
        self.set_default_network_response(NetworkResponse::text(body));
    }

    pub fn clear_default_network_response(&mut self) {
        self.default_network_response = None;
    }

    pub fn remove_network_response(&mut self, method: &str, url: &str) -> bool {
        self.network_responses
            .remove(&(method.to_owned(), url.to_owned()))
            .is_some()
    }

    pub fn set_network_policy(&mut self, policy: NetworkPolicy) {
        self.network_policy = policy;
    }

    #[must_use]
    pub const fn network_policy(&self) -> &NetworkPolicy {
        &self.network_policy
    }

    fn normalize_path(&self, path: &str) -> String {
        normalize_path_for(self.platform, path)
    }

    fn file_at(&self, path: &str) -> Option<&VirtualFile> {
        let id = self.file_ids_by_path.get(path)?;
        let canonical_path = self.file_paths_by_id.get(id)?;
        self.files.get(canonical_path)
    }

    fn file_at_mut(&mut self, path: &str) -> Option<&mut VirtualFile> {
        let id = *self.file_ids_by_path.get(path)?;
        let canonical_path = self.file_paths_by_id.get(&id)?.clone();
        self.files.get_mut(&canonical_path)
    }

    fn is_file_path(&self, path: &str) -> bool {
        self.file_ids_by_path.contains_key(path)
    }

    fn environment_name(&self, name: &str) -> String {
        match self.platform {
            HostPlatform::Windows => name.to_ascii_lowercase(),
            HostPlatform::MacOs | HostPlatform::Linux => name.into(),
        }
    }

    fn current_environment(&self) -> &Arc<BTreeMap<String, String>> {
        self.active_processes
            .last()
            .and_then(|id| self.process_environments.get(id))
            .unwrap_or(&self.environment)
    }

    fn current_environment_mut(&mut self) -> &mut BTreeMap<String, String> {
        Arc::make_mut(self.current_environment_handle_mut())
    }

    fn current_environment_handle_mut(&mut self) -> &mut Arc<BTreeMap<String, String>> {
        if let Some(id) = self.active_processes.last() {
            self.process_environments
                .get_mut(id)
                .expect("active process has an environment")
        } else {
            &mut self.environment
        }
    }

    const fn path_separator(&self) -> char {
        match self.platform {
            HostPlatform::Windows => '\\',
            HostPlatform::MacOs | HostPlatform::Linux => '/',
        }
    }

    /// Add or replace a file in the virtual filesystem.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::FileLimit`] when the file count limit is reached,
    /// or [`HostError::DiskFull`] when the complete file exceeds a byte limit.
    pub fn add_virtual_file(&mut self, path: &str, bytes: &[u8]) -> Result<(), HostError> {
        self.write_file(path, bytes, false, Engine::Runbox, 0)
    }

    fn write_protected_path(&self, path: &str) -> bool {
        self.platform == HostPlatform::Windows
            && self
                .file_at(&self.normalize_path(path))
                .is_some_and(|file| file.attributes.read_only)
    }

    fn parent_is_file(&self, path: &str) -> bool {
        let windows = self.platform == HostPlatform::Windows;
        let spelling = if windows {
            path.trim().trim_matches('"')
        } else {
            path
        };
        spelling
            .char_indices()
            .filter(|(index, ch)| *index > 0 && (*ch == '/' || (windows && *ch == '\\')))
            .any(|(index, _)| self.is_file_path(&self.normalize_path(&spelling[..index])))
    }

    fn parent_search_denied(&self, path: &str) -> bool {
        if self.parent_is_file(path) {
            return true;
        }
        if self.platform == HostPlatform::Windows {
            return false;
        }
        let spelling = path;
        if spelling.split('/').any(|part| part == "..") {
            let mut current = if spelling.starts_with('/') { "/" } else { "." }.to_owned();
            for part in spelling.split('/').filter(|part| !part.is_empty()) {
                if self
                    .directories
                    .get(&current)
                    .is_some_and(|entry| entry.posix_mode & 0o100 == 0)
                {
                    return true;
                }
                current = normalize_posix_path(&format!("{current}/{part}"));
            }
        }
        let normalized = self.normalize_path(path);
        let mut current = normalized.as_str();
        while let Some((parent, _)) = current.rsplit_once('/') {
            let directory = if parent.is_empty() { "/" } else { parent };
            if self
                .directories
                .get(directory)
                .is_some_and(|entry| entry.posix_mode & 0o100 == 0)
            {
                return true;
            }
            if parent.is_empty() {
                break;
            }
            current = parent;
        }
        false
    }

    fn parent_write_denied(&self, path: &str) -> bool {
        if self.platform == HostPlatform::Windows {
            return false;
        }
        let normalized = self.normalize_path(path);
        let mut current = normalized.as_str();
        while let Some((parent, _)) = current.rsplit_once('/') {
            let directory = if parent.is_empty() { "/" } else { parent };
            if let Some(entry) = self.directories.get(directory) {
                return entry.posix_mode & 0o200 == 0;
            }
            if parent.is_empty() {
                break;
            }
            current = parent;
        }
        false
    }

    fn move_permission_denied(&self, source: &str, destination: &str) -> bool {
        self.parent_search_denied(source)
            || self.parent_search_denied(destination)
            || self.parent_write_denied(source)
            || self.parent_write_denied(destination)
    }

    fn directory_removal_denied(&self, path: &str, recurse: bool) -> bool {
        if self.platform == HostPlatform::Windows {
            return false;
        }
        let normalized = self.normalize_path(path);
        if self.parent_search_denied(path)
            || (self.directories.contains_key(&normalized) && self.parent_write_denied(path))
        {
            return true;
        }
        if !recurse {
            return false;
        }
        let prefix = format!("{}/", normalized.trim_end_matches('/'));
        self.directories
            .iter()
            .filter(|(candidate, _)| *candidate == &normalized || candidate.starts_with(&prefix))
            .any(|(candidate, directory)| {
                directory.posix_mode & 0o500 != 0o500
                    || self.parent_search_denied(candidate)
                    || self.parent_write_denied(candidate)
            })
            || self.file_ids_by_path.keys().any(|candidate| {
                candidate.starts_with(&prefix)
                    && (self.parent_search_denied(candidate) || self.parent_write_denied(candidate))
            })
    }

    fn files_have_equal_content(
        &self,
        source: &str,
        destination: &str,
    ) -> Result<bool, content::ContentStoreError> {
        if source == destination {
            return Ok(self.is_file_path(source));
        }
        let Some((source, destination)) = self.file_at(source).zip(self.file_at(destination))
        else {
            return Ok(false);
        };
        if source.content.len() != destination.content.len() {
            return Ok(false);
        }
        let _source_reservation = self
            .memory_budget
            .reserve(source.content.len())
            .map_err(|_| content::ContentStoreError::MemoryLimit)?;
        let _destination_reservation = self
            .memory_budget
            .reserve(destination.content.len())
            .map_err(|_| content::ContentStoreError::MemoryLimit)?;
        let source =
            source
                .content
                .read_range_with_budget(0, usize::MAX, Some(&self.memory_budget))?;
        let destination =
            destination
                .content
                .read_range_with_budget(0, usize::MAX, Some(&self.memory_budget))?;
        Ok(source == destination)
    }

    fn content_write_protected_path(&self, path: &str) -> bool {
        self.parent_search_denied(path)
            || self.write_protected_path(path)
            || (self.platform != HostPlatform::Windows
                && self
                    .file_at(&self.normalize_path(path))
                    .is_some_and(|file| file.posix_mode & 0o200 == 0))
    }

    fn content_read_protected_path(&self, path: &str) -> bool {
        self.parent_search_denied(path)
            || (self.platform != HostPlatform::Windows
                && self
                    .file_at(&self.normalize_path(path))
                    .is_some_and(|file| file.posix_mode & 0o400 == 0))
    }

    /// Returns logical disk usage, including baseline files.
    #[must_use]
    pub fn virtual_volume(&self) -> VirtualVolume {
        VirtualVolume {
            capacity_bytes: self.limits.max_virtual_volume_bytes,
            used_bytes: u64::try_from(self.volume_used_bytes).unwrap_or(u64::MAX),
        }
    }

    pub fn remove_virtual_file(&mut self, path: &str) -> bool {
        self.delete_file(path, Engine::Runbox, 0)
    }

    /// Creates a second directory entry for the same virtual file.
    ///
    /// Hard links share file identity, content, and metadata. Linking an
    /// already-retained file consumes no additional file or byte quota;
    /// linking a baseline file promotes its identity under the normal quotas.
    ///
    /// # Errors
    ///
    /// Returns access, path-type, file-count, byte, or analysis-limit errors.
    /// Returns [`HostError::AlreadyExists`] when the destination is occupied.
    pub fn create_hard_link(&mut self, source: &str, destination: &str) -> Result<bool, HostError> {
        self.create_hard_link_from(source, destination, Engine::Runbox, 0)
    }

    pub(crate) fn create_hard_link_from(
        &mut self,
        source: &str,
        destination: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        if self.parent_is_file(source) || self.parent_is_file(destination) {
            return Err(HostError::NotDirectory);
        }
        let source_key = self.normalize_path(source);
        let destination_key = self.normalize_path(destination);
        let Some(source_file) = self.file_at(&source_key) else {
            return Ok(false);
        };
        let file_id = source_file.id;
        let source_baseline = source_file.baseline;
        if self.directories.contains_key(&destination_key) {
            return Err(HostError::IsDirectory);
        }
        if self.is_file_path(&destination_key) {
            return Err(HostError::AlreadyExists);
        }
        if self.parent_search_denied(source)
            || self.parent_search_denied(destination)
            || self.parent_write_denied(destination)
        {
            return Err(HostError::AccessDenied);
        }
        if let Some(parent) = self.parent_directory_key(&destination_key) {
            if !self.directories.contains_key(&parent) {
                return Ok(false);
            }
        }
        let hard_link_count = self
            .file_ids_by_path
            .len()
            .saturating_sub(self.file_links_by_id.len());
        if hard_link_count >= self.limits.max_virtual_hard_links {
            self.record_limit(engine, depth, "virtual hard-link limit reached");
            return Err(HostError::HardLinkLimit);
        }
        let promoted_len = if source_baseline {
            if self.retained_file_count >= self.limits.max_virtual_files {
                self.record_limit(engine, depth, "virtual file limit reached");
                return Err(HostError::FileLimit);
            }
            self.reserve_baseline_promotion(&source_key, engine, depth)?
        } else {
            0
        };
        let display = self.display_path(&display_path_for(self.platform, destination));
        self.file_links_by_id
            .entry(file_id)
            .or_default()
            .insert(destination_key.clone());
        self.file_ids_by_path
            .insert(destination_key.clone(), file_id);
        self.file_display_paths_by_path
            .insert(destination_key.clone(), display);
        if source_baseline {
            self.file_at_mut(&source_key)
                .expect("source file remains linked")
                .baseline = false;
            self.retained_file_count += 1;
            self.retained_file_bytes += promoted_len;
        }
        self.mark_parent_directory_modified(&destination_key);
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileWrite,
                format!("created hard link {destination_key}"),
            )
            .with_data("path", destination_key)
            .with_data("source", source_key),
        );
        Ok(true)
    }

    fn parent_directory_key(&self, path: &str) -> Option<String> {
        let separator = self.path_separator();
        let (parent, _) = path.rsplit_once(separator)?;
        if self.platform == HostPlatform::Windows && parent.ends_with(':') {
            Some(format!("{parent}{separator}"))
        } else if parent.is_empty() {
            Some(separator.to_string())
        } else {
            Some(parent.to_owned())
        }
    }

    /// Add a directory to the virtual filesystem.
    ///
    /// # Errors
    ///
    /// Returns a host resource-limit error when the environment cannot accept the entry.
    pub fn add_virtual_directory(&mut self, path: &str) -> Result<(), HostError> {
        self.create_directory(path, Engine::Runbox, 0)
    }

    pub fn remove_virtual_directory(&mut self, path: &str, recurse: bool) -> bool {
        self.delete_directory(path, recurse, Engine::Runbox, 0)
    }

    /// Add an executable to the virtual filesystem.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::FileLimit`] when the file count limit is reached,
    /// or [`HostError::DiskFull`] when a baseline file cannot be promoted.
    pub fn add_virtual_executable(&mut self, path: &str) -> Result<(), HostError> {
        self.register_executable(path, Engine::Runbox, 0)
    }

    pub fn remove_virtual_executable(&mut self, path: &str) -> bool {
        self.delete_file(path, Engine::Runbox, 0)
    }

    /// Returns borrowed contents, materializing them until the file changes or
    /// the host is dropped. Use [`Self::virtual_file_content_range`] for a
    /// bounded read that does not retain a whole-file decompression.
    ///
    /// # Panics
    ///
    /// Panics if the file cannot be decompressed or allocated.
    #[must_use]
    pub fn virtual_file(&self, path: &str) -> Option<&[u8]> {
        self.file_at(&self.normalize_path(path)).map(|file| {
            file.borrowed_bytes()
                .expect("virtual file decompression failed")
        })
    }

    #[must_use]
    pub fn virtual_executable_paths(&self) -> Vec<String> {
        self.file_ids_by_path
            .iter()
            .filter(|(_, id)| {
                self.file_paths_by_id
                    .get(id)
                    .and_then(|canonical| self.files.get(canonical))
                    .is_some_and(|file| file.executable)
            })
            .map(|(path, _)| path.clone())
            .collect()
    }

    #[must_use]
    pub fn latest_network_activity_id(&self) -> Option<usize> {
        (!self.network_activity.is_empty()).then_some(self.network_activity.len())
    }

    pub fn set_environment_variable(&mut self, name: &str, value: &str) {
        self.set_environment(name, value);
    }

    pub fn remove_environment_variable(&mut self, name: &str) -> bool {
        self.remove_environment(name)
    }

    #[must_use]
    pub fn environment_variable(&self, name: &str) -> Option<&str> {
        self.environment(name)
    }

    pub fn set_registry_value(&mut self, path: &str, value: &str) {
        self.write_registry(path, value, Engine::Runbox, 0);
    }

    pub fn remove_registry_value(&mut self, path: &str, recurse: bool) -> usize {
        self.delete_registry(path, recurse, Engine::Runbox, 0)
    }

    #[must_use]
    pub fn registry_value(&self, path: &str) -> Option<&str> {
        self.registry
            .get(&path.to_ascii_lowercase())
            .map(String::as_str)
    }

    fn record_limit(&mut self, engine: Engine, depth: usize, message: impl Into<String>) {
        self.limits_reached += 1;
        self.emit(TraceEvent::new(
            depth,
            engine,
            EventKind::LimitReached,
            message,
        ));
    }

    fn record_evidence_limit(&mut self, depth: usize) {
        if self
            .retention_limits_reached
            .insert(RetentionLimit::Evidence)
        {
            self.record_limit(Engine::Runbox, depth, "evidence budget exhausted");
            self.push_bounded_warning("evidence budget exhausted".into());
        }
    }

    fn push_bounded_warning(&mut self, warning: String) {
        if self.warnings.contains(&warning) {
            return;
        }
        if self.warnings.len() >= self.limits.max_warnings {
            if self
                .retention_limits_reached
                .insert(RetentionLimit::Warning)
            {
                self.limits_reached += 1;
            }
            return;
        }
        self.warnings.push(warning);
    }

    fn push_causal_edge(&mut self, edge: CausalEdge) {
        if self.causal_edges.contains(&edge) {
            return;
        }
        if self.causal_edges.len() >= self.limits.max_causal_edges {
            if self
                .retention_limits_reached
                .insert(RetentionLimit::CausalEdge)
            {
                self.limits_reached += 1;
                self.push_bounded_warning("causal edge limit reached".into());
            }
            return;
        }
        self.causal_edges.push(edge);
    }

    fn process_file_path(&self, intent: &ProcessIntent) -> Option<String> {
        let direct = self.normalize_path(&intent.program);
        if self.is_file_path(&direct) {
            return Some(direct);
        }
        if intent.current_directory.is_empty()
            || intent.program.starts_with(['/', '\\'])
            || intent
                .program
                .as_bytes()
                .get(1)
                .is_some_and(|separator| *separator == b':')
        {
            return None;
        }
        let candidate = format!(
            "{}{}{}",
            intent.current_directory.trim_end_matches(['/', '\\']),
            self.path_separator(),
            intent.program
        );
        let normalized = self.normalize_path(&candidate);
        self.is_file_path(&normalized).then_some(normalized)
    }

    fn display_path(&self, path: &str) -> String {
        let display = display_path_for(self.platform, path);
        let separator = self.path_separator();
        let Some((parent, name)) = display.rsplit_once(separator) else {
            return display;
        };
        let parent = if parent.is_empty() {
            separator.to_string()
        } else if self.platform == HostPlatform::Windows && parent.ends_with(':') {
            format!("{parent}{separator}")
        } else {
            parent.to_owned()
        };
        self.directories
            .get(&self.normalize_path(&parent))
            .map_or(display.clone(), |directory| {
                format!(
                    "{}{separator}{name}",
                    directory.display_path.trim_end_matches(separator)
                )
            })
    }

    fn remember_parent_directory(&mut self, current: &mut String) {
        let key = self.normalize_path(current);
        let is_new = !self.directories.contains_key(&key);
        let now = self.virtual_time().unix_millis;
        let directory = self
            .directories
            .entry(key.clone())
            .or_insert_with(|| VirtualDirectory {
                baseline: false,
                display_path: current.clone(),
                attributes: VirtualDirectoryAttributes::default(),
                posix_mode: 0o755,
                timestamps: VirtualTimestamps::at(now),
            });
        current.clone_from(&directory.display_path);
        if is_new {
            self.mark_parent_directory_modified(&key);
        }
    }

    fn mark_parent_directory_modified(&mut self, path: &str) {
        let separator = self.path_separator();
        let Some((parent, _)) = path.rsplit_once(separator) else {
            return;
        };
        let parent = if parent.is_empty() {
            separator.to_string()
        } else if self.platform == HostPlatform::Windows && parent.ends_with(':') {
            format!("{parent}{separator}")
        } else {
            parent.to_owned()
        };
        let key = self.normalize_path(&parent);
        let now = self.virtual_time().unix_millis;
        if let Some(directory) = self.directories.get_mut(&key) {
            if directory.timestamps.modified_millis != now {
                directory.timestamps.modified_millis = now;
                directory.baseline = false;
            }
        }
    }

    fn ensure_parent_directories(&mut self, path: &str) {
        let separator = self.path_separator();
        let Some((parent, _)) = path.rsplit_once(separator) else {
            return;
        };
        if matches!(self.platform, HostPlatform::MacOs | HostPlatform::Linux) {
            let mut current = String::from(if parent.starts_with('/') { "/" } else { "" });
            for part in parent.split('/').filter(|part| !part.is_empty()) {
                if !current.is_empty() && !current.ends_with('/') {
                    current.push('/');
                }
                current.push_str(part);
                if part != ".." {
                    self.remember_parent_directory(&mut current);
                }
            }
            return;
        }
        let mut current = String::new();
        for (index, part) in parent.split('\\').enumerate() {
            if index == 0 {
                current.push_str(part);
                current.push('\\');
                if let Some(root) = self.directories.get(&self.normalize_path(&current)) {
                    current.clone_from(&root.display_path);
                }
            } else if !part.is_empty() {
                if !current.ends_with('\\') {
                    current.push('\\');
                }
                current.push_str(part);
                self.remember_parent_directory(&mut current);
            }
        }
    }

    /// Check that a baseline file's existing bytes fit the reportable budget
    /// before it is promoted. Promotion never truncates baseline content; when
    /// it does not fit, the operation is rejected and the file stays baseline.
    fn reserve_baseline_promotion(
        &mut self,
        normalized: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<usize, HostError> {
        let Some(baseline_len) = self
            .file_at(normalized)
            .filter(|file| file.baseline)
            .map(|file| file.content.len())
        else {
            return Ok(0);
        };
        if self.retained_file_bytes.saturating_add(baseline_len)
            > self.limits.max_total_virtual_file_bytes
        {
            self.record_limit(
                engine,
                depth,
                format!("baseline file {normalized} exceeds the remaining virtual file budget"),
            );
            return Err(HostError::DiskFull);
        }
        Ok(baseline_len)
    }

    fn volume_after_write(
        &mut self,
        old_len: usize,
        new_len: usize,
        engine: Engine,
        depth: usize,
    ) -> Result<usize, HostError> {
        let without_target = self.volume_used_bytes - old_len;
        if let Some(used) = without_target.checked_add(new_len).filter(|&used| {
            u64::try_from(used).unwrap_or(u64::MAX) <= self.limits.max_virtual_volume_bytes
                || used <= self.volume_used_bytes
        }) {
            Ok(used)
        } else {
            self.record_limit(engine, depth, "virtual volume capacity exceeded");
            Err(HostError::DiskFull)
        }
    }

    fn allocate_file_id(
        &mut self,
        engine: Engine,
        depth: usize,
    ) -> Result<VirtualFileId, HostError> {
        let Some(next) = self.next_file_id.checked_add(1) else {
            self.record_limit(engine, depth, "virtual file identities exhausted");
            return Err(HostError::FileLimit);
        };
        let id = VirtualFileId(self.next_file_id);
        self.next_file_id = next;
        Ok(id)
    }

    /// Append an event to the trace, returning its index when it was retained.
    fn emit_retained(&mut self, mut event: TraceEvent) -> Option<usize> {
        self.event_log.push(event.clone());
        if self.trace.len() >= self.limits.max_trace_events {
            if self.retention_limits_reached.insert(RetentionLimit::Trace) {
                self.limits_reached += 1;
                self.push_bounded_warning("trace event limit reached".into());
            }
            return None;
        }
        event.sequence = self.trace.len() + 1;
        self.trace.push(event);
        Some(self.trace.len() - 1)
    }
}

enum WriteInspection {
    None,
    Input,
    Staged(Vec<u8>, memory::MemoryReservation),
}

impl VirtualHost {
    fn prepare_write_inspection(
        &mut self,
        path: &str,
        bytes: &[u8],
        append: bool,
        new_len: usize,
        engine: Engine,
        depth: usize,
    ) -> Result<WriteInspection, HostError> {
        let existing = append.then(|| self.file_at(path)).flatten();
        let old_prefix = existing.map_or(&[][..], |file| file.prefix.as_slice());
        let mut prefix = [0; 4];
        let old_prefix_len = old_prefix.len().min(prefix.len());
        prefix[..old_prefix_len].copy_from_slice(&old_prefix[..old_prefix_len]);
        let added = bytes.len().min(prefix.len() - old_prefix_len);
        prefix[old_prefix_len..old_prefix_len + added].copy_from_slice(&bytes[..added]);
        let needs_inspection = probe_format(&prefix[..old_prefix_len + added]).is_some()
            || path
                .rsplit_once('.')
                .is_some_and(|(_, extension)| script_extension_supported(extension));
        let Some(file) = existing.filter(|file| needs_inspection && !file.content.is_empty())
        else {
            return Ok(if needs_inspection {
                WriteInspection::Input
            } else {
                WriteInspection::None
            });
        };
        let Ok(reservation) = self.memory_budget.reserve(new_len) else {
            self.record_limit(engine, depth, "file write exceeds accounted memory limit");
            return Err(HostError::MemoryLimit);
        };
        let mut staged =
            match file
                .content
                .read_range_with_budget(0, usize::MAX, Some(&self.memory_budget))
            {
                Ok(staged) => staged,
                Err(content::ContentStoreError::MemoryLimit) => {
                    self.record_limit(engine, depth, "file write exceeds accounted memory limit");
                    return Err(HostError::MemoryLimit);
                }
                Err(error) => return Err(error.into()),
            };
        staged
            .try_reserve_exact(bytes.len())
            .map_err(|_| content::ContentStoreError::Allocation)?;
        staged.extend_from_slice(bytes);
        Ok(WriteInspection::Staged(staged, reservation))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn write_file_internal(
        &mut self,
        path: &str,
        bytes: &[u8],
        append: bool,
        engine: Engine,
        depth: usize,
        existing_handle: bool,
    ) -> Result<(), HostError> {
        if !existing_handle && self.parent_is_file(path) {
            return Err(HostError::NotDirectory);
        }
        if !existing_handle
            && (self.content_write_protected_path(path)
                || (!self.is_file_path(&self.normalize_path(path))
                    && self.parent_write_denied(path)))
        {
            return Err(HostError::AccessDenied);
        }
        let normalized = self.normalize_path(path);
        if self.directories.contains_key(&normalized) {
            return Err(HostError::IsDirectory);
        }
        let existing_id = self.file_ids_by_path.get(&normalized).copied();
        let consumes_slot = self.file_at(&normalized).is_none_or(|file| file.baseline);
        if consumes_slot && self.retained_file_count >= self.limits.max_virtual_files {
            self.record_limit(engine, depth, "virtual file limit reached");
            return Err(HostError::FileLimit);
        }

        let existing = self.file_at(&normalized);
        let prune_replaced =
            !append && existing.is_some_and(|file| file.content.has_shared_chunks());
        let retained_without_target = self.retained_file_bytes.saturating_sub(
            existing
                .filter(|file| !file.baseline)
                .map_or(0, |file| file.content.len()),
        );
        let previous_len = if append {
            existing.map_or(0, |file| file.content.len())
        } else {
            0
        };
        let total_remaining = self
            .limits
            .max_total_virtual_file_bytes
            .saturating_sub(retained_without_target);
        let Some(new_len) = previous_len.checked_add(bytes.len()).filter(|&length| {
            length <= self.limits.max_artifact_bytes && length <= total_remaining
        }) else {
            self.record_limit(
                engine,
                depth,
                format!("virtual file {normalized} exceeds the remaining virtual file budget"),
            );
            return Err(HostError::DiskFull);
        };
        let old_len = existing.map_or(0, |file| file.content.len());
        let volume_used = self.volume_after_write(old_len, new_len, engine, depth)?;
        let inspection_stage =
            self.prepare_write_inspection(&normalized, bytes, append, new_len, engine, depth)?;
        let new_id = existing_id
            .is_none()
            .then(|| self.allocate_file_id(engine, depth))
            .transpose()?;
        let storage_key = existing_id
            .and_then(|id| self.file_paths_by_id.get(&id).cloned())
            .unwrap_or_else(|| normalized.clone());
        let display = self.display_path(&display_path_for(self.platform, path));
        self.ensure_parent_directories(&display);
        let now = self.virtual_time().unix_millis;
        if let Some(id) = new_id {
            self.files.insert(
                storage_key.clone(),
                VirtualFile::new(id, Vec::new(), false, false, display.clone(), now),
            );
            self.file_paths_by_id.insert(id, normalized.clone());
            self.file_links_by_id
                .entry(id)
                .or_default()
                .insert(normalized.clone());
            self.file_ids_by_path.insert(normalized.clone(), id);
            self.file_display_paths_by_path
                .insert(normalized.clone(), display);
        }
        let file = self.files.get_mut(&storage_key).expect("file data exists");
        file.baseline = false;
        file.timestamps.modified_millis = now;
        if !append {
            file.content = content::ContentBuilder::new(true);
            file.prefix.clear();
            file.truncated = false;
            file.binary_inspection_sha256 = None;
            file.script_signature_sha256 = None;
        }
        file.borrowed_bytes.take();
        file.prefix
            .extend(bytes.iter().copied().take(4 - file.prefix.len()));
        file.content.append_shared(bytes, &mut self.live_chunks);
        let final_sha256 = file.sha256();
        let inspection_bytes = match &inspection_stage {
            WriteInspection::None => None,
            WriteInspection::Input => Some(bytes),
            WriteInspection::Staged(staged, _reservation) => Some(staged.as_slice()),
        };
        if prune_replaced {
            self.live_chunks.prune();
        }
        self.retained_file_count += usize::from(consumes_slot);
        self.retained_file_bytes = retained_without_target + new_len;
        self.volume_used_bytes = volume_used;
        if new_id.is_some() {
            self.mark_parent_directory_modified(&normalized);
        }
        let binary_inspection_sha256 = inspection_bytes
            .and_then(|bytes| self.inspect_binary_bytes(&normalized, bytes, engine, depth));
        let script_signature_sha256 = inspection_bytes.and_then(|bytes| {
            self.inspect_script_signature_bytes(&normalized, bytes, engine, depth)
        });
        if let Some(file) = self.files.get_mut(&storage_key) {
            file.binary_inspection_sha256 =
                binary_inspection_sha256.filter(|sha256| sha256 == &final_sha256);
            file.script_signature_sha256 =
                script_signature_sha256.filter(|sha256| sha256 == &final_sha256);
        }
        self.add_observable(Observable {
            kind: ObservableKind::FilePath,
            value: normalized.clone(),
            source: format!("{engine:?} file write"),
            depth,
        });
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileWrite,
                format!("wrote virtual file {normalized}"),
            )
            .with_data("path", &normalized)
            .with_data("bytes", bytes.len().to_string())
            .with_data("append", append.to_string())
            .with_data("sha256", final_sha256),
        );
        Ok(())
    }
}

impl VirtualHost {
    #[allow(clippy::too_many_lines)]
    fn delete_file_internal(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
        force: bool,
    ) -> Result<bool, HostError> {
        if self.parent_search_denied(path)
            || self.parent_write_denied(path)
            || (!force && self.write_protected_path(path))
        {
            return Ok(false);
        }
        let normalized = self.normalize_path(path);
        if self.evidence.is_exhausted() {
            self.record_evidence_limit(depth);
            return Ok(false);
        }
        let removed_file = self.file_at(&normalized).cloned();
        let content_id = if let Some(file) = &removed_file {
            let (bytes, _reservation) =
                match virtual_host::read_file_staging(file, &self.memory_budget) {
                    Ok(staging) => staging,
                    Err(content::ContentStoreError::MemoryLimit) => {
                        self.record_limit(
                            engine,
                            depth,
                            "file deletion exceeds accounted memory limit",
                        );
                        return Err(HostError::MemoryLimit);
                    }
                    Err(error) => return Err(error.into()),
                };
            if let Ok(id) = self.evidence.retain(&bytes) {
                Some(id)
            } else {
                self.record_evidence_limit(depth);
                return Ok(false);
            }
        } else {
            None
        };
        let mut removed_data = None;
        if let Some(file) = &removed_file {
            let canonical_path = self
                .file_paths_by_id
                .get(&file.id)
                .cloned()
                .expect("linked file has storage path");
            let paths = self
                .file_links_by_id
                .get_mut(&file.id)
                .expect("live file has links");
            paths.remove(&normalized);
            let last_link = paths.is_empty();
            if last_link {
                self.file_links_by_id.remove(&file.id);
                self.file_paths_by_id.remove(&file.id);
            } else if canonical_path == normalized {
                let new_canonical = paths.iter().next().expect("remaining link").clone();
                let data = self
                    .files
                    .remove(&canonical_path)
                    .expect("file data exists");
                self.files.insert(new_canonical.clone(), data);
                self.file_paths_by_id.insert(file.id, new_canonical);
            }
            self.file_ids_by_path.remove(&normalized);
            self.file_display_paths_by_path.remove(&normalized);
            if last_link {
                removed_data = self.files.remove(&canonical_path);
            }
            if last_link && self.open_file_counts.contains_key(&file.id) {
                if let Some(id) = content_id {
                    self.orphaned_file_content.insert(
                        file.id,
                        OrphanedFile {
                            content_id: id,
                            path: normalized.clone(),
                            size: file.content.len(),
                        },
                    );
                }
            }
            if last_link {
                self.volume_used_bytes -= file.content.len();
                if !file.baseline {
                    self.retained_file_count -= 1;
                    self.retained_file_bytes -= file.content.len();
                }
            }
            self.deleted_files.push(DeletedFile {
                id: self.deleted_files.len() + 1,
                path: normalized.clone(),
                size: file.content.len(),
                sha256: file.sha256(),
                executable: file.executable,
                timestamps: file.timestamps,
                attributes: file.attributes,
                posix_mode: Some(file.posix_mode),
            });
            if let Some(content_id) = content_id {
                self.deleted_file_content.push(content_id);
            }
        }
        let removed = removed_file.is_some();
        if removed {
            self.mark_parent_directory_modified(&normalized);
        }
        let prune_removed = removed_data
            .as_ref()
            .is_some_and(|file| file.content.has_shared_chunks());
        drop(removed_data);
        drop(removed_file);
        if prune_removed {
            self.live_chunks.prune();
        }
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileDelete,
                format!("deleted virtual file {normalized}"),
            )
            .with_data("found", removed.to_string()),
        );
        if self.evidence.is_exhausted() {
            self.record_evidence_limit(depth);
        }
        Ok(removed)
    }
}

#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[must_use]
fn extract_url_host(url: &str) -> Option<String> {
    let (_, remainder) = url.split_once("://")?;
    let authority = remainder.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?.split(':').next()?;
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

#[cfg(test)]
mod tests;
