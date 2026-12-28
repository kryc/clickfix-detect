use binary_inspector::{
    inspect as inspect_binary, probe_format, BinaryInspection, BinaryInspectionLimits,
};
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
pub mod event_log;
pub mod evidence;
mod network;
pub mod pattern;
pub mod permissions;
pub mod process;
pub mod windows;

pub use binary_inspector::{
    BinaryFormat, BinaryHardening, BinaryImport, BinaryIndicator, BinaryIndicatorKind, BinaryKind,
    BinarySection, InspectionStatus,
};
pub use network::{NetworkPolicy, NetworkResponder};
pub use process::{ProcessId, ProcessRecord, ProcessState};
pub use script_signature_inspector::{
    extension_supported as script_signature_extension_supported,
    inspect as inspect_script_signature, ScriptEncoding, ScriptSignatureInspection,
    ScriptSignatureLimits, ScriptSignatureStatus, ScriptSigner, ScriptTimestamp,
    SignatureBlockStyle,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AnalysisLimits {
    pub max_input_bytes: usize,
    pub max_steps: usize,
    pub max_execution_steps: Option<usize>,
    pub max_depth: usize,
    pub max_loop_iterations: usize,
    pub max_decode_passes: usize,
    pub max_child_processes: usize,
    pub max_process_records: usize,
    pub max_artifact_bytes: usize,
    pub max_artifacts: usize,
    pub max_total_artifact_bytes: usize,
    pub max_total_evidence_bytes: usize,
    pub max_virtual_files: usize,
    pub max_open_virtual_files: usize,
    pub max_total_virtual_file_bytes: usize,
    pub max_virtual_volume_bytes: u64,
    pub max_binary_inspections: usize,
    pub max_binary_inspection_bytes: usize,
    pub max_script_signature_inspections: usize,
    pub max_script_signature_bytes: usize,
    pub max_causal_edges: usize,
    pub max_trace_events: usize,
    pub max_event_subscribers: usize,
    pub max_event_subscriber_queue: usize,
    #[serde(alias = "max_iocs")]
    pub max_observables: usize,
    pub max_warnings: usize,
}

impl Default for AnalysisLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 1024 * 1024,
            max_steps: 20_000,
            max_execution_steps: None,
            max_depth: 12,
            max_loop_iterations: 1_000,
            max_decode_passes: 12,
            max_child_processes: 64,
            max_process_records: 4_096,
            max_artifact_bytes: 4 * 1024 * 1024,
            max_artifacts: 256,
            max_total_artifact_bytes: 16 * 1024 * 1024,
            max_total_evidence_bytes: 16 * 1024 * 1024,
            max_virtual_files: 1_024,
            max_open_virtual_files: 1_024,
            max_total_virtual_file_bytes: 16 * 1024 * 1024,
            max_virtual_volume_bytes: u64::MAX,
            max_binary_inspections: 64,
            max_binary_inspection_bytes: 8 * 1024 * 1024,
            max_script_signature_inspections: 128,
            max_script_signature_bytes: 8 * 1024 * 1024,
            max_causal_edges: 4_096,
            max_trace_events: 50_000,
            max_event_subscribers: 16,
            max_event_subscriber_queue: 1_024,
            max_observables: 4_096,
            max_warnings: 1_024,
        }
    }
}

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
#[derive(Default)]
pub enum HostPlatform {
    #[default]
    Windows,
    MacOs,
    Linux,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClockSource {
    #[default]
    Deterministic,
    Host,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RandomSource {
    #[default]
    Deterministic,
    Host,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualTime {
    pub unix_millis: i64,
    pub iso8601: String,
    pub windows_date: String,
    pub windows_time: String,
}

impl VirtualTime {
    #[must_use]
    pub fn deterministic() -> Self {
        Self {
            unix_millis: 1_704_067_200_000,
            iso8601: "2024-01-01T00:00:00Z".into(),
            windows_date: "Mon 01/01/2024".into(),
            windows_time: "00:00:00.00".into(),
        }
    }

    fn host() -> Self {
        let now = chrono::Utc::now();
        Self {
            unix_millis: now.timestamp_millis(),
            iso8601: now.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            windows_date: now.format("%a %m/%d/%Y").to_string(),
            windows_time: format!(
                "{}.{:02}",
                now.format("%H:%M:%S"),
                now.timestamp_subsec_millis() / 10
            ),
        }
    }
}

/// Platform and resource settings for a Runbox instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RunboxProfile {
    pub platform: HostPlatform,
    pub limits: AnalysisLimits,
    pub clock: ClockSource,
    pub randomness: RandomSource,
    /// Environment overrides; `None` removes a preset variable.
    pub environment: BTreeMap<String, Option<String>>,
}

impl Default for RunboxProfile {
    fn default() -> Self {
        Self::windows()
    }
}

impl RunboxProfile {
    #[must_use]
    pub fn windows() -> Self {
        Self {
            platform: HostPlatform::Windows,
            limits: AnalysisLimits::default(),
            clock: ClockSource::Deterministic,
            randomness: RandomSource::Deterministic,
            environment: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn macos() -> Self {
        Self {
            platform: HostPlatform::MacOs,
            limits: AnalysisLimits::default(),
            clock: ClockSource::Deterministic,
            randomness: RandomSource::Deterministic,
            environment: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn linux() -> Self {
        Self {
            platform: HostPlatform::Linux,
            limits: AnalysisLimits::default(),
            clock: ClockSource::Deterministic,
            randomness: RandomSource::Deterministic,
            environment: BTreeMap::new(),
        }
    }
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

/// Metadata for a file retained after its removal from the virtual filesystem.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeletedFile {
    pub id: usize,
    pub path: String,
    pub size: usize,
    pub sha256: String,
    pub executable: bool,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkIntent {
    pub method: String,
    pub url: String,
    pub origin: String,
    pub depth: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkRequest {
    pub method: String,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub origin: String,
    pub depth: usize,
}

impl From<NetworkRequest> for NetworkIntent {
    fn from(request: NetworkRequest) -> Self {
        Self {
            method: request.method,
            url: request.url,
            origin: request.origin,
            depth: request.depth,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkOutcome {
    Attempted,
    Blocked,
    Fixture,
    Responded,
    Fetched,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkActivity {
    pub method: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirect_urls: Vec<String>,
    pub origin: String,
    pub depth: usize,
    pub outcome: NetworkOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl NetworkResponse {
    #[must_use]
    pub fn text(body: impl Into<String>) -> Self {
        Self {
            status: 200,
            headers: BTreeMap::from([("content-type".into(), "text/plain; charset=utf-8".into())]),
            body: body.into().into_bytes(),
        }
    }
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
    #[error("child process limit reached")]
    ChildProcessLimit,
    #[error("process record limit reached")]
    ProcessRecordLimit,
    #[error("host randomness unavailable")]
    RandomUnavailable,
    #[error("evidence budget exhausted")]
    EvidenceLimit,
    #[error(transparent)]
    ContentStorage(#[from] content::ContentStoreError),
}

pub trait Host {
    fn limits(&self) -> &AnalysisLimits;

    #[must_use]
    fn virtual_time(&self) -> VirtualTime {
        VirtualTime::deterministic()
    }

    /// Return host randomness when enabled, or `None` for deterministic models.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::RandomUnavailable`] if the enabled source fails.
    fn host_random_u64(&self) -> Result<Option<u64>, HostError> {
        Ok(None)
    }

    /// Starts an execution scope, nesting within any existing scope.
    fn begin_execution(&mut self) {}

    /// Ends an execution scope started with [`Host::begin_execution`].
    fn end_execution(&mut self) {}

    /// Checks the configured input size before parsing or emulation.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InputLimit`] when `length` exceeds the limit.
    fn check_input_size(
        &mut self,
        length: usize,
        engine: Engine,
        depth: usize,
    ) -> Result<(), HostError> {
        let limit = self.limits().max_input_bytes;
        if length > limit {
            self.record_resource_limit(engine, depth, "input byte limit reached");
            return Err(HostError::InputLimit { limit });
        }
        Ok(())
    }

    /// Check whether an analysis-wide resource limit has stopped execution.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::EvidenceLimit`] when retained evidence fills its budget.
    fn check_analysis_limit(&self) -> Result<(), HostError> {
        Ok(())
    }

    /// Consume one operation from the analysis budget.
    ///
    /// # Errors
    ///
    /// Returns an error when the step, depth, or evidence budget is exhausted.
    fn consume_step(
        &mut self,
        engine: Engine,
        depth: usize,
        operation: &str,
    ) -> Result<(), HostError>;
    fn emit(&mut self, event: TraceEvent);
    /// Record a resource limit detected by an interpreter before allocation.
    fn record_resource_limit(&mut self, engine: Engine, depth: usize, message: &str) {
        self.emit(TraceEvent::new(
            depth,
            engine,
            EventKind::LimitReached,
            message,
        ));
    }

    fn add_observable(&mut self, observable: Observable);
    fn add_artifact(
        &mut self,
        kind: ArtifactKind,
        name: &str,
        media_type: &str,
        bytes: &[u8],
        depth: usize,
    ) -> usize;

    /// Create or append to a file in the virtual filesystem.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::FileLimit`] when no additional virtual file can be
    /// created, or [`HostError::DiskFull`] if the complete write exceeds a
    /// virtual-file byte limit. Failed writes leave file contents unchanged.
    fn write_file(
        &mut self,
        path: &str,
        bytes: &[u8],
        append: bool,
        engine: Engine,
        depth: usize,
    ) -> Result<(), HostError>;
    /// Writes a virtual file and records typed causal edges from its sources.
    ///
    /// # Errors
    ///
    /// Returns the same virtual-host limit errors as [`Host::write_file`].
    #[allow(clippy::too_many_arguments)]
    fn write_file_from(
        &mut self,
        path: &str,
        bytes: &[u8],
        append: bool,
        engine: Engine,
        depth: usize,
        sources: &[CausalEntity],
        relation: CausalRelation,
    ) -> Result<(), HostError> {
        self.write_file(path, bytes, append, engine, depth)?;
        let target = CausalEntity::VirtualFile { path: path.into() };
        for source in sources {
            self.add_causal_edge(CausalEdge {
                from: source.clone(),
                to: target.clone(),
                relation,
                depth,
            });
        }
        Ok(())
    }
    fn read_file(&mut self, path: &str, engine: Engine, depth: usize) -> Option<Vec<u8>>;

    /// Reads a virtual file, distinguishing access errors from missing files.
    ///
    /// # Errors
    ///
    /// Returns an access, resource, or content-storage error when a read fails.
    fn try_read_file(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<Option<Vec<u8>>, HostError> {
        Ok(self.read_file(path, engine, depth))
    }

    /// Open a stable read handle, or return `None` if unavailable.
    ///
    /// # Errors
    ///
    /// Returns a host resource-limit error when opening fails.
    fn lease_virtual_file_read(
        &mut self,
        _path: &str,
        _create: bool,
        _engine: Engine,
        _depth: usize,
    ) -> Result<Option<VirtualReadLease>, HostError> {
        Ok(None)
    }

    /// Return the current length of the file referenced by a read handle.
    fn virtual_read_handle_size(&self, _handle: VirtualReadHandle) -> Option<usize> {
        None
    }

    /// Return the number of open virtual file handles, when available.
    fn open_virtual_file_count(&self) -> Option<usize> {
        None
    }

    /// Read bytes from a stable handle, advancing its position.
    ///
    /// # Errors
    ///
    /// Returns a content-storage error when reading fails.
    fn read_virtual_file_handle(
        &mut self,
        _handle: VirtualReadHandle,
        _length: usize,
    ) -> Result<Option<Vec<u8>>, HostError> {
        Ok(None)
    }

    /// Set a read handle's absolute byte position.
    fn seek_virtual_file_handle(&mut self, _handle: VirtualReadHandle, _offset: usize) -> bool {
        false
    }

    /// Release a read handle after its final lease is dropped.
    fn close_virtual_file_handle(&mut self, _handle: VirtualReadHandle) -> bool {
        false
    }

    /// Open a stable write lease, optionally creating or truncating the file.
    ///
    /// # Errors
    ///
    /// Returns host resource-limit errors without truncating on handle exhaustion.
    fn lease_virtual_file_write(
        &mut self,
        _path: &str,
        _append: bool,
        _truncate: bool,
        _create: bool,
        _engine: Engine,
        _depth: usize,
    ) -> Result<Option<VirtualWriteLease>, HostError> {
        Ok(None)
    }

    /// Set a write handle's absolute byte position.
    fn seek_virtual_file_write_handle(
        &mut self,
        _handle: VirtualWriteHandle,
        _offset: usize,
    ) -> bool {
        false
    }

    /// Return whether a write handle belongs to this host and is open.
    fn is_virtual_write_handle_open(&self, _handle: VirtualWriteHandle) -> bool {
        false
    }

    /// Write through a stable handle.
    ///
    /// # Errors
    ///
    /// Returns host resource or storage errors.
    fn write_virtual_file_handle(
        &mut self,
        _handle: VirtualWriteHandle,
        _bytes: &[u8],
        _engine: Engine,
        _depth: usize,
    ) -> Result<bool, HostError> {
        Ok(false)
    }

    /// Release a write handle no longer needed by its final lease.
    fn close_virtual_file_write_handle(&mut self, _handle: VirtualWriteHandle) -> bool {
        false
    }

    fn inspect_script_signature(
        &mut self,
        name: &str,
        bytes: &[u8],
        engine: Engine,
        depth: usize,
    ) -> Option<ScriptSignatureInspection>;
    fn delete_file(&mut self, path: &str, engine: Engine, depth: usize) -> bool;

    /// Delete a file, distinguishing access errors from missing files.
    ///
    /// # Errors
    ///
    /// Returns an access error when a parent directory denies removal.
    fn try_delete_file(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        Ok(self.delete_file(path, engine, depth))
    }

    /// Delete a file while overriding its read-only attribute when supported.
    fn delete_file_force(&mut self, path: &str, engine: Engine, depth: usize) -> bool {
        self.delete_file(path, engine, depth)
    }

    /// Moves a virtual file, returning false if the source cannot be moved.
    ///
    /// # Errors
    ///
    /// Returns host resource-limit errors. The default refuses distinct paths;
    /// hosts must override this method to support moves safely.
    fn move_file(
        &mut self,
        source: &str,
        destination: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        Ok(source == destination && self.read_file(source, engine, depth).is_some())
    }

    /// Remove a source after its complete contents have been copied to a
    /// destination as part of a move. Hosts must override this to identify
    /// distinct files safely; the default refuses moves between different paths.
    fn finish_file_move(
        &mut self,
        source: &str,
        destination: &str,
        engine: Engine,
        depth: usize,
    ) -> bool {
        let Some(source_bytes) = self.read_file(source, engine, depth) else {
            return false;
        };
        if self.read_file(destination, engine, depth).as_deref() != Some(source_bytes.as_slice()) {
            return false;
        }
        source == destination
    }

    fn list_files(&mut self, prefix: &str, engine: Engine, depth: usize) -> Vec<String>;
    /// Returns the logical size of a live file when metadata is available.
    fn virtual_file_size(&self, _path: &str) -> Option<usize> {
        None
    }

    /// Returns file attributes if the host supports them.
    fn file_attributes(&self, _path: &str) -> Option<VirtualFileAttributes> {
        None
    }

    /// Returns POSIX file mode bits if the host supports them.
    fn file_mode(&self, _path: &str) -> Option<u16> {
        None
    }

    /// Sets POSIX file mode bits when supported by the host.
    ///
    /// # Errors
    ///
    /// Returns a host resource-limit or invalid-mode error.
    fn set_file_mode(
        &mut self,
        _path: &str,
        _mode: u16,
        _engine: Engine,
        _depth: usize,
    ) -> Result<bool, HostError> {
        Ok(false)
    }

    /// Sets file attributes when supported by the host.
    ///
    /// # Errors
    ///
    /// Returns a host resource-limit error when the operation cannot proceed.
    fn set_file_attributes(
        &mut self,
        _path: &str,
        _attributes: VirtualFileAttributes,
        _engine: Engine,
        _depth: usize,
    ) -> Result<bool, HostError> {
        Ok(false)
    }

    /// Returns virtual volume information when the host exposes it.
    fn virtual_volume(&self) -> Option<VirtualVolume> {
        None
    }

    /// Create a directory in the virtual filesystem.
    ///
    /// # Errors
    ///
    /// Returns a host resource-limit error when the environment cannot accept the entry.
    fn create_directory(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<(), HostError>;
    fn directory_exists(&self, path: &str) -> bool;

    /// Return whether the path's parent directories are searchable.
    fn can_search_path(&self, _path: &str) -> bool {
        true
    }

    /// Check directory access without exposing virtual-host internals.
    ///
    /// # Errors
    ///
    /// Returns an access error when a parent or requested directory permission denies access.
    fn check_directory_access(
        &self,
        path: &str,
        _read: bool,
        _search: bool,
    ) -> Result<bool, HostError> {
        Ok(self.directory_exists(path))
    }

    /// Returns directory attributes if the host supports them.
    fn directory_attributes(&self, _path: &str) -> Option<VirtualDirectoryAttributes> {
        None
    }

    /// Returns POSIX directory mode bits if the host supports them.
    fn directory_mode(&self, _path: &str) -> Option<u16> {
        None
    }

    /// Sets POSIX directory mode bits when supported by the host.
    ///
    /// # Errors
    ///
    /// Returns a host resource-limit or invalid-mode error.
    fn set_directory_mode(
        &mut self,
        _path: &str,
        _mode: u16,
        _engine: Engine,
        _depth: usize,
    ) -> Result<bool, HostError> {
        Ok(false)
    }

    /// Sets directory attributes when supported by the host.
    ///
    /// # Errors
    ///
    /// Returns a host resource-limit error when the operation cannot proceed.
    fn set_directory_attributes(
        &mut self,
        _path: &str,
        _attributes: VirtualDirectoryAttributes,
        _engine: Engine,
        _depth: usize,
    ) -> Result<bool, HostError> {
        Ok(false)
    }

    fn list_directories(&mut self, prefix: &str, engine: Engine, depth: usize) -> Vec<String>;
    fn delete_directory(&mut self, path: &str, recurse: bool, engine: Engine, depth: usize)
        -> bool;

    /// Delete a directory, distinguishing access errors from unsuccessful removal.
    ///
    /// # Errors
    ///
    /// Returns an access error when a directory denies removal.
    fn try_delete_directory(
        &mut self,
        path: &str,
        recurse: bool,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        Ok(self.delete_directory(path, recurse, engine, depth))
    }

    /// Register an executable file in the virtual filesystem.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::FileLimit`] when the virtual file count is reached,
    /// or [`HostError::DiskFull`] when the complete file exceeds a byte limit.
    fn register_executable(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<(), HostError>;
    fn is_executable(&self, path: &str) -> bool;

    /// Return whether the modeled user can execute a file or search a directory.
    fn can_execute_path(&self, path: &str) -> bool {
        self.is_executable(path)
    }

    fn set_environment(&mut self, name: &str, value: &str);
    fn environment(&self, name: &str) -> Option<&str>;
    fn environment_entries(&self) -> Vec<(String, String)>;
    fn remove_environment(&mut self, name: &str) -> bool;
    fn write_registry(&mut self, path: &str, value: &str, engine: Engine, depth: usize);
    fn read_registry(&mut self, path: &str, engine: Engine, depth: usize) -> Option<String>;
    fn list_registry(
        &mut self,
        prefix: &str,
        engine: Engine,
        depth: usize,
    ) -> Vec<(String, String)>;
    fn delete_registry(&mut self, path: &str, recurse: bool, engine: Engine, depth: usize)
        -> usize;
    fn network_intent(&mut self, intent: NetworkIntent);
    fn network_request(&mut self, intent: NetworkIntent) -> Option<NetworkResponse> {
        self.network_intent(intent);
        None
    }
    fn network_request_detailed(&mut self, request: NetworkRequest) -> Option<NetworkResponse> {
        self.network_request(request.into())
    }
    fn latest_network_activity_id(&self) -> Option<usize> {
        None
    }
    fn add_causal_edge(&mut self, edge: CausalEdge);

    /// Queue a process intent for recursive runbox dispatch.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::ChildProcessLimit`] when the configured child
    /// process budget has been exhausted.
    fn process_intent(&mut self, intent: ProcessIntent) -> Result<(), HostError>;

    /// Requests synchronous modeled process execution when the host supports
    /// it, otherwise queues the process intent and returns `None`.
    ///
    /// # Errors
    ///
    /// Returns host resource-limit errors when a request or its synchronous
    /// execution exhausts an analysis budget.
    fn process_request(
        &mut self,
        intent: ProcessIntent,
    ) -> Result<Option<ProcessResult>, HostError> {
        self.process_intent(intent)?;
        Ok(None)
    }

    /// Return the state of a registered process, when available.
    fn process_state(&self, _id: ProcessId) -> Option<ProcessState> {
        None
    }

    fn unsupported(&mut self, engine: Engine, depth: usize, operation: &str);
    fn warning(&mut self, warning: String);
}

/// Runs an operation within an execution scope, closing it on success or error.
///
/// # Errors
///
/// Returns any error from `operation`.
pub fn with_execution<T, E>(
    host: &mut dyn Host,
    operation: impl FnOnce(&mut dyn Host) -> Result<T, E>,
) -> Result<T, E> {
    host.begin_execution();
    let result = operation(host);
    host.end_execution();
    result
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
    environment: BTreeMap<String, String>,
    registry: BTreeMap<String, String>,
    network_responses: BTreeMap<(String, String), NetworkResponse>,
    network_responder: Option<ResponderHandle>,
    default_network_response: Option<NetworkResponse>,
    network_policy: NetworkPolicy,
    network_activity: Vec<NetworkActivity>,
    process_intents: VecDeque<(ProcessId, ProcessIntent)>,
    processes: Vec<ProcessRecord>,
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
                    VirtualFile::new(id, Vec::new(), true, true, display_path_for(platform, path)),
                )
            })
            .collect();
        if platform == HostPlatform::Linux {
            for (path, bytes) in Self::linux_baseline_files() {
                let id = VirtualFileId(next_file_id);
                next_file_id += 1;
                files.insert(
                    normalize_posix_path(path),
                    VirtualFile::new(id, bytes.as_bytes().to_vec(), false, true, path.into()),
                );
            }
        }

        let volume_used_bytes = files.values().map(|file| file.content.len()).sum();
        let file_paths_by_id = files
            .iter()
            .map(|(path, file)| (file.id, path.clone()))
            .collect();
        let evidence = evidence::EvidenceStore::new(
            limits.max_total_evidence_bytes,
            content::ContentStoreConfig::default(),
        );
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
            environment,
            registry: BTreeMap::new(),
            network_responses: BTreeMap::new(),
            network_responder: None,
            default_network_response: None,
            network_policy: NetworkPolicy::default(),
            network_activity: Vec::new(),
            process_intents: VecDeque::new(),
            processes: Vec::new(),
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

    #[must_use]
    pub fn windows_11_directories() -> Vec<&'static str> {
        vec![
            r"C:\",
            r"C:\Program Files",
            r"C:\Program Files\Common Files",
            r"C:\Program Files (x86)",
            r"C:\ProgramData",
            r"C:\Users",
            r"C:\Users\analysis",
            r"C:\Users\analysis\Desktop",
            r"C:\Users\analysis\Documents",
            r"C:\Users\analysis\Downloads",
            r"C:\Users\analysis\OneDrive",
            r"C:\Users\analysis\AppData",
            r"C:\Users\analysis\AppData\Local",
            r"C:\Users\analysis\AppData\Local\Temp",
            r"C:\Users\analysis\AppData\Roaming",
            r"C:\Users\analysis\AppData\Roaming\Microsoft",
            r"C:\Users\analysis\AppData\Roaming\Microsoft\Windows",
            r"C:\Users\analysis\AppData\Roaming\Microsoft\Windows\Start Menu",
            r"C:\Users\analysis\AppData\Roaming\Microsoft\Windows\Start Menu\Programs",
            r"C:\Users\analysis\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
            r"C:\Users\Public",
            r"C:\Windows",
            r"C:\Windows\Microsoft.NET",
            r"C:\Windows\Microsoft.NET\Framework64",
            r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319",
            r"C:\Windows\System32",
            r"C:\Windows\System32\Drivers",
            r"C:\Windows\System32\Drivers\DriverData",
            r"C:\Windows\System32\OpenSSH",
            r"C:\Windows\System32\Tasks",
            r"C:\Windows\System32\Wbem",
            r"C:\Windows\System32\WindowsPowerShell",
            r"C:\Windows\System32\WindowsPowerShell\v1.0",
            r"C:\Windows\SysWOW64",
            r"C:\Windows\Tasks",
            r"C:\Windows\Temp",
        ]
    }

    #[must_use]
    pub fn windows_11_executables() -> Vec<&'static str> {
        vec![
            r"C:\Windows\System32\attrib.exe",
            r"C:\Windows\System32\auditpol.exe",
            r"C:\Windows\System32\bitsadmin.exe",
            r"C:\Windows\System32\certutil.exe",
            r"C:\Windows\System32\chcp.com",
            r"C:\Windows\System32\cmd.exe",
            r"C:\Windows\System32\cmdkey.exe",
            r"C:\Windows\System32\conhost.exe",
            r"C:\Windows\System32\control.exe",
            r"C:\Windows\System32\cscript.exe",
            r"C:\Windows\System32\curl.exe",
            r"C:\Windows\System32\expand.exe",
            r"C:\Windows\System32\extrac32.exe",
            r"C:\Windows\System32\find.exe",
            r"C:\Windows\System32\findstr.exe",
            r"C:\Windows\System32\finger.exe",
            r"C:\Windows\System32\forfiles.exe",
            r"C:\Windows\System32\makecab.exe",
            r"C:\Windows\System32\more.com",
            r"C:\Windows\System32\mshta.exe",
            r"C:\Windows\System32\msiexec.exe",
            r"C:\Windows\System32\netsh.exe",
            r"C:\Windows\System32\reg.exe",
            r"C:\Windows\System32\regsvr32.exe",
            r"C:\Windows\System32\robocopy.exe",
            r"C:\Windows\System32\rundll32.exe",
            r"C:\Windows\System32\sc.exe",
            r"C:\Windows\System32\schtasks.exe",
            r"C:\Windows\System32\sort.exe",
            r"C:\Windows\System32\tar.exe",
            r"C:\Windows\System32\wevtutil.exe",
            r"C:\Windows\System32\where.exe",
            r"C:\Windows\System32\wmic.exe",
            r"C:\Windows\System32\wscript.exe",
            r"C:\Windows\System32\xcopy.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\InstallUtil.exe",
            r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe",
        ]
    }

    #[must_use]
    pub fn windows_11_environment() -> BTreeMap<String, String> {
        [
                ("allusersprofile", r"C:\ProgramData"),
                ("appdata", r"C:\Users\analysis\AppData\Roaming"),
                (
                    "commonprogramfiles",
                    r"C:\Program Files\Common Files",
                ),
                (
                    "commonprogramfiles(x86)",
                    r"C:\Program Files (x86)\Common Files",
                ),
                (
                    "commonprogramw6432",
                    r"C:\Program Files\Common Files",
                ),
                ("computername", "ANALYSIS-HOST"),
                ("comspec", r"C:\Windows\System32\cmd.exe"),
                ("driverdata", r"C:\Windows\System32\Drivers\DriverData"),
                ("homedrive", "C:"),
                ("homepath", r"\Users\analysis"),
                ("localappdata", r"C:\Users\analysis\AppData\Local"),
                ("logonserver", r"\\ANALYSIS-HOST"),
                ("number_of_processors", "8"),
                ("onedrive", r"C:\Users\analysis\OneDrive"),
                ("os", "Windows_NT"),
                (
                    "path",
                    r"C:\Windows\System32;C:\Windows;C:\Windows\System32\Wbem;C:\Windows\System32\WindowsPowerShell\v1.0\;C:\Windows\System32\OpenSSH\",
                ),
                ("pathext", ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC;.CPL"),
                ("processor_architecture", "AMD64"),
                (
                    "processor_identifier",
                    "Intel64 Family 6 Model 158 Stepping 10, GenuineIntel",
                ),
                ("processor_level", "6"),
                ("processor_revision", "9e0a"),
                ("programdata", r"C:\ProgramData"),
                ("programfiles", r"C:\Program Files"),
                ("programfiles(x86)", r"C:\Program Files (x86)"),
                ("programw6432", r"C:\Program Files"),
                ("prompt", "$P$G"),
                (
                    "psmodulepath",
                    r"C:\Users\analysis\Documents\WindowsPowerShell\Modules;C:\Program Files\WindowsPowerShell\Modules;C:\Windows\System32\WindowsPowerShell\v1.0\Modules",
                ),
                ("public", r"C:\Users\Public"),
                ("sessionname", "Console"),
                ("systemdrive", "C:"),
                ("systemroot", r"C:\Windows"),
                ("temp", r"C:\Users\analysis\AppData\Local\Temp"),
                ("tmp", r"C:\Users\analysis\AppData\Local\Temp"),
                ("userdnsdomain", "ANALYSIS.LOCAL"),
                ("userdomain", "ANALYSIS"),
                ("userdomain_roamingprofile", "ANALYSIS"),
                ("username", "analysis"),
                ("userprofile", r"C:\Users\analysis"),
                ("windir", r"C:\Windows"),
            ]
            .into_iter()
            .map(|(name, value)| (name.into(), value.into()))
            .collect()
    }

    #[must_use]
    pub fn macos_directories() -> Vec<&'static str> {
        vec![
            "/",
            "/Applications",
            "/Library",
            "/Library/LaunchAgents",
            "/Library/LaunchDaemons",
            "/System",
            "/System/Library",
            "/Users",
            "/Users/analysis",
            "/Users/analysis/Desktop",
            "/Users/analysis/Documents",
            "/Users/analysis/Downloads",
            "/Users/analysis/Library",
            "/Users/analysis/Library/Application Support",
            "/Users/analysis/Library/Caches",
            "/Users/analysis/Library/LaunchAgents",
            "/Users/analysis/Library/Preferences",
            "/bin",
            "/private",
            "/private/tmp",
            "/tmp",
            "/usr",
            "/usr/bin",
            "/usr/local",
            "/usr/local/bin",
            "/usr/sbin",
            "/var",
            "/var/tmp",
        ]
    }

    #[must_use]
    pub fn macos_executables() -> Vec<&'static str> {
        vec![
            "/bin/bash",
            "/bin/cat",
            "/bin/chmod",
            "/bin/cp",
            "/bin/date",
            "/bin/echo",
            "/bin/kill",
            "/bin/launchctl",
            "/bin/ls",
            "/bin/mkdir",
            "/bin/mv",
            "/bin/pwd",
            "/bin/rm",
            "/bin/sh",
            "/bin/sleep",
            "/bin/test",
            "/bin/zsh",
            "/usr/bin/awk",
            "/usr/bin/base64",
            "/usr/bin/curl",
            "/usr/bin/defaults",
            "/usr/bin/dscl",
            "/usr/bin/env",
            "/usr/bin/find",
            "/usr/bin/grep",
            "/usr/bin/head",
            "/usr/bin/nohup",
            "/usr/bin/open",
            "/usr/bin/osascript",
            "/usr/bin/perl",
            "/usr/bin/python3",
            "/usr/bin/sed",
            "/usr/bin/sort",
            "/usr/bin/sudo",
            "/usr/bin/tail",
            "/usr/bin/tar",
            "/usr/bin/tee",
            "/usr/bin/uname",
            "/usr/bin/wc",
            "/usr/bin/xattr",
            "/usr/bin/security",
            "/usr/bin/setsid",
            "/usr/bin/timeout",
            "/usr/sbin/scutil",
        ]
    }

    #[must_use]
    pub fn macos_environment() -> BTreeMap<String, String> {
        [
            ("HOME", "/Users/analysis"),
            ("LOGNAME", "analysis"),
            ("PATH", "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"),
            ("PWD", "/Users/analysis"),
            ("SHELL", "/bin/zsh"),
            ("SHLVL", "1"),
            ("TMPDIR", "/private/tmp"),
            ("USER", "analysis"),
            ("LANG", "en_US.UTF-8"),
            ("LC_ALL", "en_US.UTF-8"),
            ("HOSTNAME", "analysis-mac"),
            ("TERM", "xterm-256color"),
        ]
        .into_iter()
        .map(|(name, value)| (name.into(), value.into()))
        .collect()
    }

    #[must_use]
    pub fn linux_directories() -> Vec<&'static str> {
        vec![
            "/",
            "/bin",
            "/boot",
            "/dev",
            "/dev/shm",
            "/etc",
            "/etc/cron.d",
            "/etc/cron.daily",
            "/etc/init.d",
            "/etc/systemd",
            "/etc/systemd/system",
            "/home",
            "/home/analysis",
            "/home/analysis/.cache",
            "/home/analysis/.config",
            "/home/analysis/.config/autostart",
            "/home/analysis/.config/systemd",
            "/home/analysis/.config/systemd/user",
            "/home/analysis/.local",
            "/home/analysis/.local/bin",
            "/home/analysis/Downloads",
            "/lib",
            "/lib/systemd",
            "/lib/systemd/system",
            "/opt",
            "/proc",
            "/root",
            "/run",
            "/sbin",
            "/srv",
            "/sys",
            "/tmp",
            "/usr",
            "/usr/bin",
            "/usr/local",
            "/usr/local/bin",
            "/usr/sbin",
            "/var",
            "/var/lib",
            "/var/log",
            "/var/spool",
            "/var/spool/cron",
            "/var/tmp",
        ]
    }

    #[must_use]
    pub fn linux_executables() -> Vec<&'static str> {
        vec![
            "/bin/bash",
            "/bin/cat",
            "/bin/chmod",
            "/bin/chown",
            "/bin/cp",
            "/bin/date",
            "/bin/echo",
            "/bin/kill",
            "/bin/ls",
            "/bin/mkdir",
            "/bin/mv",
            "/bin/pwd",
            "/bin/rm",
            "/bin/sh",
            "/bin/sleep",
            "/bin/systemctl",
            "/bin/tar",
            "/bin/test",
            "/bin/zsh",
            "/usr/bin/apt",
            "/usr/bin/apt-get",
            "/usr/bin/awk",
            "/usr/bin/base64",
            "/usr/bin/crontab",
            "/usr/bin/curl",
            "/usr/bin/dnf",
            "/usr/bin/dpkg",
            "/usr/bin/env",
            "/usr/bin/find",
            "/usr/bin/grep",
            "/usr/bin/head",
            "/usr/bin/id",
            "/usr/bin/nc",
            "/usr/bin/nohup",
            "/usr/bin/perl",
            "/usr/bin/python",
            "/usr/bin/python3",
            "/usr/bin/rpm",
            "/usr/bin/sed",
            "/usr/bin/setsid",
            "/usr/bin/sort",
            "/usr/bin/ssh",
            "/usr/bin/sudo",
            "/usr/bin/systemctl",
            "/usr/bin/tail",
            "/usr/bin/tee",
            "/usr/bin/timeout",
            "/usr/bin/uname",
            "/usr/bin/unzip",
            "/usr/bin/wc",
            "/usr/bin/wget",
            "/usr/bin/whoami",
            "/usr/bin/yum",
            "/usr/sbin/chroot",
            "/usr/sbin/iptables",
            "/usr/sbin/nft",
            "/usr/sbin/service",
            "/usr/sbin/ufw",
        ]
    }

    #[must_use]
    pub fn linux_environment() -> BTreeMap<String, String> {
        [
            ("HOME", "/home/analysis"),
            ("HOSTNAME", "analysis-linux"),
            ("LANG", "en_US.UTF-8"),
            ("LC_ALL", "en_US.UTF-8"),
            ("LOGNAME", "analysis"),
            (
                "PATH",
                "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin",
            ),
            ("PWD", "/home/analysis"),
            ("SHELL", "/bin/bash"),
            ("SHLVL", "1"),
            ("TERM", "xterm-256color"),
            ("TMPDIR", "/tmp"),
            ("USER", "analysis"),
        ]
        .into_iter()
        .map(|(name, value)| (name.into(), value.into()))
        .collect()
    }

    #[must_use]
    pub fn linux_baseline_files() -> Vec<(&'static str, &'static str)> {
        vec![
            (
                "/etc/os-release",
                "NAME=\"Analysis Linux\"\nID=analysis\nVERSION_ID=\"1\"\nPRETTY_NAME=\"Analysis Linux 1\"\n",
            ),
            (
                "/etc/passwd",
                "root:x:0:0:root:/root:/bin/bash\nanalysis:x:1000:1000:Analysis User:/home/analysis:/bin/bash\n",
            ),
            (
                "/etc/hosts",
                "127.0.0.1 localhost\n127.0.1.1 analysis-linux\n::1 localhost ip6-localhost\n",
            ),
            (
                "/proc/version",
                "Linux version 6.8.0-analysis (analysis@analysis-linux) #1 SMP x86_64 GNU/Linux\n",
            ),
        ]
    }

    /// Remove queued intents for external handling and mark them as handed off.
    pub fn take_process_intents(&mut self) -> Vec<ProcessIntent> {
        let intents = self.process_intents.drain(..).collect::<Vec<_>>();
        for (id, _) in &intents {
            if let Some(record) = self.process_record_mut(*id) {
                record.state = ProcessState::HandedOff;
            }
        }
        intents.into_iter().map(|(_, intent)| intent).collect()
    }

    /// Remove one queued intent for external handling and mark it as handed off.
    pub fn pop_process_intent(&mut self) -> Option<ProcessIntent> {
        let (id, intent) = self.process_intents.pop_front()?;
        if let Some(record) = self.process_record_mut(id) {
            record.state = ProcessState::HandedOff;
        }
        Some(intent)
    }

    #[must_use]
    /// Return session-local records for registered process requests.
    pub fn processes(&self) -> &[ProcessRecord] {
        &self.processes
    }

    /// Remove a queued intent and its identifier for managed execution.
    pub fn pop_scheduled_process(&mut self) -> Option<(ProcessId, ProcessIntent)> {
        self.process_intents.pop_front()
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
        if let Some(record) = self.process_record_mut(id) {
            record.state = exit_code.map_or(ProcessState::Interrupted, ProcessState::Exited);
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

    fn environment_name(&self, name: &str) -> String {
        match self.platform {
            HostPlatform::Windows => name.to_ascii_lowercase(),
            HostPlatform::MacOs | HostPlatform::Linux => name.into(),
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
                .files
                .get(&self.normalize_path(path))
                .is_some_and(|file| file.attributes.read_only)
    }

    fn parent_search_denied(&self, path: &str) -> bool {
        if self.platform == HostPlatform::Windows {
            return false;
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
            || self.files.keys().any(|candidate| {
                candidate.starts_with(&prefix)
                    && (self.parent_search_denied(candidate) || self.parent_write_denied(candidate))
            })
    }

    fn files_have_equal_content(&self, source: &str, destination: &str) -> bool {
        self.files
            .get(source)
            .zip(self.files.get(destination))
            .is_some_and(|(source, destination)| {
                source
                    .content
                    .read()
                    .expect("virtual file decompression failed")
                    == destination
                        .content
                        .read()
                        .expect("virtual file decompression failed")
            })
    }

    fn content_write_protected_path(&self, path: &str) -> bool {
        self.parent_search_denied(path)
            || self.write_protected_path(path)
            || (self.platform != HostPlatform::Windows
                && self
                    .files
                    .get(&self.normalize_path(path))
                    .is_some_and(|file| file.posix_mode & 0o200 == 0))
    }

    fn content_read_protected_path(&self, path: &str) -> bool {
        self.parent_search_denied(path)
            || (self.platform != HostPlatform::Windows
                && self
                    .files
                    .get(&self.normalize_path(path))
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
        self.files.get(&self.normalize_path(path)).map(|file| {
            file.borrowed_bytes()
                .expect("virtual file decompression failed")
        })
    }

    /// Returns a host-local identity that stays stable while the file is moved.
    #[must_use]
    pub fn virtual_file_id(&self, path: &str) -> Option<VirtualFileId> {
        self.files
            .get(&self.normalize_path(path))
            .map(|file| file.id)
    }

    /// Returns metadata attributes for a live virtual file.
    #[must_use]
    pub fn virtual_file_attributes(&self, path: &str) -> Option<VirtualFileAttributes> {
        self.files
            .get(&self.normalize_path(path))
            .map(|file| file.attributes)
    }

    /// Returns the POSIX permission and special-mode bits of a live file.
    #[must_use]
    pub fn virtual_file_mode(&self, path: &str) -> Option<u16> {
        self.files
            .get(&self.normalize_path(path))
            .map(|file| file.posix_mode)
    }

    /// Sets POSIX file mode metadata, updating modeled executable status.
    ///
    /// Returns false if the file does not exist.
    ///
    /// # Errors
    ///
    /// Returns an access or host limit error, or [`HostError::InvalidFileMode`].
    pub fn set_virtual_file_mode(&mut self, path: &str, mode: u16) -> Result<bool, HostError> {
        self.set_virtual_file_mode_from(path, mode, Engine::Runbox, 0)
    }

    /// Sets a file mode and records the originating engine and depth.
    ///
    /// # Errors
    ///
    /// Returns an access or host limit error, or [`HostError::InvalidFileMode`].
    pub fn set_virtual_file_mode_from(
        &mut self,
        path: &str,
        mode: u16,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        if mode > 0o7777 {
            return Err(HostError::InvalidFileMode);
        }
        if self.parent_search_denied(path) {
            return Err(HostError::AccessDenied);
        }
        let normalized = self.normalize_path(path);
        let Some(file) = self.files.get(&normalized) else {
            return Ok(false);
        };
        if file.posix_mode == mode {
            return Ok(true);
        }
        let becoming_executable = !file.executable && mode & 0o111 != 0;
        if becoming_executable {
            self.register_executable(path, engine, depth)?;
        } else {
            let baseline = file.baseline;
            if baseline && self.retained_file_count >= self.limits.max_virtual_files {
                self.record_limit(engine, depth, "virtual file limit reached");
                return Err(HostError::FileLimit);
            }
            let promoted_len = self.reserve_baseline_promotion(&normalized, engine, depth)?;
            if let Some(file) = self.files.get_mut(&normalized) {
                file.baseline = false;
            }
            self.retained_file_count += usize::from(baseline);
            self.retained_file_bytes += promoted_len;
        }
        let Some(file) = self.files.get_mut(&normalized) else {
            return Ok(false);
        };
        file.posix_mode = mode;
        file.executable = mode & 0o111 != 0;
        self.emit(
            TraceEvent::new(depth, engine, EventKind::FileWrite, "set virtual file mode")
                .with_data("path", normalized)
                .with_data("mode", format!("{mode:04o}")),
        );
        Ok(true)
    }

    /// Sets metadata attributes without enforcing access restrictions.
    ///
    /// Returns false if the file does not exist.
    ///
    /// # Errors
    ///
    /// Returns a host limit error if the baseline file cannot be promoted.
    pub fn set_virtual_file_attributes(
        &mut self,
        path: &str,
        attributes: VirtualFileAttributes,
    ) -> Result<bool, HostError> {
        self.set_virtual_file_attributes_from(path, attributes, Engine::Runbox, 0)
    }

    /// Sets attributes and records the originating engine and depth.
    ///
    /// # Errors
    ///
    /// Returns a host limit error if the baseline file cannot be promoted.
    pub fn set_virtual_file_attributes_from(
        &mut self,
        path: &str,
        attributes: VirtualFileAttributes,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        let normalized = self.normalize_path(path);
        let Some(file) = self.files.get(&normalized) else {
            return Ok(false);
        };
        if file.attributes == attributes {
            return Ok(true);
        }
        let baseline = file.baseline;
        if baseline && self.retained_file_count >= self.limits.max_virtual_files {
            self.record_limit(engine, depth, "virtual file limit reached");
            return Err(HostError::FileLimit);
        }
        let promoted_len = self.reserve_baseline_promotion(&normalized, engine, depth)?;
        let Some(file) = self.files.get_mut(&normalized) else {
            return Ok(false);
        };
        file.attributes = attributes;
        file.baseline = false;
        self.retained_file_count += usize::from(baseline);
        self.retained_file_bytes += promoted_len;
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileWrite,
                "set virtual file attributes",
            )
            .with_data("path", normalized)
            .with_data("entry_type", "attributes")
            .with_data("read_only", attributes.read_only.to_string())
            .with_data("hidden", attributes.hidden.to_string())
            .with_data("system", attributes.system.to_string())
            .with_data("archive", attributes.archive.to_string()),
        );
        Ok(true)
    }

    /// Opens a read-only handle with its own position.
    ///
    /// # Errors
    ///
    /// Returns a host limit error if analysis stopped or too many handles are open.
    pub fn open_virtual_file_read(
        &mut self,
        path: &str,
    ) -> Result<Option<VirtualReadHandle>, HostError> {
        self.check_analysis_limit()?;
        if self.content_read_protected_path(path) {
            return Err(HostError::AccessDenied);
        }
        let Some(file_id) = self.virtual_file_id(path) else {
            return Ok(None);
        };
        let next = self.reserve_virtual_file_handle_id()?;
        let handle = VirtualReadHandle(next);
        self.open_read_handles.insert(
            handle,
            ReadHandleState {
                file_id,
                position: 0,
                lease: None,
            },
        );
        *self.open_file_counts.entry(file_id).or_default() += 1;
        Ok(Some(handle))
    }

    fn reserve_virtual_file_handle_id(&mut self) -> Result<u64, HostError> {
        self.collect_released_virtual_file_handles();
        self.check_analysis_limit()?;
        let next = (self.open_read_handles.len() + self.open_write_handles.len()
            < self.limits.max_open_virtual_files)
            .then(allocate_virtual_handle_id)
            .and_then(Result::ok);
        let Some(next) = next else {
            self.record_limit(Engine::Runbox, 0, "virtual file handle limit reached");
            return Err(HostError::FileHandleLimit);
        };
        Ok(next)
    }

    fn collect_released_virtual_file_handles(&mut self) {
        let released = self
            .open_read_handles
            .iter()
            .filter_map(|(&handle, state)| {
                state.lease.as_ref().and_then(|lease| {
                    if lease.strong_count() == 0 {
                        Some(handle)
                    } else {
                        None
                    }
                })
            })
            .collect::<Vec<_>>();
        for handle in released {
            self.close_virtual_file_handle(handle);
        }
        let released = self
            .open_write_handles
            .iter()
            .filter_map(|(&handle, state)| {
                state
                    .lease
                    .as_ref()
                    .and_then(|lease| (lease.strong_count() == 0).then_some(handle))
            })
            .collect::<Vec<_>>();
        for handle in released {
            self.close_virtual_file_write_handle(handle);
        }
    }

    /// Reads from an open handle and advances it by the number of bytes read.
    ///
    /// # Errors
    ///
    /// Returns an allocation or invalid-chunk error.
    pub fn read_virtual_file_handle(
        &mut self,
        handle: VirtualReadHandle,
        length: usize,
    ) -> Result<Option<Vec<u8>>, content::ContentStoreError> {
        let Some(state) = self.open_read_handles.get(&handle) else {
            return Ok(None);
        };
        let bytes = if let Some(path) = self.file_paths_by_id.get(&state.file_id) {
            self.files
                .get(path)
                .ok_or(content::ContentStoreError::InvalidChunk)?
                .content
                .read_range(state.position, length)?
        } else if let Some(orphan) = self.orphaned_file_content.get(&state.file_id) {
            self.evidence
                .read_range(orphan.content_id, state.position, length)?
                .ok_or(content::ContentStoreError::InvalidChunk)?
        } else {
            return Err(content::ContentStoreError::InvalidChunk);
        };
        if let Some(state) = self.open_read_handles.get_mut(&handle) {
            state.position = state.position.saturating_add(bytes.len());
        }
        Ok(Some(bytes))
    }

    /// Moves an open handle's position to an absolute byte offset.
    pub fn seek_virtual_file_handle(&mut self, handle: VirtualReadHandle, offset: usize) -> bool {
        let Some(state) = self.open_read_handles.get_mut(&handle) else {
            return false;
        };
        state.position = offset;
        true
    }

    /// Closes a handle and releases its reference to any unlinked file.
    pub fn close_virtual_file_handle(&mut self, handle: VirtualReadHandle) -> bool {
        let Some(state) = self.open_read_handles.remove(&handle) else {
            return false;
        };
        self.release_open_file(state.file_id);
        true
    }

    fn release_open_file(&mut self, file_id: VirtualFileId) {
        if let Some(count) = self.open_file_counts.get_mut(&file_id) {
            *count -= 1;
            if *count == 0 {
                self.open_file_counts.remove(&file_id);
                self.orphaned_file_content.remove(&file_id);
            }
        }
    }

    /// Opens a write-only handle with an independent byte position.
    ///
    /// Append handles write at the current end of the file.
    ///
    /// # Errors
    ///
    /// Returns a host limit error if analysis stopped or too many handles are open.
    pub fn open_virtual_file_write(
        &mut self,
        path: &str,
        append: bool,
    ) -> Result<Option<VirtualWriteHandle>, HostError> {
        self.check_analysis_limit()?;
        if self.content_write_protected_path(path) {
            return Err(HostError::AccessDenied);
        }
        let Some(file_id) = self.virtual_file_id(path) else {
            return Ok(None);
        };
        let next = self.reserve_virtual_file_handle_id()?;
        let handle = VirtualWriteHandle(next);
        self.open_write_handles.insert(
            handle,
            WriteHandleState {
                file_id,
                position: 0,
                append,
                lease: None,
            },
        );
        *self.open_file_counts.entry(file_id).or_default() += 1;
        Ok(Some(handle))
    }

    /// Sets a write handle's absolute byte position.
    pub fn seek_virtual_file_write_handle(
        &mut self,
        handle: VirtualWriteHandle,
        offset: usize,
    ) -> bool {
        let Some(state) = self.open_write_handles.get_mut(&handle) else {
            return false;
        };
        state.position = offset;
        true
    }

    /// Closes a write handle.
    pub fn close_virtual_file_write_handle(&mut self, handle: VirtualWriteHandle) -> bool {
        let Some(state) = self.open_write_handles.remove(&handle) else {
            return false;
        };
        self.release_open_file(state.file_id);
        true
    }

    /// Writes at a handle's position, retaining writes to unlinked files as evidence.
    ///
    /// Returns false for an unknown handle. A write that fills the evidence
    /// budget is retained in full before [`HostError::EvidenceLimit`] is returned.
    ///
    /// # Errors
    ///
    /// Returns virtual storage, evidence, or allocation limit errors.
    pub fn write_virtual_file_handle(
        &mut self,
        handle: VirtualWriteHandle,
        bytes: &[u8],
    ) -> Result<bool, HostError> {
        self.write_virtual_file_handle_with_context(handle, bytes, Engine::Runbox, 0)
    }

    #[allow(clippy::too_many_lines)]
    fn write_virtual_file_handle_with_context(
        &mut self,
        handle: VirtualWriteHandle,
        bytes: &[u8],
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        let Some(state) = self.open_write_handles.get(&handle).cloned() else {
            return Ok(false);
        };
        if bytes.is_empty() {
            return Ok(true);
        }
        let path = self.file_paths_by_id.get(&state.file_id).cloned();
        if let Some(path) = &path {
            let current_len = self
                .files
                .get(path)
                .ok_or(content::ContentStoreError::InvalidChunk)?
                .content
                .len();
            if state.append || state.position == current_len {
                let Some(end) = current_len.checked_add(bytes.len()) else {
                    self.record_limit(engine, depth, "positioned write exceeds virtual file limit");
                    return Err(HostError::DiskFull);
                };
                self.write_file_internal(path, bytes, true, engine, depth, true)?;
                if let Some(state) = self.open_write_handles.get_mut(&handle) {
                    state.position = end;
                }
                return Ok(true);
            }
        }
        let (old_len, orphan_path) = if let Some(path) = &path {
            let file = self
                .files
                .get(path)
                .ok_or(content::ContentStoreError::InvalidChunk)?;
            (file.content.len(), None)
        } else {
            let orphan = self
                .orphaned_file_content
                .get(&state.file_id)
                .ok_or(content::ContentStoreError::InvalidChunk)?;
            (orphan.size, Some(orphan.path.clone()))
        };
        let offset = if state.append {
            old_len
        } else {
            state.position
        };
        let Some(end) = offset.checked_add(bytes.len()) else {
            self.record_limit(engine, depth, "positioned write exceeds virtual file limit");
            return Err(HostError::DiskFull);
        };
        let new_len = old_len.max(end);
        if new_len > self.limits.max_artifact_bytes {
            self.record_limit(engine, depth, "positioned write exceeds virtual file limit");
            return Err(HostError::DiskFull);
        }
        if let Some(path) = &path {
            let file = self
                .files
                .get(path)
                .ok_or(content::ContentStoreError::InvalidChunk)?;
            let retained_without_target =
                self.retained_file_bytes - if file.baseline { 0 } else { old_len };
            if new_len
                > self
                    .limits
                    .max_total_virtual_file_bytes
                    .saturating_sub(retained_without_target)
            {
                self.record_limit(
                    engine,
                    depth,
                    "positioned write exceeds virtual file budget",
                );
                return Err(HostError::DiskFull);
            }
            self.volume_after_write(old_len, new_len, engine, depth)?;
        }
        let mut current = if let Some(path) = &path {
            self.files
                .get(path)
                .ok_or(content::ContentStoreError::InvalidChunk)?
                .content
                .read()?
        } else {
            let orphan = self
                .orphaned_file_content
                .get(&state.file_id)
                .ok_or(content::ContentStoreError::InvalidChunk)?;
            self.evidence
                .read(orphan.content_id)?
                .ok_or(content::ContentStoreError::InvalidChunk)?
        };
        current
            .try_reserve(new_len - current.len())
            .map_err(|_| content::ContentStoreError::Allocation)?;
        current.resize(new_len, 0);
        current[offset..end].copy_from_slice(bytes);
        if let Some(path) = &path {
            self.write_file_internal(path, &current, false, engine, depth, true)?;
        } else if let Some(path) = orphan_path {
            let content_id = self
                .evidence
                .retain(&current)
                .map_err(|_| HostError::EvidenceLimit)?;
            self.unlinked_file_writes.push(UnlinkedFileWrite {
                id: self.unlinked_file_writes.len() + 1,
                path,
                size: current.len(),
                sha256: content_id.to_hex(),
            });
            self.unlinked_file_write_content.push(content_id);
            if let Some(orphan) = self.orphaned_file_content.get_mut(&state.file_id) {
                orphan.content_id = content_id;
                orphan.size = new_len;
            }
        }
        if let Some(state) = self.open_write_handles.get_mut(&handle) {
            state.position = end;
        }
        if self.evidence.is_exhausted() {
            self.record_evidence_limit(depth);
            return Err(HostError::EvidenceLimit);
        }
        Ok(true)
    }

    /// Reads a bounded range of a live virtual file without caching the
    /// complete decompressed file.
    ///
    /// # Errors
    ///
    /// Returns an allocation or invalid-chunk error.
    pub fn virtual_file_content_range(
        &self,
        path: &str,
        offset: usize,
        length: usize,
    ) -> Result<Option<Vec<u8>>, content::ContentStoreError> {
        self.files
            .get(&self.normalize_path(path))
            .map(|file| file.content.read_range(offset, length))
            .transpose()
    }

    #[must_use]
    pub fn virtual_file_paths(&self) -> Vec<String> {
        self.files.keys().cloned().collect()
    }

    /// Returns the case-preserving path spelling of a live virtual file.
    #[must_use]
    pub fn virtual_file_display_path(&self, path: &str) -> Option<&str> {
        self.files
            .get(&self.normalize_path(path))
            .map(|file| file.display_path.as_str())
    }

    #[must_use]
    pub fn virtual_directory_paths(&self) -> Vec<String> {
        self.directories.keys().cloned().collect()
    }

    /// Returns the case-preserving path spelling of a virtual directory.
    #[must_use]
    pub fn virtual_directory_display_path(&self, path: &str) -> Option<&str> {
        self.directories
            .get(&self.normalize_path(path))
            .map(|directory| directory.display_path.as_str())
    }

    /// Returns metadata attributes for a live virtual directory.
    #[must_use]
    pub fn virtual_directory_attributes(&self, path: &str) -> Option<VirtualDirectoryAttributes> {
        self.directories
            .get(&self.normalize_path(path))
            .map(|directory| directory.attributes)
    }

    /// Returns the POSIX mode of a live directory.
    #[must_use]
    pub fn virtual_directory_mode(&self, path: &str) -> Option<u16> {
        self.directories
            .get(&self.normalize_path(path))
            .map(|directory| directory.posix_mode)
    }

    /// Sets directory mode metadata.
    ///
    /// # Errors
    ///
    /// Returns an access or host limit error, or [`HostError::InvalidFileMode`].
    pub fn set_virtual_directory_mode(&mut self, path: &str, mode: u16) -> Result<bool, HostError> {
        self.set_virtual_directory_mode_from(path, mode, Engine::Runbox, 0)
    }

    /// Sets directory mode metadata and records the originating engine and depth.
    ///
    /// # Errors
    ///
    /// Returns an access or host limit error, or [`HostError::InvalidFileMode`].
    pub fn set_virtual_directory_mode_from(
        &mut self,
        path: &str,
        mode: u16,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        if mode > 0o7777 {
            return Err(HostError::InvalidFileMode);
        }
        if self.parent_search_denied(path) {
            return Err(HostError::AccessDenied);
        }
        let normalized = self.normalize_path(path);
        let Some(directory) = self.directories.get_mut(&normalized) else {
            return Ok(false);
        };
        if directory.posix_mode == mode {
            return Ok(true);
        }
        directory.posix_mode = mode;
        directory.baseline = false;
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileWrite,
                "set virtual directory mode",
            )
            .with_data("path", normalized)
            .with_data("entry_type", "directory_mode")
            .with_data("mode", format!("{mode:04o}")),
        );
        Ok(true)
    }

    /// Sets directory attributes without enforcing access restrictions.
    ///
    /// Returns false if the directory does not exist.
    ///
    /// # Errors
    ///
    /// Returns a host limit error if analysis has stopped.
    pub fn set_virtual_directory_attributes(
        &mut self,
        path: &str,
        attributes: VirtualDirectoryAttributes,
    ) -> Result<bool, HostError> {
        self.set_virtual_directory_attributes_from(path, attributes, Engine::Runbox, 0)
    }

    /// Sets directory attributes and records the originating engine and depth.
    ///
    /// # Errors
    ///
    /// Returns a host limit error if analysis has stopped.
    pub fn set_virtual_directory_attributes_from(
        &mut self,
        path: &str,
        attributes: VirtualDirectoryAttributes,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        let normalized = self.normalize_path(path);
        let Some(directory) = self.directories.get_mut(&normalized) else {
            return Ok(false);
        };
        if directory.attributes == attributes {
            return Ok(true);
        }
        directory.attributes = attributes;
        directory.baseline = false;
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileWrite,
                "set virtual directory attributes",
            )
            .with_data("path", normalized)
            .with_data("entry_type", "directory_attributes")
            .with_data("read_only", attributes.read_only.to_string())
            .with_data("hidden", attributes.hidden.to_string())
            .with_data("system", attributes.system.to_string())
            .with_data("archive", attributes.archive.to_string()),
        );
        Ok(true)
    }

    #[must_use]
    pub fn virtual_executable_paths(&self) -> Vec<String> {
        self.files
            .iter()
            .filter(|(_, file)| file.executable)
            .map(|(path, _)| path.clone())
            .collect()
    }

    pub fn inspect_binary_bytes(
        &mut self,
        name: &str,
        bytes: &[u8],
        engine: Engine,
        depth: usize,
    ) -> Option<String> {
        probe_format(bytes)?;
        let sha256 = sha256_hex(bytes);
        let source = BinaryInspectionSource {
            name: name.into(),
            engine,
            depth,
        };
        if let Some(record) = self.binary_inspections.get_mut(&sha256) {
            if !record.sources.contains(&source) {
                if record.sources.len() < 32 {
                    record.sources.push(source);
                } else if !record
                    .inspection
                    .warnings
                    .iter()
                    .any(|warning| warning == "binary inspection source list truncated")
                {
                    record.inspection.status = InspectionStatus::Partial;
                    record
                        .inspection
                        .warnings
                        .push("binary inspection source list truncated".into());
                }
            }
            let format = format!("{:?}", record.inspection.format).to_ascii_lowercase();
            self.emit(
                TraceEvent::new(
                    depth,
                    engine,
                    EventKind::Parse,
                    format!("reused cached binary inspection for {name}"),
                )
                .with_data("sha256", &sha256)
                .with_data("format", format)
                .with_data("cached", "true"),
            );
            return Some(sha256);
        }
        if self.binary_inspections.len() >= self.limits.max_binary_inspections {
            if self
                .retention_limits_reached
                .insert(RetentionLimit::BinaryInspection)
            {
                self.record_limit(engine, depth, "binary inspection count limit reached");
            }
            return None;
        }
        let inspection_limits = BinaryInspectionLimits {
            max_inspected_bytes: self.limits.max_binary_inspection_bytes,
            ..BinaryInspectionLimits::default()
        };
        let inspection = inspect_binary(bytes, &inspection_limits)?;
        let partial = inspection.status == InspectionStatus::Partial;
        let format = format!("{:?}", inspection.format).to_ascii_lowercase();
        for indicator in &inspection.indicators {
            let kind = match indicator.kind {
                BinaryIndicatorKind::Url => ObservableKind::Url,
                BinaryIndicatorKind::Domain => ObservableKind::Domain,
                BinaryIndicatorKind::IpAddress => ObservableKind::IpAddress,
                BinaryIndicatorKind::Path => ObservableKind::FilePath,
            };
            self.add_observable(Observable {
                kind,
                value: indicator.value.clone(),
                source: format!("{engine:?} static binary string"),
                depth,
            });
        }
        self.add_observable(Observable {
            kind: ObservableKind::Sha256,
            value: sha256.clone(),
            source: format!("{engine:?} static binary inspection"),
            depth,
        });
        self.binary_inspections.insert(
            sha256.clone(),
            BinaryInspectionRecord {
                inspection,
                sources: vec![source],
            },
        );
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::Parse,
                format!("statically inspected binary {name}"),
            )
            .with_data("sha256", &sha256)
            .with_data("format", format)
            .with_data("bytes", bytes.len().to_string())
            .with_data("partial", partial.to_string()),
        );
        Some(sha256)
    }

    #[must_use]
    pub fn latest_network_activity_id(&self) -> Option<usize> {
        (!self.network_activity.is_empty()).then_some(self.network_activity.len())
    }

    /// # Panics
    ///
    /// Panics if the file cannot be decompressed or allocated.
    pub fn inspect_virtual_binary(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Option<String> {
        let normalized = self.normalize_path(path);
        let bytes = self
            .files
            .get(&normalized)?
            .content
            .read()
            .expect("virtual file decompression failed");
        let sha256 = self.inspect_binary_bytes(&normalized, &bytes, engine, depth)?;
        if let Some(file) = self.files.get_mut(&normalized) {
            file.binary_inspection_sha256 = Some(sha256.clone());
        }
        Some(sha256)
    }

    pub fn inspect_script_signature_bytes(
        &mut self,
        name: &str,
        bytes: &[u8],
        engine: Engine,
        depth: usize,
    ) -> Option<String> {
        let extension = name.rsplit_once('.').map(|(_, extension)| extension)?;
        if !script_extension_supported(extension) {
            return None;
        }
        let sha256 = sha256_hex(bytes);
        let key = format!("{sha256}:{}", extension.to_ascii_lowercase());
        let source = ScriptSignatureSource {
            name: name.into(),
            engine,
            depth,
        };
        if let Some(record) = self.script_signatures.get_mut(&key) {
            if !record.sources.contains(&source) && record.sources.len() < 32 {
                record.sources.push(source);
            }
            self.emit(
                TraceEvent::new(
                    depth,
                    engine,
                    EventKind::Parse,
                    format!("reused cached script signature inspection for {name}"),
                )
                .with_data("sha256", &sha256)
                .with_data("cached", "true"),
            );
            return Some(sha256);
        }
        if self.script_signatures.len() >= self.limits.max_script_signature_inspections {
            if self
                .retention_limits_reached
                .insert(RetentionLimit::ScriptSignature)
            {
                self.record_limit(
                    engine,
                    depth,
                    "script signature inspection count limit reached",
                );
            }
            return None;
        }
        let limits = ScriptSignatureLimits {
            max_script_bytes: self.limits.max_script_signature_bytes,
            ..ScriptSignatureLimits::default()
        };
        let inspection = inspect_script_signature(bytes, extension, &limits);
        let status = format!("{:?}", inspection.status).to_ascii_lowercase();
        self.script_signatures.insert(
            key,
            ScriptSignatureRecord {
                sha256: sha256.clone(),
                inspection,
                sources: vec![source],
            },
        );
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::Parse,
                format!("inspected script signature for {name}"),
            )
            .with_data("sha256", &sha256)
            .with_data("status", status)
            .with_data("bytes", bytes.len().to_string()),
        );
        Some(sha256)
    }

    /// # Panics
    ///
    /// Panics if the file cannot be decompressed or allocated.
    pub fn inspect_virtual_script_signature(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Option<String> {
        let normalized = self.normalize_path(path);
        let bytes = self
            .files
            .get(&normalized)?
            .content
            .read()
            .expect("virtual file decompression failed");
        let sha256 = self.inspect_script_signature_bytes(&normalized, &bytes, engine, depth)?;
        if let Some(file) = self.files.get_mut(&normalized) {
            file.script_signature_sha256 = Some(sha256.clone());
        }
        Some(sha256)
    }

    pub fn inspect_script_signature_for_bytes(
        &mut self,
        name: &str,
        bytes: &[u8],
        engine: Engine,
        depth: usize,
    ) -> Option<ScriptSignatureInspection> {
        let extension = name.rsplit_once('.').map(|(_, extension)| extension)?;
        let sha256 = self.inspect_script_signature_bytes(name, bytes, engine, depth)?;
        let key = format!("{sha256}:{}", extension.to_ascii_lowercase());
        self.script_signatures
            .get(&key)
            .map(|record| record.inspection.clone())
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

    #[must_use]
    pub fn checkpoint(&self) -> HostCheckpoint {
        HostCheckpoint {
            trace_events: self.trace.len(),
            network_activities: self.network_activity.len(),
            artifacts: self.artifacts.len(),
        }
    }

    /// Retained trace events, borrowed without copying other evidence.
    #[must_use]
    pub fn trace_events(&self) -> &[TraceEvent] {
        &self.trace
    }

    /// Immutable observations retained in a bounded cursor-based ring.
    ///
    /// Unlike the report trace, observations are not updated with metadata
    /// learned after emission. The ring keeps the most recent observations.
    #[must_use]
    pub fn event_log(&self) -> &event_log::EventLog {
        &self.event_log
    }

    /// Mutable access for subscribing to future event observations.
    pub fn event_log_mut(&mut self) -> &mut event_log::EventLog {
        &mut self.event_log
    }

    /// Reads the complete retained bytes for an artifact ID.
    ///
    /// # Errors
    ///
    /// Returns an allocation or invalid-chunk error.
    pub fn artifact_content(
        &self,
        id: usize,
    ) -> Result<Option<Vec<u8>>, content::ContentStoreError> {
        let Some(content_id) = id
            .checked_sub(1)
            .and_then(|index| self.artifact_content.get(index))
        else {
            return Ok(None);
        };
        self.evidence.read(*content_id)
    }

    /// Reads a byte range of retained artifact content.
    ///
    /// # Errors
    ///
    /// Returns an allocation or invalid-chunk error.
    pub fn artifact_content_range(
        &self,
        id: usize,
        offset: usize,
        length: usize,
    ) -> Result<Option<Vec<u8>>, content::ContentStoreError> {
        let Some(content_id) = id
            .checked_sub(1)
            .and_then(|index| self.artifact_content.get(index))
        else {
            return Ok(None);
        };
        self.evidence.read_range(*content_id, offset, length)
    }

    /// Deleted files in the order they were retained.
    #[must_use]
    pub fn deleted_files(&self) -> &[DeletedFile] {
        &self.deleted_files
    }

    /// Reads the complete retained bytes of a deleted file.
    ///
    /// # Errors
    ///
    /// Returns an allocation or invalid-chunk error.
    pub fn deleted_file_content(
        &self,
        id: usize,
    ) -> Result<Option<Vec<u8>>, content::ContentStoreError> {
        let Some(content_id) = id
            .checked_sub(1)
            .and_then(|index| self.deleted_file_content.get(index))
        else {
            return Ok(None);
        };
        self.evidence.read(*content_id)
    }

    /// Reads a byte range of retained deleted-file content.
    ///
    /// # Errors
    ///
    /// Returns an allocation or invalid-chunk error.
    pub fn deleted_file_content_range(
        &self,
        id: usize,
        offset: usize,
        length: usize,
    ) -> Result<Option<Vec<u8>>, content::ContentStoreError> {
        let Some(content_id) = id
            .checked_sub(1)
            .and_then(|index| self.deleted_file_content.get(index))
        else {
            return Ok(None);
        };
        self.evidence.read_range(*content_id, offset, length)
    }

    /// Returns metadata for retained files displaced while open.
    #[must_use]
    pub fn displaced_files(&self) -> &[DisplacedFile] {
        &self.displaced_files
    }

    /// Reads the complete retained bytes of a displaced file.
    ///
    /// # Errors
    ///
    /// Returns an allocation or invalid-chunk error.
    pub fn displaced_file_content(
        &self,
        id: usize,
    ) -> Result<Option<Vec<u8>>, content::ContentStoreError> {
        let Some(content_id) = id
            .checked_sub(1)
            .and_then(|index| self.displaced_file_content.get(index))
        else {
            return Ok(None);
        };
        self.evidence.read(*content_id)
    }

    /// Reads a byte range of retained displaced-file content.
    ///
    /// # Errors
    ///
    /// Returns an allocation or invalid-chunk error.
    pub fn displaced_file_content_range(
        &self,
        id: usize,
        offset: usize,
        length: usize,
    ) -> Result<Option<Vec<u8>>, content::ContentStoreError> {
        let Some(content_id) = id
            .checked_sub(1)
            .and_then(|index| self.displaced_file_content.get(index))
        else {
            return Ok(None);
        };
        self.evidence.read_range(*content_id, offset, length)
    }

    /// Returns metadata for retained writes made after a file was unlinked.
    #[must_use]
    pub fn unlinked_file_writes(&self) -> &[UnlinkedFileWrite] {
        &self.unlinked_file_writes
    }

    /// Reads the complete content of a retained unlinked-file write.
    ///
    /// # Errors
    ///
    /// Returns an allocation or invalid-chunk error.
    pub fn unlinked_file_write_content(
        &self,
        id: usize,
    ) -> Result<Option<Vec<u8>>, content::ContentStoreError> {
        let Some(content_id) = id
            .checked_sub(1)
            .and_then(|index| self.unlinked_file_write_content.get(index))
        else {
            return Ok(None);
        };
        self.evidence.read(*content_id)
    }

    /// Reads a range of a retained unlinked-file write.
    ///
    /// # Errors
    ///
    /// Returns an allocation or invalid-chunk error.
    pub fn unlinked_file_write_content_range(
        &self,
        id: usize,
        offset: usize,
        length: usize,
    ) -> Result<Option<Vec<u8>>, content::ContentStoreError> {
        let Some(content_id) = id
            .checked_sub(1)
            .and_then(|index| self.unlinked_file_write_content.get(index))
        else {
            return Ok(None);
        };
        self.evidence.read_range(*content_id, offset, length)
    }

    /// # Panics
    ///
    /// Panics if a file cannot be decompressed or allocated.
    #[must_use]
    pub fn snapshot(&self) -> HostSnapshot {
        let virtual_files = self
            .files
            .iter()
            .filter(|(_, file)| !file.baseline)
            .map(|(path, file)| VirtualFileSnapshot {
                path: path.clone(),
                size: file.content.len(),
                sha256: file.sha256(),
                text: String::from_utf8(
                    file.content
                        .read()
                        .expect("virtual file decompression failed"),
                )
                .ok(),
                truncated: file.truncated,
                executable: file.executable,
                binary_inspection_sha256: file.binary_inspection_sha256.clone(),
                script_signature_sha256: file.script_signature_sha256.clone(),
            })
            .collect();
        let virtual_directories = self
            .directories
            .iter()
            .filter(|(_, directory)| !directory.baseline)
            .map(|(path, _)| VirtualDirectorySnapshot { path: path.clone() })
            .collect();

        HostSnapshot {
            platform: self.platform,
            clock_source: self.clock_source,
            random_source: self.random_source,
            trace: self.trace.clone(),
            observables: self.observables.clone(),
            artifacts: self.artifacts.clone(),
            virtual_files,
            virtual_directories,
            binary_inspections: self.binary_inspections.values().cloned().collect(),
            script_signatures: self.script_signatures.values().cloned().collect(),
            causal_edges: self.causal_edges.clone(),
            network_activity: self.network_activity.clone(),
            processes: self.processes.clone(),
            warnings: self.warnings.clone(),
            unsupported_operations: self.unsupported_operations,
            limits_reached: self.limits_reached,
            steps_used: self.steps_used,
        }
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
        if self.files.contains_key(&direct) {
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
        self.files.contains_key(&normalized).then_some(normalized)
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
        let directory = self
            .directories
            .entry(key)
            .or_insert_with(|| VirtualDirectory {
                baseline: false,
                display_path: current.clone(),
                attributes: VirtualDirectoryAttributes::default(),
                posix_mode: 0o755,
            });
        current.clone_from(&directory.display_path);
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
            .files
            .get(normalized)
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

    fn record_network_intent(&mut self, intent: NetworkIntent, access: &str) -> usize {
        self.add_observable(Observable {
            kind: ObservableKind::Url,
            value: intent.url.clone(),
            source: intent.origin.clone(),
            depth: intent.depth,
        });
        if let Some(domain) = extract_url_host(&intent.url) {
            self.add_observable(Observable {
                kind: ObservableKind::Domain,
                value: domain,
                source: intent.origin.clone(),
                depth: intent.depth,
            });
        }
        let action = match access {
            "real" => "allowed network request",
            "fixture" | "responder" => "modeled network request",
            _ => "blocked network request",
        };
        let outcome = match access {
            "real" | "responder" => NetworkOutcome::Attempted,
            "fixture" => NetworkOutcome::Fixture,
            _ => NetworkOutcome::Blocked,
        };
        self.network_activity.push(NetworkActivity {
            method: intent.method.clone(),
            url: intent.url.clone(),
            final_url: None,
            redirect_urls: Vec::new(),
            origin: intent.origin.clone(),
            depth: intent.depth,
            outcome,
            status: None,
            response_bytes: None,
            error: None,
        });
        let activity_index = self.network_activity.len() - 1;
        if let Some(event_index) = self.emit_retained(
            TraceEvent::new(
                intent.depth,
                Engine::Runbox,
                EventKind::NetworkIntent,
                format!("{action}: {} {}", intent.method, intent.url),
            )
            .with_data("method", intent.method)
            .with_data("url", intent.url)
            .with_data("origin", intent.origin)
            .with_data("network_access", access),
        ) {
            self.network_trace_events
                .insert(activity_index, event_index);
        }
        activity_index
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

    /// The retained intent event for a network activity. Metadata must never be
    /// attached to an unrelated event when the intent event was not retained.
    fn network_trace_event_mut(&mut self, activity_index: usize) -> Option<&mut TraceEvent> {
        let event_index = *self.network_trace_events.get(&activity_index)?;
        self.trace.get_mut(event_index)
    }

    fn record_network_response(
        &mut self,
        activity_index: usize,
        response: &NetworkResponse,
        outcome: NetworkOutcome,
    ) {
        if let Some(activity) = self.network_activity.get_mut(activity_index) {
            activity.outcome = outcome;
            activity.status = Some(response.status);
            activity.response_bytes = Some(response.body.len());
        }
        if let Some(event) = self.network_trace_event_mut(activity_index) {
            event
                .data
                .insert("response_status".into(), response.status.to_string());
            event
                .data
                .insert("response_bytes".into(), response.body.len().to_string());
        }
    }

    fn record_network_fetch(&mut self, activity_index: usize, fetch: &network::NetworkFetch) {
        self.record_network_response(activity_index, &fetch.response, NetworkOutcome::Fetched);
        if let Some(activity) = self.network_activity.get_mut(activity_index) {
            activity.final_url = Some(fetch.final_url.clone());
            activity.redirect_urls.clone_from(&fetch.redirects);
        }
        let depth = self
            .network_activity
            .get(activity_index)
            .map_or(0, |activity| activity.depth);
        for url in &fetch.redirects {
            self.add_observable(Observable {
                kind: ObservableKind::Url,
                value: url.clone(),
                source: "network redirect".into(),
                depth,
            });
            if let Some(domain) = extract_url_host(url) {
                self.add_observable(Observable {
                    kind: ObservableKind::Domain,
                    value: domain,
                    source: "network redirect".into(),
                    depth,
                });
            }
        }
        if let Some(event) = self.network_trace_event_mut(activity_index) {
            event
                .data
                .insert("final_url".into(), fetch.final_url.clone());
            event
                .data
                .insert("redirects".into(), fetch.redirects.len().to_string());
        }
    }

    fn record_network_failure(&mut self, activity_index: usize, error: &str) {
        if let Some(activity) = self.network_activity.get_mut(activity_index) {
            activity.outcome = NetworkOutcome::Failed;
            activity.error = Some(error.into());
        }
    }

    fn perform_network_request(
        &mut self,
        request: &NetworkRequest,
        detailed: bool,
    ) -> Option<NetworkResponse> {
        let exact = self
            .network_responses
            .get(&(request.method.clone(), request.url.clone()))
            .cloned();
        let response = if exact.is_none() {
            self.network_responder
                .as_ref()
                .map(|responder| responder.0.respond(request))
                .transpose()
        } else {
            Ok(None)
        };
        let access = if exact.is_some() {
            "fixture"
        } else if matches!(response, Ok(Some(Some(_))) | Err(_)) {
            "responder"
        } else if self.network_policy.enabled {
            "real"
        } else {
            "blocked"
        };
        let intent = NetworkIntent {
            method: request.method.clone(),
            url: request.url.clone(),
            origin: request.origin.clone(),
            depth: request.depth,
        };
        let activity_index = self.record_network_intent(intent, access);
        if detailed {
            let body_sha256 = sha256_hex(&request.body);
            if let Some(event) = self.network_trace_event_mut(activity_index) {
                event
                    .data
                    .insert("request_body_bytes".into(), request.body.len().to_string());
                event.data.insert("request_body_sha256".into(), body_sha256);
                event
                    .data
                    .insert("request_headers".into(), request.headers.len().to_string());
            }
        }
        if let Some(response) = exact {
            self.record_network_response(activity_index, &response, NetworkOutcome::Fixture);
            return Some(response);
        }
        match response {
            Ok(Some(Some(response))) => {
                self.record_network_response(activity_index, &response, NetworkOutcome::Responded);
                return Some(response);
            }
            Err(error) => {
                self.record_network_failure(activity_index, &error);
                self.unsupported(
                    Engine::Runbox,
                    request.depth,
                    &format!("network responder failed for {}: {error}", request.url),
                );
                return None;
            }
            Ok(None | Some(None)) => {}
        }
        if self.network_policy.enabled {
            return match network::send(&self.network_policy, request) {
                Ok(fetch) => {
                    self.record_network_fetch(activity_index, &fetch);
                    Some(fetch.response)
                }
                Err(error) => {
                    self.record_network_failure(activity_index, &error);
                    self.unsupported(
                        Engine::Runbox,
                        request.depth,
                        &format!("network request failed for {}: {error}", request.url),
                    );
                    None
                }
            };
        }
        let response = self.default_network_response.clone();
        if let Some(response) = &response {
            self.record_network_response(activity_index, response, NetworkOutcome::Blocked);
        }
        response
    }
}

impl VirtualHost {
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
        if !existing_handle
            && (self.content_write_protected_path(path)
                || (!self.files.contains_key(&self.normalize_path(path))
                    && self.parent_write_denied(path)))
        {
            return Err(HostError::AccessDenied);
        }
        let normalized = self.normalize_path(path);
        let consumes_slot = self.files.get(&normalized).is_none_or(|file| file.baseline);
        if consumes_slot && self.retained_file_count >= self.limits.max_virtual_files {
            self.record_limit(engine, depth, "virtual file limit reached");
            return Err(HostError::FileLimit);
        }

        let existing = self.files.get(&normalized);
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
        let new_id = if self.files.contains_key(&normalized) {
            None
        } else {
            Some(self.allocate_file_id(engine, depth)?)
        };
        let display = display_path_for(self.platform, path);
        self.ensure_parent_directories(&display);
        let display = self.display_path(&display);
        let file = self.files.entry(normalized.clone()).or_insert_with(|| {
            VirtualFile::new(
                new_id.expect("new file identity"),
                Vec::new(),
                false,
                false,
                display,
            )
        });
        if let Some(id) = new_id {
            self.file_paths_by_id.insert(id, normalized.clone());
        }
        file.baseline = false;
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
        let needs_inspection = probe_format(&file.prefix).is_some()
            || normalized
                .rsplit_once('.')
                .is_some_and(|(_, extension)| script_extension_supported(extension));
        let inspection_bytes = needs_inspection.then(|| {
            file.content
                .read()
                .expect("virtual file decompression failed")
        });
        if prune_replaced {
            self.live_chunks.prune();
        }
        self.retained_file_count += usize::from(consumes_slot);
        self.retained_file_bytes = retained_without_target + new_len;
        self.volume_used_bytes = volume_used;
        let binary_inspection_sha256 = inspection_bytes
            .as_deref()
            .and_then(|bytes| self.inspect_binary_bytes(&normalized, bytes, engine, depth));
        let script_signature_sha256 = inspection_bytes.as_deref().and_then(|bytes| {
            self.inspect_script_signature_bytes(&normalized, bytes, engine, depth)
        });
        if let Some(file) = self.files.get_mut(&normalized) {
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
    fn delete_file_internal(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
        force: bool,
    ) -> bool {
        if self.parent_search_denied(path)
            || self.parent_write_denied(path)
            || (!force && self.write_protected_path(path))
        {
            return false;
        }
        let normalized = self.normalize_path(path);
        if self.evidence.is_exhausted() {
            self.record_evidence_limit(depth);
            return false;
        }
        let content_id = if let Some(file) = self.files.get(&normalized) {
            let bytes = file
                .content
                .read()
                .expect("virtual file decompression failed");
            if let Ok(id) = self.evidence.retain(&bytes) {
                Some(id)
            } else {
                self.record_evidence_limit(depth);
                return false;
            }
        } else {
            None
        };
        let removed_file = self.files.remove(&normalized);
        if let Some(file) = &removed_file {
            self.file_paths_by_id.remove(&file.id);
            if self.open_file_counts.contains_key(&file.id) {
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
            self.volume_used_bytes -= file.content.len();
            if !file.baseline {
                self.retained_file_count -= 1;
                self.retained_file_bytes -= file.content.len();
            }
            self.deleted_files.push(DeletedFile {
                id: self.deleted_files.len() + 1,
                path: normalized.clone(),
                size: file.content.len(),
                sha256: file.sha256(),
                executable: file.executable,
                attributes: file.attributes,
                posix_mode: Some(file.posix_mode),
            });
            if let Some(content_id) = content_id {
                self.deleted_file_content.push(content_id);
            }
        }
        let removed = removed_file.is_some();
        let prune_removed = removed_file
            .as_ref()
            .is_some_and(|file| file.content.has_shared_chunks());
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
        removed
    }
}

impl Host for VirtualHost {
    fn virtual_time(&self) -> VirtualTime {
        match self.clock_source {
            ClockSource::Deterministic => VirtualTime::deterministic(),
            ClockSource::Host => VirtualTime::host(),
        }
    }

    fn host_random_u64(&self) -> Result<Option<u64>, HostError> {
        if self.random_source == RandomSource::Deterministic {
            return Ok(None);
        }
        let mut bytes = [0_u8; 8];
        getrandom::getrandom(&mut bytes).map_err(|_| HostError::RandomUnavailable)?;
        Ok(Some(u64::from_le_bytes(bytes)))
    }

    fn open_virtual_file_count(&self) -> Option<usize> {
        Some(self.open_read_handles.len() + self.open_write_handles.len())
    }

    fn is_virtual_write_handle_open(&self, handle: VirtualWriteHandle) -> bool {
        self.open_write_handles.contains_key(&handle)
    }

    fn lease_virtual_file_write(
        &mut self,
        path: &str,
        append: bool,
        truncate: bool,
        create: bool,
        engine: Engine,
        depth: usize,
    ) -> Result<Option<VirtualWriteLease>, HostError> {
        if self.content_write_protected_path(path) {
            return Err(HostError::AccessDenied);
        }
        let exists = self.virtual_file_id(path).is_some();
        if !exists && !create {
            return Ok(None);
        }
        let handle = VirtualWriteHandle(self.reserve_virtual_file_handle_id()?);
        if !exists || truncate {
            self.write_file(path, b"", false, engine, depth)?;
        }
        let file_id = self.virtual_file_id(path).expect("opened file must exist");
        let lifetime = Arc::new(());
        self.open_write_handles.insert(
            handle,
            WriteHandleState {
                file_id,
                position: 0,
                append,
                lease: Some(Arc::downgrade(&lifetime)),
            },
        );
        *self.open_file_counts.entry(file_id).or_default() += 1;
        Ok(Some(VirtualWriteLease { handle, lifetime }))
    }

    fn seek_virtual_file_write_handle(
        &mut self,
        handle: VirtualWriteHandle,
        offset: usize,
    ) -> bool {
        VirtualHost::seek_virtual_file_write_handle(self, handle, offset)
    }

    fn write_virtual_file_handle(
        &mut self,
        handle: VirtualWriteHandle,
        bytes: &[u8],
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.write_virtual_file_handle_with_context(handle, bytes, engine, depth)
    }

    fn close_virtual_file_write_handle(&mut self, handle: VirtualWriteHandle) -> bool {
        VirtualHost::close_virtual_file_write_handle(self, handle)
    }

    fn lease_virtual_file_read(
        &mut self,
        path: &str,
        create: bool,
        engine: Engine,
        depth: usize,
    ) -> Result<Option<VirtualReadLease>, HostError> {
        let handle = if self.virtual_file_id(path).is_none() && create {
            let handle = VirtualReadHandle(self.reserve_virtual_file_handle_id()?);
            self.write_file(path, b"", false, engine, depth)?;
            let file_id = self.virtual_file_id(path).expect("created file must exist");
            self.open_read_handles.insert(
                handle,
                ReadHandleState {
                    file_id,
                    position: 0,
                    lease: None,
                },
            );
            *self.open_file_counts.entry(file_id).or_default() += 1;
            handle
        } else {
            let Some(handle) = VirtualHost::open_virtual_file_read(self, path)? else {
                return Ok(None);
            };
            handle
        };
        let lifetime = Arc::new(());
        self.open_read_handles.get_mut(&handle).unwrap().lease = Some(Arc::downgrade(&lifetime));
        Ok(Some(VirtualReadLease { handle, lifetime }))
    }

    fn virtual_read_handle_size(&self, handle: VirtualReadHandle) -> Option<usize> {
        let state = self.open_read_handles.get(&handle)?;
        if let Some(path) = self.file_paths_by_id.get(&state.file_id) {
            self.files.get(path).map(|file| file.content.len())
        } else {
            self.orphaned_file_content
                .get(&state.file_id)
                .map(|file| file.size)
        }
    }

    fn read_virtual_file_handle(
        &mut self,
        handle: VirtualReadHandle,
        length: usize,
    ) -> Result<Option<Vec<u8>>, HostError> {
        VirtualHost::read_virtual_file_handle(self, handle, length).map_err(Into::into)
    }

    fn seek_virtual_file_handle(&mut self, handle: VirtualReadHandle, offset: usize) -> bool {
        VirtualHost::seek_virtual_file_handle(self, handle, offset)
    }

    fn close_virtual_file_handle(&mut self, handle: VirtualReadHandle) -> bool {
        VirtualHost::close_virtual_file_handle(self, handle)
    }

    fn limits(&self) -> &AnalysisLimits {
        &self.limits
    }

    fn begin_execution(&mut self) {
        if self.execution_depth == 0 {
            self.execution_steps = ExecutionCounter::default();
        }
        self.execution_depth = self.execution_depth.saturating_add(1);
    }

    fn end_execution(&mut self) {
        self.execution_depth = self.execution_depth.saturating_sub(1);
    }

    fn check_analysis_limit(&self) -> Result<(), HostError> {
        if self.evidence.is_exhausted() {
            Err(HostError::EvidenceLimit)
        } else {
            Ok(())
        }
    }

    fn consume_step(
        &mut self,
        engine: Engine,
        depth: usize,
        operation: &str,
    ) -> Result<(), HostError> {
        if self.evidence.is_exhausted() {
            self.record_evidence_limit(depth);
            return Err(HostError::EvidenceLimit);
        }
        if depth > self.limits.max_depth {
            self.record_limit(
                engine,
                depth,
                format!(
                    "depth limit reached while {operation}: {} > {}",
                    depth, self.limits.max_depth
                ),
            );
            return Err(HostError::DepthLimit {
                depth,
                limit: self.limits.max_depth,
            });
        }
        if self.steps_used >= self.limits.max_steps {
            self.record_limit(
                engine,
                depth,
                format!("step limit reached while {operation}"),
            );
            return Err(HostError::StepLimit);
        }
        if self.execution_depth > 0
            && self
                .limits
                .max_execution_steps
                .is_some_and(|limit| self.execution_steps.0.load(Ordering::Relaxed) >= limit)
        {
            self.record_limit(
                engine,
                depth,
                format!("execution step limit reached while {operation}"),
            );
            return Err(HostError::ExecutionStepLimit);
        }
        self.steps_used += 1;
        if self.execution_depth > 0 {
            self.execution_steps.0.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    fn record_resource_limit(&mut self, engine: Engine, depth: usize, message: &str) {
        self.record_limit(engine, depth, message);
    }

    fn emit(&mut self, event: TraceEvent) {
        self.emit_retained(event);
    }

    fn add_observable(&mut self, observable: Observable) {
        if !self
            .observables
            .iter()
            .any(|existing| existing.kind == observable.kind && existing.value == observable.value)
        {
            if self.observables.len() >= self.limits.max_observables {
                if self
                    .retention_limits_reached
                    .insert(RetentionLimit::Observable)
                {
                    self.limits_reached += 1;
                    self.push_bounded_warning("observable limit reached".into());
                }

                return;
            }
            self.observables.push(observable);
        }
    }

    fn add_causal_edge(&mut self, edge: CausalEdge) {
        self.push_causal_edge(edge);
    }

    fn add_artifact(
        &mut self,
        kind: ArtifactKind,
        name: &str,
        media_type: &str,
        bytes: &[u8],
        depth: usize,
    ) -> usize {
        if self.evidence.is_exhausted() {
            self.record_evidence_limit(depth);
            return 0;
        }
        if self.artifacts.len() >= self.limits.max_artifacts {
            if self
                .retention_limits_reached
                .insert(RetentionLimit::Artifact)
            {
                self.record_limit(Engine::Runbox, depth, "artifact count limit reached");
            }
            return 0;
        }
        let retained_bytes = self
            .artifacts
            .iter()
            .filter_map(|artifact| artifact.text.as_ref())
            .map(String::len)
            .sum::<usize>();
        let retained_limit = self
            .limits
            .max_total_artifact_bytes
            .saturating_sub(retained_bytes)
            .min(self.limits.max_artifact_bytes)
            .min(bytes.len());
        let stored = &bytes[..retained_limit];
        let truncated = retained_limit < bytes.len();
        let id = self.artifacts.len() + 1;
        let Ok(content_id) = self.evidence.retain(bytes) else {
            self.record_evidence_limit(depth);
            return 0;
        };
        let binary_inspection_sha256 =
            self.inspect_binary_bytes(name, bytes, Engine::Runbox, depth);
        let script_signature_sha256 =
            self.inspect_script_signature_bytes(name, bytes, Engine::Runbox, depth);
        self.artifacts.push(Artifact {
            id,
            kind,
            name: name.into(),
            media_type: media_type.into(),
            size: bytes.len(),
            sha256: sha256_hex(bytes),
            text: String::from_utf8(stored.to_vec()).ok(),
            truncated,
            binary_inspection_sha256,
            script_signature_sha256,
        });
        self.artifact_content.push(content_id);
        self.emit(
            TraceEvent::new(
                depth,
                Engine::Runbox,
                EventKind::Artifact,
                format!("captured artifact {name}"),
            )
            .with_data("artifact_id", id.to_string())
            .with_data("sha256", sha256_hex(bytes)),
        );
        if truncated {
            self.record_limit(
                Engine::Runbox,
                depth,
                format!("artifact {name} text preview was truncated by report limits"),
            );
        }
        if self.evidence.is_exhausted() {
            self.record_evidence_limit(depth);
        }
        id
    }

    fn write_file(
        &mut self,
        path: &str,
        bytes: &[u8],
        append: bool,
        engine: Engine,
        depth: usize,
    ) -> Result<(), HostError> {
        self.write_file_internal(path, bytes, append, engine, depth, false)
    }

    fn read_file(&mut self, path: &str, engine: Engine, depth: usize) -> Option<Vec<u8>> {
        self.try_read_file(path, engine, depth).ok().flatten()
    }

    fn try_read_file(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<Option<Vec<u8>>, HostError> {
        let normalized = self.normalize_path(path);
        let denied = self.content_read_protected_path(path);
        let bytes = if denied {
            None
        } else {
            self.files
                .get(&normalized)
                .map(|file| file.content.read())
                .transpose()?
        };
        let mut event = TraceEvent::new(
            depth,
            engine,
            EventKind::FileRead,
            format!("read virtual file {normalized}"),
        )
        .with_data("found", bytes.is_some().to_string());
        if denied {
            event = event.with_data("access_denied", "true");
        }
        self.emit(event);
        if denied {
            Err(HostError::AccessDenied)
        } else {
            Ok(bytes)
        }
    }

    fn inspect_script_signature(
        &mut self,
        name: &str,
        bytes: &[u8],
        engine: Engine,
        depth: usize,
    ) -> Option<ScriptSignatureInspection> {
        self.inspect_script_signature_for_bytes(name, bytes, engine, depth)
    }

    fn delete_file(&mut self, path: &str, engine: Engine, depth: usize) -> bool {
        self.delete_file_internal(path, engine, depth, false)
    }

    fn try_delete_file(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        if self.parent_search_denied(path)
            || (self.files.contains_key(&self.normalize_path(path))
                && self.parent_write_denied(path))
        {
            return Err(HostError::AccessDenied);
        }
        Ok(self.delete_file_internal(path, engine, depth, false))
    }

    fn delete_file_force(&mut self, path: &str, engine: Engine, depth: usize) -> bool {
        self.delete_file_internal(path, engine, depth, true)
    }

    #[allow(clippy::too_many_lines)]
    fn move_file(
        &mut self,
        source: &str,
        destination: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        let source_key = self.normalize_path(source);
        let destination_key = self.normalize_path(destination);
        if self.move_permission_denied(source, destination) {
            return Err(HostError::AccessDenied);
        }
        let Some(bytes) = self
            .files
            .get(&source_key)
            .map(|file| file.content.read())
            .transpose()?
        else {
            return Ok(false);
        };
        if source_key == destination_key {
            return Ok(self.finish_file_move(source, destination, engine, depth));
        }
        if self.write_protected_path(destination) {
            return Err(HostError::AccessDenied);
        }

        let source_file = &self.files[&source_key];
        let target_file = self.files.get(&destination_key);
        let target_len = target_file.map_or(0, |file| file.content.len());
        let open_target = target_file
            .filter(|file| self.open_file_counts.contains_key(&file.id))
            .map(|file| {
                (
                    file.id,
                    file.content
                        .read()
                        .expect("virtual file decompression failed"),
                )
            });
        let source_count = usize::from(!source_file.baseline);
        let target_count = usize::from(target_file.is_some_and(|file| !file.baseline));
        let count = self.retained_file_count - source_count - target_count + 1;
        if count > self.limits.max_virtual_files {
            self.record_limit(engine, depth, "virtual file limit reached");
            return Err(HostError::FileLimit);
        }
        let retained_without_files = self.retained_file_bytes
            - if source_file.baseline { 0 } else { bytes.len() }
            - target_file
                .filter(|file| !file.baseline)
                .map_or(0, |file| file.content.len());
        let Some(total_bytes) = retained_without_files
            .checked_add(bytes.len())
            .filter(|total| {
                bytes.len() <= self.limits.max_artifact_bytes
                    && *total <= self.limits.max_total_virtual_file_bytes
            })
        else {
            self.record_limit(
                engine,
                depth,
                format!("virtual file {destination_key} exceeds the remaining virtual file budget"),
            );
            return Err(HostError::DiskFull);
        };
        let orphan_target = if let Some((id, bytes)) = open_target {
            let content_id = self
                .evidence
                .retain(&bytes)
                .map_err(|_| HostError::EvidenceLimit)?;
            if self.evidence.is_exhausted() {
                let mut retained = DisplacedFile::new(
                    self.displaced_files.len() + 1,
                    &destination_key,
                    self.files
                        .get(&destination_key)
                        .expect("open target exists"),
                );
                retained.move_completed = false;
                self.displaced_files.push(retained);
                self.displaced_file_content.push(content_id);
                self.record_evidence_limit(depth);
                return Err(HostError::EvidenceLimit);
            }
            Some((id, content_id))
        } else {
            None
        };
        let display = display_path_for(self.platform, destination);
        self.ensure_parent_directories(&display);
        let display = self.display_path(&display);
        let mut file = self.files.remove(&source_key).expect("source exists");
        let overwritten = self.files.remove(&destination_key);
        self.file_paths_by_id.remove(&file.id);
        if let Some(overwritten) = &overwritten {
            self.file_paths_by_id.remove(&overwritten.id);
        }
        if let Some((id, content_id)) = orphan_target {
            let displaced = DisplacedFile::new(
                self.displaced_files.len() + 1,
                &destination_key,
                overwritten.as_ref().expect("displaced file exists"),
            );
            self.displaced_files.push(displaced);
            self.displaced_file_content.push(content_id);
            self.orphaned_file_content.insert(
                id,
                OrphanedFile {
                    content_id,
                    path: destination_key.clone(),
                    size: overwritten
                        .as_ref()
                        .expect("displaced file exists")
                        .content
                        .len(),
                },
            );
        }
        let prune_overwritten = overwritten
            .as_ref()
            .is_some_and(|file| file.content.has_shared_chunks());
        drop(overwritten);
        file.baseline = false;
        file.display_path = display;
        file.binary_inspection_sha256 = None;
        file.script_signature_sha256 = None;
        let final_sha256 = file.sha256();
        self.file_paths_by_id
            .insert(file.id, destination_key.clone());
        let needs_inspection = probe_format(&file.prefix).is_some()
            || destination_key
                .rsplit_once('.')
                .is_some_and(|(_, extension)| script_extension_supported(extension));
        self.files.insert(destination_key.clone(), file);
        self.retained_file_count = count;
        self.retained_file_bytes = total_bytes;
        self.volume_used_bytes -= target_len;
        if prune_overwritten {
            self.live_chunks.prune();
        }
        let binary_inspection_sha256 = needs_inspection
            .then(|| self.inspect_binary_bytes(&destination_key, &bytes, engine, depth))
            .flatten();
        let script_signature_sha256 = needs_inspection
            .then(|| self.inspect_script_signature_bytes(&destination_key, &bytes, engine, depth))
            .flatten();
        if let Some(file) = self.files.get_mut(&destination_key) {
            file.binary_inspection_sha256 =
                binary_inspection_sha256.filter(|sha256| sha256 == &final_sha256);
            file.script_signature_sha256 =
                script_signature_sha256.filter(|sha256| sha256 == &final_sha256);
        }
        self.add_observable(Observable {
            kind: ObservableKind::FilePath,
            value: destination_key.clone(),
            source: format!("{engine:?} file write"),
            depth,
        });
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileWrite,
                format!("wrote virtual file {destination_key}"),
            )
            .with_data("path", &destination_key)
            .with_data("bytes", bytes.len().to_string())
            .with_data("append", "false")
            .with_data("sha256", final_sha256),
        );
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileDelete,
                format!("moved virtual file {source_key}"),
            )
            .with_data("found", "true")
            .with_data("destination", destination_key),
        );
        Ok(true)
    }

    fn finish_file_move(
        &mut self,
        source: &str,
        destination: &str,
        engine: Engine,
        depth: usize,
    ) -> bool {
        if self.evidence.is_exhausted() {
            self.record_evidence_limit(depth);
            return false;
        }
        if self.move_permission_denied(source, destination) {
            return false;
        }
        let destination_display = self.display_path(destination);
        let source = self.normalize_path(source);
        let destination = self.normalize_path(destination);
        let same_bytes = self.files_have_equal_content(&source, &destination);
        if !same_bytes || (source != destination && self.write_protected_path(&destination)) {
            return false;
        }
        if source == destination {
            if let Some(file) = self.files.get_mut(&source) {
                file.display_path = destination_display;
            }
            return true;
        }
        let destination_file = self.files.get(&destination).expect("destination exists");
        let destination_id = destination_file.id;
        if self.open_file_counts.contains_key(&destination_id) {
            let mut displaced = DisplacedFile::new(
                self.displaced_files.len() + 1,
                &destination,
                destination_file,
            );
            let bytes = destination_file
                .content
                .read()
                .expect("virtual file decompression failed");
            let Ok(content_id) = self.evidence.retain(&bytes) else {
                self.record_evidence_limit(depth);
                return false;
            };
            if self.evidence.is_exhausted() {
                displaced.move_completed = false;
                self.displaced_files.push(displaced);
                self.displaced_file_content.push(content_id);
                self.record_evidence_limit(depth);
                return false;
            }
            self.displaced_files.push(displaced);
            self.displaced_file_content.push(content_id);
            self.orphaned_file_content.insert(
                destination_id,
                OrphanedFile {
                    content_id,
                    path: destination.clone(),
                    size: bytes.len(),
                },
            );
        }
        if let Some(file) = self.files.remove(&source) {
            self.file_paths_by_id.remove(&file.id);
            self.file_paths_by_id.remove(&destination_id);
            self.file_paths_by_id.insert(file.id, destination.clone());
            if let Some(destination_file) = self.files.get_mut(&destination) {
                destination_file.id = file.id;
                destination_file.executable = file.executable;
                destination_file.attributes = file.attributes;
                destination_file.posix_mode = file.posix_mode;
            }
            self.volume_used_bytes -= file.content.len();
            if !file.baseline {
                self.retained_file_count -= 1;
                self.retained_file_bytes -= file.content.len();
            }
            let prune_removed = file.content.has_shared_chunks();
            drop(file);
            if prune_removed {
                self.live_chunks.prune();
            }
            self.emit(
                TraceEvent::new(
                    depth,
                    engine,
                    EventKind::FileDelete,
                    format!("moved virtual file {source}"),
                )
                .with_data("found", "true")
                .with_data("destination", destination),
            );
            true
        } else {
            false
        }
    }

    fn virtual_volume(&self) -> Option<VirtualVolume> {
        Some(VirtualHost::virtual_volume(self))
    }

    fn virtual_file_size(&self, path: &str) -> Option<usize> {
        self.files
            .get(&self.normalize_path(path))
            .map(|file| file.content.len())
    }

    fn file_attributes(&self, path: &str) -> Option<VirtualFileAttributes> {
        self.virtual_file_attributes(path)
    }

    fn file_mode(&self, path: &str) -> Option<u16> {
        self.virtual_file_mode(path)
    }

    fn set_file_mode(
        &mut self,
        path: &str,
        mode: u16,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.set_virtual_file_mode_from(path, mode, engine, depth)
    }

    fn set_file_attributes(
        &mut self,
        path: &str,
        attributes: VirtualFileAttributes,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.set_virtual_file_attributes_from(path, attributes, engine, depth)
    }

    fn list_files(&mut self, prefix: &str, engine: Engine, depth: usize) -> Vec<String> {
        let normalized = self.normalize_path(prefix);
        let files = self
            .files
            .keys()
            .filter(|path| path.starts_with(&normalized))
            .cloned()
            .collect::<Vec<_>>();
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileRead,
                format!("listed virtual files under {normalized}"),
            )
            .with_data("count", files.len().to_string()),
        );
        files
    }

    fn create_directory(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<(), HostError> {
        let normalized = self.normalize_path(path);
        if self.parent_search_denied(path)
            || (!self.directories.contains_key(&normalized) && self.parent_write_denied(path))
        {
            return Err(HostError::AccessDenied);
        }
        let display = display_path_for(self.platform, path);
        self.ensure_parent_directories(&display);
        let display = self.display_path(&display);
        self.directories
            .entry(normalized.clone())
            .or_insert(VirtualDirectory {
                baseline: false,
                display_path: display,
                attributes: VirtualDirectoryAttributes::default(),
                posix_mode: 0o755,
            });
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileWrite,
                format!("created virtual directory {normalized}"),
            )
            .with_data("path", normalized)
            .with_data("entry_type", "directory"),
        );
        Ok(())
    }

    fn directory_exists(&self, path: &str) -> bool {
        self.directories.contains_key(&self.normalize_path(path))
    }

    fn can_search_path(&self, path: &str) -> bool {
        !self.parent_search_denied(path)
    }

    fn check_directory_access(
        &self,
        path: &str,
        read: bool,
        search: bool,
    ) -> Result<bool, HostError> {
        if self.parent_search_denied(path) {
            return Err(HostError::AccessDenied);
        }
        let Some(directory) = self.directories.get(&self.normalize_path(path)) else {
            return Ok(false);
        };
        if self.platform != HostPlatform::Windows
            && ((read && directory.posix_mode & 0o400 == 0)
                || (search && directory.posix_mode & 0o100 == 0))
        {
            return Err(HostError::AccessDenied);
        }
        Ok(true)
    }

    fn directory_attributes(&self, path: &str) -> Option<VirtualDirectoryAttributes> {
        self.virtual_directory_attributes(path)
    }

    fn directory_mode(&self, path: &str) -> Option<u16> {
        self.virtual_directory_mode(path)
    }

    fn set_directory_mode(
        &mut self,
        path: &str,
        mode: u16,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.set_virtual_directory_mode_from(path, mode, engine, depth)
    }

    fn set_directory_attributes(
        &mut self,
        path: &str,
        attributes: VirtualDirectoryAttributes,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.set_virtual_directory_attributes_from(path, attributes, engine, depth)
    }

    fn list_directories(&mut self, prefix: &str, engine: Engine, depth: usize) -> Vec<String> {
        let normalized = self.normalize_path(prefix);
        let directories = self
            .directories
            .keys()
            .filter(|path| path.starts_with(&normalized))
            .cloned()
            .collect::<Vec<_>>();
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileRead,
                format!("listed virtual directories under {normalized}"),
            )
            .with_data("count", directories.len().to_string())
            .with_data("entry_type", "directory"),
        );
        directories
    }

    fn delete_directory(
        &mut self,
        path: &str,
        recurse: bool,
        engine: Engine,
        depth: usize,
    ) -> bool {
        if self.directory_removal_denied(path, recurse) {
            return false;
        }
        if self.evidence.is_exhausted() {
            self.record_evidence_limit(depth);
            return false;
        }
        let normalized = self.normalize_path(path);
        let separator = self.path_separator();
        let prefix = format!("{}{separator}", normalized.trim_end_matches(separator));
        let has_children = self
            .directories
            .keys()
            .any(|candidate| candidate.starts_with(&prefix))
            || self
                .files
                .keys()
                .any(|candidate| candidate.starts_with(&prefix));
        if has_children && !recurse {
            return false;
        }
        if recurse {
            let files = self
                .files
                .keys()
                .filter(|candidate| candidate.starts_with(&prefix))
                .cloned()
                .collect::<Vec<_>>();
            for file in files {
                let removed = self.delete_file(&file, engine, depth);
                if self.evidence.is_exhausted() {
                    return false;
                }
                if !removed {
                    return false;
                }
            }
            self.directories
                .retain(|candidate, _| !candidate.starts_with(&prefix));
        }
        let removed = self.directories.remove(&normalized).is_some();
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileDelete,
                format!("deleted virtual directory {normalized}"),
            )
            .with_data("found", removed.to_string())
            .with_data("recurse", recurse.to_string()),
        );
        removed
    }

    fn try_delete_directory(
        &mut self,
        path: &str,
        recurse: bool,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        if self.directory_removal_denied(path, recurse) {
            return Err(HostError::AccessDenied);
        }
        Ok(self.delete_directory(path, recurse, engine, depth))
    }

    fn register_executable(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<(), HostError> {
        let normalized = self.normalize_path(path);
        let display = display_path_for(self.platform, path);
        self.ensure_parent_directories(&display);
        let display = self.display_path(&display);
        let consumes_slot = self.files.get(&normalized).is_none_or(|file| file.baseline);
        if consumes_slot && self.retained_file_count >= self.limits.max_virtual_files {
            self.record_limit(engine, depth, "virtual file limit reached");
            return Err(HostError::FileLimit);
        }
        let promoted_len = self.reserve_baseline_promotion(&normalized, engine, depth)?;
        let new_id = if self.files.contains_key(&normalized) {
            None
        } else {
            Some(self.allocate_file_id(engine, depth)?)
        };
        let file = self.files.entry(normalized.clone()).or_insert_with(|| {
            VirtualFile::new(
                new_id.expect("new file identity"),
                Vec::new(),
                true,
                false,
                display,
            )
        });
        if let Some(id) = new_id {
            self.file_paths_by_id.insert(id, normalized.clone());
        }
        file.executable = true;
        file.posix_mode |= 0o111;
        file.baseline = false;
        self.retained_file_count += usize::from(consumes_slot);
        self.retained_file_bytes += promoted_len;
        let bytes = file
            .content
            .read()
            .expect("virtual file decompression failed");
        let binary_inspection_sha256 =
            self.inspect_binary_bytes(&normalized, &bytes, engine, depth);
        if let Some(file) = self.files.get_mut(&normalized) {
            file.binary_inspection_sha256 = binary_inspection_sha256;
        }
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileWrite,
                format!("registered virtual executable {normalized}"),
            )
            .with_data("path", &normalized)
            .with_data("entry_type", "executable"),
        );
        if let Some(sequence) = self.trace.last().map(|event| event.sequence) {
            self.push_causal_edge(CausalEdge {
                from: CausalEntity::VirtualFile {
                    path: normalized.clone(),
                },
                to: CausalEntity::TraceEvent { sequence },
                relation: CausalRelation::MarkedExecutable,
                depth,
            });
        }
        Ok(())
    }

    fn is_executable(&self, path: &str) -> bool {
        self.files
            .get(&self.normalize_path(path))
            .is_some_and(|file| file.executable)
    }

    fn can_execute_path(&self, path: &str) -> bool {
        if self.parent_search_denied(path) {
            return false;
        }
        if self.platform == HostPlatform::Windows {
            return self.is_executable(path);
        }
        let normalized = self.normalize_path(path);
        self.files
            .get(&normalized)
            .is_some_and(|file| file.posix_mode & 0o100 != 0)
            || self
                .directories
                .get(&normalized)
                .is_some_and(|directory| directory.posix_mode & 0o100 != 0)
    }

    fn set_environment(&mut self, name: &str, value: &str) {
        self.environment
            .insert(self.environment_name(name), value.into());
    }

    fn environment(&self, name: &str) -> Option<&str> {
        self.environment
            .get(&self.environment_name(name))
            .map(String::as_str)
    }

    fn environment_entries(&self) -> Vec<(String, String)> {
        self.environment
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect()
    }

    fn remove_environment(&mut self, name: &str) -> bool {
        self.environment
            .remove(&self.environment_name(name))
            .is_some()
    }

    fn write_registry(&mut self, path: &str, value: &str, engine: Engine, depth: usize) {
        let normalized = path.to_ascii_lowercase();
        self.registry.insert(normalized.clone(), value.into());
        self.add_observable(Observable {
            kind: ObservableKind::RegistryPath,
            value: path.into(),
            source: format!("{engine:?} registry write"),
            depth,
        });
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::RegistryWrite,
                format!("wrote virtual registry value {path}"),
            )
            .with_data("value", value),
        );
    }

    fn read_registry(&mut self, path: &str, engine: Engine, depth: usize) -> Option<String> {
        let value = self.registry.get(&path.to_ascii_lowercase()).cloned();
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::RegistryRead,
                format!("read virtual registry value {path}"),
            )
            .with_data("found", value.is_some().to_string()),
        );
        value
    }

    fn list_registry(
        &mut self,
        prefix: &str,
        engine: Engine,
        depth: usize,
    ) -> Vec<(String, String)> {
        let normalized = prefix.trim_end_matches('\\').to_ascii_lowercase();
        let child_prefix = format!("{normalized}\\");
        let values = self
            .registry
            .iter()
            .filter(|(path, _)| path.as_str() == normalized || path.starts_with(&child_prefix))
            .map(|(path, value)| (path.clone(), value.clone()))
            .collect::<Vec<_>>();
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::RegistryRead,
                format!("listed virtual registry values under {prefix}"),
            )
            .with_data("count", values.len().to_string()),
        );
        values
    }

    fn delete_registry(
        &mut self,
        path: &str,
        recurse: bool,
        engine: Engine,
        depth: usize,
    ) -> usize {
        let normalized = path.to_ascii_lowercase();
        let prefix = format!("{}\\", normalized.trim_end_matches('\\'));
        let keys = self
            .registry
            .keys()
            .filter(|candidate| {
                candidate.as_str() == normalized
                    || (recurse && candidate.starts_with(prefix.as_str()))
            })
            .cloned()
            .collect::<Vec<_>>();
        for key in &keys {
            self.registry.remove(key);
        }
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::RegistryWrite,
                format!("deleted virtual registry item {path}"),
            )
            .with_data("removed", keys.len().to_string())
            .with_data("recurse", recurse.to_string()),
        );
        keys.len()
    }

    fn network_intent(&mut self, intent: NetworkIntent) {
        self.record_network_intent(intent, "blocked");
    }

    fn network_request(&mut self, intent: NetworkIntent) -> Option<NetworkResponse> {
        let request = NetworkRequest {
            method: intent.method,
            url: intent.url,
            headers: BTreeMap::new(),
            body: Vec::new(),
            origin: intent.origin,
            depth: intent.depth,
        };
        self.perform_network_request(&request, false)
    }

    fn network_request_detailed(&mut self, request: NetworkRequest) -> Option<NetworkResponse> {
        self.perform_network_request(&request, true)
    }

    fn latest_network_activity_id(&self) -> Option<usize> {
        VirtualHost::latest_network_activity_id(self)
    }

    fn process_intent(&mut self, intent: ProcessIntent) -> Result<(), HostError> {
        let id = self.register_process_request(&intent)?;
        self.process_intents.push_back((id, intent));
        Ok(())
    }

    fn process_state(&self, id: ProcessId) -> Option<ProcessState> {
        let index = usize::try_from(id.0.checked_sub(1)?).ok()?;
        self.processes.get(index).map(|record| record.state.clone())
    }

    fn unsupported(&mut self, engine: Engine, depth: usize, operation: &str) {
        self.unsupported_operations += 1;
        self.emit(TraceEvent::new(
            depth,
            engine,
            EventKind::Unsupported,
            operation,
        ));
    }

    fn warning(&mut self, warning: String) {
        self.push_bounded_warning(warning);
    }
}

#[must_use]
pub fn normalize_path_for(platform: HostPlatform, path: &str) -> String {
    match platform {
        HostPlatform::Windows => normalize_windows_path(path),
        HostPlatform::MacOs | HostPlatform::Linux => normalize_posix_path(path),
    }
}

#[must_use]
pub fn normalize_posix_path(path: &str) -> String {
    let path = path.trim().trim_matches('"').replace('\\', "/");
    let absolute = path.starts_with('/');
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|last| *last != "..") {
                    parts.pop();
                } else if !absolute {
                    parts.push(part);
                }
            }
            _ => parts.push(part),
        }
    }
    if absolute {
        if parts.is_empty() {
            "/".into()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else if parts.is_empty() {
        ".".into()
    } else {
        parts.join("/")
    }
}

#[must_use]
pub fn normalize_windows_path(path: &str) -> String {
    display_windows_path(path).to_ascii_lowercase()
}

fn display_path_for(platform: HostPlatform, path: &str) -> String {
    match platform {
        HostPlatform::Windows => display_windows_path(path),
        HostPlatform::MacOs | HostPlatform::Linux => normalize_posix_path(path),
    }
}

fn display_windows_path(path: &str) -> String {
    let mut normalized = path.trim().trim_matches('"').replace('/', "\\");
    while normalized.contains("\\\\") {
        normalized = normalized.replace("\\\\", "\\");
    }
    normalized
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
