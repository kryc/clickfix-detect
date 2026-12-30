use crate::content;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum HostError {
    #[error("analysis step limit reached")]
    StepLimit,
    #[error("execution step limit reached")]
    ExecutionStepLimit,
    #[error("analysis depth {depth} exceeds limit {limit}")]
    DepthLimit { depth: usize, limit: usize },
    #[error("cmd native batch call depth exceeds limit {limit}")]
    CmdNativeCallLimit { limit: usize },
    #[error("virtual file limit reached")]
    FileLimit,
    #[error("artifact limit reached")]
    ArtifactLimit,
    #[error("virtual hard-link limit reached")]
    HardLinkLimit,
    #[error("invalid POSIX file mode")]
    InvalidFileMode,
    #[error("invalid extended attribute name")]
    InvalidExtendedAttributeName,
    #[error("invalid alternate data stream name")]
    InvalidAlternateStreamName,
    #[error("operation is unsupported on this platform")]
    UnsupportedPlatform,
    #[error("operation is unsupported by this host")]
    UnsupportedOperation,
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
    #[error("path does not exist")]
    NotFound,
    #[error("too many levels of symbolic links")]
    TooManySymbolicLinks,
    #[error("child process limit reached")]
    ChildProcessLimit,
    #[error("process record limit reached")]
    ProcessRecordLimit,
    #[error("pipe buffer capacity limit reached")]
    PipeLimit,
    #[error("invalid scheduler process state")]
    SchedulerState,
    #[error("host randomness unavailable")]
    RandomUnavailable,
    #[error("evidence budget exhausted")]
    EvidenceLimit,
    #[error("accounted memory limit reached")]
    MemoryLimit,
    #[error("output byte limit reached")]
    OutputLimit,
    #[error(transparent)]
    ContentStorage(#[from] content::ContentStoreError),
}
