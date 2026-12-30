use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    DecodedText,
    Script,
    VirtualFile,
    ExtendedAttribute,
    AlternateDataStream,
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
pub struct VirtualExtendedAttributeSnapshot {
    pub name: String,
    pub size: usize,
    pub artifact_id: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirtualAlternateStreamSnapshot {
    pub name: String,
    pub size: usize,
    pub artifact_id: usize,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extended_attributes: Vec<VirtualExtendedAttributeSnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternate_streams: Vec<VirtualAlternateStreamSnapshot>,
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
    pub(super) const fn at(unix_millis: i64) -> Self {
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

/// Removed-file metadata and complete content when it is UTF-8.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeletedFileSnapshot {
    #[serde(flatten)]
    pub metadata: DeletedFile,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// Metadata for a symbolic link retained after its directory entry is removed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeletedSymbolicLink {
    pub id: usize,
    pub path: String,
    pub size: usize,
    pub sha256: String,
}

/// Metadata for a symbolic-link target retained during a move.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplacedSymbolicLink {
    pub id: usize,
    pub path: String,
    pub size: usize,
    pub sha256: String,
    #[serde(default = "default_true")]
    pub move_completed: bool,
}

/// A displaced symbolic link and its fully retained target.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplacedSymbolicLinkSnapshot {
    #[serde(flatten)]
    pub metadata: DisplacedSymbolicLink,
    pub target: String,
}

/// Metadata for a replacement target retained during a move.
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

/// Replacement-target metadata and complete content when it is UTF-8.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplacedFileSnapshot {
    #[serde(flatten)]
    pub metadata: DisplacedFile,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

const fn default_true() -> bool {
    true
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extended_attributes: Vec<VirtualExtendedAttributeSnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternate_streams: Vec<VirtualAlternateStreamSnapshot>,
}

/// A symbolic-link directory entry and its uninterpreted target text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualSymbolicLinkSnapshot {
    pub path: String,
    pub target: String,
}

/// A deleted symbolic link and its fully retained target text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletedSymbolicLinkSnapshot {
    pub id: usize,
    pub path: String,
    pub size: usize,
    pub sha256: String,
    pub target: String,
}

/// Logical capacity of the host's single virtual volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualVolume {
    pub capacity_bytes: u64,
    pub used_bytes: u64,
}

impl VirtualVolume {
    #[must_use]
    pub const fn available_bytes(self) -> u64 {
        self.capacity_bytes.saturating_sub(self.used_bytes)
    }
}

/// Metadata for a complete write to a file that has been unlinked.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlinkedFileWrite {
    pub id: usize,
    pub path: String,
    pub size: usize,
    pub sha256: String,
}

/// Unlinked-write metadata and complete content when it is UTF-8.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlinkedFileWriteSnapshot {
    #[serde(flatten)]
    pub metadata: UnlinkedFileWrite,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}
