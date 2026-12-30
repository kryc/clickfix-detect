use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportArtifactKind {
    DecodedText,
    Script,
    VirtualFile,
    ExtendedAttribute,
    AlternateDataStream,
    Binary,
}

impl From<emulator_core::ArtifactKind> for ReportArtifactKind {
    fn from(kind: emulator_core::ArtifactKind) -> Self {
        match kind {
            emulator_core::ArtifactKind::DecodedText => Self::DecodedText,
            emulator_core::ArtifactKind::Script => Self::Script,
            emulator_core::ArtifactKind::VirtualFile => Self::VirtualFile,
            emulator_core::ArtifactKind::ExtendedAttribute => Self::ExtendedAttribute,
            emulator_core::ArtifactKind::AlternateDataStream => Self::AlternateDataStream,
            emulator_core::ArtifactKind::Binary => Self::Binary,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportArtifact {
    pub id: usize,
    pub kind: ReportArtifactKind,
    pub name: String,
    pub media_type: String,
    pub size: usize,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_inspection_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_signature_sha256: Option<String>,
}

impl From<emulator_core::Artifact> for ReportArtifact {
    fn from(artifact: emulator_core::Artifact) -> Self {
        Self {
            id: artifact.id,
            kind: artifact.kind.into(),
            name: artifact.name,
            media_type: artifact.media_type,
            size: artifact.size,
            sha256: artifact.sha256,
            text: artifact.text,
            truncated: artifact.truncated,
            binary_inspection_sha256: artifact.binary_inspection_sha256,
            script_signature_sha256: artifact.script_signature_sha256,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportExtendedAttribute {
    pub name: String,
    pub size: usize,
    pub artifact_id: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportAlternateStream {
    pub name: String,
    pub size: usize,
    pub artifact_id: usize,
}

impl From<emulator_core::VirtualAlternateStreamSnapshot> for ReportAlternateStream {
    fn from(stream: emulator_core::VirtualAlternateStreamSnapshot) -> Self {
        Self {
            name: stream.name,
            size: stream.size,
            artifact_id: stream.artifact_id,
        }
    }
}

impl From<emulator_core::VirtualExtendedAttributeSnapshot> for ReportExtendedAttribute {
    fn from(attribute: emulator_core::VirtualExtendedAttributeSnapshot) -> Self {
        Self {
            name: attribute.name,
            size: attribute.size,
            artifact_id: attribute.artifact_id,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportVirtualFile {
    pub path: String,
    pub size: usize,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extended_attributes: Vec<ReportExtendedAttribute>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternate_streams: Vec<ReportAlternateStream>,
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

impl From<emulator_core::VirtualFileSnapshot> for ReportVirtualFile {
    fn from(file: emulator_core::VirtualFileSnapshot) -> Self {
        Self {
            path: file.path,
            size: file.size,
            sha256: file.sha256,
            extended_attributes: file
                .extended_attributes
                .into_iter()
                .map(Into::into)
                .collect(),
            alternate_streams: file.alternate_streams.into_iter().map(Into::into).collect(),
            text: file.text,
            truncated: file.truncated,
            executable: file.executable,
            binary_inspection_sha256: file.binary_inspection_sha256,
            script_signature_sha256: file.script_signature_sha256,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportDeletedFile {
    pub id: usize,
    pub path: String,
    pub size: usize,
    pub sha256: String,
    pub executable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

impl From<emulator_core::DeletedFileSnapshot> for ReportDeletedFile {
    fn from(file: emulator_core::DeletedFileSnapshot) -> Self {
        Self {
            id: file.metadata.id,
            path: file.metadata.path,
            size: file.metadata.size,
            sha256: file.metadata.sha256,
            executable: file.metadata.executable,
            text: file.text,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportDisplacedFile {
    pub id: usize,
    pub path: String,
    pub size: usize,
    pub sha256: String,
    pub executable: bool,
    pub move_completed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

impl From<emulator_core::DisplacedFileSnapshot> for ReportDisplacedFile {
    fn from(file: emulator_core::DisplacedFileSnapshot) -> Self {
        Self {
            id: file.metadata.id,
            path: file.metadata.path,
            size: file.metadata.size,
            sha256: file.metadata.sha256,
            executable: file.metadata.executable,
            move_completed: file.metadata.move_completed,
            text: file.text,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportUnlinkedFileWrite {
    pub id: usize,
    pub path: String,
    pub size: usize,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

impl From<emulator_core::UnlinkedFileWriteSnapshot> for ReportUnlinkedFileWrite {
    fn from(write: emulator_core::UnlinkedFileWriteSnapshot) -> Self {
        Self {
            id: write.metadata.id,
            path: write.metadata.path,
            size: write.metadata.size,
            sha256: write.metadata.sha256,
            text: write.text,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportVirtualDirectory {
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extended_attributes: Vec<ReportExtendedAttribute>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternate_streams: Vec<ReportAlternateStream>,
}

impl From<emulator_core::VirtualDirectorySnapshot> for ReportVirtualDirectory {
    fn from(directory: emulator_core::VirtualDirectorySnapshot) -> Self {
        Self {
            path: directory.path,
            extended_attributes: directory
                .extended_attributes
                .into_iter()
                .map(Into::into)
                .collect(),
            alternate_streams: directory
                .alternate_streams
                .into_iter()
                .map(Into::into)
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportVirtualSymbolicLink {
    pub path: String,
    pub target: String,
}

impl From<emulator_core::VirtualSymbolicLinkSnapshot> for ReportVirtualSymbolicLink {
    fn from(link: emulator_core::VirtualSymbolicLinkSnapshot) -> Self {
        Self {
            path: link.path,
            target: link.target,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportDeletedSymbolicLink {
    pub id: usize,
    pub path: String,
    pub size: usize,
    pub sha256: String,
    pub target: String,
}

impl From<emulator_core::DeletedSymbolicLinkSnapshot> for ReportDeletedSymbolicLink {
    fn from(link: emulator_core::DeletedSymbolicLinkSnapshot) -> Self {
        Self {
            id: link.id,
            path: link.path,
            size: link.size,
            sha256: link.sha256,
            target: link.target,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportDisplacedSymbolicLink {
    pub id: usize,
    pub path: String,
    pub size: usize,
    pub sha256: String,
    pub move_completed: bool,
    pub target: String,
}

impl From<emulator_core::DisplacedSymbolicLinkSnapshot> for ReportDisplacedSymbolicLink {
    fn from(link: emulator_core::DisplacedSymbolicLinkSnapshot) -> Self {
        Self {
            id: link.metadata.id,
            path: link.metadata.path,
            size: link.metadata.size,
            sha256: link.metadata.sha256,
            move_completed: link.metadata.move_completed,
            target: link.target,
        }
    }
}

pub(crate) fn map_artifacts(artifacts: Vec<emulator_core::Artifact>) -> Vec<ReportArtifact> {
    artifacts.into_iter().map(ReportArtifact::from).collect()
}

pub(crate) fn map_files(files: Vec<emulator_core::VirtualFileSnapshot>) -> Vec<ReportVirtualFile> {
    files.into_iter().map(ReportVirtualFile::from).collect()
}

pub(crate) fn map_deleted_files(
    files: Vec<emulator_core::DeletedFileSnapshot>,
) -> Vec<ReportDeletedFile> {
    files.into_iter().map(Into::into).collect()
}

pub(crate) fn map_displaced_files(
    files: Vec<emulator_core::DisplacedFileSnapshot>,
) -> Vec<ReportDisplacedFile> {
    files.into_iter().map(Into::into).collect()
}

pub(crate) fn map_unlinked_file_writes(
    writes: Vec<emulator_core::UnlinkedFileWriteSnapshot>,
) -> Vec<ReportUnlinkedFileWrite> {
    writes.into_iter().map(Into::into).collect()
}

pub(crate) fn map_directories(
    directories: Vec<emulator_core::VirtualDirectorySnapshot>,
) -> Vec<ReportVirtualDirectory> {
    directories
        .into_iter()
        .map(ReportVirtualDirectory::from)
        .collect()
}

pub(crate) fn map_symbolic_links(
    links: Vec<emulator_core::VirtualSymbolicLinkSnapshot>,
) -> Vec<ReportVirtualSymbolicLink> {
    links.into_iter().map(Into::into).collect()
}

pub(crate) fn map_deleted_symbolic_links(
    links: Vec<emulator_core::DeletedSymbolicLinkSnapshot>,
) -> Vec<ReportDeletedSymbolicLink> {
    links.into_iter().map(Into::into).collect()
}

pub(crate) fn map_displaced_symbolic_links(
    links: Vec<emulator_core::DisplacedSymbolicLinkSnapshot>,
) -> Vec<ReportDisplacedSymbolicLink> {
    links.into_iter().map(Into::into).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_and_directory_mapping_preserves_serialized_evidence() {
        let file = emulator_core::VirtualFileSnapshot {
            path: "/tmp/example".into(),
            size: 5,
            sha256: "hash".into(),
            timestamps: emulator_core::VirtualTimestamps::default(),
            attributes: emulator_core::VirtualFileAttributes::default(),
            posix_mode: Some(0o644),
            extended_attributes: Vec::new(),
            alternate_streams: Vec::new(),
            text: Some("hello".into()),
            truncated: false,
            executable: true,
            binary_inspection_sha256: Some("binary".into()),
            script_signature_sha256: Some("script".into()),
        };
        let mut before = serde_json::to_value(&file).unwrap();
        before.as_object_mut().unwrap().remove("timestamps");
        before.as_object_mut().unwrap().remove("attributes");
        before.as_object_mut().unwrap().remove("posix_mode");
        let legacy_file: emulator_core::VirtualFileSnapshot =
            serde_json::from_value(before.clone()).unwrap();
        assert_eq!(
            legacy_file.attributes,
            emulator_core::VirtualFileAttributes::default()
        );
        assert_eq!(legacy_file.posix_mode, None);
        assert_eq!(
            serde_json::to_value(ReportVirtualFile::from(file)).unwrap(),
            before
        );

        let directory = emulator_core::VirtualDirectorySnapshot {
            path: "/tmp".into(),
            timestamps: emulator_core::VirtualTimestamps::default(),
            attributes: emulator_core::VirtualDirectoryAttributes::default(),
            posix_mode: Some(0o755),
            extended_attributes: Vec::new(),
            alternate_streams: Vec::new(),
        };
        let mut before = serde_json::to_value(&directory).unwrap();
        before.as_object_mut().unwrap().remove("timestamps");
        before.as_object_mut().unwrap().remove("attributes");
        before.as_object_mut().unwrap().remove("posix_mode");
        let legacy_directory: emulator_core::VirtualDirectorySnapshot =
            serde_json::from_value(before.clone()).unwrap();
        assert_eq!(
            legacy_directory.attributes,
            emulator_core::VirtualDirectoryAttributes::default()
        );
        assert_eq!(legacy_directory.posix_mode, None);
        assert_eq!(
            serde_json::to_value(ReportVirtualDirectory::from(directory)).unwrap(),
            before
        );
    }

    #[test]
    fn file_and_directory_mapping_preserves_extended_attribute_names() {
        let file = emulator_core::VirtualFileSnapshot {
            path: "/tmp/example".into(),
            size: 0,
            sha256: "hash".into(),
            timestamps: emulator_core::VirtualTimestamps::default(),
            attributes: emulator_core::VirtualFileAttributes::default(),
            posix_mode: Some(0o644),
            extended_attributes: vec![emulator_core::VirtualExtendedAttributeSnapshot {
                name: "user.example".into(),
                size: 2,
                artifact_id: 1,
            }],
            alternate_streams: vec![emulator_core::VirtualAlternateStreamSnapshot {
                name: "Zone.Identifier".into(),
                size: 4,
                artifact_id: 3,
            }],
            text: None,
            truncated: false,
            executable: false,
            binary_inspection_sha256: None,
            script_signature_sha256: None,
        };
        let directory = emulator_core::VirtualDirectorySnapshot {
            path: "/tmp".into(),
            timestamps: emulator_core::VirtualTimestamps::default(),
            attributes: emulator_core::VirtualDirectoryAttributes::default(),
            posix_mode: Some(0o755),
            extended_attributes: vec![emulator_core::VirtualExtendedAttributeSnapshot {
                name: "user.directory".into(),
                size: 3,
                artifact_id: 2,
            }],
            alternate_streams: vec![emulator_core::VirtualAlternateStreamSnapshot {
                name: "directory-stream".into(),
                size: 5,
                artifact_id: 4,
            }],
        };
        let file = ReportVirtualFile::from(file);
        assert_eq!(file.extended_attributes[0].name, "user.example");
        assert_eq!(file.extended_attributes[0].size, 2);
        assert_eq!(file.extended_attributes[0].artifact_id, 1);
        assert_eq!(file.alternate_streams[0].name, "Zone.Identifier");
        assert_eq!(file.alternate_streams[0].size, 4);
        assert_eq!(file.alternate_streams[0].artifact_id, 3);
        let directory = ReportVirtualDirectory::from(directory);
        assert_eq!(directory.extended_attributes[0].name, "user.directory");
        assert_eq!(directory.extended_attributes[0].size, 3);
        assert_eq!(directory.extended_attributes[0].artifact_id, 2);
        assert_eq!(directory.alternate_streams[0].name, "directory-stream");
        assert_eq!(directory.alternate_streams[0].size, 5);
        assert_eq!(directory.alternate_streams[0].artifact_id, 4);
    }

    #[test]
    fn alternate_stream_evidence_maps_from_virtual_host() {
        let mut host = emulator_core::VirtualHost::new(emulator_core::AnalysisLimits::default());
        host.add_virtual_file(r"C:\file", b"base").unwrap();
        host.set_alternate_stream(
            r"C:\file",
            "Zone.Identifier",
            b"stream",
            emulator_core::Engine::Runbox,
            0,
        )
        .unwrap();
        let snapshot = host.snapshot();
        let file = ReportVirtualFile::from(snapshot.virtual_files[0].clone());
        let artifact = ReportArtifact::from(snapshot.artifacts[0].clone());
        assert_eq!(file.alternate_streams[0].name, "Zone.Identifier");
        assert_eq!(file.alternate_streams[0].artifact_id, artifact.id);
        assert_eq!(artifact.kind, ReportArtifactKind::AlternateDataStream);
        assert_eq!(artifact.size, 6);
        assert_eq!(
            host.artifact_content(artifact.id).unwrap(),
            Some(b"stream".to_vec())
        );
    }
}
