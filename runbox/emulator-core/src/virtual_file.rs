use crate::{
    content, extended_attributes, DisplacedFile, VirtualDirectoryAttributes, VirtualFileAttributes,
    VirtualFileId, VirtualTimestamps,
};
use std::collections::BTreeMap;
use std::sync::OnceLock;

#[derive(Debug)]
pub(super) struct VirtualFile {
    pub(super) id: VirtualFileId,
    pub(super) content: content::ContentBuilder,
    pub(super) borrowed_bytes: OnceLock<Vec<u8>>,
    pub(super) prefix: Vec<u8>,
    pub(super) display_path: String,
    pub(super) truncated: bool,
    pub(super) executable: bool,
    pub(super) attributes: VirtualFileAttributes,
    pub(super) extended_attributes: BTreeMap<String, extended_attributes::StoredAttribute>,
    pub(super) alternate_streams: BTreeMap<String, extended_attributes::StoredAttribute>,
    pub(super) posix_mode: u16,
    pub(super) timestamps: VirtualTimestamps,
    pub(super) baseline: bool,
    pub(super) binary_inspection_sha256: Option<String>,
    pub(super) script_signature_sha256: Option<String>,
}

impl Clone for VirtualFile {
    fn clone(&self) -> Self {
        Self {
            id: self.id,
            content: self.content.clone(),
            borrowed_bytes: OnceLock::new(),
            prefix: self.prefix.clone(),
            display_path: self.display_path.clone(),
            truncated: self.truncated,
            executable: self.executable,
            attributes: self.attributes,
            extended_attributes: self.extended_attributes.clone(),
            alternate_streams: self.alternate_streams.clone(),
            posix_mode: self.posix_mode,
            timestamps: self.timestamps,
            baseline: self.baseline,
            binary_inspection_sha256: self.binary_inspection_sha256.clone(),
            script_signature_sha256: self.script_signature_sha256.clone(),
        }
    }
}

impl VirtualFile {
    pub(super) fn logical_bytes(&self) -> usize {
        self.content.len() + self.associated_data_bytes()
    }

    pub(super) fn attribute_metadata_bytes(&self) -> usize {
        extended_attributes::attribute_metadata_bytes(&self.extended_attributes)
            + extended_attributes::attribute_metadata_bytes(&self.alternate_streams)
    }

    pub(super) fn associated_data_bytes(&self) -> usize {
        self.extended_attributes
            .values()
            .chain(self.alternate_streams.values())
            .map(|attribute| attribute.size)
            .sum()
    }

    pub(super) fn new(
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
            borrowed_bytes: OnceLock::new(),
            prefix: bytes.into_iter().take(4).collect(),
            display_path,
            truncated: false,
            executable,
            attributes: VirtualFileAttributes::default(),
            extended_attributes: BTreeMap::new(),
            alternate_streams: BTreeMap::new(),
            posix_mode: if executable { 0o755 } else { 0o644 },
            timestamps: VirtualTimestamps::at(created_millis),
            baseline,
            binary_inspection_sha256: None,
            script_signature_sha256: None,
        }
    }

    pub(super) fn sha256(&self) -> String {
        self.content.id().to_hex()
    }

    pub(super) fn borrowed_bytes(&self) -> Result<&[u8], content::ContentStoreError> {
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
    pub(super) fn new(id: usize, path: &str, file: &VirtualFile) -> Self {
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
pub(super) struct VirtualDirectory {
    pub(super) baseline: bool,
    pub(super) display_path: String,
    pub(super) attributes: VirtualDirectoryAttributes,
    pub(super) extended_attributes: BTreeMap<String, extended_attributes::StoredAttribute>,
    pub(super) alternate_streams: BTreeMap<String, extended_attributes::StoredAttribute>,
    pub(super) posix_mode: u16,
    pub(super) timestamps: VirtualTimestamps,
}

impl VirtualDirectory {
    pub(super) fn associated_data_bytes(&self) -> usize {
        self.extended_attributes
            .values()
            .chain(self.alternate_streams.values())
            .map(|attribute| attribute.size)
            .sum()
    }

    pub(super) fn attribute_metadata_bytes(&self) -> usize {
        extended_attributes::attribute_metadata_bytes(&self.extended_attributes)
            + extended_attributes::attribute_metadata_bytes(&self.alternate_streams)
    }
}
