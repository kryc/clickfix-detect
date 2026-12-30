use crate::{
    content, event_log, DeletedFile, DeletedFileSnapshot, DeletedSymbolicLink,
    DeletedSymbolicLinkSnapshot, DisplacedFile, DisplacedFileSnapshot, DisplacedSymbolicLink,
    DisplacedSymbolicLinkSnapshot, HostCheckpoint, HostSnapshot, TraceEvent, UnlinkedFileWrite,
    UnlinkedFileWriteSnapshot, VirtualDirectorySnapshot, VirtualFileSnapshot, VirtualHost,
};

impl VirtualHost {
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

    /// Symbolic links in the order their targets were retained.
    #[must_use]
    pub fn deleted_symbolic_links(&self) -> &[DeletedSymbolicLink] {
        &self.deleted_symbolic_links
    }

    /// Reads the complete retained target bytes of a deleted symbolic link.
    ///
    /// # Errors
    ///
    /// Returns an allocation or invalid-chunk error.
    pub fn deleted_symbolic_link_content(
        &self,
        id: usize,
    ) -> Result<Option<Vec<u8>>, content::ContentStoreError> {
        let Some(content_id) = id
            .checked_sub(1)
            .and_then(|index| self.deleted_symbolic_link_content.get(index))
        else {
            return Ok(None);
        };
        self.evidence.read(*content_id)
    }

    /// Reads a byte range of retained deleted-symbolic-link target content.
    ///
    /// # Errors
    ///
    /// Returns an allocation or invalid-chunk error.
    pub fn deleted_symbolic_link_content_range(
        &self,
        id: usize,
        offset: usize,
        length: usize,
    ) -> Result<Option<Vec<u8>>, content::ContentStoreError> {
        let Some(content_id) = id
            .checked_sub(1)
            .and_then(|index| self.deleted_symbolic_link_content.get(index))
        else {
            return Ok(None);
        };
        self.evidence.read_range(*content_id, offset, length)
    }

    /// Symbolic-link replacement targets in retention order.
    #[must_use]
    pub fn displaced_symbolic_links(&self) -> &[DisplacedSymbolicLink] {
        &self.displaced_symbolic_links
    }

    /// Reads the complete retained target bytes of a displaced symbolic link.
    ///
    /// # Errors
    ///
    /// Returns an allocation or invalid-chunk error.
    pub fn displaced_symbolic_link_content(
        &self,
        id: usize,
    ) -> Result<Option<Vec<u8>>, content::ContentStoreError> {
        let Some(content_id) = id
            .checked_sub(1)
            .and_then(|index| self.displaced_symbolic_link_content.get(index))
        else {
            return Ok(None);
        };
        self.evidence.read(*content_id)
    }

    /// Reads a byte range of a displaced symbolic-link target.
    ///
    /// # Errors
    ///
    /// Returns an allocation or invalid-chunk error.
    pub fn displaced_symbolic_link_content_range(
        &self,
        id: usize,
        offset: usize,
        length: usize,
    ) -> Result<Option<Vec<u8>>, content::ContentStoreError> {
        let Some(content_id) = id
            .checked_sub(1)
            .and_then(|index| self.displaced_symbolic_link_content.get(index))
        else {
            return Ok(None);
        };
        self.evidence.read_range(*content_id, offset, length)
    }

    /// Returns metadata for retained files displaced by moves.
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

    fn retained_file_text(&self, content_id: content::ContentId) -> Option<String> {
        String::from_utf8(
            self.evidence
                .read(content_id)
                .expect("retained file decompression failed")
                .expect("retained file evidence exists"),
        )
        .ok()
    }

    fn snapshot_deleted_files(&self) -> Vec<DeletedFileSnapshot> {
        self.deleted_files
            .iter()
            .zip(&self.deleted_file_content)
            .map(|(metadata, content_id)| DeletedFileSnapshot {
                metadata: metadata.clone(),
                text: self.retained_file_text(*content_id),
            })
            .collect()
    }

    fn snapshot_displaced_files(&self) -> Vec<DisplacedFileSnapshot> {
        self.displaced_files
            .iter()
            .zip(&self.displaced_file_content)
            .map(|(metadata, content_id)| DisplacedFileSnapshot {
                metadata: metadata.clone(),
                text: self.retained_file_text(*content_id),
            })
            .collect()
    }

    fn snapshot_unlinked_file_writes(&self) -> Vec<UnlinkedFileWriteSnapshot> {
        self.unlinked_file_writes
            .iter()
            .zip(&self.unlinked_file_write_content)
            .map(|(metadata, content_id)| UnlinkedFileWriteSnapshot {
                metadata: metadata.clone(),
                text: self.retained_file_text(*content_id),
            })
            .collect()
    }

    fn snapshot_deleted_symbolic_links(&self) -> Vec<DeletedSymbolicLinkSnapshot> {
        self.deleted_symbolic_links
            .iter()
            .zip(&self.deleted_symbolic_link_content)
            .map(|(link, content_id)| {
                let target = self
                    .evidence
                    .read(*content_id)
                    .expect("deleted symbolic-link target decompression failed")
                    .expect("deleted symbolic-link target evidence exists");
                DeletedSymbolicLinkSnapshot {
                    id: link.id,
                    path: link.path.clone(),
                    size: link.size,
                    sha256: link.sha256.clone(),
                    target: String::from_utf8(target)
                        .expect("symbolic-link target evidence is valid UTF-8"),
                }
            })
            .collect()
    }

    fn snapshot_displaced_symbolic_links(&self) -> Vec<DisplacedSymbolicLinkSnapshot> {
        self.displaced_symbolic_links
            .iter()
            .zip(&self.displaced_symbolic_link_content)
            .map(|(link, content_id)| {
                let target = self
                    .evidence
                    .read(*content_id)
                    .expect("displaced symbolic-link target decompression failed")
                    .expect("displaced symbolic-link target evidence exists");
                DisplacedSymbolicLinkSnapshot {
                    metadata: link.clone(),
                    target: String::from_utf8(target)
                        .expect("symbolic-link target evidence is valid UTF-8"),
                }
            })
            .collect()
    }

    /// # Panics
    ///
    /// Panics if a file cannot be decompressed or allocated.
    #[must_use]
    pub fn snapshot(&self) -> HostSnapshot {
        let virtual_files = self
            .file_ids_by_path
            .iter()
            .filter_map(|(path, file_id)| {
                let canonical = self.file_paths_by_id.get(file_id)?;
                let file = self.files.get(canonical)?;
                (!file.baseline).then_some((path, file))
            })
            .map(|(path, file)| VirtualFileSnapshot {
                path: path.clone(),
                size: file.content.len(),
                sha256: file.sha256(),
                timestamps: file.timestamps,
                attributes: file.attributes,
                posix_mode: Some(file.posix_mode),
                extended_attributes: file
                    .extended_attributes
                    .iter()
                    .map(|(name, attribute)| attribute.snapshot(name))
                    .collect(),
                alternate_streams: file
                    .alternate_streams
                    .iter()
                    .map(|(name, stream)| stream.stream_snapshot(name))
                    .collect(),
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
            .map(|(path, directory)| VirtualDirectorySnapshot {
                path: path.clone(),
                timestamps: directory.timestamps,
                attributes: directory.attributes,
                posix_mode: Some(directory.posix_mode),
                extended_attributes: directory
                    .extended_attributes
                    .iter()
                    .map(|(name, attribute)| attribute.snapshot(name))
                    .collect(),
                alternate_streams: directory
                    .alternate_streams
                    .iter()
                    .map(|(name, stream)| stream.stream_snapshot(name))
                    .collect(),
            })
            .collect();
        let virtual_symbolic_links = self
            .symbolic_links
            .iter()
            .map(|(path, target)| crate::VirtualSymbolicLinkSnapshot {
                path: path.clone(),
                target: target.clone(),
            })
            .collect();
        HostSnapshot {
            platform: self.platform,
            clock_source: self.clock_source,
            random_source: self.random_source,
            trace: self.trace.clone(),
            observables: self.observables.clone(),
            artifacts: self.artifacts.clone(),
            virtual_files,
            deleted_files: self.snapshot_deleted_files(),
            displaced_files: self.snapshot_displaced_files(),
            unlinked_file_writes: self.snapshot_unlinked_file_writes(),
            virtual_directories,
            virtual_symbolic_links,
            deleted_symbolic_links: self.snapshot_deleted_symbolic_links(),
            displaced_symbolic_links: self.snapshot_displaced_symbolic_links(),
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
}
