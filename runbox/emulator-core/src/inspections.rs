use crate::{
    content, inspect_script_signature, memory, sha256_hex, virtual_host, BinaryIndicatorKind,
    BinaryInspectionRecord, BinaryInspectionSource, Engine, EventKind, Host, HostError,
    InspectionStatus, Observable, ObservableKind, RetentionLimit, ScriptSignatureInspection,
    ScriptSignatureLimits, ScriptSignatureRecord, ScriptSignatureSource, TraceEvent, VirtualHost,
};
use binary_inspector::{inspect as inspect_binary, probe_format, BinaryInspectionLimits};
use script_signature_inspector::extension_supported as script_extension_supported;

pub(super) enum WriteInspection {
    None,
    Input,
    Staged(Vec<u8>, memory::MemoryReservation),
}

impl VirtualHost {
    pub(super) fn prepare_write_inspection(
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

    pub(super) fn reuse_binary_inspection(
        &mut self,
        sha256: &str,
        name: &str,
        engine: Engine,
        depth: usize,
    ) -> bool {
        let Some(record) = self.binary_inspections.get_mut(sha256) else {
            return false;
        };
        let source = BinaryInspectionSource {
            name: name.into(),
            engine,
            depth,
        };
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
            .with_data("sha256", sha256)
            .with_data("format", format)
            .with_data("cached", "true"),
        );
        true
    }

    pub(super) fn reuse_script_inspection(
        &mut self,
        sha256: &str,
        name: &str,
        engine: Engine,
        depth: usize,
    ) -> bool {
        let Some((_, extension)) = name.rsplit_once('.') else {
            return false;
        };
        let key = format!("{sha256}:{}", extension.to_ascii_lowercase());
        let Some(record) = self.script_signatures.get_mut(&key) else {
            return false;
        };
        let source = ScriptSignatureSource {
            name: name.into(),
            engine,
            depth,
        };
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
            .with_data("sha256", sha256)
            .with_data("cached", "true"),
        );
        true
    }

    fn inspection_file_staging(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Option<(Vec<u8>, memory::MemoryReservation)> {
        let file = self.file_at(path)?;
        match virtual_host::read_file_staging(file, &self.memory_budget) {
            Ok(staging) => Some(staging),
            Err(content::ContentStoreError::MemoryLimit) => {
                self.record_limit(
                    engine,
                    depth,
                    "file inspection exceeds accounted memory limit",
                );
                None
            }
            Err(error) => panic!("virtual file decompression failed: {error}"),
        }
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
        if self.reuse_binary_inspection(&sha256, name, engine, depth) {
            return Some(sha256);
        }
        let source = BinaryInspectionSource {
            name: name.into(),
            engine,
            depth,
        };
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

    /// Returns `None` and records a limit if staging exceeds the memory budget.
    ///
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
        let file = self.file_at(&normalized)?;
        probe_format(&file.prefix)?;
        let (bytes, _reservation) = self.inspection_file_staging(&normalized, engine, depth)?;
        let sha256 = self.inspect_binary_bytes(&normalized, &bytes, engine, depth)?;
        if let Some(file) = self.file_at_mut(&normalized) {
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
        if self.reuse_script_inspection(&sha256, name, engine, depth) {
            return Some(sha256);
        }
        let key = format!("{sha256}:{}", extension.to_ascii_lowercase());
        let source = ScriptSignatureSource {
            name: name.into(),
            engine,
            depth,
        };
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

    /// Returns `None` and records a limit if staging exceeds the memory budget.
    ///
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
        let extension = normalized.rsplit_once('.')?.1;
        if !script_extension_supported(extension) {
            return None;
        }
        let (bytes, _reservation) = self.inspection_file_staging(&normalized, engine, depth)?;
        let sha256 = self.inspect_script_signature_bytes(&normalized, &bytes, engine, depth)?;
        if let Some(file) = self.file_at_mut(&normalized) {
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
}
