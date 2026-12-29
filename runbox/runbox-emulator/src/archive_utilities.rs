use std::io::{Cursor, Read};

use emulator_core::memory::{MemoryBudget, MemoryReservation};
use emulator_core::{
    ArtifactKind, CausalEntity, CausalRelation, Engine, Host, HostError, HostPlatform,
    ProcessIntent,
};
use zip::ZipArchive;

use crate::command_line::resolve_process_path;
use crate::{Runbox, RunboxError};

const SYNTHETIC_CAB_MAGIC: &[u8] = b"CFX-CAB\0";

impl Runbox {
    pub(crate) fn emulate_makecab(&mut self, intent: &ProcessIntent) -> Result<(), RunboxError> {
        let files = positional_arguments(&intent.args);
        let Some(source) = files.first() else {
            self.emit_utility_result(&[], &["No source file specified.".into()], 1, intent.depth);
            return Ok(());
        };
        let source = resolve_process_path(&intent.current_directory, source);
        let destination = files.get(1).map_or_else(
            || replace_extension(&source, "cab"),
            |path| resolve_process_path(&intent.current_directory, path),
        );
        let Some(bytes) = self.read_archive_source(&source, intent.depth)? else {
            self.emit_utility_result(&[], &[format!("File not found: {source}")], 1, intent.depth);
            return Ok(());
        };
        let name = source.rsplit('\\').next().unwrap_or("payload.bin");
        let (cabinet, _reservation) = self.stage_synthetic_cab(name, &bytes, intent.depth)?;
        self.host
            .write_file(&destination, &cabinet, false, Engine::Runbox, intent.depth)?;
        self.host.add_artifact(
            ArtifactKind::Binary,
            "makecab-output.cab",
            "application/vnd.ms-cab-compressed",
            &cabinet,
            intent.depth,
        );
        self.host.check_analysis_limit()?;
        self.emit_utility_result(
            &[format!("Cabinet created: {destination}")],
            &[],
            0,
            intent.depth,
        );
        Ok(())
    }

    fn stage_synthetic_cab(
        &mut self,
        name: &str,
        bytes: &[u8],
        depth: usize,
    ) -> Result<(Vec<u8>, Option<MemoryReservation>), RunboxError> {
        let total = synthetic_cab_len(name, bytes)
            .and_then(|length| length.checked_add(bytes.len()))
            .ok_or_else(|| self.makecab_memory_error(depth))?;
        let reservation = self
            .host
            .memory_budget()
            .map(|budget| budget.reserve(total))
            .transpose();
        let reservation = reservation.map_err(|_| self.makecab_memory_error(depth))?;
        let cabinet =
            encode_synthetic_cab(name, bytes).map_err(|()| self.makecab_memory_error(depth))?;
        Ok((cabinet, reservation))
    }

    fn makecab_memory_error(&mut self, depth: usize) -> RunboxError {
        self.host
            .record_resource_limit(Engine::Runbox, depth, "makecab memory limit reached");
        HostError::MemoryLimit.into()
    }

    pub(crate) fn emulate_expand(&mut self, intent: &ProcessIntent) -> Result<(), RunboxError> {
        let files = positional_arguments(&intent.args);
        let Some(source) = files.first() else {
            self.emit_utility_result(&[], &["No source file specified.".into()], 1, intent.depth);
            return Ok(());
        };
        let source = resolve_process_path(&intent.current_directory, source);
        let destination = files.get(1).map_or_else(
            || intent.current_directory.clone(),
            |value| resolve_process_path(&intent.current_directory, value),
        );
        self.extract_archive(&source, &destination, intent.depth)
    }

    pub(crate) fn emulate_extrac32(&mut self, intent: &ProcessIntent) -> Result<(), RunboxError> {
        let source = intent
            .args
            .iter()
            .rev()
            .find(|argument| !argument.starts_with('/'))
            .cloned();
        let destination =
            switch_value(&intent.args, "/l").unwrap_or_else(|| intent.current_directory.clone());
        let Some(source) = source else {
            self.emit_utility_result(&[], &["No cabinet specified.".into()], 1, intent.depth);
            return Ok(());
        };
        let source = resolve_process_path(&intent.current_directory, &source);
        self.extract_archive(&source, &destination, intent.depth)
    }

    pub(crate) fn emulate_tar(&mut self, intent: &ProcessIntent) -> Result<(), RunboxError> {
        let operation = intent
            .args
            .iter()
            .find(|argument| argument.starts_with('-'));
        let Some(operation) = operation else {
            self.emit_utility_result(
                &[],
                &["tar: operation not specified".into()],
                2,
                intent.depth,
            );
            return Ok(());
        };
        let Some(archive) = tar_archive_argument(&intent.args, operation) else {
            self.emit_utility_result(&[], &["tar: archive not specified".into()], 2, intent.depth);
            return Ok(());
        };
        let archive =
            resolve_archive_path(self.host.platform(), &intent.current_directory, &archive);
        if operation.contains('x') {
            let destination = switch_value(&intent.args, "-c").map_or_else(
                || intent.current_directory.clone(),
                |path| {
                    if self.host.platform() == HostPlatform::Windows {
                        path
                    } else {
                        resolve_archive_path(self.host.platform(), &intent.current_directory, &path)
                    }
                },
            );
            return self.extract_archive(&archive, &destination, intent.depth);
        }
        if operation.contains('c') {
            let inputs = tar_input_arguments(&intent.args, operation);
            let (bytes, _reservation) =
                self.create_tar(&inputs, &intent.current_directory, intent.depth)?;
            self.host
                .write_file(&archive, &bytes, false, Engine::Runbox, intent.depth)?;
            self.host.add_artifact(
                ArtifactKind::Binary,
                "tar-output.tar",
                "application/x-tar",
                &bytes,
                intent.depth,
            );
            self.host.check_analysis_limit()?;
            self.emit_utility_result(&[], &[], 0, intent.depth);
            return Ok(());
        }
        self.host
            .unsupported(Engine::Runbox, intent.depth, "unsupported tar operation");
        Ok(())
    }

    fn extract_archive(
        &mut self,
        source: &str,
        destination: &str,
        depth: usize,
    ) -> Result<(), RunboxError> {
        let Some(bytes) = self.read_archive_source(source, depth)? else {
            self.emit_utility_result(&[], &[format!("File not found: {source}")], 1, depth);
            return Ok(());
        };
        let limits = self.host.limits();
        let budget = self.host.memory_budget();
        let staged = budget
            .map(|budget| budget.reserve(bytes.len()))
            .transpose()
            .map_err(|_| ())
            .and_then(|input_reservation| {
                let result = if let Some((name, body)) = decode_synthetic_cab(&bytes) {
                    let mut staged = ArchiveStager::new(
                        limits.max_total_virtual_file_bytes,
                        limits.max_virtual_files,
                        budget,
                    );
                    staged.add(name, body).map(|()| staged.finish())
                } else if bytes.starts_with(b"PK") {
                    extract_zip_entries(
                        &bytes,
                        limits.max_total_virtual_file_bytes,
                        limits.max_virtual_files,
                        budget,
                    )
                } else {
                    extract_tar_entries(
                        &bytes,
                        limits.max_total_virtual_file_bytes,
                        limits.max_virtual_files,
                        budget,
                    )
                };
                result.map(|(entries, reservations)| (entries, reservations, input_reservation))
            });
        let Ok((entries, _reservations, _input_reservation)) = staged else {
            self.host.record_resource_limit(
                Engine::Runbox,
                depth,
                "expanded archive limit reached",
            );
            self.emit_utility_result(
                &[],
                &["Archive expansion exceeded analysis limits.".into()],
                1,
                depth,
            );
            return Ok(());
        };
        if entries.is_empty() {
            self.host.unsupported(
                Engine::Runbox,
                depth,
                &format!("unsupported or empty archive: {source}"),
            );
            self.emit_utility_result(&[], &["Archive format is not modeled.".into()], 1, depth);
            return Ok(());
        }
        for (name, bytes) in entries {
            let Some(name) = safe_archive_path(&name, self.host.platform()) else {
                self.host
                    .warning(format!("ignored unsafe archive entry {name}"));
                continue;
            };
            let path = if self.host.platform() == HostPlatform::Windows {
                format!(
                    "{}\\{}",
                    destination.trim_end_matches(['\\', '/']),
                    name.replace('/', "\\")
                )
            } else {
                format!("{}/{}", destination.trim_end_matches('/'), name)
            };
            self.host.write_file_from(
                &path,
                &bytes,
                false,
                Engine::Runbox,
                depth,
                &[CausalEntity::VirtualFile {
                    path: source.into(),
                }],
                CausalRelation::Extracted,
            )?;
        }
        self.emit_utility_result(&["Archive expanded.".into()], &[], 0, depth);
        Ok(())
    }

    fn read_archive_source(
        &mut self,
        path: &str,
        depth: usize,
    ) -> Result<Option<Vec<u8>>, RunboxError> {
        match self.host.try_read_file(path, Engine::Runbox, depth) {
            Err(HostError::AccessDenied | HostError::IsDirectory | HostError::NotDirectory) => {
                Ok(None)
            }
            result => result.map_err(Into::into),
        }
    }

    fn create_tar(
        &mut self,
        inputs: &[String],
        current_directory: &str,
        depth: usize,
    ) -> Result<(Vec<u8>, Option<MemoryReservation>), RunboxError> {
        let mut archive = Vec::new();
        let reservation = self
            .host
            .memory_budget()
            .map(|budget| budget.reserve(0))
            .transpose();
        let mut reservation = reservation.map_err(|_| self.tar_memory_error(depth))?;
        for input in inputs {
            let path = resolve_archive_path(self.host.platform(), current_directory, input);
            let Some(bytes) = self.read_archive_source(&path, depth)? else {
                continue;
            };
            let input_reservation = self
                .host
                .memory_budget()
                .map(|budget| budget.reserve(bytes.len()))
                .transpose();
            let _input_reservation = input_reservation.map_err(|_| self.tar_memory_error(depth))?;
            let entry_len = bytes
                .len()
                .div_ceil(512)
                .checked_mul(512)
                .and_then(|length| length.checked_add(512))
                .ok_or_else(|| self.tar_memory_error(depth))?;
            grow_tar_buffer(&mut archive, &mut reservation, entry_len)
                .map_err(|()| self.tar_memory_error(depth))?;
            let separator = if self.host.platform() == HostPlatform::Windows {
                '\\'
            } else {
                '/'
            };
            let name = path.rsplit(separator).next().unwrap_or("file.bin");
            append_tar_entry(&mut archive, name, &bytes);
        }
        grow_tar_buffer(&mut archive, &mut reservation, 1_024)
            .map_err(|()| self.tar_memory_error(depth))?;
        archive.resize(archive.len() + 1_024, 0);
        Ok((archive, reservation))
    }

    fn tar_memory_error(&mut self, depth: usize) -> RunboxError {
        self.host
            .record_resource_limit(Engine::Runbox, depth, "tar memory limit reached");
        HostError::MemoryLimit.into()
    }
}

fn grow_tar_buffer(
    archive: &mut Vec<u8>,
    reservation: &mut Option<MemoryReservation>,
    additional: usize,
) -> Result<(), ()> {
    if let Some(reservation) = reservation {
        reservation.grow(additional).map_err(|_| ())?;
    }
    archive.try_reserve_exact(additional).map_err(|_| ())
}

fn positional_arguments(arguments: &[String]) -> Vec<&str> {
    arguments
        .iter()
        .filter(|argument| !argument.starts_with('/') && !argument.starts_with('-'))
        .map(String::as_str)
        .collect()
}

fn switch_value(arguments: &[String], requested: &str) -> Option<String> {
    arguments.iter().enumerate().find_map(|(index, argument)| {
        argument
            .eq_ignore_ascii_case(requested)
            .then(|| arguments.get(index + 1).cloned())
            .flatten()
    })
}

fn tar_archive_argument(arguments: &[String], operation: &str) -> Option<String> {
    if let Some(index) = operation.find('f') {
        if index + 1 < operation.len() {
            return Some(operation[index + 1..].into());
        }
        let operation_index = arguments.iter().position(|value| value == operation)?;
        return arguments.get(operation_index + 1).cloned();
    }
    switch_value(arguments, "-f")
}

fn tar_input_arguments(arguments: &[String], operation: &str) -> Vec<String> {
    let archive = tar_archive_argument(arguments, operation);
    let mut skip_next = false;
    arguments
        .iter()
        .filter_map(|argument| {
            if skip_next {
                skip_next = false;
                return None;
            }
            if argument == operation || argument.eq_ignore_ascii_case("-f") {
                skip_next = argument.eq_ignore_ascii_case("-f") || operation.ends_with('f');
                return None;
            }
            if argument.eq_ignore_ascii_case("-c") {
                skip_next = true;
                return None;
            }
            if archive.as_ref() == Some(argument) || argument.starts_with('-') {
                None
            } else {
                Some(argument.clone())
            }
        })
        .collect()
}

fn synthetic_cab_len(name: &str, bytes: &[u8]) -> Option<usize> {
    SYNTHETIC_CAB_MAGIC
        .len()
        .checked_add(4)?
        .checked_add(name.len())?
        .checked_add(bytes.len())
}

fn encode_synthetic_cab(name: &str, bytes: &[u8]) -> Result<Vec<u8>, ()> {
    let length = synthetic_cab_len(name, bytes).ok_or(())?;
    let name_length = u32::try_from(name.len()).map_err(|_| ())?;
    let mut output = Vec::new();
    output.try_reserve_exact(length).map_err(|_| ())?;
    output.extend_from_slice(SYNTHETIC_CAB_MAGIC);
    let name = name.as_bytes();
    output.extend(name_length.to_le_bytes());
    output.extend(name);
    output.extend(bytes);
    Ok(output)
}

fn decode_synthetic_cab(bytes: &[u8]) -> Option<(String, &[u8])> {
    let header = bytes.strip_prefix(SYNTHETIC_CAB_MAGIC)?;
    let length = u32::from_le_bytes(header.get(..4)?.try_into().ok()?) as usize;
    let data = header.get(4..)?;
    let name = String::from_utf8_lossy(data.get(..length)?).into_owned();
    Some((name, data.get(length..)?))
}

type StagedArchive = (Vec<(String, Vec<u8>)>, Vec<MemoryReservation>);

struct ArchiveStager<'a> {
    entries: Vec<(String, Vec<u8>)>,
    reservations: Vec<MemoryReservation>,
    total: usize,
    byte_limit: usize,
    file_limit: usize,
    budget: Option<&'a MemoryBudget>,
}

impl<'a> ArchiveStager<'a> {
    fn new(byte_limit: usize, file_limit: usize, budget: Option<&'a MemoryBudget>) -> Self {
        Self {
            entries: Vec::new(),
            reservations: Vec::new(),
            total: 0,
            byte_limit,
            file_limit,
            budget,
        }
    }

    fn add(&mut self, name: String, data: &[u8]) -> Result<(), ()> {
        if self.entries.len() >= self.file_limit
            || data.len() > self.byte_limit.saturating_sub(self.total)
        {
            return Err(());
        }
        let reservation = self
            .budget
            .map(|budget| budget.reserve(data.len()))
            .transpose()
            .map_err(|_| ())?;
        let mut body = Vec::new();
        body.try_reserve_exact(data.len()).map_err(|_| ())?;
        body.extend_from_slice(data);
        self.entries.try_reserve(1).map_err(|_| ())?;
        if let Some(reservation) = reservation {
            self.reservations.try_reserve(1).map_err(|_| ())?;
            self.reservations.push(reservation);
        }
        self.total += data.len();
        self.entries.push((name, body));
        Ok(())
    }

    fn finish(self) -> StagedArchive {
        (self.entries, self.reservations)
    }
}

fn extract_zip_entries(
    bytes: &[u8],
    byte_limit: usize,
    file_limit: usize,
    budget: Option<&MemoryBudget>,
) -> Result<StagedArchive, ()> {
    let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) else {
        return Ok((Vec::new(), Vec::new()));
    };
    let mut entries = Vec::new();
    let mut reservations = Vec::new();
    let mut total = 0usize;
    for index in 0..archive.len() {
        let Ok(mut entry) = archive.by_index(index) else {
            continue;
        };
        if entry.is_dir() {
            continue;
        }
        if entries.len() >= file_limit {
            return Err(());
        }
        let mut body = Vec::new();
        let mut reservation = budget
            .map(|budget| budget.reserve(0))
            .transpose()
            .map_err(|_| ())?;
        let mut buffer = [0; 8192];
        let valid = loop {
            let count = match entry.read(&mut buffer) {
                Ok(0) => break true,
                Ok(count) => count,
                Err(_) => break false,
            };
            if count > byte_limit.saturating_sub(total).saturating_sub(body.len()) {
                return Err(());
            }
            if let Some(reservation) = &mut reservation {
                reservation.grow(count).map_err(|_| ())?;
            }
            body.try_reserve(count).map_err(|_| ())?;
            body.extend_from_slice(&buffer[..count]);
        };
        if valid {
            entries.try_reserve(1).map_err(|_| ())?;
            if let Some(reservation) = reservation {
                reservations.try_reserve(1).map_err(|_| ())?;
                reservations.push(reservation);
            }
            total += body.len();
            entries.push((entry.name().into(), body));
        }
    }
    Ok((entries, reservations))
}

fn extract_tar_entries(
    bytes: &[u8],
    byte_limit: usize,
    file_limit: usize,
    budget: Option<&MemoryBudget>,
) -> Result<StagedArchive, ()> {
    let mut staged = ArchiveStager::new(byte_limit, file_limit, budget);
    let mut offset = 0_usize;
    while offset + 512 <= bytes.len() {
        let header = &bytes[offset..offset + 512];
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
        let name = nul_string(&header[..100]);
        let size = parse_octal(&header[124..136]).unwrap_or(0);
        let data_start = offset + 512;
        let Some(data_end) = data_start.checked_add(size) else {
            break;
        };
        if data_end > bytes.len() {
            break;
        }
        if header[156] == 0 || header[156] == b'0' {
            staged.add(name, &bytes[data_start..data_end])?;
        }
        offset = data_start + size.div_ceil(512) * 512;
    }
    Ok(staged.finish())
}

fn append_tar_entry(archive: &mut Vec<u8>, name: &str, bytes: &[u8]) {
    let mut header = [0_u8; 512];
    copy_field(&mut header[..100], name.as_bytes());
    copy_field(&mut header[100..108], b"0000644\0");
    copy_field(&mut header[108..116], b"0000000\0");
    copy_field(&mut header[116..124], b"0000000\0");
    copy_field(
        &mut header[124..136],
        format!("{:011o}\0", bytes.len()).as_bytes(),
    );
    copy_field(&mut header[136..148], b"00000000000\0");
    header[148..156].fill(b' ');
    header[156] = b'0';
    copy_field(&mut header[257..263], b"ustar\0");
    copy_field(&mut header[263..265], b"00");
    let checksum = header.iter().map(|byte| u32::from(*byte)).sum::<u32>();
    copy_field(
        &mut header[148..156],
        format!("{checksum:06o}\0 ").as_bytes(),
    );
    archive.extend(header);
    archive.extend(bytes);
    archive.resize(archive.len().div_ceil(512) * 512, 0);
}

fn resolve_archive_path(platform: HostPlatform, current_directory: &str, path: &str) -> String {
    if platform == HostPlatform::Windows {
        resolve_process_path(current_directory, path)
    } else if path.starts_with('/') || current_directory.is_empty() {
        path.to_owned()
    } else {
        format!("{}/{}", current_directory.trim_end_matches('/'), path)
    }
}

fn safe_archive_path(path: &str, platform: HostPlatform) -> Option<String> {
    if platform == HostPlatform::Windows {
        let normalized = path.replace('\\', "/");
        (!normalized.starts_with('/')
            && !normalized.split('/').any(|component| component == "..")
            && !normalized.contains(":/"))
        .then_some(normalized)
    } else {
        (!path.starts_with('/') && !path.split('/').any(|component| component == ".."))
            .then(|| path.to_owned())
    }
}

fn nul_string(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes.split(|byte| *byte == 0).next().unwrap_or_default()).into_owned()
}

fn parse_octal(bytes: &[u8]) -> Option<usize> {
    usize::from_str_radix(nul_string(bytes).trim(), 8).ok()
}

fn copy_field(destination: &mut [u8], source: &[u8]) {
    let length = destination.len().min(source.len());
    destination[..length].copy_from_slice(&source[..length]);
}

fn replace_extension(path: &str, extension: &str) -> String {
    path.rsplit_once('.').map_or_else(
        || format!("{path}.{extension}"),
        |(stem, _)| format!("{stem}.{extension}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tar_and_cab_staging_enforce_memory_budget() {
        let budget = MemoryBudget::new(Some(4));
        let held = budget.reserve(1).unwrap();
        let mut tar = Vec::new();
        append_tar_entry(&mut tar, "first", b"aa");
        append_tar_entry(&mut tar, "second", b"bb");
        assert!(extract_tar_entries(&tar, usize::MAX, usize::MAX, Some(&budget)).is_err());
        assert_eq!(budget.used(), 1);
        let cabinet = encode_synthetic_cab("first", b"aaaa").unwrap();
        let (name, body) = decode_synthetic_cab(&cabinet).unwrap();
        let mut staged = ArchiveStager::new(usize::MAX, usize::MAX, Some(&budget));
        assert!(staged.add(name, body).is_err());
        assert_eq!(budget.used(), 1);
        drop(held);
        let (_, reservations) =
            extract_tar_entries(&tar, usize::MAX, usize::MAX, Some(&budget)).unwrap();
        assert_eq!(budget.used(), 4);
        drop(reservations);
        staged.add("first".into(), body).unwrap();
        assert_eq!(budget.used(), 4);
    }
}
