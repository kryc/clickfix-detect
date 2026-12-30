use super::{failure, success};
use crate::{BashEmulator, BashError, CommandOutput};
use base64::Engine as _;
use emulator_core::memory::{
    decode_utf8_lossy_reserved, read_bounded_reserved, BoundedReadError, MemoryReservation,
};
use emulator_core::{
    ArtifactKind, CausalEdge, CausalEntity, CausalRelation, Engine, EventKind, Host, HostError,
    TraceEvent,
};
use flate2::read::GzDecoder;
use std::borrow::Cow;

pub(super) fn mkdir(
    emulator: &BashEmulator,
    arguments: &[String],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let parents = arguments.iter().any(|argument| argument == "-p");
    let paths = arguments
        .iter()
        .filter(|argument| !argument.starts_with('-'))
        .collect::<Vec<_>>();
    if paths.is_empty() {
        return Ok(failure("mkdir: missing operand"));
    }
    for path in paths {
        if path.is_empty() {
            return Ok(failure("mkdir: '': No such file or directory"));
        }
        let resolved = emulator.runtime.resolve_access_path(path);
        if parents {
            let mut current = String::from("/");
            for part in resolved.split('/').filter(|part| !part.is_empty()) {
                if current.len() > 1 {
                    current.push('/');
                }
                current.push_str(part);
                match host.create_directory(&current, Engine::Bash, depth) {
                    Ok(()) => {}
                    Err(HostError::AccessDenied) => {
                        return Ok(failure(format!("mkdir: {current}: Permission denied")));
                    }
                    Err(HostError::AlreadyExists) => {
                        if host.directory_exists(&current) {
                            continue;
                        }
                        return Ok(failure(format!("mkdir: {current}: File exists")));
                    }
                    Err(HostError::NotDirectory) => {
                        return Ok(failure(format!("mkdir: {current}: Not a directory")));
                    }
                    Err(HostError::NotFound) => {
                        return Ok(failure(format!(
                            "mkdir: {current}: No such file or directory"
                        )));
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        } else {
            match host.create_directory(&resolved, Engine::Bash, depth) {
                Ok(()) => {}
                Err(HostError::AccessDenied) => {
                    return Ok(failure(format!("mkdir: {resolved}: Permission denied")));
                }
                Err(HostError::AlreadyExists) => {
                    return Ok(failure(format!("mkdir: {resolved}: File exists")));
                }
                Err(HostError::NotDirectory) => {
                    return Ok(failure(format!("mkdir: {resolved}: Not a directory")));
                }
                Err(HostError::NotFound) => {
                    return Ok(failure(format!(
                        "mkdir: {resolved}: No such file or directory"
                    )));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(success())
}

pub(super) fn rmdir(
    emulator: &BashEmulator,
    arguments: &[String],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    for path in arguments
        .iter()
        .filter(|argument| !argument.starts_with('-'))
    {
        if path.is_empty() {
            return Ok(failure("rmdir: '': No such file or directory"));
        }
        let mut access = emulator.runtime.resolve_access_path(path);
        if path.trim_end_matches('/').rsplit('/').next() == Some(".") {
            access.push_str("/.");
        }
        if path.ends_with('/') && !access.ends_with('/') {
            access.push('/');
        }
        let removed = match host.try_delete_directory(&access, false, Engine::Bash, depth) {
            Ok(removed) => removed,
            Err(HostError::AccessDenied) => {
                return Ok(failure(format!("rmdir: {path}: Permission denied")));
            }
            Err(HostError::NotDirectory) => {
                return Ok(failure(format!("rmdir: {path}: Not a directory")));
            }
            Err(error) => return Err(error.into()),
        };
        host.check_analysis_limit()?;
        if !removed {
            return Ok(failure(format!(
                "rmdir: {path}: Directory not empty or not found"
            )));
        }
    }
    Ok(success())
}

pub(super) fn rm(
    emulator: &BashEmulator,
    arguments: &[String],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let (recursive, force, paths) = match rm_options(arguments) {
        Ok(options) => options,
        Err(message) => return Ok(failure(message)),
    };
    if paths.is_empty() && !force {
        return Ok(failure("rm: missing operand"));
    }
    let mut output = success();
    for path in paths {
        if path.is_empty() {
            if !force {
                rm_error(&mut output, path, "No such file or directory");
            }
            continue;
        }
        if matches!(
            path.trim_end_matches('/').rsplit('/').next(),
            Some("." | "..")
        ) {
            rm_error(&mut output, path, "cannot remove '.' or '..'");
            continue;
        }
        let directory_suffix = path.ends_with('/')
            || matches!(path.rsplit('/').next().unwrap_or_default(), "." | "..");
        let path = emulator.runtime.resolve_access_path(path);
        match host.check_path_search(&path) {
            Ok(()) => {}
            Err(HostError::NotFound) => {
                if !force {
                    rm_error(&mut output, &path, "No such file or directory");
                }
                continue;
            }
            Err(HostError::AccessDenied) => {
                rm_error(&mut output, &path, "Permission denied");
                continue;
            }
            Err(HostError::NotDirectory) => {
                rm_error(&mut output, &path, "Not a directory");
                continue;
            }
            Err(error) => return Err(error.into()),
        }
        if directory_suffix && host.is_symbolic_link(&path) {
            let reason = if host.directory_exists(&path) {
                "is a directory"
            } else if host.virtual_file_size(&path).is_some() {
                "Not a directory"
            } else {
                "No such file or directory"
            };
            rm_error(&mut output, &path, reason);
            continue;
        }
        if !host.is_symbolic_link(&path) && host.directory_exists(&path) {
            if !recursive {
                rm_error(&mut output, &path, "is a directory");
                continue;
            }
            let removed = match host.try_delete_directory(&path, recursive, Engine::Bash, depth) {
                Ok(removed) => removed,
                Err(HostError::AccessDenied) => {
                    rm_error(&mut output, &path, "Permission denied");
                    continue;
                }
                Err(HostError::NotDirectory) => {
                    rm_error(&mut output, &path, "Not a directory");
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            host.check_analysis_limit()?;
            if !removed && !force {
                rm_error(&mut output, &path, "is a directory");
            }
        } else {
            let removed = match host.try_delete_file(&path, Engine::Bash, depth) {
                Ok(removed) => removed,
                Err(HostError::AccessDenied) => {
                    rm_error(&mut output, &path, "Permission denied");
                    continue;
                }
                Err(HostError::NotDirectory) => {
                    rm_error(&mut output, &path, "Not a directory");
                    continue;
                }
                Err(HostError::IsDirectory) => {
                    rm_error(&mut output, &path, "is a directory");
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            host.check_analysis_limit()?;
            if !removed && !force {
                rm_error(&mut output, &path, "No such file or directory");
            }
        }
    }
    Ok(output)
}

fn rm_options(arguments: &[String]) -> Result<(bool, bool, Vec<&String>), String> {
    let mut recursive = false;
    let mut force = false;
    let mut options = true;
    let mut paths = Vec::new();
    for argument in arguments {
        if options && argument == "--" {
            options = false;
        } else if options && argument == "--force" {
            force = true;
        } else if options && argument == "--recursive" {
            recursive = true;
        } else if options && argument.starts_with("--") {
            return Err(format!("rm: unrecognized option '{argument}'"));
        } else if options && argument.starts_with('-') && argument.len() > 1 {
            for flag in argument[1..].chars() {
                match flag {
                    'f' => force = true,
                    'r' | 'R' => recursive = true,
                    _ => return Err(format!("rm: invalid option -- '{flag}'")),
                }
            }
        } else {
            paths.push(argument);
        }
    }
    Ok((recursive, force, paths))
}

fn rm_error(output: &mut CommandOutput, path: &str, message: &str) {
    let path = if path.is_empty() { "''" } else { path };
    output.stderr.push(format!("rm: {path}: {message}"));
    output.code = 1;
}

pub(super) fn readlink(
    emulator: &BashEmulator,
    arguments: &[String],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let mut paths = Vec::new();
    let mut options = true;
    for argument in arguments {
        if options && argument == "--" {
            options = false;
        } else if options && argument.starts_with('-') && argument.len() > 1 {
            return Ok(failure(format!(
                "readlink: unsupported option '{argument}'"
            )));
        } else {
            paths.push(argument);
        }
    }
    if paths.is_empty() {
        return Ok(failure("readlink: missing operand"));
    }
    let reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(0))
        .transpose();
    let Ok(mut reservation) = reservation else {
        host.record_resource_limit(Engine::Bash, depth, "readlink memory limit reached");
        return Err(HostError::MemoryLimit.into());
    };
    let mut output = success();
    let mut output_bytes = 0usize;
    for path in paths {
        let directory_suffix = path.ends_with('/')
            || matches!(path.rsplit('/').next().unwrap_or_default(), "." | "..");
        let resolved = emulator.runtime.resolve_access_path(path);
        match host.check_path_search(&resolved) {
            Ok(()) => {}
            Err(HostError::NotFound | HostError::NotDirectory | HostError::AccessDenied) => {
                output.code = 1;
                continue;
            }
            Err(error) => return Err(error.into()),
        }
        if directory_suffix {
            output.code = 1;
        } else if let Some(target) = host.symbolic_link_target(&resolved) {
            let size = target.len().saturating_add(1);
            let Some(total) = output_bytes
                .checked_add(size)
                .filter(|total| *total <= host.limits().max_total_artifact_bytes)
            else {
                host.record_resource_limit(Engine::Bash, depth, "readlink output limit reached");
                return Ok(failure("readlink: output exceeded analysis limits"));
            };
            let accounted = target.len().saturating_add(std::mem::size_of::<String>());
            if reservation
                .as_mut()
                .is_some_and(|guard| guard.grow(accounted).is_err())
            {
                host.record_resource_limit(Engine::Bash, depth, "readlink memory limit reached");
                return Err(HostError::MemoryLimit.into());
            }
            let mut stored = String::new();
            if stored.try_reserve_exact(target.len()).is_err()
                || output.stdout.try_reserve(1).is_err()
            {
                host.record_resource_limit(Engine::Bash, depth, "readlink memory limit reached");
                return Err(HostError::MemoryLimit.into());
            }
            stored.push_str(target);
            output.stdout.push(stored);
            output_bytes = total;
        } else {
            output.code = 1;
        }
    }
    Ok(output)
}

pub(super) fn cat_operands(arguments: &[String]) -> impl Iterator<Item = &str> {
    let mut options = true;
    arguments
        .iter()
        .map(String::as_str)
        .filter(move |argument| {
            if options && *argument == "--" {
                options = false;
                false
            } else {
                !options || *argument == "-" || !argument.starts_with('-')
            }
        })
}

pub(super) fn cat(
    emulator: &BashEmulator,
    arguments: &[String],
    raw_input: Option<&[u8]>,
    input_causes: &[CausalEntity],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let mut paths = cat_operands(arguments).peekable();
    if paths.peek().is_none() {
        let mut bytes = Vec::new();
        let mut bytes_reservation = None;
        let mut lines_reservation = None;
        append_reserved_bytes(
            &mut bytes,
            raw_input.unwrap_or_default(),
            &mut bytes_reservation,
            host,
            depth,
            "cat output memory limit reached",
        )?;
        let mut stdout = Vec::new();
        append_lossy_lines(
            raw_input.unwrap_or_default(),
            &mut stdout,
            &mut lines_reservation,
            host,
            depth,
            "cat output memory limit reached",
        )?;
        return Ok(CommandOutput {
            stdout,
            raw_stdout: Some(bytes),
            causes: input_causes.to_vec(),
            ..CommandOutput::default()
        });
    }

    let mut output = CommandOutput::default();
    let mut raw = Vec::new();
    let mut stdin_read = false;
    let mut raw_reservation = None;
    let mut lines_reservation = None;
    for path in paths {
        if path == "-" {
            if !stdin_read {
                let bytes = raw_input.unwrap_or_default();
                append_lossy_lines(
                    bytes,
                    &mut output.stdout,
                    &mut lines_reservation,
                    host,
                    depth,
                    "cat output memory limit reached",
                )?;
                append_reserved_bytes(
                    &mut raw,
                    bytes,
                    &mut raw_reservation,
                    host,
                    depth,
                    "cat output memory limit reached",
                )?;
                output.causes.extend_from_slice(input_causes);
                stdin_read = true;
            }
            continue;
        }
        let path = emulator.runtime.resolve_access_path(path);
        let (bytes, _input_reservation) =
            match read_utility_file_reserved(host, "cat", &path, "No such file", depth)? {
                Ok(file) => file,
                Err(mut error) => {
                    output.stderr.append(&mut error.stderr);
                    output.code = 1;
                    continue;
                }
            };
        append_lossy_lines(
            &bytes,
            &mut output.stdout,
            &mut lines_reservation,
            host,
            depth,
            "cat output memory limit reached",
        )?;
        append_reserved_bytes(
            &mut raw,
            &bytes,
            &mut raw_reservation,
            host,
            depth,
            "cat output memory limit reached",
        )?;
        output
            .causes
            .push(CausalEntity::VirtualFile { path: path.clone() });
    }
    output.causes.sort();
    output.causes.dedup();
    output.raw_stdout = Some(raw);
    Ok(output)
}

pub(super) fn append_reserved_bytes(
    output: &mut Vec<u8>,
    bytes: &[u8],
    reservation: &mut Option<MemoryReservation>,
    host: &mut dyn Host,
    depth: usize,
    message: &str,
) -> Result<(), BashError> {
    let needed = output
        .len()
        .checked_add(bytes.len())
        .ok_or_else(|| bash_memory_error(host, depth, message))?;
    let old_capacity = output.capacity();
    let required_growth = needed.saturating_sub(old_capacity);
    reserve_bash_memory(reservation, required_growth, host, depth, message)?;
    output
        .try_reserve_exact(bytes.len())
        .map_err(|_| bash_memory_error(host, depth, message))?;
    let actual_growth = output.capacity().saturating_sub(old_capacity);
    if actual_growth > required_growth {
        reserve_bash_memory(
            reservation,
            actual_growth - required_growth,
            host,
            depth,
            message,
        )?;
    }
    output.extend_from_slice(bytes);
    Ok(())
}

fn read_utility_file(
    host: &mut dyn Host,
    command: &str,
    path: &str,
    missing: &str,
    depth: usize,
) -> Result<Result<Vec<u8>, CommandOutput>, BashError> {
    let reason = match host.try_read_file(path, Engine::Bash, depth) {
        Ok(Some(bytes)) => return Ok(Ok(bytes)),
        Ok(None) => missing,
        Err(HostError::AccessDenied) => "Permission denied",
        Err(HostError::NotDirectory) => "Not a directory",
        Err(error) => return Err(error.into()),
    };
    Ok(Err(failure(format!("{command}: {path}: {reason}"))))
}

pub(super) type ReservedUtilityFile = (Vec<u8>, Option<MemoryReservation>);
pub(super) type UtilityFileResult = Result<ReservedUtilityFile, CommandOutput>;

pub(super) fn read_utility_file_reserved(
    host: &mut dyn Host,
    command: &str,
    path: &str,
    missing: &str,
    depth: usize,
) -> Result<UtilityFileResult, BashError> {
    let fallback = match host.try_read_file_reserved(path, Engine::Bash, depth) {
        Ok(Some(result)) => return Ok(Ok(result)),
        Ok(None) => return Ok(Err(failure(format!("{command}: {path}: {missing}")))),
        Err(HostError::UnsupportedOperation) => {
            match host.try_read_file(path, Engine::Bash, depth) {
                Ok(bytes) => bytes,
                Err(HostError::AccessDenied) => {
                    return Ok(Err(failure(format!(
                        "{command}: {path}: Permission denied"
                    ))));
                }
                Err(HostError::NotDirectory) => {
                    return Ok(Err(failure(format!("{command}: {path}: Not a directory"))));
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(HostError::AccessDenied) => {
            return Ok(Err(failure(format!(
                "{command}: {path}: Permission denied"
            ))));
        }
        Err(HostError::NotDirectory) => {
            return Ok(Err(failure(format!("{command}: {path}: Not a directory"))));
        }
        Err(error) => return Err(error.into()),
    };
    let Some(bytes) = fallback else {
        return Ok(Err(failure(format!("{command}: {path}: {missing}"))));
    };
    let memory_error = format!("{command} input memory limit reached");
    let reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(bytes.capacity()))
        .transpose()
        .map_err(|_| {
            host.record_resource_limit(Engine::Bash, depth, &memory_error);
            HostError::MemoryLimit
        })?;
    Ok(Ok((bytes, reservation)))
}

pub(super) fn reserve_bash_memory(
    reservation: &mut Option<MemoryReservation>,
    additional: usize,
    host: &mut dyn Host,
    depth: usize,
    message: &str,
) -> Result<(), BashError> {
    if additional == 0 {
        return Ok(());
    }
    if let Some(reservation) = reservation {
        reservation
            .grow(additional)
            .map_err(|_| bash_memory_error(host, depth, message))?;
    } else if let Some(budget) = host.memory_budget() {
        *reservation = Some(
            budget
                .reserve(additional)
                .map_err(|_| bash_memory_error(host, depth, message))?,
        );
    }
    Ok(())
}

pub(super) fn append_lossy_lines(
    bytes: &[u8],
    lines: &mut Vec<String>,
    reservation: &mut Option<MemoryReservation>,
    host: &mut dyn Host,
    depth: usize,
    message: &str,
) -> Result<(), BashError> {
    let (text, _text_reservation) = if let Ok(valid) = std::str::from_utf8(bytes) {
        (Cow::Borrowed(valid), None)
    } else {
        let (text, reservation) = decode_utf8_lossy_reserved(bytes, host.memory_budget())
            .map_err(|_| bash_memory_error(host, depth, message))?;
        (Cow::Owned(text), reservation)
    };
    for line in text.lines() {
        append_output_line(lines, line, reservation, host, depth, message)?;
    }
    Ok(())
}

pub(super) fn append_output_line(
    lines: &mut Vec<String>,
    line: &str,
    reservation: &mut Option<MemoryReservation>,
    host: &mut dyn Host,
    depth: usize,
    message: &str,
) -> Result<(), BashError> {
    append_output_line_parts(lines, &[line], reservation, host, depth, message)
}

pub(super) fn append_output_line_parts(
    lines: &mut Vec<String>,
    parts: &[&str],
    reservation: &mut Option<MemoryReservation>,
    host: &mut dyn Host,
    depth: usize,
    message: &str,
) -> Result<(), BashError> {
    let line_len = parts
        .iter()
        .try_fold(0usize, |total, part| total.checked_add(part.len()))
        .ok_or_else(|| bash_memory_error(host, depth, message))?;
    let new_len = lines
        .len()
        .checked_add(1)
        .ok_or_else(|| bash_memory_error(host, depth, message))?;
    let vector_bytes = new_len
        .checked_mul(std::mem::size_of::<String>())
        .ok_or_else(|| bash_memory_error(host, depth, message))?;
    let current_vector_bytes = lines
        .capacity()
        .checked_mul(std::mem::size_of::<String>())
        .ok_or_else(|| bash_memory_error(host, depth, message))?;
    let vector_growth = vector_bytes.saturating_sub(current_vector_bytes);
    reserve_bash_memory(
        reservation,
        vector_growth
            .checked_add(line_len)
            .ok_or_else(|| bash_memory_error(host, depth, message))?,
        host,
        depth,
        message,
    )?;
    let old_capacity = lines.capacity();
    lines
        .try_reserve_exact(1)
        .map_err(|_| bash_memory_error(host, depth, message))?;
    let actual_growth = lines
        .capacity()
        .saturating_sub(old_capacity)
        .saturating_mul(std::mem::size_of::<String>());
    if actual_growth > vector_growth {
        reserve_bash_memory(
            reservation,
            actual_growth - vector_growth,
            host,
            depth,
            message,
        )?;
    }
    let mut owned = String::new();
    owned
        .try_reserve_exact(line_len)
        .map_err(|_| bash_memory_error(host, depth, message))?;
    if owned.capacity() > line_len {
        reserve_bash_memory(
            reservation,
            owned.capacity() - line_len,
            host,
            depth,
            message,
        )?;
    }
    for part in parts {
        owned.push_str(part);
    }
    lines.push(owned);
    Ok(())
}

pub(super) fn bash_memory_error(host: &mut dyn Host, depth: usize, message: &str) -> BashError {
    host.record_resource_limit(Engine::Bash, depth, message);
    HostError::MemoryLimit.into()
}

fn allocate_base64_buffer(
    capacity: usize,
    extra: usize,
    host: &mut dyn Host,
    depth: usize,
    message: &str,
) -> Result<(Vec<u8>, Option<MemoryReservation>), BashError> {
    let reserved = capacity
        .checked_add(extra)
        .ok_or_else(|| bash_memory_error(host, depth, message))?;
    let mut reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(reserved))
        .transpose()
        .map_err(|_| bash_memory_error(host, depth, message))?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(capacity)
        .map_err(|_| bash_memory_error(host, depth, message))?;
    if let Some(reservation) = &mut reservation {
        reservation
            .grow(bytes.capacity().saturating_sub(capacity))
            .map_err(|_| bash_memory_error(host, depth, message))?;
    }
    bytes.resize(capacity, 0);
    Ok((bytes, reservation))
}

fn encode_base64_output(
    bytes: &[u8],
    causes: Vec<CausalEntity>,
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    if bytes.is_empty() {
        return Ok(success());
    }
    let encoded_len = bytes
        .len()
        .checked_add(2)
        .and_then(|length| length.checked_div(3))
        .and_then(|length| length.checked_mul(4))
        .ok_or_else(|| bash_memory_error(host, depth, "base64 output memory limit reached"))?;
    let (mut encoded, mut reservation) = allocate_base64_buffer(
        encoded_len,
        std::mem::size_of::<String>(),
        host,
        depth,
        "base64 output memory limit reached",
    )?;
    let written = match base64::engine::general_purpose::STANDARD.encode_slice(bytes, &mut encoded)
    {
        Ok(written) => written,
        Err(error) => return Ok(failure(format!("base64: {error}"))),
    };
    encoded.truncate(written);
    let encoded = match String::from_utf8(encoded) {
        Ok(encoded) => encoded,
        Err(error) => return Ok(failure(format!("base64: {error}"))),
    };
    let mut stdout = Vec::new();
    stdout
        .try_reserve_exact(1)
        .map_err(|_| bash_memory_error(host, depth, "base64 output memory limit reached"))?;
    if let Some(reservation) = &mut reservation {
        let allocated = stdout
            .capacity()
            .saturating_mul(std::mem::size_of::<String>());
        reservation
            .grow(allocated.saturating_sub(std::mem::size_of::<String>()))
            .map_err(|_| bash_memory_error(host, depth, "base64 output memory limit reached"))?;
    }
    stdout.push(encoded);
    Ok(CommandOutput {
        stdout,
        causes,
        ..CommandOutput::default()
    })
}

struct PreparedBase64Input<'a> {
    text: Cow<'a, str>,
    _lossy_reservation: Option<MemoryReservation>,
    _filtered_reservation: Option<MemoryReservation>,
}

fn prepare_base64_input<'a>(
    bytes: &'a [u8],
    host: &mut dyn Host,
    depth: usize,
) -> Result<PreparedBase64Input<'a>, BashError> {
    let mut lossy_reservation = None;
    let lossy = if let Ok(valid) = std::str::from_utf8(bytes) {
        Cow::Borrowed(valid)
    } else {
        let (lossy, reservation) = decode_utf8_lossy_reserved(bytes, host.memory_budget())
            .map_err(|_| bash_memory_error(host, depth, "base64 decode memory limit reached"))?;
        lossy_reservation = reservation;
        Cow::Owned(lossy)
    };
    if !lossy.chars().any(char::is_whitespace) {
        return Ok(PreparedBase64Input {
            text: lossy,
            _lossy_reservation: lossy_reservation,
            _filtered_reservation: None,
        });
    }
    let length = lossy
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .try_fold(0usize, |length, ch| length.checked_add(ch.len_utf8()))
        .ok_or_else(|| bash_memory_error(host, depth, "base64 decode memory limit reached"))?;
    let mut reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(length))
        .transpose()
        .map_err(|_| bash_memory_error(host, depth, "base64 decode memory limit reached"))?;
    let mut filtered = String::new();
    filtered
        .try_reserve_exact(length)
        .map_err(|_| bash_memory_error(host, depth, "base64 decode memory limit reached"))?;
    if let Some(reservation) = &mut reservation {
        reservation
            .grow(filtered.capacity().saturating_sub(length))
            .map_err(|_| bash_memory_error(host, depth, "base64 decode memory limit reached"))?;
    }
    for ch in lossy.chars().filter(|ch| !ch.is_whitespace()) {
        filtered.push(ch);
    }
    Ok(PreparedBase64Input {
        text: Cow::Owned(filtered),
        _lossy_reservation: lossy_reservation,
        _filtered_reservation: reservation,
    })
}

fn decode_base64_input(
    bytes: &[u8],
    causes: &[CausalEntity],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let encoded = prepare_base64_input(bytes, host, depth)?;
    let capacity = encoded
        .text
        .len()
        .checked_add(3)
        .and_then(|length| length.checked_div(4))
        .and_then(|groups| groups.checked_mul(3))
        .ok_or_else(|| bash_memory_error(host, depth, "base64 decode memory limit reached"))?;
    let (mut decoded, _decoded_reservation) = allocate_base64_buffer(
        capacity,
        0,
        host,
        depth,
        "base64 decode memory limit reached",
    )?;
    let written = match base64::engine::general_purpose::STANDARD
        .decode_slice(encoded.text.as_bytes(), &mut decoded)
    {
        Ok(written) => written,
        Err(error) => return Ok(failure(format!("base64: invalid input: {error}"))),
    };
    decoded.truncate(written);
    let mut stdout = Vec::new();
    let mut stdout_reservation = None;
    append_lossy_lines(
        &decoded,
        &mut stdout,
        &mut stdout_reservation,
        host,
        depth,
        "base64 decode memory limit reached",
    )?;
    let artifact_id = host.add_artifact(
        if std::str::from_utf8(&decoded).is_ok() {
            ArtifactKind::DecodedText
        } else {
            ArtifactKind::Binary
        },
        "base64-decoded",
        "application/octet-stream",
        &decoded,
        depth,
    );
    let artifact = CausalEntity::Artifact { id: artifact_id };
    for source in causes {
        host.add_causal_edge(CausalEdge {
            from: source.clone(),
            to: artifact.clone(),
            relation: CausalRelation::Decoded,
            depth,
        });
    }
    host.emit(
        TraceEvent::new(
            depth,
            Engine::Bash,
            EventKind::Decode,
            "decoded Base64 with Bash base64 builtin",
        )
        .with_data("decoded_bytes", decoded.len().to_string()),
    );
    Ok(CommandOutput {
        stdout,
        raw_stdout: Some(decoded),
        causes: vec![artifact],
        ..CommandOutput::default()
    })
}

pub(super) fn base64_command(
    emulator: &BashEmulator,
    arguments: &[String],
    raw_input: Option<&[u8]>,
    input_causes: &[CausalEntity],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let decode = arguments
        .iter()
        .any(|argument| matches!(argument.as_str(), "-d" | "-D" | "--decode"));
    let file = arguments.iter().find(|argument| !argument.starts_with('-'));
    let (bytes, causes, _input_reservation) = if let Some(path) = file {
        let path = emulator.runtime.resolve_access_path(path);
        let (bytes, reservation) = match read_utility_file_reserved(
            host,
            "base64",
            &path,
            "No such file or directory",
            depth,
        )? {
            Ok((bytes, reservation)) => (bytes, reservation),
            Err(output) => return Ok(output),
        };
        (
            Cow::Owned(bytes),
            vec![CausalEntity::VirtualFile { path }],
            reservation,
        )
    } else {
        (
            Cow::Borrowed(raw_input.unwrap_or_default()),
            input_causes.to_vec(),
            None,
        )
    };
    if !decode {
        return encode_base64_output(bytes.as_ref(), causes, host, depth);
    }
    decode_base64_input(bytes.as_ref(), &causes, host, depth)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn gzip_command(
    emulator: &BashEmulator,
    name: &str,
    arguments: &[String],
    raw_input: Option<&[u8]>,
    input_causes: &[CausalEntity],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    if !gzip_decompression(name, arguments) {
        return Ok(failure(
            "gzip: compression mode is not modeled; use -d for decompression",
        ));
    }
    let file = arguments.iter().find(|argument| !argument.starts_with('-'));
    let (file_bytes, mut causes) = if let Some(path) = file {
        let path = emulator.runtime.resolve_access_path(path);
        let bytes =
            match read_utility_file(host, "gzip", &path, "No such file or directory", depth)? {
                Ok(bytes) => bytes,
                Err(output) => return Ok(output),
            };
        (Some(bytes), vec![CausalEntity::VirtualFile { path }])
    } else {
        (None, input_causes.to_vec())
    };
    let Ok((compressed, _compressed_reservation)) =
        stage_gzip_input(file_bytes, raw_input, host, depth)
    else {
        return Err(BashError::Host(HostError::MemoryLimit));
    };
    let limit = host.limits().max_artifact_bytes;
    let (decoded, _decoded_reservation) = match read_bounded_reserved(
        GzDecoder::new(compressed.as_slice()),
        limit,
        host.memory_budget(),
    ) {
        Ok(decoded) => decoded,
        Err(BoundedReadError::MemoryLimit | BoundedReadError::Allocation) => {
            host.record_resource_limit(Engine::Bash, depth, "gzip expansion memory limit reached");
            return Err(BashError::Host(HostError::MemoryLimit));
        }
        Err(BoundedReadError::Limit) => {
            host.record_resource_limit(Engine::Bash, depth, "gzip expansion limit reached");
            host.warning(format!(
                "gzip expansion exceeded artifact limit: {limit} bytes"
            ));
            return Ok(failure(
                "gzip: decompressed output exceeded analysis limits",
            ));
        }
        Err(BoundedReadError::Io(error)) => {
            return Ok(failure(format!("gzip: invalid compressed data: {error}")))
        }
    };
    let artifact_id = host.add_artifact(
        if std::str::from_utf8(&decoded).is_ok() {
            ArtifactKind::DecodedText
        } else {
            ArtifactKind::Binary
        },
        "gzip-decoded",
        "application/octet-stream",
        &decoded,
        depth,
    );
    let artifact = CausalEntity::Artifact { id: artifact_id };
    for source in &causes {
        host.add_causal_edge(CausalEdge {
            from: source.clone(),
            to: artifact.clone(),
            relation: CausalRelation::Decoded,
            depth,
        });
    }
    causes.clear();
    causes.push(artifact);
    host.emit(
        TraceEvent::new(
            depth,
            Engine::Bash,
            EventKind::Decode,
            "decompressed GZip with Bash gzip builtin",
        )
        .with_data("decoded_bytes", decoded.len().to_string()),
    );
    Ok(CommandOutput {
        stdout: String::from_utf8_lossy(&decoded)
            .lines()
            .map(str::to_owned)
            .collect(),
        raw_stdout: Some(decoded),
        causes,
        ..CommandOutput::default()
    })
}

pub(super) fn gzip_decompression(name: &str, arguments: &[String]) -> bool {
    name == "gunzip"
        || arguments
            .iter()
            .any(|argument| matches!(argument.as_str(), "-d" | "-dc" | "-cd" | "--decompress"))
}

fn stage_gzip_input(
    file_bytes: Option<Vec<u8>>,
    raw_input: Option<&[u8]>,
    host: &mut dyn Host,
    depth: usize,
) -> Result<(Vec<u8>, Option<emulator_core::memory::MemoryReservation>), ()> {
    let input_len = file_bytes
        .as_ref()
        .map_or_else(|| raw_input.unwrap_or_default().len(), Vec::len);
    let reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(input_len))
        .transpose()
        .map_err(|_| ());
    let Ok(reservation) = reservation else {
        host.record_resource_limit(Engine::Bash, depth, "gzip input memory limit reached");
        return Err(());
    };
    let compressed = if let Some(bytes) = file_bytes {
        bytes
    } else {
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(input_len).is_err() {
            host.record_resource_limit(Engine::Bash, depth, "gzip input memory limit reached");
            return Err(());
        }
        bytes.extend_from_slice(raw_input.unwrap_or_default());
        bytes
    };
    Ok((compressed, reservation))
}

pub(super) fn copy(
    emulator: &BashEmulator,
    arguments: &[String],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let paths = arguments
        .iter()
        .filter(|argument| !argument.starts_with('-'))
        .collect::<Vec<_>>();
    let [source, target] = paths.as_slice() else {
        return Ok(failure("cp: expected source and destination"));
    };
    if source.is_empty() || target.is_empty() {
        return Ok(failure("cp: '': No such file or directory"));
    }
    let source = emulator.runtime.resolve_access_path(source);
    let target = emulator.runtime.resolve_access_path(target);
    let bytes = match read_utility_file(host, "cp", &source, "No such file", depth)? {
        Ok(bytes) => bytes,
        Err(output) => return Ok(output),
    };
    let target = transfer_destination(host, &source, &target);
    match host.write_file_from(
        &target,
        &bytes,
        false,
        Engine::Bash,
        depth,
        &[CausalEntity::VirtualFile {
            path: source.clone(),
        }],
        CausalRelation::Copied,
    ) {
        Ok(()) => {}
        Err(HostError::AccessDenied) => {
            return Ok(failure(format!("cp: {target}: Permission denied")));
        }
        Err(HostError::NotDirectory) => {
            return Ok(failure(format!("cp: {target}: Not a directory")));
        }
        Err(HostError::IsDirectory) => {
            return Ok(failure(format!("cp: {target}: Is a directory")));
        }
        Err(error) => return Err(error.into()),
    }
    Ok(success())
}

pub(super) fn move_file(
    emulator: &BashEmulator,
    arguments: &[String],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let paths = arguments
        .iter()
        .filter(|argument| !argument.starts_with('-'))
        .collect::<Vec<_>>();
    let [source, target] = paths.as_slice() else {
        return Ok(failure("mv: expected source and destination"));
    };
    if source.is_empty() || target.is_empty() {
        return Ok(failure("mv: '': No such file or directory"));
    }
    let source = emulator.runtime.resolve_access_path(source);
    let target = emulator.runtime.resolve_access_path(target);
    let target = transfer_destination(host, &source, &target);
    match host.move_file(&source, &target, Engine::Bash, depth) {
        Ok(true) => {}
        Ok(false) => return Ok(failure(format!("mv: unable to move {source}"))),
        Err(HostError::AccessDenied) => {
            return Ok(failure(format!(
                "mv: cannot move {source} to {target}: Permission denied"
            )));
        }
        Err(HostError::NotDirectory) => {
            return Ok(failure(format!(
                "mv: cannot move {source} to {target}: Not a directory"
            )));
        }
        Err(HostError::IsDirectory) => {
            return Ok(failure(format!(
                "mv: cannot move {source} to {target}: Is a directory"
            )));
        }
        Err(HostError::AlreadyExists) => {
            return Ok(failure(format!(
                "mv: cannot move {source} to {target}: File exists"
            )));
        }
        Err(error) => return Err(error.into()),
    }
    host.add_causal_edge(emulator_core::CausalEdge {
        from: CausalEntity::VirtualFile { path: source },
        to: CausalEntity::VirtualFile { path: target },
        relation: CausalRelation::Copied,
        depth,
    });
    Ok(success())
}

fn transfer_destination(host: &dyn Host, source: &str, target: &str) -> String {
    if host.directory_exists(target) {
        let name = source.rsplit('/').next().unwrap_or_default();
        format!("{}/{name}", target.trim_end_matches('/'))
    } else {
        target.to_owned()
    }
}

fn create_symbolic_link(
    source: &str,
    target: &str,
    host: &mut dyn Host,
    depth: usize,
    force: bool,
    errors: &mut Vec<String>,
) -> Result<(), BashError> {
    let destination = if host.directory_exists(target) {
        let name = source
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or_default();
        format!("{}/{name}", target.trim_end_matches('/'))
    } else {
        target.to_owned()
    };
    let result = match host.create_symbolic_link(source, &destination, Engine::Bash, depth) {
        Err(HostError::AlreadyExists) if force => {
            let removed = host.try_delete_file(&destination, Engine::Bash, depth);
            host.check_analysis_limit()?;
            match removed {
                Ok(true) => host.create_symbolic_link(source, &destination, Engine::Bash, depth),
                Ok(false) => Err(HostError::AccessDenied),
                Err(error) => Err(error),
            }
        }
        result => result,
    };
    let reason = match result {
        Ok(true) => return Ok(()),
        Ok(false) | Err(HostError::NotFound) => "No such file or directory",
        Err(HostError::AccessDenied) => "Permission denied",
        Err(HostError::AlreadyExists) => "File exists",
        Err(HostError::NotDirectory) => "Not a directory",
        Err(HostError::IsDirectory) => "Is a directory",
        Err(error) => return Err(error.into()),
    };
    errors.push(format!(
        "ln: failed to create symbolic link {destination} -> {source}: {reason}"
    ));
    Ok(())
}

fn force_hard_link(
    source: &str,
    destination: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Option<bool>, HostError> {
    match host.same_directory_entry(source, destination) {
        Some(true) => Ok(None),
        Some(false) => {
            let removed = host.try_delete_file(destination, Engine::Bash, depth);
            host.check_analysis_limit()?;
            match removed {
                Ok(true) => host
                    .create_hard_link(source, destination, Engine::Bash, depth)
                    .map(Some),
                Ok(false) => Err(HostError::AccessDenied),
                Err(error) => Err(error),
            }
        }
        None => Err(HostError::AlreadyExists),
    }
}

fn parse_ln_arguments(arguments: &[String]) -> Result<(Vec<&str>, bool, bool), &str> {
    let mut operands = Vec::new();
    let mut options = true;
    let mut symbolic = false;
    let mut force = false;
    for argument in arguments {
        if options && argument == "--" {
            options = false;
        } else if options && argument.starts_with('-') && argument != "-" {
            match argument.as_str() {
                "--symbolic" => symbolic = true,
                "--force" => force = true,
                _ if !argument.starts_with("--")
                    && argument[1..].chars().all(|flag| matches!(flag, 's' | 'f')) =>
                {
                    symbolic |= argument[1..].contains('s');
                    force |= argument[1..].contains('f');
                }
                _ => return Err(argument),
            }
        } else {
            operands.push(argument.as_str());
        }
    }
    Ok((operands, symbolic, force))
}

pub(super) fn hard_link(
    emulator: &BashEmulator,
    arguments: &[String],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let (operands, symbolic, force) = match parse_ln_arguments(arguments) {
        Ok(options) => options,
        Err(argument) => {
            host.unsupported(Engine::Bash, depth, "ln options are not modeled");
            return Ok(failure(format!("ln: unsupported option: {argument}")));
        }
    };
    if operands.is_empty() {
        return Ok(failure("ln: missing file operand"));
    }
    let (sources, target) = if operands.len() == 1 {
        (operands.as_slice(), ".")
    } else {
        let (sources, target) = operands.split_at(operands.len() - 1);
        (sources, target[0])
    };
    if target.is_empty() {
        return Ok(failure("ln: '': No such file or directory"));
    }
    let target_has_separator = target.ends_with('/');
    let target = emulator.runtime.resolve_access_path(target);
    if target_has_separator && !host.directory_exists(&target) {
        let reason = if host.virtual_file_size(&target).is_some() {
            "Not a directory"
        } else {
            "No such file or directory"
        };
        return Ok(failure(format!("ln: {target}/: {reason}")));
    }
    if sources.len() > 1 && !host.directory_exists(&target) {
        return Ok(failure(format!("ln: {target}: Not a directory")));
    }
    let mut errors = Vec::new();
    for source in sources {
        if source.is_empty() {
            errors.push("ln: '': No such file or directory".into());
            continue;
        }
        if symbolic {
            create_symbolic_link(source, &target, host, depth, force, &mut errors)?;
            continue;
        }
        let source_has_separator = source.ends_with('/');
        let source = emulator.runtime.resolve_access_path(source);
        let destination = transfer_destination(host, &source, &target);
        if host.directory_exists(&source) {
            errors.push(format!("ln: {source}: hard link not allowed for directory"));
            continue;
        }
        if source_has_separator {
            let reason = if host.virtual_file_size(&source).is_some() {
                "Not a directory"
            } else {
                "No such file or directory"
            };
            errors.push(format!("ln: {source}/: {reason}"));
            continue;
        }
        let attempt = host.create_hard_link(&source, &destination, Engine::Bash, depth);
        let attempt = match attempt {
            Err(HostError::AlreadyExists) if force => {
                match force_hard_link(&source, &destination, host, depth) {
                    Ok(None) => {
                        errors.push(format!(
                            "ln: {source} and {destination} are the same directory entry"
                        ));
                        continue;
                    }
                    Ok(Some(success)) => Ok(success),
                    Err(error) => Err(error),
                }
            }
            result => result,
        };
        let reason = match attempt {
            Ok(true) => continue,
            Ok(false) => "No such file or directory",
            Err(HostError::AccessDenied) => "Permission denied",
            Err(HostError::AlreadyExists) => "File exists",
            Err(HostError::NotDirectory) => "Not a directory",
            Err(HostError::IsDirectory) => "Is a directory",
            Err(error) => return Err(error.into()),
        };
        errors.push(format!(
            "ln: failed to create hard link {destination} to {source}: {reason}"
        ));
    }
    Ok(CommandOutput {
        code: i32::from(!errors.is_empty()),
        stderr: errors,
        ..CommandOutput::default()
    })
}

pub(super) fn chmod(
    emulator: &BashEmulator,
    arguments: &[String],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let Some(mode) = arguments.first() else {
        return Ok(failure("chmod: missing mode"));
    };
    if arguments.len() < 2 {
        return Ok(failure("chmod: missing file"));
    }
    let mut errors = Vec::new();
    let umask = host.creation_umask().unwrap_or(0o022);
    for path in &arguments[1..] {
        if path.is_empty() {
            errors.push("chmod: '': No such file or directory".into());
            continue;
        }
        let path = emulator.runtime.resolve_access_path(path);
        let update = match emulator_core::permissions::apply_to_path_with_umask(
            host,
            &path,
            mode,
            umask,
            Engine::Bash,
            depth,
        ) {
            Ok(update) => update,
            Err(HostError::AccessDenied) => {
                errors.push(format!("chmod: {path}: Permission denied"));
                continue;
            }
            Err(HostError::NotDirectory) => {
                errors.push(format!("chmod: {path}: Not a directory"));
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        match update {
            emulator_core::permissions::ModeUpdate::Applied => {}
            emulator_core::permissions::ModeUpdate::Invalid => {
                return Ok(failure(format!("chmod: invalid mode: {mode}")));
            }
            emulator_core::permissions::ModeUpdate::Missing => {
                errors.push(format!("chmod: file not found: {path}"));
            }
            emulator_core::permissions::ModeUpdate::Unsupported => {
                host.unsupported(Engine::Bash, depth, "chmod mode is unavailable");
                errors.push(format!("chmod: unsupported mode: {path}"));
            }
        }
    }
    Ok(CommandOutput {
        code: i32::from(!errors.is_empty()),
        stderr: errors,
        ..CommandOutput::default()
    })
}
