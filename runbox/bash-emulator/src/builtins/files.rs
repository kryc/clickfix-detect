use super::{failure, success};
use crate::{BashEmulator, BashError, CommandOutput};
use emulator_core::memory::{decode_utf8_lossy_reserved, MemoryReservation};
use emulator_core::{CausalEntity, Engine, Host, HostError};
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

pub(super) fn read_utility_file(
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
