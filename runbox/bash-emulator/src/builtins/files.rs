use super::{failure, line, success, virtual_file_size};
use crate::{BashEmulator, BashError, CommandOutput};
use base64::Engine as _;
use emulator_core::memory::{read_bounded, BoundedReadError, MemoryReservation};
use emulator_core::{
    ArtifactKind, CausalEdge, CausalEntity, CausalRelation, Engine, EventKind, Host, HostError,
    TraceEvent, VirtualTimestamps,
};
use flate2::read::GzDecoder;
use std::collections::BTreeMap;
use std::fmt::Write as _;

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

struct TouchOptions<'a> {
    paths: Vec<&'a String>,
    reference: Option<&'a str>,
    timestamp: Option<&'a str>,
    update_access: bool,
    update_modified: bool,
    no_create: bool,
}

fn touch_times(
    mut timestamps: VirtualTimestamps,
    reference: Option<VirtualTimestamps>,
    now: i64,
    update_access: bool,
    update_modified: bool,
) -> VirtualTimestamps {
    if update_access {
        timestamps.accessed_millis = reference.map_or(now, |time| time.accessed_millis);
    }
    if update_modified {
        timestamps.modified_millis = reference.map_or(now, |time| time.modified_millis);
    }
    timestamps
}

fn touch_file(
    host: &mut dyn Host,
    path: &str,
    reference: Option<VirtualTimestamps>,
    update_access: bool,
    update_modified: bool,
    depth: usize,
) -> Result<(), HostError> {
    let update =
        |timestamps, now| touch_times(timestamps, reference, now, update_access, update_modified);
    let previous = host.file_timestamps(path);
    if let Some(timestamps) = previous {
        let timestamps = update(timestamps, host.virtual_time().unix_millis);
        if host.set_file_timestamps(path, timestamps, Engine::Bash, depth)? {
            return Ok(());
        }
    }
    host.write_file(path, &[], true, Engine::Bash, depth)?;
    if let Some(timestamps) = previous.or_else(|| host.file_timestamps(path)) {
        let timestamps = update(timestamps, host.virtual_time().unix_millis);
        host.set_file_timestamps(path, timestamps, Engine::Bash, depth)?;
    }
    Ok(())
}

fn touch_error(output: &mut CommandOutput, path: &str, error: HostError) -> Result<(), BashError> {
    let message = match error {
        HostError::AccessDenied => "Permission denied",
        HostError::NotDirectory => "Not a directory",
        HostError::NotFound => "No such file or directory",
        error => return Err(error.into()),
    };
    output.stderr.push(format!("touch: {path}: {message}"));
    output.code = 1;
    Ok(())
}

fn touch_options(arguments: &[String]) -> Result<TouchOptions<'_>, String> {
    let mut update_access = false;
    let mut update_modified = false;
    let mut no_create = false;
    let mut parse_options = true;
    let mut paths = Vec::new();
    let mut reference = None;
    let mut timestamp = None;
    let mut arguments = arguments.iter();
    while let Some(argument) = arguments.next() {
        if parse_options && argument == "--" {
            parse_options = false;
        } else if parse_options && argument == "--no-create" {
            no_create = true;
        } else if parse_options && argument == "--reference" {
            let Some(path) = arguments.next() else {
                return Err("touch: --reference requires an argument".into());
            };
            reference = Some(path.as_str());
        } else if parse_options && argument.starts_with("--reference=") {
            reference = Some(&argument["--reference=".len()..]);
        } else if parse_options && argument.starts_with('-') && argument.len() > 1 {
            for (index, flag) in argument[1..].char_indices() {
                match flag {
                    'a' => update_access = true,
                    'm' => update_modified = true,
                    'c' => no_create = true,
                    'r' => {
                        let inline = &argument[index + 2..];
                        reference = if inline.is_empty() {
                            arguments.next().map(String::as_str)
                        } else {
                            Some(inline)
                        };
                        if reference.is_none() {
                            return Err("touch: -r requires an argument".into());
                        }
                        break;
                    }
                    't' => {
                        let inline = &argument[index + 2..];
                        timestamp = if inline.is_empty() {
                            arguments.next().map(String::as_str)
                        } else {
                            Some(inline)
                        };
                        if timestamp.is_none() {
                            return Err("touch: -t requires an argument".into());
                        }
                        break;
                    }
                    _ => return Err(format!("touch: invalid option -- '{flag}'")),
                }
            }
        } else {
            paths.push(argument);
        }
    }
    if paths.is_empty() {
        return Err("touch: missing operand".into());
    }
    if reference.is_some() && timestamp.is_some() {
        return Err("touch: cannot specify multiple time sources".into());
    }
    if !update_access && !update_modified {
        update_access = true;
        update_modified = true;
    }
    Ok(TouchOptions {
        paths,
        reference,
        timestamp,
        update_access,
        update_modified,
        no_create,
    })
}

fn parse_touch_timestamp(stamp: &str, now: i64) -> Option<i64> {
    use chrono::Datelike;

    let (date, seconds) = stamp.split_once('.').map_or((stamp, "00"), |parts| parts);
    if !date.bytes().all(|byte| byte.is_ascii_digit())
        || seconds.len() != 2
        || !seconds.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let (year, date) = match date.len() {
        8 => (chrono::DateTime::from_timestamp_millis(now)?.year(), date),
        10 => {
            let year = date[..2].parse::<i32>().ok()?;
            (
                if year <= 68 { 2000 + year } else { 1900 + year },
                &date[2..],
            )
        }
        12 => (date[..4].parse().ok()?, &date[4..]),
        _ => return None,
    };
    let month = date[..2].parse().ok()?;
    let day = date[2..4].parse().ok()?;
    let hour = date[4..6].parse().ok()?;
    let minute = date[6..8].parse().ok()?;
    let second = seconds.parse().ok()?;
    Some(
        chrono::NaiveDate::from_ymd_opt(year, month, day)?
            .and_hms_opt(hour, minute, second)?
            .and_utc()
            .timestamp_millis(),
    )
}

pub(super) fn touch(
    emulator: &BashEmulator,
    arguments: &[String],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let options = match touch_options(arguments) {
        Ok(options) => options,
        Err(message) => return Ok(failure(message)),
    };
    let mut output = CommandOutput::default();
    let reference = if let Some(path) = options.reference {
        if path.is_empty() {
            return Ok(failure("touch: '': No such file or directory"));
        }
        let path = emulator.runtime.resolve_access_path(path);
        if let Err(error) = host.check_path_search(&path) {
            touch_error(&mut output, &path, error)?;
            return Ok(output);
        }
        let Some(timestamps) = host
            .file_timestamps(&path)
            .or_else(|| host.directory_timestamps(&path))
        else {
            return Ok(failure(format!("touch: {path}: No such file or directory")));
        };
        Some(timestamps)
    } else if let Some(stamp) = options.timestamp {
        let Some(millis) = parse_touch_timestamp(stamp, host.virtual_time().unix_millis) else {
            return Ok(failure(format!("touch: invalid date format '{stamp}'")));
        };
        Some(VirtualTimestamps {
            created_millis: millis,
            modified_millis: millis,
            accessed_millis: millis,
        })
    } else {
        None
    };
    for path in options.paths {
        if path.is_empty() {
            if !options.no_create {
                output
                    .stderr
                    .push("touch: '': No such file or directory".into());
                output.code = 1;
            }
            continue;
        }
        let path = emulator.runtime.resolve_access_path(path);
        if let Err(error) = host.check_path_search(&path) {
            if options.no_create && matches!(error, HostError::NotFound) {
                continue;
            }
            touch_error(&mut output, &path, error)?;
            continue;
        }
        if options.no_create
            && !host.directory_exists(&path)
            && host.virtual_file_size(&path).is_none()
        {
            match host.try_read_file(&path, Engine::Bash, depth) {
                Ok(None) => continue,
                Ok(Some(_)) | Err(HostError::AccessDenied | HostError::NotDirectory) => {}
                Err(error) => return Err(error.into()),
            }
        }
        let touched = if host.directory_exists(&path) {
            if !host.can_search_path(&path) {
                Err(HostError::AccessDenied)
            } else if let Some(timestamps) = host.directory_timestamps(&path) {
                let timestamps = touch_times(
                    timestamps,
                    reference,
                    host.virtual_time().unix_millis,
                    options.update_access,
                    options.update_modified,
                );
                host.set_directory_timestamps(&path, timestamps, Engine::Bash, depth)
                    .map(|_| ())
            } else {
                Ok(())
            }
        } else {
            touch_file(
                host,
                &path,
                reference,
                options.update_access,
                options.update_modified,
                depth,
            )
        };
        if let Err(error) = touched {
            touch_error(&mut output, &path, error)?;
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
        let bytes = raw_input.unwrap_or_default().to_vec();
        return Ok(CommandOutput {
            stdout: crate::bytes_to_lines(&bytes),
            raw_stdout: Some(bytes),
            causes: input_causes.to_vec(),
            ..CommandOutput::default()
        });
    }

    let mut output = CommandOutput::default();
    let mut raw = Vec::new();
    let mut stdin_read = false;
    for path in paths {
        if path == "-" {
            if !stdin_read {
                let bytes = raw_input.unwrap_or_default();
                output.stdout.extend(crate::bytes_to_lines(bytes));
                raw.extend_from_slice(bytes);
                output.causes.extend_from_slice(input_causes);
                stdin_read = true;
            }
            continue;
        }
        let path = emulator.runtime.resolve_access_path(path);
        let bytes = match host.try_read_file(&path, Engine::Bash, depth) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                output.stderr.push(format!("cat: {path}: No such file"));
                output.code = 1;
                continue;
            }
            Err(HostError::AccessDenied) => {
                output
                    .stderr
                    .push(format!("cat: {path}: Permission denied"));
                output.code = 1;
                continue;
            }
            Err(HostError::NotDirectory) => {
                output.stderr.push(format!("cat: {path}: Not a directory"));
                output.code = 1;
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        output
            .stdout
            .extend(String::from_utf8_lossy(&bytes).lines().map(str::to_owned));
        raw.extend_from_slice(&bytes);
        output
            .causes
            .push(CausalEntity::VirtualFile { path: path.clone() });
    }
    output.causes.sort();
    output.causes.dedup();
    output.raw_stdout = Some(raw);
    Ok(output)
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
    let (bytes, causes) = if let Some(path) = file {
        let path = emulator.runtime.resolve_access_path(path);
        let bytes =
            match read_utility_file(host, "base64", &path, "No such file or directory", depth)? {
                Ok(bytes) => bytes,
                Err(output) => return Ok(output),
            };
        (bytes, vec![CausalEntity::VirtualFile { path }])
    } else {
        (
            raw_input.unwrap_or_default().to_vec(),
            input_causes.to_vec(),
        )
    };
    if !decode {
        if bytes.is_empty() {
            return Ok(success());
        }
        let mut output = line(base64::engine::general_purpose::STANDARD.encode(bytes));
        output.causes = causes;
        return Ok(output);
    }
    let encoded = String::from_utf8_lossy(&bytes)
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect::<String>();
    let decoded = match base64::engine::general_purpose::STANDARD.decode(encoded) {
        Ok(decoded) => decoded,
        Err(error) => return Ok(failure(format!("base64: invalid input: {error}"))),
    };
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
    for source in &causes {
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
        stdout: String::from_utf8_lossy(&decoded)
            .lines()
            .map(str::to_owned)
            .collect(),
        raw_stdout: Some(decoded),
        causes: vec![artifact],
        ..CommandOutput::default()
    })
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
    let decoded = match read_bounded(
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

#[derive(Debug, Default)]
struct LsOptions {
    hidden: LsHidden,
    long: bool,
    directory: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
enum LsHidden {
    #[default]
    Normal,
    AlmostAll,
    All,
}

#[derive(Debug)]
enum LsEntry {
    Directory { path: String },
    File { path: String, size: usize },
    Link { path: String },
}

/// Bounds the link targets copied into long-format listings.
struct LinkListing {
    reservation: Option<MemoryReservation>,
    output_bytes: usize,
}

impl LinkListing {
    fn new(host: &mut dyn Host, depth: usize) -> Result<Self, BashError> {
        let Ok(reservation) = host
            .memory_budget()
            .map(|budget| budget.reserve(0))
            .transpose()
        else {
            return Err(Self::memory_limit(host, depth));
        };
        Ok(Self {
            reservation,
            output_bytes: 0,
        })
    }

    fn memory_limit(host: &mut dyn Host, depth: usize) -> BashError {
        host.record_resource_limit(Engine::Bash, depth, "ls memory limit reached");
        HostError::MemoryLimit.into()
    }

    /// Returns `None` once the output limit is exhausted.
    fn format(
        &mut self,
        name: &str,
        path: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<String>, BashError> {
        let target = host.symbolic_link_target(path);
        let length = target.map_or(0, str::len);
        let digits = length
            .checked_ilog10()
            .map_or(1, |digits| digits as usize + 1);
        let Some(line_size) = "lrwxrwxrwx 1 analysis analysis "
            .len()
            .checked_add(digits.max(8))
            .and_then(|size| size.checked_add(" Jan  1 00:00 ".len()))
            .and_then(|size| size.checked_add(name.len()))
            .and_then(|size| {
                if target.is_some() {
                    size.checked_add(" -> ".len())?.checked_add(length)
                } else {
                    Some(size)
                }
            })
        else {
            host.record_resource_limit(Engine::Bash, depth, "ls output limit reached");
            return Ok(None);
        };
        let Some(total) = self
            .output_bytes
            .checked_add(line_size.saturating_add(1))
            .filter(|total| *total <= host.limits().max_total_artifact_bytes)
        else {
            host.record_resource_limit(Engine::Bash, depth, "ls output limit reached");
            return Ok(None);
        };
        if self.reservation.as_mut().is_some_and(|guard| {
            guard
                .grow(line_size.saturating_add(std::mem::size_of::<String>()))
                .is_err()
        }) {
            return Err(Self::memory_limit(host, depth));
        }
        let mut line = String::new();
        if line.try_reserve_exact(line_size).is_err() {
            return Err(Self::memory_limit(host, depth));
        }
        write!(
            line,
            "lrwxrwxrwx 1 analysis analysis {length:>8} Jan  1 00:00 {name}"
        )
        .expect("writing to a string cannot fail");
        if let Some(target) = host.symbolic_link_target(path) {
            line.push_str(" -> ");
            line.push_str(target);
        }
        self.output_bytes = total;
        Ok(Some(line))
    }
}

fn parse_ls_arguments(arguments: &[String]) -> Result<(LsOptions, Vec<String>), String> {
    let mut options = LsOptions::default();
    let mut targets = Vec::new();
    let mut parse_options = true;
    for argument in arguments {
        if parse_options && argument == "--" {
            parse_options = false;
            continue;
        }
        if parse_options && argument.starts_with("--") {
            match argument.as_str() {
                "--all" => options.hidden = LsHidden::All,
                "--almost-all" => options.hidden = options.hidden.max(LsHidden::AlmostAll),
                "--directory" => options.directory = true,
                "--format=single-column" | "--color" | "--color=auto" | "--color=never" => {}
                _ => return Err(format!("ls: unrecognized option '{argument}'")),
            }
            continue;
        }
        if parse_options && argument.starts_with('-') && argument.len() > 1 {
            for option in argument[1..].chars() {
                match option {
                    '1' | 'h' => {}
                    'a' => options.hidden = LsHidden::All,
                    'A' => options.hidden = options.hidden.max(LsHidden::AlmostAll),
                    'l' => options.long = true,
                    'd' => options.directory = true,
                    _ => return Err(format!("ls: invalid option -- '{option}'")),
                }
            }
            continue;
        }
        targets.push(argument.clone());
    }
    if targets.is_empty() {
        targets.push(".".into());
    }
    Ok((options, targets))
}

pub(super) fn ls(
    emulator: &BashEmulator,
    arguments: &[String],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let (options, targets) = match parse_ls_arguments(arguments) {
        Ok(parsed) => parsed,
        Err(message) => return Ok(failure(message)),
    };
    let multiple_targets = targets.len() > 1;
    let mut output = CommandOutput::default();
    let mut links = LinkListing::new(host, depth)?;
    for (index, target) in targets.iter().enumerate() {
        if target.is_empty() {
            output
                .stderr
                .push("ls: cannot access '': No such file or directory".into());
            output.code = 2;
            continue;
        }
        let access = emulator.runtime.resolve_access_path(target);
        if let Err(error) = host.check_path_search(&access) {
            ls_access_error(&mut output, target, error)?;
            continue;
        }
        // A trailing slash or dot requires a directory, so links are followed.
        let directory_suffix =
            target.ends_with('/') || matches!(target.rsplit('/').next(), Some("." | ".."));
        let link_operand = !directory_suffix && host.is_symbolic_link(&access);
        if link_operand && (options.long || options.directory) {
            if !append_ls_link(
                &mut output,
                target,
                &access,
                &mut links,
                host,
                depth,
                options.long,
            )? {
                return Ok(failure("ls: output exceeded analysis limits"));
            }
            continue;
        }
        let resolved = host
            .resolve_symbolic_links(&access)
            .and_then(|path| host.check_path_search(&path).map(|()| path));
        let path = match resolved {
            Ok(path) => emulator_core::normalize_posix_path(&path),
            Err(
                HostError::NotFound
                | HostError::NotDirectory
                | HostError::AccessDenied
                | HostError::TooManySymbolicLinks,
            ) if link_operand => {
                output.stdout.push(target.clone());
                continue;
            }
            Err(error) => {
                ls_access_error(&mut output, target, error)?;
                continue;
            }
        };
        if host.directory_exists(&path) {
            if options.directory {
                output
                    .stdout
                    .push(format_ls_directory(target, path, options.long, host));
                continue;
            }
            if !ls_can_read_directory(&mut output, target, &path, host)? {
                continue;
            }
            if multiple_targets {
                if index > 0 {
                    output.stdout.push(String::new());
                }
                output.stdout.push(format!("{target}:"));
            }
            let Some(listing) = list_directory(&path, &options, &mut links, host, depth)? else {
                return Ok(failure("ls: output exceeded analysis limits"));
            };
            output.stdout.extend(listing);
            continue;
        }
        if link_operand {
            output.stdout.push(target.clone());
            continue;
        }
        if let Some(size) = virtual_file_size(host, &path, depth)? {
            if directory_suffix {
                ls_access_error(&mut output, target, HostError::NotDirectory)?;
                continue;
            }
            output.stdout.push(format_ls_entry(
                target,
                &LsEntry::File { path, size },
                options.long,
                host,
            ));
            continue;
        }
        ls_access_error(&mut output, target, HostError::NotFound)?;
    }
    Ok(output)
}

fn format_ls_directory(target: &str, path: String, long: bool, host: &dyn Host) -> String {
    format_ls_entry(target, &LsEntry::Directory { path }, long, host)
}

fn ls_can_read_directory(
    output: &mut CommandOutput,
    target: &str,
    path: &str,
    host: &mut dyn Host,
) -> Result<bool, BashError> {
    match host.access_directory_for_read(path, false) {
        Ok(readable) => Ok(readable),
        Err(error) => {
            ls_directory_error(output, target, error)?;
            Ok(false)
        }
    }
}

fn append_ls_link(
    output: &mut CommandOutput,
    target: &str,
    access: &str,
    links: &mut LinkListing,
    host: &mut dyn Host,
    depth: usize,
    long: bool,
) -> Result<bool, BashError> {
    if long {
        let Some(line) = links.format(target, access, host, depth)? else {
            return Ok(false);
        };
        output.stdout.push(line);
    } else {
        output.stdout.push(target.into());
    }
    Ok(true)
}

fn ls_access_error(
    output: &mut CommandOutput,
    target: &str,
    error: HostError,
) -> Result<(), BashError> {
    let message = match error {
        HostError::NotDirectory => "Not a directory",
        HostError::AccessDenied => "Permission denied",
        HostError::NotFound => "No such file or directory",
        HostError::TooManySymbolicLinks => "Too many levels of symbolic links",
        error => return Err(error.into()),
    };
    output
        .stderr
        .push(format!("ls: cannot access '{target}': {message}"));
    output.code = 2;
    Ok(())
}

fn ls_directory_error(
    output: &mut CommandOutput,
    target: &str,
    error: HostError,
) -> Result<(), BashError> {
    let message = match error {
        HostError::AccessDenied => "Permission denied",
        HostError::NotDirectory => "Not a directory",
        error => return Err(error.into()),
    };
    output
        .stderr
        .push(format!("ls: cannot open directory '{target}': {message}"));
    output.code = 2;
    Ok(())
}

fn list_directory(
    path: &str,
    options: &LsOptions,
    links: &mut LinkListing,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Option<Vec<String>>, BashError> {
    let mut entries = BTreeMap::new();
    for directory in host.list_directories(path, Engine::Bash, depth) {
        if let Some(name) = direct_child_name(path, &directory) {
            entries.insert(name.to_owned(), LsEntry::Directory { path: directory });
        }
    }
    for file in host.list_files(path, Engine::Bash, depth) {
        if let Some(name) = direct_child_name(path, &file) {
            let size = virtual_file_size(host, &file, depth)?.unwrap_or_default();
            entries.insert(name.to_owned(), LsEntry::File { path: file, size });
        }
    }
    for link in host.list_symbolic_links(path, Engine::Bash, depth) {
        if let Some(name) = direct_child_name(path, &link) {
            entries.insert(name.to_owned(), LsEntry::Link { path: link });
        }
    }
    let mut output = Vec::new();
    if options.hidden == LsHidden::All {
        output.push(format_ls_entry(
            ".",
            &LsEntry::Directory { path: path.into() },
            options.long,
            host,
        ));
        output.push(format_ls_entry(
            "..",
            &LsEntry::Directory {
                path: format!("{path}/.."),
            },
            options.long,
            host,
        ));
    }
    for (name, entry) in entries {
        if options.hidden == LsHidden::Normal && name.starts_with('.') {
            continue;
        }
        match entry {
            LsEntry::Link { path } if options.long => {
                let Some(line) = links.format(&name, &path, host, depth)? else {
                    return Ok(None);
                };
                output.push(line);
            }
            entry => output.push(format_ls_entry(&name, &entry, options.long, host)),
        }
    }
    Ok(Some(output))
}

fn direct_child_name<'a>(parent: &str, candidate: &'a str) -> Option<&'a str> {
    let prefix = if parent == "/" {
        "/".into()
    } else {
        format!("{}/", parent.trim_end_matches('/'))
    };
    let rest = candidate.strip_prefix(&prefix)?;
    (!rest.is_empty() && !rest.contains('/')).then_some(rest)
}

fn format_ls_entry(name: &str, entry: &LsEntry, long: bool, host: &dyn Host) -> String {
    if !long {
        return name.into();
    }
    match entry {
        // Long-format links are formatted by `LinkListing`.
        LsEntry::Link { .. } => name.into(),
        LsEntry::Directory { path } => {
            let mode = format_file_mode('d', host.directory_mode(path).unwrap_or(0o755));
            format!("{mode} 1 analysis analysis        0 Jan  1 00:00 {name}")
        }
        LsEntry::File { path, size } => {
            let fallback = if host.is_executable(path) {
                0o755
            } else {
                0o644
            };
            let mode = format_file_mode('-', host.file_mode(path).unwrap_or(fallback));
            format!("{mode} 1 analysis analysis {size:>8} Jan  1 00:00 {name}")
        }
    }
}

fn format_file_mode(kind: char, mode: u16) -> String {
    let mut result = String::with_capacity(10);
    result.push(kind);
    for (read, write, execute, special, special_char) in [
        (0o400, 0o200, 0o100, 0o4000, 's'),
        (0o040, 0o020, 0o010, 0o2000, 's'),
        (0o004, 0o002, 0o001, 0o1000, 't'),
    ] {
        result.push(if mode & read != 0 { 'r' } else { '-' });
        result.push(if mode & write != 0 { 'w' } else { '-' });
        result.push(match (mode & execute != 0, mode & special != 0) {
            (true, true) => special_char,
            (false, true) => special_char.to_ascii_uppercase(),
            (true, false) => 'x',
            (false, false) => '-',
        });
    }
    result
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
    let reason = match host.create_symbolic_link(source, &destination, Engine::Bash, depth) {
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

pub(super) fn hard_link(
    emulator: &BashEmulator,
    arguments: &[String],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let mut operands = Vec::new();
    let mut options = true;
    let mut symbolic = false;
    for argument in arguments {
        if options && argument == "--" {
            options = false;
        } else if options && argument.starts_with('-') && argument != "-" {
            if matches!(argument.as_str(), "-s" | "--symbolic") && !symbolic {
                symbolic = true;
            } else {
                host.unsupported(Engine::Bash, depth, "ln options are not modeled");
                return Ok(failure(format!("ln: unsupported option: {argument}")));
            }
        } else {
            operands.push(argument.as_str());
        }
    }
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
            create_symbolic_link(source, &target, host, depth, &mut errors)?;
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
        let reason = match host.create_hard_link(&source, &destination, Engine::Bash, depth) {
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
