use super::files::read_utility_file;
use super::{failure, line, success};
use crate::{BashEmulator, BashError, CommandOutput};
use emulator_core::{CausalEntity, CausalRelation, Engine, Host, HostError};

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

pub(super) fn umask(arguments: &[String], host: &mut dyn Host, depth: usize) -> CommandOutput {
    let mut mask = host.creation_umask().unwrap_or(0o022);
    let mut symbolic = false;
    let mut reusable = false;
    let mut options = true;
    let mut value = None;
    for argument in arguments {
        if options && argument == "--" {
            options = false;
        } else if options && argument.starts_with('-') && argument.len() > 1 {
            for option in argument[1..].chars() {
                match option {
                    'S' => symbolic = true,
                    'p' => reusable = true,
                    _ => return failure(format!("umask: invalid option: -{option}")),
                }
            }
        } else {
            value = Some(argument.as_str());
            break;
        }
    }
    if let Some(value) = value {
        let next = if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
            u16::from_str_radix(value, 8)
                .ok()
                .filter(|next| *next <= 0o777)
        } else {
            symbolic_umask(mask, value)
        };
        let Some(next) = next else {
            return failure(format!("umask: invalid mode: {value}"));
        };
        if !host.set_creation_umask(next) {
            host.unsupported(Engine::Bash, depth, "changing umask is unavailable");
            return failure("umask: changing umask is unavailable");
        }
        mask = next;
        if !symbolic {
            return success();
        }
        reusable = false;
    }
    if symbolic {
        let mode = 0o777 & !mask;
        let permissions = |shift: u32| {
            let bits: u16 = mode >> shift;
            format!(
                "{}{}{}",
                if bits & 4 != 0 { "r" } else { "" },
                if bits & 2 != 0 { "w" } else { "" },
                if bits & 1 != 0 { "x" } else { "" }
            )
        };
        line(format!(
            "{}u={},g={},o={}",
            if reusable { "umask -S " } else { "" },
            permissions(6),
            permissions(3),
            permissions(0)
        ))
    } else {
        line(format!(
            "{}{mask:04o}",
            if reusable { "umask " } else { "" }
        ))
    }
}

fn symbolic_umask(mask: u16, specification: &str) -> Option<u16> {
    for clause in specification.split(',') {
        let bytes = clause.as_bytes();
        let operator = bytes
            .iter()
            .position(|byte| !matches!(byte, b'u' | b'g' | b'o' | b'a'))?;
        if !matches!(bytes[operator], b'+' | b'-' | b'=')
            || !bytes[operator + 1..]
                .iter()
                .all(|byte| matches!(byte, b'r' | b'w' | b'x'))
        {
            return None;
        }
    }
    emulator_core::permissions::apply_mode(0o777 & !mask, specification).map(|mode| 0o777 & !mode)
}
