use super::{failure, line, success};
use crate::{BashEmulator, BashError, CommandOutput};
use emulator_core::{Host, HostError};

pub(super) fn cd(
    emulator: &mut BashEmulator,
    arguments: &[String],
    host: &dyn Host,
) -> Result<CommandOutput, BashError> {
    let target = arguments
        .first()
        .cloned()
        .unwrap_or_else(|| host.environment("HOME").unwrap_or("/Users/analysis").into());
    let path = if target == "-" {
        emulator
            .runtime
            .directory_stack
            .last()
            .cloned()
            .unwrap_or_else(|| emulator.runtime.current_directory.clone())
    } else {
        emulator.runtime.resolve_access_path(&target)
    };
    match host.check_directory_access(&path, false, true) {
        Ok(true) => {}
        Ok(false) if host.virtual_file_size(&path).is_some() => {
            return Ok(failure(format!("bash: cd: {target}: Not a directory")));
        }
        Ok(false) => {
            return Ok(failure(format!(
                "bash: cd: {target}: No such file or directory"
            )))
        }
        Err(HostError::AccessDenied) => {
            return Ok(failure(format!("bash: cd: {target}: Permission denied")));
        }
        Err(HostError::NotDirectory) => {
            return Ok(failure(format!("bash: cd: {target}: Not a directory")));
        }
        Err(error) => return Err(error.into()),
    }
    let path = emulator_core::normalize_posix_path(&path);
    let previous = std::mem::replace(&mut emulator.runtime.current_directory, path.clone());
    emulator.runtime.directory_stack.push(previous);
    emulator.runtime.variables.insert("PWD".into(), path);
    Ok(success())
}

pub(super) fn pushd(
    emulator: &mut BashEmulator,
    arguments: &[String],
    host: &dyn Host,
) -> Result<CommandOutput, BashError> {
    let result = cd(emulator, arguments, host)?;
    if result.code == 0 {
        let mut paths = vec![emulator.runtime.current_directory.clone()];
        paths.extend(emulator.runtime.directory_stack.iter().rev().cloned());
        return Ok(line(paths.join(" ")));
    }
    Ok(result)
}

pub(super) fn popd(
    emulator: &mut BashEmulator,
    host: &dyn Host,
) -> Result<CommandOutput, BashError> {
    let Some(path) = emulator.runtime.directory_stack.last() else {
        return Ok(failure("bash: popd: directory stack empty"));
    };
    match host.check_directory_access(path, false, true) {
        Ok(true) => {}
        Ok(false) if host.virtual_file_size(path).is_some() => {
            return Ok(failure(format!("bash: popd: {path}: Not a directory")));
        }
        Ok(false) => {
            return Ok(failure(format!(
                "bash: popd: {path}: No such file or directory"
            )))
        }
        Err(HostError::AccessDenied) => {
            return Ok(failure(format!("bash: popd: {path}: Permission denied")));
        }
        Err(HostError::NotDirectory) => {
            return Ok(failure(format!("bash: popd: {path}: Not a directory")));
        }
        Err(error) => return Err(error.into()),
    }
    let path = emulator
        .runtime
        .directory_stack
        .pop()
        .expect("stack is nonempty");
    emulator
        .runtime
        .variables
        .insert("PWD".into(), path.clone());
    emulator.runtime.current_directory = path;
    Ok(line(emulator.runtime.current_directory.clone()))
}
