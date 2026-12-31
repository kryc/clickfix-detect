use super::{
    failure, output, split_words, success, wildcard_match, CmdEmulator, CmdError, CommandOutput,
    Engine, Host, HostError, OutputStream,
};

mod directory;

pub(super) use directory::dir;

pub(super) fn mkdir(
    emulator: &mut CmdEmulator,
    rest: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, CmdError> {
    let words = split_words(rest);
    if words.is_empty() {
        return Ok(failure("The syntax of the command is incorrect."));
    }
    for word in words {
        let path = emulator.runtime.resolve_path(&word);
        let mut current = String::new();
        for (index, part) in path.split('\\').enumerate() {
            if index == 0 {
                current.push_str(part);
                current.push('\\');
            } else if !part.is_empty() {
                if !current.ends_with('\\') {
                    current.push('\\');
                }
                current.push_str(part);
                host.create_directory(&current, Engine::Cmd, depth)?;
                emulator
                    .runtime
                    .directories
                    .insert(emulator_core::normalize_windows_path(&current));
            }
        }
    }
    Ok(success())
}

pub(super) fn rmdir(
    emulator: &mut CmdEmulator,
    rest: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, CmdError> {
    let words = split_words(rest);
    let recursive = words.iter().any(|word| word.eq_ignore_ascii_case("/s"));
    let paths = words
        .iter()
        .filter(|word| !word.starts_with('/'))
        .collect::<Vec<_>>();
    if paths.is_empty() {
        return Ok(failure("The syntax of the command is incorrect."));
    }
    for path in paths {
        let resolved = emulator.runtime.resolve_path(path);
        let normalized = emulator_core::normalize_windows_path(&resolved);
        let files = directory_files(host, &normalized, true, depth);
        let mut children = emulator
            .runtime
            .directories
            .iter()
            .filter(|candidate| candidate.starts_with(&(normalized.clone() + "\\")))
            .cloned()
            .collect::<Vec<_>>();
        children.extend(
            host.list_directories(&resolved, Engine::Cmd, depth)
                .into_iter()
                .filter(|candidate| candidate.starts_with(&(normalized.clone() + "\\"))),
        );
        children.sort();
        children.dedup();
        if (!files.is_empty() || !children.is_empty()) && !recursive {
            return Ok(failure("The directory is not empty."));
        }
        let mut removed_host = false;
        if recursive {
            for file in files {
                let removed = host.delete_file(&file, Engine::Cmd, depth);
                host.check_analysis_limit()?;
                if !removed {
                    return Ok(failure("Access is denied."));
                }
            }
            for child in children {
                emulator.runtime.directories.remove(&child);
            }
            removed_host = host.delete_directory(&resolved, true, Engine::Cmd, depth);
            host.check_analysis_limit()?;
        }
        let removed_runtime = emulator.runtime.directories.remove(&normalized);
        if !recursive {
            removed_host = host.delete_directory(&resolved, false, Engine::Cmd, depth);
            host.check_analysis_limit()?;
        }
        if !removed_runtime && !removed_host {
            return Ok(failure("The system cannot find the file specified."));
        }
    }
    Ok(success())
}

pub(super) fn type_files(
    emulator: &CmdEmulator,
    rest: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, CmdError> {
    let words = split_words(rest);
    if words.is_empty() {
        return Ok(failure("The syntax of the command is incorrect."));
    }
    let mut stdout = OutputStream::default();
    let mut stderr = Vec::new();
    for word in words {
        let path = emulator.runtime.resolve_path(&word);
        match host.try_read_file(&path, Engine::Cmd, depth) {
            Ok(Some(bytes)) => stdout.extend(OutputStream::from_bytes(&bytes)),
            Ok(None)
            | Err(HostError::NotFound | HostError::NotDirectory | HostError::IsDirectory) => {
                stderr.push(format!("The system cannot find the file specified: {word}"));
            }
            Err(HostError::AccessDenied) => stderr.push("Access is denied.".into()),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(CommandOutput {
        stdout,
        code: i32::from(!stderr.is_empty()),
        stderr: stderr.into(),
        ..CommandOutput::default()
    })
}

fn copy_paths(
    emulator: &CmdEmulator,
    source: &str,
    target: &str,
    host: &dyn Host,
) -> (String, String) {
    let source = emulator.runtime.resolve_path(source);
    let mut target = emulator.runtime.resolve_path(target);
    if emulator
        .runtime
        .directories
        .contains(&emulator_core::normalize_windows_path(&target))
        || host.directory_exists(&target)
    {
        let name = source.rsplit('\\').next().unwrap_or(&source);
        target = format!(r"{}\{name}", target.trim_end_matches('\\'));
    }
    (source, target)
}

pub(super) fn copy(
    emulator: &CmdEmulator,
    rest: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, CmdError> {
    let words = split_words(rest)
        .into_iter()
        .filter(|word| !word.starts_with('/'))
        .collect::<Vec<_>>();
    if words.len() < 2 {
        return Ok(failure("The syntax of the command is incorrect."));
    }
    let (source, target) = copy_paths(emulator, &words[0], &words[1], host);
    let Some(bytes) = crate::read_cmd_file(host, &source, depth)? else {
        return Ok(failure("The system cannot find the file specified."));
    };
    host.write_file(&target, &bytes, false, Engine::Cmd, depth)?;
    emulator_core::copy_file_alternate_streams(host, &source, &target, Engine::Cmd, depth)?;
    Ok(output("        1 file(s) copied."))
}

pub(super) fn move_files(
    emulator: &CmdEmulator,
    rest: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, CmdError> {
    let words = split_words(rest)
        .into_iter()
        .filter(|word| !word.starts_with('/'))
        .collect::<Vec<_>>();
    if words.len() < 2 {
        return Ok(failure("The syntax of the command is incorrect."));
    }
    let (source, target) = copy_paths(emulator, &words[0], &words[1], host);
    if !host.move_file(&source, &target, Engine::Cmd, depth)? {
        return Ok(failure("The file could not be moved."));
    }
    Ok(output("        1 file(s) moved."))
}

pub(super) fn mklink(
    emulator: &CmdEmulator,
    rest: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, CmdError> {
    let words = split_words(rest);
    let junction = words
        .first()
        .is_some_and(|word| word.eq_ignore_ascii_case("/j"));
    let hard_link = words
        .first()
        .is_some_and(|word| word.eq_ignore_ascii_case("/h"));
    let directory_link = words
        .first()
        .is_some_and(|word| word.eq_ignore_ascii_case("/d"));
    let (link, target) = match words.as_slice() {
        [_, link, target] if junction || hard_link || directory_link => (link, target),
        [link, target] if !link.starts_with('/') => (link, target),
        _ => return Ok(failure("The syntax of the command is incorrect.")),
    };
    if link.is_empty() || target.is_empty() {
        return Ok(failure("The syntax of the command is incorrect."));
    }
    if link.ends_with(['\\', '/']) || (hard_link && target.ends_with(['\\', '/'])) {
        return Ok(failure("The directory name is invalid."));
    }
    let link = emulator.runtime.resolve_path(link);
    let target = if !junction && !hard_link {
        target.to_owned()
    } else {
        emulator.runtime.resolve_path(target)
    };
    let result = if junction {
        host.create_junction(&target, &link, Engine::Cmd, depth)
    } else if directory_link {
        host.create_directory_symbolic_link(&target, &link, Engine::Cmd, depth)
    } else if hard_link {
        host.create_hard_link(&target, &link, Engine::Cmd, depth)
    } else {
        host.create_file_symbolic_link(&target, &link, Engine::Cmd, depth)
    };
    match result {
        Ok(true) if junction => Ok(output(format!(
            "Junction created for {link} <<===>> {target}"
        ))),
        Ok(true) if !hard_link => Ok(output(format!(
            "symbolic link created for {link} <<===>> {target}"
        ))),
        Ok(true) => Ok(output(format!(
            "Hardlink created for {link} <<===>> {target}"
        ))),
        Ok(false) => Ok(failure("The system cannot find the path specified.")),
        Err(HostError::AlreadyExists) => Ok(failure(
            "Cannot create a file when that file already exists.",
        )),
        Err(HostError::AccessDenied) => Ok(failure("Access is denied.")),
        Err(HostError::NotDirectory | HostError::IsDirectory) => {
            Ok(failure("The directory name is invalid."))
        }
        Err(error) => Err(error.into()),
    }
}

/// Files inside `directory` (a normalized path), excluding siblings that only
/// share a name prefix. Non-recursive selection returns direct children only.
fn directory_files(
    host: &mut dyn Host,
    directory: &str,
    recursive: bool,
    depth: usize,
) -> Vec<String> {
    let prefix = format!("{}\\", directory.trim_end_matches('\\'));
    host.list_files(&prefix, Engine::Cmd, depth)
        .into_iter()
        .filter(|file| {
            file.strip_prefix(&prefix)
                .is_some_and(|relative| recursive || !relative.contains('\\'))
        })
        .collect()
}

pub(super) fn delete(
    emulator: &CmdEmulator,
    rest: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, CmdError> {
    let words = split_words(rest);
    let recursive = words.iter().any(|word| word.eq_ignore_ascii_case("/s"));
    let force = words.iter().any(|word| word.eq_ignore_ascii_case("/f"));
    let words = words
        .into_iter()
        .filter(|word| !word.starts_with('/'))
        .collect::<Vec<_>>();
    if words.is_empty() {
        return Ok(failure("The syntax of the command is incorrect."));
    }
    let mut missing = false;
    for word in words {
        let path = emulator.runtime.resolve_path(&word);
        if word.contains(['*', '?']) {
            let normalized = emulator_core::normalize_windows_path(&path);
            let (directory, pattern) = normalized
                .rsplit_once('\\')
                .unwrap_or((".", normalized.as_str()));
            let files = directory_files(host, directory, recursive, depth)
                .into_iter()
                .filter(|file| {
                    file.rsplit('\\')
                        .next()
                        .is_some_and(|name| wildcard_match(name, pattern))
                })
                .collect::<Vec<_>>();
            if files.is_empty() {
                missing = true;
            }
            for file in files {
                let removed = if force {
                    host.delete_file_force(&file, Engine::Cmd, depth)
                } else {
                    host.delete_file(&file, Engine::Cmd, depth)
                };
                host.check_analysis_limit()?;
                if !removed {
                    missing = true;
                }
            }
        } else {
            let removed = if force {
                host.delete_file_force(&path, Engine::Cmd, depth)
            } else {
                host.delete_file(&path, Engine::Cmd, depth)
            };
            host.check_analysis_limit()?;
            if !removed {
                missing = true;
            }
        }
    }
    if missing {
        Ok(failure("Could Not Find the specified file."))
    } else {
        Ok(success())
    }
}

pub(super) fn rename(
    emulator: &CmdEmulator,
    rest: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, CmdError> {
    let words = split_words(rest);
    if words.len() != 2 {
        return Ok(failure("The syntax of the command is incorrect."));
    }
    let source = emulator.runtime.resolve_path(&words[0]);
    let target = if words[1].contains('\\') || words[1].contains(':') {
        emulator.runtime.resolve_path(&words[1])
    } else {
        let parent = source.rsplit_once('\\').map_or("", |(parent, _)| parent);
        format!(r"{parent}\{}", words[1])
    };
    if !host.move_file(&source, &target, Engine::Cmd, depth)? {
        return Ok(failure("The file could not be renamed."));
    }
    Ok(success())
}
