use super::{
    failure, output, split_words, success, wildcard_match, CmdEmulator, CmdError, CommandOutput,
    Engine, Host, HostError, OutputStream,
};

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

pub(super) fn dir(
    emulator: &CmdEmulator,
    rest: &str,
    host: &mut dyn Host,
    depth: usize,
) -> CommandOutput {
    let words = split_words(rest);
    let bare = words.iter().any(|word| word.eq_ignore_ascii_case("/b"));
    let recursive = words.iter().any(|word| word.eq_ignore_ascii_case("/s"));
    let directories_only = words.iter().any(|word| word.eq_ignore_ascii_case("/a:d"));
    let files_only = words.iter().any(|word| word.eq_ignore_ascii_case("/a:-d"));
    let requested = words
        .iter()
        .find(|word| !word.starts_with('/'))
        .map_or(".", String::as_str)
        .trim_matches('"');
    let resolved = emulator.runtime.resolve_path(requested);
    let (root, pattern) = split_dir_pattern(&resolved);
    let normalized_root = emulator_core::normalize_windows_path(&root);
    let prefix = format!("{}\\", normalized_root.trim_end_matches('\\'));

    let mut entries = Vec::new();
    if !files_only {
        let mut directories = emulator
            .runtime
            .directories
            .iter()
            .cloned()
            .collect::<Vec<_>>();
        directories.extend(host.list_directories(&root, Engine::Cmd, depth));
        directories.sort();
        directories.dedup();
        entries.extend(
            directories
                .iter()
                .filter(|directory| *directory != &normalized_root)
                .filter_map(|directory| {
                    let remainder = directory.strip_prefix(&prefix)?;
                    if !recursive && remainder.contains('\\') {
                        return None;
                    }
                    let name = if recursive {
                        remainder.to_string()
                    } else {
                        remainder.rsplit('\\').next().unwrap_or(remainder).into()
                    };
                    wildcard_match(&name, &pattern).then(|| DirEntry {
                        name,
                        path: directory.clone(),
                        directory: true,
                        length: 0,
                    })
                }),
        );
    }
    if !directories_only {
        entries.extend(
            host.list_files(&root, Engine::Cmd, depth)
                .into_iter()
                .filter_map(|file| {
                    let normalized = emulator_core::normalize_windows_path(&file);
                    let remainder = normalized.strip_prefix(&prefix)?;
                    if !recursive && remainder.contains('\\') {
                        return None;
                    }
                    let name = if recursive {
                        remainder.to_string()
                    } else {
                        remainder.rsplit('\\').next().unwrap_or(remainder).into()
                    };
                    if !wildcard_match(name.rsplit('\\').next().unwrap_or(&name), &pattern) {
                        return None;
                    }
                    let length = if bare {
                        0
                    } else {
                        host.virtual_file_size(&file).unwrap_or_else(|| {
                            host.read_file(&file, Engine::Cmd, depth)
                                .map_or(0, |bytes| bytes.len())
                        })
                    };
                    Some(DirEntry {
                        name,
                        path: normalized,
                        directory: false,
                        length,
                    })
                }),
        );
    }
    entries.sort_by(|left, right| {
        left.name
            .to_ascii_lowercase()
            .cmp(&right.name.to_ascii_lowercase())
    });

    if bare {
        return CommandOutput {
            stdout: entries.into_iter().map(|entry| entry.name).collect(),
            code: 0,
            ..CommandOutput::default()
        };
    }

    render_directory_listing(entries, &root, recursive, host)
}

fn render_directory_listing(
    entries: Vec<DirEntry>,
    root: &str,
    recursive: bool,
    host: &dyn Host,
) -> CommandOutput {
    let file_count = entries.iter().filter(|entry| !entry.directory).count();
    let directory_count = entries.iter().filter(|entry| entry.directory).count();
    let total_bytes = entries
        .iter()
        .filter(|entry| !entry.directory)
        .map(|entry| entry.length)
        .sum::<usize>();
    let mut stdout = vec![
        " Volume in drive C has no label.".into(),
        " Volume Serial Number is 434C-4943".into(),
        String::new(),
        format!(" Directory of {root}"),
        String::new(),
    ];
    stdout.extend(entries.into_iter().map(|entry| {
        let name = if recursive { entry.path } else { entry.name };
        if entry.directory {
            format!("01/01/2024  12:00 AM    <DIR>          {name}")
        } else {
            format!(
                "01/01/2024  12:00 AM {length:>17} {name}",
                length = entry.length
            )
        }
    }));
    stdout.push(format!("{file_count:>16} File(s) {total_bytes:>14} bytes"));
    let free_bytes = host.virtual_volume().map_or(
        34_359_738_368,
        emulator_core::VirtualVolume::available_bytes,
    );
    let grouped_free_bytes = free_bytes
        .to_string()
        .chars()
        .rev()
        .enumerate()
        .fold(String::new(), |mut output, (index, digit)| {
            if index > 0 && index % 3 == 0 {
                output.push(',');
            }
            output.push(digit);
            output
        })
        .chars()
        .rev()
        .collect::<String>();
    stdout.push(format!(
        "{directory_count:>16} Dir(s)  {grouped_free_bytes} bytes free"
    ));
    CommandOutput {
        stdout: stdout.into(),
        code: 0,
        ..CommandOutput::default()
    }
}

#[derive(Debug)]
struct DirEntry {
    name: String,
    path: String,
    directory: bool,
    length: usize,
}

fn split_dir_pattern(path: &str) -> (String, String) {
    if !path.contains(['*', '?']) {
        return (path.into(), "*".into());
    }
    path.rsplit_once('\\').map_or_else(
        || (r"C:\".into(), path.into()),
        |(root, pattern)| (root.into(), pattern.into()),
    )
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
