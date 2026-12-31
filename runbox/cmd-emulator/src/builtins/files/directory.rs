use super::{split_words, wildcard_match, CmdEmulator, CmdError, CommandOutput, Engine, Host};

pub(in crate::builtins) fn dir(
    emulator: &CmdEmulator,
    rest: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, CmdError> {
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
        for file in host.list_files(&root, Engine::Cmd, depth) {
            let normalized = emulator_core::normalize_windows_path(&file);
            let Some(remainder) = normalized.strip_prefix(&prefix) else {
                continue;
            };
            if !recursive && remainder.contains('\\') {
                continue;
            }
            let name = if recursive {
                remainder.to_string()
            } else {
                remainder.rsplit('\\').next().unwrap_or(remainder).into()
            };
            if !wildcard_match(name.rsplit('\\').next().unwrap_or(&name), &pattern) {
                continue;
            }
            let length = if bare {
                0
            } else if let Some(length) = host.virtual_file_size(&file) {
                length
            } else {
                host.try_read_file(&file, Engine::Cmd, depth)?
                    .map_or(0, |bytes| bytes.len())
            };
            entries.push(DirEntry {
                name,
                path: normalized,
                directory: false,
                length,
            });
        }
    }
    entries.sort_by(|left, right| {
        left.name
            .to_ascii_lowercase()
            .cmp(&right.name.to_ascii_lowercase())
    });

    if bare {
        return Ok(CommandOutput {
            stdout: entries.into_iter().map(|entry| entry.name).collect(),
            code: 0,
            ..CommandOutput::default()
        });
    }

    Ok(render_directory_listing(entries, &root, recursive, host))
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
