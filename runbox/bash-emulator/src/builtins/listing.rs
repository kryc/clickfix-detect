use super::{failure, virtual_file_size};
use crate::{BashEmulator, BashError, CommandOutput};
use emulator_core::memory::MemoryReservation;
use emulator_core::{Engine, Host, HostError};
use std::collections::BTreeMap;
use std::fmt::Write as _;

#[derive(Debug, Default)]
struct LsOptions {
    hidden: LsHidden,
    long: bool,
    directory: bool,
    classify: bool,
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
        classify: bool,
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
            .and_then(|size| size.checked_add(usize::from(classify)))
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
        if classify {
            line.push('@');
        }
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
                "--classify" => options.classify = true,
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
                    'F' => options.classify = true,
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
        if link_operand && (options.long || options.directory || options.classify) {
            if !append_ls_link(
                &mut output,
                target,
                &access,
                &mut links,
                host,
                depth,
                &options,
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
                    .push(format_ls_directory(target, path, &options, host));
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
                options.classify,
                host,
            ));
            continue;
        }
        ls_access_error(&mut output, target, HostError::NotFound)?;
    }
    Ok(output)
}

fn format_ls_directory(target: &str, path: String, options: &LsOptions, host: &dyn Host) -> String {
    format_ls_entry(
        target,
        &LsEntry::Directory { path },
        options.long,
        options.classify,
        host,
    )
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
    options: &LsOptions,
) -> Result<bool, BashError> {
    if options.long {
        let Some(line) = links.format(target, access, host, depth, options.classify)? else {
            return Ok(false);
        };
        output.stdout.push(line);
    } else {
        output.stdout.push(if options.classify {
            format!("{target}@")
        } else {
            target.into()
        });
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
            options.classify,
            host,
        ));
        output.push(format_ls_entry(
            "..",
            &LsEntry::Directory {
                path: format!("{path}/.."),
            },
            options.long,
            options.classify,
            host,
        ));
    }
    for (name, entry) in entries {
        if options.hidden == LsHidden::Normal && name.starts_with('.') {
            continue;
        }
        match entry {
            LsEntry::Link { path } if options.long => {
                let Some(line) = links.format(&name, &path, host, depth, options.classify)? else {
                    return Ok(None);
                };
                output.push(line);
            }
            entry => output.push(format_ls_entry(
                &name,
                &entry,
                options.long,
                options.classify,
                host,
            )),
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

fn format_ls_entry(
    name: &str,
    entry: &LsEntry,
    long: bool,
    classify: bool,
    host: &dyn Host,
) -> String {
    let name = if classify {
        let suffix = match entry {
            LsEntry::Directory { .. } => "/",
            LsEntry::Link { .. } => "@",
            LsEntry::File { path, .. }
                if host
                    .file_mode(path)
                    .map_or_else(|| host.is_executable(path), |mode| mode & 0o111 != 0) =>
            {
                "*"
            }
            LsEntry::File { .. } => "",
        };
        format!("{name}{suffix}")
    } else {
        name.to_owned()
    };
    if !long {
        return name;
    }
    match entry {
        // Long-format links are formatted by `LinkListing`.
        LsEntry::Link { .. } => name,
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
