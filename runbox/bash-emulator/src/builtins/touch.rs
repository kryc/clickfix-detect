use super::failure;
use crate::{BashEmulator, BashError, CommandOutput};
use emulator_core::{Engine, Host, HostError, VirtualTimestamps};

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
