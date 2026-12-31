use super::{Engine, Host, HostError, PowerShellEmulator, PowerShellError, Value};

impl PowerShellEmulator {
    pub(super) fn eval_static_filesystem_call(
        type_name: &str,
        method: &str,
        args: &[Value],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        let value = match (type_name, method) {
            ("io.path", "combine") => Value::String(combine_paths(args, host.platform())),
            ("io.path", "gettemppath") => Value::String(temporary_path(host)),
            ("io.path", "getrandomfilename") => Value::String(host.host_random_u64()?.map_or_else(
                || "cf_5f3759df.tmp".into(),
                |random| format!("cf_{random:016x}.tmp"),
            )),
            ("io.path", "getfilename") => {
                let path = args.first().map_or_else(String::new, Value::as_string);
                let name = if host.platform() == emulator_core::HostPlatform::Windows {
                    path.rsplit(['\\', '/']).next()
                } else {
                    path.rsplit('/').next()
                };
                Value::String(name.unwrap_or_default().into())
            }
            ("io.file", "exists") => {
                let path = args.first().map_or_else(String::new, Value::as_string);
                let exists = match host.check_path_search(&path) {
                    Ok(()) => match host.try_file_exists(&path, Engine::PowerShell, depth) {
                        Ok(exists) => exists,
                        Err(
                            HostError::AccessDenied
                            | HostError::NotFound
                            | HostError::NotDirectory
                            | HostError::IsDirectory,
                        ) => false,
                        Err(error) => return Err(error.into()),
                    },
                    Err(
                        HostError::AccessDenied
                        | HostError::NotFound
                        | HostError::NotDirectory
                        | HostError::IsDirectory,
                    ) => false,
                    Err(error) => return Err(error.into()),
                };
                Value::Bool(exists)
            }
            ("io.file", "appendalltext") => {
                let path = args.first().map_or_else(String::new, Value::as_string);
                let bytes = args.get(1).map_or_else(Vec::new, Value::as_bytes);
                host.write_file(&path, &bytes, true, Engine::PowerShell, depth)?;
                Value::Null
            }
            ("io.file", "copy" | "move") => {
                Self::copy_or_move_file(method, args, host, depth)?;
                Value::Null
            }
            ("io.file", "delete") => {
                let path = args.first().map_or_else(String::new, Value::as_string);
                if path.is_empty() {
                    return Err(PowerShellError::Evaluation("invalid file path".into()));
                }
                let removed = host.try_delete_file(&path, Engine::PowerShell, depth)?;
                host.check_analysis_limit()?;
                if !removed
                    && (host.virtual_file_size(&path).is_some() || host.directory_exists(&path))
                {
                    return Err(PowerShellError::Evaluation(
                        "virtual file deletion failed".into(),
                    ));
                }
                Value::Null
            }
            ("io.directory", "exists") => {
                let path = args.first().map_or_else(String::new, Value::as_string);
                Value::Bool(host.can_search_path(&path) && host.directory_exists(&path))
            }
            ("io.directory", "getfiles") => get_files(args, host, depth)?,
            ("io.directory", "createdirectory") => {
                let path = args.first().map_or_else(String::new, Value::as_string);
                if path.is_empty() {
                    return Err(PowerShellError::Evaluation("invalid directory path".into()));
                }
                host.create_directory(&path, Engine::PowerShell, depth)?;
                Value::String(path)
            }
            _ => return Ok(None),
        };
        Ok(Some(value))
    }

    fn copy_or_move_file(
        method: &str,
        args: &[Value],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<(), PowerShellError> {
        let source = args.first().map_or_else(String::new, Value::as_string);
        let destination = args.get(1).map_or_else(String::new, Value::as_string);
        let overwrite = args.get(2).is_some_and(Value::truthy);
        if emulator_core::normalize_path_for(host.platform(), &source)
            == emulator_core::normalize_path_for(host.platform(), &destination)
        {
            return Err(PowerShellError::Evaluation(
                "source and destination are the same file".into(),
            ));
        }
        if !overwrite
            && (host.virtual_file_size(&destination).is_some()
                || host
                    .read_file(&destination, Engine::PowerShell, depth)
                    .is_some())
        {
            return Err(PowerShellError::Evaluation(
                "destination file already exists".into(),
            ));
        }
        if method == "move" {
            if !host.move_file(&source, &destination, Engine::PowerShell, depth)? {
                return Err(PowerShellError::Evaluation(
                    "virtual file move failed".into(),
                ));
            }
        } else if let Some(bytes) = host.try_read_file(&source, Engine::PowerShell, depth)? {
            host.write_file(&destination, &bytes, false, Engine::PowerShell, depth)?;
            emulator_core::copy_file_alternate_streams(
                host,
                &source,
                &destination,
                Engine::PowerShell,
                depth,
            )?;
        } else {
            return Err(PowerShellError::Evaluation(
                "source file does not exist".into(),
            ));
        }
        Ok(())
    }
}

pub(crate) fn temporary_path(host: &dyn Host) -> String {
    let windows = host.platform() == emulator_core::HostPlatform::Windows;
    let names: &[&str] = if windows {
        &["TMP", "TEMP", "USERPROFILE", "SystemRoot"]
    } else {
        &["TMPDIR"]
    };
    let mut path = names
        .iter()
        .filter_map(|name| host.environment(name))
        .find(|value| !value.is_empty())
        .unwrap_or(if windows { r"C:\Windows" } else { "/tmp" })
        .to_owned();
    let has_separator = if windows {
        path.ends_with(['/', '\\'])
    } else {
        path.ends_with('/')
    };
    if !has_separator {
        path.push(if windows { '\\' } else { '/' });
    }
    path
}

fn combine_paths(args: &[Value], platform: emulator_core::HostPlatform) -> String {
    let windows = platform == emulator_core::HostPlatform::Windows;
    let mut result = String::new();
    for part in args
        .iter()
        .map(Value::as_string)
        .filter(|part| !part.is_empty())
    {
        let rooted = if windows {
            part.starts_with(['/', '\\'])
                || part.as_bytes().get(1) == Some(&b':') && part.as_bytes()[0].is_ascii_alphabetic()
        } else {
            part.starts_with('/')
        };
        if rooted {
            result = part;
        } else {
            let ends_with_separator = if windows {
                result.ends_with(['/', '\\', ':'])
            } else {
                result.ends_with('/')
            };
            if !result.is_empty() && !ends_with_separator {
                result.push(if windows { '\\' } else { '/' });
            }
            result.push_str(&part);
        }
    }
    result
}

fn get_files(args: &[Value], host: &mut dyn Host, depth: usize) -> Result<Value, PowerShellError> {
    let path = args.first().map_or_else(String::new, Value::as_string);
    if !host.access_directory_for_read(&path, true)? {
        return Err(PowerShellError::Evaluation("directory not found".into()));
    }
    let platform = host.platform();
    let windows = platform == emulator_core::HostPlatform::Windows;
    let separator = if platform == emulator_core::HostPlatform::Windows {
        '\\'
    } else {
        '/'
    };
    let scope = args.get(2).map(Value::as_string).unwrap_or_default();
    let scope = scope.rsplit("::").next().unwrap_or_default();
    let recursive =
        if scope.is_empty() || scope.eq_ignore_ascii_case("topdirectoryonly") || scope == "0" {
            false
        } else if scope.eq_ignore_ascii_case("alldirectories") || scope == "1" {
            true
        } else {
            return Err(PowerShellError::Evaluation("invalid search option".into()));
        };
    let pattern = args.get(1).map_or_else(|| "*".into(), Value::as_string);
    let pattern = if windows && pattern == "*.*" {
        "*"
    } else {
        &pattern
    };
    if pattern.contains(separator) || (windows && pattern.contains('/')) {
        return Err(PowerShellError::Evaluation("invalid search pattern".into()));
    }
    let mut expression = String::from("^");
    for character in pattern.chars() {
        match character {
            '*' => expression.push_str(".*"),
            '?' => expression.push('.'),
            other => expression.push_str(&regex::escape(&other.to_string())),
        }
    }
    expression.push('$');
    let matcher = regex::RegexBuilder::new(&expression)
        .case_insensitive(windows)
        .dot_matches_new_line(true)
        .build()
        .map_err(|error| PowerShellError::Evaluation(error.to_string()))?;
    let mut prefix = emulator_core::normalize_path_for(platform, &path);
    if !prefix.ends_with(separator) {
        prefix.push(separator);
    }
    if recursive {
        for directory in host.list_directories(&path, Engine::PowerShell, depth) {
            if directory.starts_with(&prefix)
                && !host.access_directory_for_read(&directory, true)?
            {
                return Err(PowerShellError::Evaluation("directory not found".into()));
            }
        }
    }
    Ok(Value::Array(
        host.list_files(&path, Engine::PowerShell, depth)
            .into_iter()
            .filter(|file| {
                file.strip_prefix(&prefix).is_some_and(|relative| {
                    let Some(name) = relative.rsplit(separator).next() else {
                        return false;
                    };
                    !name.is_empty()
                        && (recursive || !relative.contains(separator))
                        && matcher.is_match(name)
                })
            })
            .map(Value::String)
            .collect(),
    ))
}
