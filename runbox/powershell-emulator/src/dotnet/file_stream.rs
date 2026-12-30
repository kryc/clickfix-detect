use super::{object, PowerShellError, Value};
use emulator_core::{Engine, Host, HostError, VirtualReadLease, VirtualWriteLease};

enum FileLease {
    Read(VirtualReadLease),
    Write(VirtualWriteLease),
    Unavailable,
}

fn file_stream_value(
    path: String,
    data: Option<Vec<u8>>,
    position: usize,
    lease: FileLease,
    append: bool,
    access: (bool, bool),
) -> Value {
    let stream = object(
        "FileStream",
        [
            ("Path".into(), Value::String(path)),
            ("Data".into(), data.map_or(Value::Null, Value::Bytes)),
            (
                "Position".into(),
                Value::Number(i64::try_from(position).unwrap_or(i64::MAX)),
            ),
        ],
    )
    .into_shared_stream();
    if let Value::Stream(shared) = &stream {
        match lease {
            FileLease::Read(lease) => shared.set_read_lease(lease),
            FileLease::Write(lease) => shared.set_file_lease(lease),
            FileLease::Unavailable => {}
        }
        shared.set_access(access.0, access.1);
        if append {
            shared.set_append_start(position);
        }
    }
    stream
}

fn file_stream_access(
    value: Option<&Value>,
    append: bool,
) -> Result<(bool, bool), PowerShellError> {
    match value {
        None if append => Ok((false, true)),
        None => Ok((true, true)),
        Some(value) => {
            let text = value.as_string().to_ascii_lowercase();
            match text.rsplit("::").next().unwrap_or(&text) {
                "read" | "1" => Ok((true, false)),
                "write" | "2" => Ok((false, true)),
                "readwrite" | "3" => Ok((true, true)),
                _ => Err(PowerShellError::Evaluation("invalid file access".into())),
            }
        }
    }
}

fn open_file_stream_lease(
    host: &mut dyn Host,
    path: &str,
    access: (bool, bool),
    truncate: bool,
    create: bool,
    explicit: bool,
    depth: usize,
) -> Result<FileLease, PowerShellError> {
    let opened: Result<FileLease, HostError> = match access {
        (true, false) => host
            .lease_virtual_file_read(path, create, Engine::PowerShell, depth)
            .map(|lease| lease.map_or(FileLease::Unavailable, FileLease::Read)),
        (false, true) => host
            .lease_virtual_file_write(path, false, truncate, create, Engine::PowerShell, depth)
            .map(|lease| lease.map_or(FileLease::Unavailable, FileLease::Write)),
        _ => host
            .lease_virtual_file_read_write(path, truncate, create, Engine::PowerShell, depth)
            .map(|lease| lease.map_or(FileLease::Unavailable, FileLease::Write)),
    };
    match opened {
        Ok(lease) => Ok(lease),
        Err(
            error @ (HostError::AccessDenied | HostError::IsDirectory | HostError::NotDirectory),
        ) if explicit => Err(error.into()),
        Err(HostError::AccessDenied | HostError::IsDirectory | HostError::NotDirectory) => {
            Ok(FileLease::Unavailable)
        }
        Err(error) => Err(error.into()),
    }
}

fn initial_file_stream_content(
    host: &mut dyn Host,
    path: &str,
    depth: usize,
    mode: Option<&str>,
    access: (bool, bool),
) -> Result<(Option<Vec<u8>>, bool), PowerShellError> {
    let create_new = matches!(mode, Some("createnew" | "1"));
    let truncate = matches!(mode, Some("truncate" | "5"));
    if matches!(mode, Some("create" | "2")) {
        return Ok((None, false));
    }
    if mode.is_some() && !access.0 && !truncate {
        host.check_path_search(path)?;
        if host.virtual_file_size(path).is_some() && !create_new {
            return Ok((Some(Vec::new()), true));
        }
    }
    match host.try_read_file(path, Engine::PowerShell, depth) {
        Ok(Some(_)) if create_new => Err(PowerShellError::Evaluation(
            "file stream already exists".into(),
        )),
        Ok(None) if matches!(mode, Some("open" | "3" | "truncate" | "5")) => {
            Err(PowerShellError::Evaluation("file stream not found".into()))
        }
        Ok(data) => Ok((data, false)),
        Err(HostError::AccessDenied) if create_new && host.virtual_file_size(path).is_some() => {
            Err(PowerShellError::Evaluation(
                "file stream already exists".into(),
            ))
        }
        Err(HostError::AccessDenied) if !access.0 && host.virtual_file_size(path).is_some() => {
            Ok((Some(Vec::new()), true))
        }
        Err(
            error @ (HostError::AccessDenied | HostError::IsDirectory | HostError::NotDirectory),
        ) if mode.is_some() => Err(error.into()),
        Err(HostError::AccessDenied | HostError::IsDirectory | HostError::NotDirectory) => {
            Ok((None, false))
        }
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn construct_file_stream(
    args: &[Value],
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let path = args.first().map_or_else(String::new, Value::as_string);
    let mode = args.get(1).map(|value| {
        let text = value.as_string().to_ascii_lowercase();
        text.rsplit("::").next().unwrap_or(&text).to_owned()
    });
    let create_new = matches!(mode.as_deref(), Some("createnew" | "1"));
    let create = matches!(mode.as_deref(), Some("create" | "2"));
    let open = matches!(mode.as_deref(), Some("open" | "3"));
    let open_or_create = matches!(mode.as_deref(), Some("openorcreate" | "4"));
    let truncate = matches!(mode.as_deref(), Some("truncate" | "5"));
    let append = matches!(mode.as_deref(), Some("append" | "6"));
    let explicit = create_new || create || open || open_or_create || truncate || append;
    if mode.is_some() && !explicit {
        return Err(PowerShellError::Evaluation("invalid file mode".into()));
    }
    let access = file_stream_access(args.get(2), append)?;
    if (append && access != (false, true)) || ((create_new || create || truncate) && !access.1) {
        return Err(PowerShellError::Evaluation(
            "file mode and access are incompatible".into(),
        ));
    }
    if create_new {
        host.check_path_search(&path)?;
        if host.virtual_file_size(&path).is_some() {
            return Err(PowerShellError::Evaluation(
                "file stream already exists".into(),
            ));
        }
    }
    let may_create = create_new || create || open_or_create || append;
    let must_truncate = create || truncate;
    let (existing, mut content_unavailable) =
        initial_file_stream_content(host, &path, depth, mode.as_deref(), access)?;
    let missing = existing.is_none();
    let mut data = if must_truncate {
        Vec::new()
    } else {
        existing.unwrap_or_default()
    };
    let initial_position = if append {
        host.virtual_file_size(&path).unwrap_or(data.len())
    } else {
        0
    };
    let lease = open_file_stream_lease(
        host,
        &path,
        access,
        must_truncate,
        may_create,
        explicit,
        depth,
    )?;
    if content_unavailable && !must_truncate && matches!(lease, FileLease::Unavailable) {
        match host.try_read_file(&path, Engine::PowerShell, depth) {
            Ok(Some(contents)) => {
                data = contents;
                content_unavailable = false;
            }
            Ok(None) | Err(HostError::AccessDenied) => {}
            Err(error) => return Err(error.into()),
        }
    }
    if matches!(lease, FileLease::Unavailable) && (must_truncate || (may_create && missing)) {
        host.write_file(&path, &[], false, Engine::PowerShell, depth)?;
    }
    Ok(file_stream_value(
        path,
        (!content_unavailable).then_some(data),
        initial_position,
        lease,
        append,
        access,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use emulator_core::{AnalysisLimits, VirtualHost};

    #[test]
    fn create_new_checks_search_access_before_file_metadata() {
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        host.add_virtual_file("/tmp/private/file", b"data").unwrap();
        host.set_virtual_file_mode("/tmp/private/file", 0).unwrap();
        let args = [Value::String("/tmp/private/file".into()), Value::Number(1)];
        assert!(matches!(
            construct_file_stream(&args, &mut host, 0),
            Err(PowerShellError::Evaluation(message)) if message == "file stream already exists"
        ));
        host.set_virtual_directory_mode("/tmp/private", 0o600)
            .unwrap();
        assert!(matches!(
            construct_file_stream(&args, &mut host, 0),
            Err(PowerShellError::Host(HostError::AccessDenied))
        ));
    }
}
