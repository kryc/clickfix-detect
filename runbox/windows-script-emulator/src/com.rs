use crate::runtime::Runtime;
use crate::value::{ComRef, Value};
use crate::ScriptError;
use emulator_core::{
    windows::{classify_com_progid, process_intent_from_command_line, ComClass},
    EventKind, Host, NetworkRequest, ProcessResult, TraceEvent, VirtualReadLease,
    VirtualWriteLease,
};
use std::collections::BTreeMap;
use std::sync::Weak;

#[derive(Debug, Clone)]
pub(crate) enum ComObject {
    WScriptShell,
    FileSystemObject,
    TextFile {
        path: String,
        mode: TextFileMode,
        position: usize,
        closed: bool,
        read_lease: Option<VirtualReadLease>,
        write_lease: Option<VirtualWriteLease>,
        reference: Weak<()>,
    },
    Http {
        method: String,
        url: String,
        headers: BTreeMap<String, String>,
        status: u16,
        body: Vec<u8>,
    },
    Stream {
        bytes: Vec<u8>,
        text: bool,
    },
    ShellApplication,
    Process {
        status: i32,
        exit_code: i32,
        stdout: usize,
        stderr: usize,
    },
    ProcessStream {
        lines: Vec<String>,
        cursor: usize,
    },
    Shortcut {
        path: String,
        target: String,
        arguments: String,
    },
    Folder {
        path: String,
    },
    Unknown(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TextFileMode {
    Read,
    Write,
    Append,
}

pub(crate) fn create(runtime: &mut Runtime, program_id: &str) -> usize {
    let object = match classify_com_progid(program_id) {
        ComClass::WScriptShell => ComObject::WScriptShell,
        ComClass::FileSystemObject => ComObject::FileSystemObject,
        ComClass::XmlHttp | ComClass::WinHttpRequest => ComObject::Http {
            method: "GET".into(),
            url: String::new(),
            headers: BTreeMap::new(),
            status: 0,
            body: Vec::new(),
        },
        ComClass::AdoDbStream => ComObject::Stream {
            bytes: Vec::new(),
            text: false,
        },
        ComClass::ShellApplication => ComObject::ShellApplication,
        ComClass::Unknown(program_id) => ComObject::Unknown(program_id),
    };
    runtime.com_objects.push(object);
    runtime.com_objects.len() - 1
}

pub(crate) fn get(
    runtime: &Runtime,
    id: usize,
    member: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, ScriptError> {
    Ok(match runtime.com_objects.get(id) {
        Some(ComObject::TextFile {
            path,
            mode: TextFileMode::Read,
            position,
            closed: false,
            read_lease,
            ..
        }) if member == "atendofstream" => {
            let size = if let Some(lease) = read_lease {
                Some(
                    host.virtual_read_handle_size(lease.handle())
                        .ok_or_else(|| {
                            ScriptError::Runtime(
                                "text stream host changed or handle is invalid".into(),
                            )
                        })?,
                )
            } else {
                host.virtual_file_size(path).or_else(|| {
                    host.read_file(path, runtime.engine(), depth)
                        .map(|bytes| bytes.len())
                })
            };
            Value::Bool(*position >= size.unwrap_or(0))
        }
        Some(ComObject::Http { status, body, .. }) => match member {
            "status" => Value::Number(f64::from(*status)),
            "responsetext" => Value::String(String::from_utf8_lossy(body).into_owned()),
            "responsebody" => runtime.heap.array(
                body.iter()
                    .map(|byte| Value::Number(f64::from(*byte)))
                    .collect(),
            ),
            _ => Value::Undefined,
        },
        Some(ComObject::Stream { bytes, text }) => match member {
            "size" => Value::Number(bytes.len() as f64),
            "type" => Value::Number(if *text { 2.0 } else { 1.0 }),
            _ => Value::Undefined,
        },
        Some(ComObject::Shortcut {
            target, arguments, ..
        }) => match member {
            "targetpath" => Value::String(target.clone()),
            "arguments" => Value::String(arguments.clone()),
            _ => Value::Undefined,
        },
        Some(ComObject::Process {
            status,
            exit_code,
            stdout,
            stderr,
        }) => match member {
            "status" => Value::Number(f64::from(*status)),
            "exitcode" => Value::Number(f64::from(*exit_code)),
            "stdout" => Value::Com(ComRef::new(*stdout)),
            "stderr" => Value::Com(ComRef::new(*stderr)),
            _ => Value::Undefined,
        },
        Some(ComObject::ProcessStream { lines, cursor }) => match member {
            "atendofstream" => Value::Bool(*cursor >= lines.len()),
            _ => Value::Undefined,
        },
        _ => Value::Undefined,
    })
}

pub(crate) fn set(
    runtime: &mut Runtime,
    id: usize,
    member: &str,
    value: Value,
    _host: &mut dyn Host,
    _depth: usize,
) -> Result<(), ScriptError> {
    let Some(object) = runtime.com_objects.get_mut(id) else {
        return Ok(());
    };
    match object {
        ComObject::Stream { text, .. } if member == "type" => *text = value.number() == 2.0,
        ComObject::Shortcut { target, .. } if member == "targetpath" => *target = value.string(),
        ComObject::Shortcut { arguments, .. } if member == "arguments" => {
            *arguments = value.string();
        }
        _ => {}
    }
    Ok(())
}

pub(crate) fn call(
    runtime: &mut Runtime,
    id: usize,
    member: &str,
    arguments: &[Value],
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, ScriptError> {
    if let Some(ComObject::ProcessStream { lines, cursor }) = runtime.com_objects.get_mut(id) {
        return Ok(call_process_stream(member, lines, cursor));
    }
    let Some(object) = runtime.com_objects.get(id).cloned() else {
        return Ok(Value::Undefined);
    };
    match object {
        ComObject::WScriptShell => call_shell(runtime, member, arguments, host, depth),
        ComObject::FileSystemObject => call_fso(runtime, member, arguments, host, depth),
        ComObject::TextFile {
            path,
            mode,
            position,
            closed,
            read_lease,
            write_lease,
            ..
        } => call_text_file(
            runtime,
            id,
            &path,
            mode,
            position,
            closed,
            read_lease.as_ref(),
            write_lease.as_ref(),
            member,
            arguments,
            host,
            depth,
        ),
        ComObject::Http {
            method,
            url,
            headers,
            status,
            body,
        } => call_http(
            runtime, id, member, arguments, host, depth, method, url, headers, status, body,
        ),
        ComObject::Stream { bytes, text } => {
            call_stream(runtime, id, member, arguments, host, depth, bytes, text)
        }
        ComObject::ShellApplication => {
            call_shell_application(runtime, member, arguments, host, depth)
        }
        ComObject::Process { .. } => Ok(Value::Undefined),
        ComObject::ProcessStream { .. } => unreachable!("process streams are handled above"),
        ComObject::Shortcut {
            path,
            target,
            arguments: shortcut_arguments,
        } => {
            if member == "save" {
                let contents = format!(
                    "[InternetShortcut]\r\nTargetPath={target}\r\nArguments={shortcut_arguments}\r\n"
                );
                host.write_file(&path, contents.as_bytes(), false, runtime.engine(), depth)?;
            }
            Ok(Value::Undefined)
        }
        ComObject::Folder { path } => {
            if member == "copyhere" {
                copy_virtual(
                    host,
                    &argument(arguments, 0).string(),
                    &path,
                    runtime,
                    depth,
                )?;
            }
            Ok(Value::Undefined)
        }
        ComObject::Unknown(program_id) => {
            host.unsupported(
                runtime.engine(),
                depth,
                &format!("unsupported COM object {program_id}.{member}"),
            );
            Ok(Value::Undefined)
        }
    }
}

fn call_shell(
    runtime: &mut Runtime,
    member: &str,
    arguments: &[Value],
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, ScriptError> {
    match member {
        "run" => {
            let command = argument(arguments, 0).string();
            let intent = process_intent_from_command_line(&command, "WScript.Shell.Run", depth, "");
            let wait = argument(arguments, 2).truthy();
            let exit_code = if wait {
                host.process_request(intent)?
                    .map_or(0, |result| result.exit_code)
            } else {
                host.process_intent(intent)?;
                0
            };
            Ok(Value::Number(f64::from(exit_code)))
        }
        "exec" => {
            let command = argument(arguments, 0).string();
            let intent =
                process_intent_from_command_line(&command, "WScript.Shell.Exec", depth, "");
            let result = host.process_request(intent)?;
            Ok(create_process_object(runtime, result))
        }
        "regread" => Ok(host
            .read_registry(&argument(arguments, 0).string(), runtime.engine(), depth)
            .map_or(Value::Undefined, Value::String)),
        "regwrite" => {
            host.write_registry(
                &argument(arguments, 0).string(),
                &argument(arguments, 1).string(),
                runtime.engine(),
                depth,
            );
            Ok(Value::Undefined)
        }

        "expandenvironmentstrings" => {
            let mut output = argument(arguments, 0).string();
            for (name, value) in host.environment_entries() {
                output = replace_ascii_case_insensitive(&output, &format!("%{name}%"), &value);
            }
            Ok(Value::String(output))
        }
        "createshortcut" => {
            runtime.com_objects.push(ComObject::Shortcut {
                path: argument(arguments, 0).string(),
                target: String::new(),
                arguments: String::new(),
            });
            Ok(Value::Com(ComRef::new(runtime.com_objects.len() - 1)))
        }
        _ => Ok(Value::Undefined),
    }
}

fn create_process_object(runtime: &mut Runtime, result: Option<ProcessResult>) -> Value {
    let (status, result) =
        result.map_or_else(|| (0, ProcessResult::default()), |result| (1, result));
    runtime.com_objects.push(ComObject::ProcessStream {
        lines: result.stdout_lines(),
        cursor: 0,
    });
    let stdout = runtime.com_objects.len() - 1;
    runtime.com_objects.push(ComObject::ProcessStream {
        lines: result.stderr_lines(),
        cursor: 0,
    });
    let stderr = runtime.com_objects.len() - 1;
    runtime.com_objects.push(ComObject::Process {
        status,
        exit_code: result.exit_code,
        stdout,
        stderr,
    });
    Value::Com(ComRef::new(runtime.com_objects.len() - 1))
}

fn call_process_stream(member: &str, lines: &[String], cursor: &mut usize) -> Value {
    match member {
        "readall" => {
            let remaining = lines[(*cursor).min(lines.len())..].join("\r\n");
            *cursor = lines.len();
            Value::String(remaining)
        }
        "readline" => {
            let line = lines.get(*cursor).cloned().unwrap_or_default();
            *cursor = cursor.saturating_add(1).min(lines.len());
            Value::String(line)
        }
        "skipline" => {
            *cursor = cursor.saturating_add(1).min(lines.len());
            Value::Undefined
        }
        _ => Value::Undefined,
    }
}

fn call_fso(
    runtime: &mut Runtime,
    member: &str,
    arguments: &[Value],
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, ScriptError> {
    let path = argument(arguments, 0).string();
    match member {
        "createtextfile" => {
            runtime.reclaim_unreferenced_text_files(host);
            let write_lease =
                host.lease_virtual_file_write(&path, false, true, true, runtime.engine(), depth)?;
            if write_lease.is_none() {
                host.write_file(&path, b"", false, runtime.engine(), depth)?;
            }
            let reference = ComRef::new(runtime.com_objects.len());
            runtime.open_text_files.insert(reference.id);
            runtime.com_objects.push(ComObject::TextFile {
                path,
                mode: TextFileMode::Write,
                position: 0,
                closed: false,
                read_lease: None,
                write_lease,
                reference: reference.downgrade(),
            });
            Ok(Value::Com(reference))
        }
        "opentextfile" => {
            runtime.reclaim_unreferenced_text_files(host);
            host.check_analysis_limit()?;
            let mode = argument(arguments, 1).number() as i32;
            let mode = match mode {
                2 => TextFileMode::Write,
                8 => TextFileMode::Append,
                _ => TextFileMode::Read,
            };
            let exists = host.virtual_file_size(&path).is_some()
                || host.read_file(&path, runtime.engine(), depth).is_some();
            if !exists && !argument(arguments, 2).truthy() {
                return Err(ScriptError::Runtime("text file not found".into()));
            }
            let read_lease = if mode == TextFileMode::Read {
                host.lease_virtual_file_read(&path, !exists, runtime.engine(), depth)?
            } else {
                None
            };
            let write_lease = if mode != TextFileMode::Read {
                host.lease_virtual_file_write(
                    &path,
                    mode == TextFileMode::Append,
                    mode == TextFileMode::Write,
                    !exists,
                    runtime.engine(),
                    depth,
                )?
            } else {
                None
            };
            if (mode == TextFileMode::Write && write_lease.is_none())
                || (!exists && read_lease.is_none() && write_lease.is_none())
            {
                host.write_file(&path, b"", false, runtime.engine(), depth)?;
            }
            let reference = ComRef::new(runtime.com_objects.len());
            runtime.open_text_files.insert(reference.id);
            runtime.com_objects.push(ComObject::TextFile {
                path,
                mode,
                position: 0,
                closed: false,
                read_lease,
                write_lease,
                reference: reference.downgrade(),
            });
            Ok(Value::Com(reference))
        }
        "fileexists" => Ok(Value::Bool(
            host.read_file(&path, runtime.engine(), depth).is_some(),
        )),
        "deletefile" => {
            let removed = if argument(arguments, 1).truthy() {
                host.delete_file_force(&path, runtime.engine(), depth)
            } else {
                host.delete_file(&path, runtime.engine(), depth)
            };
            host.check_analysis_limit()?;
            Ok(Value::Bool(removed))
        }
        "copyfile" => {
            copy_virtual(
                host,
                &path,
                &argument(arguments, 1).string(),
                runtime,
                depth,
            )?;
            Ok(Value::Undefined)
        }
        "movefile" => {
            let destination = argument(arguments, 1).string();
            if !host.move_file(&path, &destination, runtime.engine(), depth)? {
                return Err(ScriptError::Runtime("virtual file move failed".into()));
            }
            Ok(Value::Undefined)
        }
        _ => Ok(Value::Undefined),
    }
}

#[allow(clippy::too_many_arguments)]
fn call_text_file(
    runtime: &mut Runtime,
    id: usize,
    path: &str,
    mode: TextFileMode,
    position: usize,
    closed: bool,
    read_lease: Option<&VirtualReadLease>,
    write_lease: Option<&VirtualWriteLease>,
    member: &str,
    arguments: &[Value],
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, ScriptError> {
    if closed {
        return Err(ScriptError::Runtime("text stream is closed".into()));
    }
    match member {
        "write" | "writeline" => {
            if mode == TextFileMode::Read {
                return Err(ScriptError::Runtime("text stream is not writable".into()));
            }
            let mut text = argument(arguments, 0).string();
            if member == "writeline" {
                text.push_str("\r\n");
            }
            let end = if mode == TextFileMode::Write {
                let Some(end) = position
                    .checked_add(text.len())
                    .filter(|&end| end <= host.limits().max_artifact_bytes)
                else {
                    host.record_resource_limit(
                        runtime.engine(),
                        depth,
                        "positioned text write exceeds the virtual file limit",
                    );
                    return Err(emulator_core::HostError::DiskFull.into());
                };
                end
            } else {
                position
            };
            let position = if let Some(lease) = write_lease {
                let handle = lease.handle();
                if !host.seek_virtual_file_write_handle(handle, position) {
                    return Err(ScriptError::Runtime("text stream host changed".into()));
                }
                if !host.write_virtual_file_handle(
                    handle,
                    text.as_bytes(),
                    runtime.engine(),
                    depth,
                )? {
                    return Err(ScriptError::Runtime("text stream handle is invalid".into()));
                }
                position.saturating_add(text.len())
            } else if mode == TextFileMode::Append {
                host.write_file(path, text.as_bytes(), true, runtime.engine(), depth)?;
                host.virtual_file_size(path).unwrap_or_else(|| {
                    host.read_file(path, runtime.engine(), depth)
                        .map_or(0, |bytes| bytes.len())
                })
            } else if host.virtual_file_size(path) == Some(position) {
                host.write_file(path, text.as_bytes(), true, runtime.engine(), depth)?;
                end
            } else {
                let mut bytes = host
                    .read_file(path, runtime.engine(), depth)
                    .unwrap_or_default();
                bytes.resize(bytes.len().max(end), 0);
                bytes[position..end].copy_from_slice(text.as_bytes());
                host.write_file(path, &bytes, false, runtime.engine(), depth)?;
                end
            };
            if let Some(ComObject::TextFile {
                position: cursor, ..
            }) = runtime.com_objects.get_mut(id)
            {
                *cursor = position;
            }
            Ok(Value::Undefined)
        }
        "read" | "readall" | "readline" | "skipline" => {
            if mode != TextFileMode::Read {
                return Err(ScriptError::Runtime("text stream is not readable".into()));
            }
            if let Some(lease) = read_lease {
                let (value, next) = read_leased_text_file(
                    lease,
                    position,
                    member,
                    arguments,
                    host,
                    runtime.engine(),
                    depth,
                    path,
                )?;
                if let Some(ComObject::TextFile { position, .. }) = runtime.com_objects.get_mut(id)
                {
                    *position = next;
                }
                return Ok(value);
            }
            let bytes = host
                .read_file(path, runtime.engine(), depth)
                .unwrap_or_default();
            let start = position.min(bytes.len());
            let (end, next) = if matches!(member, "readline" | "skipline") {
                let end = bytes[start..]
                    .iter()
                    .position(|byte| matches!(byte, b'\r' | b'\n'))
                    .map_or(bytes.len(), |offset| start + offset);
                let mut next = end;
                if bytes.get(next) == Some(&b'\r') {
                    next += 1;
                }
                if bytes.get(next) == Some(&b'\n') {
                    next += 1;
                }
                (end, next)
            } else if member == "read" {
                let count = argument(arguments, 0).number();
                if !count.is_finite() || count < 0.0 {
                    return Err(ScriptError::Runtime("invalid text read length".into()));
                }
                let end = start + utf8_prefix_bytes(&bytes[start..], count as usize);
                (end, end)
            } else {
                (bytes.len(), bytes.len())
            };
            if let Some(ComObject::TextFile { position, .. }) = runtime.com_objects.get_mut(id) {
                *position = next;
            }
            if member == "skipline" {
                Ok(Value::Undefined)
            } else {
                Ok(Value::String(
                    String::from_utf8_lossy(&bytes[start..end]).into_owned(),
                ))
            }
        }
        "close" => {
            if read_lease
                .is_some_and(|lease| host.virtual_read_handle_size(lease.handle()).is_none())
                || write_lease
                    .is_some_and(|lease| !host.is_virtual_write_handle_open(lease.handle()))
            {
                return Err(ScriptError::Runtime(
                    "text stream host changed or handle is invalid".into(),
                ));
            }
            if let Some(ComObject::TextFile {
                closed,
                read_lease,
                write_lease,
                ..
            }) = runtime.com_objects.get_mut(id)
            {
                *closed = true;
                *read_lease = None;
                *write_lease = None;
            }
            runtime.open_text_files.remove(&id);
            if let Some(lease) = read_lease.filter(|lease| lease.is_last()) {
                host.close_virtual_file_handle(lease.handle());
            }
            if let Some(lease) = write_lease.filter(|lease| lease.is_last()) {
                host.close_virtual_file_write_handle(lease.handle());
            }
            Ok(Value::Undefined)
        }
        _ => Ok(Value::Undefined),
    }
}

#[allow(clippy::too_many_arguments)]
fn read_leased_text_file(
    lease: &VirtualReadLease,
    position: usize,
    member: &str,
    arguments: &[Value],
    host: &mut dyn Host,
    engine: emulator_core::Engine,
    depth: usize,
    path: &str,
) -> Result<(Value, usize), ScriptError> {
    let handle = lease.handle();
    let size = host.virtual_read_handle_size(handle).ok_or_else(|| {
        ScriptError::Runtime("text stream host changed or handle is invalid".into())
    })?;
    let start = position.min(size);
    if !host.seek_virtual_file_handle(handle, start) {
        return Err(ScriptError::Runtime("text stream host changed".into()));
    }
    host.emit(
        TraceEvent::new(
            depth,
            engine,
            EventKind::FileRead,
            format!("read virtual file {path}"),
        )
        .with_data("found", "true"),
    );
    if matches!(member, "read" | "readall") {
        let count = if member == "read" {
            let count = argument(arguments, 0).number();
            if !count.is_finite() || count < 0.0 {
                return Err(ScriptError::Runtime("invalid text read length".into()));
            }
            count as usize
        } else {
            usize::MAX
        };
        let bytes = host
            .read_virtual_file_handle(handle, count.saturating_mul(4))?
            .ok_or_else(|| ScriptError::Runtime("text stream handle is invalid".into()))?;
        let end = if member == "read" {
            utf8_prefix_bytes(&bytes, count)
        } else {
            bytes.len()
        };
        return Ok((
            Value::String(String::from_utf8_lossy(&bytes[..end]).into_owned()),
            start + end,
        ));
    }

    let mut line = Vec::new();
    let mut next = start;
    loop {
        let bytes = host
            .read_virtual_file_handle(handle, 4096)?
            .ok_or_else(|| ScriptError::Runtime("text stream handle is invalid".into()))?;
        if bytes.is_empty() {
            break;
        }
        let end = bytes.iter().position(|byte| matches!(byte, b'\r' | b'\n'));
        let line_end = end.unwrap_or(bytes.len());
        if member != "skipline" {
            line.try_reserve(line_end).map_err(|_| {
                emulator_core::HostError::ContentStorage(
                    emulator_core::content::ContentStoreError::Allocation,
                )
            })?;
            line.extend_from_slice(&bytes[..line_end]);
        }
        next += line_end;
        if let Some(end) = end {
            next += 1;
            if bytes[end] == b'\r' {
                let following = if let Some(byte) = bytes.get(end + 1) {
                    Some(*byte)
                } else {
                    host.read_virtual_file_handle(handle, 1)?
                        .ok_or_else(|| {
                            ScriptError::Runtime("text stream handle is invalid".into())
                        })?
                        .first()
                        .copied()
                };
                if following == Some(b'\n') {
                    next += 1;
                }
            }
            break;
        }
    }
    let value = if member == "skipline" {
        Value::Undefined
    } else {
        Value::String(String::from_utf8_lossy(&line).into_owned())
    };
    Ok((value, next))
}

fn utf8_prefix_bytes(bytes: &[u8], mut count: usize) -> usize {
    let mut consumed = 0;
    for chunk in bytes.utf8_chunks() {
        for character in chunk.valid().chars() {
            if count == 0 {
                return consumed;
            }
            consumed += character.len_utf8();
            count -= 1;
        }
        if !chunk.invalid().is_empty() {
            if count == 0 {
                return consumed;
            }
            consumed += chunk.invalid().len();
            count -= 1;
        }
    }
    consumed
}

#[allow(clippy::too_many_arguments)]
fn call_http(
    runtime: &mut Runtime,
    id: usize,
    member: &str,
    arguments: &[Value],
    host: &mut dyn Host,
    depth: usize,
    mut method: String,
    mut url: String,
    mut headers: BTreeMap<String, String>,
    mut status: u16,
    mut body: Vec<u8>,
) -> Result<Value, ScriptError> {
    match member {
        "open" => {
            method = argument(arguments, 0).string();
            url = argument(arguments, 1).string();
            headers.clear();
            status = 0;
            body.clear();
        }
        "setrequestheader" => {
            headers.insert(
                argument(arguments, 0).string(),
                argument(arguments, 1).string(),
            );
        }
        "send" => {
            let request_body = match argument(arguments, 0) {
                Value::Array(values) => {
                    let items = values.lock().unwrap().clone();
                    items.iter().map(|value| value.number() as u8).collect()
                }
                value => value.string().into_bytes(),
            };
            let response = host
                .network_request_detailed(NetworkRequest {
                    method: method.clone(),
                    url: url.clone(),
                    headers: headers.clone(),
                    body: request_body,
                    origin: "Windows script HTTP COM".into(),
                    depth,
                })
                .ok_or_else(|| ScriptError::Runtime("HTTP network response unavailable".into()))?;
            status = response.status;
            body = response.body;
        }
        _ => {}
    }
    runtime.com_objects[id] = ComObject::Http {
        method,
        url,
        headers,
        status,
        body,
    };
    Ok(Value::Undefined)
}

#[allow(clippy::too_many_arguments)]
fn call_stream(
    runtime: &mut Runtime,
    id: usize,
    member: &str,
    arguments: &[Value],
    host: &mut dyn Host,
    depth: usize,
    mut bytes: Vec<u8>,
    text: bool,
) -> Result<Value, ScriptError> {
    let result = match member {
        "open" | "close" => Value::Undefined,
        "write" => {
            match argument(arguments, 0) {
                Value::Array(values) => {
                    let items = values.lock().unwrap().clone();
                    bytes.extend(items.iter().map(|value| value.number() as u8));
                }
                value => bytes.extend(value.string().into_bytes()),
            }
            Value::Undefined
        }
        "writetext" => {
            bytes.extend(argument(arguments, 0).string().into_bytes());
            Value::Undefined
        }
        "loadfromfile" => {
            bytes = host
                .read_file(&argument(arguments, 0).string(), runtime.engine(), depth)
                .unwrap_or_default();
            Value::Undefined
        }
        "savetofile" => {
            host.write_file(
                &argument(arguments, 0).string(),
                &bytes,
                false,
                runtime.engine(),
                depth,
            )?;
            Value::Undefined
        }
        "read" => runtime.heap.array(
            bytes
                .iter()
                .map(|byte| Value::Number(f64::from(*byte)))
                .collect(),
        ),
        "readtext" => Value::String(String::from_utf8_lossy(&bytes).into_owned()),
        _ => Value::Undefined,
    };
    runtime.com_objects[id] = ComObject::Stream { bytes, text };
    Ok(result)
}

fn call_shell_application(
    runtime: &mut Runtime,
    member: &str,
    arguments: &[Value],
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, ScriptError> {
    match member {
        "shellexecute" => {
            let program = argument(arguments, 0).string();
            let raw_arguments = argument(arguments, 1).string();
            let command_line = format!("{program} {raw_arguments}").trim().to_owned();
            host.process_intent(process_intent_from_command_line(
                &command_line,
                "Shell.Application.ShellExecute",
                depth,
                &argument(arguments, 2).string(),
            ))?;
            Ok(Value::Undefined)
        }
        "namespace" => {
            runtime.com_objects.push(ComObject::Folder {
                path: argument(arguments, 0).string(),
            });
            Ok(Value::Com(ComRef::new(runtime.com_objects.len() - 1)))
        }
        _ => Ok(Value::Undefined),
    }
}

fn copy_virtual(
    host: &mut dyn Host,
    source: &str,
    destination: &str,
    runtime: &Runtime,
    depth: usize,
) -> Result<(), ScriptError> {
    if let Some(bytes) = host.read_file(source, runtime.engine(), depth) {
        host.write_file(destination, &bytes, false, runtime.engine(), depth)?;
    }
    Ok(())
}

fn argument(arguments: &[Value], index: usize) -> Value {
    arguments.get(index).cloned().unwrap_or(Value::Undefined)
}

fn replace_ascii_case_insensitive(source: &str, needle: &str, replacement: &str) -> String {
    let mut output = String::new();
    let mut remaining = source;
    let lower_needle = needle.to_ascii_lowercase();
    while let Some(position) = remaining.to_ascii_lowercase().find(lower_needle.as_str()) {
        output.push_str(&remaining[..position]);
        output.push_str(replacement);
        remaining = &remaining[position + needle.len()..];
    }
    output.push_str(remaining);
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use emulator_core::{AnalysisLimits, VirtualHost};

    #[test]
    fn text_file_streams_advance_independently_across_reads_and_writes() {
        let mut runtime = Runtime::default();
        let mut host = VirtualHost::new(AnalysisLimits::default());
        host.add_virtual_file(r"C:\test.txt", b"old").unwrap();
        let file = call_fso(
            &mut runtime,
            "opentextfile",
            &[Value::String(r"C:\test.txt".into()), Value::Number(2.0)],
            &mut host,
            0,
        )
        .unwrap();
        let Value::Com(ref writer_reference) = file else {
            panic!("expected stream")
        };
        let writer = writer_reference.id;
        call(
            &mut runtime,
            writer,
            "write",
            &[Value::String("one".into())],
            &mut host,
            0,
        )
        .unwrap();
        call(
            &mut runtime,
            writer,
            "writeline",
            &[Value::String("two".into())],
            &mut host,
            0,
        )
        .unwrap();
        assert_eq!(
            host.virtual_file(r"C:\test.txt"),
            Some(b"onetwo\r\n".as_slice())
        );
        let file = call_fso(
            &mut runtime,
            "opentextfile",
            &[Value::String(r"C:\test.txt".into()), Value::Number(1.0)],
            &mut host,
            0,
        )
        .unwrap();
        let Value::Com(ref reader_reference) = file else {
            panic!("expected stream")
        };
        let reader = reader_reference.id;
        assert_eq!(
            call(&mut runtime, reader, "readline", &[], &mut host, 0).unwrap(),
            Value::String("onetwo".into())
        );
        assert_eq!(
            call(&mut runtime, reader, "readall", &[], &mut host, 0).unwrap(),
            Value::String(String::new())
        );
        let file = call_fso(
            &mut runtime,
            "opentextfile",
            &[Value::String(r"C:\test.txt".into()), Value::Number(1.0)],
            &mut host,
            0,
        )
        .unwrap();
        let Value::Com(ref other_reader_reference) = file else {
            panic!("expected stream")
        };
        let other_reader = other_reader_reference.id;
        assert_eq!(
            call(&mut runtime, other_reader, "readall", &[], &mut host, 0).unwrap(),
            Value::String("onetwo\r\n".into())
        );
        assert_eq!(
            call(&mut runtime, other_reader, "readall", &[], &mut host, 0).unwrap(),
            Value::String(String::new())
        );
        call(&mut runtime, reader, "close", &[], &mut host, 0).unwrap();
        assert!(call(&mut runtime, reader, "readall", &[], &mut host, 0).is_err());
    }

    #[test]
    fn text_file_writers_keep_independent_positions_and_reject_large_writes() {
        let mut runtime = Runtime::default();
        let mut host = VirtualHost::new(AnalysisLimits {
            max_artifact_bytes: 3,
            ..AnalysisLimits::default()
        });
        host.add_virtual_file(r"C:\test", b"").unwrap();
        for _ in 0..2 {
            call_fso(
                &mut runtime,
                "opentextfile",
                &[Value::String(r"C:\test".into()), Value::Number(2.0)],
                &mut host,
                0,
            )
            .unwrap();
        }
        call(
            &mut runtime,
            0,
            "write",
            &[Value::String("abc".into())],
            &mut host,
            0,
        )
        .unwrap();
        call(
            &mut runtime,
            1,
            "write",
            &[Value::String("z".into())],
            &mut host,
            0,
        )
        .unwrap();
        assert_eq!(host.virtual_file(r"C:\test"), Some(b"zbc".as_slice()));
        assert!(call(
            &mut runtime,
            0,
            "write",
            &[Value::String("d".into())],
            &mut host,
            0
        )
        .is_err());
        assert_eq!(host.virtual_file(r"C:\test"), Some(b"zbc".as_slice()));
    }

    #[test]
    fn oversized_positioned_write_records_the_host_limit() {
        let mut runtime = Runtime::default();
        let mut host = VirtualHost::new(AnalysisLimits {
            max_artifact_bytes: 3,
            ..AnalysisLimits::default()
        });
        host.add_virtual_file(r"C:\test", b"").unwrap();
        for _ in 0..2 {
            call_fso(
                &mut runtime,
                "opentextfile",
                &[Value::String(r"C:\test".into()), Value::Number(2.0)],
                &mut host,
                0,
            )
            .unwrap();
        }
        call(
            &mut runtime,
            0,
            "write",
            &[Value::String("abc".into())],
            &mut host,
            0,
        )
        .unwrap();
        assert!(call(
            &mut runtime,
            1,
            "write",
            &[Value::String("long".into())],
            &mut host,
            0
        )
        .is_err());
        assert_eq!(host.virtual_file(r"C:\test"), Some(b"abc".as_slice()));
        assert!(host.snapshot().limits_reached > 0);
    }

    #[test]
    fn text_file_end_of_stream_tracks_the_current_file_length() {
        let mut runtime = Runtime::default();
        let mut host = VirtualHost::new(AnalysisLimits::default());
        host.add_virtual_file(r"C:\test", b"one").unwrap();
        let file = call_fso(
            &mut runtime,
            "opentextfile",
            &[Value::String(r"C:\test".into()), Value::Number(1.0)],
            &mut host,
            0,
        )
        .unwrap();
        let Value::Com(ref reader_reference) = file else {
            panic!("expected stream")
        };
        let reader = reader_reference.id;
        assert_eq!(
            get(&runtime, reader, "atendofstream", &mut host, 0).unwrap(),
            Value::Bool(false)
        );
        call(&mut runtime, reader, "readall", &[], &mut host, 0).unwrap();
        assert_eq!(
            get(&runtime, reader, "atendofstream", &mut host, 0).unwrap(),
            Value::Bool(true)
        );
        host.write_file(r"C:\test", b"two", true, runtime.engine(), 0)
            .unwrap();
        assert_eq!(
            get(&runtime, reader, "atendofstream", &mut host, 0).unwrap(),
            Value::Bool(false)
        );
    }

    #[test]
    fn text_file_read_and_skip_line_advance_the_cursor() {
        let mut runtime = Runtime::default();
        let mut host = VirtualHost::new(AnalysisLimits::default());
        host.add_virtual_file(r"C:\test", "héllo\r\nnext".as_bytes())
            .unwrap();
        let file = call_fso(
            &mut runtime,
            "opentextfile",
            &[Value::String(r"C:\test".into()), Value::Number(1.0)],
            &mut host,
            0,
        )
        .unwrap();
        let Value::Com(ref reader_reference) = file else {
            panic!("expected stream")
        };
        let reader = reader_reference.id;
        assert_eq!(
            call(
                &mut runtime,
                reader,
                "read",
                &[Value::Number(2.0)],
                &mut host,
                0
            )
            .unwrap(),
            Value::String("hé".into())
        );
        call(&mut runtime, reader, "skipline", &[], &mut host, 0).unwrap();
        assert_eq!(
            call(&mut runtime, reader, "readall", &[], &mut host, 0).unwrap(),
            Value::String("next".into())
        );
        host.add_virtual_file(r"C:\invalid", b"a\xff\xfez").unwrap();
        let file = call_fso(
            &mut runtime,
            "opentextfile",
            &[Value::String(r"C:\invalid".into()), Value::Number(1.0)],
            &mut host,
            0,
        )
        .unwrap();
        let Value::Com(ref reader_reference) = file else {
            panic!("expected stream")
        };
        let reader = reader_reference.id;
        assert_eq!(
            call(
                &mut runtime,
                reader,
                "read",
                &[Value::Number(2.0)],
                &mut host,
                0
            )
            .unwrap(),
            Value::String("a\u{fffd}".into())
        );
        assert_eq!(
            call(&mut runtime, reader, "readall", &[], &mut host, 0).unwrap(),
            Value::String("\u{fffd}z".into())
        );
    }

    #[test]
    fn open_text_file_honors_the_create_argument() {
        let mut runtime = Runtime::default();
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let path = Value::String(r"C:\missing".into());
        assert!(call_fso(&mut runtime, "opentextfile", &[path.clone()], &mut host, 0).is_err());
        assert!(call_fso(
            &mut runtime,
            "opentextfile",
            &[path.clone(), Value::Number(2.0)],
            &mut host,
            0,
        )
        .is_err());
        assert!(call_fso(
            &mut runtime,
            "opentextfile",
            &[path.clone(), Value::Number(8.0)],
            &mut host,
            0,
        )
        .is_err());
        assert!(host.virtual_file(r"C:\missing").is_none());
        call_fso(
            &mut runtime,
            "opentextfile",
            &[path, Value::Number(1.0), Value::Bool(true)],
            &mut host,
            0,
        )
        .unwrap();
        assert_eq!(host.virtual_file(r"C:\missing"), Some(b"".as_slice()));
    }

    #[test]
    fn process_stream_sequential_reads_keep_cursor_and_output() {
        let mut runtime = Runtime::default();
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let lines: Vec<_> = (0..2_048)
            .map(|index| format!("{index:04}-{}", "x".repeat(128)))
            .collect();
        runtime.com_objects.push(ComObject::ProcessStream {
            lines: lines.clone(),
            cursor: 0,
        });
        for expected in lines.iter().take(2_045) {
            assert_eq!(
                call(&mut runtime, 0, "readline", &[], &mut host, 0).unwrap(),
                Value::String(expected.clone())
            );
        }
        assert_eq!(
            get(&runtime, 0, "atendofstream", &mut host, 0).unwrap(),
            Value::Bool(false)
        );
        call(&mut runtime, 0, "skipline", &[], &mut host, 0).unwrap();
        assert_eq!(
            call(&mut runtime, 0, "readall", &[], &mut host, 0).unwrap(),
            Value::String(lines[2_046..].join("\r\n"))
        );
        assert_eq!(
            get(&runtime, 0, "atendofstream", &mut host, 0).unwrap(),
            Value::Bool(true)
        );
        assert_eq!(
            call(&mut runtime, 0, "readline", &[], &mut host, 0).unwrap(),
            Value::String(String::new())
        );
    }
}
