use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn call_text_file(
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
                let (mut bytes, mut reservation) =
                    read_legacy_text_file(host, path, runtime.engine(), depth)?;
                if end > bytes.capacity() {
                    if let Some(reservation) = &mut reservation {
                        reservation
                            .grow(end - bytes.capacity())
                            .map_err(|_| text_stream_memory_error(host, runtime.engine(), depth))?;
                    }
                    bytes
                        .try_reserve_exact(end - bytes.len())
                        .map_err(|_| text_stream_memory_error(host, runtime.engine(), depth))?;
                    if let Some(reservation) = &mut reservation {
                        reservation
                            .grow(bytes.capacity() - end)
                            .map_err(|_| text_stream_memory_error(host, runtime.engine(), depth))?;
                    }
                }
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
            let (bytes, _input_reservation) =
                read_legacy_text_file(host, path, runtime.engine(), depth)?;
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
            let (value, _output_reservation) = if member == "skipline" {
                (Value::Undefined, None)
            } else {
                let (text, reservation) = emulator_core::memory::decode_utf8_lossy_reserved(
                    &bytes[start..end],
                    host.memory_budget(),
                )
                .map_err(|_| text_stream_memory_error(host, runtime.engine(), depth))?;
                (Value::String(text), reservation)
            };
            if let Some(ComObject::TextFile { position, .. }) = runtime.com_objects.get_mut(id) {
                *position = next;
            }
            Ok(value)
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
        let (mut bytes, _input_reservation) =
            read_reserved_text_chunk(host, handle, count.saturating_mul(4), engine, depth)?;
        let end = if member == "read" {
            utf8_prefix_bytes(&bytes, count)
        } else {
            bytes.len()
        };
        bytes.truncate(end);
        let (text, _output_reservation) = decode_text_chunk(bytes, host, engine, depth)?;
        return Ok((Value::String(text), start + end));
    }

    read_leased_text_line(handle, start, member, host, engine, depth)
}

fn text_stream_memory_error(
    host: &mut dyn Host,
    engine: emulator_core::Engine,
    depth: usize,
) -> emulator_core::HostError {
    host.record_resource_limit(engine, depth, "text stream memory limit reached");
    emulator_core::HostError::MemoryLimit
}

fn read_legacy_text_file(
    host: &mut dyn Host,
    path: &str,
    engine: emulator_core::Engine,
    depth: usize,
) -> Result<emulator_core::ReservedFileHandleRead, ScriptError> {
    Ok(read_file_reserved(host, path, engine, depth)?.unwrap_or_default())
}

pub(super) fn read_file_reserved(
    host: &mut dyn Host,
    path: &str,
    engine: emulator_core::Engine,
    depth: usize,
) -> Result<Option<emulator_core::ReservedFileHandleRead>, ScriptError> {
    match host.try_read_file_reserved(path, engine, depth) {
        Ok(result) => Ok(result),
        Err(emulator_core::HostError::UnsupportedOperation) => {
            let Some(bytes) = host.try_read_file(path, engine, depth)? else {
                return Ok(None);
            };
            let reservation = host
                .memory_budget()
                .map(|budget| budget.reserve(bytes.capacity()))
                .transpose()
                .map_err(|_| {
                    host.record_resource_limit(
                        engine,
                        depth,
                        "virtual file read memory limit reached",
                    );
                    emulator_core::HostError::MemoryLimit
                })?;
            Ok(Some((bytes, reservation)))
        }
        Err(error) => Err(error.into()),
    }
}

fn read_reserved_text_chunk(
    host: &mut dyn Host,
    handle: emulator_core::VirtualReadHandle,
    length: usize,
    engine: emulator_core::Engine,
    depth: usize,
) -> Result<emulator_core::ReservedFileHandleRead, ScriptError> {
    let invalid = || ScriptError::Runtime("text stream handle is invalid".into());
    match host.read_virtual_file_handle_reserved(handle, length) {
        Ok(result) => result.ok_or_else(invalid),
        Err(emulator_core::HostError::UnsupportedOperation) => {
            let bytes = host
                .read_virtual_file_handle(handle, length)?
                .ok_or_else(invalid)?;
            let reservation = host
                .memory_budget()
                .map(|budget| budget.reserve(bytes.capacity()))
                .transpose()
                .map_err(|_| text_stream_memory_error(host, engine, depth))?;
            Ok((bytes, reservation))
        }
        Err(error) => Err(error.into()),
    }
}

fn decode_text_chunk(
    bytes: Vec<u8>,
    host: &mut dyn Host,
    engine: emulator_core::Engine,
    depth: usize,
) -> Result<(String, Option<emulator_core::memory::MemoryReservation>), ScriptError> {
    match String::from_utf8(bytes) {
        Ok(text) => Ok((text, None)),
        Err(error) => {
            let bytes = error.into_bytes();
            let output =
                emulator_core::memory::decode_utf8_lossy_reserved(&bytes, host.memory_budget())
                    .map_err(|_| text_stream_memory_error(host, engine, depth))?;
            drop(bytes);
            Ok(output)
        }
    }
}

fn read_leased_text_line(
    handle: emulator_core::VirtualReadHandle,
    start: usize,
    member: &str,
    host: &mut dyn Host,
    engine: emulator_core::Engine,
    depth: usize,
) -> Result<(Value, usize), ScriptError> {
    let mut line = Vec::new();
    let mut line_reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(0))
        .transpose()
        .map_err(|_| text_stream_memory_error(host, engine, depth))?;
    let mut next = start;
    loop {
        let (bytes, _chunk_reservation) =
            read_reserved_text_chunk(host, handle, 4096, engine, depth)?;
        if bytes.is_empty() {
            break;
        }
        let end = bytes.iter().position(|byte| matches!(byte, b'\r' | b'\n'));
        let line_end = end.unwrap_or(bytes.len());
        if member != "skipline" {
            let capacity = line.capacity();
            let growth = line.len().saturating_add(line_end).saturating_sub(capacity);
            if let Some(reservation) = &mut line_reservation {
                reservation
                    .grow(growth)
                    .map_err(|_| text_stream_memory_error(host, engine, depth))?;
            }
            line.try_reserve_exact(line_end).map_err(|_| {
                emulator_core::HostError::ContentStorage(
                    emulator_core::content::ContentStoreError::Allocation,
                )
            })?;
            if let Some(reservation) = &mut line_reservation {
                reservation
                    .grow(line.capacity().saturating_sub(capacity + growth))
                    .map_err(|_| text_stream_memory_error(host, engine, depth))?;
            }
            line.extend_from_slice(&bytes[..line_end]);
        }
        next += line_end;
        if let Some(end) = end {
            next += 1;
            if bytes[end] == b'\r' {
                let following = if let Some(byte) = bytes.get(end + 1) {
                    Some(*byte)
                } else {
                    read_reserved_text_chunk(host, handle, 1, engine, depth)?
                        .0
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
        let (text, _reservation) = decode_text_chunk(line, host, engine, depth)?;
        Value::String(text)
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
