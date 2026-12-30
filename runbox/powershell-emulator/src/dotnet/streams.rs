use super::{map_type, stream_data, Engine, Host, PowerShellEmulator, PowerShellError, Value};
use emulator_core::memory::MemoryReservation;
use emulator_core::{HostError, VirtualWriteLease};
use std::collections::BTreeMap;

fn stream_limit_error(host: &mut dyn Host, depth: usize, message: &str) -> PowerShellError {
    host.record_resource_limit(Engine::PowerShell, depth, message);
    PowerShellError::Evaluation(message.into())
}

fn stream_memory_error(host: &mut dyn Host, depth: usize) -> PowerShellError {
    host.record_resource_limit(
        Engine::PowerShell,
        depth,
        "stream staging memory limit reached",
    );
    HostError::MemoryLimit.into()
}

fn accounted_stream_snapshot(
    stream: &crate::SharedStream,
    host: &mut dyn Host,
    depth: usize,
) -> Result<(BTreeMap<String, Value>, Option<MemoryReservation>), PowerShellError> {
    stream
        .snapshot_accounted(host.memory_budget())
        .map_err(|()| stream_memory_error(host, depth))
}

fn accounted_receiver_snapshot(
    receiver: &Value,
    host: &mut dyn Host,
    depth: usize,
) -> Result<(Option<Value>, Option<MemoryReservation>), PowerShellError> {
    match receiver {
        Value::Stream(stream) => {
            let (snapshot, reservation) = accounted_stream_snapshot(stream, host, depth)?;
            Ok((Some(Value::Map(snapshot)), reservation))
        }
        _ => Ok((None, None)),
    }
}

fn lossy_utf8_length(mut bytes: &[u8]) -> Option<usize> {
    let mut length: usize = 0;
    loop {
        match std::str::from_utf8(bytes) {
            Ok(valid) => return length.checked_add(valid.len()),
            Err(error) => {
                length = length.checked_add(error.valid_up_to())?.checked_add(3)?;
                let invalid = error
                    .error_len()
                    .unwrap_or(bytes.len() - error.valid_up_to());
                bytes = &bytes[error.valid_up_to() + invalid..];
            }
        }
    }
}

fn append_lossy_utf8(mut bytes: &[u8], output: &mut String) {
    loop {
        match std::str::from_utf8(bytes) {
            Ok(valid) => {
                output.push_str(valid);
                break;
            }
            Err(error) => {
                let valid = error.valid_up_to();
                output.push_str(std::str::from_utf8(&bytes[..valid]).expect("valid UTF-8 prefix"));
                output.push('\u{fffd}');
                let invalid = error.error_len().unwrap_or(bytes.len() - valid);
                bytes = &bytes[valid + invalid..];
            }
        }
    }
}

fn reserve_stream_length(
    data: &mut Vec<u8>,
    length: usize,
    reservation: &mut Option<MemoryReservation>,
    host: &mut dyn Host,
    depth: usize,
) -> Result<(), PowerShellError> {
    if length > data.len() && length > host.limits().max_artifact_bytes {
        return Err(stream_limit_error(
            host,
            depth,
            "stream length limit reached",
        ));
    }
    let capacity = data.capacity();
    let growth = length.saturating_sub(capacity);
    if let Some(reservation) = reservation {
        reservation
            .grow(growth)
            .map_err(|_| stream_memory_error(host, depth))?;
        data.try_reserve_exact(length.saturating_sub(data.len()))
            .map_err(|_| stream_limit_error(host, depth, "stream allocation failed"))?;
        reservation
            .grow(data.capacity().saturating_sub(capacity + growth))
            .map_err(|_| stream_memory_error(host, depth))
    } else {
        data.try_reserve(length.saturating_sub(data.len()))
            .map_err(|_| stream_limit_error(host, depth, "stream allocation failed"))
    }
}

fn persist_file_stream(
    values: &BTreeMap<String, Value>,
    data: &[u8],
    host: &mut dyn Host,
    depth: usize,
) -> Result<(), PowerShellError> {
    if map_type(values).is_some_and(|value| value.eq_ignore_ascii_case("FileStream")) {
        let path = values
            .get("Path")
            .map_or_else(String::new, Value::as_string);
        host.write_file(&path, data, false, Engine::PowerShell, depth)?;
    }
    Ok(())
}

fn stream_write_bytes(method: &str, args: &[Value]) -> Result<Vec<u8>, PowerShellError> {
    let invalid = || PowerShellError::Evaluation("invalid stream write arguments".into());
    if method == "writebyte" {
        return args
            .first()
            .and_then(Value::as_i64)
            .and_then(|value| u8::try_from(value).ok())
            .map(|value| vec![value])
            .ok_or_else(invalid);
    }
    let bytes = args.first().map_or_else(Vec::new, Value::as_bytes);
    let parse_index = |value: &Value| {
        value
            .as_i64()
            .and_then(|value| usize::try_from(value).ok())
            .ok_or_else(invalid)
    };
    let offset = args.get(1).map_or(Ok(0), parse_index)?;
    let remaining = bytes.len().checked_sub(offset).ok_or_else(invalid)?;
    let count = args.get(2).map_or(Ok(remaining), parse_index)?;
    if count > remaining {
        return Err(invalid());
    }
    Ok(bytes[offset..offset + count].to_vec())
}

fn stream_read_count(args: &[Value]) -> Result<usize, PowerShellError> {
    args.first()
        .and_then(Value::as_i64)
        .and_then(|value| usize::try_from(value).ok())
        .ok_or_else(|| PowerShellError::Evaluation("invalid read count".into()))
}

fn read_handle_data(
    host: &mut dyn Host,
    lease: &VirtualWriteLease,
    depth: usize,
) -> Result<emulator_core::ReservedFileHandleRead, PowerShellError> {
    let handle = lease.handle();
    let invalid = || PowerShellError::Evaluation("invalid file stream handle".into());
    let length = host.virtual_write_handle_size(handle).ok_or_else(invalid)?;
    if !host.seek_virtual_file_write_handle(handle, 0) {
        return Err(invalid());
    }
    match host.read_virtual_file_write_handle_reserved(handle, length) {
        Ok(result) => result.ok_or_else(invalid),
        Err(HostError::UnsupportedOperation) => {
            let bytes = host
                .read_virtual_file_write_handle(handle, length)?
                .ok_or_else(invalid)?;
            let reservation = host
                .memory_budget()
                .map(|budget| budget.reserve(bytes.capacity()))
                .transpose()
                .map_err(|_| stream_memory_error(host, depth))?;
            Ok((bytes, reservation))
        }
        Err(error) => Err(error.into()),
    }
}

fn read_reserved_file_stream(
    stream: &crate::SharedStream,
    position: usize,
    count: usize,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Option<emulator_core::ReservedFileHandleRead>, PowerShellError> {
    enum Handle {
        Read(emulator_core::VirtualReadHandle),
        ReadWrite(emulator_core::VirtualWriteHandle),
    }
    let handle = if let Some(lease) = stream.read_lease() {
        Handle::Read(lease.handle())
    } else if let Some(lease) = stream.file_lease() {
        Handle::ReadWrite(lease.handle())
    } else {
        return Ok(None);
    };
    let seek = |host: &mut dyn Host| match handle {
        Handle::Read(handle) => host.seek_virtual_file_handle(handle, position),
        Handle::ReadWrite(handle) => host.seek_virtual_file_write_handle(handle, position),
    };
    let invalid = || PowerShellError::Evaluation("invalid file stream handle".into());
    if !seek(host) {
        return Err(invalid());
    }
    let reserved = match handle {
        Handle::Read(handle) => host.read_virtual_file_handle_reserved(handle, count),
        Handle::ReadWrite(handle) => host.read_virtual_file_write_handle_reserved(handle, count),
    };
    let (bytes, reservation) = match reserved {
        Ok(result) => result.ok_or_else(invalid)?,
        Err(HostError::UnsupportedOperation) => {
            let bytes = match handle {
                Handle::Read(handle) => host.read_virtual_file_handle(handle, count),
                Handle::ReadWrite(handle) => host.read_virtual_file_write_handle(handle, count),
            }?
            .ok_or_else(invalid)?;
            let reservation = host
                .memory_budget()
                .map(|budget| budget.reserve(bytes.capacity()))
                .transpose();
            let Ok(reservation) = reservation else {
                seek(host);
                return Err(stream_memory_error(host, depth));
            };
            (bytes, reservation)
        }
        Err(error) => return Err(error.into()),
    };
    stream.update([(
        "Position".into(),
        Value::Number(i64::try_from(position.saturating_add(bytes.len())).unwrap_or(i64::MAX)),
    )]);
    Ok(Some((bytes, reservation)))
}

fn stage_stream_data(
    values: &BTreeMap<String, Value>,
    lease: Option<&VirtualWriteLease>,
    write_only: bool,
    host: &mut dyn Host,
    depth: usize,
) -> Result<(Option<Vec<u8>>, Option<MemoryReservation>), PowerShellError> {
    if write_only && matches!(values.get("Data"), Some(Value::Null)) {
        return Ok((None, None));
    }
    if write_only {
        return Ok((Some(stream_data(values)), None));
    }
    match lease {
        Some(lease) => {
            let (bytes, reservation) = read_handle_data(host, lease, depth)?;
            Ok((Some(bytes), reservation))
        }
        None => Ok((Some(stream_data(values)), None)),
    }
}

fn write_stream_data(
    values: &BTreeMap<String, Value>,
    method: &str,
    args: &[Value],
    lease: Option<&VirtualWriteLease>,
    write_only: bool,
    host: &mut dyn Host,
    depth: usize,
) -> Result<(Value, i64, Option<MemoryReservation>), PowerShellError> {
    let bytes = stream_write_bytes(method, args)?;
    let (mut data, mut reservation) = stage_stream_data(values, lease, write_only, host, depth)?;
    let position = values
        .get("Position")
        .and_then(Value::as_i64)
        .and_then(|value| usize::try_from(value).ok())
        .unwrap_or_default();
    let end = position
        .checked_add(bytes.len())
        .ok_or_else(|| stream_limit_error(host, depth, "stream length limit reached"))?;
    if let Some(data) = data.as_mut().filter(|_| !bytes.is_empty()) {
        let length = data.len().max(end);
        reserve_stream_length(data, length, &mut reservation, host, depth)?;
        data.resize(length, 0);
        data[position..end].copy_from_slice(&bytes);
    }
    if let Some(lease) = lease {
        let handle = lease.handle();
        if !host.seek_virtual_file_write_handle(handle, position)
            || !host.write_virtual_file_handle(handle, &bytes, Engine::PowerShell, depth)?
        {
            return Err(PowerShellError::Evaluation(
                "invalid file stream handle".into(),
            ));
        }
    } else {
        let data = data.as_deref().ok_or_else(|| {
            PowerShellError::Evaluation("file stream contents unavailable".into())
        })?;
        persist_file_stream(values, data, host, depth)?;
    }
    Ok((
        data.map_or(Value::Null, Value::Bytes),
        i64::try_from(end).unwrap_or(i64::MAX),
        reservation,
    ))
}

fn resize_stream_data(
    values: &BTreeMap<String, Value>,
    lease: Option<&VirtualWriteLease>,
    write_only: bool,
    args: &[Value],
    host: &mut dyn Host,
    depth: usize,
) -> Result<(Value, i64, Option<MemoryReservation>), PowerShellError> {
    let length = args
        .first()
        .and_then(Value::as_i64)
        .and_then(|value| usize::try_from(value).ok())
        .ok_or_else(|| PowerShellError::Evaluation("invalid stream length".into()))?;
    let (mut data, mut reservation) = stage_stream_data(values, lease, write_only, host, depth)?;
    if let Some(data) = &mut data {
        reserve_stream_length(data, length, &mut reservation, host, depth)?;
        data.resize(length, 0);
    }
    if let Some(lease) = lease {
        if !host.set_virtual_file_write_handle_len(
            lease.handle(),
            length,
            Engine::PowerShell,
            depth,
        )? {
            return Err(PowerShellError::Evaluation(
                "invalid file stream handle".into(),
            ));
        }
    } else {
        let data = data.as_deref().ok_or_else(|| {
            PowerShellError::Evaluation("file stream contents unavailable".into())
        })?;
        persist_file_stream(values, data, host, depth)?;
    }
    let position = values
        .get("Position")
        .and_then(Value::as_i64)
        .unwrap_or_default()
        .min(i64::try_from(length).unwrap_or(i64::MAX));
    Ok((
        data.map_or(Value::Null, Value::Bytes),
        position,
        reservation,
    ))
}

fn file_lease(value: &Value) -> Option<VirtualWriteLease> {
    match value {
        Value::Stream(stream) => stream.file_lease(),
        _ => None,
    }
}

fn is_write_only_stream(value: &Value) -> bool {
    matches!(value, Value::Stream(stream) if !stream.access().0)
}

fn check_stream_open(value: &Value) -> Result<(), PowerShellError> {
    if matches!(value, Value::Stream(stream) if stream.file_is_closed()) {
        return Err(PowerShellError::Evaluation("file stream is closed".into()));
    }
    Ok(())
}

fn check_stream_writable(value: &Value) -> Result<(), PowerShellError> {
    if matches!(value, Value::Stream(stream) if !stream.access().1) {
        return Err(PowerShellError::Evaluation(
            "file stream is not writable".into(),
        ));
    }
    Ok(())
}

fn check_append_position(value: &Value, position: i64) -> Result<(), PowerShellError> {
    if let Value::Stream(stream) = value {
        if let Some(start) = stream.append_start() {
            if usize::try_from(position).map_or(true, |position| position < start) {
                return Err(PowerShellError::Evaluation(
                    "cannot seek before append origin".into(),
                ));
            }
        }
    }
    Ok(())
}

fn write_instance_stream<'a>(
    receiver: &'a Value,
    values: &'a BTreeMap<String, Value>,
    method: &str,
    args: &[Value],
    host: &mut dyn Host,
    depth: usize,
) -> Result<(&'a Value, Value, i64, Option<MemoryReservation>), PowerShellError> {
    let (target, snapshot, _reservation) = match values.get("Stream") {
        Some(value @ Value::Stream(stream))
            if map_type(values).is_some_and(|name| name.eq_ignore_ascii_case("BinaryWriter")) =>
        {
            let (snapshot, reservation) = accounted_stream_snapshot(stream, host, depth)?;
            (value, Some(snapshot), reservation)
        }
        _ => (receiver, None, None),
    };
    let values = snapshot.as_ref().unwrap_or(values);
    check_stream_open(target)?;
    check_stream_writable(target)?;
    let lease = file_lease(target);
    let (data, end, reservation) = write_stream_data(
        values,
        method,
        args,
        lease.as_ref(),
        is_write_only_stream(target),
        host,
        depth,
    )?;
    Ok((target, data, end, reservation))
}

fn file_length(receiver: &Value, host: &dyn Host) -> Result<Option<usize>, PowerShellError> {
    if let Value::Stream(stream) = receiver {
        if let Some(lease) = stream.read_lease() {
            return host
                .virtual_read_handle_size(lease.handle())
                .map(Some)
                .ok_or_else(|| PowerShellError::Evaluation("invalid file stream handle".into()));
        }
    }
    file_lease(receiver)
        .map(|lease| {
            host.virtual_write_handle_size(lease.handle())
                .ok_or_else(|| PowerShellError::Evaluation("invalid file stream handle".into()))
        })
        .transpose()
}

fn close_file_stream(receiver: &Value, host: &mut dyn Host) -> Result<(), PowerShellError> {
    if let Value::Stream(stream) = receiver {
        file_length(receiver, host)?;
        let (write_lease, read_lease) = stream.close_file();
        if let Some(lease) = write_lease {
            host.close_virtual_file_write_handle(lease.handle());
        }
        if let Some(lease) = read_lease {
            host.close_virtual_file_handle(lease.handle());
        }
    }
    Ok(())
}

fn stream_seek_position(
    values: &BTreeMap<String, Value>,
    args: &[Value],
    file_length: Option<usize>,
) -> Result<i64, PowerShellError> {
    let offset = args.first().and_then(Value::as_i64).unwrap_or_default();
    let origin = args.get(1).map_or(Some(0), |value| {
        value
            .as_i64()
            .or_else(|| match value.as_string().to_ascii_lowercase().as_str() {
                "begin" => Some(0),
                "current" => Some(1),
                "end" => Some(2),
                _ => None,
            })
    });
    let base = match origin {
        Some(0) => 0,
        Some(1) => values
            .get("Position")
            .and_then(Value::as_i64)
            .unwrap_or_default(),
        Some(2) => i64::try_from(file_length.unwrap_or_else(|| stream_data(values).len()))
            .unwrap_or(i64::MAX),
        _ => return Err(PowerShellError::Evaluation("invalid seek origin".into())),
    };
    base.checked_add(offset)
        .filter(|position| *position >= 0)
        .ok_or_else(|| PowerShellError::Evaluation("invalid stream position".into()))
}

impl PowerShellEmulator {
    fn read_special_stream(
        &mut self,
        receiver_expression: &str,
        receiver: &Value,
        method: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        if let Some(value) =
            self.read_stream_byte(receiver_expression, receiver, method, host, depth)?
        {
            return Ok(Some(value));
        }
        self.read_stream_to_end(receiver_expression, receiver, method, host, depth)
    }

    fn read_stream_to_end(
        &mut self,
        receiver_expression: &str,
        receiver: &Value,
        method: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        let Value::Map(values) = receiver else {
            return Ok(None);
        };
        if method != "readtoend"
            || !map_type(values).is_some_and(|name| name.eq_ignore_ascii_case("StreamReader"))
        {
            return Ok(None);
        }
        let Some(stream @ Value::Stream(shared)) = super::map_property(values, "Data") else {
            return Ok(None);
        };
        let position = shared
            .property("Position")
            .as_ref()
            .and_then(Value::as_i64)
            .and_then(|value| usize::try_from(value).ok())
            .unwrap_or_default();
        let length = file_length(stream, host)?.unwrap_or_else(|| {
            shared
                .byte_data_len()
                .unwrap_or_else(|| stream_data(&shared.snapshot()).len())
        });
        check_stream_open(stream)?;
        if !shared.access().0 {
            return Err(PowerShellError::Evaluation(
                "file stream is not readable".into(),
            ));
        }
        let count = length.saturating_sub(position);
        let file_read = read_reserved_file_stream(shared, position, count, host, depth)?;
        let (bytes, _reservation) = if let Some(read) = file_read {
            read
        } else {
            let reservation = host
                .memory_budget()
                .map(|budget| budget.reserve(count))
                .transpose();
            let Ok(reservation) = reservation else {
                return Err(stream_memory_error(host, depth));
            };
            let wrapper = [("Stream".into(), stream.clone())].into_iter().collect();
            let value =
                self.binary_reader_read(receiver_expression, &wrapper, count, host, depth, true)?;
            let Value::Bytes(bytes) = value else {
                return Ok(None);
            };
            (bytes, reservation)
        };
        let text = (|| {
            Ok(match String::from_utf8(bytes) {
                Ok(text) => text,
                Err(error) => {
                    let bytes = error.into_bytes();
                    let length = lossy_utf8_length(&bytes)
                        .ok_or_else(|| stream_memory_error(host, depth))?;
                    let reservation = host
                        .memory_budget()
                        .map(|budget| budget.reserve(length))
                        .transpose();
                    let Ok(_reservation) = reservation else {
                        return Err(stream_memory_error(host, depth));
                    };
                    let mut text = String::new();
                    text.try_reserve_exact(length)
                        .map_err(|_| stream_memory_error(host, depth))?;
                    append_lossy_utf8(&bytes, &mut text);
                    text
                }
            })
        })();
        if text.is_err() {
            shared.update([(
                "Position".into(),
                Value::Number(i64::try_from(position).unwrap_or(i64::MAX)),
            )]);
            if let Some(lease) = shared.read_lease() {
                host.seek_virtual_file_handle(lease.handle(), position);
            } else if let Some(lease) = shared.file_lease() {
                host.seek_virtual_file_write_handle(lease.handle(), position);
            }
        }
        text.map(|text| Some(Value::String(text)))
    }

    fn read_stream_byte(
        &mut self,
        receiver_expression: &str,
        receiver: &Value,
        method: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        let Value::Stream(stream) = receiver else {
            return Ok(None);
        };
        if method != "readbyte"
            || !matches!(stream.property("__type"), Some(Value::String(value)) if {
                matches!(
                    value.to_ascii_lowercase().as_str(),
                    "memorystream" | "filestream"
                )
            })
        {
            return Ok(None);
        }
        let wrapper = [("Stream".into(), receiver.clone())].into_iter().collect();
        let bytes =
            self.binary_reader_read(receiver_expression, &wrapper, 1, host, depth, false)?;
        Ok(Some(match bytes {
            Value::Bytes(bytes) => Value::Number(bytes.first().map_or(-1, |byte| i64::from(*byte))),
            _ => Value::Number(-1),
        }))
    }

    fn binary_reader_read(
        &mut self,
        receiver_expression: &str,
        values: &BTreeMap<String, Value>,
        count: usize,
        host: &mut dyn Host,
        depth: usize,
        output_is_accounted: bool,
    ) -> Result<Value, PowerShellError> {
        let mut stream = values.get("Stream").cloned().unwrap_or(Value::Null);
        let position_value = match &stream {
            Value::Map(properties) => properties.get("Position"),
            Value::Stream(_) => None,
            _ => values.get("Position"),
        };
        let shared_position = match &stream {
            Value::Stream(stream) => stream.property("Position"),
            _ => None,
        };
        let position = position_value
            .or(shared_position.as_ref())
            .and_then(Value::as_i64)
            .and_then(|value| usize::try_from(value).ok())
            .unwrap_or_default();
        if let Value::Stream(shared) = &stream {
            if shared.file_is_closed() {
                return Err(PowerShellError::Evaluation("file stream is closed".into()));
            }
            if !shared.access().0 {
                return Err(PowerShellError::Evaluation(
                    "file stream is not readable".into(),
                ));
            }
            if let Some(lease) = shared.read_lease() {
                let handle = lease.handle();
                if !host.seek_virtual_file_handle(handle, position) {
                    return Err(PowerShellError::Evaluation(
                        "invalid file stream handle".into(),
                    ));
                }
                let bytes = host
                    .read_virtual_file_handle(handle, count)?
                    .ok_or_else(|| {
                        PowerShellError::Evaluation("invalid file stream handle".into())
                    })?;
                let next = position.saturating_add(bytes.len());
                shared.update([(
                    "Position".into(),
                    Value::Number(i64::try_from(next).unwrap_or(i64::MAX)),
                )]);
                return Ok(Value::Bytes(bytes));
            }
            if let Some(lease) = shared.file_lease() {
                let handle = lease.handle();
                if !host.seek_virtual_file_write_handle(handle, position) {
                    return Err(PowerShellError::Evaluation(
                        "invalid file stream handle".into(),
                    ));
                }
                let bytes = host
                    .read_virtual_file_write_handle(handle, count)?
                    .ok_or_else(|| {
                        PowerShellError::Evaluation("invalid file stream handle".into())
                    })?;
                let next = position.saturating_add(bytes.len());
                shared.update([(
                    "Position".into(),
                    Value::Number(i64::try_from(next).unwrap_or(i64::MAX)),
                )]);
                return Ok(Value::Bytes(bytes));
            }
            let budget = if output_is_accounted {
                None
            } else {
                host.memory_budget()
            };
            if let Some(bytes) = shared.read_byte_data(position, count, budget) {
                let (bytes, _reservation) = bytes.map_err(|()| stream_memory_error(host, depth))?;
                let next = position.saturating_add(bytes.len());
                shared.update([(
                    "Position".into(),
                    Value::Number(i64::try_from(next).unwrap_or(i64::MAX)),
                )]);
                return Ok(Value::Bytes(bytes));
            }
        }
        let data = stream_data(values);
        let start = position.min(data.len());
        let end = start.saturating_add(count).min(data.len());
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(end - start)
            .map_err(|_| stream_memory_error(host, depth))?;
        bytes.extend_from_slice(&data[start..end]);
        let next = position.saturating_add(end - start);
        let next = Value::Number(i64::try_from(next).unwrap_or(i64::MAX));
        match &mut stream {
            Value::Stream(stream) => stream.update([("Position".into(), next)]),
            Value::Map(properties) => {
                properties.insert("Position".into(), next);
                self.update_dotnet_properties(receiver_expression, [("Stream".into(), stream)]);
            }
            _ => self.update_dotnet_properties(receiver_expression, [("Position".into(), next)]),
        }
        Ok(Value::Bytes(bytes))
    }

    fn update_stream_properties(
        &mut self,
        expression: &str,
        receiver: &Value,
        updates: impl IntoIterator<Item = (String, Value)>,
    ) {
        if let Value::Stream(stream) = receiver {
            stream.update(updates);
        } else {
            self.update_dotnet_properties(expression, updates);
        }
    }

    pub(super) fn eval_instance_stream_call(
        &mut self,
        receiver_expression: &str,
        receiver: &Value,
        method: &str,
        args: &[Value],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        if !matches!(method, "close" | "dispose") {
            check_stream_open(receiver)?;
        }
        if let Some(value) =
            self.read_special_stream(receiver_expression, receiver, method, host, depth)?
        {
            return Ok(Some(value));
        }
        let (snapshot, _reservation) = accounted_receiver_snapshot(receiver, host, depth)?;
        let effective = snapshot.as_ref().unwrap_or(receiver);
        let value = match (effective, method) {
            (Value::Map(values), "write" | "writebyte")
                if map_type(values).is_some_and(|value| {
                    matches!(
                        value.to_ascii_lowercase().as_str(),
                        "memorystream" | "filestream" | "binarywriter"
                    )
                }) =>
            {
                let (target, data, end, _data_reservation) =
                    write_instance_stream(receiver, values, method, args, host, depth)?;
                self.update_stream_properties(
                    receiver_expression,
                    target,
                    [
                        ("Data".into(), data),
                        ("Position".into(), Value::Number(end)),
                    ],
                );
                Value::Null
            }
            (Value::Map(values), "readbytes")
                if map_type(values)
                    .is_some_and(|value| value.eq_ignore_ascii_case("BinaryReader")) =>
            {
                let count = stream_read_count(args)?;
                self.binary_reader_read(receiver_expression, values, count, host, depth, false)?
            }
            (Value::Map(values), "seek")
                if map_type(values).is_some_and(|value| {
                    matches!(
                        value.to_ascii_lowercase().as_str(),
                        "memorystream" | "filestream"
                    )
                }) =>
            {
                let file_length = file_length(receiver, host)?;
                let position = stream_seek_position(values, args, file_length)?;
                check_append_position(receiver, position)?;
                self.update_stream_properties(
                    receiver_expression,
                    receiver,
                    [("Position".into(), Value::Number(position))],
                );
                Value::Number(position)
            }
            (Value::Map(values), "setlength")
                if map_type(values).is_some_and(|value| {
                    matches!(
                        value.to_ascii_lowercase().as_str(),
                        "memorystream" | "filestream"
                    )
                }) =>
            {
                check_stream_writable(receiver)?;
                if let Some(length) = args.first().and_then(Value::as_i64) {
                    check_append_position(receiver, length)?;
                }
                let lease = file_lease(receiver);
                let (data, position, _data_reservation) = resize_stream_data(
                    values,
                    lease.as_ref(),
                    is_write_only_stream(receiver),
                    args,
                    host,
                    depth,
                )?;
                self.update_stream_properties(
                    receiver_expression,
                    receiver,
                    [
                        ("Data".into(), data),
                        ("Position".into(), Value::Number(position)),
                    ],
                );
                Value::Null
            }
            (Value::Map(values), "close" | "dispose") => {
                if map_type(values).is_some_and(|name| name.eq_ignore_ascii_case("FileStream")) {
                    close_file_stream(receiver, host)?;
                }
                Value::Null
            }
            (Value::Map(_), "flush") => Value::Null,
            _ => return Ok(None),
        };
        Ok(Some(value))
    }
}
