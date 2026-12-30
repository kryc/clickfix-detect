use super::{map_type, stream_data, Engine, Host, PowerShellEmulator, PowerShellError, Value};
use std::collections::BTreeMap;

fn stream_limit_error(host: &mut dyn Host, depth: usize, message: &str) -> PowerShellError {
    host.record_resource_limit(Engine::PowerShell, depth, message);
    PowerShellError::Evaluation(message.into())
}

fn reserve_stream_length(
    data: &mut Vec<u8>,
    length: usize,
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
    data.try_reserve(length.saturating_sub(data.len()))
        .map_err(|_| stream_limit_error(host, depth, "stream allocation failed"))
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

fn write_stream_data(
    values: &BTreeMap<String, Value>,
    method: &str,
    args: &[Value],
    host: &mut dyn Host,
    depth: usize,
) -> Result<(Vec<u8>, i64), PowerShellError> {
    let mut data = stream_data(values);
    let bytes = stream_write_bytes(method, args)?;
    let position = values
        .get("Position")
        .and_then(Value::as_i64)
        .and_then(|value| usize::try_from(value).ok())
        .unwrap_or_default();
    let end = position
        .checked_add(bytes.len())
        .ok_or_else(|| stream_limit_error(host, depth, "stream length limit reached"))?;
    if !bytes.is_empty() {
        let length = data.len().max(end);
        reserve_stream_length(&mut data, length, host, depth)?;
        data.resize(length, 0);
        data[position..end].copy_from_slice(&bytes);
    }
    persist_file_stream(values, &data, host, depth)?;
    Ok((data, i64::try_from(end).unwrap_or(i64::MAX)))
}

fn stream_seek_position(
    values: &BTreeMap<String, Value>,
    args: &[Value],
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
        Some(2) => i64::try_from(stream_data(values).len()).unwrap_or(i64::MAX),
        _ => return Err(PowerShellError::Evaluation("invalid seek origin".into())),
    };
    base.checked_add(offset)
        .filter(|position| *position >= 0)
        .ok_or_else(|| PowerShellError::Evaluation("invalid stream position".into()))
}

impl PowerShellEmulator {
    fn binary_reader_read(
        &mut self,
        receiver_expression: &str,
        values: &BTreeMap<String, Value>,
        count: usize,
    ) -> Value {
        let mut stream = values.get("Stream").cloned().unwrap_or(Value::Null);
        let position_value = match &stream {
            Value::Map(properties) => properties.get("Position"),
            Value::Stream(_) => None,
            _ => values.get("Position"),
        };
        let shared_position = match &stream {
            Value::Stream(stream) => stream.snapshot().get("Position").cloned(),
            _ => None,
        };
        let position = position_value
            .or(shared_position.as_ref())
            .and_then(Value::as_i64)
            .and_then(|value| usize::try_from(value).ok())
            .unwrap_or_default();
        let data = stream_data(values);
        let start = position.min(data.len());
        let end = start.saturating_add(count).min(data.len());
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
        Value::Bytes(data[start..end].to_vec())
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
        let snapshot = match receiver {
            Value::Stream(stream) => Some(Value::Map(stream.snapshot())),
            _ => None,
        };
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
                let nested = match values.get("Stream") {
                    Some(value @ Value::Stream(stream))
                        if map_type(values)
                            .is_some_and(|name| name.eq_ignore_ascii_case("BinaryWriter")) =>
                    {
                        Some((value, stream.snapshot()))
                    }
                    _ => None,
                };
                let values = nested.as_ref().map_or(values, |(_, snapshot)| snapshot);
                let (data, end) = write_stream_data(values, method, args, host, depth)?;
                self.update_stream_properties(
                    receiver_expression,
                    nested.as_ref().map_or(receiver, |(value, _)| value),
                    [
                        ("Data".into(), Value::Bytes(data)),
                        ("Position".into(), Value::Number(end)),
                    ],
                );
                Value::Null
            }
            (Value::Map(values), "readbytes")
                if map_type(values)
                    .is_some_and(|value| value.eq_ignore_ascii_case("BinaryReader")) =>
            {
                let count = args
                    .first()
                    .and_then(Value::as_i64)
                    .and_then(|value| usize::try_from(value).ok())
                    .ok_or_else(|| PowerShellError::Evaluation("invalid read count".into()))?;
                self.binary_reader_read(receiver_expression, values, count)
            }
            (Value::Map(values), "seek")
                if map_type(values).is_some_and(|value| {
                    matches!(
                        value.to_ascii_lowercase().as_str(),
                        "memorystream" | "filestream"
                    )
                }) =>
            {
                let position = stream_seek_position(values, args)?;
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
                let length = args
                    .first()
                    .and_then(Value::as_i64)
                    .and_then(|value| usize::try_from(value).ok())
                    .ok_or_else(|| PowerShellError::Evaluation("invalid stream length".into()))?;
                let mut data = stream_data(values);
                reserve_stream_length(&mut data, length, host, depth)?;
                data.resize(length, 0);
                persist_file_stream(values, &data, host, depth)?;
                let position = values
                    .get("Position")
                    .and_then(Value::as_i64)
                    .unwrap_or_default()
                    .min(i64::try_from(length).unwrap_or(i64::MAX));
                self.update_stream_properties(
                    receiver_expression,
                    receiver,
                    [
                        ("Data".into(), Value::Bytes(data)),
                        ("Position".into(), Value::Number(position)),
                    ],
                );
                Value::Null
            }
            (Value::Map(_), "close" | "dispose" | "flush") => Value::Null,
            _ => return Ok(None),
        };
        Ok(Some(value))
    }
}
