use super::{Engine, EventKind, Host, HostError, PowerShellError, TraceEvent, Value};

fn repeated_element_bytes(value: &Value) -> Option<usize> {
    match value {
        Value::String(value) | Value::Object(value) => Some(value.len()),
        Value::Utf16String(value) => value.len().checked_mul(std::mem::size_of::<u16>()),
        Value::Bytes(value) => Some(value.len()),
        Value::Array(values) => repeated_array_bytes(values),
        Value::TypedArray { type_name, values } => {
            repeated_array_bytes(values)?.checked_add(type_name.len())
        }
        Value::Map(values) => {
            let entries = values
                .len()
                .checked_mul(std::mem::size_of::<(String, Value)>())?;
            values.iter().try_fold(entries, |total, (key, value)| {
                total
                    .checked_add(key.len())?
                    .checked_add(repeated_element_bytes(value)?)
            })
        }
        _ => Some(0),
    }
}

fn repeated_array_bytes(values: &[Value]) -> Option<usize> {
    let bytes = values.len().checked_mul(std::mem::size_of::<Value>())?;
    values.iter().try_fold(bytes, |total, value| {
        total.checked_add(repeated_element_bytes(value)?)
    })
}

fn clone_repeated_array(values: &[Value]) -> Result<Vec<Value>, std::collections::TryReserveError> {
    let mut output = Vec::new();
    output.try_reserve_exact(values.len())?;
    for value in values {
        output.push(clone_repeated_element(value)?);
    }
    Ok(output)
}

fn clone_repeated_element(value: &Value) -> Result<Value, std::collections::TryReserveError> {
    match value {
        Value::String(text) | Value::Object(text) => {
            let mut output = String::new();
            output.try_reserve_exact(text.len())?;
            output.push_str(text);
            Ok(if matches!(value, Value::String(_)) {
                Value::String(output)
            } else {
                Value::Object(output)
            })
        }
        Value::Bytes(bytes) => {
            let mut output = Vec::new();
            output.try_reserve_exact(bytes.len())?;
            output.extend_from_slice(bytes);
            Ok(Value::Bytes(output))
        }
        Value::Utf16String(units) => {
            let mut output = Vec::new();
            output.try_reserve_exact(units.len())?;
            output.extend_from_slice(units);
            Ok(Value::Utf16String(output))
        }
        Value::Array(values) => Ok(Value::Array(clone_repeated_array(values)?)),
        Value::TypedArray { type_name, values } => {
            let mut cloned_name = String::new();
            cloned_name.try_reserve_exact(type_name.len())?;
            cloned_name.push_str(type_name);
            Ok(Value::TypedArray {
                type_name: cloned_name,
                values: clone_repeated_array(values)?,
            })
        }
        Value::Map(values) => {
            let mut output = std::collections::BTreeMap::new();
            for (key, value) in values {
                let mut cloned_key = String::new();
                cloned_key.try_reserve_exact(key.len())?;
                cloned_key.push_str(key);
                output.insert(cloned_key, clone_repeated_element(value)?);
            }
            Ok(Value::Map(output))
        }
        _ => Ok(value.clone()),
    }
}

pub(super) fn reserve_array_concatenation(
    values: &mut Vec<Value>,
    additional: usize,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Option<emulator_core::memory::MemoryReservation>, HostError> {
    let bytes = values
        .len()
        .checked_add(additional)
        .and_then(|count| count.checked_mul(std::mem::size_of::<Value>()));
    let Some(bytes) = bytes else {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "array concatenation exceeds the accounted memory limit",
        );
        return Err(HostError::MemoryLimit);
    };
    let reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(bytes))
        .transpose();
    let Ok(reservation) = reservation else {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "array concatenation exceeds the accounted memory limit",
        );
        return Err(HostError::MemoryLimit);
    };
    if values.try_reserve_exact(additional).is_err() {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "array concatenation could not allocate its result",
        );
        return Err(HostError::MemoryLimit);
    }
    Ok(reservation)
}

pub(super) fn repeat_string(
    value: &str,
    count: i64,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, HostError> {
    let requested = usize::try_from(count).unwrap_or(usize::MAX);
    let by_bytes = if value.is_empty() {
        host.limits().max_loop_iterations
    } else {
        host.limits().max_artifact_bytes / value.len()
    };
    let accepted = requested
        .min(host.limits().max_loop_iterations)
        .min(by_bytes);
    if accepted < requested {
        host.emit(TraceEvent::new(
            depth,
            Engine::PowerShell,
            EventKind::LimitReached,
            "string repetition was truncated",
        ));
    }
    let size = value.len().saturating_mul(accepted);
    let reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(size))
        .transpose();
    let Ok(_reservation) = reservation else {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "string repetition exceeds the accounted memory limit",
        );
        return Err(HostError::MemoryLimit);
    };
    let mut output = String::new();
    if output.try_reserve_exact(size).is_err() {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "string repetition could not allocate its result",
        );
        return Err(HostError::MemoryLimit);
    }
    for _ in 0..accepted {
        output.push_str(value);
    }
    Ok(Value::String(output))
}

pub(super) fn repeat_utf16_string(
    units: &[u16],
    count: i64,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let requested = usize::try_from(count).unwrap_or(usize::MAX);
    let text_bytes = std::char::decode_utf16(units.iter().copied())
        .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER).len_utf8())
        .sum::<usize>();
    let by_bytes = if text_bytes == 0 {
        host.limits().max_loop_iterations
    } else {
        host.limits().max_artifact_bytes / text_bytes
    };
    let accepted = requested
        .min(host.limits().max_loop_iterations)
        .min(by_bytes);
    if accepted < requested {
        host.emit(TraceEvent::new(
            depth,
            Engine::PowerShell,
            EventKind::LimitReached,
            "string repetition was truncated",
        ));
    }
    crate::dotnet::string_from_utf16_units(
        units.iter().copied().cycle().take(units.len() * accepted),
        host,
        depth,
    )
}

pub(super) fn repeat_array(
    values: &[Value],
    count: i64,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, HostError> {
    let requested = usize::try_from(count).unwrap_or(usize::MAX);
    let by_items = if values.is_empty() {
        host.limits().max_loop_iterations
    } else {
        host.limits().max_loop_iterations / values.len()
    };
    let accepted = requested.min(by_items);
    if accepted < requested {
        host.emit(TraceEvent::new(
            depth,
            Engine::PowerShell,
            EventKind::LimitReached,
            "array repetition was truncated",
        ));
    }
    let size = values.len().checked_mul(accepted).and_then(|count| {
        let element_bytes = count.checked_mul(std::mem::size_of::<Value>())?;
        let nested_bytes = if accepted == 0 {
            0
        } else {
            values.iter().try_fold(0_usize, |total, value| {
                total.checked_add(repeated_element_bytes(value)?)
            })?
        };
        let bytes = nested_bytes
            .checked_mul(accepted)?
            .checked_add(element_bytes)?;
        Some((count, bytes))
    });
    let Some((count, bytes)) = size else {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "array repetition exceeds the accounted memory limit",
        );
        return Err(HostError::MemoryLimit);
    };
    let reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(bytes))
        .transpose();
    let Ok(_reservation) = reservation else {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "array repetition exceeds the accounted memory limit",
        );
        return Err(HostError::MemoryLimit);
    };
    let mut output = Vec::new();
    if output.try_reserve_exact(count).is_err() {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "array repetition could not allocate its result",
        );
        return Err(HostError::MemoryLimit);
    }
    for _ in 0..accepted {
        for value in values {
            if let Ok(value) = clone_repeated_element(value) {
                output.push(value);
            } else {
                host.record_resource_limit(
                    Engine::PowerShell,
                    depth,
                    "array repetition could not clone its elements",
                );
                return Err(HostError::MemoryLimit);
            }
        }
    }
    Ok(Value::Array(output))
}
