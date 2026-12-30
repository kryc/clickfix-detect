use super::{string_from_utf16_units, Cow, Engine, Host, HostError, PowerShellError, Value};

pub(crate) fn join_text_values(
    values: &[Value],
    separator: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    join_text_values_parts(values, separator, None, host, depth)
}

pub(crate) fn join_text_values_with_separator(
    values: &[Value],
    separator: &Value,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    match separator {
        Value::Utf16String(units) => join_text_values_parts(values, "", Some(units), host, depth),
        Value::Char(unit) => {
            join_text_values_parts(values, "", Some(std::slice::from_ref(unit)), host, depth)
        }
        Value::String(separator) => join_text_values(values, separator, host, depth),
        separator => join_text_values(values, &separator.as_string(), host, depth),
    }
}

fn join_text_values_parts(
    values: &[Value],
    separator: &str,
    separator_units: Option<&[u16]>,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let needs_utf16 = separator_units.is_some()
        || values
            .iter()
            .any(|value| matches!(value, Value::Char(_) | Value::Utf16String(_)));
    if needs_utf16
        && values.iter().all(|value| {
            matches!(
                value,
                Value::Char(_) | Value::String(_) | Value::Utf16String(_)
            )
        })
    {
        join_utf16_text_values(values, separator, separator_units, host, depth)
    } else if needs_utf16 {
        join_mixed_utf16_text_values(values, separator, separator_units, host, depth)
    } else {
        join_utf8_text_values(values, separator, host, depth)
    }
}

fn join_mixed_utf16_text_values(
    values: &[Value],
    separator: &str,
    separator_units: Option<&[u16]>,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let size = values
        .len()
        .checked_mul(std::mem::size_of::<(Option<u16>, Cow<'_, str>, &[u16])>())
        .ok_or_else(|| {
            host.record_resource_limit(
                Engine::PowerShell,
                depth,
                "character join staging memory limit reached",
            );
            PowerShellError::Host(HostError::MemoryLimit)
        })?;
    let mut reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(size))
        .transpose()
        .map_err(|_| {
            host.record_resource_limit(
                Engine::PowerShell,
                depth,
                "character join staging memory limit reached",
            );
            PowerShellError::Host(HostError::MemoryLimit)
        })?;
    let mut parts = Vec::new();
    parts.try_reserve_exact(values.len()).map_err(|_| {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "character join allocation failed",
        );
        PowerShellError::Host(HostError::MemoryLimit)
    })?;
    if let Some(reservation) = &mut reservation {
        let extra = (parts.capacity() - values.len())
            .checked_mul(std::mem::size_of::<(Option<u16>, Cow<'_, str>, &[u16])>())
            .ok_or_else(|| {
                host.record_resource_limit(
                    Engine::PowerShell,
                    depth,
                    "character join staging memory limit reached",
                );
                PowerShellError::Host(HostError::MemoryLimit)
            })?;
        reservation.grow(extra).map_err(|_| {
            host.record_resource_limit(
                Engine::PowerShell,
                depth,
                "character join staging memory limit reached",
            );
            PowerShellError::Host(HostError::MemoryLimit)
        })?;
    }
    for value in values {
        match value {
            Value::Char(unit) => parts.push((Some(*unit), Cow::Borrowed(""), &[][..])),
            Value::String(text) => parts.push((None, Cow::Borrowed(text.as_str()), &[][..])),
            Value::Utf16String(units) => {
                parts.push((None, Cow::Borrowed(""), units.as_slice()));
            }
            other => {
                let text = other.as_string();
                if let Some(reservation) = &mut reservation {
                    reservation.grow(text.capacity()).map_err(|_| {
                        host.record_resource_limit(
                            Engine::PowerShell,
                            depth,
                            "character join staging memory limit reached",
                        );
                        PowerShellError::Host(HostError::MemoryLimit)
                    })?;
                }
                parts.push((None, Cow::Owned(text), &[][..]));
            }
        }
    }
    let units = parts
        .iter()
        .enumerate()
        .flat_map(|(index, (unit, text, units))| {
            let prefix = if index == 0 { "" } else { separator };
            let prefix_units = if index == 0 {
                &[][..]
            } else {
                separator_units.unwrap_or_default()
            };
            prefix
                .encode_utf16()
                .chain(prefix_units.iter().copied())
                .chain(*unit)
                .chain(text.encode_utf16())
                .chain(units.iter().copied())
        });
    string_from_utf16_units(units, host, depth)
}

pub(crate) fn join_utf8_text_values(
    values: &[Value],
    separator: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    if values.iter().all(|value| matches!(value, Value::String(_))) {
        return join_utf8_parts(
            values.iter().map(|value| match value {
                Value::String(text) => text.as_str(),
                _ => unreachable!("checked above"),
            }),
            values.len(),
            separator,
            host,
            depth,
        );
    }

    let staging_size = values
        .len()
        .checked_mul(std::mem::size_of::<Cow<'_, str>>());
    let mut reservation = staging_size
        .and_then(|size| {
            host.memory_budget()
                .map(|budget| budget.reserve(size))
                .transpose()
                .ok()
        })
        .ok_or_else(|| join_memory_error(host, depth))?;
    let mut parts = Vec::new();
    parts
        .try_reserve_exact(values.len())
        .map_err(|_| join_memory_error(host, depth))?;
    if let Some(reservation) = &mut reservation {
        let extra = (parts.capacity() - values.len())
            .checked_mul(std::mem::size_of::<Cow<'_, str>>())
            .ok_or_else(|| join_memory_error(host, depth))?;
        reservation
            .grow(extra)
            .map_err(|_| join_memory_error(host, depth))?;
    }
    for value in values {
        let part = match value {
            Value::String(text) => Cow::Borrowed(text.as_str()),
            Value::Null => Cow::Borrowed(""),
            value => {
                let text = value.as_string();
                if let Some(reservation) = &mut reservation {
                    reservation
                        .grow(text.capacity())
                        .map_err(|_| join_memory_error(host, depth))?;
                }
                Cow::Owned(text)
            }
        };
        parts.push(part);
    }
    join_utf8_parts(
        parts.iter().map(AsRef::as_ref),
        parts.len(),
        separator,
        host,
        depth,
    )
}

fn join_utf8_parts<'a>(
    parts: impl Iterator<Item = &'a str> + Clone,
    count: usize,
    separator: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let size = separator
        .len()
        .checked_mul(count.saturating_sub(1))
        .and_then(|size| {
            parts
                .clone()
                .try_fold(size, |size, part| size.checked_add(part.len()))
        })
        .ok_or_else(|| join_memory_error(host, depth))?;
    let mut reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(size))
        .transpose()
        .map_err(|_| join_memory_error(host, depth))?;
    let mut result = String::new();
    result
        .try_reserve_exact(size)
        .map_err(|_| join_memory_error(host, depth))?;
    if let Some(reservation) = &mut reservation {
        reservation
            .grow(result.capacity() - size)
            .map_err(|_| join_memory_error(host, depth))?;
    }
    for (index, part) in parts.enumerate() {
        if index != 0 {
            result.push_str(separator);
        }
        result.push_str(part);
    }
    Ok(Value::String(result))
}

fn join_memory_error(host: &mut dyn Host, depth: usize) -> PowerShellError {
    host.record_resource_limit(
        Engine::PowerShell,
        depth,
        "string join exceeds the accounted memory limit",
    );
    HostError::MemoryLimit.into()
}

fn join_utf16_text_values(
    values: &[Value],
    separator: &str,
    separator_units: Option<&[u16]>,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let units = values.iter().enumerate().flat_map(|(index, value)| {
        let prefix = if index == 0 { "" } else { separator };
        let prefix_units = if index == 0 {
            &[][..]
        } else {
            separator_units.unwrap_or_default()
        };
        let (unit, text, units): (_, _, &[u16]) = match value {
            Value::Char(unit) => (Some(*unit), "", &[]),
            Value::String(text) => (None, text.as_str(), &[]),
            Value::Utf16String(units) => (None, "", units),
            _ => unreachable!("checked above"),
        };
        prefix
            .encode_utf16()
            .chain(prefix_units.iter().copied())
            .chain(unit)
            .chain(text.encode_utf16())
            .chain(units.iter().copied())
    });
    string_from_utf16_units(units, host, depth)
}
