use crate::{PowerShellError, Value};
use emulator_core::{Engine, Host, HostError};
use std::borrow::Cow;

fn single_case_mapping(character: char, mut mapping: impl Iterator<Item = char>) -> char {
    let first = mapping.next().unwrap_or(character);
    if mapping.next().is_some() {
        character
    } else {
        first
    }
}

pub(crate) fn transform_string(
    text: &str,
    method: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let text = if method == "trim" { text.trim() } else { text };
    let transformed = || {
        text.chars().map(|character| match method {
            "tolower" | "tolowerinvariant" => {
                single_case_mapping(character, character.to_lowercase())
            }
            "toupper" | "toupperinvariant" => {
                single_case_mapping(character, character.to_uppercase())
            }
            _ => character,
        })
    };
    let size = transformed().try_fold(0usize, |size, character| {
        size.checked_add(character.len_utf8())
    });
    let Some(size) =
        size.filter(|size| *size <= text.len() || *size <= host.limits().max_artifact_bytes)
    else {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "string transformation limit reached",
        );
        return Err(PowerShellError::Evaluation(
            "string transformation limit reached".into(),
        ));
    };
    let reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(size))
        .transpose();
    let Ok(_reservation) = reservation else {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "string transformation exceeds the accounted memory limit",
        );
        return Err(HostError::MemoryLimit.into());
    };
    let mut output = String::new();
    if output.try_reserve_exact(size).is_err() {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "string transformation allocation failed",
        );
        return Err(HostError::MemoryLimit.into());
    }
    output.extend(transformed());
    Ok(Value::String(output))
}

fn character(value: &Value) -> Option<char> {
    match value {
        Value::String(text) if text.encode_utf16().count() == 1 => text.chars().next(),
        Value::Number(number) | Value::Int64(number) => u16::try_from(*number)
            .ok()
            .and_then(|number| char::from_u32(u32::from(number))),
        _ => None,
    }
}

pub(crate) fn trim_string(
    text: &str,
    args: &[Value],
    method: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    fn is_valid(value: &Value) -> bool {
        match value {
            Value::String(_) => true,
            Value::Array(values) | Value::TypedArray { values, .. } => {
                values.iter().all(|value| character(value).is_some())
            }
            _ => character(value).is_some(),
        }
    }

    if args.iter().any(|value| !is_valid(value)) {
        return Err(PowerShellError::Evaluation(
            "unsupported trim character argument".into(),
        ));
    }
    let has_characters = args.iter().any(|value| match value {
        Value::String(text) => !text.is_empty(),
        Value::Array(values) | Value::TypedArray { values, .. } => !values.is_empty(),
        _ => true,
    });
    let matches = |candidate: char| {
        if has_characters {
            args.iter().any(|value| match value {
                Value::String(text) => text.contains(candidate),
                Value::Array(values) | Value::TypedArray { values, .. } => values
                    .iter()
                    .any(|value| character(value) == Some(candidate)),
                _ => character(value) == Some(candidate),
            })
        } else {
            candidate.is_whitespace()
        }
    };
    let trimmed = match method {
        "trimstart" => text.trim_start_matches(matches),
        "trimend" => text.trim_end_matches(matches),
        _ => text.trim_matches(matches),
    };
    transform_string(trimmed, "", host, depth)
}

pub(crate) fn replace_string(
    text: &str,
    args: &[Value],
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let argument = |index| match args.get(index) {
        Some(Value::String(text)) => Cow::Borrowed(text.as_str()),
        Some(value) => Cow::Owned(value.as_string()),
        None => Cow::Borrowed(""),
    };
    let from = argument(0);
    if from.is_empty() {
        return Err(PowerShellError::Evaluation(
            "string replacement search text cannot be empty".into(),
        ));
    }
    let to = argument(1);
    let count = text.matches(from.as_ref()).count();
    let size = from
        .len()
        .checked_mul(count)
        .and_then(|removed| text.len().checked_sub(removed))
        .and_then(|remaining| {
            to.len()
                .checked_mul(count)
                .and_then(|added| remaining.checked_add(added))
        });
    let Some(size) =
        size.filter(|size| *size <= text.len() || *size <= host.limits().max_artifact_bytes)
    else {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "string replacement limit reached",
        );
        return Err(PowerShellError::Evaluation(
            "string replacement limit reached".into(),
        ));
    };
    let reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(size))
        .transpose();
    let Ok(_reservation) = reservation else {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "string replacement exceeds the accounted memory limit",
        );
        return Err(HostError::MemoryLimit.into());
    };
    let mut output = String::new();
    if output.try_reserve_exact(size).is_err() {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "string replacement allocation failed",
        );
        return Err(HostError::MemoryLimit.into());
    }
    for (index, part) in text.split(from.as_ref()).enumerate() {
        if index > 0 {
            output.push_str(&to);
        }
        output.push_str(part);
    }
    Ok(Value::String(output))
}

fn string_array<'a>(
    parts: impl Iterator<Item = &'a str> + Clone,
    type_name: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let size = parts
        .clone()
        .try_fold((0usize, 0usize), |(count, bytes), part| {
            Some((count.checked_add(1)?, bytes.checked_add(part.len())?))
        })
        .and_then(|(count, bytes)| {
            count
                .checked_mul(std::mem::size_of::<Value>())
                .and_then(|size| size.checked_add(bytes))
                .and_then(|size| size.checked_add(type_name.len()))
                .map(|size| (count, size))
        });
    let reservation = size.and_then(|(count, size)| {
        host.memory_budget()
            .map(|budget| budget.reserve(size))
            .transpose()
            .ok()
            .map(|reservation| (count, reservation))
    });
    let Some((count, _reservation)) = reservation else {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "string array exceeds the accounted memory limit",
        );
        return Err(HostError::MemoryLimit.into());
    };
    let allocation_error = |host: &mut dyn Host| {
        host.record_resource_limit(Engine::PowerShell, depth, "string array allocation failed");
        PowerShellError::Host(HostError::MemoryLimit)
    };
    let mut values = Vec::new();
    values
        .try_reserve_exact(count)
        .map_err(|_| allocation_error(host))?;
    for part in parts {
        let mut value = String::new();
        value
            .try_reserve_exact(part.len())
            .map_err(|_| allocation_error(host))?;
        value.push_str(part);
        values.push(Value::String(value));
    }
    let mut name = String::new();
    name.try_reserve_exact(type_name.len())
        .map_err(|_| allocation_error(host))?;
    name.push_str(type_name);
    Ok(Value::TypedArray {
        type_name: name,
        values,
    })
}

pub(crate) fn split_string(
    text: &str,
    args: &[Value],
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let count = match args.get(1) {
        Some(Value::Number(count) | Value::Int64(count)) => Some(
            usize::try_from(*count)
                .map_err(|_| PowerShellError::Evaluation("invalid string split count".into()))?,
        ),
        _ => None,
    };
    let count_limit = count.unwrap_or(usize::MAX);
    let Some(value) = args.first() else {
        return string_array(
            text.splitn(count_limit, char::is_whitespace),
            "string[]",
            host,
            depth,
        );
    };
    if (count.is_some() && args.len() > 2)
        || (matches!(value, Value::Array(_) | Value::TypedArray { .. })
            && count.is_none()
            && args.len() > 1)
    {
        host.unsupported(
            Engine::PowerShell,
            depth,
            "string split options are not modeled",
        );
        return Err(PowerShellError::Evaluation(
            "unsupported string split options".into(),
        ));
    }
    let separators = match value {
        Value::Array(values) | Value::TypedArray { values, .. } => Some(values.as_slice()),
        _ if count.is_none() && args.len() > 1 => Some(args),
        _ => None,
    };
    if let Some(separators) = separators {
        if separators.iter().any(|value| character(value).is_none()) {
            return Err(PowerShellError::Evaluation(
                "unsupported split character argument".into(),
            ));
        }
        let matches = |candidate: char| {
            if separators.is_empty() {
                candidate.is_whitespace()
            } else {
                separators
                    .iter()
                    .any(|value| character(value) == Some(candidate))
            }
        };
        return string_array(text.splitn(count_limit, matches), "string[]", host, depth);
    }
    let separator = match value {
        Value::String(text) => Cow::Borrowed(text.as_str()),
        value => Cow::Owned(value.as_string()),
    };
    string_array(
        text.splitn(count_limit, separator.as_ref()),
        "string[]",
        host,
        depth,
    )
}

pub(super) fn to_char_array(
    text: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    string_array(
        text.char_indices()
            .map(|(index, character)| &text[index..index + character.len_utf8()]),
        "char[]",
        host,
        depth,
    )
}

pub(super) fn string_from_utf16_units<I>(
    units: I,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError>
where
    I: Iterator<Item = u16> + Clone,
{
    let size = std::char::decode_utf16(units.clone())
        .map(|character| character.unwrap_or(char::REPLACEMENT_CHARACTER))
        .try_fold(0usize, |size, character| {
            size.checked_add(character.len_utf8())
        });
    let reservation = size.and_then(|size| {
        host.memory_budget()
            .map(|budget| budget.reserve(size))
            .transpose()
            .ok()
            .map(|reservation| (size, reservation))
    });
    let Some((size, _reservation)) = reservation else {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "string operation exceeds the accounted memory limit",
        );
        return Err(HostError::MemoryLimit.into());
    };
    let mut output = String::new();
    if output.try_reserve_exact(size).is_err() {
        host.record_resource_limit(Engine::PowerShell, depth, "string allocation failed");
        return Err(HostError::MemoryLimit.into());
    }
    output.extend(
        std::char::decode_utf16(units)
            .map(|character| character.unwrap_or(char::REPLACEMENT_CHARACTER)),
    );
    Ok(Value::String(output))
}

pub(super) fn pad_string(
    value: &str,
    width: usize,
    fill: char,
    left: bool,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let padding = width.saturating_sub(value.encode_utf16().count());
    let size = padding
        .checked_mul(fill.len_utf8())
        .and_then(|bytes| bytes.checked_add(value.len()));
    let Some(size) = size.filter(|size| padding == 0 || *size <= host.limits().max_artifact_bytes)
    else {
        host.record_resource_limit(Engine::PowerShell, depth, "string padding limit reached");
        return Err(PowerShellError::Evaluation(
            "string padding limit reached".into(),
        ));
    };
    let reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(size))
        .transpose();
    let Ok(_reservation) = reservation else {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "string padding exceeds the accounted memory limit",
        );
        return Err(HostError::MemoryLimit.into());
    };
    let mut output = String::new();
    if output.try_reserve_exact(size).is_err() {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "string padding allocation failed",
        );
        return Err(HostError::MemoryLimit.into());
    }
    if !left {
        output.push_str(value);
    }
    output.extend(std::iter::repeat_n(fill, padding));
    if left {
        output.push_str(value);
    }
    Ok(Value::String(output))
}
