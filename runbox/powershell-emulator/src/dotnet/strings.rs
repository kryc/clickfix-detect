use crate::transforms::reverse_string;
use crate::{PowerShellError, Value};
use emulator_core::{Engine, Host, HostError};
use std::borrow::Cow;

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn utf16_index(value: &Value) -> Option<usize> {
    match value {
        Value::Null => Some(0),
        Value::Float(value) if value.is_finite() => {
            let rounded = value.round_ties_even();
            (rounded >= 0.0 && rounded <= f64::from(i32::MAX)).then_some(rounded as usize)
        }
        value => value
            .as_i64()
            .filter(|value| i32::try_from(*value).is_ok())
            .and_then(|value| usize::try_from(value).ok()),
    }
}

pub(super) fn eval_instance_string_call(
    receiver: &Value,
    method: &str,
    args: &[Value],
    host: &mut dyn Host,
    depth: usize,
) -> Result<Option<Value>, PowerShellError> {
    if let Value::Utf16String(units) = receiver {
        return eval_utf16_string_call(units, method, args, host, depth);
    }
    let Value::String(value) = receiver else {
        return Ok(None);
    };
    let result = match method {
        "substring" => {
            let count = value.encode_utf16().count();
            let invalid = || PowerShellError::Evaluation("invalid substring arguments".into());
            if args.is_empty() || args.len() > 2 {
                return Err(invalid());
            }
            let start = utf16_index(&args[0])
                .filter(|start| *start <= count)
                .ok_or_else(invalid)?;
            let length = if let Some(length) = args.get(1) {
                utf16_index(length)
                    .filter(|length| *length <= count - start)
                    .ok_or_else(invalid)?
            } else {
                count - start
            };
            string_from_utf16_units(value.encode_utf16().skip(start).take(length), host, depth)?
        }
        "tochararray" => {
            require_string_arity(args, 0, host, depth)?;
            to_char_array(value, host, depth)?
        }
        "contains" | "startswith" | "endswith" => compare_string(value, method, args, host, depth)?,
        "trimstart" | "trimend" => trim_string(value, args, method, host, depth)?,
        "insert" => insert_string(value, args, host, depth)?,
        "remove" => {
            let length = value.encode_utf16().count();
            let invalid = || PowerShellError::Evaluation("invalid remove arguments".into());
            if args.is_empty() || args.len() > 2 {
                return Err(invalid());
            }
            let start = utf16_index(&args[0])
                .filter(|start| *start <= length)
                .ok_or_else(invalid)?;
            let count = if let Some(count) = args.get(1) {
                utf16_index(count)
                    .filter(|count| *count <= length - start)
                    .ok_or_else(invalid)?
            } else {
                length - start
            };
            let end = start + count;
            string_from_utf16_units(
                value
                    .encode_utf16()
                    .take(start)
                    .chain(value.encode_utf16().skip(end)),
                host,
                depth,
            )?
        }
        "padleft" | "padright" => {
            let invalid = || PowerShellError::Evaluation("invalid padding arguments".into());
            if args.is_empty() || args.len() > 2 {
                return Err(invalid());
            }
            let width = utf16_index(&args[0]).ok_or_else(invalid)?;
            let fill = match args.get(1) {
                None => ' ',
                Some(Value::Null) => '\0',
                Some(value) => character(value).ok_or_else(invalid)?,
            };
            pad_string(value, width, fill, method == "padleft", host, depth)?
        }
        "reverse" => Value::String(reverse_string(value)),
        _ => return Ok(None),
    };
    Ok(Some(result))
}

fn insert_string(
    value: &str,
    args: &[Value],
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let invalid = || PowerShellError::Evaluation("invalid insert arguments".into());
    let [index, insertion] = args else {
        return Err(invalid());
    };
    let index = utf16_index(index)
        .filter(|index| *index <= value.encode_utf16().count())
        .ok_or_else(invalid)?;
    if let Value::Utf16String(units) = insertion {
        return string_from_utf16_units(
            value
                .encode_utf16()
                .take(index)
                .chain(units.iter().copied())
                .chain(value.encode_utf16().skip(index)),
            host,
            depth,
        );
    }
    if let Value::Char(unit) = insertion {
        return string_from_utf16_units(
            value
                .encode_utf16()
                .take(index)
                .chain(std::iter::once(*unit))
                .chain(value.encode_utf16().skip(index)),
            host,
            depth,
        );
    }
    let insertion = match insertion {
        Value::String(text) => Cow::Borrowed(text.as_str()),
        Value::Null => Cow::Borrowed(""),
        value => Cow::Owned(value.as_string()),
    };
    string_from_utf16_units(
        value
            .encode_utf16()
            .take(index)
            .chain(insertion.encode_utf16())
            .chain(value.encode_utf16().skip(index)),
        host,
        depth,
    )
}

fn eval_utf16_string_call(
    units: &[u16],
    method: &str,
    args: &[Value],
    host: &mut dyn Host,
    depth: usize,
) -> Result<Option<Value>, PowerShellError> {
    let result = match method {
        "substring" | "remove" => {
            let invalid = || PowerShellError::Evaluation(format!("invalid {method} arguments"));
            if args.is_empty() || args.len() > 2 {
                return Err(invalid());
            }
            let start = utf16_index(&args[0])
                .filter(|start| *start <= units.len())
                .ok_or_else(invalid)?;
            let count = if let Some(count) = args.get(1) {
                utf16_index(count)
                    .filter(|count| *count <= units.len() - start)
                    .ok_or_else(invalid)?
            } else {
                units.len() - start
            };
            if method == "substring" {
                string_from_utf16_units(units[start..start + count].iter().copied(), host, depth)?
            } else {
                string_from_utf16_units(
                    units[..start]
                        .iter()
                        .chain(&units[start + count..])
                        .copied(),
                    host,
                    depth,
                )?
            }
        }
        "insert" => {
            let invalid = || PowerShellError::Evaluation("invalid insert arguments".into());
            let [index, insertion] = args else {
                return Err(invalid());
            };
            let index = utf16_index(index)
                .filter(|index| *index <= units.len())
                .ok_or_else(invalid)?;
            match insertion {
                Value::Utf16String(insertion) => string_from_utf16_units(
                    units[..index]
                        .iter()
                        .chain(insertion)
                        .chain(&units[index..])
                        .copied(),
                    host,
                    depth,
                )?,
                Value::Char(insertion) => string_from_utf16_units(
                    units[..index]
                        .iter()
                        .copied()
                        .chain(std::iter::once(*insertion))
                        .chain(units[index..].iter().copied()),
                    host,
                    depth,
                )?,
                insertion => {
                    let insertion = insertion.as_string();
                    string_from_utf16_units(
                        units[..index]
                            .iter()
                            .copied()
                            .chain(insertion.encode_utf16())
                            .chain(units[index..].iter().copied()),
                        host,
                        depth,
                    )?
                }
            }
        }
        "tochararray" => {
            require_string_arity(args, 0, host, depth)?;
            utf16_char_array(units, host, depth)?
        }
        _ => return Ok(None),
    };
    Ok(Some(result))
}

fn utf16_char_array(
    units: &[u16],
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let size = units
        .len()
        .checked_mul(std::mem::size_of::<Value>())
        .and_then(|size| size.checked_add("char[]".len()));
    let reservation = size.and_then(|size| {
        host.memory_budget()
            .map(|budget| budget.reserve(size))
            .transpose()
            .ok()
    });
    let Some(mut reservation) = reservation else {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "character array exceeds the accounted memory limit",
        );
        return Err(HostError::MemoryLimit.into());
    };
    let mut values = Vec::new();
    values.try_reserve_exact(units.len()).map_err(|_| {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "character array allocation failed",
        );
        PowerShellError::Host(HostError::MemoryLimit)
    })?;
    if let Some(reservation) = &mut reservation {
        let extra = values
            .capacity()
            .saturating_sub(units.len())
            .checked_mul(std::mem::size_of::<Value>())
            .ok_or(HostError::MemoryLimit)?;
        reservation.grow(extra).map_err(|_| {
            host.record_resource_limit(
                Engine::PowerShell,
                depth,
                "character array exceeds the accounted memory limit",
            );
            PowerShellError::Host(HostError::MemoryLimit)
        })?;
    }
    values.extend(units.iter().copied().map(Value::Char));
    let mut type_name = String::new();
    type_name.try_reserve_exact("char[]".len()).map_err(|_| {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "character array allocation failed",
        );
        PowerShellError::Host(HostError::MemoryLimit)
    })?;
    type_name.push_str("char[]");
    Ok(Value::TypedArray { type_name, values })
}

fn compare_string(
    value: &str,
    method: &str,
    args: &[Value],
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    require_string_arity(args, 1, host, depth)?;
    let needle = args[0].as_string();
    Ok(Value::Bool(match method {
        "contains" => value.contains(&needle),
        "startswith" => value.starts_with(&needle),
        _ => value.ends_with(&needle),
    }))
}

pub(crate) fn require_string_arity(
    args: &[Value],
    expected: usize,
    host: &mut dyn Host,
    depth: usize,
) -> Result<(), PowerShellError> {
    if args.len() > expected {
        host.unsupported(Engine::PowerShell, depth, "string overload is not modeled");
    }
    if args.len() != expected {
        return Err(PowerShellError::Evaluation(
            "unsupported string method arguments".into(),
        ));
    }
    Ok(())
}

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
    if args.len() > 2 {
        host.unsupported(
            Engine::PowerShell,
            depth,
            "string replacement overload is not modeled",
        );
        return Err(PowerShellError::Evaluation(
            "unsupported string replacement overload".into(),
        ));
    }
    if args.len() != 2 {
        return Err(PowerShellError::Evaluation(
            "invalid string replacement arguments".into(),
        ));
    }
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

#[derive(Clone)]
struct SplitParts<'a, I: Iterator<Item = (usize, usize)>> {
    text: &'a str,
    separators: std::iter::Peekable<I>,
    position: usize,
    emitted: usize,
    limit: usize,
    trim: bool,
    remove_empty: bool,
    finished: bool,
}

impl<'a, I: Iterator<Item = (usize, usize)>> Iterator for SplitParts<'a, I> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished || self.emitted >= self.limit {
            return None;
        }
        loop {
            let last = self.emitted == self.limit - 1;
            if last && self.remove_empty && self.limit > 1 {
                while let Some(&(index, length)) = self.separators.peek() {
                    let part = &self.text[self.position..index];
                    let part = if self.trim { part.trim() } else { part };
                    if !part.is_empty() {
                        break;
                    }
                    self.separators.next();
                    self.position = index + length;
                }
            }
            let part = if last {
                self.finished = true;
                &self.text[self.position..]
            } else if let Some((index, length)) = self.separators.next() {
                let part = &self.text[self.position..index];
                self.position = index + length;
                part
            } else {
                self.finished = true;
                &self.text[self.position..]
            };
            let part = if self.trim { part.trim() } else { part };
            if self.remove_empty && part.is_empty() {
                if self.finished {
                    return None;
                }
                continue;
            }
            self.emitted += 1;
            return Some(part);
        }
    }
}

fn split_array(
    text: &str,
    separators: impl Iterator<Item = (usize, usize)> + Clone,
    count: usize,
    options: u8,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    string_array(
        SplitParts {
            text,
            separators: separators.peekable(),
            position: 0,
            emitted: 0,
            limit: count,
            trim: options & 2 != 0,
            remove_empty: options & 1 != 0,
            finished: false,
        },
        "string[]",
        host,
        depth,
    )
}

fn split_options(value: &Value) -> Option<u8> {
    match value {
        Value::Number(number) | Value::Int64(number) => {
            u8::try_from(*number).ok().filter(|value| *value <= 3)
        }
        Value::Object(name) => {
            let (type_name, member) = name.split_once("::")?;
            if !type_name.eq_ignore_ascii_case("[stringsplitoptions]")
                && !type_name.eq_ignore_ascii_case("[system.stringsplitoptions]")
            {
                return None;
            }
            if member.eq_ignore_ascii_case("none") {
                Some(0)
            } else if member.eq_ignore_ascii_case("removeemptyentries") {
                Some(1)
            } else if member.eq_ignore_ascii_case("trimentries") {
                Some(2)
            } else {
                None
            }
        }
        _ => None,
    }
}

pub(crate) fn split_string(
    text: &str,
    args: &[Value],
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let count = match args.get(1) {
        Some(count @ (Value::Number(_) | Value::Int64(_) | Value::Float(_))) => Some(
            utf16_index(count)
                .ok_or_else(|| PowerShellError::Evaluation("invalid string split count".into()))?,
        ),
        _ => None,
    };
    let options = if count.is_some() {
        args.get(2).map_or(Some(0), split_options)
    } else if let Some(value @ Value::Object(_)) = args.get(1) {
        split_options(value)
    } else {
        Some(0)
    };
    let Some(options) = options else {
        return Err(PowerShellError::Evaluation(
            "invalid string split options".into(),
        ));
    };
    let count_limit = count.unwrap_or(usize::MAX);
    let Some(value) = args.first() else {
        return split_array(
            text,
            text.char_indices()
                .filter(|(_, character)| character.is_whitespace())
                .map(|(index, character)| (index, character.len_utf8())),
            count_limit,
            options,
            host,
            depth,
        );
    };
    if (count.is_some() && args.len() > 3)
        || (matches!(args.get(1), Some(Value::Object(_))) && args.len() > 2)
        || (matches!(value, Value::Array(_) | Value::TypedArray { .. })
            && count.is_none()
            && args.len() > 1
            && !matches!(args.get(1), Some(Value::Object(_))))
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
        _ if count.is_none()
            && args.len() > 1
            && !matches!(args.get(1), Some(Value::Object(_))) =>
        {
            Some(args)
        }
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
        return split_array(
            text,
            text.char_indices()
                .filter(move |(_, character)| matches(*character))
                .map(|(index, character)| (index, character.len_utf8())),
            count_limit,
            options,
            host,
            depth,
        );
    }
    let separator = match value {
        Value::String(text) => Cow::Borrowed(text.as_str()),
        value => Cow::Owned(value.as_string()),
    };
    if separator.is_empty() {
        return split_array(text, std::iter::empty(), count_limit, options, host, depth);
    }
    split_array(
        text,
        text.match_indices(separator.as_ref())
            .map(|(index, separator)| (index, separator.len())),
        count_limit,
        options,
        host,
        depth,
    )
}

pub(crate) fn to_char_array(
    text: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    if text.chars().all(|character| character.len_utf16() == 1) {
        return string_array(
            text.char_indices()
                .map(|(index, character)| &text[index..index + character.len_utf8()]),
            "char[]",
            host,
            depth,
        );
    }
    let count = text.encode_utf16().count();
    let string_bytes = text
        .chars()
        .filter(|character| character.len_utf16() == 1)
        .map(char::len_utf8)
        .try_fold(0usize, usize::checked_add);
    let size = string_bytes
        .and_then(|bytes| {
            count
                .checked_mul(std::mem::size_of::<Value>())
                .and_then(|size| size.checked_add(bytes))
        })
        .and_then(|size| size.checked_add("char[]".len()));
    let reservation = size.and_then(|size| {
        host.memory_budget()
            .map(|budget| budget.reserve(size))
            .transpose()
            .ok()
    });
    let Some(_reservation) = reservation else {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "character array exceeds the accounted memory limit",
        );
        return Err(HostError::MemoryLimit.into());
    };
    let mut values = Vec::new();
    values.try_reserve_exact(count).map_err(|_| {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "character array allocation failed",
        );
        PowerShellError::Host(HostError::MemoryLimit)
    })?;
    for character in text.chars() {
        if character.len_utf16() == 1 {
            let mut value = String::new();
            value.try_reserve_exact(character.len_utf8()).map_err(|_| {
                host.record_resource_limit(
                    Engine::PowerShell,
                    depth,
                    "character array allocation failed",
                );
                PowerShellError::Host(HostError::MemoryLimit)
            })?;
            value.push(character);
            values.push(Value::String(value));
        } else {
            values.extend(
                character
                    .encode_utf16(&mut [0; 2])
                    .iter()
                    .copied()
                    .map(Value::Char),
            );
        }
    }
    let mut type_name = String::new();
    type_name.try_reserve_exact("char[]".len()).map_err(|_| {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "character array allocation failed",
        );
        PowerShellError::Host(HostError::MemoryLimit)
    })?;
    type_name.push_str("char[]");
    Ok(Value::TypedArray { type_name, values })
}

pub(crate) fn join_text_values(
    values: &[Value],
    separator: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    if values
        .iter()
        .any(|value| matches!(value, Value::Char(_) | Value::Utf16String(_)))
        && values.iter().all(|value| {
            matches!(
                value,
                Value::Char(_) | Value::String(_) | Value::Utf16String(_)
            )
        })
    {
        join_utf16_text_values(values, separator, host, depth)
    } else if values
        .iter()
        .any(|value| matches!(value, Value::Char(_) | Value::Utf16String(_)))
    {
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
                        reservation.grow(text.len()).map_err(|_| {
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
                prefix
                    .encode_utf16()
                    .chain(*unit)
                    .chain(text.encode_utf16())
                    .chain(units.iter().copied())
            });
        string_from_utf16_units(units, host, depth)
    } else {
        Ok(Value::String(
            values
                .iter()
                .map(Value::as_string)
                .collect::<Vec<_>>()
                .join(separator),
        ))
    }
}

fn join_utf16_text_values(
    values: &[Value],
    separator: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let units = values.iter().enumerate().flat_map(|(index, value)| {
        let prefix = if index == 0 { "" } else { separator };
        let (unit, text, units): (_, _, &[u16]) = match value {
            Value::Char(unit) => (Some(*unit), "", &[]),
            Value::String(text) => (None, text.as_str(), &[]),
            Value::Utf16String(units) => (None, "", units),
            _ => unreachable!("checked above"),
        };
        prefix
            .encode_utf16()
            .chain(unit)
            .chain(text.encode_utf16())
            .chain(units.iter().copied())
    });
    string_from_utf16_units(units, host, depth)
}

pub(crate) fn string_from_utf16_units<I>(
    units: I,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError>
where
    I: Iterator<Item = u16> + Clone,
{
    if std::char::decode_utf16(units.clone()).any(|unit| unit.is_err()) {
        let size = units
            .clone()
            .count()
            .checked_mul(std::mem::size_of::<u16>());
        let reservation = size.and_then(|size| {
            host.memory_budget()
                .map(|budget| budget.reserve(size))
                .transpose()
                .ok()
                .map(|reservation| (size, reservation))
        });
        let Some((size, mut reservation)) = reservation else {
            host.record_resource_limit(
                Engine::PowerShell,
                depth,
                "string operation exceeds the accounted memory limit",
            );
            return Err(HostError::MemoryLimit.into());
        };
        let mut output = Vec::new();
        if output
            .try_reserve_exact(size / std::mem::size_of::<u16>())
            .is_err()
        {
            host.record_resource_limit(Engine::PowerShell, depth, "string allocation failed");
            return Err(HostError::MemoryLimit.into());
        }
        if let Some(reservation) = &mut reservation {
            let extra = output
                .capacity()
                .saturating_sub(size / std::mem::size_of::<u16>())
                .checked_mul(std::mem::size_of::<u16>())
                .ok_or(HostError::MemoryLimit)?;
            reservation.grow(extra).map_err(|_| {
                host.record_resource_limit(
                    Engine::PowerShell,
                    depth,
                    "string operation exceeds the accounted memory limit",
                );
                PowerShellError::Host(HostError::MemoryLimit)
            })?;
        }
        output.extend(units);
        return Ok(Value::Utf16String(output));
    }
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
