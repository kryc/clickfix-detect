use super::{
    require_string_arity, single_case_mapping, split, string_from_utf16_units, utf16_index,
};
use crate::{PowerShellError, Value};
use emulator_core::{Engine, Host, HostError};
use std::borrow::Cow;

pub(super) fn eval_utf16_string_call(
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
        "contains" | "startswith" | "endswith" => {
            require_string_arity(args, 1, host, depth)?;
            compare_utf16_search(units, method, &args[0], host, depth)?
        }
        "tolower" | "tolowerinvariant" | "toupper" | "toupperinvariant" => {
            require_string_arity(args, 0, host, depth)?;
            transform_utf16_case(units, method, host, depth)?
        }
        "replace" => replace_utf16(units, args, host, depth)?,
        "trim" | "trimstart" | "trimend" => trim_utf16(units, args, method, host, depth)?,
        "padleft" | "padright" => pad_utf16(units, args, method, host, depth)?,
        "split" => split::split_utf16(units, args, host, depth)?,
        "reverse" => reverse_utf16(units, host, depth)?,
        _ => return Ok(None),
    };
    Ok(Some(result))
}

pub(in crate::dotnet) fn reverse_utf16(
    units: &[u16],
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    string_from_utf16_units(
        ReverseUtf16 {
            units,
            pending: None,
        },
        host,
        depth,
    )
}

#[derive(Clone)]
struct ReverseUtf16<'a> {
    units: &'a [u16],
    pending: Option<u16>,
}

impl Iterator for ReverseUtf16<'_> {
    type Item = u16;

    fn next(&mut self) -> Option<u16> {
        if let Some(unit) = self.pending.take() {
            return Some(unit);
        }
        let (&last, remaining) = self.units.split_last()?;
        if (0xdc00..=0xdfff).contains(&last) {
            if let Some((&high, rest)) = remaining.split_last() {
                if (0xd800..=0xdbff).contains(&high) {
                    self.units = rest;
                    self.pending = Some(last);
                    return Some(high);
                }
            }
        }
        self.units = remaining;
        Some(last)
    }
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

pub(super) fn compare_utf16_search(
    haystack: &[u16],
    method: &str,
    needle: &Value,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let (needle, _reservation) = comparison_units(needle, host, depth)?;
    Ok(Value::Bool(match method {
        "contains" => contains_utf16(haystack, &needle, host, depth)?,
        "startswith" => haystack.starts_with(&needle),
        _ => haystack.ends_with(&needle),
    }))
}

fn contains_utf16(
    haystack: &[u16],
    needle: &[u16],
    host: &mut dyn Host,
    depth: usize,
) -> Result<bool, PowerShellError> {
    if needle.is_empty() {
        return Ok(true);
    }
    if needle.len() > haystack.len() {
        return Ok(false);
    }
    if needle.len() == 1 {
        return Ok(haystack.contains(&needle[0]));
    }
    let (prefix, _reservation) = utf16_prefix(needle, host, depth)?;
    Ok(Utf16Matches::new(haystack, needle, &prefix)
        .next()
        .is_some())
}

pub(super) fn utf16_prefix(
    needle: &[u16],
    host: &mut dyn Host,
    depth: usize,
) -> Result<(Vec<usize>, Option<emulator_core::memory::MemoryReservation>), PowerShellError> {
    let error = |host: &mut dyn Host| {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "string comparison memory limit reached",
        );
        PowerShellError::Host(HostError::MemoryLimit)
    };
    let bytes = needle
        .len()
        .checked_mul(std::mem::size_of::<usize>())
        .ok_or_else(|| error(host))?;
    let mut reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(bytes))
        .transpose()
        .map_err(|_| error(host))?;
    let mut prefix = Vec::new();
    prefix
        .try_reserve_exact(needle.len())
        .map_err(|_| error(host))?;
    if let Some(reservation) = &mut reservation {
        let extra = (prefix.capacity() - needle.len())
            .checked_mul(std::mem::size_of::<usize>())
            .ok_or_else(|| error(host))?;
        reservation.grow(extra).map_err(|_| error(host))?;
    }
    prefix.resize(needle.len(), 0);
    let mut matched = 0;
    for index in 1..needle.len() {
        while matched > 0 && needle[index] != needle[matched] {
            matched = prefix[matched - 1];
        }
        if needle[index] == needle[matched] {
            matched += 1;
        }
        prefix[index] = matched;
    }
    Ok((prefix, reservation))
}

#[derive(Clone)]
pub(super) struct Utf16Matches<'a> {
    haystack: &'a [u16],
    pub(super) needle: &'a [u16],
    prefix: &'a [usize],
    position: usize,
    matched: usize,
}

impl<'a> Utf16Matches<'a> {
    pub(super) fn new(haystack: &'a [u16], needle: &'a [u16], prefix: &'a [usize]) -> Self {
        Self {
            haystack,
            needle,
            prefix,
            position: 0,
            matched: 0,
        }
    }
}

impl Iterator for Utf16Matches<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        while let Some(&unit) = self.haystack.get(self.position) {
            self.position += 1;
            while self.matched > 0 && unit != self.needle[self.matched] {
                self.matched = self.prefix[self.matched - 1];
            }
            if unit == self.needle[self.matched] {
                self.matched += 1;
                if self.matched == self.needle.len() {
                    self.matched = 0;
                    return Some(self.position - self.needle.len());
                }
            }
        }
        None
    }
}

pub(super) fn comparison_units<'a>(
    value: &'a Value,
    host: &mut dyn Host,
    depth: usize,
) -> Result<
    (
        Cow<'a, [u16]>,
        Option<emulator_core::memory::MemoryReservation>,
    ),
    PowerShellError,
> {
    match value {
        Value::Utf16String(units) => return Ok((Cow::Borrowed(units), None)),
        Value::Char(unit) => return Ok((Cow::Borrowed(std::slice::from_ref(unit)), None)),
        _ => {}
    }
    let text = match value {
        Value::String(text) => Cow::Borrowed(text.as_str()),
        _ => Cow::Owned(value.as_string()),
    };
    let count = text.encode_utf16().count();
    let error = |host: &mut dyn Host| {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "string comparison memory limit reached",
        );
        PowerShellError::Host(HostError::MemoryLimit)
    };
    let bytes = count
        .checked_mul(std::mem::size_of::<u16>())
        .ok_or_else(|| error(host))?;
    let mut reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(bytes))
        .transpose()
        .map_err(|_| error(host))?;
    let mut units = Vec::new();
    units.try_reserve_exact(count).map_err(|_| error(host))?;
    if let Some(reservation) = &mut reservation {
        let extra = (units.capacity() - count)
            .checked_mul(std::mem::size_of::<u16>())
            .ok_or_else(|| error(host))?;
        reservation.grow(extra).map_err(|_| error(host))?;
    }
    units.extend(text.encode_utf16());
    Ok((Cow::Owned(units), reservation))
}

#[cfg(test)]
mod utf16_tests;

fn transform_utf16_case(
    units: &[u16],
    method: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let transformed = || {
        std::char::decode_utf16(units.iter().copied()).flat_map(|unit| {
            let mut encoded = [0; 2];
            let len = match unit {
                Ok(character) => {
                    let mapped = if method.starts_with("tolower") {
                        single_case_mapping(character, character.to_lowercase())
                    } else {
                        single_case_mapping(character, character.to_uppercase())
                    };
                    mapped.encode_utf16(&mut encoded).len()
                }
                Err(error) => {
                    encoded[0] = error.unpaired_surrogate();
                    1
                }
            };
            encoded.into_iter().take(len)
        })
    };
    let byte_len = |units: &mut dyn Iterator<Item = u16>| {
        std::char::decode_utf16(units).try_fold(0usize, |size, unit| {
            size.checked_add(unit.map_or(3, char::len_utf8))
        })
    };
    let before = byte_len(&mut units.iter().copied());
    let after = byte_len(&mut transformed());
    if !matches!((before, after), (Some(before), Some(after))
        if after <= before || after <= host.limits().max_artifact_bytes)
    {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "string transformation limit reached",
        );
        return Err(PowerShellError::Evaluation(
            "string transformation limit reached".into(),
        ));
    }
    string_from_utf16_units(transformed(), host, depth)
}

pub(super) fn trim_needs_utf16(args: &[Value]) -> bool {
    args.iter().any(|value| match value {
        Value::Char(_) | Value::Utf16String(_) => true,
        Value::String(text) => text.chars().any(|ch| ch.len_utf16() != 1),
        Value::Number(number) | Value::Int64(number) => (0xd800..=0xdfff).contains(number),
        Value::Array(values) | Value::TypedArray { values, .. } => trim_needs_utf16(values),
        _ => false,
    })
}

pub(super) fn trim_unit(value: &Value) -> Option<u16> {
    match value {
        Value::Char(unit) => Some(*unit),
        Value::String(text) => {
            let mut units = text.encode_utf16();
            let first = units.next()?;
            units.next().is_none().then_some(first)
        }
        Value::Utf16String(units) => match units.as_slice() {
            [unit] => Some(*unit),
            _ => None,
        },
        Value::Number(number) | Value::Int64(number) => u16::try_from(*number).ok(),
        _ => None,
    }
}

pub(super) fn trim_utf16(
    units: &[u16],
    args: &[Value],
    method: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let invalid = || PowerShellError::Evaluation("unsupported trim character argument".into());
    let memory_error = |host: &mut dyn Host| {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "trim character memory limit reached",
        );
        PowerShellError::Host(HostError::MemoryLimit)
    };
    let mut count = 0usize;
    for arg in args {
        let length = match arg {
            Value::String(text) => text.encode_utf16().count(),
            Value::Utf16String(units) => units.len(),
            Value::Array(values) | Value::TypedArray { values, .. } => {
                if values.iter().any(|value| trim_unit(value).is_none()) {
                    return Err(invalid());
                }
                values.len()
            }
            value if trim_unit(value).is_some() => 1,
            _ => return Err(invalid()),
        };
        count = count
            .checked_add(length)
            .ok_or_else(|| memory_error(host))?;
    }
    let bytes = count
        .checked_mul(std::mem::size_of::<u16>())
        .ok_or_else(|| memory_error(host))?;
    let mut reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(bytes))
        .transpose()
        .map_err(|_| memory_error(host))?;
    let mut characters = Vec::new();
    characters
        .try_reserve_exact(count)
        .map_err(|_| memory_error(host))?;
    if let Some(reservation) = &mut reservation {
        let extra = (characters.capacity() - count)
            .checked_mul(std::mem::size_of::<u16>())
            .ok_or_else(|| memory_error(host))?;
        reservation.grow(extra).map_err(|_| memory_error(host))?;
    }
    for arg in args {
        match arg {
            Value::String(text) => characters.extend(text.encode_utf16()),
            Value::Utf16String(units) => characters.extend_from_slice(units),
            Value::Array(values) | Value::TypedArray { values, .. } => {
                characters.extend(values.iter().filter_map(trim_unit));
            }
            value => characters.extend(trim_unit(value)),
        }
    }
    characters.sort_unstable();
    characters.dedup();
    let matches = |unit: &u16| {
        if characters.is_empty() {
            char::from_u32(u32::from(*unit)).is_some_and(char::is_whitespace)
        } else {
            characters.binary_search(unit).is_ok()
        }
    };
    let mut start = 0;
    let mut end = units.len();
    if method != "trimend" {
        while start < end && matches(&units[start]) {
            start += 1;
        }
    }
    if method != "trimstart" {
        while start < end && matches(&units[end - 1]) {
            end -= 1;
        }
    }
    string_from_utf16_units(units[start..end].iter().copied(), host, depth)
}

pub(super) fn replace_utf16(
    units: &[u16],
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
    let [from, to] = args else {
        return Err(PowerShellError::Evaluation(
            "invalid string replacement arguments".into(),
        ));
    };
    replace_utf16_parts(units, from, to, host, depth)
}

pub(super) fn replace_utf16_parts(
    units: &[u16],
    from: &Value,
    to: &Value,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let (from, _from_reservation) = comparison_units(from, host, depth)?;
    if from.is_empty() {
        return Err(PowerShellError::Evaluation(
            "string replacement search text cannot be empty".into(),
        ));
    }
    let (to, _to_reservation) = comparison_units(to, host, depth)?;
    let prefix = if from.len() > 1 && from.len() <= units.len() {
        Some(utf16_prefix(&from, host, depth)?)
    } else {
        None
    };
    let single = [0];
    let prefix_slice = prefix
        .as_ref()
        .map_or(single.as_slice(), |(prefix, _)| prefix.as_slice());
    let search = if from.len() > units.len() {
        &[][..]
    } else {
        units
    };
    let matches = Utf16Matches::new(search, &from, prefix_slice).map(|index| (index, from.len()));
    replace_utf16_matches(units, &to, matches, host, depth)
}

pub(super) fn replace_utf16_matches(
    units: &[u16],
    to: &[u16],
    matches: impl Iterator<Item = (usize, usize)> + Clone,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let (count, removed, end) = matches
        .clone()
        .try_fold(
            (0usize, 0usize, 0usize),
            |(count, removed, _), (index, length)| {
                Some((
                    count.checked_add(1)?,
                    removed.checked_add(length)?,
                    index.checked_add(length)?,
                ))
            },
        )
        .ok_or_else(|| replacement_limit(host, depth))?;
    let length = units.len().checked_sub(removed).and_then(|remaining| {
        count
            .checked_mul(to.len())
            .and_then(|added| remaining.checked_add(added))
    });
    let Some(length) = length else {
        return Err(replacement_limit(host, depth));
    };
    let byte_len = |iter: &mut dyn Iterator<Item = u16>| {
        std::char::decode_utf16(iter).try_fold(0usize, |size, unit| {
            size.checked_add(unit.map_or(3, char::len_utf8))
        })
    };
    let before =
        byte_len(&mut units.iter().copied()).ok_or_else(|| replacement_limit(host, depth))?;
    if length > before && length > host.limits().max_artifact_bytes {
        return Err(replacement_limit(host, depth));
    }
    let output = matches
        .scan(0, |position, (index, length)| {
            let part = &units[*position..index];
            *position = index + length;
            Some(part.iter().copied().chain(to.iter().copied()))
        })
        .flatten()
        .chain(units[end..].iter().copied());
    let after = byte_len(&mut output.clone());
    if !matches!(after, Some(after)
        if after <= before || after <= host.limits().max_artifact_bytes)
    {
        return Err(replacement_limit(host, depth));
    }
    string_from_utf16_units(output, host, depth)
}

fn replacement_limit(host: &mut dyn Host, depth: usize) -> PowerShellError {
    host.record_resource_limit(
        Engine::PowerShell,
        depth,
        "string replacement limit reached",
    );
    PowerShellError::Evaluation("string replacement limit reached".into())
}

pub(super) fn pad_utf16(
    units: &[u16],
    args: &[Value],
    method: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let invalid = || PowerShellError::Evaluation("invalid padding arguments".into());
    if args.is_empty() || args.len() > 2 {
        return Err(invalid());
    }
    let width = utf16_index(&args[0]).ok_or_else(invalid)?;
    let fill = match args.get(1) {
        None => u16::from(b' '),
        Some(Value::Null) => 0,
        Some(value) => trim_unit(value).ok_or_else(invalid)?,
    };
    let padding = width.saturating_sub(units.len());
    let limit_error = |host: &mut dyn Host| {
        host.record_resource_limit(Engine::PowerShell, depth, "string padding limit reached");
        PowerShellError::Evaluation("string padding limit reached".into())
    };
    if padding > 0 && width > host.limits().max_artifact_bytes {
        return Err(limit_error(host));
    }
    let left = method == "padleft";
    let output = std::iter::repeat(fill)
        .take(if left { padding } else { 0 })
        .chain(units.iter().copied())
        .chain(std::iter::repeat(fill).take(if left { 0 } else { padding }));
    if padding > 0 {
        let size = std::char::decode_utf16(output.clone()).try_fold(0usize, |size, unit| {
            size.checked_add(unit.map_or(3, char::len_utf8))
        });
        if size.is_none_or(|size| size > host.limits().max_artifact_bytes) {
            return Err(limit_error(host));
        }
    }
    string_from_utf16_units(output, host, depth)
}
