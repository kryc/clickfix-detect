use crate::transforms::reverse_string;
use crate::{PowerShellError, Value};
use emulator_core::{Engine, Host, HostError};
use std::borrow::Cow;

mod split;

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
        "contains" | "startswith" | "endswith" => {
            compare_string(receiver, method, args, host, depth)?
        }
        "replace"
            if args
                .iter()
                .any(|arg| matches!(arg, Value::Utf16String(_) | Value::Char(_))) =>
        {
            let (units, _reservation) = comparison_units(receiver, host, depth)?;
            replace_utf16(&units, args, host, depth)?
        }
        "trim" | "trimstart" | "trimend" if trim_needs_utf16(args) => {
            let (units, _reservation) = comparison_units(receiver, host, depth)?;
            trim_utf16(&units, args, method, host, depth)?
        }
        "padleft" | "padright" if args.get(1..).is_some_and(trim_needs_utf16) => {
            let (units, _reservation) = comparison_units(receiver, host, depth)?;
            pad_utf16(&units, args, method, host, depth)?
        }
        "split" if trim_needs_utf16(args) => {
            let (units, _reservation) = comparison_units(receiver, host, depth)?;
            split::split_utf16(&units, args, host, depth)?
        }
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
        "reverse" => string_from_utf16_units(
            ReverseUtf16 {
                units,
                pending: None,
            },
            host,
            depth,
        )?,
        _ => return Ok(None),
    };
    Ok(Some(result))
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

fn compare_string(
    value: &Value,
    method: &str,
    args: &[Value],
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    require_string_arity(args, 1, host, depth)?;
    if matches!(value, Value::Utf16String(_))
        || matches!(args[0], Value::Utf16String(_) | Value::Char(_))
    {
        let (haystack, _haystack_reservation) = comparison_units(value, host, depth)?;
        return compare_utf16_search(&haystack, method, &args[0], host, depth);
    }
    let Value::String(value) = value else {
        unreachable!("string receiver")
    };
    let needle = args[0].as_string();
    Ok(Value::Bool(match method {
        "contains" => value.contains(&needle),
        "startswith" => value.starts_with(&needle),
        _ => value.ends_with(&needle),
    }))
}

fn compare_utf16_search(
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

fn utf16_prefix(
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
struct Utf16Matches<'a> {
    haystack: &'a [u16],
    needle: &'a [u16],
    prefix: &'a [usize],
    position: usize,
    matched: usize,
}

impl<'a> Utf16Matches<'a> {
    fn new(haystack: &'a [u16], needle: &'a [u16], prefix: &'a [usize]) -> Self {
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

fn comparison_units<'a>(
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
mod utf16_tests {
    use super::*;
    use emulator_core::{AnalysisLimits, VirtualHost};

    #[test]
    fn utf16_search_handles_overlap_and_accounts_the_search_table() {
        let haystack = [0xd800, 97, 0xd800, 97, 0xd800, 98];
        let needle = Value::Utf16String(vec![0xd800, 97, 0xd800, 98]);
        let required = 4 * std::mem::size_of::<usize>();
        for (limit, succeeds) in [(required - 1, false), (required, true)] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit),
                ..AnalysisLimits::default()
            });
            let result = compare_utf16_search(&haystack, "contains", &needle, &mut host, 0);
            if succeeds {
                assert!(matches!(result, Ok(Value::Bool(true))));
            } else {
                assert!(matches!(
                    result,
                    Err(PowerShellError::Host(HostError::MemoryLimit))
                ));
            }
            assert_eq!(host.memory_budget().unwrap().used(), 0);
        }
    }

    #[test]
    fn utf16_search_accounts_string_conversion() {
        let value = Value::String("🦀".into());
        let args = [Value::Char(0xd83e)];
        for (limit, succeeds) in [(3, false), (4, true)] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit),
                ..AnalysisLimits::default()
            });
            let result = compare_string(&value, "contains", &args, &mut host, 0);
            if succeeds {
                assert!(matches!(result, Ok(Value::Bool(true))));
            } else {
                assert!(matches!(
                    result,
                    Err(PowerShellError::Host(HostError::MemoryLimit))
                ));
            }
            assert_eq!(host.memory_budget().unwrap().used(), 0);
        }
    }

    #[test]
    fn utf16_case_conversion_respects_memory_and_growth_limits() {
        let input = [u16::from(b'a'), 0xd83e];
        for (limit, succeeds) in [(3, false), (4, true)] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit),
                ..AnalysisLimits::default()
            });
            let result = transform_utf16_case(&input, "toupper", &mut host, 0);
            if succeeds {
                assert!(matches!(result, Ok(Value::Utf16String(units)) if units == [65, 0xd83e]));
            } else {
                assert!(matches!(
                    result,
                    Err(PowerShellError::Host(HostError::MemoryLimit))
                ));
            }
            assert_eq!(host.memory_budget().unwrap().used(), 0);
        }
        for (limit, succeeds) in [(5, false), (6, true)] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_artifact_bytes: limit,
                ..AnalysisLimits::default()
            });
            let result = transform_utf16_case(&[0x023f, 0xd800], "toupper", &mut host, 0);
            assert_eq!(result.is_ok(), succeeds);
        }
    }

    #[test]
    fn utf16_replacement_handles_nonoverlapping_matches_and_memory_limits() {
        let input = [0xd800, 97, 97, 97, 97, 97];
        let args = [Value::Utf16String(vec![97, 97]), Value::Char(98)];
        let required = 2 * std::mem::size_of::<usize>() + 4 * std::mem::size_of::<u16>();
        for (limit, succeeds) in [(required - 1, false), (required, true)] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit),
                ..AnalysisLimits::default()
            });
            let result = replace_utf16(&input, &args, &mut host, 0);
            if succeeds {
                assert!(
                    matches!(result, Ok(Value::Utf16String(units)) if units == [0xd800, 98, 98, 97])
                );
            } else {
                assert!(matches!(
                    result,
                    Err(PowerShellError::Host(HostError::MemoryLimit))
                ));
            }
            assert_eq!(host.memory_budget().unwrap().used(), 0);
        }
    }

    #[test]
    fn utf16_replacement_allows_byte_shrinks_below_an_existing_oversized_input() {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_artifact_bytes: 2,
            ..AnalysisLimits::default()
        });
        let args = [
            Value::Utf16String(vec![0xd83e, 0xdd80]),
            Value::String("abc".into()),
        ];
        assert!(matches!(
            replace_utf16(&[0xd83e, 0xdd80], &args, &mut host, 0),
            Ok(Value::String(value)) if value == "abc"
        ));
    }

    #[test]
    fn utf16_match_iterator_agrees_with_nonoverlapping_reference() {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        for seed in 0..512_u32 {
            let haystack = (0..12)
                .map(|index| u16::try_from((seed.rotate_left(index) >> 3) & 3).unwrap())
                .collect::<Vec<_>>();
            for start in 0..haystack.len() {
                for length in 1..=4.min(haystack.len() - start) {
                    let needle = &haystack[start..start + length];
                    let (prefix, _reservation) = utf16_prefix(needle, &mut host, 0).unwrap();
                    let actual = Utf16Matches::new(&haystack, needle, &prefix).collect::<Vec<_>>();
                    let mut expected = Vec::new();
                    let mut offset = 0;
                    while offset + length <= haystack.len() {
                        if &haystack[offset..offset + length] == needle {
                            expected.push(offset);
                            offset += length;
                        } else {
                            offset += 1;
                        }
                    }
                    assert_eq!(actual, expected);
                }
            }
        }
    }

    #[test]
    fn utf16_trimming_accounts_character_sets_and_results() {
        let input = [0xd800, 97, 0xd800];
        let args = [Value::TypedArray {
            type_name: "char[]".into(),
            values: vec![Value::Char(0xd800), Value::Char(98)],
        }];
        for (limit, succeeds) in [(4, false), (5, true)] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit),
                ..AnalysisLimits::default()
            });
            let result = trim_utf16(&input, &args, "trim", &mut host, 0);
            if succeeds {
                assert!(matches!(result, Ok(Value::String(value)) if value == "a"));
            } else {
                assert!(matches!(
                    result,
                    Err(PowerShellError::Host(HostError::MemoryLimit))
                ));
            }
            assert_eq!(host.memory_budget().unwrap().used(), 0);
        }
    }

    #[test]
    fn utf16_padding_respects_memory_and_artifact_limits() {
        let args = [Value::Number(3), Value::Char(u16::from(b'x'))];
        for (limit, succeeds) in [(5, false), (6, true)] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit),
                ..AnalysisLimits::default()
            });
            let result = pad_utf16(&[0xd800], &args, "padright", &mut host, 0);
            if succeeds {
                assert!(
                    matches!(result, Ok(Value::Utf16String(units)) if units == [0xd800, 120, 120])
                );
            } else {
                assert!(matches!(
                    result,
                    Err(PowerShellError::Host(HostError::MemoryLimit))
                ));
            }
            assert_eq!(host.memory_budget().unwrap().used(), 0);
        }
        for (limit, succeeds) in [(4, false), (5, true)] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_artifact_bytes: limit,
                ..AnalysisLimits::default()
            });
            assert_eq!(
                pad_utf16(&[0xd800], &args, "padright", &mut host, 0).is_ok(),
                succeeds
            );
        }
    }

    #[test]
    fn utf16_reversal_keeps_output_within_memory_budget() {
        let input = [0xd83e, 97];
        for (limit, succeeds) in [(3, false), (4, true)] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit),
                ..AnalysisLimits::default()
            });
            let result = string_from_utf16_units(
                ReverseUtf16 {
                    units: &input,
                    pending: None,
                },
                &mut host,
                0,
            );
            if succeeds {
                assert!(matches!(result, Ok(Value::Utf16String(units)) if units == [97, 0xd83e]));
            } else {
                assert!(matches!(
                    result,
                    Err(PowerShellError::Host(HostError::MemoryLimit))
                ));
            }
            assert_eq!(host.memory_budget().unwrap().used(), 0);
        }
    }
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

fn trim_needs_utf16(args: &[Value]) -> bool {
    args.iter().any(|value| match value {
        Value::Char(_) | Value::Utf16String(_) => true,
        Value::String(text) => text.chars().any(|ch| ch.len_utf16() != 1),
        Value::Number(number) | Value::Int64(number) => (0xd800..=0xdfff).contains(number),
        Value::Array(values) | Value::TypedArray { values, .. } => trim_needs_utf16(values),
        _ => false,
    })
}

fn trim_unit(value: &Value) -> Option<u16> {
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

fn trim_utf16(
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

fn replace_utf16(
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
    let matches = Utf16Matches::new(search, &from, prefix_slice);
    let (count, end) = matches.clone().fold((0usize, 0usize), |(count, _), index| {
        (count + 1, index + from.len())
    });
    let length = count
        .checked_mul(from.len())
        .and_then(|removed| units.len().checked_sub(removed))
        .and_then(|remaining| {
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
        .scan(0, |position, index| {
            let part = &units[*position..index];
            *position = index + from.len();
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

fn pad_utf16(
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
