use super::{character, comparison_units, trim_unit, utf16_index, utf16_prefix, Utf16Matches};
use crate::{PowerShellError, Value};
use emulator_core::{Engine, Host, HostError};
use std::borrow::Cow;

fn whitespace(unit: u16) -> bool {
    char::from_u32(u32::from(unit)).is_some_and(char::is_whitespace)
}

#[derive(Clone)]
enum Separators<'a> {
    Whitespace(std::iter::Enumerate<std::iter::Copied<std::slice::Iter<'a, u16>>>),
    Characters(
        std::iter::Enumerate<std::iter::Copied<std::slice::Iter<'a, u16>>>,
        &'a [u16],
    ),
    String(Utf16Matches<'a>),
    Folded(FoldedMatches<'a>),
    Empty,
}

#[derive(Clone)]
pub(super) struct FoldedMatches<'a> {
    regex: &'a regex::Regex,
    text: &'a str,
    units: std::char::DecodeUtf16<std::iter::Copied<std::slice::Iter<'a, u16>>>,
    byte_position: usize,
    unit_position: usize,
    segment_end: Option<usize>,
}

impl FoldedMatches<'_> {
    fn advance_to(&mut self, position: usize) -> usize {
        while self.byte_position < position {
            let decoded = self.units.next().expect("match is within input");
            let character = decoded.unwrap_or('\0');
            self.byte_position += character.len_utf8();
            self.unit_position += character.len_utf16();
        }
        debug_assert_eq!(self.byte_position, position);
        self.unit_position
    }
}

impl Iterator for FoldedMatches<'_> {
    type Item = (usize, usize);

    fn next(&mut self) -> Option<Self::Item> {
        // A Unicode literal cannot match across an isolated UTF-16 surrogate.
        loop {
            let end = *self.segment_end.get_or_insert_with(|| {
                let mut end = self.byte_position;
                for unit in self.units.clone() {
                    let Ok(character) = unit else {
                        break;
                    };
                    end += character.len_utf8();
                }
                end
            });
            if let Some(found) = self.regex.find(&self.text[self.byte_position..end]) {
                let start = self.byte_position + found.start();
                let end = self.byte_position + found.end();
                let start = self.advance_to(start);
                let end = self.advance_to(end);
                return Some((start, end - start));
            }
            if end == self.text.len() {
                return None;
            }
            self.advance_to(end + 1);
            self.segment_end = None;
        }
    }
}

impl Iterator for Separators<'_> {
    type Item = (usize, usize);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Whitespace(units) => units
                .find(|(_, unit)| whitespace(*unit))
                .map(|(i, _)| (i, 1)),
            Self::Characters(units, chars) => units
                .find(|(_, unit)| chars.binary_search(unit).is_ok())
                .map(|(i, _)| (i, 1)),
            Self::String(matches) => matches.next().map(|index| (index, matches.needle.len())),
            Self::Folded(matches) => matches.next(),
            Self::Empty => None,
        }
    }
}

pub(super) fn split_case_insensitive_literal(
    units: &[u16],
    regex: &regex::Regex,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    with_case_insensitive_literal(
        units,
        regex,
        host,
        depth,
        |matches, host| match parts_array(
            units,
            Separators::Folded(matches),
            usize::MAX,
            0,
            host,
            depth,
        )? {
            Value::TypedArray { values, .. } => Ok(Value::Array(values)),
            _ => unreachable!("UTF-16 split returns a typed array"),
        },
    )
}

pub(super) fn with_case_insensitive_literal<T>(
    units: &[u16],
    regex: &regex::Regex,
    host: &mut dyn Host,
    depth: usize,
    action: impl FnOnce(FoldedMatches<'_>, &mut dyn Host) -> Result<T, PowerShellError>,
) -> Result<T, PowerShellError> {
    let error = |host: &mut dyn Host| {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "string matching staging memory limit reached",
        );
        PowerShellError::Host(HostError::MemoryLimit)
    };
    let size = std::char::decode_utf16(units.iter().copied())
        .try_fold(0usize, |size, unit| {
            size.checked_add(unit.unwrap_or('\0').len_utf8())
        })
        .ok_or_else(|| error(host))?;
    let mut reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(size))
        .transpose()
        .map_err(|_| error(host))?;
    let mut text = String::new();
    text.try_reserve_exact(size).map_err(|_| error(host))?;
    if let Some(reservation) = &mut reservation {
        reservation
            .grow(text.capacity() - size)
            .map_err(|_| error(host))?;
    }
    text.extend(std::char::decode_utf16(units.iter().copied()).map(|unit| unit.unwrap_or('\0')));
    let matches = FoldedMatches {
        regex,
        text: &text,
        units: std::char::decode_utf16(units.iter().copied()),
        byte_position: 0,
        unit_position: 0,
        segment_end: None,
    };
    action(matches, host)
}

#[derive(Clone)]
struct Parts<'a> {
    units: &'a [u16],
    separators: std::iter::Peekable<Separators<'a>>,
    position: usize,
    emitted: usize,
    limit: usize,
    trim: bool,
    remove_empty: bool,
    finished: bool,
}

impl<'a> Parts<'a> {
    fn trimmed(&self, mut part: &'a [u16]) -> &'a [u16] {
        if self.trim {
            while part.first().is_some_and(|unit| whitespace(*unit)) {
                part = &part[1..];
            }
            while part.last().is_some_and(|unit| whitespace(*unit)) {
                part = &part[..part.len() - 1];
            }
        }
        part
    }
}

impl<'a> Iterator for Parts<'a> {
    type Item = &'a [u16];

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished || self.emitted >= self.limit {
            return None;
        }
        loop {
            let last = self.emitted == self.limit - 1;
            if last && self.remove_empty && self.limit > 1 {
                while let Some(&(index, length)) = self.separators.peek() {
                    if !self.trimmed(&self.units[self.position..index]).is_empty() {
                        break;
                    }
                    self.separators.next();
                    self.position = index + length;
                }
            }
            let part = if last {
                self.finished = true;
                &self.units[self.position..]
            } else if let Some((index, length)) = self.separators.next() {
                let part = &self.units[self.position..index];
                self.position = index + length;
                part
            } else {
                self.finished = true;
                &self.units[self.position..]
            };
            let part = self.trimmed(part);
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

fn part_size(part: &[u16]) -> Option<(bool, usize)> {
    let mut valid = true;
    let mut bytes = 0usize;
    for unit in std::char::decode_utf16(part.iter().copied()) {
        match unit {
            Ok(character) => bytes = bytes.checked_add(character.len_utf8())?,
            Err(_) => valid = false,
        }
    }
    if valid {
        Some((true, bytes))
    } else {
        Some((false, part.len().checked_mul(std::mem::size_of::<u16>())?))
    }
}

fn parts_array(
    units: &[u16],
    separators: Separators<'_>,
    count: usize,
    options: u8,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let parts = Parts {
        units,
        separators: separators.peekable(),
        position: 0,
        emitted: 0,
        limit: count,
        trim: options & 2 != 0,
        remove_empty: options & 1 != 0,
        finished: false,
    };
    let error = |host: &mut dyn Host| {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "string array exceeds the accounted memory limit",
        );
        PowerShellError::Host(HostError::MemoryLimit)
    };
    let (count, size) = parts
        .clone()
        .try_fold((0usize, "string[]".len()), |(count, size), part| {
            let (_, bytes) = part_size(part)?;
            Some((
                count.checked_add(1)?,
                size.checked_add(bytes)?
                    .checked_add(std::mem::size_of::<Value>())?,
            ))
        })
        .ok_or_else(|| error(host))?;
    let mut reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(size))
        .transpose()
        .map_err(|_| error(host))?;
    let mut values = Vec::new();
    values.try_reserve_exact(count).map_err(|_| error(host))?;
    grow(
        &mut reservation,
        values
            .capacity()
            .saturating_sub(count)
            .checked_mul(std::mem::size_of::<Value>()),
        host,
        depth,
    )?;
    for part in parts {
        let (valid, size) = part_size(part).ok_or_else(|| error(host))?;
        if valid {
            let mut value = String::new();
            value.try_reserve_exact(size).map_err(|_| error(host))?;
            grow(
                &mut reservation,
                Some(value.capacity().saturating_sub(size)),
                host,
                depth,
            )?;
            value.extend(
                std::char::decode_utf16(part.iter().copied())
                    .map(|unit| unit.expect("valid UTF-16")),
            );
            values.push(Value::String(value));
        } else {
            let mut value = Vec::new();
            value
                .try_reserve_exact(part.len())
                .map_err(|_| error(host))?;
            grow(
                &mut reservation,
                value
                    .capacity()
                    .saturating_sub(part.len())
                    .checked_mul(std::mem::size_of::<u16>()),
                host,
                depth,
            )?;
            value.extend_from_slice(part);
            values.push(Value::Utf16String(value));
        }
    }
    let mut name = String::new();
    name.try_reserve_exact("string[]".len())
        .map_err(|_| error(host))?;
    grow(
        &mut reservation,
        Some(name.capacity().saturating_sub("string[]".len())),
        host,
        depth,
    )?;
    name.push_str("string[]");
    Ok(Value::TypedArray {
        type_name: name,
        values,
    })
}

fn grow(
    reservation: &mut Option<emulator_core::memory::MemoryReservation>,
    extra: Option<usize>,
    host: &mut dyn Host,
    depth: usize,
) -> Result<(), PowerShellError> {
    let error = |host: &mut dyn Host| {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "string array exceeds the accounted memory limit",
        );
        PowerShellError::Host(HostError::MemoryLimit)
    };
    let extra = extra.ok_or_else(|| error(host))?;
    if let Some(reservation) = reservation {
        reservation.grow(extra).map_err(|_| error(host))?;
    }
    Ok(())
}

pub(super) fn split_utf16(
    units: &[u16],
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
    }
    .ok_or_else(|| PowerShellError::Evaluation("invalid string split options".into()))?;
    let limit = count.unwrap_or(usize::MAX);
    let Some(value) = args.first() else {
        return parts_array(
            units,
            Separators::Whitespace(units.iter().copied().enumerate()),
            limit,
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
    let characters = match value {
        Value::Array(values) | Value::TypedArray { values, .. } => Some(values.as_slice()),
        _ if count.is_none()
            && args.len() > 1
            && !matches!(args.get(1), Some(Value::Object(_))) =>
        {
            Some(args)
        }
        _ => None,
    };
    if let Some(characters) = characters {
        return split_characters(units, characters, limit, options, host, depth);
    }
    let (separator, _reservation) = comparison_units(value, host, depth)?;
    if separator.is_empty() || separator.len() > units.len() {
        return parts_array(units, Separators::Empty, limit, options, host, depth);
    }
    let prefix = if separator.len() > 1 {
        Some(utf16_prefix(&separator, host, depth)?)
    } else {
        None
    };
    let single = [0];
    let prefix_slice = prefix
        .as_ref()
        .map_or(single.as_slice(), |(prefix, _)| prefix.as_slice());
    parts_array(
        units,
        Separators::String(Utf16Matches::new(units, &separator, prefix_slice)),
        limit,
        options,
        host,
        depth,
    )
}

fn split_characters(
    units: &[u16],
    characters: &[Value],
    limit: usize,
    options: u8,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    if characters.iter().any(|value| trim_unit(value).is_none()) {
        return Err(PowerShellError::Evaluation(
            "unsupported split character argument".into(),
        ));
    }
    if characters.is_empty() {
        return parts_array(
            units,
            Separators::Whitespace(units.iter().copied().enumerate()),
            limit,
            options,
            host,
            depth,
        );
    }
    let error = |host: &mut dyn Host| {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "split character memory limit reached",
        );
        PowerShellError::Host(HostError::MemoryLimit)
    };
    let bytes = characters
        .len()
        .checked_mul(std::mem::size_of::<u16>())
        .ok_or_else(|| error(host))?;
    let mut reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(bytes))
        .transpose()
        .map_err(|_| error(host))?;
    let mut set = Vec::new();
    set.try_reserve_exact(characters.len())
        .map_err(|_| error(host))?;
    grow(
        &mut reservation,
        set.capacity()
            .saturating_sub(characters.len())
            .checked_mul(std::mem::size_of::<u16>()),
        host,
        depth,
    )?;
    set.extend(characters.iter().filter_map(trim_unit));
    set.sort_unstable();
    set.dedup();
    parts_array(
        units,
        Separators::Characters(units.iter().copied().enumerate(), &set),
        limit,
        options,
        host,
        depth,
    )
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
    super::string_array(
        &SplitParts {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dotnet::strings::split_string;
    use emulator_core::{AnalysisLimits, VirtualHost};

    #[test]
    fn utf16_split_matches_existing_options_for_valid_strings() {
        for text in ["", " a,,b , ", "abcabc", ",,,", "🦀,é"] {
            for separator in ["", " ", ",", "ab", "🦀"] {
                for count in 0..=3 {
                    for options in 0..=3 {
                        let args = [
                            Value::String(separator.into()),
                            Value::Number(count),
                            Value::Number(options),
                        ];
                        let units = text.encode_utf16().collect::<Vec<_>>();
                        let mut host = VirtualHost::new(AnalysisLimits::default());
                        let expected = split_string(text, &args, &mut host, 0).unwrap();
                        let actual = split_utf16(&units, &args, &mut host, 0).unwrap();
                        assert_eq!(actual, expected, "{text:?} {separator:?} {count} {options}");
                    }
                }
            }
        }
    }

    #[test]
    fn utf16_split_accounts_all_result_elements() {
        let input = [0xd83e, u16::from(b','), 0xdd80];
        let args = [Value::Char(u16::from(b','))];
        let required =
            2 * std::mem::size_of::<Value>() + 2 * std::mem::size_of::<u16>() + "string[]".len();
        for (limit, succeeds) in [(required - 1, false), (required, true)] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit),
                ..AnalysisLimits::default()
            });
            let result = split_utf16(&input, &args, &mut host, 0);
            if succeeds {
                assert!(matches!(result, Ok(Value::TypedArray { values, .. })
                    if values == [Value::Utf16String(vec![0xd83e]), Value::Utf16String(vec![0xdd80])]));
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
    fn folded_split_matches_regex_boundaries_across_utf16_units() {
        let alphabet = [
            0xd83e, 0xdd80, 0x212a, 0x017f, 0xe9, 0xc9, 0x20, 0x61, 0x6b, 0x4b, 0x73, 0xe000,
            0xe001, 0xfffd, 0,
        ];
        let mut state = 17u32;
        let mut host = VirtualHost::new(AnalysisLimits::default());
        for pattern in [
            "k",
            "ks",
            "s",
            "é",
            "a",
            "\u{212a}",
            "\u{e000}",
            "\u{e000}�",
            "�",
            "\0",
            "\0k",
        ] {
            let regex = regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
                .unwrap();
            for _ in 0..300 {
                let mut units = Vec::new();
                for _ in 0..16 {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    units.push(alphabet[(state as usize) % alphabet.len()]);
                }
                let text = std::char::decode_utf16(units.iter().copied())
                    .map(|unit| unit.unwrap_or('\u{e003}'))
                    .collect::<String>();
                let mut positions = vec![(0, 0)];
                let (mut bytes, mut offset) = (0, 0);
                for character in std::char::decode_utf16(units.iter().copied()) {
                    let character = character.unwrap_or(char::REPLACEMENT_CHARACTER);
                    bytes += character.len_utf8();
                    offset += character.len_utf16();
                    positions.push((bytes, offset));
                }
                let mut start = 0;
                let mut expected = Vec::new();
                for found in regex.find_iter(&text) {
                    let from = positions
                        .iter()
                        .find(|entry| entry.0 == found.start())
                        .unwrap()
                        .1;
                    let to = positions
                        .iter()
                        .find(|entry| entry.0 == found.end())
                        .unwrap()
                        .1;
                    expected.push(&units[start..from]);
                    start = to;
                }
                expected.push(&units[start..]);
                let expected = expected
                    .into_iter()
                    .map(|part| {
                        std::char::decode_utf16(part.iter().copied())
                            .collect::<Result<String, _>>()
                            .map_or_else(|_| Value::Utf16String(part.to_vec()), Value::String)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    split_case_insensitive_literal(&units, &regex, &mut host, 0).unwrap(),
                    Value::Array(expected),
                    "{pattern:?} {units:?}"
                );
            }
        }
    }

    #[test]
    fn folded_literals_distinguish_nul_from_surrogate_boundaries() {
        let regex = regex::RegexBuilder::new("\0k")
            .case_insensitive(true)
            .build()
            .unwrap();
        let units = [
            0xd800,
            0,
            u16::from(b'K'),
            0xd800,
            u16::from(b'k'),
            0,
            0xdc00,
            0,
            u16::from(b'k'),
        ];
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let matches = with_case_insensitive_literal(&units, &regex, &mut host, 0, |matches, _| {
            Ok(matches.collect::<Vec<_>>())
        })
        .unwrap();
        assert_eq!(matches, [(1, 2), (7, 2)]);
    }

    #[test]
    fn folded_split_accounts_staged_text_and_releases_it_on_failure() {
        let regex = regex::RegexBuilder::new("k")
            .case_insensitive(true)
            .build()
            .unwrap();
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(0),
            ..AnalysisLimits::default()
        });
        assert!(matches!(
            split_case_insensitive_literal(&[0xd83e, 0x4b, 0xdd80], &regex, &mut host, 0),
            Err(PowerShellError::Host(HostError::MemoryLimit))
        ));
        assert!(host.snapshot().limits_reached > 0);
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}
