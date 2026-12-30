use crate::stream::InputStream;
use crate::{BashEmulator, CommandOutput};
use emulator_core::Host;

use super::status;

pub(super) fn read(
    emulator: &mut BashEmulator,
    arguments: &[String],
    host: &dyn Host,
) -> CommandOutput {
    let ifs = emulator.ifs(host);
    let raw = arguments.iter().any(|argument| {
        argument
            .strip_prefix('-')
            .is_some_and(|flags| flags.contains('r'))
    });
    let names = arguments
        .iter()
        .filter(|argument| !argument.starts_with('-'))
        .collect::<Vec<_>>();
    let (line, terminated) = read_shell_line(emulator.stdin.as_mut(), raw);
    if names.is_empty() {
        emulator
            .runtime
            .variables
            .insert("REPLY".into(), read_chars(&line));
        return status(i32::from(!terminated));
    }
    let mut remaining = line.as_slice();
    for (index, name) in names.iter().enumerate() {
        let value = if index + 1 == names.len() {
            let rest = trim_read_whitespace(remaining, &ifs);
            let (field, after) = next_read_field(rest, &ifs);
            if after.is_empty() {
                field
            } else {
                rest
            }
        } else {
            let (field, after) = next_read_field(remaining, &ifs);
            remaining = after;
            field
        };
        emulator
            .runtime
            .variables
            .insert((*name).clone(), read_chars(value));
    }
    status(i32::from(!terminated))
}

#[derive(Clone, Copy)]
struct ReadChar {
    value: char,
    escaped: bool,
}

fn read_shell_line(input: Option<&mut InputStream>, raw: bool) -> (Vec<ReadChar>, bool) {
    let Some(input) = input else {
        return (Vec::new(), false);
    };
    let mut result = Vec::new();
    loop {
        let Some((line, terminated)) = input.read_line() else {
            return (result, false);
        };
        let mut characters = line.chars();
        let mut continued = false;
        while let Some(value) = characters.next() {
            if value == '\\' && !raw {
                if let Some(value) = characters.next() {
                    result.push(ReadChar {
                        value,
                        escaped: true,
                    });
                } else {
                    continued = true;
                }
            } else {
                result.push(ReadChar {
                    value,
                    escaped: false,
                });
            }
        }
        if !continued || !terminated {
            return (result, terminated && !continued);
        }
    }
}

fn read_chars(input: &[ReadChar]) -> String {
    input.iter().map(|character| character.value).collect()
}

fn is_ifs_whitespace(character: ReadChar, ifs: &str) -> bool {
    !character.escaped
        && matches!(character.value, ' ' | '\t' | '\n')
        && ifs.contains(character.value)
}

fn trim_read_start<'a>(input: &'a [ReadChar], ifs: &str) -> &'a [ReadChar] {
    let start = input
        .iter()
        .position(|character| !is_ifs_whitespace(*character, ifs))
        .unwrap_or(input.len());
    &input[start..]
}

fn trim_read_whitespace<'a>(input: &'a [ReadChar], ifs: &str) -> &'a [ReadChar] {
    let input = trim_read_start(input, ifs);
    let end = input
        .iter()
        .rposition(|character| !is_ifs_whitespace(*character, ifs))
        .map_or(0, |index| index + 1);
    &input[..end]
}

fn next_read_field<'a>(input: &'a [ReadChar], ifs: &str) -> (&'a [ReadChar], &'a [ReadChar]) {
    let input = trim_read_start(input, ifs);
    let Some(index) = input
        .iter()
        .position(|character| !character.escaped && ifs.contains(character.value))
    else {
        return (input, &[]);
    };
    let field = &input[..index];
    let mut rest = &input[index..];
    if is_ifs_whitespace(input[index], ifs) {
        rest = trim_read_start(rest, ifs);
        if rest
            .first()
            .is_some_and(|character| !character.escaped && ifs.contains(character.value))
        {
            rest = &rest[1..];
        }
    } else {
        rest = &rest[1..];
    }
    rest = trim_read_start(rest, ifs);
    (field, rest)
}
