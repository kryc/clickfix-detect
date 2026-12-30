use crate::ast::ForTextOptions;
use crate::syntax::split_words;
use crate::wildcard_match;
use crate::{CmdEmulator, CmdError, CommandOutput};
use emulator_core::{Engine, Host};

pub(crate) fn linear_values(source: &str) -> impl Iterator<Item = Vec<String>> {
    let mut range = source
        .split(',')
        .map(|value| value.trim().parse::<i64>())
        .collect::<Result<Vec<_>, _>>()
        .ok()
        .and_then(|numbers| match numbers.as_slice() {
            [start, step, end] => Some((*start, *step, *end)),
            _ => None,
        });
    std::iter::from_fn(move || {
        let (value, step, end) = range?;
        if (step >= 0 && value > end) || (step < 0 && value < end) {
            range = None;
            return None;
        }
        range = value.checked_add(step).map(|next| (next, step, end));
        Some(vec![value.to_string()])
    })
}

pub(crate) fn recursive_values(
    emulator: &CmdEmulator,
    root: &str,
    set: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Vec<Vec<String>> {
    let root = if root.is_empty() {
        emulator.runtime.current_directory.clone()
    } else {
        emulator.runtime.resolve_path(root)
    };
    let patterns = split_words(set);
    host.list_files(&root, Engine::Cmd, depth)
        .into_iter()
        .filter(|path| {
            let name = path.rsplit('\\').next().unwrap_or(path);
            patterns.iter().any(|pattern| wildcard_match(name, pattern))
        })
        .map(|path| vec![path])
        .collect()
}

pub(crate) fn text_values(
    emulator: &mut CmdEmulator,
    source: &str,
    options: &ForTextOptions,
    host: &mut dyn Host,
    depth: usize,
    prelude: &mut CommandOutput,
) -> Result<Vec<Vec<String>>, CmdError> {
    let trimmed = source.trim();
    let lines = if let Some(command) = trimmed
        .strip_prefix('\'')
        .and_then(|value| value.strip_suffix('\''))
    {
        let result = emulator.execute_chain(command, host, depth + 1)?;
        prelude.stderr.extend(result.stderr);
        result.stdout.into_lines()
    } else if let Some(literal) = trimmed
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
    {
        literal.lines().map(str::to_string).collect()
    } else {
        let mut lines = Vec::new();
        for file in split_words(trimmed) {
            let path = emulator.runtime.resolve_path(&file);
            if let Some(bytes) = crate::read_cmd_file(host, &path, depth)? {
                lines.extend(
                    String::from_utf8_lossy(&bytes)
                        .replace("\r\n", "\n")
                        .lines()
                        .map(str::to_string),
                );
            }
        }
        lines
    };
    Ok(lines
        .into_iter()
        .skip(options.skip)
        .filter(|line| {
            options
                .eol
                .is_none_or(|eol| !line.trim_start().starts_with(eol))
        })
        .map(|line| tokenize_for_f(&line, options))
        .filter(|values| !values.is_empty())
        .collect())
}

fn tokenize_for_f(line: &str, options: &ForTextOptions) -> Vec<String> {
    if options.delimiters.is_empty() {
        return vec![line.into()];
    }
    let fields = line
        .split(|ch| options.delimiters.contains(ch))
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>();
    let mut selected = options
        .tokens
        .iter()
        .filter_map(|index| fields.get(index.saturating_sub(1)).copied())
        .map(str::to_string)
        .collect::<Vec<_>>();
    if options.remainder {
        let start = options.tokens.iter().copied().max().unwrap_or(0);
        if start < fields.len() {
            selected.push(fields[start..].join(" "));
        }
    }
    selected
}

pub(crate) fn assignments_for(variable: char, values: Vec<String>) -> Vec<(char, String)> {
    values
        .into_iter()
        .enumerate()
        .filter_map(|(offset, value)| {
            let offset = u32::try_from(offset).ok()?;
            char::from_u32(u32::from(variable).saturating_add(offset)).map(|name| (name, value))
        })
        .collect()
}
