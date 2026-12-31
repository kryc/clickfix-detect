mod compression;
mod files;
mod listing;
mod operations;
mod read;
mod text;
mod touch;

use crate::runtime::FlowControl;
use crate::{BashEmulator, BashError, CommandOutput};
use compression::{base64_command, gzip_command};
use emulator_core::{CausalEntity, CausalRelation, Engine, EventKind, Host, HostError, TraceEvent};
use files::{cat, mkdir, readlink, rm, rmdir};
use listing::ls;
use operations::{chmod, copy, hard_link, move_file};
use read::read;
use text::{text_operands, text_tool, Stdin};
use touch::touch;

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn execute(
    emulator: &mut BashEmulator,
    name: &str,
    arguments: &[String],
    raw_input: Option<&[u8]>,
    input_causes: &[CausalEntity],
    host: &mut dyn Host,
    depth: usize,
) -> Result<Option<CommandOutput>, BashError> {
    let mut name = name;
    let mut arguments = arguments;
    let mut wrapped = false;
    while matches!(name, "command" | "builtin") {
        let Some((nested, remaining)) = arguments.split_first() else {
            return Ok(Some(success()));
        };
        name = nested;
        arguments = remaining;
        wrapped = true;
    }
    let output = match name {
        ":" | "true" => success(),
        "false" => status(1),
        "echo" => echo(arguments),
        "printf" => printf(arguments),
        "pwd" => line(emulator.runtime.current_directory.clone()),
        "cd" => cd(emulator, arguments, host)?,
        "pushd" => pushd(emulator, arguments, host)?,
        "popd" => popd(emulator, host)?,
        "export" => export(emulator, arguments, host, depth),
        "unset" => unset(emulator, arguments, host),
        "set" => set(emulator, arguments, host),
        "shift" => shift(emulator, arguments),
        "exit" => exit(emulator, arguments),
        "return" => return_from_function(emulator, arguments),
        "break" => {
            emulator.runtime.flow = FlowControl::Break;
            success()
        }
        "continue" => {
            emulator.runtime.flow = FlowControl::Continue;
            success()
        }
        "eval" => emulator.execute_source(&arguments.join(" "), host, depth + 1)?,
        "." | "source" => {
            let Some(path) = arguments.first() else {
                return Ok(Some(failure("bash: source: filename argument required")));
            };
            emulator.execute_file(path, &arguments[1..], host, depth + 1)?
        }
        "test" => test(emulator, arguments, host, depth)?,
        "[" | "[[" => {
            let closing = if name == "[[" { "]]" } else { "]" };
            let arguments = if arguments.last().is_some_and(|argument| argument == closing) {
                &arguments[..arguments.len().saturating_sub(1)]
            } else {
                arguments
            };
            test(emulator, arguments, host, depth)?
        }
        "read" => read(emulator, arguments, host),
        "mkdir" => mkdir(emulator, arguments, host, depth)?,
        "rmdir" => rmdir(emulator, arguments, host, depth)?,
        "rm" => rm(emulator, arguments, host, depth)?,
        "touch" => touch(emulator, arguments, host, depth)?,
        "cat" => cat(emulator, arguments, raw_input, input_causes, host, depth)?,
        "base64" => base64_command(emulator, arguments, raw_input, input_causes, host, depth)?,
        "gzip" | "gunzip" => gzip_command(
            emulator,
            name,
            arguments,
            raw_input,
            input_causes,
            host,
            depth,
        )?,
        "ls" => ls(emulator, arguments, host, depth)?,
        "cp" => copy(emulator, arguments, host, depth)?,
        "mv" => move_file(emulator, arguments, host, depth)?,
        "ln" => hard_link(emulator, arguments, host, depth)?,
        "readlink" => readlink(emulator, arguments, host, depth)?,
        "chmod" => chmod(emulator, arguments, host, depth)?,
        "grep" | "head" | "tail" | "sort" | "uniq" | "wc" => {
            let stdin = Stdin {
                raw: raw_input,
                causes: input_causes,
            };
            text_tool(emulator, name, arguments, &stdin, host, depth)?
        }
        "tee" => tee(emulator, arguments, raw_input, input_causes, host, depth)?,
        "env" => env(emulator, arguments, raw_input, input_causes, host, depth)?,
        "local" | "declare" | "typeset" | "readonly" => {
            assign_shell_variables(emulator, arguments, host, depth)
        }
        _ if wrapped => {
            return emulator
                .execute_external(
                    name,
                    arguments,
                    raw_input.unwrap_or_default(),
                    input_causes.to_vec(),
                    host,
                    depth,
                )
                .map(Some);
        }
        "type" => type_builtin(emulator, arguments),
        "umask" => umask(arguments, host, depth),
        _ => return Ok(None),
    };
    if consumes_stdin(name, arguments) {
        if let Some(stdin) = emulator.stdin.as_mut() {
            stdin.consume_all();
        }
    }
    let mut output = output;
    if output.causes.is_empty() && name == "tee" {
        output.causes = input_causes.to_vec();
    }
    Ok(Some(output))
}

fn umask(arguments: &[String], host: &mut dyn Host, depth: usize) -> CommandOutput {
    let mut mask = host.creation_umask().unwrap_or(0o022);
    let mut symbolic = false;
    let mut reusable = false;
    let mut options = true;
    let mut value = None;
    for argument in arguments {
        if options && argument == "--" {
            options = false;
        } else if options && argument.starts_with('-') && argument.len() > 1 {
            for option in argument[1..].chars() {
                match option {
                    'S' => symbolic = true,
                    'p' => reusable = true,
                    _ => return failure(format!("umask: invalid option: -{option}")),
                }
            }
        } else {
            value = Some(argument.as_str());
            break;
        }
    }
    if let Some(value) = value {
        let next = if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
            u16::from_str_radix(value, 8)
                .ok()
                .filter(|next| *next <= 0o777)
        } else {
            symbolic_umask(mask, value)
        };
        let Some(next) = next else {
            return failure(format!("umask: invalid mode: {value}"));
        };
        if !host.set_creation_umask(next) {
            host.unsupported(Engine::Bash, depth, "changing umask is unavailable");
            return failure("umask: changing umask is unavailable");
        }
        mask = next;
        if !symbolic {
            return success();
        }
        reusable = false;
    }
    if symbolic {
        let mode = 0o777 & !mask;
        let permissions = |shift: u32| {
            let bits: u16 = mode >> shift;
            format!(
                "{}{}{}",
                if bits & 4 != 0 { "r" } else { "" },
                if bits & 2 != 0 { "w" } else { "" },
                if bits & 1 != 0 { "x" } else { "" }
            )
        };
        line(format!(
            "{}u={},g={},o={}",
            if reusable { "umask -S " } else { "" },
            permissions(6),
            permissions(3),
            permissions(0)
        ))
    } else {
        line(format!(
            "{}{mask:04o}",
            if reusable { "umask " } else { "" }
        ))
    }
}

fn symbolic_umask(mask: u16, specification: &str) -> Option<u16> {
    for clause in specification.split(',') {
        let bytes = clause.as_bytes();
        let operator = bytes
            .iter()
            .position(|byte| !matches!(byte, b'u' | b'g' | b'o' | b'a'))?;
        if !matches!(bytes[operator], b'+' | b'-' | b'=')
            || !bytes[operator + 1..]
                .iter()
                .all(|byte| matches!(byte, b'r' | b'w' | b'x'))
        {
            return None;
        }
    }
    emulator_core::permissions::apply_mode(0o777 & !mask, specification).map(|mode| 0o777 & !mode)
}

pub(crate) fn ignores_stdin(name: &str, arguments: &[String]) -> bool {
    matches!(
        name,
        ":" | "true"
            | "false"
            | "echo"
            | "printf"
            | "pwd"
            | "cd"
            | "pushd"
            | "popd"
            | "export"
            | "unset"
            | "set"
            | "shift"
            | "exit"
            | "return"
            | "break"
            | "continue"
            | "test"
            | "["
            | "[["
            | "mkdir"
            | "rmdir"
            | "rm"
            | "touch"
            | "ls"
            | "cp"
            | "mv"
            | "ln"
            | "readlink"
            | "chmod"
            | "local"
            | "declare"
            | "typeset"
            | "readonly"
            | "type"
            | "umask"
    ) || matches!(
        name,
        "cat" | "base64" | "gzip" | "gunzip" | "grep" | "head" | "tail" | "sort" | "uniq" | "wc"
    ) && !consumes_stdin(name, arguments)
}

/// Whether a builtin reads its standard input to the end.
fn consumes_stdin(name: &str, arguments: &[String]) -> bool {
    match name {
        "grep" | "head" | "tail" | "sort" | "uniq" | "wc" => {
            let mut paths = text_operands(name, arguments);
            if name == "grep" && paths.next().is_none() {
                return false;
            }
            if name == "uniq" {
                return paths.next().is_none_or(|path| path.as_str() == "-");
            }
            paths.next().is_none_or(|path| path.as_str() == "-")
                || paths.any(|path| path.as_str() == "-")
        }
        "tee" => true,
        "cat" => {
            let mut paths = files::cat_operands(arguments).peekable();
            paths.peek().is_none() || paths.any(|path| path == "-")
        }
        "gzip" | "gunzip" => {
            compression::gzip_decompression(name, arguments)
                && arguments.iter().all(|argument| argument.starts_with('-'))
        }
        "base64" => arguments.iter().all(|argument| argument.starts_with('-')),
        _ => false,
    }
}

fn success() -> CommandOutput {
    CommandOutput::default()
}

fn status(code: i32) -> CommandOutput {
    CommandOutput {
        code,
        ..CommandOutput::default()
    }
}

fn line(value: impl Into<String>) -> CommandOutput {
    CommandOutput {
        stdout: vec![value.into()],
        ..CommandOutput::default()
    }
}

fn failure(value: impl Into<String>) -> CommandOutput {
    CommandOutput {
        stderr: vec![value.into()],
        code: 1,
        ..CommandOutput::default()
    }
}

fn echo(arguments: &[String]) -> CommandOutput {
    let mut newline = true;
    let mut escapes = false;
    let mut index = 0;
    while let Some(argument) = arguments.get(index) {
        match argument.as_str() {
            "-n" => newline = false,
            "-e" => escapes = true,
            "-E" => escapes = false,
            _ => break,
        }
        index += 1;
    }
    let mut value = arguments[index..].join(" ");
    if escapes {
        value = interpret_escapes(&value);
    }
    if newline {
        line(value)
    } else {
        CommandOutput {
            stdout: crate::bytes_to_lines(value.as_bytes()),
            raw_stdout: Some(value.into_bytes()),
            ..CommandOutput::default()
        }
    }
}

fn printf(arguments: &[String]) -> CommandOutput {
    let Some(format) = arguments.first() else {
        return success();
    };
    let mut output = String::new();
    let mut values = arguments.iter().skip(1);
    let mut chars = format.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '%' {
            match chars.next() {
                Some('%') | None => output.push('%'),
                Some('s') => output.push_str(values.next().map_or("", String::as_str)),
                Some('d' | 'i') => output.push_str(
                    &values
                        .next()
                        .and_then(|value| value.parse::<i64>().ok())
                        .unwrap_or(0)
                        .to_string(),
                ),
                Some(other) => {
                    output.push('%');
                    output.push(other);
                }
            }
        } else if ch == '\\' {
            match chars.next() {
                Some('n') => output.push('\n'),
                Some('t') => output.push('\t'),
                Some('r') => output.push('\r'),
                Some('\\') | None => output.push('\\'),
                Some(other) => output.push(other),
            }
        } else {
            output.push(ch);
        }
    }
    CommandOutput {
        stdout: output.split_terminator('\n').map(str::to_owned).collect(),
        raw_stdout: Some(output.into_bytes()),
        ..CommandOutput::default()
    }
}

fn interpret_escapes(value: &str) -> String {
    value
        .replace("\\n", "\n")
        .replace("\\t", "\t")
        .replace("\\r", "\r")
        .replace("\\\\", "\\")
}

fn cd(
    emulator: &mut BashEmulator,
    arguments: &[String],
    host: &dyn Host,
) -> Result<CommandOutput, BashError> {
    let target = arguments
        .first()
        .cloned()
        .unwrap_or_else(|| host.environment("HOME").unwrap_or("/Users/analysis").into());
    let path = if target == "-" {
        emulator
            .runtime
            .directory_stack
            .last()
            .cloned()
            .unwrap_or_else(|| emulator.runtime.current_directory.clone())
    } else {
        emulator.runtime.resolve_access_path(&target)
    };
    match host.check_directory_access(&path, false, true) {
        Ok(true) => {}
        Ok(false) if host.virtual_file_size(&path).is_some() => {
            return Ok(failure(format!("bash: cd: {target}: Not a directory")));
        }
        Ok(false) => {
            return Ok(failure(format!(
                "bash: cd: {target}: No such file or directory"
            )))
        }
        Err(HostError::AccessDenied) => {
            return Ok(failure(format!("bash: cd: {target}: Permission denied")));
        }
        Err(HostError::NotDirectory) => {
            return Ok(failure(format!("bash: cd: {target}: Not a directory")));
        }
        Err(error) => return Err(error.into()),
    }
    let path = emulator_core::normalize_posix_path(&path);
    let previous = std::mem::replace(&mut emulator.runtime.current_directory, path.clone());
    emulator.runtime.directory_stack.push(previous);
    emulator.runtime.variables.insert("PWD".into(), path);
    Ok(success())
}

fn pushd(
    emulator: &mut BashEmulator,
    arguments: &[String],
    host: &dyn Host,
) -> Result<CommandOutput, BashError> {
    let result = cd(emulator, arguments, host)?;
    if result.code == 0 {
        let mut paths = vec![emulator.runtime.current_directory.clone()];
        paths.extend(emulator.runtime.directory_stack.iter().rev().cloned());
        return Ok(line(paths.join(" ")));
    }
    Ok(result)
}

fn popd(emulator: &mut BashEmulator, host: &dyn Host) -> Result<CommandOutput, BashError> {
    let Some(path) = emulator.runtime.directory_stack.last() else {
        return Ok(failure("bash: popd: directory stack empty"));
    };
    match host.check_directory_access(path, false, true) {
        Ok(true) => {}
        Ok(false) if host.virtual_file_size(path).is_some() => {
            return Ok(failure(format!("bash: popd: {path}: Not a directory")));
        }
        Ok(false) => {
            return Ok(failure(format!(
                "bash: popd: {path}: No such file or directory"
            )))
        }
        Err(HostError::AccessDenied) => {
            return Ok(failure(format!("bash: popd: {path}: Permission denied")));
        }
        Err(HostError::NotDirectory) => {
            return Ok(failure(format!("bash: popd: {path}: Not a directory")));
        }
        Err(error) => return Err(error.into()),
    }
    let path = emulator
        .runtime
        .directory_stack
        .pop()
        .expect("stack is nonempty");
    emulator
        .runtime
        .variables
        .insert("PWD".into(), path.clone());
    emulator.runtime.current_directory = path;
    Ok(line(emulator.runtime.current_directory.clone()))
}

fn export(
    emulator: &mut BashEmulator,
    arguments: &[String],
    host: &mut dyn Host,
    depth: usize,
) -> CommandOutput {
    if arguments.is_empty() {
        let mut entries = host.environment_entries();
        entries.sort();
        return CommandOutput {
            stdout: entries
                .into_iter()
                .map(|(name, value)| format!("declare -x {name}=\"{value}\""))
                .collect(),
            ..CommandOutput::default()
        };
    }
    for argument in arguments {
        let argument = argument.trim_start_matches("-n");
        if let Some((name, value)) = argument.split_once('=') {
            if let Some(values) = crate::parse_array_assignment_value(value) {
                emulator.runtime.arrays.insert(name.into(), values.clone());
                emulator
                    .runtime
                    .variables
                    .insert(name.into(), values.first().cloned().unwrap_or_default());
            } else {
                emulator.runtime.arrays.remove(name);
                emulator.runtime.variables.insert(name.into(), value.into());
            }
            emulator.runtime.exported.insert(name.into());
            host.set_environment(name, value);
            host.emit(
                TraceEvent::new(
                    depth,
                    Engine::Bash,
                    EventKind::VariableAssignment,
                    format!("exported environment variable {name}"),
                )
                .with_data("value", value),
            );
        } else if !argument.is_empty() {
            emulator.runtime.exported.insert(argument.into());
            let value = emulator
                .runtime
                .variables
                .get(argument)
                .cloned()
                .unwrap_or_default();
            host.set_environment(argument, &value);
        }
    }
    success()
}

fn unset(emulator: &mut BashEmulator, arguments: &[String], host: &mut dyn Host) -> CommandOutput {
    for name in arguments {
        emulator.runtime.variables.remove(name);
        emulator.runtime.arrays.remove(name);
        emulator.runtime.exported.remove(name);
        emulator.runtime.functions.remove(name);
        host.remove_environment(name);
    }
    success()
}

fn set(emulator: &mut BashEmulator, arguments: &[String], host: &dyn Host) -> CommandOutput {
    if let Some(index) = arguments.iter().position(|argument| argument == "--") {
        emulator.runtime.positional = arguments[index + 1..].to_vec();
        return success();
    }
    let mut entries = host.environment_entries();
    entries.extend(
        emulator
            .runtime
            .variables
            .iter()
            .map(|(name, value)| (name.clone(), value.clone())),
    );
    entries.sort();
    entries.dedup();
    CommandOutput {
        stdout: entries
            .into_iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect(),
        ..CommandOutput::default()
    }
}

fn shift(emulator: &mut BashEmulator, arguments: &[String]) -> CommandOutput {
    let count = arguments
        .first()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(1);
    if count > emulator.runtime.positional.len() {
        return status(1);
    }
    emulator.runtime.positional.drain(..count);
    success()
}

fn exit(emulator: &mut BashEmulator, arguments: &[String]) -> CommandOutput {
    let code = arguments
        .first()
        .and_then(|value| value.parse().ok())
        .unwrap_or(emulator.runtime.last_status);
    emulator.runtime.flow = FlowControl::Exit(code);
    status(code)
}

fn return_from_function(emulator: &mut BashEmulator, arguments: &[String]) -> CommandOutput {
    let code = arguments
        .first()
        .and_then(|value| value.parse().ok())
        .unwrap_or(emulator.runtime.last_status);
    emulator.runtime.flow = FlowControl::Return(code);
    status(code)
}

fn test(
    emulator: &BashEmulator,
    arguments: &[String],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    if arguments.first().is_some_and(|argument| argument == "!") {
        let rest = &arguments[1..];
        let mut result = test(emulator, rest, host, depth)?;
        result.code = i32::from(result.code == 0);
        return Ok(result);
    }
    let result = match arguments {
        [value] => !value.is_empty(),
        [operator, value] if matches!(operator.as_str(), "-n" | "-z") => {
            if operator == "-n" {
                !value.is_empty()
            } else {
                value.is_empty()
            }
        }
        [operator, value] if matches!(operator.as_str(), "-e" | "-f" | "-d" | "-x" | "-s") => {
            let path = emulator.runtime.resolve_access_path(value);
            path_test(operator, &path, host, depth)?
        }
        [left, operator, right] => match operator.as_str() {
            "=" | "==" => left == right,
            "!=" => left != right,
            "-eq" => numeric(left) == numeric(right),
            "-ne" => numeric(left) != numeric(right),
            "-lt" => numeric(left) < numeric(right),
            "-le" => numeric(left) <= numeric(right),
            "-gt" => numeric(left) > numeric(right),
            "-ge" => numeric(left) >= numeric(right),
            _ => false,
        },
        _ => false,
    };
    Ok(status(i32::from(!result)))
}

pub(crate) fn path_test(
    operator: &str,
    path: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<bool, BashError> {
    if !host.can_search_path(path) {
        return Ok(false);
    }
    Ok(match operator {
        "-e" => host.directory_exists(path) || virtual_file_size(host, path, depth)?.is_some(),
        "-f" => virtual_file_size(host, path, depth)?.is_some(),
        "-d" => host.directory_exists(path),
        "-x" => host.can_execute_path(path),
        "-s" => virtual_file_size(host, path, depth)?.is_some_and(|size| size > 0),
        _ => false,
    })
}

pub(crate) fn virtual_file_size(
    host: &mut dyn Host,
    path: &str,
    depth: usize,
) -> Result<Option<usize>, BashError> {
    if let Some(size) = host.virtual_file_size(path) {
        return Ok(Some(size));
    }
    match host.try_read_file(path, Engine::Bash, depth) {
        Ok(bytes) => Ok(bytes.map(|bytes| bytes.len())),
        Err(HostError::AccessDenied | HostError::IsDirectory | HostError::NotDirectory) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn numeric(value: &str) -> i64 {
    value.parse().unwrap_or(0)
}

fn tee(
    emulator: &BashEmulator,
    arguments: &[String],
    raw_input: Option<&[u8]>,
    input_causes: &[CausalEntity],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let append = arguments.iter().any(|argument| argument == "-a");
    let bytes = raw_input.unwrap_or_default().to_vec();
    let mut errors = Vec::new();
    for path in arguments
        .iter()
        .filter(|argument| !argument.starts_with('-'))
    {
        let path = emulator.runtime.resolve_access_path(path);
        match host.write_file_from(
            &path,
            &bytes,
            append,
            Engine::Bash,
            depth,
            input_causes,
            CausalRelation::Written,
        ) {
            Ok(()) => {}
            Err(HostError::AccessDenied) => {
                errors.push(format!("tee: {path}: Permission denied"));
            }
            Err(HostError::NotDirectory) => {
                errors.push(format!("tee: {path}: Not a directory"));
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(CommandOutput {
        stdout: crate::bytes_to_lines(&bytes),
        raw_stdout: Some(bytes),
        causes: input_causes.to_vec(),
        code: i32::from(!errors.is_empty()),
        stderr: errors,
        ..CommandOutput::default()
    })
}

fn env(
    emulator: &mut BashEmulator,
    arguments: &[String],
    raw_input: Option<&[u8]>,
    input_causes: &[CausalEntity],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let mut index = 0;
    let mut previous = Vec::new();
    while let Some(argument) = arguments.get(index) {
        let Some((name, value)) = argument.split_once('=') else {
            break;
        };
        previous.push((name, host.environment(name).map(str::to_owned)));
        host.set_environment(name, value);
        index += 1;
    }
    let result = (|| {
        if let Some((command, rest)) = arguments[index..].split_first() {
            if let Some(output) = execute(
                emulator,
                command,
                rest,
                raw_input,
                input_causes,
                host,
                depth,
            )? {
                return Ok(output);
            }
            return emulator.execute_external(
                command,
                rest,
                raw_input.unwrap_or_default(),
                input_causes.to_vec(),
                host,
                depth,
            );
        }
        let mut entries = host.environment_entries();
        entries.sort();
        Ok(CommandOutput {
            stdout: entries
                .into_iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect(),
            ..CommandOutput::default()
        })
    })();
    for (name, value) in previous.into_iter().rev() {
        if let Some(value) = value {
            host.set_environment(name, &value);
        } else {
            host.remove_environment(name);
        }
    }
    result
}

fn assign_shell_variables(
    emulator: &mut BashEmulator,
    arguments: &[String],
    host: &mut dyn Host,
    depth: usize,
) -> CommandOutput {
    for argument in arguments
        .iter()
        .filter(|argument| !argument.starts_with('-'))
    {
        if let Some((name, value)) = argument.split_once('=') {
            emulator.runtime.variables.insert(name.into(), value.into());
            host.emit(
                TraceEvent::new(
                    depth,
                    Engine::Bash,
                    EventKind::VariableAssignment,
                    format!("assigned local shell variable {name}"),
                )
                .with_data("value", value),
            );
        }
    }
    success()
}

fn type_builtin(emulator: &BashEmulator, arguments: &[String]) -> CommandOutput {
    let mut output = CommandOutput::default();
    for name in arguments {
        if emulator.runtime.functions.contains_key(name) {
            output.stdout.push(format!("{name} is a function"));
        } else if is_builtin(name) {
            output.stdout.push(format!("{name} is a shell builtin"));
        } else {
            output.stdout.push(format!("{name} is /usr/bin/{name}"));
        }
    }
    output
}

fn is_builtin(name: &str) -> bool {
    matches!(
        name,
        ":" | "true"
            | "false"
            | "echo"
            | "printf"
            | "pwd"
            | "cd"
            | "export"
            | "unset"
            | "set"
            | "shift"
            | "exit"
            | "return"
            | "test"
            | "["
            | "read"
            | "base64"
            | "gzip"
            | "gunzip"
            | "ls"
            | "source"
            | "."
    )
}
