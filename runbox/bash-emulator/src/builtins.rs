use crate::runtime::FlowControl;
use crate::stream::InputStream;
use crate::{BashEmulator, BashError, CommandOutput};
use base64::Engine as _;
use emulator_core::{
    ArtifactKind, CausalEdge, CausalEntity, CausalRelation, Engine, EventKind, Host, HostError,
    TraceEvent,
};
use flate2::read::GzDecoder;
use std::collections::BTreeMap;
use std::io::Read;

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn execute(
    emulator: &mut BashEmulator,
    name: &str,
    arguments: &[String],
    input: &[String],
    raw_input: Option<&[u8]>,
    input_causes: &[CausalEntity],
    host: &mut dyn Host,
    depth: usize,
) -> Result<Option<CommandOutput>, BashError> {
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
        "test" => test(emulator, arguments, host, depth),
        "[" | "[[" => {
            let closing = if name == "[[" { "]]" } else { "]" };
            let arguments = if arguments.last().is_some_and(|argument| argument == closing) {
                &arguments[..arguments.len().saturating_sub(1)]
            } else {
                arguments
            };
            test(emulator, arguments, host, depth)
        }
        "read" => read(emulator, arguments),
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
            input,
            raw_input,
            input_causes,
            host,
            depth,
        )?,
        "ls" => ls(emulator, arguments, host, depth)?,
        "cp" => copy(emulator, arguments, host, depth)?,
        "mv" => move_file(emulator, arguments, host, depth)?,
        "chmod" => chmod(emulator, arguments, host, depth)?,
        "grep" | "head" | "tail" | "sort" | "uniq" | "wc" => {
            let stdin = Stdin {
                lines: input,
                raw: raw_input,
                causes: input_causes,
            };
            text_tool(emulator, name, arguments, &stdin, host, depth)?
        }
        "tee" => tee(emulator, arguments, raw_input, input_causes, host, depth)?,
        "env" => env(emulator, arguments, host, depth)?,
        "local" | "declare" | "typeset" | "readonly" => {
            assign_shell_variables(emulator, arguments, host, depth)
        }
        "command" | "builtin" => {
            let Some((nested, arguments)) = arguments.split_first() else {
                return Ok(Some(success()));
            };
            if let Some(output) = execute(
                emulator,
                nested,
                arguments,
                input,
                raw_input,
                input_causes,
                host,
                depth,
            )? {
                return Ok(Some(output));
            }
            return emulator
                .execute_external(
                    nested,
                    arguments,
                    raw_input.unwrap_or_default().to_vec(),
                    input_causes.to_vec(),
                    host,
                    depth,
                )
                .map(Some);
        }
        "type" => type_builtin(emulator, arguments),
        "umask" => line("0022"),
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

/// Whether a builtin reads its standard input to the end.
fn consumes_stdin(name: &str, arguments: &[String]) -> bool {
    match name {
        "grep" | "head" | "tail" | "sort" | "uniq" | "wc" => {
            let mut paths = text_operands(name, arguments);
            if name == "grep" {
                if paths.is_empty() {
                    return false;
                }
                paths.remove(0);
            }
            if name == "uniq" {
                paths.truncate(1);
            }
            paths.is_empty() || paths.iter().any(|path| path.as_str() == "-")
        }
        "tee" => true,
        "cat" | "base64" | "gzip" | "gunzip" => {
            arguments.iter().all(|argument| argument.starts_with('-'))
        }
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
        emulator.runtime.resolve_path(&target)
    };
    match host.check_directory_access(&path, false, true) {
        Ok(true) => {}
        Ok(false) => {
            return Ok(failure(format!(
                "bash: cd: {target}: No such file or directory"
            )))
        }
        Err(HostError::AccessDenied) => {
            return Ok(failure(format!("bash: cd: {target}: Permission denied")));
        }
        Err(error) => return Err(error.into()),
    }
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
        Ok(false) => {
            return Ok(failure(format!(
                "bash: popd: {path}: No such file or directory"
            )))
        }
        Err(HostError::AccessDenied) => {
            return Ok(failure(format!("bash: popd: {path}: Permission denied")));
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
) -> CommandOutput {
    if arguments.first().is_some_and(|argument| argument == "!") {
        let rest = &arguments[1..];
        let mut result = test(emulator, rest, host, depth);
        result.code = i32::from(result.code == 0);
        return result;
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
            let path = emulator.runtime.resolve_path(value);
            path_test(operator, &path, host, depth)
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
    status(i32::from(!result))
}

pub(crate) fn path_test(operator: &str, path: &str, host: &mut dyn Host, depth: usize) -> bool {
    if !host.can_search_path(path) {
        return false;
    }
    match operator {
        "-e" => host.directory_exists(path) || virtual_file_size(host, path, depth).is_some(),
        "-f" => virtual_file_size(host, path, depth).is_some(),
        "-d" => host.directory_exists(path),
        "-x" => host.can_execute_path(path),
        "-s" => virtual_file_size(host, path, depth).is_some_and(|size| size > 0),
        _ => false,
    }
}

pub(crate) fn virtual_file_size(host: &mut dyn Host, path: &str, depth: usize) -> Option<usize> {
    let size = host.virtual_file_size(path);
    let read_size = host
        .read_file(path, Engine::Bash, depth)
        .map(|bytes| bytes.len());
    size.or(read_size)
}

fn numeric(value: &str) -> i64 {
    value.parse().unwrap_or(0)
}

fn read(emulator: &mut BashEmulator, arguments: &[String]) -> CommandOutput {
    let names = arguments
        .iter()
        .filter(|argument| !argument.starts_with('-'))
        .collect::<Vec<_>>();
    let Some((line, terminated)) = emulator.stdin.as_mut().and_then(InputStream::read_line) else {
        return status(1);
    };
    let values = line.split_whitespace().collect::<Vec<_>>();
    for (index, name) in names.iter().enumerate() {
        let value = if index + 1 == names.len() {
            values.get(index..).unwrap_or_default().join(" ")
        } else {
            values.get(index).copied().unwrap_or_default().into()
        };
        emulator.runtime.variables.insert((*name).clone(), value);
    }
    status(i32::from(!terminated))
}

fn mkdir(
    emulator: &BashEmulator,
    arguments: &[String],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let parents = arguments.iter().any(|argument| argument == "-p");
    let paths = arguments
        .iter()
        .filter(|argument| !argument.starts_with('-'))
        .collect::<Vec<_>>();
    if paths.is_empty() {
        return Ok(failure("mkdir: missing operand"));
    }
    for path in paths {
        let resolved = emulator.runtime.resolve_path(path);
        if parents {
            let mut current = String::from("/");
            for part in resolved.split('/').filter(|part| !part.is_empty()) {
                if current.len() > 1 {
                    current.push('/');
                }
                current.push_str(part);
                match host.create_directory(&current, Engine::Bash, depth) {
                    Ok(()) => {}
                    Err(HostError::AccessDenied) => {
                        return Ok(failure(format!("mkdir: {current}: Permission denied")));
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        } else {
            match host.create_directory(&resolved, Engine::Bash, depth) {
                Ok(()) => {}
                Err(HostError::AccessDenied) => {
                    return Ok(failure(format!("mkdir: {resolved}: Permission denied")));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(success())
}

fn rmdir(
    emulator: &BashEmulator,
    arguments: &[String],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    for path in arguments
        .iter()
        .filter(|argument| !argument.starts_with('-'))
    {
        let removed = match host.try_delete_directory(
            &emulator.runtime.resolve_path(path),
            false,
            Engine::Bash,
            depth,
        ) {
            Ok(removed) => removed,
            Err(HostError::AccessDenied) => {
                return Ok(failure(format!("rmdir: {path}: Permission denied")));
            }
            Err(error) => return Err(error.into()),
        };
        host.check_analysis_limit()?;
        if !removed {
            return Ok(failure(format!(
                "rmdir: {path}: Directory not empty or not found"
            )));
        }
    }
    Ok(success())
}

fn rm(
    emulator: &BashEmulator,
    arguments: &[String],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let recursive = arguments
        .iter()
        .any(|argument| matches!(argument.as_str(), "-r" | "-R" | "-rf" | "-fr"));
    let force = arguments.iter().any(|argument| argument.contains('f'));
    for path in arguments
        .iter()
        .filter(|argument| !argument.starts_with('-'))
    {
        let path = emulator.runtime.resolve_path(path);
        if host.directory_exists(&path) {
            let removed = match host.try_delete_directory(&path, recursive, Engine::Bash, depth) {
                Ok(removed) => removed,
                Err(HostError::AccessDenied) => {
                    return Ok(failure(format!("rm: {path}: Permission denied")));
                }
                Err(error) => return Err(error.into()),
            };
            host.check_analysis_limit()?;
            if !removed && !force {
                return Ok(failure(format!("rm: {path}: is a directory")));
            }
        } else {
            let removed = match host.try_delete_file(&path, Engine::Bash, depth) {
                Ok(removed) => removed,
                Err(HostError::AccessDenied) => {
                    return Ok(failure(format!("rm: {path}: Permission denied")));
                }
                Err(error) => return Err(error.into()),
            };
            host.check_analysis_limit()?;
            if !removed && !force {
                return Ok(failure(format!("rm: {path}: No such file or directory")));
            }
        }
    }
    Ok(success())
}

fn touch(
    emulator: &BashEmulator,
    arguments: &[String],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    for path in arguments
        .iter()
        .filter(|argument| !argument.starts_with('-'))
    {
        let path = emulator.runtime.resolve_path(path);
        host.write_file(&path, &[], true, Engine::Bash, depth)?;
    }
    Ok(success())
}

fn cat(
    emulator: &BashEmulator,
    arguments: &[String],
    raw_input: Option<&[u8]>,
    input_causes: &[CausalEntity],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let paths = arguments
        .iter()
        .filter(|argument| !argument.starts_with('-'))
        .collect::<Vec<_>>();
    if paths.is_empty() {
        let bytes = raw_input.unwrap_or_default().to_vec();
        return Ok(CommandOutput {
            stdout: crate::bytes_to_lines(&bytes),
            raw_stdout: Some(bytes),
            causes: input_causes.to_vec(),
            ..CommandOutput::default()
        });
    }

    let mut output = CommandOutput::default();
    let mut raw = Vec::new();
    for path in paths {
        let path = emulator.runtime.resolve_path(path);
        let bytes = match host.try_read_file(&path, Engine::Bash, depth) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                output.stderr.push(format!("cat: {path}: No such file"));
                output.code = 1;
                continue;
            }
            Err(HostError::AccessDenied) => {
                output
                    .stderr
                    .push(format!("cat: {path}: Permission denied"));
                output.code = 1;
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        output
            .stdout
            .extend(String::from_utf8_lossy(&bytes).lines().map(str::to_owned));
        raw.extend_from_slice(&bytes);
        output
            .causes
            .push(CausalEntity::VirtualFile { path: path.clone() });
    }
    output.causes.sort();
    output.causes.dedup();
    output.raw_stdout = Some(raw);
    Ok(output)
}

fn read_utility_file(
    host: &mut dyn Host,
    command: &str,
    path: &str,
    missing: &str,
    depth: usize,
) -> Result<Result<Vec<u8>, CommandOutput>, BashError> {
    let reason = match host.try_read_file(path, Engine::Bash, depth) {
        Ok(Some(bytes)) => return Ok(Ok(bytes)),
        Ok(None) => missing,
        Err(HostError::AccessDenied) => "Permission denied",
        Err(error) => return Err(error.into()),
    };
    Ok(Err(failure(format!("{command}: {path}: {reason}"))))
}

fn base64_command(
    emulator: &BashEmulator,
    arguments: &[String],
    raw_input: Option<&[u8]>,
    input_causes: &[CausalEntity],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let decode = arguments
        .iter()
        .any(|argument| matches!(argument.as_str(), "-d" | "-D" | "--decode"));
    let file = arguments.iter().find(|argument| !argument.starts_with('-'));
    let bytes = if let Some(path) = file {
        let path = emulator.runtime.resolve_path(path);
        match read_utility_file(host, "base64", &path, "No such file or directory", depth)? {
            Ok(bytes) => bytes,
            Err(output) => return Ok(output),
        }
    } else {
        raw_input.unwrap_or_default().to_vec()
    };
    if !decode {
        if bytes.is_empty() {
            return Ok(success());
        }
        return Ok(line(
            base64::engine::general_purpose::STANDARD.encode(bytes),
        ));
    }
    let encoded = String::from_utf8_lossy(&bytes)
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect::<String>();
    let decoded = match base64::engine::general_purpose::STANDARD.decode(encoded) {
        Ok(decoded) => decoded,
        Err(error) => return Ok(failure(format!("base64: invalid input: {error}"))),
    };
    let artifact_id = host.add_artifact(
        if std::str::from_utf8(&decoded).is_ok() {
            ArtifactKind::DecodedText
        } else {
            ArtifactKind::Binary
        },
        "base64-decoded",
        "application/octet-stream",
        &decoded,
        depth,
    );
    let artifact = CausalEntity::Artifact { id: artifact_id };
    for source in input_causes {
        host.add_causal_edge(CausalEdge {
            from: source.clone(),
            to: artifact.clone(),
            relation: CausalRelation::Decoded,
            depth,
        });
    }
    host.emit(
        TraceEvent::new(
            depth,
            Engine::Bash,
            EventKind::Decode,
            "decoded Base64 with Bash base64 builtin",
        )
        .with_data("decoded_bytes", decoded.len().to_string()),
    );
    Ok(CommandOutput {
        stdout: String::from_utf8_lossy(&decoded)
            .lines()
            .map(str::to_owned)
            .collect(),
        raw_stdout: Some(decoded),
        causes: vec![artifact],
        ..CommandOutput::default()
    })
}

#[allow(clippy::too_many_arguments)]
fn gzip_command(
    emulator: &BashEmulator,
    name: &str,
    arguments: &[String],
    input: &[String],
    raw_input: Option<&[u8]>,
    input_causes: &[CausalEntity],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let decode = arguments
        .iter()
        .any(|argument| matches!(argument.as_str(), "-d" | "-dc" | "-cd" | "--decompress"))
        || name == "gunzip";
    if !decode {
        return Ok(failure(
            "gzip: compression mode is not modeled; use -d for decompression",
        ));
    }
    let file = arguments.iter().find(|argument| !argument.starts_with('-'));
    let (compressed, mut causes) = if let Some(path) = file {
        let path = emulator.runtime.resolve_path(path);
        let bytes =
            match read_utility_file(host, "gzip", &path, "No such file or directory", depth)? {
                Ok(bytes) => bytes,
                Err(output) => return Ok(output),
            };
        (bytes, vec![CausalEntity::VirtualFile { path }])
    } else if let Some(raw_input) = raw_input {
        (raw_input.to_vec(), input_causes.to_vec())
    } else {
        (input.join("\n").into_bytes(), input_causes.to_vec())
    };
    let mut decoded = Vec::new();
    let limit = host.limits().max_artifact_bytes;
    match GzDecoder::new(compressed.as_slice())
        .take(limit.saturating_add(1) as u64)
        .read_to_end(&mut decoded)
    {
        Ok(_) if decoded.len() <= limit => {}
        Ok(_) => {
            host.warning(format!(
                "gzip output exceeded the {limit}-byte artifact limit"
            ));
            return Ok(failure(
                "gzip: decompressed output exceeded analysis limits",
            ));
        }
        Err(error) => return Ok(failure(format!("gzip: invalid compressed data: {error}"))),
    }
    let artifact_id = host.add_artifact(
        if std::str::from_utf8(&decoded).is_ok() {
            ArtifactKind::DecodedText
        } else {
            ArtifactKind::Binary
        },
        "gzip-decoded",
        "application/octet-stream",
        &decoded,
        depth,
    );
    let artifact = CausalEntity::Artifact { id: artifact_id };
    for source in &causes {
        host.add_causal_edge(CausalEdge {
            from: source.clone(),
            to: artifact.clone(),
            relation: CausalRelation::Decoded,
            depth,
        });
    }
    causes.clear();
    causes.push(artifact);
    host.emit(
        TraceEvent::new(
            depth,
            Engine::Bash,
            EventKind::Decode,
            "decompressed GZip with Bash gzip builtin",
        )
        .with_data("decoded_bytes", decoded.len().to_string()),
    );
    Ok(CommandOutput {
        stdout: String::from_utf8_lossy(&decoded)
            .lines()
            .map(str::to_owned)
            .collect(),
        raw_stdout: Some(decoded),
        causes,
        ..CommandOutput::default()
    })
}

#[derive(Debug, Default)]
struct LsOptions {
    all: bool,
    almost_all: bool,
    long: bool,
}

#[derive(Debug)]
enum LsEntry {
    Directory { path: String },
    File { path: String, size: usize },
}

fn ls(
    emulator: &BashEmulator,
    arguments: &[String],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let mut options = LsOptions::default();
    let mut targets = Vec::new();
    let mut parse_options = true;
    for argument in arguments {
        if parse_options && argument == "--" {
            parse_options = false;
            continue;
        }
        if parse_options && argument.starts_with("--") {
            match argument.as_str() {
                "--all" => options.all = true,
                "--almost-all" => options.almost_all = true,
                "--format=single-column" | "--color" | "--color=auto" | "--color=never" => {}
                _ => return Ok(failure(format!("ls: unrecognized option '{argument}'"))),
            }
            continue;
        }
        if parse_options && argument.starts_with('-') && argument.len() > 1 {
            for option in argument[1..].chars() {
                match option {
                    '1' | 'h' => {}
                    'a' => options.all = true,
                    'A' => options.almost_all = true,
                    'l' => options.long = true,
                    _ => return Ok(failure(format!("ls: invalid option -- '{option}'"))),
                }
            }
            continue;
        }
        targets.push(argument.clone());
    }
    if targets.is_empty() {
        targets.push(".".into());
    }

    let multiple_targets = targets.len() > 1;
    let mut output = CommandOutput::default();
    for (index, target) in targets.iter().enumerate() {
        let path = emulator.runtime.resolve_path(target);
        if !host.can_search_path(&path) {
            output
                .stderr
                .push(format!("ls: cannot access '{target}': Permission denied"));
            output.code = 2;
            continue;
        }
        if host.directory_exists(&path) {
            match host.check_directory_access(&path, true, false) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(HostError::AccessDenied) => {
                    output.stderr.push(format!(
                        "ls: cannot open directory '{target}': Permission denied"
                    ));
                    output.code = 2;
                    continue;
                }
                Err(error) => return Err(error.into()),
            }
            if multiple_targets {
                if index > 0 {
                    output.stdout.push(String::new());
                }
                output.stdout.push(format!("{target}:"));
            }
            output
                .stdout
                .extend(list_directory(&path, &options, host, depth));
            continue;
        }
        if let Some(size) = virtual_file_size(host, &path, depth) {
            output.stdout.push(format_ls_entry(
                target,
                &LsEntry::File { path, size },
                options.long,
                host,
            ));
            continue;
        }
        output.stderr.push(format!(
            "ls: cannot access '{target}': No such file or directory"
        ));
        output.code = 2;
    }
    Ok(output)
}

fn list_directory(
    path: &str,
    options: &LsOptions,
    host: &mut dyn Host,
    depth: usize,
) -> Vec<String> {
    let mut entries = BTreeMap::new();
    for directory in host.list_directories(path, Engine::Bash, depth) {
        if let Some(name) = direct_child_name(path, &directory) {
            entries.insert(name.to_owned(), LsEntry::Directory { path: directory });
        }
    }
    for file in host.list_files(path, Engine::Bash, depth) {
        if let Some(name) = direct_child_name(path, &file) {
            let size = virtual_file_size(host, &file, depth).unwrap_or_default();
            entries.insert(name.to_owned(), LsEntry::File { path: file, size });
        }
    }
    let mut output = Vec::new();
    if options.all {
        output.push(format_ls_entry(
            ".",
            &LsEntry::Directory { path: path.into() },
            options.long,
            host,
        ));
        output.push(format_ls_entry(
            "..",
            &LsEntry::Directory {
                path: format!("{path}/.."),
            },
            options.long,
            host,
        ));
    }
    output.extend(
        entries
            .into_iter()
            .filter(|(name, _)| options.all || options.almost_all || !name.starts_with('.'))
            .map(|(name, entry)| format_ls_entry(&name, &entry, options.long, host)),
    );
    output
}

fn direct_child_name<'a>(parent: &str, candidate: &'a str) -> Option<&'a str> {
    let prefix = if parent == "/" {
        "/".into()
    } else {
        format!("{}/", parent.trim_end_matches('/'))
    };
    let rest = candidate.strip_prefix(&prefix)?;
    (!rest.is_empty() && !rest.contains('/')).then_some(rest)
}

fn format_ls_entry(name: &str, entry: &LsEntry, long: bool, host: &dyn Host) -> String {
    if !long {
        return name.into();
    }
    match entry {
        LsEntry::Directory { path } => {
            let mode = format_file_mode('d', host.directory_mode(path).unwrap_or(0o755));
            format!("{mode} 1 analysis analysis        0 Jan  1 00:00 {name}")
        }
        LsEntry::File { path, size } => {
            let fallback = if host.is_executable(path) {
                0o755
            } else {
                0o644
            };
            let mode = format_file_mode('-', host.file_mode(path).unwrap_or(fallback));
            format!("{mode} 1 analysis analysis {size:>8} Jan  1 00:00 {name}")
        }
    }
}

fn format_file_mode(kind: char, mode: u16) -> String {
    let mut result = String::with_capacity(10);
    result.push(kind);
    for (read, write, execute, special, special_char) in [
        (0o400, 0o200, 0o100, 0o4000, 's'),
        (0o040, 0o020, 0o010, 0o2000, 's'),
        (0o004, 0o002, 0o001, 0o1000, 't'),
    ] {
        result.push(if mode & read != 0 { 'r' } else { '-' });
        result.push(if mode & write != 0 { 'w' } else { '-' });
        result.push(match (mode & execute != 0, mode & special != 0) {
            (true, true) => special_char,
            (false, true) => special_char.to_ascii_uppercase(),
            (true, false) => 'x',
            (false, false) => '-',
        });
    }
    result
}

fn copy(
    emulator: &BashEmulator,
    arguments: &[String],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let paths = arguments
        .iter()
        .filter(|argument| !argument.starts_with('-'))
        .collect::<Vec<_>>();
    let [source, target] = paths.as_slice() else {
        return Ok(failure("cp: expected source and destination"));
    };
    let source = emulator.runtime.resolve_path(source);
    let target = emulator.runtime.resolve_path(target);
    let bytes = match read_utility_file(host, "cp", &source, "No such file", depth)? {
        Ok(bytes) => bytes,
        Err(output) => return Ok(output),
    };
    host.write_file_from(
        &target,
        &bytes,
        false,
        Engine::Bash,
        depth,
        &[CausalEntity::VirtualFile {
            path: source.clone(),
        }],
        CausalRelation::Copied,
    )?;
    Ok(success())
}

fn move_file(
    emulator: &BashEmulator,
    arguments: &[String],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let paths = arguments
        .iter()
        .filter(|argument| !argument.starts_with('-'))
        .collect::<Vec<_>>();
    let [source, target] = paths.as_slice() else {
        return Ok(failure("mv: expected source and destination"));
    };
    let source = emulator.runtime.resolve_path(source);
    let target = emulator.runtime.resolve_path(target);
    match host.move_file(&source, &target, Engine::Bash, depth) {
        Ok(true) => {}
        Ok(false) => return Ok(failure(format!("mv: unable to move {source}"))),
        Err(HostError::AccessDenied) => {
            return Ok(failure(format!(
                "mv: cannot move {source} to {target}: Permission denied"
            )));
        }
        Err(error) => return Err(error.into()),
    }
    host.add_causal_edge(emulator_core::CausalEdge {
        from: CausalEntity::VirtualFile { path: source },
        to: CausalEntity::VirtualFile { path: target },
        relation: CausalRelation::Copied,
        depth,
    });
    Ok(success())
}

fn chmod(
    emulator: &BashEmulator,
    arguments: &[String],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let Some(mode) = arguments.first() else {
        return Ok(failure("chmod: missing mode"));
    };
    if arguments.len() < 2 {
        return Ok(failure("chmod: missing file"));
    }
    let mut errors = Vec::new();
    for path in &arguments[1..] {
        let path = emulator.runtime.resolve_path(path);
        let update =
            match emulator_core::permissions::apply_to_path(host, &path, mode, Engine::Bash, depth)
            {
                Ok(update) => update,
                Err(HostError::AccessDenied) => {
                    errors.push(format!("chmod: {path}: Permission denied"));
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
        match update {
            emulator_core::permissions::ModeUpdate::Applied => {}
            emulator_core::permissions::ModeUpdate::Invalid => {
                return Ok(failure(format!("chmod: invalid mode: {mode}")));
            }
            emulator_core::permissions::ModeUpdate::Missing => {
                errors.push(format!("chmod: file not found: {path}"));
            }
            emulator_core::permissions::ModeUpdate::Unsupported => {
                host.unsupported(Engine::Bash, depth, "chmod mode is unavailable");
                errors.push(format!("chmod: unsupported mode: {path}"));
            }
        }
    }
    Ok(CommandOutput {
        code: i32::from(!errors.is_empty()),
        stderr: errors,
        ..CommandOutput::default()
    })
}

/// Standard input as seen by a text tool.
struct Stdin<'a> {
    lines: &'a [String],
    raw: Option<&'a [u8]>,
    causes: &'a [CausalEntity],
}

/// Content read from one operand of a text tool.
struct Source {
    name: String,
    bytes: Vec<u8>,
}

impl Source {
    fn lines(&self) -> Vec<String> {
        String::from_utf8_lossy(&self.bytes)
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

/// Operands (non-option arguments) of a command. Options listed in
/// `with_value` consume the following argument; `-` is an operand.
fn operands<'a>(arguments: &'a [String], with_value: &[&str]) -> Vec<&'a String> {
    let mut result = Vec::new();
    let mut arguments = arguments.iter();
    let mut options = true;
    while let Some(argument) = arguments.next() {
        if options && argument == "--" {
            options = false;
        } else if options && argument.starts_with('-') && argument != "-" {
            if with_value.contains(&argument.as_str()) {
                arguments.next();
            }
        } else {
            result.push(argument);
        }
    }
    result
}

fn text_operands<'a>(name: &str, arguments: &'a [String]) -> Vec<&'a String> {
    let with_value: &[&str] = match name {
        "head" | "tail" => &["-n", "-c"],
        "grep" => &["-m", "-A", "-B", "-C"],
        _ => &[],
    };
    operands(arguments, with_value)
}

/// Read file operands (or stdin for `-` or no operands), reporting access errors.
fn read_sources(
    emulator: &BashEmulator,
    command: &str,
    operands: &[&String],
    stdin: &Stdin<'_>,
    output: &mut CommandOutput,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Vec<Source>, BashError> {
    let stdin_bytes = || {
        stdin.raw.map_or_else(
            || {
                if stdin.lines.is_empty() {
                    Vec::new()
                } else {
                    format!("{}\n", stdin.lines.join("\n")).into_bytes()
                }
            },
            <[u8]>::to_vec,
        )
    };
    if operands.is_empty() {
        output.causes.extend_from_slice(stdin.causes);
        return Ok(vec![Source {
            name: "-".into(),
            bytes: stdin_bytes(),
        }]);
    }
    let mut sources = Vec::new();
    let mut read_stdin = false;
    for operand in operands {
        if *operand == "-" {
            output.causes.extend_from_slice(stdin.causes);
            sources.push(Source {
                name: "-".into(),
                bytes: if read_stdin {
                    Vec::new()
                } else {
                    stdin_bytes()
                },
            });
            read_stdin = true;
            continue;
        }
        let path = emulator.runtime.resolve_path(operand);
        match host.try_read_file(&path, Engine::Bash, depth) {
            Ok(Some(bytes)) => {
                output.causes.push(CausalEntity::VirtualFile { path });
                sources.push(Source {
                    name: (*operand).clone(),
                    bytes,
                });
            }
            result => {
                let reason = match result {
                    Ok(None) if host.directory_exists(&path) => "Is a directory",
                    Ok(None) => "No such file or directory",
                    Err(HostError::AccessDenied) => "Permission denied",
                    Err(error) => return Err(error.into()),
                    Ok(Some(_)) => unreachable!(),
                };
                output
                    .stderr
                    .push(format!("{command}: {operand}: {reason}"));
                output.code = 1;
            }
        }
    }
    output.causes.sort();
    output.causes.dedup();
    Ok(sources)
}

fn text_tool(
    emulator: &BashEmulator,
    name: &str,
    arguments: &[String],
    stdin: &Stdin<'_>,
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let mut output = CommandOutput::default();
    let mut operands = text_operands(name, arguments);
    let pattern = if name == "grep" {
        if operands.is_empty() {
            return Ok(failure("grep: missing pattern"));
        }
        Some(operands.remove(0))
    } else {
        None
    };
    let uniq_output = (name == "uniq" && operands.len() > 1).then(|| operands.split_off(1));
    let sources = read_sources(emulator, name, &operands, stdin, &mut output, host, depth)?;
    match name {
        "grep" => grep(
            arguments,
            pattern.map_or("", String::as_str),
            operands.len() > 1,
            &sources,
            &mut output,
        ),
        "head" | "tail" => head_tail(name, arguments, &sources, &mut output),
        "sort" => {
            let mut lines = sources.iter().flat_map(Source::lines).collect::<Vec<_>>();
            lines.sort();
            output.stdout = lines;
        }
        "uniq" => {
            let mut lines = sources.iter().flat_map(Source::lines).collect::<Vec<_>>();
            lines.dedup();
            if let Some(target) = uniq_output.as_deref().and_then(<[_]>::first) {
                let bytes = if lines.is_empty() {
                    Vec::new()
                } else {
                    format!("{}\n", lines.join("\n")).into_bytes()
                };
                let path = emulator.runtime.resolve_path(target);
                host.write_file(&path, &bytes, false, Engine::Bash, depth)?;
            } else {
                output.stdout = lines;
            }
        }
        _ => wc(arguments, &sources, &mut output),
    }
    Ok(output)
}

fn grep(
    arguments: &[String],
    pattern: &str,
    prefix: bool,
    sources: &[Source],
    output: &mut CommandOutput,
) {
    let ignore_case = arguments.iter().any(|argument| argument == "-i");
    let invert = arguments.iter().any(|argument| argument == "-v");
    let needle = if ignore_case {
        pattern.to_ascii_lowercase()
    } else {
        pattern.to_owned()
    };
    let mut matched = false;
    for source in sources {
        for line in source.lines() {
            let haystack = if ignore_case {
                line.to_ascii_lowercase()
            } else {
                line.clone()
            };
            if haystack.contains(&needle) == invert {
                continue;
            }
            matched = true;
            output.stdout.push(if !prefix {
                line
            } else if source.name == "-" {
                format!("(standard input):{line}")
            } else {
                format!("{}:{line}", source.name)
            });
        }
    }
    output.code = if output.code != 0 {
        2
    } else {
        i32::from(!matched)
    };
}

fn head_tail(name: &str, arguments: &[String], sources: &[Source], output: &mut CommandOutput) {
    let count = line_count(arguments, 10);
    let byte_count = arguments
        .windows(2)
        .find(|pair| pair[0] == "-c")
        .and_then(|pair| pair[1].parse::<usize>().ok());
    let headers = sources.len() > 1;
    let mut bytes = Vec::new();
    for (index, source) in sources.iter().enumerate() {
        if headers {
            if index > 0 {
                bytes.push(b'\n');
            }
            let label = if source.name == "-" {
                "standard input"
            } else {
                &source.name
            };
            bytes.extend_from_slice(format!("==> {label} <==\n").as_bytes());
        }
        if let Some(count) = byte_count {
            let start = if name == "tail" {
                source.bytes.len().saturating_sub(count)
            } else {
                0
            };
            let end = if name == "head" {
                source.bytes.len().min(count)
            } else {
                source.bytes.len()
            };
            bytes.extend_from_slice(&source.bytes[start..end]);
        } else {
            let lines = source
                .bytes
                .split_inclusive(|byte| *byte == b'\n')
                .collect::<Vec<_>>();
            let skip = if name == "tail" {
                lines.len().saturating_sub(count)
            } else {
                0
            };
            for line in lines.into_iter().skip(skip).take(count) {
                bytes.extend_from_slice(line);
            }
        }
    }
    output.stdout = crate::bytes_to_lines(&bytes);
    output.raw_stdout = Some(bytes);
}

fn line_count(arguments: &[String], default: usize) -> usize {
    arguments
        .windows(2)
        .find(|pair| pair[0] == "-n")
        .and_then(|pair| pair[1].parse().ok())
        .or_else(|| {
            arguments
                .iter()
                .find_map(|argument| argument.strip_prefix('-')?.parse().ok())
        })
        .unwrap_or(default)
}

fn wc(arguments: &[String], sources: &[Source], output: &mut CommandOutput) {
    let selected = ["-l", "-w", "-c"]
        .into_iter()
        .find(|flag| arguments.iter().any(|argument| argument == flag));
    let named = sources.iter().any(|source| source.name != "-");
    let mut totals = [0_usize; 3];
    let format = |counts: [usize; 3], name: &str| {
        let value = match selected {
            Some("-l") => counts[0].to_string(),
            Some("-w") => counts[1].to_string(),
            Some(_) => counts[2].to_string(),
            None => format!("{} {} {}", counts[0], counts[1], counts[2]),
        };
        if named {
            format!("{value} {name}")
        } else {
            value
        }
    };
    let mut stdout = Vec::new();
    for source in sources {
        let counts = [
            source.bytes.split(|byte| *byte == b'\n').count() - 1,
            String::from_utf8_lossy(&source.bytes)
                .split_whitespace()
                .count(),
            source.bytes.len(),
        ];
        for (total, count) in totals.iter_mut().zip(counts) {
            *total += count;
        }
        stdout.push(format(counts, &source.name));
    }
    if sources.len() > 1 {
        stdout.push(format(totals, "total"));
    }
    output.stdout = stdout;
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
    for path in arguments
        .iter()
        .filter(|argument| !argument.starts_with('-'))
    {
        host.write_file_from(
            &emulator.runtime.resolve_path(path),
            &bytes,
            append,
            Engine::Bash,
            depth,
            input_causes,
            CausalRelation::Written,
        )?;
    }
    Ok(CommandOutput {
        stdout: crate::bytes_to_lines(&bytes),
        raw_stdout: Some(bytes),
        causes: input_causes.to_vec(),
        ..CommandOutput::default()
    })
}

fn env(
    emulator: &mut BashEmulator,
    arguments: &[String],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let mut index = 0;
    while let Some(argument) = arguments.get(index) {
        let Some((name, value)) = argument.split_once('=') else {
            break;
        };
        host.set_environment(name, value);
        index += 1;
    }
    if let Some((command, rest)) = arguments[index..].split_first() {
        if let Some(output) = execute(emulator, command, rest, &[], None, &[], host, depth)? {
            return Ok(output);
        }
        return emulator.execute_external(command, rest, Vec::new(), Vec::new(), host, depth);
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
