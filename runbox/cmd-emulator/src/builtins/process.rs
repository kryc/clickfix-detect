use crate::syntax::split_words;
use crate::{CmdEmulator, CmdError, CommandOutput, OutputStream};
use emulator_core::{Engine, Host, HostError, ProcessIntent};

use super::{failure, success, unescape_carets};

pub(super) fn start(
    emulator: &CmdEmulator,
    rest: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, CmdError> {
    let mut command_line = rest.trim();
    while command_line.starts_with('/') {
        command_line = command_line
            .split_once(char::is_whitespace)
            .map_or("", |(_, after)| after.trim_start());
    }
    if let Some((after_quote, end)) = command_line
        .strip_prefix('"')
        .and_then(|value| value.find('"').map(|end| (value, end)))
    {
        command_line = after_quote[end + 1..].trim_start();
    }
    let words = split_words(command_line);
    let Some(program) = words.first().cloned() else {
        return Ok(failure("The system cannot find the file specified."));
    };
    let (program, args) = if is_cmd_internal(&program) {
        let command_line = unescape_carets(command_line);
        ("cmd.exe".into(), vec!["/c".into(), command_line])
    } else {
        (program, words[1..].to_vec())
    };
    host.process_intent(ProcessIntent {
        program: program.clone(),
        args: args.clone(),
        command_line: quote_command(&program, &args),
        origin: format!("cmd start from {}", emulator.runtime.current_directory),
        depth,
        stdin: Vec::new(),
        current_directory: emulator.runtime.current_directory.clone(),
        causes: Vec::new(),
    })?;
    Ok(success())
}

fn is_cmd_internal(command: &str) -> bool {
    [
        "call", "cd", "chdir", "cls", "copy", "del", "dir", "echo", "erase", "exit", "for", "goto",
        "if", "md", "mkdir", "mklink", "move", "popd", "pushd", "rd", "ren", "rename", "rmdir",
        "set", "shift", "title", "type", "ver",
    ]
    .iter()
    .any(|builtin| command.eq_ignore_ascii_case(builtin))
}

pub(super) fn nested_cmd(
    emulator: &mut CmdEmulator,
    rest: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, CmdError> {
    let lower = rest.to_ascii_lowercase();
    if lower.contains("/v:on") {
        emulator.runtime.delayed_expansion = true;
    } else if lower.contains("/v:off") {
        emulator.runtime.delayed_expansion = false;
    }
    if let Some(index) = find_cmd_switch(rest, "/c").or_else(|| find_cmd_switch(rest, "/k")) {
        let nested = rest[index + 2..].trim().trim_matches('"');
        emulator.execute_chain(nested, host, depth + 1)
    } else {
        Ok(failure(
            "Interactive nested cmd sessions are not supported.",
        ))
    }
}

pub(super) fn external(
    emulator: &mut CmdEmulator,
    command: &str,
    rest: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, CmdError> {
    let args = split_words(rest);
    let inherited = emulator.pipe_input.is_none();
    let input = emulator.pipe_input.as_ref().map_or_else(
        || &emulator.stdin[emulator.stdin_position..],
        |pipe| &pipe.bytes[pipe.position..],
    );
    let reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(input.len()))
        .transpose();
    let Ok(_reservation) = reservation else {
        host.record_resource_limit(Engine::Cmd, depth, "cmd child stdin memory limit reached");
        return Err(HostError::MemoryLimit.into());
    };
    let mut stdin = Vec::new();
    if stdin.try_reserve_exact(input.len()).is_err() {
        host.record_resource_limit(Engine::Cmd, depth, "cmd child stdin memory limit reached");
        return Err(HostError::MemoryLimit.into());
    }
    stdin.extend_from_slice(input);
    let result = host.process_request(ProcessIntent {
        program: command.into(),
        args: args.clone(),
        command_line: quote_command(command, &args),
        origin: format!(
            "cmd external command from {}",
            emulator.runtime.current_directory
        ),
        depth,
        stdin,
        current_directory: emulator.runtime.current_directory.clone(),
        causes: Vec::new(),
    })?;
    if let Some(result) = &result {
        if inherited {
            let remaining = emulator.stdin.len() - emulator.stdin_position;
            match result.stdin_consumed {
                Some(consumed) => emulator.stdin_position += consumed.min(remaining),
                None if remaining > 0 => {
                    emulator.stdin_position = emulator.stdin.len();
                    emulator.stdin_consumption_unknown = true;
                }
                None => {}
            }
        } else if let Some(pipe) = &mut emulator.pipe_input {
            let remaining = pipe.bytes.len() - pipe.position;
            pipe.position += result.stdin_consumed.unwrap_or(remaining).min(remaining);
        }
    }
    Ok(result.map_or_else(
        || CommandOutput {
            stderr: vec![format!(
                "'{command}' is not recognized as an internal or external command,\noperable program or batch file."
            )].into(),
            code: 9009,
            ..CommandOutput::default()
        },
        |result| CommandOutput {
            stdout: OutputStream::from_bytes(&result.stdout),
            stderr: OutputStream::from_bytes(&result.stderr),
            code: result.exit_code,
            ..CommandOutput::default()
        },
    ))
}

fn quote_command(program: &str, args: &[String]) -> String {
    std::iter::once(program)
        .chain(args.iter().map(String::as_str))
        .map(|value| {
            if value.contains(char::is_whitespace) {
                format!("\"{}\"", value.replace('"', "\\\""))
            } else {
                value.into()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn find_cmd_switch(value: &str, switch: &str) -> Option<usize> {
    value
        .to_ascii_lowercase()
        .find(&switch.to_ascii_lowercase())
}
