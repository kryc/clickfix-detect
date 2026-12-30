use super::failure;
use super::files::{
    append_lossy_lines, append_output_line_parts, append_reserved_bytes, read_utility_file_reserved,
};
use crate::{BashEmulator, BashError, CommandOutput};
use emulator_core::memory::decode_utf8_lossy_reserved;
use emulator_core::memory::MemoryReservation;
use emulator_core::{CausalEntity, Engine, Host, HostError};

/// Standard input as seen by a text tool.
pub(super) struct Stdin<'a> {
    pub(super) raw: Option<&'a [u8]>,
    pub(super) causes: &'a [CausalEntity],
}

/// Content read from one operand of a text tool.
struct Source {
    name: String,
    bytes: Vec<u8>,
    _reservation: Option<MemoryReservation>,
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

pub(super) fn text_operands<'a>(name: &str, arguments: &'a [String]) -> Vec<&'a String> {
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
    if operands.is_empty() {
        output.causes.extend_from_slice(stdin.causes);
        let (bytes, reservation) = copy_stdin_reserved(stdin.raw.unwrap_or_default(), host, depth)?;
        return Ok(vec![Source {
            name: "-".into(),
            bytes,
            _reservation: reservation,
        }]);
    }
    let mut sources = Vec::new();
    let mut read_stdin = false;
    for operand in operands {
        if *operand == "-" {
            output.causes.extend_from_slice(stdin.causes);
            let (bytes, reservation) = if read_stdin {
                (Vec::new(), None)
            } else {
                copy_stdin_reserved(stdin.raw.unwrap_or_default(), host, depth)?
            };
            sources.push(Source {
                name: "-".into(),
                bytes,
                _reservation: reservation,
            });
            read_stdin = true;
            continue;
        }
        let path = emulator.runtime.resolve_access_path(operand);
        let missing = if host.directory_exists(&path) {
            "Is a directory"
        } else {
            "No such file or directory"
        };
        match read_utility_file_reserved(host, command, &path, missing, depth)? {
            Ok((bytes, reservation)) => {
                output.causes.push(CausalEntity::VirtualFile { path });
                sources.push(Source {
                    name: (*operand).clone(),
                    bytes,
                    _reservation: reservation,
                });
            }
            Err(mut error) => {
                output.stderr.append(&mut error.stderr);
                output.code = 1;
            }
        }
    }
    output.causes.sort();
    output.causes.dedup();
    Ok(sources)
}

fn copy_stdin_reserved(
    input: &[u8],
    host: &mut dyn Host,
    depth: usize,
) -> Result<(Vec<u8>, Option<MemoryReservation>), BashError> {
    let mut bytes = Vec::new();
    let mut reservation = None;
    append_reserved_bytes(
        &mut bytes,
        input,
        &mut reservation,
        host,
        depth,
        "text input memory limit reached",
    )?;
    Ok((bytes, reservation))
}

fn append_source_lines(
    sources: &[Source],
    lines: &mut Vec<String>,
    reservation: &mut Option<MemoryReservation>,
    host: &mut dyn Host,
    depth: usize,
    message: &str,
) -> Result<(), BashError> {
    for source in sources {
        append_lossy_lines(&source.bytes, lines, reservation, host, depth, message)?;
    }
    Ok(())
}

pub(super) fn text_tool(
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
            host,
            depth,
        )?,
        "head" | "tail" => head_tail(name, arguments, &sources, &mut output, host, depth)?,
        "sort" => {
            let mut lines = Vec::new();
            let mut lines_reservation = None;
            append_source_lines(
                &sources,
                &mut lines,
                &mut lines_reservation,
                host,
                depth,
                "sort memory limit reached",
            )?;
            lines.sort_unstable();
            output.stdout = lines;
        }
        "uniq" => {
            let mut lines = Vec::new();
            let mut lines_reservation = None;
            append_source_lines(
                &sources,
                &mut lines,
                &mut lines_reservation,
                host,
                depth,
                "uniq memory limit reached",
            )?;
            lines.dedup();
            if let Some(target) = uniq_output.as_deref().and_then(<[_]>::first) {
                let mut bytes = Vec::new();
                let mut bytes_reservation = None;
                for line in &lines {
                    append_reserved_bytes(
                        &mut bytes,
                        line.as_bytes(),
                        &mut bytes_reservation,
                        host,
                        depth,
                        "uniq output memory limit reached",
                    )?;
                    append_reserved_bytes(
                        &mut bytes,
                        b"\n",
                        &mut bytes_reservation,
                        host,
                        depth,
                        "uniq output memory limit reached",
                    )?;
                }
                let path = emulator.runtime.resolve_access_path(target);
                match host.write_file(&path, &bytes, false, Engine::Bash, depth) {
                    Ok(()) => {}
                    Err(HostError::AccessDenied) => {
                        output
                            .stderr
                            .push(format!("uniq: {path}: Permission denied"));
                        output.code = 1;
                    }
                    Err(HostError::NotDirectory) => {
                        output.stderr.push(format!("uniq: {path}: Not a directory"));
                        output.code = 1;
                    }
                    Err(HostError::NotFound) => {
                        output
                            .stderr
                            .push(format!("uniq: {path}: No such file or directory"));
                        output.code = 1;
                    }
                    Err(error) => return Err(error.into()),
                }
            } else {
                output.stdout = lines;
            }
        }
        _ => wc(arguments, &sources, &mut output, host, depth)?,
    }
    Ok(output)
}

fn grep(
    arguments: &[String],
    pattern: &str,
    prefix: bool,
    sources: &[Source],
    output: &mut CommandOutput,
    host: &mut dyn Host,
    depth: usize,
) -> Result<(), BashError> {
    let ignore_case = arguments.iter().any(|argument| argument == "-i");
    let invert = arguments.iter().any(|argument| argument == "-v");
    let mut matched = false;
    let mut output_reservation = None;
    for source in sources {
        let mut source_lines = Vec::new();
        let mut source_reservation = None;
        append_lossy_lines(
            &source.bytes,
            &mut source_lines,
            &mut source_reservation,
            host,
            depth,
            "grep input memory limit reached",
        )?;
        for line in source_lines {
            let contains = if ignore_case {
                contains_ascii_case_insensitive(&line, pattern)
            } else {
                line.contains(pattern)
            };
            if contains == invert {
                continue;
            }
            matched = true;
            if !prefix {
                append_output_line_parts(
                    &mut output.stdout,
                    &[&line],
                    &mut output_reservation,
                    host,
                    depth,
                    "grep output memory limit reached",
                )?;
            } else if source.name == "-" {
                append_output_line_parts(
                    &mut output.stdout,
                    &["(standard input):", &line],
                    &mut output_reservation,
                    host,
                    depth,
                    "grep output memory limit reached",
                )?;
            } else {
                append_output_line_parts(
                    &mut output.stdout,
                    &[&source.name, ":", &line],
                    &mut output_reservation,
                    host,
                    depth,
                    "grep output memory limit reached",
                )?;
            }
        }
    }
    output.code = if output.code != 0 {
        2
    } else {
        i32::from(!matched)
    };
    Ok(())
}

fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.as_bytes().windows(needle.len()).any(|candidate| {
        candidate
            .iter()
            .zip(needle.bytes())
            .all(|(left, right)| left.eq_ignore_ascii_case(&right))
    })
}

fn head_tail(
    name: &str,
    arguments: &[String],
    sources: &[Source],
    output: &mut CommandOutput,
    host: &mut dyn Host,
    depth: usize,
) -> Result<(), BashError> {
    let count = line_count(arguments, 10);
    let byte_count = arguments
        .windows(2)
        .find(|pair| pair[0] == "-c")
        .and_then(|pair| pair[1].parse::<usize>().ok());
    let headers = sources.len() > 1;
    let mut bytes = Vec::new();
    let mut bytes_reservation: Option<MemoryReservation> = None;
    for (index, source) in sources.iter().enumerate() {
        if headers {
            if index > 0 {
                append_reserved_bytes(
                    &mut bytes,
                    b"\n",
                    &mut bytes_reservation,
                    host,
                    depth,
                    "text output memory limit reached",
                )?;
            }
            let label = if source.name == "-" {
                "standard input"
            } else {
                &source.name
            };
            for part in [b"==> ".as_slice(), label.as_bytes(), b" <==\n"] {
                append_reserved_bytes(
                    &mut bytes,
                    part,
                    &mut bytes_reservation,
                    host,
                    depth,
                    "text output memory limit reached",
                )?;
            }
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
            append_reserved_bytes(
                &mut bytes,
                &source.bytes[start..end],
                &mut bytes_reservation,
                host,
                depth,
                "text output memory limit reached",
            )?;
        } else {
            let skip = if name == "tail" {
                source
                    .bytes
                    .split_inclusive(|byte| *byte == b'\n')
                    .count()
                    .saturating_sub(count)
            } else {
                0
            };
            for line in source
                .bytes
                .split_inclusive(|byte| *byte == b'\n')
                .skip(skip)
                .take(count)
            {
                append_reserved_bytes(
                    &mut bytes,
                    line,
                    &mut bytes_reservation,
                    host,
                    depth,
                    "text output memory limit reached",
                )?;
            }
        }
    }
    let mut lines_reservation = None;
    append_lossy_lines(
        &bytes,
        &mut output.stdout,
        &mut lines_reservation,
        host,
        depth,
        "text output memory limit reached",
    )?;
    output.raw_stdout = Some(bytes);
    Ok(())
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

fn wc(
    arguments: &[String],
    sources: &[Source],
    output: &mut CommandOutput,
    host: &mut dyn Host,
    depth: usize,
) -> Result<(), BashError> {
    let selected = ["-l", "-w", "-c"]
        .into_iter()
        .find(|flag| arguments.iter().any(|argument| argument == flag));
    let named = sources.iter().any(|source| source.name != "-");
    let mut totals = [0_usize; 3];
    let mut output_reservation = None;
    for source in sources {
        let words = if let Ok(text) = std::str::from_utf8(&source.bytes) {
            text.split_whitespace().count()
        } else {
            let (text, _reservation) =
                decode_utf8_lossy_reserved(&source.bytes, host.memory_budget()).map_err(|_| {
                    host.record_resource_limit(
                        Engine::Bash,
                        depth,
                        "wc input memory limit reached",
                    );
                    BashError::Host(HostError::MemoryLimit)
                })?;
            text.split_whitespace().count()
        };
        let counts = [
            source.bytes.split(|byte| *byte == b'\n').count() - 1,
            words,
            source.bytes.len(),
        ];
        for (total, count) in totals.iter_mut().zip(counts) {
            *total += count;
        }
        append_wc_line(
            &mut output.stdout,
            &mut output_reservation,
            counts,
            named.then_some(source.name.as_str()),
            selected,
            host,
            depth,
        )?;
    }
    if sources.len() > 1 {
        append_wc_line(
            &mut output.stdout,
            &mut output_reservation,
            totals,
            named.then_some("total"),
            selected,
            host,
            depth,
        )?;
    }
    Ok(())
}

fn append_wc_line(
    output: &mut Vec<String>,
    reservation: &mut Option<MemoryReservation>,
    counts: [usize; 3],
    name: Option<&str>,
    selected: Option<&str>,
    host: &mut dyn Host,
    depth: usize,
) -> Result<(), BashError> {
    let values = counts.map(decimal);
    let mut parts = [""; 7];
    let mut length = 0;
    if let Some(selected) = selected {
        let index = match selected {
            "-l" => 0,
            "-w" => 1,
            _ => 2,
        };
        parts[length] = values[index].as_str();
        length += 1;
    } else {
        for (index, value) in values.iter().enumerate() {
            if index > 0 {
                parts[length] = " ";
                length += 1;
            }
            parts[length] = value.as_str();
            length += 1;
        }
    }
    if let Some(name) = name {
        parts[length] = " ";
        length += 1;
        parts[length] = name;
        length += 1;
    }
    append_output_line_parts(
        output,
        &parts[..length],
        reservation,
        host,
        depth,
        "wc output memory limit reached",
    )
}

struct Decimal {
    bytes: [u8; 20],
    start: usize,
}

impl Decimal {
    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes[self.start..]).expect("decimal digits are valid UTF-8")
    }
}

fn decimal(mut value: usize) -> Decimal {
    let mut bytes = [0; 20];
    let mut start = bytes.len();
    loop {
        start -= 1;
        bytes[start] =
            b'0' + u8::try_from(value % 10).expect("remainder of division by ten fits in a digit");
        value /= 10;
        if value == 0 {
            break;
        }
    }
    Decimal { bytes, start }
}
