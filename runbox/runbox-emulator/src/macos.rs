use emulator_core::{ArtifactKind, Engine, EventKind, Host, HostError, ProcessIntent, TraceEvent};
use regex::Regex;
use std::fmt::{self, Write};
use std::sync::LazyLock;

use crate::{Runbox, RunboxError};

struct XattrNode {
    path: String,
    visited: bool,
    _reservation: emulator_core::memory::MemoryReservation,
}

struct XattrOutput {
    bytes: Vec<u8>,
    reservation: emulator_core::memory::MemoryReservation,
}

struct XattrByteCount(usize);

impl Write for XattrByteCount {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        self.0 = self.0.checked_add(value.len()).ok_or(fmt::Error)?;
        Ok(())
    }
}

struct XattrByteWriter<'a>(&'a mut Vec<u8>);

impl Write for XattrByteWriter<'_> {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        self.0.extend_from_slice(value.as_bytes());
        Ok(())
    }
}

struct XattrExecution<'a> {
    operation: &'a str,
    name: &'a str,
    value: &'a [u8],
    current_directory: &'a str,
    hex: bool,
    long: bool,
    recursive: bool,
    depth: usize,
}

#[allow(clippy::struct_excessive_bools)]
struct XattrOptions<'a> {
    operation: &'a str,
    hex: bool,
    long: bool,
    recursive: bool,
    verbose: bool,
    name: &'a str,
    value: &'a str,
    paths: &'a [String],
}

static DO_SHELL_SCRIPT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)do\s+shell\s+script\s+["']([^"']+)["']"#)
        .expect("valid AppleScript shell regex")
});

fn xattr_arguments(args: &[String]) -> Option<XattrOptions<'_>> {
    let mut operation = "list";
    let mut hex = false;
    let mut long = false;
    let mut recursive = false;
    let mut verbose = false;
    let mut index = 0;
    while let Some(argument) = args.get(index) {
        if argument == "--" {
            index += 1;
            break;
        }
        let Some(options) = argument
            .strip_prefix('-')
            .filter(|options| !options.is_empty())
        else {
            break;
        };
        for option in options.chars() {
            let next = match option {
                'x' => {
                    hex = true;
                    continue;
                }
                'l' => {
                    long = true;
                    continue;
                }
                'r' => {
                    recursive = true;
                    continue;
                }
                'v' => {
                    verbose = true;
                    continue;
                }
                'p' => "print",
                'w' => "write",
                'd' => "delete",
                'c' => "clear",
                _ => return None,
            };
            if operation != "list" {
                return None;
            }
            operation = next;
        }
        index += 1;
    }
    if long && matches!(operation, "write" | "delete") {
        return None;
    }
    let (name, value, paths) = match (operation, &args[index..]) {
        ("list" | "clear", paths @ [_, ..]) => ("", "", paths),
        ("print" | "delete", [name, paths @ ..]) if !paths.is_empty() => (name.as_str(), "", paths),
        ("write", [name, value, paths @ ..]) if !paths.is_empty() => {
            (name.as_str(), value.as_str(), paths)
        }
        _ => return None,
    };
    Some(XattrOptions {
        operation,
        hex,
        long,
        recursive,
        verbose,
        name,
        value,
        paths,
    })
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn append_xattr_output(output: &mut Vec<u8>, value: &[u8], hex: bool) {
    if hex {
        const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
        for (index, byte) in value.iter().enumerate() {
            output.push(DIGITS[usize::from(byte >> 4)]);
            output.push(DIGITS[usize::from(byte & 0x0f)]);
            output.push(b' ');
            if index % 16 == 15 || index + 1 == value.len() {
                output.push(b'\n');
            }
        }
    } else {
        output.extend_from_slice(value);
        output.push(b'\n');
    }
}

fn write_xattr_hex_dump(output: &mut impl Write, value: &[u8]) -> fmt::Result {
    for (index, chunk) in value.chunks(16).enumerate() {
        write!(output, "{:08X}  ", index * 16)?;
        for byte in chunk {
            write!(output, "{byte:02X} ")?;
        }
        for _ in chunk.len()..16 {
            output.write_str("   ")?;
        }
        output.write_str(" |")?;
        for byte in chunk {
            let character = if (0x20..=0x7e).contains(byte) {
                char::from(*byte)
            } else {
                '.'
            };
            output.write_char(character)?;
        }
        output.write_str("|\n")?;
    }
    writeln!(output, "{:08X}", value.len())
}

impl Runbox {
    pub(crate) fn dispatch_macos_utility(
        &mut self,
        program: &str,
        intent: &ProcessIntent,
    ) -> Result<bool, RunboxError> {
        match program {
            "osascript" => self.emulate_osascript(intent)?,
            "launchctl" => self.emulate_launchctl(intent),
            "open" => self.emulate_open(intent),
            "chmod" => self.emulate_posix_chmod(intent)?,
            "base64" => self.emulate_posix_base64(intent)?,
            "sudo" | "nohup" | "setsid" | "timeout" => {
                self.emulate_posix_wrapper(program, intent)?;
            }
            "dscl" | "security" => self.emulate_macos_credential_utility(program, intent),
            "xattr" => self.emulate_xattr(intent)?,
            "spctl" | "defaults" | "scutil" => {
                self.host.emit(
                    TraceEvent::new(
                        intent.depth,
                        Engine::Runbox,
                        EventKind::Command,
                        format!("modeled macOS utility {program}"),
                    )
                    .with_data("arguments", intent.args.join(" ")),
                );
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    #[allow(clippy::too_many_lines)]
    fn emulate_xattr(&mut self, intent: &ProcessIntent) -> Result<(), RunboxError> {
        if let Some(frame) = self.process_frames.last_mut() {
            frame.stdin_consumed = Some(0);
        }
        let Some(XattrOptions {
            operation,
            hex,
            long,
            recursive,
            verbose,
            name,
            value,
            paths,
        }) = xattr_arguments(&intent.args)
        else {
            self.unsupported_executable(intent.depth, "xattr: options are not modeled");
            return Ok(());
        };
        if recursive || paths.len() > 1 {
            return self.xattr_multiple(
                intent,
                operation,
                name,
                value,
                paths,
                (hex, recursive, long),
            );
        }
        let path = &paths[0];
        let resolved = self.resolve_launch_access_path(&intent.current_directory, path);
        let mut output = XattrOutput {
            bytes: Vec::new(),
            reservation: self.reserve_xattr_memory(0, intent.depth)?,
        };
        let mut _memory_reservation = None;
        let result = match operation {
            "list" | "print" if long => self.xattr_long_read(
                operation,
                &resolved,
                verbose.then_some(path.as_str()),
                name,
                hex,
                &mut output,
                intent.depth,
            )?,
            "list" | "print" if verbose => self.xattr_recursive_read(
                operation,
                &resolved,
                path,
                name,
                hex,
                &mut output,
                intent.depth,
            )?,
            "list" => self.xattr_single_list(&resolved, &mut output, intent.depth)?,
            "print" => {
                match self
                    .host
                    .read_extended_attribute_accounted(&resolved, name, intent.depth)
                {
                    Ok(Some(value)) => {
                        let value = value.as_slice();
                        let output_length = if hex {
                            value
                                .len()
                                .checked_mul(3)
                                .and_then(|length| length.checked_add(value.len().div_ceil(16)))
                        } else {
                            value.len().checked_add(1)
                        };
                        self.reserve_xattr_output(&mut output, output_length, intent.depth)?;
                        append_xattr_output(&mut output.bytes, value, hex);
                        Ok(true)
                    }
                    Ok(None) => Ok(false),
                    Err(HostError::MemoryLimit) => return Err(HostError::MemoryLimit.into()),
                    Err(error) => Err(error),
                }
            }
            "write" => {
                let mut decoded = Vec::new();
                if hex {
                    let Some((bytes, reservation)) = self.decode_xattr_hex(value, intent.depth)?
                    else {
                        self.invalid_xattr_hex(intent.depth)?;
                        return Ok(());
                    };
                    decoded = bytes;
                    _memory_reservation = Some(reservation);
                }
                self.host.set_extended_attribute(
                    &resolved,
                    name,
                    if hex { &decoded } else { value.as_bytes() },
                    Engine::Runbox,
                    intent.depth,
                )
            }
            "delete" => {
                self.host
                    .remove_extended_attribute(&resolved, name, Engine::Runbox, intent.depth)
            }
            "clear" => self.clear_xattrs(&resolved, intent.depth),
            _ => unreachable!("xattr operation was parsed"),
        };
        self.finish_single_xattr(&output.bytes, result, path, intent.depth)
    }

    fn finish_single_xattr(
        &mut self,
        output: &[u8],
        result: Result<bool, HostError>,
        path: &str,
        depth: usize,
    ) -> Result<(), RunboxError> {
        let mut errors = XattrOutput {
            bytes: Vec::new(),
            reservation: self.reserve_xattr_memory(0, depth)?,
        };
        match result {
            Ok(true) => {}
            Ok(false) => self.append_xattr_error(
                &mut errors,
                format_args!("xattr: {path}: file or attribute not found"),
                depth,
            )?,
            Err(HostError::MemoryLimit) => return Err(HostError::MemoryLimit.into()),
            Err(error) => {
                self.append_xattr_error(
                    &mut errors,
                    format_args!("xattr: {path}: {error}"),
                    depth,
                )?;
            }
        }
        self.finish_xattr(output, &errors.bytes, depth);
        self.host.check_analysis_limit()?;
        Ok(())
    }

    fn xattr_single_list(
        &mut self,
        path: &str,
        output: &mut XattrOutput,
        depth: usize,
    ) -> Result<Result<bool, HostError>, RunboxError> {
        let names = match self.host.list_extended_attributes_accounted(path, depth) {
            Ok(Some(names)) => names,
            Ok(None) => return Ok(Ok(false)),
            Err(HostError::MemoryLimit) => return Err(HostError::MemoryLimit.into()),
            Err(error) => return Ok(Err(error)),
        };
        for name in names.as_slice() {
            self.reserve_xattr_output(output, name.len().checked_add(1), depth)?;
            output.bytes.extend_from_slice(name.as_bytes());
            output.bytes.push(b'\n');
        }
        Ok(Ok(true))
    }

    fn finish_xattr(&mut self, stdout: &[u8], errors: &[u8], depth: usize) {
        let code = i32::from(!errors.is_empty());
        self.record_process_result_with_stream_bytes(&[], Some(stdout), &[], Some(errors), code);
        for line in String::from_utf8_lossy(stdout).lines() {
            self.host.emit(
                TraceEvent::new(depth, Engine::Runbox, EventKind::Output, line)
                    .with_data("stream", "stdout")
                    .with_data("exit_code", code.to_string()),
            );
        }
        for line in String::from_utf8_lossy(errors).lines() {
            self.host.emit(
                TraceEvent::new(depth, Engine::Runbox, EventKind::Output, line)
                    .with_data("stream", "stderr")
                    .with_data("exit_code", code.to_string()),
            );
        }
    }

    fn append_xattr_error(
        &mut self,
        output: &mut XattrOutput,
        message: fmt::Arguments<'_>,
        depth: usize,
    ) -> Result<(), RunboxError> {
        let mut count = XattrByteCount(0);
        fmt::write(&mut count, message).map_err(|_| self.xattr_memory_error(depth))?;
        self.reserve_xattr_output(output, count.0.checked_add(1), depth)?;
        fmt::write(&mut XattrByteWriter(&mut output.bytes), message)
            .expect("writing to a reserved byte buffer cannot fail");
        output.bytes.push(b'\n');
        Ok(())
    }

    fn invalid_xattr_hex(&mut self, depth: usize) -> Result<(), RunboxError> {
        let mut errors = XattrOutput {
            bytes: Vec::new(),
            reservation: self.reserve_xattr_memory(0, depth)?,
        };
        self.append_xattr_error(
            &mut errors,
            format_args!("xattr: invalid hexadecimal value"),
            depth,
        )?;
        self.finish_xattr(&[], &errors.bytes, depth);
        Ok(())
    }

    fn clear_xattrs(&mut self, path: &str, depth: usize) -> Result<bool, HostError> {
        let Some(names) = self.host.list_extended_attributes_accounted(path, depth)? else {
            return Ok(false);
        };
        for name in names.as_slice() {
            self.host
                .remove_extended_attribute(path, name, Engine::Runbox, depth)?;
        }
        Ok(true)
    }

    fn xattr_memory_error(&mut self, depth: usize) -> RunboxError {
        self.host.record_resource_limit(
            Engine::Runbox,
            depth,
            "extended attribute operation exceeds accounted memory limit",
        );
        HostError::MemoryLimit.into()
    }

    fn decode_xattr_hex(
        &mut self,
        value: &str,
        depth: usize,
    ) -> Result<Option<(Vec<u8>, emulator_core::memory::MemoryReservation)>, RunboxError> {
        let digits = value.bytes().filter(|byte| !byte.is_ascii_whitespace());
        let count = digits.clone().count();
        if count % 2 != 0 || !digits.clone().all(|byte| hex_nibble(byte).is_some()) {
            return Ok(None);
        }
        let length = count / 2;
        if length > self.host.limits().max_artifact_bytes {
            self.host.record_resource_limit(
                Engine::Runbox,
                depth,
                "extended attribute exceeds virtual file budget",
            );
            return Err(HostError::DiskFull.into());
        }
        let reservation = self.reserve_xattr_memory(length, depth)?;
        let mut decoded = Vec::new();
        if decoded.try_reserve_exact(length).is_err() {
            return Err(self.xattr_memory_error(depth));
        }
        let mut digits = digits;
        while let (Some(high), Some(low)) = (digits.next(), digits.next()) {
            decoded.push(
                (hex_nibble(high).expect("validated hexadecimal digit") << 4)
                    | hex_nibble(low).expect("validated hexadecimal digit"),
            );
        }
        Ok(Some((decoded, reservation)))
    }

    fn xattr_multiple(
        &mut self,
        intent: &ProcessIntent,
        operation: &str,
        name: &str,
        value: &str,
        paths: &[String],
        flags: (bool, bool, bool),
    ) -> Result<(), RunboxError> {
        let (hex, recursive, long) = flags;
        let mut decoded = Vec::new();
        let mut _value_reservation = None;
        if hex && operation == "write" {
            let Some((bytes, reservation)) = self.decode_xattr_hex(value, intent.depth)? else {
                self.invalid_xattr_hex(intent.depth)?;
                return Ok(());
            };
            decoded = bytes;
            _value_reservation = Some(reservation);
        }
        let value = if hex && operation == "write" {
            decoded.as_slice()
        } else {
            value.as_bytes()
        };
        let mut errors = XattrOutput {
            bytes: Vec::new(),
            reservation: self.reserve_xattr_memory(0, intent.depth)?,
        };
        let mut output = XattrOutput {
            bytes: Vec::new(),
            reservation: self.reserve_xattr_memory(0, intent.depth)?,
        };
        let execution = XattrExecution {
            operation,
            name,
            value,
            current_directory: &intent.current_directory,
            hex,
            long,
            recursive,
            depth: intent.depth,
        };
        for path in paths {
            self.xattr_run_root(&execution, path, &mut output, &mut errors)?;
        }
        self.finish_xattr(&output.bytes, &errors.bytes, intent.depth);
        Ok(())
    }

    fn xattr_run_root(
        &mut self,
        execution: &XattrExecution<'_>,
        path: &str,
        output: &mut XattrOutput,
        errors: &mut XattrOutput,
    ) -> Result<(), RunboxError> {
        let Some((root, root_is_link)) = self.xattr_root(execution, path, errors)? else {
            return Ok(());
        };
        let mut pending = Vec::new();
        self.queue_xattr_node(
            &mut pending,
            &root,
            !execution.recursive || root_is_link,
            execution.depth,
        )?;
        while let Some(node) = pending.pop() {
            self.host
                .consume_step(Engine::Runbox, execution.depth, "traversing xattr paths")?;
            if !node.visited && self.host.directory_exists(&node.path) {
                self.xattr_queue_directory(&node.path, &mut pending, errors, execution.depth)?;
                continue;
            }
            let result = match execution.operation {
                "write" => self.host.set_extended_attribute(
                    &node.path,
                    execution.name,
                    execution.value,
                    Engine::Runbox,
                    execution.depth,
                ),
                "delete" => self.host.remove_extended_attribute(
                    &node.path,
                    execution.name,
                    Engine::Runbox,
                    execution.depth,
                ),
                "clear" => self.clear_xattrs(&node.path, execution.depth),
                "list" | "print" => {
                    let display = if node.path == root {
                        path.to_owned()
                    } else {
                        let suffix = node.path.strip_prefix(&root).expect("path is under root");
                        format!(
                            "{}/{}",
                            path.trim_end_matches('/'),
                            suffix.trim_start_matches('/')
                        )
                    };
                    if execution.long {
                        self.xattr_long_read(
                            execution.operation,
                            &node.path,
                            Some(&display),
                            execution.name,
                            execution.hex,
                            output,
                            execution.depth,
                        )?
                    } else {
                        self.xattr_recursive_read(
                            execution.operation,
                            &node.path,
                            &display,
                            execution.name,
                            execution.hex,
                            output,
                            execution.depth,
                        )?
                    }
                }
                _ => unreachable!("recursive xattr operation was parsed"),
            };
            match result {
                Ok(true) => {}
                Ok(false) => {
                    self.append_xattr_error(
                        errors,
                        format_args!("xattr: {}: file or attribute not found", node.path),
                        execution.depth,
                    )?;
                }
                Err(HostError::MemoryLimit) => return Err(HostError::MemoryLimit.into()),
                Err(error) => self.append_xattr_error(
                    errors,
                    format_args!("xattr: {}: {error}", node.path),
                    execution.depth,
                )?,
            }
            self.host.check_analysis_limit()?;
        }
        Ok(())
    }

    fn xattr_root(
        &mut self,
        execution: &XattrExecution<'_>,
        path: &str,
        errors: &mut XattrOutput,
    ) -> Result<Option<(String, bool)>, RunboxError> {
        let root = self.resolve_launch_access_path(execution.current_directory, path);
        if let Err(error) = self.host.check_path_search(&root) {
            self.append_xattr_error(
                errors,
                format_args!("xattr: {path}: {error}"),
                execution.depth,
            )?;
            return Ok(None);
        }
        let root_is_link = !path.ends_with('/') && self.host.is_symbolic_link(&root);
        let root = if root_is_link {
            emulator_core::normalize_posix_path(&root)
        } else {
            match self.host.resolve_symbolic_links(&root) {
                Ok(root) => emulator_core::normalize_posix_path(&root),
                Err(error) => {
                    self.append_xattr_error(
                        errors,
                        format_args!("xattr: {path}: {error}"),
                        execution.depth,
                    )?;
                    return Ok(None);
                }
            }
        };
        Ok(Some((root, root_is_link)))
    }

    #[allow(clippy::too_many_arguments)]
    fn xattr_long_read(
        &mut self,
        operation: &str,
        target: &str,
        display: Option<&str>,
        name: &str,
        hex: bool,
        output: &mut XattrOutput,
        depth: usize,
    ) -> Result<Result<bool, HostError>, RunboxError> {
        if operation == "list" {
            let names = match self.host.list_extended_attributes_accounted(target, depth) {
                Ok(Some(names)) => names,
                Ok(None) => return Ok(Ok(false)),
                Err(HostError::MemoryLimit) => return Err(HostError::MemoryLimit.into()),
                Err(error) => return Ok(Err(error)),
            };
            for name in names.as_slice() {
                match self.xattr_long_value(target, display, name, hex, output, depth)? {
                    Ok(true) => {}
                    result => return Ok(result),
                }
            }
            Ok(Ok(true))
        } else {
            self.xattr_long_value(target, display, name, hex, output, depth)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn xattr_long_value(
        &mut self,
        target: &str,
        display: Option<&str>,
        name: &str,
        hex: bool,
        output: &mut XattrOutput,
        depth: usize,
    ) -> Result<Result<bool, HostError>, RunboxError> {
        let value = match self
            .host
            .read_extended_attribute_accounted(target, name, depth)
        {
            Ok(Some(value)) => value,
            Ok(None) => return Ok(Ok(false)),
            Err(HostError::MemoryLimit) => return Err(HostError::MemoryLimit.into()),
            Err(error) => return Ok(Err(error)),
        };
        let value = value.as_slice();
        let mut count = XattrByteCount(0);
        if hex {
            write_xattr_hex_dump(&mut count, value).map_err(|_| self.xattr_memory_error(depth))?;
        } else {
            count.0 = value
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(value.len());
            count.0 = count
                .0
                .checked_add(1)
                .ok_or_else(|| self.xattr_memory_error(depth))?;
        }
        let length = count
            .0
            .checked_add(name.len())
            .and_then(|n| n.checked_add(2))
            .and_then(|n| {
                display.map_or(Some(n), |path| n.checked_add(path.len())?.checked_add(2))
            });
        self.reserve_xattr_output(output, length, depth)?;
        if let Some(path) = display {
            output.bytes.extend_from_slice(path.as_bytes());
            output.bytes.extend_from_slice(b": ");
        }
        output.bytes.extend_from_slice(name.as_bytes());
        output.bytes.push(b':');
        if hex {
            output.bytes.push(b'\n');
            write_xattr_hex_dump(&mut XattrByteWriter(&mut output.bytes), value)
                .expect("writing to a reserved byte buffer cannot fail");
        } else {
            output.bytes.push(b' ');
            let end = value
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(value.len());
            output.bytes.extend_from_slice(&value[..end]);
            output.bytes.push(b'\n');
        }
        Ok(Ok(true))
    }

    #[allow(clippy::too_many_arguments)]
    fn xattr_recursive_read(
        &mut self,
        operation: &str,
        target: &str,
        display: &str,
        name: &str,
        hex: bool,
        output: &mut XattrOutput,
        depth: usize,
    ) -> Result<Result<bool, HostError>, RunboxError> {
        if operation == "list" {
            let names = match self.host.list_extended_attributes_accounted(target, depth) {
                Ok(Some(names)) => names,
                Ok(None) => return Ok(Ok(false)),
                Err(HostError::MemoryLimit) => return Err(HostError::MemoryLimit.into()),
                Err(error) => return Ok(Err(error)),
            };
            for name in names.as_slice() {
                let length = display
                    .len()
                    .checked_add(name.len())
                    .and_then(|n| n.checked_add(3));
                self.reserve_xattr_output(output, length, depth)?;
                output.bytes.extend_from_slice(display.as_bytes());
                output.bytes.extend_from_slice(b": ");
                output.bytes.extend_from_slice(name.as_bytes());
                output.bytes.push(b'\n');
            }
            return Ok(Ok(true));
        }
        let value = match self
            .host
            .read_extended_attribute_accounted(target, name, depth)
        {
            Ok(Some(value)) => value,
            Ok(None) => return Ok(Ok(false)),
            Err(HostError::MemoryLimit) => return Err(HostError::MemoryLimit.into()),
            Err(error) => return Ok(Err(error)),
        };
        let value = value.as_slice();
        let length = if hex {
            value
                .len()
                .checked_mul(3)
                .and_then(|n| n.checked_add(value.len().div_ceil(16)))
        } else {
            value.len().checked_add(1)
        }
        .and_then(|n| n.checked_add(display.len()))
        .and_then(|n| n.checked_add(if hex { 3 } else { 2 }));
        self.reserve_xattr_output(output, length, depth)?;
        output.bytes.extend_from_slice(display.as_bytes());
        output.bytes.extend_from_slice(b": ");
        if hex {
            output.bytes.push(b'\n');
        }
        append_xattr_output(&mut output.bytes, value, hex);
        Ok(Ok(true))
    }

    fn reserve_xattr_output(
        &mut self,
        output: &mut XattrOutput,
        additional: Option<usize>,
        depth: usize,
    ) -> Result<(), RunboxError> {
        let Some(additional) = additional else {
            return Err(self.xattr_memory_error(depth));
        };
        if output
            .bytes
            .len()
            .checked_add(additional)
            .is_none_or(|length| length > self.host.limits().max_total_artifact_bytes)
        {
            self.host.record_resource_limit(
                Engine::Runbox,
                depth,
                "xattr output byte limit reached",
            );
            return Err(HostError::OutputLimit.into());
        }
        let accounted = additional
            .checked_mul(2)
            .ok_or_else(|| self.xattr_memory_error(depth))?;
        output
            .reservation
            .grow(accounted)
            .map_err(|_| self.xattr_memory_error(depth))?;
        output
            .bytes
            .try_reserve_exact(additional)
            .map_err(|_| self.xattr_memory_error(depth))?;
        Ok(())
    }

    fn xattr_queue_directory(
        &mut self,
        directory: &str,
        pending: &mut Vec<XattrNode>,
        errors: &mut XattrOutput,
        depth: usize,
    ) -> Result<(), RunboxError> {
        let accessible = match self.host.access_directory_for_read(directory, true) {
            Ok(true) => true,
            Ok(false) => self
                .append_xattr_error(
                    errors,
                    format_args!("xattr: {directory}: directory not found"),
                    depth,
                )
                .map(|()| false)?,
            Err(error) => {
                self.append_xattr_error(
                    errors,
                    format_args!("xattr: {directory}: {error}"),
                    depth,
                )?;
                false
            }
        };
        self.queue_xattr_node(pending, directory, true, depth)?;
        if accessible {
            let first_child = pending.len();
            let mut directory_count = 0;
            let mut file_count = 0;
            let result = (|| {
                let budget = self
                    .host
                    .memory_budget()
                    .expect("virtual hosts provide a memory budget");
                for child in self.host.direct_virtual_directory_paths(directory) {
                    Self::queue_xattr_node_with_budget(pending, child, false, budget)?;
                    directory_count += 1;
                }
                for child in self.host.direct_virtual_file_paths(directory) {
                    Self::queue_xattr_node_with_budget(pending, child, false, budget)?;
                    file_count += 1;
                }
                for child in self.host.direct_virtual_symbolic_link_paths(directory) {
                    Self::queue_xattr_node_with_budget(pending, child, true, budget)?;
                }
                Ok::<(), ()>(())
            })();
            result.map_err(|()| self.xattr_memory_error(depth))?;
            pending[first_child..].sort_unstable_by(|a, b| b.path.cmp(&a.path));
            self.host.emit(
                TraceEvent::new(
                    depth,
                    Engine::Runbox,
                    EventKind::FileRead,
                    format!("listed virtual directories under {directory}"),
                )
                .with_data("count", directory_count.to_string())
                .with_data("entry_type", "directory"),
            );
            self.host.emit(
                TraceEvent::new(
                    depth,
                    Engine::Runbox,
                    EventKind::FileRead,
                    format!("listed virtual files under {directory}"),
                )
                .with_data("count", file_count.to_string()),
            );
        }
        Ok(())
    }

    fn queue_xattr_node(
        &mut self,
        pending: &mut Vec<XattrNode>,
        path: &str,
        visited: bool,
        depth: usize,
    ) -> Result<(), RunboxError> {
        let result = Self::queue_xattr_node_with_budget(
            pending,
            path,
            visited,
            self.host
                .memory_budget()
                .expect("virtual hosts provide a memory budget"),
        );
        result.map_err(|()| self.xattr_memory_error(depth))
    }

    fn queue_xattr_node_with_budget(
        pending: &mut Vec<XattrNode>,
        path: &str,
        visited: bool,
        budget: &emulator_core::memory::MemoryBudget,
    ) -> Result<(), ()> {
        let bytes = path
            .len()
            .checked_add(std::mem::size_of::<XattrNode>())
            .ok_or(())?;
        let reservation = budget.reserve(bytes).map_err(|_| ())?;
        pending.try_reserve(1).map_err(|_| ())?;
        let mut owned_path = String::new();
        owned_path.try_reserve_exact(path.len()).map_err(|_| ())?;
        owned_path.push_str(path);
        pending.push(XattrNode {
            path: owned_path,
            visited,
            _reservation: reservation,
        });
        Ok(())
    }

    fn reserve_xattr_memory(
        &mut self,
        bytes: usize,
        depth: usize,
    ) -> Result<emulator_core::memory::MemoryReservation, RunboxError> {
        self.host
            .memory_budget()
            .expect("virtual hosts provide a memory budget")
            .reserve(bytes)
            .map_err(|_| self.xattr_memory_error(depth))
    }

    fn emulate_osascript(&mut self, intent: &ProcessIntent) -> Result<(), RunboxError> {
        let script = intent
            .args
            .windows(2)
            .filter(|pair| pair[0] == "-e")
            .map(|pair| pair[1].as_str())
            .collect::<Vec<_>>()
            .join("\n");
        if !script.is_empty() {
            self.host.add_artifact(
                ArtifactKind::Script,
                "osascript.applescript",
                "text/x-applescript",
                script.as_bytes(),
                intent.depth,
            );
            self.host.check_analysis_limit()?;
            self.record_urls(&script, "osascript", intent.depth);
            for captures in DO_SHELL_SCRIPT_RE.captures_iter(&script) {
                let command = captures.get(1).map_or("", |capture| capture.as_str());
                self.process_intent(ProcessIntent {
                    program: "bash".into(),
                    args: vec!["-c".into(), command.into()],
                    command_line: format!("bash -c {command:?}"),
                    origin: "AppleScript do shell script".into(),
                    depth: intent.depth + 1,
                    stdin: Vec::new(),
                    current_directory: intent.current_directory.clone(),
                    causes: intent.causes.clone(),
                })?;
            }
        }
        self.host.emit(
            TraceEvent::new(
                intent.depth,
                Engine::Runbox,
                EventKind::Command,
                "modeled osascript execution",
            )
            .with_data("script_bytes", script.len().to_string()),
        );
        Ok(())
    }

    fn emulate_launchctl(&mut self, intent: &ProcessIntent) {
        let action = intent.args.first().map_or("", String::as_str);
        self.host.emit(
            TraceEvent::new(
                intent.depth,
                Engine::Runbox,
                EventKind::Persistence,
                format!("modeled launchctl {action}"),
            )
            .with_data("arguments", intent.args.join(" "))
            .with_data("persistence_kind", "macos_launchd"),
        );
        self.record_urls(&intent.command_line, "launchctl arguments", intent.depth);
    }

    fn emulate_open(&mut self, intent: &ProcessIntent) {
        self.record_urls(&intent.command_line, "macOS open", intent.depth);
        self.host.emit(
            TraceEvent::new(
                intent.depth,
                Engine::Runbox,
                EventKind::Command,
                "modeled macOS open request",
            )
            .with_data("arguments", intent.args.join(" ")),
        );
    }

    fn emulate_macos_credential_utility(&mut self, program: &str, intent: &ProcessIntent) {
        self.host.emit(
            TraceEvent::new(
                intent.depth,
                Engine::Runbox,
                EventKind::Command,
                format!("modeled macOS credential utility {program}"),
            )
            .with_data(
                "operation",
                intent.args.first().cloned().unwrap_or_default(),
            )
            .with_data("credential_access", "true")
            .with_data("exit_code", "0"),
        );
    }
}
