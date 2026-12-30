use crate::parser::ParsedSource;
use crate::provider_paths::Provider;
use crate::syntax::{find_switch, named_or_positional};
use crate::transforms::{
    decode_ascii, decode_utf16_be, decode_utf16_le, decode_utf32_be, decode_utf32_le, decode_utf8,
    encode_utf16_be, encode_utf16_le, encode_utf32_be, encode_utf32_le,
};
use crate::{Engine, Host, PowerShellEmulator, PowerShellError, Value};
use emulator_core::{EventKind, HostError, TraceEvent};

pub(crate) enum ContentDispatch {
    NotHandled,
    Handled(Option<Value>),
}

#[derive(Clone, Copy)]
enum TextEncoding {
    Ascii,
    Utf8,
    Utf8Bom,
    Utf16Le,
    Utf16Be,
    Utf32Le,
    Utf32Be,
}

impl PowerShellEmulator {
    pub(crate) fn execute_content_command(
        &mut self,
        parser: &ParsedSource,
        command: &str,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<ContentDispatch, PowerShellError> {
        match command {
            "set-content" | "add-content" | "out-file" => {
                let append =
                    command == "add-content" || find_switch(arguments, "-append").is_some();
                let path_expression =
                    named_or_positional(arguments, &["-path", "-literalpath", "-filepath"], 0)
                        .unwrap_or_default();
                let value_expression =
                    named_or_positional(arguments, &["-value", "-inputobject"], 1);
                let path = self.eval_content_path(parser, path_expression, host, depth)?;
                let target = self.resolve_provider_path(&path);
                let value = if let Some(expression) = value_expression {
                    self.eval_expression(parser, expression, host, depth)?
                } else {
                    self.variables.get("input").cloned().unwrap_or(Value::Null)
                };
                let no_newline = find_switch(arguments, "-nonewline").is_some();
                let text = content_records(&value, no_newline);
                let explicit_encoding = named_or_positional(arguments, &["-encoding"], usize::MAX);
                let encoding = parse_encoding(
                    explicit_encoding,
                    if command == "out-file" {
                        TextEncoding::Utf16Le
                    } else {
                        TextEncoding::Utf8
                    },
                );
                let stream = named_or_positional(arguments, &["-stream"], usize::MAX)
                    .map(|expression| self.eval_content_path(parser, expression, host, depth))
                    .transpose()?;
                let stream = stream.filter(|name| {
                    command == "out-file"
                        || target.provider != Provider::FileSystem
                        || !is_default_stream(host, name)
                });
                let result = if let Some(name) = stream {
                    if command == "out-file" || target.provider != Provider::FileSystem {
                        Err(HostError::UnsupportedOperation)
                    } else {
                        write_content_stream(
                            host,
                            &target.path,
                            &name,
                            &text,
                            encoding,
                            append,
                            depth,
                        )
                    }
                } else {
                    (|| {
                        let include_preamble = if append {
                            append_needs_preamble(host, &target.path, depth)?
                        } else {
                            true
                        };
                        let bytes = encode_text(&text, encoding, include_preamble);
                        host.write_file(&target.path, &bytes, append, Engine::PowerShell, depth)
                    })()
                };
                self.handle_content_write_result(
                    result,
                    command,
                    &target.path,
                    arguments,
                    host,
                    depth,
                )?;
                Ok(ContentDispatch::Handled(Some(Value::Null)))
            }
            "get-content" => {
                let path_expression = named_or_positional(arguments, &["-path", "-literalpath"], 0)
                    .unwrap_or_default();
                let path = self.eval_content_path(parser, path_expression, host, depth)?;
                let target = self.resolve_provider_path(&path);
                let explicit_encoding = named_or_positional(arguments, &["-encoding"], usize::MAX);
                let content = self.read_content_input(parser, &target, arguments, host, depth)?;
                let (bytes, _reservation) =
                    content.map_or((None, None), |(bytes, guard)| (Some(bytes), guard));
                let value = bytes.map_or(Value::Null, |bytes| {
                    content_value(&bytes, explicit_encoding, arguments)
                });
                Ok(ContentDispatch::Handled(Some(value)))
            }
            _ => Ok(ContentDispatch::NotHandled),
        }
    }

    pub(crate) fn write_redirected_output(
        &mut self,
        parser: &ParsedSource,
        path: &str,
        values: &[Value],
        append: bool,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<(), PowerShellError> {
        let path = self.eval_content_path(parser, path, host, depth)?;
        let target = self.resolve_provider_path(&path);
        let text = if values.is_empty() {
            String::new()
        } else {
            content_records(&Value::Array(values.to_vec()), false)
        };
        let include_preamble = if append {
            append_needs_preamble(host, &target.path, depth)?
        } else {
            true
        };
        let bytes = encode_text(&text, TextEncoding::Utf16Le, include_preamble);
        host.write_file(&target.path, &bytes, append, Engine::PowerShell, depth)?;
        Ok(())
    }

    fn eval_content_path(
        &mut self,
        parser: &ParsedSource,
        path: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<String, PowerShellError> {
        if path.starts_with(['$', '\'', '"', '(']) {
            self.eval_expression(parser, path, host, depth)
                .map(|value| value.as_string())
        } else {
            Ok(path.into())
        }
    }

    pub(crate) fn read_content_file(
        &mut self,
        command: &str,
        path: &str,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Vec<u8>>, PowerShellError> {
        let reason = match host.try_read_file(path, Engine::PowerShell, depth) {
            Ok(Some(bytes)) => return Ok(Some(bytes)),
            Ok(None) => "path not found",
            Err(HostError::AccessDenied) => "access denied",
            Err(HostError::NotDirectory) => "path component is not a directory",
            Err(error) => return Err(error.into()),
        };
        self.file_operation_error(
            format!("{command}: {reason}: {path}"),
            arguments,
            host,
            depth,
        )?;
        Ok(None)
    }

    fn read_content_input(
        &mut self,
        parser: &ParsedSource,
        target: &crate::provider_paths::ProviderPath,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<emulator_core::ReservedAlternateStreamRead>, PowerShellError> {
        if let Some(expression) = named_or_positional(arguments, &["-stream"], usize::MAX) {
            let name = self.eval_content_path(parser, expression, host, depth)?;
            if target.provider != Provider::FileSystem {
                self.file_operation_error(
                    format!("Get-Content: named streams unsupported: {}", target.path),
                    arguments,
                    host,
                    depth,
                )?;
                Ok(None)
            } else if is_default_stream(host, &name) {
                Ok(self
                    .read_content_file("Get-Content", &target.path, arguments, host, depth)?
                    .map(|bytes| (bytes, None)))
            } else {
                self.read_content_stream(&target.path, &name, arguments, host, depth)
            }
        } else {
            Ok(self
                .read_content_file("Get-Content", &target.path, arguments, host, depth)?
                .map(|bytes| (bytes, None)))
        }
    }

    fn read_content_stream(
        &mut self,
        path: &str,
        name: &str,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<emulator_core::ReservedAlternateStreamRead>, PowerShellError> {
        let reason = match host.read_alternate_stream_reserved(path, name, depth) {
            Ok(Some(bytes)) => return Ok(Some(bytes)),
            Ok(None) | Err(HostError::NotFound) => "stream or path not found",
            Err(HostError::AccessDenied) => "access denied",
            Err(HostError::NotDirectory) => "path component is not a directory",
            Err(HostError::InvalidAlternateStreamName) => "invalid stream name",
            Err(HostError::UnsupportedPlatform | HostError::UnsupportedOperation) => {
                "named streams unsupported"
            }
            Err(error) => return Err(error.into()),
        };
        self.file_operation_error(
            format!("Get-Content: {reason}: {path}:{name}"),
            arguments,
            host,
            depth,
        )?;
        Ok(None)
    }

    pub(crate) fn file_operation_error(
        &mut self,
        message: String,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<(), PowerShellError> {
        let action = named_or_positional(arguments, &["-erroraction", "-ea"], usize::MAX)
            .unwrap_or("Continue")
            .trim_matches(['\'', '"']);
        if action.eq_ignore_ascii_case("stop") {
            return Err(PowerShellError::Evaluation(message));
        }
        self.variables.insert("?".into(), Value::Bool(false));
        if !action.eq_ignore_ascii_case("ignore") {
            let errors = self
                .variables
                .entry("error".into())
                .or_insert_with(|| Value::Array(Vec::new()));
            if let Value::Array(errors) = errors {
                errors.insert(0, Value::String(message.clone()));
            }
        }
        if !action.eq_ignore_ascii_case("silentlycontinue")
            && !action.eq_ignore_ascii_case("ignore")
        {
            self.error_output
                .push(crate::StderrEntry::line(message.clone()));
            host.emit(
                TraceEvent::new(depth, Engine::PowerShell, EventKind::Output, message)
                    .with_data("stream", "stderr"),
            );
        }
        Ok(())
    }

    fn handle_content_write_result(
        &mut self,
        result: Result<(), HostError>,
        command: &str,
        path: &str,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<(), PowerShellError> {
        let reason = match result {
            Ok(()) => return Ok(()),
            Err(HostError::NotFound) => "path not found",
            Err(HostError::AccessDenied) => "access denied",
            Err(HostError::NotDirectory) => "path component is not a directory",
            Err(HostError::InvalidAlternateStreamName) => "invalid stream name",
            Err(HostError::UnsupportedPlatform | HostError::UnsupportedOperation) => {
                "named streams unsupported"
            }
            Err(error) => return Err(error.into()),
        };
        self.file_operation_error(
            format!("{command}: {reason}: {path}"),
            arguments,
            host,
            depth,
        )
    }
}

pub(crate) fn is_default_stream(host: &dyn Host, name: &str) -> bool {
    host.platform() == emulator_core::HostPlatform::Windows && name.eq_ignore_ascii_case(":$DATA")
}

fn append_needs_preamble(host: &mut dyn Host, path: &str, depth: usize) -> Result<bool, HostError> {
    match host.try_read_file(path, Engine::PowerShell, depth) {
        Ok(Some(bytes)) => Ok(bytes.is_empty()),
        Ok(None) | Err(HostError::AccessDenied) => {
            Ok(host.virtual_file_size(path).is_none_or(|size| size == 0))
        }
        Err(error) => Err(error),
    }
}

fn content_value(bytes: &[u8], explicit_encoding: Option<&str>, arguments: &[String]) -> Value {
    let encoding = explicit_encoding.map(|value| parse_encoding(Some(value), TextEncoding::Utf8));
    let text = decode_text(bytes, encoding);
    if find_switch(arguments, "-raw").is_some() {
        return Value::String(text);
    }
    let mut records =
        if let Some(delimiter) = named_or_positional(arguments, &["-delimiter"], usize::MAX) {
            split_with_delimiter(&text, delimiter.trim_matches(['\'', '"']))
        } else {
            text.lines().map(str::to_owned).collect()
        };
    if let Some(total) = numeric_argument(arguments, "-totalcount") {
        records.truncate(total);
    }
    if let Some(tail) = numeric_argument(arguments, "-tail") {
        records = records.split_off(records.len().saturating_sub(tail));
    }
    Value::Array(records.into_iter().map(Value::String).collect())
}

fn write_content_stream(
    host: &mut dyn Host,
    path: &str,
    name: &str,
    text: &str,
    encoding: TextEncoding,
    append: bool,
    depth: usize,
) -> Result<(), HostError> {
    let (mut previous, mut previous_reservation) = if append {
        host.read_alternate_stream_reserved(path, name, depth)?
            .unwrap_or_default()
    } else {
        (Vec::new(), None)
    };
    let bytes = encode_text(text, encoding, !append || previous.is_empty());
    let _bytes_reservation = reserve_stream_memory(host, bytes.capacity(), depth)?;
    if !append {
        return host
            .set_alternate_stream(path, name, &bytes, Engine::PowerShell, depth)?
            .then_some(())
            .ok_or(HostError::NotFound);
    }
    let length = previous
        .len()
        .checked_add(bytes.len())
        .ok_or(HostError::DiskFull)?;
    if length > host.limits().max_artifact_bytes {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "alternate stream exceeds artifact limit",
        );
        return Err(HostError::DiskFull);
    }
    if previous_reservation.is_none() {
        previous_reservation = reserve_stream_memory(host, previous.capacity(), depth)?;
    }
    let old_capacity = previous.capacity();
    let growth = length.saturating_sub(old_capacity);
    if let Some(reservation) = &mut previous_reservation {
        reservation.grow(growth).map_err(|_| {
            host.record_resource_limit(
                Engine::PowerShell,
                depth,
                "alternate stream write memory limit reached",
            );
            HostError::MemoryLimit
        })?;
    }
    previous.try_reserve_exact(bytes.len()).map_err(|_| {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "alternate stream write memory limit reached",
        );
        HostError::MemoryLimit
    })?;
    if let Some(reservation) = &mut previous_reservation {
        reservation
            .grow(previous.capacity().saturating_sub(old_capacity + growth))
            .map_err(|_| {
                host.record_resource_limit(
                    Engine::PowerShell,
                    depth,
                    "alternate stream write memory limit reached",
                );
                HostError::MemoryLimit
            })?;
    }
    previous.extend_from_slice(&bytes);
    host.set_alternate_stream(path, name, &previous, Engine::PowerShell, depth)?
        .then_some(())
        .ok_or(HostError::NotFound)
}

fn reserve_stream_memory(
    host: &mut dyn Host,
    bytes: usize,
    depth: usize,
) -> Result<Option<emulator_core::memory::MemoryReservation>, HostError> {
    let result = host
        .memory_budget()
        .map(|budget| budget.reserve(bytes))
        .transpose();
    result.map_err(|_| {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "alternate stream write memory limit reached",
        );
        HostError::MemoryLimit
    })
}

fn content_records(value: &Value, no_newline: bool) -> String {
    let records = match value {
        Value::Array(values) | Value::TypedArray { values, .. } => {
            values.iter().map(Value::as_string).collect::<Vec<_>>()
        }
        value => vec![value.as_string()],
    };
    let mut text = records.join("\r\n");
    if !no_newline {
        text.push_str("\r\n");
    }
    text
}

fn parse_encoding(value: Option<&str>, default: TextEncoding) -> TextEncoding {
    let value = value
        .unwrap_or_default()
        .trim_matches(['\'', '"'])
        .to_ascii_lowercase()
        .replace(['-', '_'], "");
    match value.as_str() {
        "ascii" | "default" | "oem" | "string" => TextEncoding::Ascii,
        "utf8" | "utf8bom" => TextEncoding::Utf8Bom,
        "utf8nobom" => TextEncoding::Utf8,
        "unicode" | "utf16" | "utf16le" | "littleendianunicode" => TextEncoding::Utf16Le,
        "bigendianunicode" | "utf16be" => TextEncoding::Utf16Be,
        "utf32" | "utf32le" => TextEncoding::Utf32Le,
        "bigendianutf32" | "utf32be" => TextEncoding::Utf32Be,
        _ => default,
    }
}

fn encode_text(text: &str, encoding: TextEncoding, include_preamble: bool) -> Vec<u8> {
    let (preamble, mut bytes): (&[u8], Vec<u8>) = match encoding {
        TextEncoding::Ascii => (
            &[],
            text.chars()
                .map(|character| {
                    if character.is_ascii() {
                        character as u8
                    } else {
                        b'?'
                    }
                })
                .collect(),
        ),
        TextEncoding::Utf8 => (&[], text.as_bytes().to_vec()),
        TextEncoding::Utf8Bom => (&[0xef, 0xbb, 0xbf], text.as_bytes().to_vec()),
        TextEncoding::Utf16Le => (&[0xff, 0xfe], encode_utf16_le(text)),
        TextEncoding::Utf16Be => (&[0xfe, 0xff], encode_utf16_be(text)),
        TextEncoding::Utf32Le => (&[0xff, 0xfe, 0x00, 0x00], encode_utf32_le(text)),
        TextEncoding::Utf32Be => (&[0x00, 0x00, 0xfe, 0xff], encode_utf32_be(text)),
    };
    if include_preamble && !preamble.is_empty() {
        let mut output = Vec::with_capacity(preamble.len() + bytes.len());
        output.extend_from_slice(preamble);
        output.append(&mut bytes);
        output
    } else {
        bytes
    }
}

fn decode_text(bytes: &[u8], encoding: Option<TextEncoding>) -> String {
    let (encoding, bytes) = encoding.map_or_else(
        || {
            if let Some(bytes) = bytes.strip_prefix(&[0xff, 0xfe, 0x00, 0x00]) {
                (TextEncoding::Utf32Le, bytes)
            } else if let Some(bytes) = bytes.strip_prefix(&[0x00, 0x00, 0xfe, 0xff]) {
                (TextEncoding::Utf32Be, bytes)
            } else if let Some(bytes) = bytes.strip_prefix(&[0xff, 0xfe]) {
                (TextEncoding::Utf16Le, bytes)
            } else if let Some(bytes) = bytes.strip_prefix(&[0xfe, 0xff]) {
                (TextEncoding::Utf16Be, bytes)
            } else if let Some(bytes) = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]) {
                (TextEncoding::Utf8, bytes)
            } else {
                (TextEncoding::Utf8, bytes)
            }
        },
        |encoding| {
            let bytes = match encoding {
                TextEncoding::Utf8 | TextEncoding::Utf8Bom => {
                    bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes)
                }
                TextEncoding::Utf16Le => bytes.strip_prefix(&[0xff, 0xfe]).unwrap_or(bytes),
                TextEncoding::Utf16Be => bytes.strip_prefix(&[0xfe, 0xff]).unwrap_or(bytes),
                TextEncoding::Utf32Le => bytes
                    .strip_prefix(&[0xff, 0xfe, 0x00, 0x00])
                    .unwrap_or(bytes),
                TextEncoding::Utf32Be => bytes
                    .strip_prefix(&[0x00, 0x00, 0xfe, 0xff])
                    .unwrap_or(bytes),
                TextEncoding::Ascii => bytes,
            };
            (encoding, bytes)
        },
    );
    match encoding {
        TextEncoding::Ascii => decode_ascii(bytes.to_vec()),
        TextEncoding::Utf8 | TextEncoding::Utf8Bom => decode_utf8(bytes),
        TextEncoding::Utf16Le => decode_utf16_le(bytes),
        TextEncoding::Utf16Be => decode_utf16_be(bytes),
        TextEncoding::Utf32Le => decode_utf32_le(bytes),
        TextEncoding::Utf32Be => decode_utf32_be(bytes),
    }
}

fn split_with_delimiter(text: &str, delimiter: &str) -> Vec<String> {
    if delimiter.is_empty() {
        return vec![text.to_owned()];
    }
    let mut records = Vec::new();
    let mut remainder = text;
    while let Some(index) = remainder.find(delimiter) {
        let end = index + delimiter.len();
        records.push(remainder[..end].to_owned());
        remainder = &remainder[end..];
    }
    if !remainder.is_empty() {
        records.push(remainder.to_owned());
    }
    records
}

fn numeric_argument(arguments: &[String], name: &str) -> Option<usize> {
    named_or_positional(arguments, &[name], usize::MAX)?
        .trim_matches(['\'', '"'])
        .parse()
        .ok()
}
