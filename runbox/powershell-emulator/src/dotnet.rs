mod compression;
mod environment;
mod file_stream;
mod filesystem;
mod streams;
mod text;

use crate::transforms::{
    aes_cbc_decrypt, aes_cbc_encrypt, decode_ascii, decode_base64_standard, decode_base64_url_safe,
    decode_utf16_be, decode_utf16_le, decode_utf32_be, decode_utf32_le, decode_utf8,
    encode_base64_standard, encode_base64_url_safe, encode_utf16_be, encode_utf16_le,
    encode_utf32_be, encode_utf32_le, encode_utf8, hex_encode, md5_hash, rc4, repeating_key_xor,
    reverse_bytes, reverse_string, sha1_hash, sha256_hash,
};
use crate::{PowerShellEmulator, PowerShellError, Value};
use emulator_core::{
    ArtifactKind, Engine, Host, HostError, NetworkIntent, NetworkRequest, NetworkResponse,
};
use regex::Regex;
use std::borrow::Cow;
use std::collections::BTreeMap;

pub(crate) use file_stream::construct_file_stream;
pub(crate) use filesystem::temporary_path;

pub(crate) enum DotNetDispatch {
    NotHandled,
    Handled(Value),
}

fn single_case_mapping(character: char, mut mapping: impl Iterator<Item = char>) -> char {
    let first = mapping.next().unwrap_or(character);
    if mapping.next().is_some() {
        character
    } else {
        first
    }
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

pub(crate) fn replace_string(
    text: &str,
    args: &[Value],
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let argument = |index| match args.get(index) {
        Some(Value::String(text)) => Cow::Borrowed(text.as_str()),
        Some(value) => Cow::Owned(value.as_string()),
        None => Cow::Borrowed(""),
    };
    let from = argument(0);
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

fn string_array<'a>(
    parts: impl Iterator<Item = &'a str> + Clone,
    type_name: Option<&str>,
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
                .and_then(|size| size.checked_add(type_name.map_or(0, str::len)))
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
    if let Some(type_name) = type_name {
        let mut name = String::new();
        name.try_reserve_exact(type_name.len())
            .map_err(|_| allocation_error(host))?;
        name.push_str(type_name);
        Ok(Value::TypedArray {
            type_name: name,
            values,
        })
    } else {
        Ok(Value::Array(values))
    }
}

pub(crate) fn split_string(
    text: &str,
    args: &[Value],
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let Some(value) = args.first() else {
        return string_array(text.split(char::is_whitespace), None, host, depth);
    };
    let separator = match value {
        Value::String(text) => Cow::Borrowed(text.as_str()),
        value => Cow::Owned(value.as_string()),
    };
    string_array(text.split(separator.as_ref()), None, host, depth)
}

fn to_char_array(text: &str, host: &mut dyn Host, depth: usize) -> Result<Value, PowerShellError> {
    string_array(
        text.char_indices()
            .map(|(index, character)| &text[index..index + character.len_utf8()]),
        Some("char[]"),
        host,
        depth,
    )
}

fn string_from_utf16_units<I>(
    units: I,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError>
where
    I: Iterator<Item = u16> + Clone,
{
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

fn pad_string(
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

pub(crate) fn webclient_response(
    response: Option<NetworkResponse>,
) -> Result<NetworkResponse, PowerShellError> {
    let response = response.ok_or_else(|| {
        PowerShellError::Evaluation("WebClient network response unavailable".into())
    })?;
    if response.status >= 400 {
        return Err(PowerShellError::Evaluation(format!(
            "WebClient HTTP status {}",
            response.status
        )));
    }
    Ok(response)
}

pub(crate) fn webclient_upload(
    method: &str,
    args: &[Value],
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let response = webclient_response(
        host.network_request_detailed(NetworkRequest {
            method: if args.len() >= 3 {
                args[1].as_string()
            } else {
                "POST".into()
            },
            url: args.first().map_or_else(String::new, Value::as_string),
            headers: BTreeMap::new(),
            body: args
                .last()
                .filter(|_| args.len() >= 2)
                .map_or_else(Vec::new, Value::as_bytes),
            origin: format!("PowerShell WebClient.{method}"),
            depth,
        }),
    )?;
    Ok(if method.eq_ignore_ascii_case("uploadstring") {
        Value::String(decode_utf8(&response.body))
    } else {
        Value::Bytes(response.body)
    })
}

fn construct_object(
    type_name: &str,
    args: &[Value],
    host: &mut dyn Host,
    depth: usize,
) -> Result<Option<Value>, PowerShellError> {
    let value = match type_name {
        "io.memorystream" => object(
            "MemoryStream",
            [
                (
                    "Data".into(),
                    args.first()
                        .cloned()
                        .unwrap_or_else(|| Value::Bytes(Vec::new())),
                ),
                ("Position".into(), Value::Number(0)),
            ],
        )
        .into_shared_stream(),
        "io.streamreader" => object(
            "StreamReader",
            [("Data".into(), args.first().cloned().unwrap_or(Value::Null))],
        ),
        "io.filestream" => construct_file_stream(args, host, depth)?,
        "io.binaryreader" => object(
            "BinaryReader",
            [(
                "Stream".into(),
                args.first().cloned().unwrap_or(Value::Null),
            )],
        ),
        "io.binarywriter" => object(
            "BinaryWriter",
            [(
                "Stream".into(),
                args.first().cloned().unwrap_or(Value::Null),
            )],
        ),
        "net.webclient" => object(
            "WebClient",
            [
                ("Headers".into(), Value::Map(BTreeMap::new())),
                ("Credentials".into(), Value::Null),
                ("Proxy".into(), Value::Null),
                ("Encoding".into(), Value::Object("Encoding:utf-8".into())),
            ],
        ),
        "net.http.httpclient" => object(
            "HttpClient",
            [
                ("DefaultRequestHeaders".into(), Value::Map(BTreeMap::new())),
                ("Timeout".into(), Value::Number(100)),
            ],
        ),
        "random" => Value::Object("Random".into()),
        "text.utf8encoding" => Value::Object("Encoding:utf-8".into()),
        "text.unicodeencoding" => Value::Object("Encoding:unicode".into()),
        "collections.hashtable" => Value::Map(BTreeMap::new()),
        "uri" => args
            .first()
            .cloned()
            .unwrap_or_else(|| Value::String(String::new())),
        "io.compression.gzipstream"
        | "io.compression.deflatestream"
        | "io.compression.zlibstream" => object(
            "CompressionStream",
            [("Data".into(), args.first().cloned().unwrap_or(Value::Null))],
        ),
        _ => return Ok(None),
    };
    Ok(Some(value))
}

fn object(type_name: &str, properties: impl IntoIterator<Item = (String, Value)>) -> Value {
    Value::Map(
        std::iter::once(("__type".into(), Value::String(type_name.into())))
            .chain(properties)
            .collect(),
    )
}

impl PowerShellEmulator {
    #[allow(clippy::too_many_lines)]
    pub(crate) fn eval_extended_static_call(
        type_name: &str,
        method: &str,
        args: &[Value],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<DotNetDispatch, PowerShellError> {
        let type_name = normalize_type(type_name);
        let method = method.to_ascii_lowercase();
        if method == "new" {
            return Ok(construct_object(&type_name, args, host, depth)?
                .map_or(DotNetDispatch::NotHandled, DotNetDispatch::Handled));
        }
        if let Some(value) = Self::eval_static_text_call(&type_name, &method, args, host, depth)? {
            return Ok(DotNetDispatch::Handled(value));
        }
        if let Some(value) =
            Self::eval_static_filesystem_call(&type_name, &method, args, host, depth)?
        {
            return Ok(DotNetDispatch::Handled(value));
        }
        if let Some(value) = Self::eval_static_environment_call(&type_name, &method, args, host) {
            return Ok(DotNetDispatch::Handled(value));
        }
        if let Some(value) =
            Self::eval_static_compression_call(&type_name, &method, args, host, depth)?
        {
            return Ok(DotNetDispatch::Handled(value));
        }
        let value = match (type_name.as_str(), method.as_str()) {
            ("security.principal.windowsidentity", "getcurrent") => Value::Map(
                [
                    ("Name".into(), Value::String(r"analysis\user".into())),
                    ("IsSystem".into(), Value::Bool(false)),
                ]
                .into_iter()
                .collect(),
            ),
            ("guid", "newguid") => Value::String("434c4943-4b46-4958-8000-000000000001".into()),
            ("net.webrequest" | "net.httpwebrequest", "create") => Value::Map(
                [
                    ("__type".into(), Value::String("WebRequest".into())),
                    ("Url".into(), args.first().cloned().unwrap_or(Value::Null)),
                    ("Method".into(), Value::String("GET".into())),
                ]
                .into_iter()
                .collect(),
            ),
            ("management.automation.scriptblock", "create") => Value::Object(format!(
                "ScriptBlock:{}",
                args.first().map_or_else(String::new, Value::as_string)
            )),
            ("security.cryptography.sha256", "hashdata") => Value::Bytes(
                sha256_hash(&args.first().map_or_else(Vec::new, Value::as_bytes)).to_vec(),
            ),
            ("security.cryptography.sha1", "hashdata") => Value::Bytes(
                sha1_hash(&args.first().map_or_else(Vec::new, Value::as_bytes)).to_vec(),
            ),
            ("security.cryptography.md5", "hashdata") => Value::Bytes(
                md5_hash(&args.first().map_or_else(Vec::new, Value::as_bytes)).to_vec(),
            ),
            (
                "security.cryptography.sha256"
                | "security.cryptography.sha256managed"
                | "security.cryptography.sha1"
                | "security.cryptography.sha1managed"
                | "security.cryptography.md5",
                "create",
            ) => Value::Object(format!("HashAlgorithm:{type_name}")),
            ("security.cryptography.aes", "create") => Value::Map(
                [
                    ("__type".into(), Value::String("Aes".into())),
                    ("Key".into(), Value::Null),
                    ("IV".into(), Value::Null),
                    ("Mode".into(), Value::String("CBC".into())),
                    ("Padding".into(), Value::String("PKCS7".into())),
                ]
                .into_iter()
                .collect(),
            ),
            ("emulator.transforms", "reverse") => {
                match args.first().cloned().unwrap_or(Value::Null) {
                    Value::Bytes(bytes) => Value::Bytes(reverse_bytes(&bytes)),
                    value => Value::String(reverse_string(&value.as_string())),
                }
            }
            ("emulator.transforms", "xor") => Value::Bytes(
                repeating_key_xor(
                    &args.first().map_or_else(Vec::new, Value::as_bytes),
                    &args.get(1).map_or_else(Vec::new, Value::as_bytes),
                )
                .map_err(|error| PowerShellError::Evaluation(error.to_string()))?,
            ),
            ("emulator.transforms", "rc4") => Value::Bytes(
                rc4(
                    &args.first().map_or_else(Vec::new, Value::as_bytes),
                    &args.get(1).map_or_else(Vec::new, Value::as_bytes),
                )
                .map_err(|error| PowerShellError::Evaluation(error.to_string()))?,
            ),
            ("emulator.transforms", "aesencrypt") => Value::Bytes(
                aes_cbc_encrypt(
                    &args.first().map_or_else(Vec::new, Value::as_bytes),
                    &args.get(1).map_or_else(Vec::new, Value::as_bytes),
                    &args.get(2).map_or_else(Vec::new, Value::as_bytes),
                )
                .map_err(|error| PowerShellError::Evaluation(error.to_string()))?,
            ),
            ("emulator.transforms", "aesdecrypt") => Value::Bytes(
                aes_cbc_decrypt(
                    &args.first().map_or_else(Vec::new, Value::as_bytes),
                    &args.get(1).map_or_else(Vec::new, Value::as_bytes),
                    &args.get(2).map_or_else(Vec::new, Value::as_bytes),
                )
                .map_err(|error| PowerShellError::Evaluation(error.to_string()))?,
            ),
            ("uri", "escapedatastring") | ("net.webutility", "urlencode") => Value::String(
                percent_encode(&args.first().map_or_else(String::new, Value::as_string)),
            ),
            ("runtime.interopservices.marshal", "securestringtobstr") => {
                args.first().cloned().unwrap_or(Value::Null)
            }
            ("runtime.interopservices.marshal", "ptrtostringbstr") => {
                match args.first().cloned().unwrap_or(Value::Null) {
                    Value::Map(values) => map_property(&values, "data")
                        .cloned()
                        .unwrap_or(Value::Null),
                    value => value,
                }
            }
            (
                "runtime.interopservices.marshal",
                "getdelegateforfunctionpointer" | "getfunctionpointerfordelegate" | "copy",
            ) => {
                host.unsupported(
                    Engine::PowerShell,
                    depth,
                    &format!("modeled native interop call Marshal.{method}"),
                );
                Value::Object(format!("NativeInterop:{method}"))
            }
            ("runtime.interopservices.nativelibrary", "load" | "getexport") => {
                host.unsupported(
                    Engine::PowerShell,
                    depth,
                    &format!("modeled native library resolution: NativeLibrary.{method}"),
                );
                Value::Object(format!("NativePointer:{method}"))
            }
            ("reflection.assembly", "load" | "loadfile" | "loadfrom") => {
                let bytes = if method == "load" {
                    args.first().map_or_else(Vec::new, Value::as_bytes)
                } else {
                    let path = args.first().map_or_else(String::new, Value::as_string);
                    host.read_file(&path, Engine::PowerShell, depth)
                        .unwrap_or_default()
                };
                host.add_artifact(
                    ArtifactKind::Binary,
                    "managed-assembly.bin",
                    "application/vnd.microsoft.portable-executable",
                    &bytes,
                    depth,
                );
                host.check_analysis_limit()?;
                host.unsupported(
                    Engine::PowerShell,
                    depth,
                    "managed assembly load was recorded but not executed",
                );
                Value::Object("ModeledAssembly".into())
            }
            _ if is_reflection_or_evasion(&type_name, &method) => {
                host.unsupported(
                    Engine::PowerShell,
                    depth,
                    &format!("modeled reflection or defense-evasion call [{type_name}]::{method}"),
                );
                Value::Object(format!("[{type_name}]::{method}"))
            }
            _ => return Ok(DotNetDispatch::NotHandled),
        };
        Ok(DotNetDispatch::Handled(value))
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn eval_extended_instance_call(
        &mut self,
        receiver_expression: &str,
        receiver: &Value,
        method: &str,
        args: &[Value],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<DotNetDispatch, PowerShellError> {
        let method = method.to_ascii_lowercase();
        if let Some(value) = self.eval_instance_stream_call(
            receiver_expression,
            receiver,
            &method,
            args,
            host,
            depth,
        )? {
            return Ok(DotNetDispatch::Handled(value));
        }
        let value = match (receiver, method.as_str()) {
            (Value::Map(values), "downloadstring" | "downloaddata" | "downloadfile")
                if map_type(values)
                    .is_some_and(|value| value.eq_ignore_ascii_case("WebClient")) =>
            {
                let url = args.first().map_or_else(String::new, Value::as_string);
                let response = host.network_request(NetworkIntent {
                    method: "GET".into(),
                    url,
                    origin: format!("PowerShell WebClient.{method}"),
                    depth,
                });
                match (method.as_str(), webclient_response(response)?) {
                    ("downloadstring", response) => Value::String(decode_utf8(&response.body)),
                    ("downloaddata", response) => Value::Bytes(response.body),
                    ("downloadfile", response) => {
                        let path = args.get(1).map_or_else(String::new, Value::as_string);
                        host.write_file(&path, &response.body, false, Engine::PowerShell, depth)?;
                        Value::Null
                    }
                    _ => Value::Null,
                }
            }
            (Value::Map(values), "uploadstring" | "uploaddata")
                if map_type(values)
                    .is_some_and(|value| value.eq_ignore_ascii_case("WebClient")) =>
            {
                webclient_upload(&method, args, host, depth)?
            }
            (Value::String(value), "substring") => {
                let start = args.first().and_then(Value::as_i64).unwrap_or_default();
                let start = usize::try_from(start.max(0)).unwrap_or_default();
                let length = args.get(1).and_then(Value::as_i64);
                let count = value.encode_utf16().count();
                let end = length.map_or(count, |length| {
                    start.saturating_add(usize::try_from(length.max(0)).unwrap_or_default())
                });
                string_from_utf16_units(
                    value
                        .encode_utf16()
                        .skip(start)
                        .take(end.min(count).saturating_sub(start)),
                    host,
                    depth,
                )?
            }
            (Value::String(value), "tochararray") => to_char_array(value, host, depth)?,
            (Value::String(value), "contains") => Value::Bool(
                value.contains(&args.first().map_or_else(String::new, Value::as_string)),
            ),
            (Value::String(value), "startswith") => Value::Bool(
                value.starts_with(&args.first().map_or_else(String::new, Value::as_string)),
            ),
            (Value::String(value), "endswith") => Value::Bool(
                value.ends_with(&args.first().map_or_else(String::new, Value::as_string)),
            ),
            (Value::String(value), "trimstart" | "trimend") => {
                let argument = args.first().map(|value| match value {
                    Value::String(text) => Cow::Borrowed(text.as_str()),
                    value => Cow::Owned(value.as_string()),
                });
                let trimmed = match (method.as_str(), argument.as_deref()) {
                    ("trimstart", None) => value.trim_start(),
                    ("trimend", None) => value.trim_end(),
                    ("trimstart", Some(pattern)) => value.trim_start_matches(pattern),
                    ("trimend", Some(pattern)) => value.trim_end_matches(pattern),
                    _ => unreachable!(),
                };
                transform_string(trimmed, "", host, depth)?
            }
            (Value::String(value), "insert") => {
                let index = args.first().and_then(Value::as_i64).unwrap_or_default();
                let index = usize::try_from(index.max(0))
                    .unwrap_or_default()
                    .min(value.encode_utf16().count());
                let insertion = match args.get(1) {
                    Some(Value::String(text)) => Cow::Borrowed(text.as_str()),
                    Some(value) => Cow::Owned(value.as_string()),
                    None => Cow::Borrowed(""),
                };
                string_from_utf16_units(
                    value
                        .encode_utf16()
                        .take(index)
                        .chain(insertion.encode_utf16())
                        .chain(value.encode_utf16().skip(index)),
                    host,
                    depth,
                )?
            }
            (Value::String(value), "remove") => {
                let start = args.first().and_then(Value::as_i64).unwrap_or_default();
                let length = value.encode_utf16().count();
                let start = usize::try_from(start.max(0))
                    .unwrap_or_default()
                    .min(length);
                let count = args.get(1).and_then(Value::as_i64).unwrap_or(i64::MAX);
                let end = start
                    .saturating_add(usize::try_from(count.max(0)).unwrap_or(usize::MAX))
                    .min(length);
                string_from_utf16_units(
                    value
                        .encode_utf16()
                        .take(start)
                        .chain(value.encode_utf16().skip(end)),
                    host,
                    depth,
                )?
            }
            (Value::String(value), "padleft" | "padright") => {
                let width = args.first().and_then(Value::as_i64).unwrap_or_default();
                let width = usize::try_from(width.max(0)).unwrap_or_default();
                let fill = args
                    .get(1)
                    .map_or(' ', |value| value.as_string().chars().next().unwrap_or(' '));
                pad_string(value, width, fill, method == "padleft", host, depth)?
            }
            (Value::String(value), "reverse") => Value::String(reverse_string(value)),
            (Value::Array(values), "reverse") => {
                let mut values = values.clone();
                values.reverse();
                Value::Array(values)
            }
            (Value::TypedArray { type_name, values }, "reverse") => {
                let mut values = values.clone();
                values.reverse();
                Value::TypedArray {
                    type_name: type_name.clone(),
                    values,
                }
            }
            (Value::Bytes(bytes), "reverse") => Value::Bytes(reverse_bytes(bytes)),
            (Value::Bytes(bytes), "toarray") => Value::Bytes(bytes.clone()),
            (Value::Stream(stream), "toarray")
                if map_type(&stream.snapshot())
                    .is_some_and(|value| value.eq_ignore_ascii_case("MemoryStream")) =>
            {
                map_property(&stream.snapshot(), "data")
                    .cloned()
                    .unwrap_or(Value::Null)
            }
            (Value::Map(values), "toarray")
                if map_type(values)
                    .is_some_and(|value| value.eq_ignore_ascii_case("MemoryStream")) =>
            {
                map_property(values, "data").cloned().unwrap_or(Value::Null)
            }
            (Value::Map(values), "readtoend")
                if map_type(values)
                    .is_some_and(|value| value.eq_ignore_ascii_case("StreamReader")) =>
            {
                let data = map_property(values, "data").cloned().unwrap_or(Value::Null);
                match data {
                    Value::Map(stream) => map_property(&stream, "data")
                        .map_or(Value::Null, |value| Value::String(value.as_string())),
                    Value::Stream(stream) => map_property(&stream.snapshot(), "data")
                        .map_or(Value::Null, |value| Value::String(value.as_string())),
                    value => Value::String(value.as_string()),
                }
            }
            (Value::Map(values), "copyto")
                if map_type(values)
                    .is_some_and(|value| value.eq_ignore_ascii_case("CompressionStream")) =>
            {
                map_property(values, "data").cloned().unwrap_or(Value::Null)
            }
            (Value::Map(values), "createencryptor")
                if map_type(values).is_some_and(|value| value.eq_ignore_ascii_case("Aes")) =>
            {
                aes_transform(values, true)
            }
            (Value::Map(values), "createdecryptor")
                if map_type(values).is_some_and(|value| value.eq_ignore_ascii_case("Aes")) =>
            {
                aes_transform(values, false)
            }
            (Value::Map(values), "transformfinalblock")
                if map_type(values)
                    .is_some_and(|value| value.eq_ignore_ascii_case("AesTransform")) =>
            {
                let bytes = args.first().map_or_else(Vec::new, Value::as_bytes);
                let offset = args
                    .get(1)
                    .and_then(Value::as_i64)
                    .and_then(|value| usize::try_from(value).ok())
                    .unwrap_or_default();
                let count = args
                    .get(2)
                    .and_then(Value::as_i64)
                    .and_then(|value| usize::try_from(value).ok())
                    .unwrap_or_else(|| bytes.len().saturating_sub(offset));
                let end = offset.saturating_add(count).min(bytes.len());
                let input = bytes.get(offset..end).unwrap_or_default();
                let key = map_property(values, "Key").map_or_else(Vec::new, Value::as_bytes);
                let iv = map_property(values, "IV").map_or_else(Vec::new, Value::as_bytes);
                let encrypt = map_property(values, "Encrypt").is_some_and(Value::truthy);
                let transformed = if encrypt {
                    aes_cbc_encrypt(input, &key, &iv)
                } else {
                    aes_cbc_decrypt(input, &key, &iv)
                }
                .map_err(|error| PowerShellError::Evaluation(error.to_string()))?;
                Value::Bytes(transformed)
            }
            (Value::Map(values), "getresponse" | "getresponsestream")
                if map_type(values)
                    .is_some_and(|value| value.eq_ignore_ascii_case("WebRequest")) =>
            {
                let url = map_property(values, "Url").map_or_else(String::new, Value::as_string);
                let method = values
                    .get("Method")
                    .map_or_else(|| "GET".into(), Value::as_string);
                let origin = format!("PowerShell WebRequest.{method}");
                let response = host.network_request(NetworkIntent {
                    method,
                    url,
                    origin,
                    depth,
                });
                let response = response.ok_or_else(|| {
                    PowerShellError::Evaluation("WebRequest network response unavailable".into())
                })?;
                if response.status >= 400 {
                    return Err(PowerShellError::Evaluation(format!(
                        "WebRequest HTTP status {}",
                        response.status
                    )));
                }
                crate::builtins::network_response_value(response)
            }
            (Value::Object(type_name), "getstring")
                if type_name.to_ascii_lowercase().starts_with("encoding:") =>
            {
                let bytes = args.first().map_or_else(Vec::new, Value::as_bytes);
                decode_encoding(type_name, &bytes)
            }
            (Value::Object(type_name), "getbytes")
                if type_name.to_ascii_lowercase().starts_with("encoding:") =>
            {
                let text = args.first().map_or_else(String::new, Value::as_string);
                encode_encoding(type_name, &text)
            }
            (Value::Object(type_name), "next") if type_name.eq_ignore_ascii_case("random") => {
                let minimum = args.first().and_then(Value::as_i64).unwrap_or_default();
                let maximum = args.get(1).and_then(Value::as_i64).unwrap_or(i64::MAX);
                let width = maximum.saturating_sub(minimum).max(1);
                let random =
                    i64::try_from(self.next_random(host)?.0 % u64::try_from(width).unwrap_or(1))
                        .unwrap_or_default();
                Value::Number(minimum.saturating_add(random))
            }
            (Value::Object(type_name), "computehash")
                if type_name.to_ascii_lowercase().starts_with("hashalgorithm:") =>
            {
                let bytes = args.first().map_or_else(Vec::new, Value::as_bytes);
                let algorithm = type_name.to_ascii_lowercase();
                if algorithm.contains("md5") {
                    Value::Bytes(md5_hash(&bytes).to_vec())
                } else if algorithm.contains("sha1") {
                    Value::Bytes(sha1_hash(&bytes).to_vec())
                } else {
                    Value::Bytes(sha256_hash(&bytes).to_vec())
                }
            }
            (_, "getstringasync" | "getbytearrayasync" | "getasync")
                if modeled_type(receiver).is_some_and(|type_name| {
                    type_name.to_ascii_lowercase().contains("httpclient")
                }) =>
            {
                let url = args.first().map_or_else(String::new, Value::as_string);
                let response = host.network_request(NetworkIntent {
                    method: "GET".into(),
                    url,
                    origin: format!("PowerShell HttpClient.{method}"),
                    depth,
                });
                if method != "getasync" {
                    if let Some(response) = &response {
                        if !(200..300).contains(&response.status) {
                            return Err(PowerShellError::Evaluation(format!(
                                "HttpClient HTTP status {}",
                                response.status
                            )));
                        }
                    }
                }
                match (method.as_str(), response) {
                    (_, None) => {
                        return Err(PowerShellError::Evaluation(
                            "HttpClient network response unavailable".into(),
                        ));
                    }
                    ("getstringasync", Some(response)) => {
                        Value::String(decode_utf8(&response.body))
                    }
                    ("getbytearrayasync", Some(response)) => Value::Bytes(response.body),
                    (_, Some(response)) => crate::builtins::network_response_value(response),
                }
            }
            (_, "postasync" | "postasjsonasync")
                if modeled_type(receiver).is_some_and(|type_name| {
                    type_name.to_ascii_lowercase().contains("httpclient")
                }) =>
            {
                let url = args.first().map_or_else(String::new, Value::as_string);
                let response = host.network_request(NetworkIntent {
                    method: "POST".into(),
                    url,
                    origin: format!("PowerShell HttpClient.{method}"),
                    depth,
                });
                let response = response.ok_or_else(|| {
                    PowerShellError::Evaluation("HttpClient network response unavailable".into())
                })?;
                crate::builtins::network_response_value(response)
            }
            (Value::Object(type_name), "ismatch")
                if type_name.to_ascii_lowercase().starts_with("regex:") =>
            {
                let pattern = type_name.split_once(':').map_or("", |(_, value)| value);
                let input = args.first().map_or_else(String::new, Value::as_string);
                Value::Bool(Regex::new(pattern).is_ok_and(|regex| regex.is_match(&input)))
            }
            (Value::Object(type_name), "replace")
                if type_name.to_ascii_lowercase().starts_with("regex:") =>
            {
                let pattern = type_name.split_once(':').map_or("", |(_, value)| value);
                let input = args.first().map_or_else(String::new, Value::as_string);
                let replacement = args.get(1).map_or_else(String::new, Value::as_string);
                Value::String(Regex::new(pattern).map_or(input.clone(), |regex| {
                    regex.replace_all(&input, replacement.as_str()).into_owned()
                }))
            }
            (Value::Object(type_name), "invoke" | "invokereturnasis")
                if type_name.to_ascii_lowercase().starts_with("scriptblock:") =>
            {
                let script = type_name.split_once(':').map_or("", |(_, value)| value);
                self.execute_source(script, host, depth + 1)?
                    .unwrap_or(Value::Null)
            }
            (Value::Object(type_name), "getfield" | "getmethod" | "getproperty")
                if type_name.to_ascii_lowercase().starts_with("type:") =>
            {
                let name = args.first().map_or_else(String::new, Value::as_string);
                Value::Object(format!("ReflectionMember:{name}"))
            }
            (Value::Object(type_name), "gettype")
                if type_name.to_ascii_lowercase().starts_with("assembly:") =>
            {
                let name = args.first().map_or_else(String::new, Value::as_string);
                Value::Object(format!("Type:{name}"))
            }
            (Value::Object(type_name), "gettypes")
                if type_name.to_ascii_lowercase().starts_with("assembly:") =>
            {
                Value::Array(vec![
                    Value::Object("Type:System.Management.Automation.AmsiUtils".into()),
                    Value::Object("Type:System.Diagnostics.Eventing.EventProvider".into()),
                ])
            }
            (_, "gettype") => Value::Object(format!("Type:{}", receiver.type_name())),
            (Value::Object(type_name), "setvalue" | "invoke")
                if type_name
                    .to_ascii_lowercase()
                    .starts_with("reflectionmember:") =>
            {
                host.unsupported(
                    Engine::PowerShell,
                    depth,
                    &format!("modeled reflection mutation through {type_name}"),
                );
                Value::Null
            }
            (Value::Object(type_name), "getfunctionpointer")
                if type_name.eq_ignore_ascii_case("RuntimeMethodHandle") =>
            {
                host.unsupported(
                    Engine::PowerShell,
                    depth,
                    "modeled runtime method function pointer retrieval",
                );
                Value::Object("NativePointer:Modeled".into())
            }
            _ => return Ok(DotNetDispatch::NotHandled),
        };
        Ok(DotNetDispatch::Handled(value))
    }

    fn update_dotnet_properties(
        &mut self,
        receiver_expression: &str,
        updates: impl IntoIterator<Item = (String, Value)>,
    ) {
        if !receiver_expression.trim_start().starts_with('$') {
            return;
        }
        let name = crate::syntax::normalize_variable(receiver_expression);
        let Some(Value::Map(properties)) = self.variables.get_mut(&name) else {
            return;
        };
        properties.extend(updates);
    }
}

fn normalize_type(type_name: &str) -> String {
    type_name
        .trim()
        .trim_matches(['[', ']'])
        .strip_prefix("System.")
        .unwrap_or(type_name.trim().trim_matches(['[', ']']))
        .to_ascii_lowercase()
}

fn map_type(values: &BTreeMap<String, Value>) -> Option<&str> {
    values.get("__type").and_then(|value| match value {
        Value::String(value) => Some(value.as_str()),
        _ => None,
    })
}

fn map_property<'a>(values: &'a BTreeMap<String, Value>, name: &str) -> Option<&'a Value> {
    values
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

fn modeled_type(value: &Value) -> Option<&str> {
    match value {
        Value::Object(value) => Some(value),
        Value::Map(values) => map_type(values),
        _ => None,
    }
}

pub(crate) fn stream_data(values: &BTreeMap<String, Value>) -> Vec<u8> {
    if let Some(value) = map_property(values, "Data") {
        return match value {
            Value::Map(stream) => stream_data(stream),
            Value::Stream(stream) => stream_data(&stream.snapshot()),
            value => value.as_bytes(),
        };
    }
    if let Some(stream) = map_property(values, "Stream") {
        match stream {
            Value::Map(stream) => return stream_data(stream),
            Value::Stream(stream) => return stream_data(&stream.snapshot()),
            _ => {}
        }
    }
    Vec::new()
}

fn aes_transform(values: &BTreeMap<String, Value>, encrypt: bool) -> Value {
    Value::Map(
        [
            ("__type".into(), Value::String("AesTransform".into())),
            (
                "Key".into(),
                values.get("Key").cloned().unwrap_or(Value::Null),
            ),
            (
                "IV".into(),
                values.get("IV").cloned().unwrap_or(Value::Null),
            ),
            ("Encrypt".into(), Value::Bool(encrypt)),
        ]
        .into_iter()
        .collect(),
    )
}

fn decode_encoding(type_name: &str, bytes: &[u8]) -> Value {
    let encoding = type_name
        .split_once(':')
        .map_or("", |(_, encoding)| encoding)
        .to_ascii_lowercase();
    Value::String(match encoding.as_str() {
        "unicode" | "utf-16" | "utf-16le" | "1200" => decode_utf16_le(bytes),
        "bigendianunicode" | "utf-16be" | "1201" => decode_utf16_be(bytes),
        "utf-32" | "utf-32le" | "12000" => decode_utf32_le(bytes),
        "utf-32be" | "12001" => decode_utf32_be(bytes),
        "ascii" | "20127" => decode_ascii(bytes.to_vec()),
        _ => decode_utf8(bytes),
    })
}

fn encode_encoding(type_name: &str, input: &str) -> Value {
    let encoding = type_name
        .split_once(':')
        .map_or("", |(_, encoding)| encoding)
        .to_ascii_lowercase();
    Value::Bytes(match encoding.as_str() {
        "unicode" | "utf-16" | "utf-16le" | "1200" => encode_utf16_le(input),
        "bigendianunicode" | "utf-16be" | "1201" => encode_utf16_be(input),
        "utf-32" | "utf-32le" | "12000" => encode_utf32_le(input),
        "utf-32be" | "12001" => encode_utf32_be(input),
        "ascii" | "20127" => input.bytes().collect(),
        _ => encode_utf8(input),
    })
}

fn percent_encode(input: &str) -> String {
    input
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                char::from(byte).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

fn expand_environment_variables(input: &str, host: &dyn Host) -> String {
    let mut output = String::with_capacity(input.len());
    let mut remainder = input;
    while let Some(start) = remainder.find('%') {
        output.push_str(&remainder[..start]);
        let after = &remainder[start + 1..];
        let Some(end) = after.find('%') else {
            output.push_str(&remainder[start..]);
            return output;
        };
        let name = &after[..end];
        if let Some(value) = host.environment(name) {
            output.push_str(value);
        } else {
            output.push('%');
            output.push_str(name);
            output.push('%');
        }
        remainder = &after[end + 1..];
    }
    output.push_str(remainder);
    output
}

fn is_reflection_or_evasion(type_name: &str, method: &str) -> bool {
    [
        "amsiutils",
        "eventprovider",
        "marshal",
        "runtime.interopservices",
        "reflection",
        "methodhandle",
        "virtualalloc",
        "virtualprotect",
        "writeprocessmemory",
        "createremotethread",
        "createthread",
        "ntallocatevirtualmemory",
        "scancontent",
        "amsiinitfailed",
        "m_enabled",
    ]
    .iter()
    .any(|needle| type_name.contains(needle) || method.contains(needle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use emulator_core::{AnalysisLimits, VirtualHost};

    #[test]
    fn models_base64_and_compression_static_calls() {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let encoded = PowerShellEmulator::eval_extended_static_call(
            "Convert",
            "ToBase64String",
            &[Value::Bytes(b"safe".to_vec())],
            &mut host,
            0,
        )
        .unwrap();

        assert!(matches!(
            encoded,
            DotNetDispatch::Handled(Value::String(value)) if value == "c2FmZQ=="
        ));
    }
}
