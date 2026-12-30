mod compression;
mod environment;
mod file_stream;
mod filesystem;
mod instance_dispatch;
mod static_dispatch;
mod streams;
mod strings;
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
use std::collections::BTreeMap;

pub(crate) use file_stream::construct_file_stream;
pub(crate) use filesystem::temporary_path;
pub(crate) use strings::{
    join_text_values, join_text_values_with_separator, join_utf8_text_values,
    replace_case_insensitive_literal_utf16, replace_format_value, replace_literal_string,
    replace_literal_value_utf16, replace_string, replace_surrogate_character, require_string_arity,
    split_case_insensitive_literal_utf16, split_literal_utf16, split_literal_value_utf16,
    split_string, string_from_utf16_units, string_parts_to_array, to_char_array, transform_string,
    trim_string,
};

pub(crate) enum DotNetDispatch {
    NotHandled,
    Handled(Value),
}

fn reverse_bytes_accounted(
    bytes: &[u8],
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let result = (|| {
        let mut reservation = host
            .memory_budget()
            .map(|budget| budget.reserve(bytes.len()))
            .transpose()
            .map_err(|_| HostError::MemoryLimit)?;
        let output = reverse_bytes(bytes).map_err(|_| HostError::MemoryLimit)?;
        if let Some(reservation) = &mut reservation {
            reservation
                .grow(output.capacity() - bytes.len())
                .map_err(|_| HostError::MemoryLimit)?;
        }
        Ok(Value::Bytes(output))
    })();
    result.map_err(|error| {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "byte reversal exceeds the accounted memory limit",
        );
        PowerShellError::Host(error)
    })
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
