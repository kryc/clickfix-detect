use super::{
    decode_ascii, decode_base64_standard, decode_base64_url_safe, decode_utf16_be, decode_utf16_le,
    decode_utf32_le, decode_utf8, encode_base64_standard, encode_base64_url_safe, encode_utf16_be,
    encode_utf16_le, encode_utf32_le, encode_utf8, hex_encode, Host, PowerShellEmulator,
    PowerShellError, Regex, Value,
};

impl PowerShellEmulator {
    pub(super) fn eval_static_text_call(
        type_name: &str,
        method: &str,
        args: &[Value],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        let value = match (type_name, method) {
            ("convert", "tobase64string") => Value::String(encode_base64_standard(
                &args.first().map_or_else(Vec::new, Value::as_bytes),
                true,
            )),
            ("convert", "tobase64urlstring") => Value::String(encode_base64_url_safe(
                &args.first().map_or_else(Vec::new, Value::as_bytes),
                false,
            )),
            ("convert", "frombase64string") => {
                let input = args.first().map_or_else(String::new, Value::as_string);
                let bytes = decode_base64_standard(&input, true)
                    .or_else(|_| decode_base64_url_safe(&input, true))
                    .map_err(|error| {
                        PowerShellError::Evaluation(format!("invalid base64 input: {error}"))
                    })?;
                Self::record_decode("base64", &bytes, host, depth)?;
                Value::Bytes(bytes)
            }

            ("convert", "tohexstring") | ("bitconverter", "tostring") => {
                let bytes = args.first().map_or_else(Vec::new, Value::as_bytes);
                let hex = hex_encode(&bytes);
                if type_name == "bitconverter" {
                    Value::String(
                        hex.as_bytes()
                            .chunks_exact(2)
                            .map(|pair| String::from_utf8_lossy(pair).to_ascii_uppercase())
                            .collect::<Vec<_>>()
                            .join("-"),
                    )
                } else {
                    Value::String(hex.to_ascii_uppercase())
                }
            }
            ("convert", "toint32" | "toint64") => {
                let input = args.first().map_or_else(String::new, Value::as_string);
                let radix = args.get(1).and_then(Value::as_i64).unwrap_or(10);
                let radix = u32::try_from(radix).unwrap_or(10);
                Value::Number(i64::from_str_radix(input.trim(), radix).unwrap_or_default())
            }
            ("string", "join") => {
                let values = args.get(1).cloned().unwrap_or(Value::Null);
                let values = match values {
                    Value::Array(values) | Value::TypedArray { values, .. } => values,
                    value => vec![value],
                };
                super::join_text_values_with_separator(
                    &values,
                    args.first().unwrap_or(&Value::Null),
                    host,
                    depth,
                )?
            }
            ("string", "concat") => {
                let values = match args {
                    [Value::TypedArray { type_name, values }] if type_name == "char[]" => {
                        values.as_slice()
                    }
                    _ => args,
                };
                super::join_text_values(values, "", host, depth)?
            }
            _ => return Ok(Self::eval_static_text_value(type_name, method, args)),
        };
        Ok(Some(value))
    }

    fn eval_static_text_value(type_name: &str, method: &str, args: &[Value]) -> Option<Value> {
        let value = match (type_name, method) {
            ("array", "reverse") => {
                let mut values = match args.first().cloned().unwrap_or(Value::Null) {
                    Value::Array(values) | Value::TypedArray { values, .. } => values,
                    Value::Bytes(bytes) => bytes
                        .into_iter()
                        .map(|byte| Value::Number(i64::from(byte)))
                        .collect(),
                    value => value
                        .as_string()
                        .chars()
                        .map(|character| Value::String(character.to_string()))
                        .collect(),
                };
                values.reverse();
                Value::Array(values)
            }
            ("text.encoding", "getencoding") => Value::Object(format!(
                "Encoding:{}",
                args.first().map_or_else(String::new, Value::as_string)
            )),
            ("text.encoding", "utf8.getstring") => Value::String(decode_utf8(
                &args.first().map_or_else(Vec::new, Value::as_bytes),
            )),
            ("text.encoding", "utf8.getbytes") => Value::Bytes(encode_utf8(
                &args.first().map_or_else(String::new, Value::as_string),
            )),
            ("text.encoding", "unicode.getstring") => Value::String(decode_utf16_le(
                &args.first().map_or_else(Vec::new, Value::as_bytes),
            )),
            ("text.encoding", "unicode.getbytes") => Value::Bytes(encode_utf16_le(
                &args.first().map_or_else(String::new, Value::as_string),
            )),
            ("text.encoding", "bigendianunicode.getstring") => Value::String(decode_utf16_be(
                &args.first().map_or_else(Vec::new, Value::as_bytes),
            )),
            ("text.encoding", "bigendianunicode.getbytes") => Value::Bytes(encode_utf16_be(
                &args.first().map_or_else(String::new, Value::as_string),
            )),
            ("text.encoding", "utf32.getstring") => Value::String(decode_utf32_le(
                &args.first().map_or_else(Vec::new, Value::as_bytes),
            )),
            ("text.encoding", "utf32.getbytes") => Value::Bytes(encode_utf32_le(
                &args.first().map_or_else(String::new, Value::as_string),
            )),
            ("text.encoding", "ascii.getstring") => Value::String(decode_ascii(
                args.first().map_or_else(Vec::new, Value::as_bytes),
            )),
            ("text.encoding", "ascii.getbytes") => Value::Bytes(
                args.first()
                    .map_or_else(String::new, Value::as_string)
                    .bytes()
                    .collect(),
            ),
            _ => return Self::eval_static_regex(type_name, method, args),
        };
        Some(value)
    }

    fn eval_static_regex(type_name: &str, method: &str, args: &[Value]) -> Option<Value> {
        let value = match (type_name, method) {
            ("regex", "escape") => Value::String(regex::escape(
                &args.first().map_or_else(String::new, Value::as_string),
            )),
            ("regex", "unescape") => Value::String(
                args.first()
                    .map_or_else(String::new, Value::as_string)
                    .replace("\\.", ".")
                    .replace("\\-", "-")
                    .replace("\\_", "_"),
            ),
            ("regex", "replace") => {
                let input = args.first().map_or_else(String::new, Value::as_string);
                let pattern = args.get(1).map_or_else(String::new, Value::as_string);
                let replacement = args.get(2).map_or_else(String::new, Value::as_string);
                Value::String(Regex::new(&pattern).map_or(input.clone(), |regex| {
                    regex.replace_all(&input, replacement.as_str()).into_owned()
                }))
            }
            ("regex", "split") => {
                let input = args.first().map_or_else(String::new, Value::as_string);
                let pattern = args.get(1).map_or_else(String::new, Value::as_string);
                Value::Array(Regex::new(&pattern).map_or_else(
                    |_| vec![Value::String(input.clone())],
                    |regex| {
                        regex
                            .split(&input)
                            .map(|part| Value::String(part.into()))
                            .collect()
                    },
                ))
            }
            _ => return None,
        };
        Some(value)
    }
}
