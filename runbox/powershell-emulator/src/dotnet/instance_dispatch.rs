use super::{
    aes_cbc_decrypt, aes_cbc_encrypt, aes_transform, decode_encoding, decode_utf8, encode_encoding,
    map_property, map_type, md5_hash, modeled_type, reverse_bytes_accounted, sha1_hash,
    sha256_hash, strings, webclient_response, webclient_upload, DotNetDispatch, Engine, Host,
    NetworkIntent, PowerShellEmulator, PowerShellError, Regex, Value,
};

impl PowerShellEmulator {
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
        if let Some(value) =
            strings::eval_instance_string_call(receiver, &method, args, host, depth)?
        {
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
            (Value::Bytes(bytes), "reverse") => reverse_bytes_accounted(bytes, host, depth)?,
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
}
