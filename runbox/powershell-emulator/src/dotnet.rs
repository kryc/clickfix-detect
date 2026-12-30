mod compression;
mod environment;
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
    VirtualReadLease, VirtualWriteLease,
};
use regex::Regex;
use std::collections::BTreeMap;

pub(crate) enum DotNetDispatch {
    NotHandled,
    Handled(Value),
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

enum FileLease {
    Read(VirtualReadLease),
    Write(VirtualWriteLease),
    Unavailable,
}

fn file_stream_value(
    path: String,
    data: Option<Vec<u8>>,
    position: usize,
    lease: FileLease,
    append: bool,
    access: (bool, bool),
) -> Value {
    let stream = object(
        "FileStream",
        [
            ("Path".into(), Value::String(path)),
            ("Data".into(), data.map_or(Value::Null, Value::Bytes)),
            (
                "Position".into(),
                Value::Number(i64::try_from(position).unwrap_or(i64::MAX)),
            ),
        ],
    )
    .into_shared_stream();
    if let Value::Stream(shared) = &stream {
        match lease {
            FileLease::Read(lease) => shared.set_read_lease(lease),
            FileLease::Write(lease) => shared.set_file_lease(lease),
            FileLease::Unavailable => {}
        }
        shared.set_access(access.0, access.1);
        if append {
            shared.set_append_start(position);
        }
    }
    stream
}

fn file_stream_access(
    value: Option<&Value>,
    append: bool,
) -> Result<(bool, bool), PowerShellError> {
    match value {
        None if append => Ok((false, true)),
        None => Ok((true, true)),
        Some(value) => {
            let text = value.as_string().to_ascii_lowercase();
            match text.rsplit("::").next().unwrap_or(&text) {
                "read" | "1" => Ok((true, false)),
                "write" | "2" => Ok((false, true)),
                "readwrite" | "3" => Ok((true, true)),
                _ => Err(PowerShellError::Evaluation("invalid file access".into())),
            }
        }
    }
}

fn open_file_stream_lease(
    host: &mut dyn Host,
    path: &str,
    access: (bool, bool),
    truncate: bool,
    create: bool,
    explicit: bool,
    depth: usize,
) -> Result<FileLease, PowerShellError> {
    let opened: Result<FileLease, HostError> = match access {
        (true, false) => host
            .lease_virtual_file_read(path, create, Engine::PowerShell, depth)
            .map(|lease| lease.map_or(FileLease::Unavailable, FileLease::Read)),
        (false, true) => host
            .lease_virtual_file_write(path, false, truncate, create, Engine::PowerShell, depth)
            .map(|lease| lease.map_or(FileLease::Unavailable, FileLease::Write)),
        _ => host
            .lease_virtual_file_read_write(path, truncate, create, Engine::PowerShell, depth)
            .map(|lease| lease.map_or(FileLease::Unavailable, FileLease::Write)),
    };
    match opened {
        Ok(lease) => Ok(lease),
        Err(
            error @ (HostError::AccessDenied | HostError::IsDirectory | HostError::NotDirectory),
        ) if explicit => Err(error.into()),
        Err(HostError::AccessDenied | HostError::IsDirectory | HostError::NotDirectory) => {
            Ok(FileLease::Unavailable)
        }
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn construct_file_stream(
    args: &[Value],
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let path = args.first().map_or_else(String::new, Value::as_string);
    let mode = args.get(1).map(|value| {
        let text = value.as_string().to_ascii_lowercase();
        text.rsplit("::").next().unwrap_or(&text).to_owned()
    });
    let create_new = matches!(mode.as_deref(), Some("createnew" | "1"));
    let create = matches!(mode.as_deref(), Some("create" | "2"));
    let open = matches!(mode.as_deref(), Some("open" | "3"));
    let open_or_create = matches!(mode.as_deref(), Some("openorcreate" | "4"));
    let truncate = matches!(mode.as_deref(), Some("truncate" | "5"));
    let append = matches!(mode.as_deref(), Some("append" | "6"));
    let explicit = create_new || create || open || open_or_create || truncate || append;
    if mode.is_some() && !explicit {
        return Err(PowerShellError::Evaluation("invalid file mode".into()));
    }
    let access = file_stream_access(args.get(2), append)?;
    if (append && access != (false, true)) || ((create_new || create || truncate) && !access.1) {
        return Err(PowerShellError::Evaluation(
            "file mode and access are incompatible".into(),
        ));
    }
    let may_create = create_new || create || open_or_create || append;
    let must_truncate = create || truncate;
    let mut content_unavailable = false;
    let existing = if create {
        None
    } else {
        match host.try_read_file(&path, Engine::PowerShell, depth) {
            Ok(Some(_)) if create_new => {
                return Err(PowerShellError::Evaluation(
                    "file stream already exists".into(),
                ));
            }
            Ok(None) if open || truncate => {
                return Err(PowerShellError::Evaluation("file stream not found".into()));
            }
            Ok(data) => data,
            Err(HostError::AccessDenied)
                if create_new && host.virtual_file_size(&path).is_some() =>
            {
                return Err(PowerShellError::Evaluation(
                    "file stream already exists".into(),
                ));
            }
            Err(HostError::AccessDenied)
                if !access.0 && host.virtual_file_size(&path).is_some() =>
            {
                content_unavailable = true;
                Some(Vec::new())
            }
            Err(
                error
                @ (HostError::AccessDenied | HostError::IsDirectory | HostError::NotDirectory),
            ) if explicit => {
                return Err(error.into());
            }
            Err(HostError::AccessDenied | HostError::IsDirectory | HostError::NotDirectory) => None,
            Err(error) => return Err(error.into()),
        }
    };
    let missing = existing.is_none();
    let data = if must_truncate {
        Vec::new()
    } else {
        existing.unwrap_or_default()
    };
    let initial_position = if append {
        host.virtual_file_size(&path).unwrap_or(data.len())
    } else {
        0
    };
    let lease = open_file_stream_lease(
        host,
        &path,
        access,
        must_truncate,
        may_create,
        explicit,
        depth,
    )?;
    if matches!(lease, FileLease::Unavailable) && (must_truncate || (may_create && missing)) {
        host.write_file(&path, &[], false, Engine::PowerShell, depth)?;
    }
    Ok(file_stream_value(
        path,
        (!content_unavailable).then_some(data),
        initial_position,
        lease,
        append,
        access,
    ))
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
                let characters = value.chars().collect::<Vec<_>>();
                let end = length.map_or(characters.len(), |length| {
                    start.saturating_add(usize::try_from(length.max(0)).unwrap_or_default())
                });
                Value::String(
                    characters
                        .get(start..end.min(characters.len()))
                        .unwrap_or_default()
                        .iter()
                        .collect(),
                )
            }
            (Value::String(value), "tochararray") => Value::Array(
                value
                    .chars()
                    .map(|character| Value::String(character.to_string()))
                    .collect(),
            ),
            (Value::String(value), "contains") => Value::Bool(
                value.to_ascii_lowercase().contains(
                    &args
                        .first()
                        .map_or_else(String::new, Value::as_string)
                        .to_ascii_lowercase(),
                ),
            ),
            (Value::String(value), "startswith") => Value::Bool(
                value.to_ascii_lowercase().starts_with(
                    &args
                        .first()
                        .map_or_else(String::new, Value::as_string)
                        .to_ascii_lowercase(),
                ),
            ),
            (Value::String(value), "endswith") => Value::Bool(
                value.to_ascii_lowercase().ends_with(
                    &args
                        .first()
                        .map_or_else(String::new, Value::as_string)
                        .to_ascii_lowercase(),
                ),
            ),
            (Value::String(value), "trimstart") => Value::String(
                value
                    .trim_start_matches(&args.first().map_or_else(String::new, Value::as_string))
                    .into(),
            ),
            (Value::String(value), "trimend") => Value::String(
                value
                    .trim_end_matches(&args.first().map_or_else(String::new, Value::as_string))
                    .into(),
            ),
            (Value::String(value), "insert") => {
                let index = args.first().and_then(Value::as_i64).unwrap_or_default();
                let mut output = value.encode_utf16().collect::<Vec<_>>();
                let index = usize::try_from(index.max(0))
                    .unwrap_or_default()
                    .min(output.len());
                let insertion = args.get(1).map_or_else(String::new, Value::as_string);
                output.splice(index..index, insertion.encode_utf16());
                Value::String(String::from_utf16_lossy(&output))
            }
            (Value::String(value), "remove") => {
                let start = args.first().and_then(Value::as_i64).unwrap_or_default();
                let mut output = value.encode_utf16().collect::<Vec<_>>();
                let start = usize::try_from(start.max(0))
                    .unwrap_or_default()
                    .min(output.len());
                let count = args.get(1).and_then(Value::as_i64).unwrap_or(i64::MAX);
                let end = start
                    .saturating_add(usize::try_from(count.max(0)).unwrap_or(usize::MAX))
                    .min(output.len());
                output.drain(start..end);
                Value::String(String::from_utf16_lossy(&output))
            }
            (Value::String(value), "padleft" | "padright") => {
                let width = args.first().and_then(Value::as_i64).unwrap_or_default();
                let width = usize::try_from(width.max(0)).unwrap_or_default();
                let fill = args
                    .get(1)
                    .map_or(' ', |value| value.as_string().chars().next().unwrap_or(' '));
                let padding = width.saturating_sub(value.chars().count());
                let padding = std::iter::repeat_n(fill, padding).collect::<String>();
                if method == "padleft" {
                    Value::String(format!("{padding}{value}"))
                } else {
                    Value::String(format!("{value}{padding}"))
                }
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
