use super::{
    aes_cbc_decrypt, aes_cbc_encrypt, construct_object, is_reflection_or_evasion, map_property,
    md5_hash, normalize_type, percent_encode, rc4, repeating_key_xor, reverse_bytes_accounted,
    reverse_string, sha1_hash, sha256_hash, strings, ArtifactKind, DotNetDispatch, Engine, Host,
    HostError, PowerShellEmulator, PowerShellError, Value,
};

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
            ("emulator.transforms", "reverse") => match args.first().unwrap_or(&Value::Null) {
                Value::Bytes(bytes) => reverse_bytes_accounted(bytes, host, depth)?,
                Value::Utf16String(units) => strings::reverse_utf16(units, host, depth)?,
                Value::Char(unit) => {
                    strings::reverse_utf16(std::slice::from_ref(unit), host, depth)?
                }
                Value::String(value) | Value::Object(value) => {
                    strings::reverse_string_accounted(value, host, depth)?
                }
                value @ (Value::Null
                | Value::Bool(_)
                | Value::Number(_)
                | Value::Int64(_)
                | Value::Float(_)) => {
                    strings::reverse_string_accounted(&value.as_string(), host, depth)?
                }
                value => Value::String(reverse_string(&value.as_string())),
            },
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
                    host.try_read_file(&path, Engine::PowerShell, depth)?
                        .ok_or(HostError::NotFound)?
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
}
