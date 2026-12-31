use super::{
    named_or_positional, Engine, Host, HostError, PowerShellEmulator, PowerShellError, Value,
};
use crate::parser::ParsedSource;
use crate::provider_paths::Provider;
use emulator_core::{
    script_signature_extension_supported, ScriptSignatureInspection, ScriptSignatureStatus,
    ScriptSigner,
};

impl PowerShellEmulator {
    pub(super) fn get_authenticode_signature(
        &mut self,
        parser: &ParsedSource,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        if let Some(content) = named_or_positional(arguments, &["-content"], usize::MAX) {
            let bytes = self
                .eval_expression(parser, content, host, depth)?
                .as_bytes();
            let Some(source) =
                named_or_positional(arguments, &["-sourcepathorextension"], usize::MAX)
            else {
                return Ok(Some(authenticode_error(
                    "",
                    "UnknownError",
                    "-SourcePathOrExtension is required with -Content.",
                )));
            };
            let source = self
                .eval_expression(parser, source, host, depth)?
                .as_string();
            let name = signature_source_name(&source);
            if !signature_extension_supported(&name) {
                return Ok(Some(authenticode_error(
                    &source,
                    "NotSupportedFileFormat",
                    "The supplied source extension does not support PowerShell signatures.",
                )));
            }
            let Some(inspection) =
                host.inspect_script_signature(&name, &bytes, Engine::PowerShell, depth)
            else {
                return Ok(Some(authenticode_error(
                    &source,
                    "UnknownError",
                    "Script signature inspection was unavailable.",
                )));
            };
            return Ok(Some(authenticode_value(&source, &inspection)));
        }

        let path = self.provider_argument(
            parser,
            arguments,
            &["-filepath", "-literalpath"],
            0,
            host,
            depth,
        )?;
        let target = self.resolve_provider_path(&path);
        if target.provider != Provider::FileSystem {
            return Ok(Some(authenticode_error(
                &target.path,
                "NotSupportedFileFormat",
                "Authenticode signatures are only supported for virtual files.",
            )));
        }
        let bytes = match host.try_read_file(&target.path, Engine::PowerShell, depth) {
            Ok(Some(bytes)) => bytes,
            Ok(None) | Err(HostError::NotFound) => {
                return Ok(Some(authenticode_error(
                    &target.path,
                    "UnknownError",
                    "The virtual file does not exist.",
                )));
            }
            Err(HostError::AccessDenied) => {
                return Ok(Some(authenticode_error(
                    &target.path,
                    "UnknownError",
                    "Access is denied.",
                )));
            }
            Err(HostError::NotDirectory) => {
                return Ok(Some(authenticode_error(
                    &target.path,
                    "UnknownError",
                    "A path component is not a directory.",
                )));
            }
            Err(error) => return Err(error.into()),
        };
        if !signature_extension_supported(&target.path) {
            return Ok(Some(authenticode_error(
                &target.path,
                "NotSupportedFileFormat",
                "The virtual file extension does not support PowerShell signatures.",
            )));
        }
        let Some(inspection) =
            host.inspect_script_signature(&target.path, &bytes, Engine::PowerShell, depth)
        else {
            return Ok(Some(authenticode_error(
                &target.path,
                "UnknownError",
                "Script signature inspection was unavailable.",
            )));
        };
        Ok(Some(authenticode_value(&target.path, &inspection)))
    }
}

fn signature_source_name(source: &str) -> String {
    let source = source.trim().trim_matches(['\'', '"']);
    if source.rsplit_once('.').is_some() {
        source.into()
    } else {
        format!("content.{}", source.trim_start_matches('.'))
    }
}

fn signature_extension_supported(name: &str) -> bool {
    name.rsplit_once('.')
        .is_some_and(|(_, extension)| script_signature_extension_supported(extension))
}

fn authenticode_error(path: &str, status: &str, message: &str) -> Value {
    Value::Map(
        [
            ("Path".into(), Value::String(path.into())),
            ("Status".into(), Value::String(status.into())),
            ("StatusMessage".into(), Value::String(message.into())),
            ("SignatureType".into(), Value::String("None".into())),
            ("IsOSBinary".into(), Value::Bool(false)),
            ("SignerCertificate".into(), Value::Null),
            ("TimeStamperCertificate".into(), Value::Null),
            ("ContentDigestValid".into(), Value::Null),
            ("CmsMessageDigestValid".into(), Value::Null),
            ("CryptographicSignatureValid".into(), Value::Null),
            ("CertificateChainValid".into(), Value::Null),
            ("TimestampCryptographicValid".into(), Value::Null),
            ("TrustStatus".into(), Value::String("NotEvaluated".into())),
            ("Issues".into(), Value::Array(Vec::new())),
        ]
        .into_iter()
        .collect(),
    )
}

fn authenticode_status(
    inspection: &ScriptSignatureInspection,
) -> (&'static str, String, &'static str) {
    match inspection.status {
        ScriptSignatureStatus::NotPresent => (
            "NotSigned",
            "The file is not digitally signed.".into(),
            "None",
        ),
        ScriptSignatureStatus::CryptographicallyValid => (
            "Valid",
            "The Authenticode content digest and signer signature are valid; certificate trust was not evaluated.".into(),
            "Authenticode",
        ),
        ScriptSignatureStatus::IntegrityValid => (
            "UnknownError",
            "The Authenticode content digest is valid, but signer verification is unavailable.".into(),
            "Authenticode",
        ),
        ScriptSignatureStatus::Invalid if inspection.content_digest_valid == Some(false) => (
            "HashMismatch",
            "The file contents have changed since the signature was applied.".into(),
            "Authenticode",
        ),
        ScriptSignatureStatus::Invalid => (
            "UnknownError",
            if inspection.issues.is_empty() {
                "The Authenticode signature is malformed or cryptographically invalid.".into()
            } else {
                inspection.issues.join("; ")
            },
            "Authenticode",
        ),
        ScriptSignatureStatus::Unsupported => (
            "NotSupportedFileFormat",
            if inspection.issues.is_empty() {
                "The file format or signature algorithm is not supported.".into()
            } else {
                inspection.issues.join("; ")
            },
            "None",
        ),
        ScriptSignatureStatus::Limited => (
            "UnknownError",
            if inspection.issues.is_empty() {
                "Authenticode verification stopped at a configured inspection limit.".into()
            } else {
                inspection.issues.join("; ")
            },
            "Authenticode",
        ),
        ScriptSignatureStatus::Parsed => (
            "UnknownError",
            "The Authenticode signature was parsed but not fully validated.".into(),
            "Authenticode",
        ),
    }
}

fn authenticode_value(path: &str, inspection: &ScriptSignatureInspection) -> Value {
    let (status, message, signature_type) = authenticode_status(inspection);
    Value::Map(
        [
            ("Path".into(), Value::String(path.into())),
            ("Status".into(), Value::String(status.into())),
            ("StatusMessage".into(), Value::String(message)),
            ("SignatureType".into(), Value::String(signature_type.into())),
            ("IsOSBinary".into(), Value::Bool(false)),
            (
                "SignerCertificate".into(),
                certificate_value(inspection.signers.first()),
            ),
            (
                "TimeStamperCertificate".into(),
                certificate_value(inspection.timestamp.signers.first()),
            ),
            (
                "ContentDigestValid".into(),
                optional_bool(inspection.content_digest_valid),
            ),
            (
                "CmsMessageDigestValid".into(),
                optional_bool(inspection.cms_message_digest_valid),
            ),
            (
                "CryptographicSignatureValid".into(),
                optional_bool(inspection.cryptographic_signature_valid),
            ),
            (
                "CertificateChainValid".into(),
                optional_bool(inspection.certificate_chain_valid),
            ),
            (
                "TimestampCryptographicValid".into(),
                optional_bool(inspection.timestamp.cryptographic_valid),
            ),
            ("TrustStatus".into(), Value::String("NotEvaluated".into())),
            (
                "DigestAlgorithm".into(),
                inspection
                    .digest_algorithm
                    .clone()
                    .map_or(Value::Null, Value::String),
            ),
            (
                "Encoding".into(),
                Value::String(format!("{:?}", inspection.encoding)),
            ),
            (
                "SignatureBlockStyle".into(),
                Value::String(format!("{:?}", inspection.block_style)),
            ),
            (
                "Timestamp".into(),
                inspection
                    .timestamp
                    .signing_time
                    .clone()
                    .map_or(Value::Null, Value::String),
            ),
            (
                "Issues".into(),
                Value::Array(
                    inspection
                        .issues
                        .iter()
                        .cloned()
                        .map(Value::String)
                        .collect(),
                ),
            ),
        ]
        .into_iter()
        .collect(),
    )
}

fn certificate_value(signer: Option<&ScriptSigner>) -> Value {
    signer.map_or(Value::Null, |signer| {
        Value::Map(
            [
                ("__type".into(), Value::String("X509Certificate2".into())),
                ("Subject".into(), Value::String(signer.subject.clone())),
                ("Issuer".into(), Value::String(signer.issuer.clone())),
                (
                    "SerialNumber".into(),
                    Value::String(signer.serial_number.clone()),
                ),
                (
                    "Thumbprint".into(),
                    signer
                        .sha256_thumbprint
                        .as_ref()
                        .map_or(Value::Null, |thumbprint| {
                            Value::String(thumbprint.to_ascii_uppercase())
                        }),
                ),
                (
                    "DigestAlgorithm".into(),
                    Value::String(signer.digest_algorithm.clone()),
                ),
                (
                    "SignatureAlgorithm".into(),
                    Value::String(signer.signature_algorithm.clone()),
                ),
                (
                    "SigningTime".into(),
                    signer
                        .signing_time
                        .clone()
                        .map_or(Value::Null, Value::String),
                ),
            ]
            .into_iter()
            .collect(),
        )
    })
}

fn optional_bool(value: Option<bool>) -> Value {
    value.map_or(Value::Null, Value::Bool)
}
