mod model;
mod verification;

pub use model::{
    ScriptEncoding, ScriptSignatureInspection, ScriptSignatureLimits, ScriptSignatureStatus,
    ScriptSigner, ScriptTimestamp, SignatureBlockStyle,
};

use authenticode::AuthenticodeSignature;
use base64::Engine as _;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use verification::verify_cms;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MarkerFamily {
    Hash,
    Xml,
    Mof,
}

#[must_use]
pub fn extension_supported(extension: &str) -> bool {
    matches!(
        normalize_extension(extension).as_str(),
        "ps1" | "psd1" | "psm1" | "ps1xml" | "psc1" | "cdxml" | "xaml" | "mof"
    )
}

#[must_use]
pub fn inspect(
    bytes: &[u8],
    extension: &str,
    limits: &ScriptSignatureLimits,
) -> ScriptSignatureInspection {
    let mut inspection = inspect_uncapped(bytes, &normalize_extension(extension), limits);
    inspection.issues.truncate(limits.max_issues);
    inspection
}

fn inspect_uncapped(
    bytes: &[u8],
    extension: &str,
    limits: &ScriptSignatureLimits,
) -> ScriptSignatureInspection {
    let encoding = detect_encoding(bytes);
    let Some(family) = marker_family(extension) else {
        let mut inspection = empty_inspection(extension, encoding, MarkerFamily::Hash);
        inspection.status = ScriptSignatureStatus::Unsupported;
        inspection.issues.push(format!(
            "unsupported PowerShell signature extension .{extension}"
        ));
        return inspection;
    };
    let mut inspection = empty_inspection(extension, encoding, family);
    if bytes.len() > limits.max_script_bytes {
        inspection.status = ScriptSignatureStatus::Limited;
        inspection.issues.push(format!(
            "script exceeds the {}-byte signature inspection limit",
            limits.max_script_bytes
        ));
        return inspection;
    }
    let decoded = decode_script(bytes, encoding);
    let parsed = match parse_block(bytes, &decoded, family, limits) {
        Ok(Some(parsed)) => parsed,
        Ok(None) => return inspection,
        Err(BlockError::Invalid(issue)) => {
            inspection.status = ScriptSignatureStatus::Invalid;
            inspection.issues.push(issue);
            return inspection;
        }
        Err(BlockError::Limited(issue)) => {
            inspection.status = ScriptSignatureStatus::Limited;
            inspection.issues.push(issue);
            return inspection;
        }
    };
    inspection.status = ScriptSignatureStatus::Parsed;
    inspection.signature_start = parsed.signature_start;
    inspection.signature_end = parsed.signature_end;
    inspection.signature_bytes = parsed.pkcs7.len();
    inspection.signed_content_bytes = parsed.signed_payload.len();
    let signature = match AuthenticodeSignature::from_bytes(&parsed.pkcs7) {
        Ok(signature) => signature,
        Err(error) => {
            inspection.status = ScriptSignatureStatus::Invalid;
            inspection
                .issues
                .push(format!("Authenticode CMS parse failed: {error}"));
            return inspection;
        }
    };
    inspection.certificate_count = signature
        .certificates()
        .count()
        .min(limits.max_certificates);
    let oid = signature.digest_algorithm().oid.to_string();
    inspection.digest_algorithm = Some(digest_name(&oid).into());
    inspection.embedded_digest = Some(hex::encode(signature.digest()));
    let Some(computed) = hash_payload(&oid, &parsed.signed_payload) else {
        inspection.status = ScriptSignatureStatus::Unsupported;
        inspection
            .issues
            .push(format!("unsupported script digest algorithm {oid}"));
        return inspection;
    };
    let content_valid = computed.as_slice() == signature.digest();
    inspection.computed_digest = Some(hex::encode(&computed));
    inspection.content_digest_valid = Some(content_valid);
    if content_valid {
        inspection.status = ScriptSignatureStatus::IntegrityValid;
    } else {
        inspection.status = ScriptSignatureStatus::Invalid;
        inspection
            .issues
            .push("PowerShell SIP content digest does not match the script".into());
    }
    verify_cms(&parsed.pkcs7, content_valid, limits, &mut inspection);
    inspection
}

#[derive(Debug)]
struct DecodedScript {
    text: String,
    units: Vec<u16>,
    encoding: ScriptEncoding,
}

#[derive(Debug)]
enum BlockError {
    Invalid(String),
    Limited(String),
}

impl From<String> for BlockError {
    fn from(issue: String) -> Self {
        Self::Invalid(issue)
    }
}

impl From<&str> for BlockError {
    fn from(issue: &str) -> Self {
        Self::Invalid(issue.into())
    }
}

#[derive(Debug)]
struct ParsedBlock {
    signature_start: usize,
    signature_end: usize,
    pkcs7: Vec<u8>,
    signed_payload: Vec<u8>,
}

fn normalize_extension(extension: &str) -> String {
    extension
        .trim()
        .trim_start_matches('.')
        .to_ascii_lowercase()
}

fn marker_family(extension: &str) -> Option<MarkerFamily> {
    match extension {
        "ps1" | "psd1" | "psm1" => Some(MarkerFamily::Hash),
        "ps1xml" | "psc1" | "cdxml" | "xaml" => Some(MarkerFamily::Xml),
        "mof" => Some(MarkerFamily::Mof),
        _ => None,
    }
}

fn markers(family: MarkerFamily) -> (&'static str, &'static str) {
    match family {
        MarkerFamily::Hash => (
            "# SIG # Begin signature block",
            "# SIG # End signature block",
        ),
        MarkerFamily::Xml => (
            "<!-- SIG # Begin signature block -->",
            "<!-- SIG # End signature block -->",
        ),
        MarkerFamily::Mof => (
            "/* SIG # Begin signature block */",
            "/* SIG # End signature block */",
        ),
    }
}

fn empty_inspection(
    extension: &str,
    encoding: ScriptEncoding,
    family: MarkerFamily,
) -> ScriptSignatureInspection {
    ScriptSignatureInspection {
        status: ScriptSignatureStatus::NotPresent,
        extension: extension.into(),
        encoding,
        block_style: match family {
            MarkerFamily::Hash => SignatureBlockStyle::HashComment,
            MarkerFamily::Xml => SignatureBlockStyle::XmlComment,
            MarkerFamily::Mof => SignatureBlockStyle::MofComment,
        },
        signed_content_bytes: 0,
        signature_start: 0,
        signature_end: 0,
        signature_bytes: 0,
        digest_algorithm: None,
        embedded_digest: None,
        computed_digest: None,
        content_digest_valid: None,
        cms_message_digest_valid: None,
        cryptographic_signature_valid: None,
        certificate_chain_valid: None,
        signer_count: 0,
        certificate_count: 0,
        signers: Vec::new(),
        timestamp: ScriptTimestamp {
            present: false,
            cryptographic_valid: None,
            signer_count: 0,
            signing_time: None,
            signers: Vec::new(),
        },
        issues: Vec::new(),
    }
}

fn parse_block(
    raw: &[u8],
    decoded: &DecodedScript,
    family: MarkerFamily,
    limits: &ScriptSignatureLimits,
) -> Result<Option<ParsedBlock>, BlockError> {
    let (begin, end) = markers(family);
    let begin_positions = marker_line_positions(&decoded.text, begin);
    let end_positions = marker_line_positions(&decoded.text, end);
    let begin_count = begin_positions.len();
    let end_count = end_positions.len();
    if begin_count == 0 && end_count == 0 {
        return Ok(None);
    }
    if begin_count != 1 || end_count != 1 {
        return Err(format!(
            "expected one signature block, found {begin_count} begin and {end_count} end markers"
        )
        .into());
    }
    let begin_text = begin_positions[0];
    let end_text = end_positions[0];
    if end_text <= begin_text {
        return Err("signature end marker appears before the begin marker".into());
    }
    let suffix = &decoded.text[end_text + end.len()..];
    if !suffix.trim().is_empty() {
        return Err("PowerShell signature block is not the final script content".into());
    }
    let block_text = &decoded.text[begin_text..end_text + end.len()];
    let encoded = extract_base64(block_text, family)?;
    if encoded.len() > limits.max_signature_bytes.saturating_mul(2) {
        return Err(BlockError::Limited(
            "signature block exceeds the configured size limit".into(),
        ));
    }
    let pkcs7 = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|error| format!("signature Base64 decode failed: {error}"))?;
    if pkcs7.len() > limits.max_signature_bytes {
        return Err(BlockError::Limited(
            "decoded signature exceeds the configured size limit".into(),
        ));
    }
    let (signature_start, signature_end) = signature_byte_range(raw, decoded.encoding, begin, end)?;
    let signed_payload = signed_payload(&decoded.units, family)?;
    Ok(Some(ParsedBlock {
        signature_start,
        signature_end,
        pkcs7,
        signed_payload,
    }))
}

fn marker_line_positions(text: &str, marker: &str) -> Vec<usize> {
    let mut positions = Vec::new();
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let line_without_newline = line.strip_suffix('\n').unwrap_or(line);
        let line_without_newline = line_without_newline
            .strip_suffix('\r')
            .unwrap_or(line_without_newline);
        let marker_offset = if line_without_newline == marker {
            Some(0)
        } else if offset == 0
            && line_without_newline
                .strip_prefix('\u{feff}')
                .is_some_and(|line| line == marker)
        {
            Some('\u{feff}'.len_utf8())
        } else {
            None
        };
        if let Some(marker_offset) = marker_offset {
            positions.push(offset + marker_offset);
        }
        offset += line.len();
    }
    positions
}

fn extract_base64(block: &str, family: MarkerFamily) -> Result<String, String> {
    let mut encoded = String::new();
    for line in block.lines() {
        let line = line.trim();
        let token = match family {
            MarkerFamily::Hash => line.strip_prefix("# ").map(str::trim),
            MarkerFamily::Xml => line
                .strip_prefix("<!--")
                .and_then(|line| line.strip_suffix("-->"))
                .map(str::trim),
            MarkerFamily::Mof => line
                .strip_prefix("/*")
                .and_then(|line| line.strip_suffix("*/"))
                .map(str::trim),
        };
        if token.is_some_and(is_base64_token) {
            encoded.push_str(token.unwrap());
        }
    }
    if encoded.is_empty() {
        Err("signature block contains no Base64 payload".into())
    } else {
        Ok(encoded)
    }
}

fn is_base64_token(value: &str) -> bool {
    value.len() >= 4
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
}

fn signed_payload(units: &[u16], family: MarkerFamily) -> Result<Vec<u8>, String> {
    let (begin, end) = markers(family);
    let begin = find_signature_start_units(units, begin)
        .ok_or_else(|| "signature begin marker was not found in UTF-16 content".to_owned())?;
    let end_marker = end.encode_utf16().collect::<Vec<_>>();
    let tail = &units[begin..];
    let end_relative = find_subslice(tail, &end_marker)
        .ok_or_else(|| "signature end marker was not found in UTF-16 content".to_owned())?;
    let mut end = begin + end_relative + end_marker.len();
    if units.get(end) == Some(&u16::from(b'\r')) {
        end += 1;
    }
    if units.get(end) == Some(&u16::from(b'\n')) {
        end += 1;
    }
    let stripped = units[..begin]
        .iter()
        .chain(units[end..].iter())
        .copied()
        .collect::<Vec<_>>();
    Ok(utf16le_bytes(&stripped))
}

fn find_signature_start_units(units: &[u16], marker: &str) -> Option<usize> {
    for prefix in ["\r\n", "\n", ""] {
        let needle = format!("{prefix}{marker}")
            .encode_utf16()
            .collect::<Vec<_>>();
        if let Some(offset) = find_subslice(units, &needle) {
            return Some(offset);
        }
    }
    None
}

fn signature_byte_range(
    raw: &[u8],
    encoding: ScriptEncoding,
    begin: &str,
    end: &str,
) -> Result<(usize, usize), String> {
    let end_bytes = encode_text(end, encoding);
    let (marker_start, start) = find_marker_line_bytes(raw, encoding, begin)
        .ok_or("signature begin marker bytes were not found")?;
    let end_start = find_marker_line_bytes(&raw[marker_start..], encoding, end)
        .map(|(offset, _)| marker_start + offset)
        .ok_or("signature end marker bytes were not found")?;
    let mut end = end_start + end_bytes.len();
    for newline in [encode_text("\r\n", encoding), encode_text("\n", encoding)] {
        if raw.get(end..end + newline.len()) == Some(newline.as_slice()) {
            end += newline.len();
            break;
        }
    }
    Ok((start, end))
}

fn find_marker_line_bytes(
    raw: &[u8],
    encoding: ScriptEncoding,
    marker: &str,
) -> Option<(usize, usize)> {
    for newline in ["\r\n", "\n"] {
        let prefix = encode_text(newline, encoding);
        let needle = encode_text(&format!("{newline}{marker}"), encoding);
        if let Some(start) = find_subslice(raw, &needle) {
            return Some((start + prefix.len(), start));
        }
    }
    let marker = encode_text(marker, encoding);
    let start = find_subslice(raw, &marker)?;
    (start == 0 || start == bom_length(encoding)).then_some((start, start))
}

fn detect_encoding(raw: &[u8]) -> ScriptEncoding {
    if raw.starts_with(&[0xff, 0xfe, 0x00, 0x00]) {
        ScriptEncoding::Utf32Le
    } else if raw.starts_with(&[0x00, 0x00, 0xfe, 0xff]) {
        ScriptEncoding::Utf32Be
    } else if raw.starts_with(&[0xff, 0xfe]) {
        ScriptEncoding::Utf16Le
    } else if raw.starts_with(&[0xfe, 0xff]) {
        ScriptEncoding::Utf16Be
    } else if raw.starts_with(&[0xef, 0xbb, 0xbf]) {
        ScriptEncoding::Utf8Bom
    } else {
        ScriptEncoding::Utf8
    }
}

fn bom_length(encoding: ScriptEncoding) -> usize {
    match encoding {
        ScriptEncoding::Utf8Bom => 3,
        ScriptEncoding::Utf16Le | ScriptEncoding::Utf16Be => 2,
        ScriptEncoding::Utf32Le | ScriptEncoding::Utf32Be => 4,
        ScriptEncoding::Utf8 => 0,
    }
}

fn decode_script(raw: &[u8], encoding: ScriptEncoding) -> DecodedScript {
    let body = &raw[bom_length(encoding)..];
    match encoding {
        ScriptEncoding::Utf32Le => decode_utf32(body, true, encoding),
        ScriptEncoding::Utf32Be => decode_utf32(body, false, encoding),
        ScriptEncoding::Utf16Le => {
            let mut units = vec![0xfeff];
            units.extend(
                body.chunks_exact(2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]])),
            );
            DecodedScript {
                text: String::from_utf16_lossy(&units),
                units,
                encoding,
            }
        }
        ScriptEncoding::Utf16Be => {
            let units = body
                .chunks_exact(2)
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                .collect::<Vec<_>>();
            DecodedScript {
                text: String::from_utf16_lossy(&units),
                units,
                encoding,
            }
        }
        ScriptEncoding::Utf8Bom | ScriptEncoding::Utf8 => {
            let text = if encoding == ScriptEncoding::Utf8Bom {
                format!("\u{feff}{}", String::from_utf8_lossy(body))
            } else {
                String::from_utf8_lossy(body).into_owned()
            };
            DecodedScript {
                units: text.encode_utf16().collect(),
                text,
                encoding,
            }
        }
    }
}

fn decode_utf32(raw: &[u8], little_endian: bool, encoding: ScriptEncoding) -> DecodedScript {
    let text = raw
        .chunks_exact(4)
        .filter_map(|chunk| {
            let bytes = [chunk[0], chunk[1], chunk[2], chunk[3]];
            char::from_u32(if little_endian {
                u32::from_le_bytes(bytes)
            } else {
                u32::from_be_bytes(bytes)
            })
        })
        .collect::<String>();
    DecodedScript {
        units: text.encode_utf16().collect(),
        text,
        encoding,
    }
}

fn encode_text(value: &str, encoding: ScriptEncoding) -> Vec<u8> {
    match encoding {
        ScriptEncoding::Utf8 | ScriptEncoding::Utf8Bom => value.as_bytes().to_vec(),
        ScriptEncoding::Utf16Le => value.encode_utf16().flat_map(u16::to_le_bytes).collect(),
        ScriptEncoding::Utf16Be => value.encode_utf16().flat_map(u16::to_be_bytes).collect(),
        ScriptEncoding::Utf32Le => value
            .chars()
            .flat_map(|character| u32::from(character).to_le_bytes())
            .collect(),
        ScriptEncoding::Utf32Be => value
            .chars()
            .flat_map(|character| u32::from(character).to_be_bytes())
            .collect(),
    }
}

fn utf16le_bytes(units: &[u16]) -> Vec<u8> {
    units.iter().flat_map(|unit| unit.to_le_bytes()).collect()
}

fn find_subslice<T: PartialEq>(haystack: &[T], needle: &[T]) -> Option<usize> {
    (!needle.is_empty() && needle.len() <= haystack.len())
        .then(|| {
            haystack
                .windows(needle.len())
                .position(|window| window == needle)
        })
        .flatten()
}

fn hash_payload(oid: &str, payload: &[u8]) -> Option<Vec<u8>> {
    Some(match oid {
        "1.3.14.3.2.26" => Sha1::digest(payload).to_vec(),
        "2.16.840.1.101.3.4.2.1" => Sha256::digest(payload).to_vec(),
        "2.16.840.1.101.3.4.2.2" => Sha384::digest(payload).to_vec(),
        "2.16.840.1.101.3.4.2.3" => Sha512::digest(payload).to_vec(),
        _ => return None,
    })
}

fn digest_name(oid: &str) -> &str {
    match oid {
        "1.3.14.3.2.26" => "sha1",
        "2.16.840.1.101.3.4.2.1" => "sha256",
        "2.16.840.1.101.3.4.2.2" => "sha384",
        "2.16.840.1.101.3.4.2.3" => "sha512",
        _ => oid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsigned_script_reports_not_present() {
        let inspection = inspect(
            b"Write-Output safe\r\n",
            "ps1",
            &ScriptSignatureLimits::default(),
        );
        assert_eq!(inspection.status, ScriptSignatureStatus::NotPresent);
        assert_eq!(
            inspect(
                b"Write-Output '# SIG # Begin signature block'\r\n",
                "ps1",
                &ScriptSignatureLimits::default()
            )
            .status,
            ScriptSignatureStatus::NotPresent
        );
        assert_eq!(
            inspect(
                b"Write-Output safe\r\n",
                "txt",
                &ScriptSignatureLimits::default()
            )
            .status,
            ScriptSignatureStatus::Unsupported
        );
    }

    #[test]
    fn malformed_and_duplicate_blocks_are_invalid() {
        let malformed = b"Write-Output safe\r\n# SIG # Begin signature block\r\n# !!!!\r\n# SIG # End signature block\r\n";
        assert_eq!(
            inspect(malformed, "ps1", &ScriptSignatureLimits::default()).status,
            ScriptSignatureStatus::Invalid
        );
        let duplicate = b"# SIG # Begin signature block\r\n# AAAA\r\n# SIG # End signature block\r\n# SIG # Begin signature block\r\n# AAAA\r\n# SIG # End signature block\r\n";
        assert_eq!(
            inspect(duplicate, "ps1", &ScriptSignatureLimits::default()).status,
            ScriptSignatureStatus::Invalid
        );
    }

    #[test]
    fn validates_windows_generated_encoding_matrix() {
        for (name, bytes, expected_encoding) in [
            (
                "valid-ascii.ps1",
                include_bytes!("../tests/fixtures/valid-ascii.ps1").as_slice(),
                ScriptEncoding::Utf8,
            ),
            (
                "valid-utf8.ps1",
                include_bytes!("../tests/fixtures/valid-utf8.ps1").as_slice(),
                ScriptEncoding::Utf8,
            ),
            (
                "valid-utf8bom.ps1",
                include_bytes!("../tests/fixtures/valid-utf8bom.ps1").as_slice(),
                ScriptEncoding::Utf8Bom,
            ),
            (
                "valid-utf16le.ps1",
                include_bytes!("../tests/fixtures/valid-utf16le.ps1").as_slice(),
                ScriptEncoding::Utf16Le,
            ),
        ] {
            let inspection = inspect(bytes, "ps1", &ScriptSignatureLimits::default());
            assert_eq!(
                inspection.status,
                ScriptSignatureStatus::CryptographicallyValid,
                "{name}: {:?}",
                inspection.issues
            );
            assert_eq!(inspection.encoding, expected_encoding, "{name}");
            assert_eq!(inspection.content_digest_valid, Some(true), "{name}");
            assert_eq!(
                inspection.cryptographic_signature_valid,
                Some(true),
                "{name}"
            );
            assert!(!inspection.signers.is_empty(), "{name}");
        }
    }

    #[test]
    fn validates_signed_non_ascii_utf8_and_raw_offsets() {
        let bytes = include_bytes!("../tests/fixtures/valid-nonascii.ps1");
        let inspection = inspect(bytes, "ps1", &ScriptSignatureLimits::default());
        assert_eq!(
            inspection.status,
            ScriptSignatureStatus::CryptographicallyValid,
            "{:?}",
            inspection.issues
        );
        assert_eq!(inspection.encoding, ScriptEncoding::Utf8);
        assert_eq!(inspection.content_digest_valid, Some(true));
        assert_eq!(inspection.signature_start, 28);
        assert_eq!(inspection.signature_end, bytes.len());
        assert!(bytes[inspection.signature_start..].starts_with(b"\r\n# SIG # Begin"));
    }

    #[test]
    fn validates_xml_style_and_timestamped_signatures() {
        let xml = inspect(
            include_bytes!("../tests/fixtures/valid-types.ps1xml"),
            "ps1xml",
            &ScriptSignatureLimits::default(),
        );
        assert_eq!(
            xml.status,
            ScriptSignatureStatus::CryptographicallyValid,
            "{:?}",
            xml.issues
        );
        assert_eq!(xml.block_style, SignatureBlockStyle::XmlComment);

        let timestamped = inspect(
            include_bytes!("../tests/fixtures/valid-timestamped.ps1"),
            "ps1",
            &ScriptSignatureLimits::default(),
        );
        assert_eq!(
            timestamped.status,
            ScriptSignatureStatus::CryptographicallyValid,
            "{:?}",
            timestamped.issues
        );
        assert!(timestamped.timestamp.present);
        assert_eq!(timestamped.timestamp.cryptographic_valid, Some(true));
        assert_ne!(
            timestamped.timestamp.signers,
            [] as [model::ScriptSigner; 0]
        );
        assert!(timestamped.timestamp.signing_time.is_some());
    }

    #[test]
    fn exhausted_caller_limits_are_limited_not_invalid() {
        let valid = include_bytes!("../tests/fixtures/valid-ascii.ps1");
        for limits in [
            ScriptSignatureLimits {
                max_certificates: 0,
                ..ScriptSignatureLimits::default()
            },
            ScriptSignatureLimits {
                max_signers: 0,
                ..ScriptSignatureLimits::default()
            },
        ] {
            let inspection = inspect(valid, "ps1", &limits);
            assert_eq!(
                inspection.status,
                ScriptSignatureStatus::Limited,
                "{limits:?}: {:?}",
                inspection.issues
            );
            assert_eq!(inspection.content_digest_valid, Some(true));
            assert_eq!(inspection.cryptographic_signature_valid, None);
            assert_ne!(inspection.issues, [] as [std::string::String; 0]);
        }

        let small_signature = inspect(
            valid,
            "ps1",
            &ScriptSignatureLimits {
                max_signature_bytes: 16,
                ..ScriptSignatureLimits::default()
            },
        );
        assert_eq!(small_signature.status, ScriptSignatureStatus::Limited);

        let large_script = inspect(
            include_bytes!("../tests/fixtures/valid-utf16le.ps1"),
            "ps1",
            &ScriptSignatureLimits {
                max_script_bytes: 16,
                ..ScriptSignatureLimits::default()
            },
        );
        assert_eq!(large_script.status, ScriptSignatureStatus::Limited);
        assert_eq!(large_script.encoding, ScriptEncoding::Utf16Le);

        let tampered = inspect(
            include_bytes!("../tests/fixtures/tampered.ps1"),
            "ps1",
            &ScriptSignatureLimits {
                max_signers: 0,
                ..ScriptSignatureLimits::default()
            },
        );
        assert_eq!(tampered.status, ScriptSignatureStatus::Invalid);
        assert_eq!(tampered.content_digest_valid, Some(false));
    }

    #[test]
    fn issue_cap_applies_to_early_returns() {
        let limits = ScriptSignatureLimits {
            max_script_bytes: 1,
            max_issues: 0,
            ..ScriptSignatureLimits::default()
        };
        assert_eq!(
            inspect(b"Write-Output safe", "txt", &limits).issues,
            [] as [std::string::String; 0]
        );
        assert_eq!(
            inspect(b"Write-Output safe", "ps1", &limits).issues,
            [] as [std::string::String; 0]
        );
        let malformed =
            b"# SIG # Begin signature block\r\n# !!!!\r\n# SIG # End signature block\r\n";
        assert_eq!(
            inspect(
                malformed,
                "ps1",
                &ScriptSignatureLimits {
                    max_issues: 0,
                    ..ScriptSignatureLimits::default()
                }
            )
            .issues,
            [] as [std::string::String; 0]
        );
    }

    #[test]
    fn detects_tampered_windows_generated_script() {
        let inspection = inspect(
            include_bytes!("../tests/fixtures/tampered.ps1"),
            "ps1",
            &ScriptSignatureLimits::default(),
        );
        assert_eq!(inspection.status, ScriptSignatureStatus::Invalid);
        assert_eq!(inspection.content_digest_valid, Some(false));
        assert_eq!(inspection.cryptographic_signature_valid, Some(true));
    }
}
