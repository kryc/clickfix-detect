use crate::ReportEngine;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportScriptSignatureStatus {
    NotPresent,
    Parsed,
    IntegrityValid,
    CryptographicallyValid,
    Invalid,
    Limited,
    Unsupported,
}

impl From<emulator_core::ScriptSignatureStatus> for ReportScriptSignatureStatus {
    fn from(status: emulator_core::ScriptSignatureStatus) -> Self {
        match status {
            emulator_core::ScriptSignatureStatus::NotPresent => Self::NotPresent,
            emulator_core::ScriptSignatureStatus::Parsed => Self::Parsed,
            emulator_core::ScriptSignatureStatus::IntegrityValid => Self::IntegrityValid,
            emulator_core::ScriptSignatureStatus::CryptographicallyValid => {
                Self::CryptographicallyValid
            }
            emulator_core::ScriptSignatureStatus::Invalid => Self::Invalid,
            emulator_core::ScriptSignatureStatus::Limited => Self::Limited,
            emulator_core::ScriptSignatureStatus::Unsupported => Self::Unsupported,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportScriptEncoding {
    Utf8,
    Utf8Bom,
    Utf16Le,
    Utf16Be,
    Utf32Le,
    Utf32Be,
}

impl From<emulator_core::ScriptEncoding> for ReportScriptEncoding {
    fn from(encoding: emulator_core::ScriptEncoding) -> Self {
        match encoding {
            emulator_core::ScriptEncoding::Utf8 => Self::Utf8,
            emulator_core::ScriptEncoding::Utf8Bom => Self::Utf8Bom,
            emulator_core::ScriptEncoding::Utf16Le => Self::Utf16Le,
            emulator_core::ScriptEncoding::Utf16Be => Self::Utf16Be,
            emulator_core::ScriptEncoding::Utf32Le => Self::Utf32Le,
            emulator_core::ScriptEncoding::Utf32Be => Self::Utf32Be,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportSignatureBlockStyle {
    HashComment,
    XmlComment,
    MofComment,
}

impl From<emulator_core::SignatureBlockStyle> for ReportSignatureBlockStyle {
    fn from(style: emulator_core::SignatureBlockStyle) -> Self {
        match style {
            emulator_core::SignatureBlockStyle::HashComment => Self::HashComment,
            emulator_core::SignatureBlockStyle::XmlComment => Self::XmlComment,
            emulator_core::SignatureBlockStyle::MofComment => Self::MofComment,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportScriptSigner {
    pub subject: String,
    pub issuer: String,
    pub serial_number: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256_thumbprint: Option<String>,
    pub digest_algorithm: String,
    pub signature_algorithm: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_time: Option<String>,
}

impl From<emulator_core::ScriptSigner> for ReportScriptSigner {
    fn from(signer: emulator_core::ScriptSigner) -> Self {
        Self {
            subject: signer.subject,
            issuer: signer.issuer,
            serial_number: signer.serial_number,
            sha256_thumbprint: signer.sha256_thumbprint,
            digest_algorithm: signer.digest_algorithm,
            signature_algorithm: signer.signature_algorithm,
            signing_time: signer.signing_time,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportScriptTimestamp {
    pub present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cryptographic_valid: Option<bool>,
    pub signer_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_time: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signers: Vec<ReportScriptSigner>,
}

impl From<emulator_core::ScriptTimestamp> for ReportScriptTimestamp {
    fn from(timestamp: emulator_core::ScriptTimestamp) -> Self {
        Self {
            present: timestamp.present,
            cryptographic_valid: timestamp.cryptographic_valid,
            signer_count: timestamp.signer_count,
            signing_time: timestamp.signing_time,
            signers: timestamp.signers.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportScriptSignatureInspection {
    pub status: ReportScriptSignatureStatus,
    pub extension: String,
    pub encoding: ReportScriptEncoding,
    pub block_style: ReportSignatureBlockStyle,
    pub signed_content_bytes: usize,
    pub signature_start: usize,
    pub signature_end: usize,
    pub signature_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest_algorithm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub embedded_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub computed_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_digest_valid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cms_message_digest_valid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cryptographic_signature_valid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_chain_valid: Option<bool>,
    pub signer_count: usize,
    pub certificate_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signers: Vec<ReportScriptSigner>,
    pub timestamp: ReportScriptTimestamp,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issues: Vec<String>,
}

impl From<emulator_core::ScriptSignatureInspection> for ReportScriptSignatureInspection {
    fn from(inspection: emulator_core::ScriptSignatureInspection) -> Self {
        Self {
            status: inspection.status.into(),
            extension: inspection.extension,
            encoding: inspection.encoding.into(),
            block_style: inspection.block_style.into(),
            signed_content_bytes: inspection.signed_content_bytes,
            signature_start: inspection.signature_start,
            signature_end: inspection.signature_end,
            signature_bytes: inspection.signature_bytes,
            digest_algorithm: inspection.digest_algorithm,
            embedded_digest: inspection.embedded_digest,
            computed_digest: inspection.computed_digest,
            content_digest_valid: inspection.content_digest_valid,
            cms_message_digest_valid: inspection.cms_message_digest_valid,
            cryptographic_signature_valid: inspection.cryptographic_signature_valid,
            certificate_chain_valid: inspection.certificate_chain_valid,
            signer_count: inspection.signer_count,
            certificate_count: inspection.certificate_count,
            signers: inspection.signers.into_iter().map(Into::into).collect(),
            timestamp: inspection.timestamp.into(),
            issues: inspection.issues,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportScriptSignatureSource {
    pub name: String,
    pub engine: ReportEngine,
    pub depth: usize,
}

impl From<emulator_core::ScriptSignatureSource> for ReportScriptSignatureSource {
    fn from(source: emulator_core::ScriptSignatureSource) -> Self {
        Self {
            name: source.name,
            engine: source.engine.into(),
            depth: source.depth,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportScriptSignatureRecord {
    pub sha256: String,
    pub inspection: ReportScriptSignatureInspection,
    pub sources: Vec<ReportScriptSignatureSource>,
}

impl From<emulator_core::ScriptSignatureRecord> for ReportScriptSignatureRecord {
    fn from(record: emulator_core::ScriptSignatureRecord) -> Self {
        Self {
            sha256: record.sha256,
            inspection: record.inspection.into(),
            sources: record.sources.into_iter().map(Into::into).collect(),
        }
    }
}

pub(crate) fn map_signatures(
    records: Vec<emulator_core::ScriptSignatureRecord>,
) -> Vec<ReportScriptSignatureRecord> {
    records.into_iter().map(Into::into).collect()
}
