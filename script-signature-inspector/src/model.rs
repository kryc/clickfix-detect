use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptSignatureStatus {
    NotPresent,
    Parsed,
    IntegrityValid,
    CryptographicallyValid,
    Invalid,
    Limited,
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptEncoding {
    Utf8,
    Utf8Bom,
    Utf16Le,
    Utf16Be,
    Utf32Le,
    Utf32Be,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureBlockStyle {
    HashComment,
    XmlComment,
    MofComment,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptSigner {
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptTimestamp {
    pub present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cryptographic_valid: Option<bool>,
    pub signer_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_time: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signers: Vec<ScriptSigner>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptSignatureInspection {
    pub status: ScriptSignatureStatus,
    pub extension: String,
    pub encoding: ScriptEncoding,
    pub block_style: SignatureBlockStyle,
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
    pub signers: Vec<ScriptSigner>,
    pub timestamp: ScriptTimestamp,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issues: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ScriptSignatureLimits {
    pub max_script_bytes: usize,
    pub max_signature_bytes: usize,
    pub max_certificates: usize,
    pub max_signers: usize,
    pub max_issues: usize,
}

impl Default for ScriptSignatureLimits {
    fn default() -> Self {
        Self {
            max_script_bytes: 8 * 1024 * 1024,
            max_signature_bytes: 1024 * 1024,
            max_certificates: 32,
            max_signers: 16,
            max_issues: 32,
        }
    }
}
