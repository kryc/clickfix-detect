mod analysis;
mod binary_classification;
mod calibration;
mod human_report;
mod prefilter;
mod report_binary;
mod report_causal;
mod report_files;
mod report_network;
mod report_platform;
mod report_signature;
mod report_trace;
mod rules;
mod safe_sources;

#[cfg(test)]
mod tests;

pub use binary_classification::BinaryCapability;
pub use calibration::{
    calibrate, CalibrationClass, CalibrationFeature, CalibrationFrequency, CalibrationInput,
    CalibrationReport, CalibrationSummary,
};
use emulator_core::{
    sha256_hex, AnalysisLimits, Engine, EventKind, HostSnapshot, InspectionStatus, NetworkActivity,
    NetworkPolicy, Observable, ObservableKind, ScriptSignatureStatus,
};
pub use human_report::render_human;
use prefilter::input_kind_name;
pub use report_binary::{
    BinaryInspection, BinaryInspectionRecord, ReportBinaryFormat, ReportBinaryHardening,
    ReportBinaryImport, ReportBinaryIndicator, ReportBinaryIndicatorKind,
    ReportBinaryInspectionSource, ReportBinaryKind, ReportBinarySection, ReportInspectionStatus,
    ReportSignatureValidation, ReportSignatureValidationStatus,
};
pub use report_causal::{ReportCausalEdge, ReportCausalEntity, ReportCausalRelation};
pub use report_files::{
    ReportAlternateStream, ReportArtifact, ReportArtifactKind, ReportDeletedFile,
    ReportDeletedSymbolicLink, ReportDisplacedFile, ReportDisplacedSymbolicLink,
    ReportExtendedAttribute, ReportUnlinkedFileWrite, ReportVirtualDirectory, ReportVirtualFile,
    ReportVirtualSymbolicLink,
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
use rules::{add_script_signature_findings, evaluate_rules};
use runbox_emulator::{Runbox, RunboxError, RunboxInput};
pub use safe_sources::{SafeSourcePolicy, DEFAULT_SAFE_SOURCE_URLS};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

pub const REPORT_SCHEMA_VERSION: &str = "8";
pub const MAX_DETECTOR_INPUT_BYTES: usize = 1024 * 1024;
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deleted_files: Vec<ReportDeletedFile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub displaced_files: Vec<ReportDisplacedFile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unlinked_file_writes: Vec<ReportUnlinkedFileWrite>,
    pub virtual_directories: Vec<ReportVirtualDirectory>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub virtual_symbolic_links: Vec<ReportVirtualSymbolicLink>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deleted_symbolic_links: Vec<ReportDeletedSymbolicLink>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub displaced_symbolic_links: Vec<ReportDisplacedSymbolicLink>,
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
}

fn runbox_input(kind: InputKind, content: &str) -> RunboxInput {
    match kind {
        InputKind::RawCommand => RunboxInput::RawCommand(content.into()),
        InputKind::PowerShellScript => RunboxInput::PowerShellScript(content.into()),
        InputKind::BashScript => RunboxInput::BashScript(content.into()),
        InputKind::LinuxShellScript => RunboxInput::LinuxShellScript(content.into()),
    }
}

fn partial_snapshot(runbox: &Runbox, error: &RunboxError, max_warnings: usize) -> HostSnapshot {
    let mut snapshot = runbox.host().snapshot();
    let warning = format!("analysis ended early: {error}");
    if snapshot.warnings.len() < max_warnings && !snapshot.warnings.contains(&warning) {
        snapshot.warnings.push(warning);
    }
    snapshot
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
        deleted_files: Vec::new(),
        displaced_files: Vec::new(),
        unlinked_file_writes: Vec::new(),
        virtual_directories: Vec::new(),
        virtual_symbolic_links: Vec::new(),
        deleted_symbolic_links: Vec::new(),
        displaced_symbolic_links: Vec::new(),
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
