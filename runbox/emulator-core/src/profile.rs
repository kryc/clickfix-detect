use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AnalysisLimits {
    pub max_input_bytes: usize,
    pub max_steps: usize,
    pub max_execution_steps: Option<usize>,
    pub max_depth: usize,
    /// Limit recursive fallback calls in cmd batch execution.
    pub max_cmd_native_call_depth: usize,
    pub max_loop_iterations: usize,
    pub max_decode_passes: usize,
    pub max_child_processes: usize,
    pub max_process_records: usize,
    /// Maximum allocation requested for one cooperative byte pipe.
    pub max_pipe_buffer_bytes: usize,
    pub max_artifact_bytes: usize,
    pub max_artifacts: usize,
    pub max_total_artifact_bytes: usize,
    pub max_total_evidence_bytes: usize,
    /// Limit bytes explicitly accounted by cooperating Runbox components.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_accounted_memory_bytes: Option<usize>,
    pub max_virtual_files: usize,
    /// Maximum additional hard-link paths beyond each file's first path.
    pub max_virtual_hard_links: usize,
    pub max_open_virtual_files: usize,
    pub max_total_virtual_file_bytes: usize,
    pub max_virtual_volume_bytes: u64,
    pub max_binary_inspections: usize,
    pub max_binary_inspection_bytes: usize,
    pub max_script_signature_inspections: usize,
    pub max_script_signature_bytes: usize,
    pub max_causal_edges: usize,
    pub max_trace_events: usize,
    pub max_event_subscribers: usize,
    pub max_event_subscriber_queue: usize,
    #[serde(alias = "max_iocs")]
    pub max_observables: usize,
    pub max_warnings: usize,
}

impl Default for AnalysisLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 1024 * 1024,
            max_steps: 20_000,
            max_execution_steps: None,
            max_depth: 12,
            max_cmd_native_call_depth: 8,
            max_loop_iterations: 1_000,
            max_decode_passes: 12,
            max_child_processes: 64,
            max_process_records: 4_096,
            max_pipe_buffer_bytes: 64 * 1024,
            max_artifact_bytes: 4 * 1024 * 1024,
            max_artifacts: 256,
            max_total_artifact_bytes: 16 * 1024 * 1024,
            max_total_evidence_bytes: 16 * 1024 * 1024,
            max_accounted_memory_bytes: None,
            max_virtual_files: 1_024,
            max_virtual_hard_links: 4_096,
            max_open_virtual_files: 1_024,
            max_total_virtual_file_bytes: 16 * 1024 * 1024,
            max_virtual_volume_bytes: u64::MAX,
            max_binary_inspections: 64,
            max_binary_inspection_bytes: 8 * 1024 * 1024,
            max_script_signature_inspections: 128,
            max_script_signature_bytes: 8 * 1024 * 1024,
            max_causal_edges: 4_096,
            max_trace_events: 50_000,
            max_event_subscribers: 16,
            max_event_subscriber_queue: 1_024,
            max_observables: 4_096,
            max_warnings: 1_024,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum HostPlatform {
    #[default]
    Windows,
    MacOs,
    Linux,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClockSource {
    #[default]
    Deterministic,
    Host,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RandomSource {
    #[default]
    Deterministic,
    Host,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualTime {
    pub unix_millis: i64,
    pub iso8601: String,
    pub windows_date: String,
    pub windows_time: String,
}

impl VirtualTime {
    #[must_use]
    pub fn deterministic() -> Self {
        Self {
            unix_millis: 1_704_067_200_000,
            iso8601: "2024-01-01T00:00:00Z".into(),
            windows_date: "Mon 01/01/2024".into(),
            windows_time: "00:00:00.00".into(),
        }
    }

    pub(crate) fn host() -> Self {
        let now = chrono::Utc::now();
        Self {
            unix_millis: now.timestamp_millis(),
            iso8601: now.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            windows_date: now.format("%a %m/%d/%Y").to_string(),
            windows_time: format!(
                "{}.{:02}",
                now.format("%H:%M:%S"),
                now.timestamp_subsec_millis() / 10
            ),
        }
    }
}

/// Platform and resource settings for a Runbox instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RunboxProfile {
    pub platform: HostPlatform,
    pub limits: AnalysisLimits,
    pub clock: ClockSource,
    pub randomness: RandomSource,
    /// Environment overrides; `None` removes a preset variable.
    pub environment: BTreeMap<String, Option<String>>,
}

impl Default for RunboxProfile {
    fn default() -> Self {
        Self::windows()
    }
}

impl RunboxProfile {
    #[must_use]
    pub fn windows() -> Self {
        Self {
            platform: HostPlatform::Windows,
            limits: AnalysisLimits::default(),
            clock: ClockSource::Deterministic,
            randomness: RandomSource::Deterministic,
            environment: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn macos() -> Self {
        Self {
            platform: HostPlatform::MacOs,
            limits: AnalysisLimits::default(),
            clock: ClockSource::Deterministic,
            randomness: RandomSource::Deterministic,
            environment: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn linux() -> Self {
        Self {
            platform: HostPlatform::Linux,
            limits: AnalysisLimits::default(),
            clock: ClockSource::Deterministic,
            randomness: RandomSource::Deterministic,
            environment: BTreeMap::new(),
        }
    }
}
