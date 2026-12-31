use clickfix_detect::{
    AnalysisMode, AnalysisReport, Detector, DetectorError, DetectorInput, InputKind,
    MAX_DETECTOR_INPUT_BYTES,
};
use emulator_core::AnalysisLimits;
use serde::Serialize;
use wasm_bindgen::prelude::*;

const DEFAULT_WASM_MEMORY_LIMIT_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
enum InputMode {
    Auto,
    Command,
    PowerShell,
    Bash,
    LinuxBash,
}

impl InputMode {
    fn parse(value: &str) -> Result<Self, JsValue> {
        match value.to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "command" | "cmd" => Ok(Self::Command),
            "powershell" | "ps1" => Ok(Self::PowerShell),
            "bash" | "sh" | "zsh" => Ok(Self::Bash),
            "linux" | "linux-bash" => Ok(Self::LinuxBash),
            _ => Err(JsError::new(
                "input kind must be auto, command, powershell, bash, or linux-bash",
            )
            .into()),
        }
    }
}

#[derive(Serialize)]
struct WasmAnalysis<T> {
    input_kind: &'static str,
    report: T,
}

/// Analyze one payload and return the complete detector report as a JavaScript value.
///
/// # Errors
///
/// Returns a JavaScript error when the input kind is invalid, analysis fails,
/// or the report cannot be converted to a JavaScript value.
#[wasm_bindgen]
pub fn analyze_payload(payload: &str, input_kind: &str) -> Result<JsValue, JsValue> {
    analyze_payload_with_mode(payload, input_kind, AnalysisMode::HotPath)
}

/// Analyze one payload without allowing the prefilter to skip emulation.
///
/// # Errors
///
/// Returns a JavaScript error when the input kind is invalid, analysis fails,
/// or the report cannot be converted to a JavaScript value.
#[wasm_bindgen]
pub fn analyze_payload_thorough(payload: &str, input_kind: &str) -> Result<JsValue, JsValue> {
    analyze_payload_with_mode(payload, input_kind, AnalysisMode::Thorough)
}

/// Analyze one payload with a caller-configured Runbox accounted-memory limit.
///
/// The limit applies to allocations that Runbox explicitly accounts for; it is
/// a soft budget, not a cap on the WebAssembly instance's total memory.
///
/// # Errors
///
/// Returns a JavaScript error when the input kind is invalid, analysis fails,
/// or the report cannot be converted to a JavaScript value.
#[wasm_bindgen]
pub fn analyze_payload_with_memory_limit(
    payload: &str,
    input_kind: &str,
    memory_limit_bytes: u32,
) -> Result<JsValue, JsValue> {
    analyze_payload_with_memory_limit_and_mode(
        payload,
        input_kind,
        AnalysisMode::HotPath,
        memory_limit_bytes as usize,
    )
}

/// Thoroughly analyze one payload with a caller-configured Runbox memory limit.
///
/// The limit applies to allocations that Runbox explicitly accounts for; it is
/// a soft budget, not a cap on the WebAssembly instance's total memory.
///
/// # Errors
///
/// Returns a JavaScript error when the input kind is invalid, analysis fails,
/// or the report cannot be converted to a JavaScript value.
#[wasm_bindgen]
pub fn analyze_payload_thorough_with_memory_limit(
    payload: &str,
    input_kind: &str,
    memory_limit_bytes: u32,
) -> Result<JsValue, JsValue> {
    analyze_payload_with_memory_limit_and_mode(
        payload,
        input_kind,
        AnalysisMode::Thorough,
        memory_limit_bytes as usize,
    )
}

fn analyze_payload_with_mode(
    payload: &str,
    input_kind: &str,
    analysis_mode: AnalysisMode,
) -> Result<JsValue, JsValue> {
    analyze_payload_with_memory_limit_and_mode(
        payload,
        input_kind,
        analysis_mode,
        DEFAULT_WASM_MEMORY_LIMIT_BYTES,
    )
}

fn analyze_payload_with_memory_limit_and_mode(
    payload: &str,
    input_kind: &str,
    analysis_mode: AnalysisMode,
    memory_limit_bytes: usize,
) -> Result<JsValue, JsValue> {
    let mode = InputMode::parse(input_kind)?;
    let (kind_name, report) =
        analyze_with_memory_limit(payload, mode, analysis_mode, memory_limit_bytes)
            .map_err(|error| JsError::new(&error.to_string()))?;
    WasmAnalysis {
        input_kind: kind_name,
        report,
    }
    .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
    .map_err(|error| JsError::new(&error.to_string()).into())
}

#[cfg(test)]
fn analyze_with_mode(
    payload: &str,
    mode: InputMode,
    analysis_mode: AnalysisMode,
) -> Result<(&'static str, AnalysisReport), DetectorError> {
    analyze_with_memory_limit(
        payload,
        mode,
        analysis_mode,
        DEFAULT_WASM_MEMORY_LIMIT_BYTES,
    )
}

fn analyze_with_memory_limit(
    payload: &str,
    mode: InputMode,
    analysis_mode: AnalysisMode,
    memory_limit_bytes: usize,
) -> Result<(&'static str, AnalysisReport), DetectorError> {
    // Reject by size before automatic kind inference lowercases and scans it.
    if payload.len() > MAX_DETECTOR_INPUT_BYTES {
        return Err(DetectorError::InputTooLarge);
    }
    let kind = match mode {
        InputMode::PowerShell => InputKind::PowerShellScript,
        InputMode::Bash => InputKind::BashScript,
        InputMode::LinuxBash => InputKind::LinuxShellScript,
        InputMode::Command => InputKind::RawCommand,
        InputMode::Auto => Detector::infer_input_kind(payload),
    };
    let (kind_name, input) = match kind {
        InputKind::PowerShellScript => ("powershell", DetectorInput::powershell_script(payload)),
        InputKind::BashScript => ("bash", DetectorInput::bash_script(payload)),
        InputKind::LinuxShellScript => ("linux-bash", DetectorInput::linux_shell_script(payload)),
        InputKind::RawCommand => ("command", DetectorInput::raw_command(payload)),
    };
    let detector = Detector::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(memory_limit_bytes),
        ..AnalysisLimits::default()
    });
    let report = detector.analyze_with_mode(input, analysis_mode)?;
    Ok((kind_name, report))
}

/// Classify clipboard text before full detector analysis.
///
/// # Errors
///
/// Returns a JavaScript error when the prefilter result cannot be converted to
/// a JavaScript value.
#[wasm_bindgen]
pub fn prefilter_payload(payload: &str) -> Result<JsValue, JsValue> {
    Detector::prefilter(payload)
        .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
        .map_err(|error| JsError::new(&error.to_string()).into())
}

#[wasm_bindgen]
#[must_use]
pub fn detector_version() -> String {
    env!("CARGO_PKG_VERSION").into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_auto_input_is_rejected_before_inference() {
        let payload = "A".repeat(MAX_DETECTOR_INPUT_BYTES + 1);
        assert!(matches!(
            analyze_with_mode(&payload, InputMode::Auto, AnalysisMode::HotPath),
            Err(DetectorError::InputTooLarge)
        ));
    }

    #[test]
    fn auto_mode_recognizes_script_kinds() {
        assert_eq!(
            Detector::infer_input_kind("Invoke-WebRequest https://example.invalid"),
            InputKind::PowerShellScript
        );
        assert_eq!(
            Detector::infer_input_kind("mshta https://example.invalid"),
            InputKind::RawCommand
        );
        assert_eq!(
            Detector::infer_input_kind("name=world; echo \"$name\""),
            InputKind::LinuxShellScript
        );
    }

    #[test]
    fn wasm_memory_limit_controls_runbox_accounting() {
        let payload = "cat /etc/os-release";
        let (_, limited) =
            analyze_with_memory_limit(payload, InputMode::LinuxBash, AnalysisMode::Thorough, 0)
                .unwrap();
        assert!(matches!(
            limited.analysis_status,
            clickfix_detect::AnalysisStatus::Partial
        ));
        assert!(limited.confidence.limits_reached > 0);

        let (_, sufficient) = analyze_with_memory_limit(
            payload,
            InputMode::LinuxBash,
            AnalysisMode::Thorough,
            1024 * 1024,
        )
        .unwrap();
        assert!(matches!(
            sufficient.analysis_status,
            clickfix_detect::AnalysisStatus::Emulated
        ));
    }
}
