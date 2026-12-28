use clickfix_detect::ReportScriptSignatureStatus as ScriptSignatureStatus;
use clickfix_detect::{
    AnalysisMode, Detector, DetectorError, DetectorInput, InputKind, Verdict, REPORT_SCHEMA_VERSION,
};

#[test]
fn direct_signed_powershell_input_exposes_signature_metadata() {
    let (report, runbox) = Detector::default()
        .analyze_with_mode_retaining_runbox(
            DetectorInput::powershell_script(include_str!(
                "../../runbox/script-signature-inspector/tests/fixtures/valid-ascii.ps1"
            )),
            AnalysisMode::Thorough,
        )
        .unwrap();

    let snapshot = runbox.unwrap().host().snapshot();
    assert_eq!(
        serde_json::to_value(&report.script_signatures).unwrap(),
        serde_json::to_value(&snapshot.script_signatures).unwrap()
    );
    assert_eq!(REPORT_SCHEMA_VERSION, "7");
    assert_eq!(report.script_signatures.len(), 1);
    assert_eq!(
        report.script_signatures[0].inspection.status,
        ScriptSignatureStatus::CryptographicallyValid
    );
    assert_eq!(report.script_signatures[0].sources[0].name, "input.ps1");
    assert!(report
        .findings
        .iter()
        .any(|finding| finding.rule_id == "powershell.signature-valid"));
    assert!(!report
        .findings
        .iter()
        .any(|finding| finding.rule_id == "powershell.signature-invalid"));
    assert_eq!(report.risk.score, 0);
    assert_eq!(report.verdict, Verdict::Benign);
}

#[test]
fn tampered_powershell_signature_is_scored_without_hiding_behavior() {
    let report = Detector::default()
        .analyze(DetectorInput::powershell_script(include_str!(
            "../../runbox/script-signature-inspector/tests/fixtures/tampered.ps1"
        )))
        .unwrap();

    assert_eq!(report.script_signatures.len(), 1);
    assert_eq!(
        report.script_signatures[0].inspection.content_digest_valid,
        Some(false)
    );
    assert!(report
        .findings
        .iter()
        .any(|finding| finding.rule_id == "powershell.signature-invalid"));
    assert!(report.risk.score >= 20);
    assert_eq!(report.verdict, Verdict::Suspicious);
}

#[test]
fn byte_input_keeps_original_encoding_for_signature_and_hash() {
    let bytes =
        include_bytes!("../../runbox/script-signature-inspector/tests/fixtures/valid-utf16le.ps1");
    let input = DetectorInput::from_bytes(InputKind::PowerShellScript, bytes.to_vec()).unwrap();
    assert!(!input.content.starts_with('\u{feff}'));
    let report = Detector::default().analyze(input).unwrap();

    assert_eq!(
        report.script_signatures[0].inspection.status,
        ScriptSignatureStatus::CryptographicallyValid
    );
    assert_eq!(report.input.size, bytes.len());
    assert_eq!(
        report.input.sha256.as_deref(),
        Some(emulator_core::sha256_hex(bytes).as_str())
    );
}

#[test]
fn byte_input_rejects_invalid_text() {
    assert!(matches!(
        DetectorInput::from_bytes(InputKind::RawCommand, vec![0xff, 0xfe, b'A']),
        Err(DetectorError::InvalidEncoding(_))
    ));
}

#[test]
fn direct_input_inspection_shares_the_host_budget() {
    let limits = emulator_core::AnalysisLimits {
        max_script_signature_inspections: 0,
        ..emulator_core::AnalysisLimits::default()
    };
    let report = Detector::new(limits)
        .analyze_full(DetectorInput::powershell_script(include_str!(
            "../../runbox/script-signature-inspector/tests/fixtures/valid-ascii.ps1"
        )))
        .unwrap();

    assert!(report.script_signatures.is_empty());
    assert!(report.trace.iter().any(|event| {
        event.kind == clickfix_detect::ReportEventKind::LimitReached
            && event
                .message
                .contains("script signature inspection count limit")
    }));
}
