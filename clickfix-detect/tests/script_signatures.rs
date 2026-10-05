use clickfix_detect::{Detector, DetectorInput, Verdict, REPORT_SCHEMA_VERSION};
use emulator_core::ScriptSignatureStatus;

#[test]
fn direct_signed_powershell_input_exposes_signature_metadata() {
    let report = Detector::default()
        .analyze(DetectorInput::powershell_script(include_str!(
            "../../script-signature-inspector/tests/fixtures/valid-ascii.ps1"
        )))
        .unwrap();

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
            "../../script-signature-inspector/tests/fixtures/tampered.ps1"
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
