use clickfix_detect::{Detector, DetectorInput, InputKind};

#[test]
fn inert_fixtures_match_golden_reports() {
    let cases: &[(InputKind, &[u8], &str)] = &[
        (
            InputKind::RawCommand,
            include_bytes!("fixtures/benign_prompt_command.txt"),
            include_str!("fixtures/benign_prompt_report.json"),
        ),
        (
            InputKind::RawCommand,
            include_bytes!("fixtures/suspicious_inert_encoded_command.txt"),
            include_str!("fixtures/suspicious_encoded_report.json"),
        ),
        (
            InputKind::PowerShellScript,
            include_bytes!("fixtures/benign_obfuscated.ps1"),
            include_str!("fixtures/benign_obfuscated_report.json"),
        ),
    ];
    for (kind, input, expected) in cases {
        let report = Detector::default()
            .analyze_full(DetectorInput::from_bytes(*kind, input.to_vec()).unwrap())
            .unwrap();
        let expected: serde_json::Value = serde_json::from_str(expected).unwrap();
        assert_eq!(serde_json::to_value(report).unwrap(), expected);
    }
}
