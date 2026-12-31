use clickfix_detect::{Detector, DetectorInput, ReportEventKind, Verdict};
use emulator_core::{AnalysisLimits, Host, HostSnapshot, Observable, ObservableKind, VirtualHost};

const BENIGN_COMMAND: &str = include_str!("fixtures/benign_prompt_command.txt");
const BENIGN_OBFUSCATED: &str = include_str!("fixtures/benign_obfuscated.ps1");
const SUSPICIOUS_ENCODED: &str = include_str!("fixtures/suspicious_inert_encoded_command.txt");

#[test]
fn runbox_exposes_observables_and_accepts_legacy_limit_name() {
    let limits: AnalysisLimits = serde_json::from_str(r#"{"max_iocs":1}"#).unwrap();
    assert_eq!(limits.max_observables, 1);
    let limits_json = serde_json::to_value(&limits).unwrap();
    assert_eq!(limits_json["max_observables"], 1);
    assert!(limits_json.get("max_iocs").is_none());
    let mut host = VirtualHost::new(limits);
    host.add_observable(Observable {
        kind: ObservableKind::Domain,
        value: "example.invalid".into(),
        source: "test".into(),
        depth: 0,
    });
    let mut value = serde_json::to_value(host.snapshot()).unwrap();
    assert!(value.get("observables").is_some());
    assert!(value.get("iocs").is_none());
    let object = value.as_object_mut().unwrap();
    let observables = object.remove("observables").unwrap();
    object.insert("iocs".into(), observables);
    let legacy: HostSnapshot = serde_json::from_value(value).unwrap();
    assert_eq!(legacy.observables[0].value, "example.invalid");
}

#[test]
fn benign_clickfix_style_prompt_has_no_effects() {
    let report = Detector::default()
        .analyze(DetectorInput::raw_command(BENIGN_COMMAND.trim()))
        .unwrap();

    assert_eq!(report.verdict, Verdict::Benign);
    assert!(report.iocs.is_empty());
    assert!(report.virtual_files.is_empty());
    assert!(!report
        .trace
        .iter()
        .any(|event| event.kind == ReportEventKind::NetworkIntent));
}

#[test]
fn benign_obfuscation_is_explainable_but_not_malicious() {
    let report = Detector::default()
        .analyze(DetectorInput::powershell_script(BENIGN_OBFUSCATED))
        .unwrap();

    assert_eq!(report.verdict, Verdict::Benign);
    assert!(report
        .trace
        .iter()
        .any(|event| event.kind == ReportEventKind::Decode));
    assert!(!report
        .trace
        .iter()
        .any(|event| event.kind == ReportEventKind::NetworkIntent));
}

#[test]
fn inert_encoded_network_fixture_is_detected_without_fetching() {
    let report = Detector::default()
        .analyze(DetectorInput::raw_command(SUSPICIOUS_ENCODED.trim()))
        .unwrap();

    assert_eq!(report.verdict, Verdict::Malicious);
    assert!(report
        .iocs
        .iter()
        .any(|ioc| { ioc.value == "https://example.invalid/clickfix-test" }));
    assert_eq!(
        report.network_urls,
        ["https://example.invalid/clickfix-test"]
    );
    assert_eq!(report.network_activity.len(), 1);
    assert!(report.virtual_files.is_empty());
}
