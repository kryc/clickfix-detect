use clickfix_detect::{AnalysisReport, AnalysisStatus, Detector, DetectorInput};
use emulator_core::AnalysisLimits;

#[test]
fn report_includes_deleted_and_displaced_file_evidence() {
    let report = Detector::default()
        .analyze_full(DetectorInput::linux_shell_script(
            "printf old > /tmp/target; printf new > /tmp/source; \
             mv /tmp/source /tmp/target; rm /tmp/target",
        ))
        .unwrap();
    let mut json = serde_json::to_value(report).unwrap();
    assert_eq!(json["displaced_files"][0]["path"], "/tmp/target");
    assert_eq!(json["displaced_files"][0]["text"], "old");
    assert_eq!(json["displaced_files"][0]["move_completed"], true);
    assert_eq!(json["deleted_files"][0]["path"], "/tmp/target");
    assert_eq!(json["deleted_files"][0]["text"], "new");
    json.as_object_mut().unwrap().remove("deleted_files");
    json.as_object_mut().unwrap().remove("displaced_files");
    let _: AnalysisReport = serde_json::from_value(json).unwrap();
}

#[test]
fn partial_report_retains_the_file_that_exhausted_move_evidence() {
    let detector = Detector::new(AnalysisLimits {
        max_total_evidence_bytes: 3,
        ..AnalysisLimits::default()
    });
    let report = detector
        .analyze_full(DetectorInput::linux_shell_script(
            "printf old > /tmp/target; printf new > /tmp/source; mv /tmp/source /tmp/target",
        ))
        .unwrap();
    assert!(matches!(report.analysis_status, AnalysisStatus::Partial));
    let json = serde_json::to_value(report).unwrap();
    assert_eq!(json["displaced_files"][0]["text"], "old");
    assert_eq!(json["displaced_files"][0]["move_completed"], false);
}

#[test]
fn legacy_host_snapshots_deserialize_without_removed_file_fields() {
    let host = emulator_core::VirtualHost::linux(AnalysisLimits::default());
    let mut value = serde_json::to_value(host.snapshot()).unwrap();
    value.as_object_mut().unwrap().remove("deleted_files");
    value.as_object_mut().unwrap().remove("displaced_files");
    let legacy: emulator_core::HostSnapshot = serde_json::from_value(value).unwrap();
    assert!(legacy.deleted_files.is_empty());
    assert!(legacy.displaced_files.is_empty());
}
