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
    json.as_object_mut().unwrap().remove("unlinked_file_writes");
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
    value
        .as_object_mut()
        .unwrap()
        .remove("unlinked_file_writes");
    let legacy: emulator_core::HostSnapshot = serde_json::from_value(value).unwrap();
    assert!(legacy.deleted_files.is_empty());
    assert!(legacy.displaced_files.is_empty());
    assert!(legacy.unlinked_file_writes.is_empty());
}

#[test]
fn report_includes_writes_to_unlinked_file_handles() {
    let report = Detector::default()
        .analyze_full(DetectorInput::powershell_script(
            r"Set-Content 'C:\Temp\source' ABC
              $stream = [IO.FileStream]::new('C:\Temp\source')
              Remove-Item 'C:\Temp\source'
              $stream.WriteByte(90)
              $stream.Close()",
        ))
        .unwrap();
    let json = serde_json::to_value(report).unwrap();
    assert_eq!(json["unlinked_file_writes"][0]["path"], r"c:\temp\source");
    assert!(json["unlinked_file_writes"][0]["text"]
        .as_str()
        .unwrap()
        .starts_with('Z'));
}

#[test]
fn partial_report_includes_unlinked_write_that_exhausted_evidence() {
    let detector = Detector::new(AnalysisLimits {
        max_total_evidence_bytes: 7,
        ..AnalysisLimits::default()
    });
    let report = detector
        .analyze_full(DetectorInput::powershell_script(
            r"Set-Content 'C:\Temp\source' ABC
              $stream = [IO.FileStream]::new('C:\Temp\source')
              Remove-Item 'C:\Temp\source'
              $stream.WriteByte(90)",
        ))
        .unwrap();
    assert!(matches!(report.analysis_status, AnalysisStatus::Partial));
    let json = serde_json::to_value(report).unwrap();
    assert!(json["unlinked_file_writes"][0]["text"]
        .as_str()
        .unwrap()
        .starts_with('Z'));
}
