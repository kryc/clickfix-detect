use clickfix_detect::{AnalysisReport, AnalysisStatus, Detector, DetectorInput};
use emulator_core::AnalysisLimits;
use serde_json::json;

#[test]
fn report_preserves_live_and_deleted_symbolic_link_targets() {
    let report = Detector::default()
        .analyze_full(DetectorInput::linux_shell_script(
            "ln -s ../target /tmp/live; ln -s missing /tmp/deleted; rm /tmp/deleted",
        ))
        .unwrap();
    let json = serde_json::to_value(report).unwrap();
    assert_eq!(
        json["virtual_symbolic_links"],
        json!([{"path": "/tmp/live", "target": "../target"}])
    );
    assert_eq!(json["deleted_symbolic_links"][0]["path"], "/tmp/deleted");
    assert_eq!(json["deleted_symbolic_links"][0]["target"], "missing");
    assert_eq!(json["deleted_symbolic_links"][0]["size"], 7);
    assert_eq!(json["deleted_symbolic_links"][0]["id"], 1);
    assert_eq!(
        json["deleted_symbolic_links"][0]["sha256"],
        emulator_core::sha256_hex(b"missing")
    );
    let _: AnalysisReport = serde_json::from_value(json.clone()).unwrap();
    let mut legacy = json;
    let fields = legacy.as_object_mut().unwrap();
    fields.remove("virtual_symbolic_links");
    fields.remove("deleted_symbolic_links");
    let restored: AnalysisReport = serde_json::from_value(legacy).unwrap();
    assert!(restored.virtual_symbolic_links.is_empty());
    assert!(restored.deleted_symbolic_links.is_empty());
}

#[test]
fn partial_report_preserves_the_link_that_exhausted_evidence() {
    let detector = Detector::new(AnalysisLimits {
        max_total_evidence_bytes: 3,
        max_trace_events: 0,
        ..AnalysisLimits::default()
    });
    let report = detector
        .analyze_full(DetectorInput::linux_shell_script(
            "ln -s long-target /tmp/link; rm /tmp/link; echo later",
        ))
        .unwrap();
    assert!(matches!(report.analysis_status, AnalysisStatus::Partial));
    let json = serde_json::to_value(report).unwrap();
    assert_eq!(json["deleted_symbolic_links"][0]["target"], "long-target");
}

#[test]
fn report_preserves_displaced_symbolic_link_targets_on_success_and_interruption() {
    for (script, exhausted) in [
        (
            "ln -s old /tmp/destination; ln -s new /tmp/source; mv /tmp/source /tmp/destination",
            false,
        ),
        (
            "ln -s old /tmp/destination; ln -s new /tmp/source; mv /tmp/source /tmp/destination",
            true,
        ),
        (
            "ln -s old /tmp/destination; printf new > /tmp/source; mv /tmp/source /tmp/destination",
            false,
        ),
        (
            "ln -s old /tmp/destination; printf new > /tmp/source; mv /tmp/source /tmp/destination",
            true,
        ),
    ] {
        let detector = Detector::new(AnalysisLimits {
            max_total_evidence_bytes: if exhausted { 3 } else { 4 },
            ..AnalysisLimits::default()
        });
        let report = detector
            .analyze_full(DetectorInput::linux_shell_script(script))
            .unwrap();
        if exhausted {
            assert!(matches!(report.analysis_status, AnalysisStatus::Partial));
        }
        let json = serde_json::to_value(report).unwrap();
        assert_eq!(json["displaced_symbolic_links"][0]["target"], "old");
        assert_eq!(
            json["displaced_symbolic_links"][0]["move_completed"],
            !exhausted
        );
        assert!(json.get("deleted_symbolic_links").is_none());
        let _: AnalysisReport = serde_json::from_value(json.clone()).unwrap();
        let mut legacy = json;
        legacy
            .as_object_mut()
            .unwrap()
            .remove("displaced_symbolic_links");
        let restored: AnalysisReport = serde_json::from_value(legacy).unwrap();
        assert!(restored.displaced_symbolic_links.is_empty());
    }
}
