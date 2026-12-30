use crate::{
    AnalysisReport, AnalysisStatus, Confidence, ReportInspectionStatus, ReportNetworkActivity,
    ReportScriptSignatureRecord,
};
use std::fmt::Write as _;

#[must_use]
pub fn render_human(report: &AnalysisReport) -> String {
    let mut output = String::new();
    writeln!(
        output,
        "Verdict: {:?}\nAnalysis: {:?} ({:?})\nRisk: {} / 100 ({:?})\nConfidence: {} / 100 ({:.0}% complete)",
        report.verdict,
        report.analysis_status,
        report.analysis_mode,
        report.risk.score,
        report.risk.level,
        report.confidence.score,
        report.confidence.completeness * 100.0
    ).expect("writing to a String cannot fail");
    writeln!(
        output,
        "Findings: {}  IOCs: {}  Artifacts: {}  Virtual files: {}",
        report.findings.len(),
        report.iocs.len(),
        report.artifacts.len(),
        report.virtual_files.len()
    )
    .expect("writing to a String cannot fail");
    if report.analysis_status == AnalysisStatus::PrefilterOnly {
        output.push_str("Prefilter: no known signals; hashing and emulation skipped\n");
    }

    if !report.findings.is_empty() {
        output.push_str("\nFindings\n");
        for finding in &report.findings {
            writeln!(
                output,
                "- [{:?}] {} (+{}): {}",
                finding.severity, finding.rule_id, finding.score, finding.title
            )
            .expect("writing to a String cannot fail");
            for evidence in &finding.evidence {
                writeln!(output, "  evidence: {evidence}")
                    .expect("writing to a String cannot fail");
            }
        }
    }
    if !report.iocs.is_empty() {
        output.push_str("\nIOCs\n");
        for ioc in &report.iocs {
            writeln!(output, "- {:?}: {} ({})", ioc.kind, ioc.value, ioc.source)
                .expect("writing to a String cannot fail");
        }
    }
    if !report.virtual_files.is_empty() {
        output.push_str("\nVirtual files\n");
        for file in &report.virtual_files {
            writeln!(
                output,
                "- {} ({} bytes, sha256 {})",
                file.path, file.size, file.sha256
            )
            .expect("writing to a String cannot fail");
        }
    }
    if !report.binary_inspections.is_empty() {
        output.push_str("\nBinary inspections\n");
        for record in &report.binary_inspections {
            let inspection = &record.inspection;
            write!(
                output,
                "- {:?} {:?} {} bytes, sha256 {}",
                inspection.format, inspection.kind, inspection.original_size, inspection.sha256
            )
            .expect("writing to a String cannot fail");
            if !inspection.architectures.is_empty() {
                write!(output, " [{}]", inspection.architectures.join(", "))
                    .expect("writing to a String cannot fail");
            }
            if inspection.status == ReportInspectionStatus::Partial {
                output.push_str(" (partial)");
            }
            output.push('\n');
        }
    }
    render_script_signatures_human(&mut output, &report.script_signatures);
    render_network_activity_human(&mut output, &report.network_activity);
    if !report.safe_network_urls.is_empty() {
        output.push_str("\nConfigured safe network sources used\n");
        for url in &report.safe_network_urls {
            writeln!(output, "- {url}").expect("writing to a String cannot fail");
        }
    }
    render_analysis_gaps_human(&mut output, &report.confidence);
    render_warnings_human(&mut output, &report.warnings);
    output
}

fn render_network_activity_human(output: &mut String, activities: &[ReportNetworkActivity]) {
    if activities.is_empty() {
        return;
    }
    output.push_str("\nNetwork activity\n");
    for activity in activities {
        write!(
            output,
            "- {:?} {} {} ({})",
            activity.outcome, activity.method, activity.url, activity.origin
        )
        .expect("writing to a String cannot fail");
        if let Some(status) = activity.status {
            write!(output, " status={status}").expect("writing to a String cannot fail");
        }
        if let Some(bytes) = activity.response_bytes {
            write!(output, " bytes={bytes}").expect("writing to a String cannot fail");
        }
        if let Some(error) = &activity.error {
            write!(output, " error={error}").expect("writing to a String cannot fail");
        }
        output.push('\n');
    }
}

fn render_warnings_human(output: &mut String, warnings: &[String]) {
    const SHOWN: usize = 10;
    if warnings.is_empty() {
        return;
    }
    output.push_str("\nWarnings\n");
    for warning in warnings.iter().take(SHOWN) {
        writeln!(output, "- {warning}").expect("writing to a String cannot fail");
    }
    if warnings.len() > SHOWN {
        writeln!(output, "- ... and {} more", warnings.len() - SHOWN)
            .expect("writing to a String cannot fail");
    }
}

fn render_analysis_gaps_human(output: &mut String, confidence: &Confidence) {
    if confidence.unsupported_operations > 0 || confidence.limits_reached > 0 {
        writeln!(
            output,
            "\nAnalysis gaps: {} unsupported operation(s), {} limit event(s)",
            confidence.unsupported_operations, confidence.limits_reached
        )
        .expect("writing to a String cannot fail");
    }
}

fn render_script_signatures_human(output: &mut String, records: &[ReportScriptSignatureRecord]) {
    if records.is_empty() {
        return;
    }
    output.push_str("\nPowerShell signatures\n");
    for record in records {
        let inspection = &record.inspection;
        write!(
            output,
            "- {:?} .{} sha256 {}",
            inspection.status, inspection.extension, record.sha256
        )
        .expect("writing to a String cannot fail");
        if let Some(signer) = inspection.signers.first() {
            if !signer.subject.is_empty() {
                write!(output, " signer={}", signer.subject)
                    .expect("writing to a String cannot fail");
            }
        }
        if inspection.timestamp.present {
            output.push_str(" timestamped");
        }
        output.push('\n');
    }
}
