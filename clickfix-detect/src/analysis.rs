use super::{
    assess_confidence, assess_risk, collect_network_urls, has_signature_block_markers,
    input_kind_name, partial_snapshot, prefilter_benign_report, rule_input, runbox_input,
    summarize_candidate_input, verdict_for_score, AnalysisMode, AnalysisReport, AnalysisStatus,
    Confidence, Detector, DetectorError, DetectorInput, Engine, Finding, HostSnapshot, InputKind,
    InputSummary, PrefilterDecision, PrefilterResult, RiskAssessment, Runbox,
    REPORT_SCHEMA_VERSION,
};
use super::{
    binary_classification, report_causal, report_files, report_network, report_signature,
    report_trace,
};

impl Detector {
    /// Emulate an input and produce an explainable detection report.
    ///
    /// # Errors
    ///
    /// Returns an error when the detector input exceeds its configured limit.
    pub fn analyze(&self, input: DetectorInput) -> Result<AnalysisReport, DetectorError> {
        self.analyze_with_mode(input, AnalysisMode::HotPath)
    }

    /// Analyze an input without allowing the prefilter to skip emulation.
    ///
    /// # Errors
    ///
    /// Returns an error when the detector input exceeds its configured limit.
    pub fn analyze_full(&self, input: DetectorInput) -> Result<AnalysisReport, DetectorError> {
        self.analyze_with_mode(input, AnalysisMode::Thorough)
    }

    /// Analyze an input using the selected performance mode.
    ///
    /// # Errors
    ///
    /// Returns an error when the detector input exceeds its configured limit.
    pub fn analyze_with_mode(
        &self,
        input: DetectorInput,
        mode: AnalysisMode,
    ) -> Result<AnalysisReport, DetectorError> {
        self.analyze_with_mode_retaining_runbox(input, mode)
            .map(|(report, _)| report)
    }

    /// Analyze an input and retain its Runbox for querying complete evidence.
    ///
    /// A prefilter-only report has no Runbox. Partial analyses retain the
    /// Runbox and its evidence just like successfully emulated inputs.
    ///
    /// # Errors
    ///
    /// Returns an error when the detector input exceeds its configured limit.
    pub fn analyze_with_mode_retaining_runbox(
        &self,
        input: DetectorInput,
        mode: AnalysisMode,
    ) -> Result<(AnalysisReport, Option<Runbox>), DetectorError> {
        let DetectorInput {
            kind,
            content,
            original_bytes,
        } = input;
        let source_bytes = original_bytes.as_deref().unwrap_or(content.as_bytes());
        if content.len() > self.limits.max_input_bytes
            || source_bytes.len() > self.limits.max_input_bytes
        {
            return Err(DetectorError::InputTooLarge);
        }
        let prefilter = Self::prefilter_with_limit(&content, self.limits.max_input_bytes);
        let input_kind = input_kind_name(kind);
        let direct_signature_candidate = has_signature_block_markers(kind, &content);
        if mode == AnalysisMode::HotPath
            && prefilter.decision == PrefilterDecision::DefinitelyBenign
            && !direct_signature_candidate
        {
            return Ok((
                prefilter_benign_report(input_kind, source_bytes.len(), prefilter, mode),
                None,
            ));
        }
        let input_summary = summarize_candidate_input(input_kind, source_bytes);
        let mut runbox = match kind {
            InputKind::BashScript => Runbox::new_macos(self.limits.clone()),
            InputKind::LinuxShellScript => Runbox::new_linux(self.limits.clone()),
            InputKind::RawCommand | InputKind::PowerShellScript => Runbox::new(self.limits.clone()),
        };
        // Explore potential download chains without enabling network access.
        runbox.host_mut().set_default_network_response_text("");
        runbox
            .host_mut()
            .set_network_policy(self.network_policy.clone());
        if direct_signature_candidate {
            // Share the inspection budget and cache with scripts seen during emulation.
            runbox.host_mut().inspect_script_signature_bytes(
                "input.ps1",
                source_bytes,
                Engine::Runbox,
                0,
            );
        }
        let result = runbox.emulate(runbox_input(kind, &content));
        let (analysis_status, snapshot) = match result {
            Ok(result) => (AnalysisStatus::Emulated, result.snapshot),
            Err(error) => (
                AnalysisStatus::Partial,
                partial_snapshot(&runbox, &error, self.limits.max_warnings),
            ),
        };
        let findings = super::rules::evaluate_rules(
            rule_input(kind, &content, &snapshot),
            &snapshot,
            &self.safe_sources,
        );
        let risk = assess_risk(&findings);
        let verdict = verdict_for_score(risk.score);
        let confidence = assess_confidence(&snapshot);
        let (network_urls, safe_network_urls) =
            collect_network_urls(&snapshot.network_activity, &self.safe_sources);

        let report = assemble_report(
            snapshot,
            ReportParts {
                mode,
                analysis_status,
                input: input_summary,
                verdict,
                risk,
                confidence,
                findings,
                network_urls,
                safe_network_urls,
                prefilter,
            },
        );
        Ok((report, Some(runbox)))
    }
}

struct ReportParts {
    mode: AnalysisMode,
    analysis_status: AnalysisStatus,
    input: InputSummary,
    verdict: super::Verdict,
    risk: RiskAssessment,
    confidence: Confidence,
    findings: Vec<Finding>,
    network_urls: Vec<String>,
    safe_network_urls: Vec<String>,
    prefilter: PrefilterResult,
}

fn assemble_report(snapshot: HostSnapshot, parts: ReportParts) -> AnalysisReport {
    AnalysisReport {
        schema_version: REPORT_SCHEMA_VERSION.into(),
        analysis_mode: parts.mode,
        analysis_status: parts.analysis_status,
        host_platform: snapshot.platform.into(),
        input: parts.input,
        verdict: parts.verdict,
        risk: parts.risk,
        confidence: parts.confidence,
        findings: parts.findings,
        trace: report_trace::map_trace(snapshot.trace),
        iocs: snapshot
            .observables
            .into_iter()
            .map(super::Ioc::from)
            .collect(),
        artifacts: report_files::map_artifacts(snapshot.artifacts),
        virtual_files: report_files::map_files(snapshot.virtual_files),
        deleted_files: report_files::map_deleted_files(snapshot.deleted_files),
        displaced_files: report_files::map_displaced_files(snapshot.displaced_files),
        unlinked_file_writes: report_files::map_unlinked_file_writes(snapshot.unlinked_file_writes),
        virtual_directories: report_files::map_directories(snapshot.virtual_directories),
        virtual_symbolic_links: report_files::map_symbolic_links(snapshot.virtual_symbolic_links),
        deleted_symbolic_links: report_files::map_deleted_symbolic_links(
            snapshot.deleted_symbolic_links,
        ),
        displaced_symbolic_links: report_files::map_displaced_symbolic_links(
            snapshot.displaced_symbolic_links,
        ),
        binary_inspections: binary_classification::classify_inspections(
            snapshot.binary_inspections,
        ),
        script_signatures: report_signature::map_signatures(snapshot.script_signatures),
        causal_edges: report_causal::map_edges(snapshot.causal_edges),
        network_urls: parts.network_urls,
        network_activity: report_network::map_network(snapshot.network_activity),
        safe_network_urls: parts.safe_network_urls,
        warnings: snapshot.warnings,
        steps_used: snapshot.steps_used,
        prefilter: parts.prefilter,
    }
}
