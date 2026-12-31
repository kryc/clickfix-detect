use crate::{
    command_context_observed, contains_any, network_activity_urls, Finding, SafeSourcePolicy,
    Severity,
};
use emulator_core::{EventKind, HostSnapshot};
use std::collections::BTreeSet;

mod behavior;
mod causal;
mod download;
mod input;
mod signatures;

use behavior::add_behavior_findings;
use causal::{causal_adjacency, causal_execution_chains, safely_sourced_network_process};
use download::add_download_findings;
use input::add_input_findings;

pub(super) use signatures::add_script_signature_findings;

pub(super) fn evaluate_rules(
    input: &str,
    snapshot: &HostSnapshot,
    safe_sources: &SafeSourcePolicy,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let lowercase = input.to_ascii_lowercase();
    add_script_signature_findings(&mut findings, snapshot);
    let safe_urls = snapshot
        .network_activity
        .iter()
        .flat_map(network_activity_urls)
        .filter(|url| safe_sources.is_safe(url))
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    let causal_adjacency = causal_adjacency(snapshot);
    let causal_execution_chains =
        causal_execution_chains(&causal_adjacency, snapshot.network_activity.len());
    let trusted_remote_msi =
        safely_sourced_network_process(snapshot, safe_sources, &["msiexec", "msiexec.exe"]);
    let trusted_remote_script_host = safely_sourced_network_process(
        snapshot,
        safe_sources,
        &[
            "mshta",
            "mshta.exe",
            "wscript",
            "wscript.exe",
            "cscript",
            "cscript.exe",
        ],
    );
    if !safe_urls.is_empty() {
        findings.push(Finding {
            rule_id: "source.safe-network".into(),
            title: "Network activity uses a configured safe source".into(),
            severity: Severity::Info,
            score: 0,
            evidence: safe_urls.iter().cloned().collect(),
        });
    }

    add_input_findings(
        &mut findings,
        &lowercase,
        snapshot,
        trusted_remote_msi,
        trusted_remote_script_host,
    );
    let trusted_download_execution = add_download_findings(
        &mut findings,
        &lowercase,
        snapshot,
        safe_sources,
        &causal_execution_chains,
    );
    add_behavior_findings(
        &mut findings,
        snapshot,
        &causal_adjacency,
        &causal_execution_chains,
        trusted_download_execution,
    );

    findings
}

fn unique_event_evidence(snapshot: &HostSnapshot, kind: EventKind) -> Vec<String> {
    snapshot
        .trace
        .iter()
        .filter(|event| event.kind == kind)
        .map(|event| event.message.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(10)
        .collect()
}
