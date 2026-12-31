use super::causal::{causal_chain_is_safe, CausalExecutionPath};
use super::{
    command_context_observed, contains_any, unique_event_evidence, Finding, HostSnapshot,
    SafeSourcePolicy, Severity,
};
use emulator_core::{CausalEntity, EventKind};

#[allow(clippy::too_many_lines)]
pub(super) fn add_download_findings(
    findings: &mut Vec<Finding>,
    lowercase: &str,
    snapshot: &HostSnapshot,
    safe_sources: &SafeSourcePolicy,
    causal_execution_chains: &[CausalExecutionPath],
) -> bool {
    let downloads = [
        "curl",
        "wget",
        "invoke-webrequest",
        "invoke-restmethod",
        "downloadfile",
        "downloadstring",
        "net.webclient",
        "net.webrequest",
        "(irm ",
        " irm ",
        "(iwr ",
        " iwr ",
    ];
    let executions = [
        "iex",
        "invoke-expression",
        "start-process",
        "powershell -f",
        "powershell.exe -file",
        "rundll32",
        "regsvr32",
        "bash",
        " sh",
        "|sh",
        "zsh",
        "osascript",
        "nohup",
    ];
    // Words in prose are not commands: the text fallback applies only when the
    // emulator ran a known download or execution command, or the input contains
    // unambiguous code syntax.
    let command_context = command_context_observed(snapshot, lowercase);
    let has_download = command_context && contains_any(lowercase, &downloads);
    let has_execution = command_context && contains_any(lowercase, &executions);
    let has_extraction = contains_any(lowercase, &["expand-archive", "tar.exe", " tar "]);
    let causal_download_evidence = causal_execution_chains
        .iter()
        .map(|chain| format!("network-derived content executed by {}", chain.process))
        .take(10)
        .collect::<Vec<_>>();
    let causal_download_execution = !causal_download_evidence.is_empty();
    let causal_direct_execution_evidence = causal_execution_chains
        .iter()
        .filter(|chain| {
            !chain
                .entities
                .iter()
                .any(|entity| matches!(entity, CausalEntity::VirtualFile { .. }))
        })
        .map(|chain| format!("network-derived stream executed by {}", chain.process))
        .take(10)
        .collect::<Vec<_>>();
    let trusted_download_execution = !causal_execution_chains.is_empty()
        && causal_execution_chains
            .iter()
            .all(|chain| causal_chain_is_safe(snapshot, chain, safe_sources));
    if !trusted_download_execution
        && has_extraction
        && (causal_download_execution || has_download && has_execution)
    {
        findings.push(Finding {
            rule_id: "chain.download-extract-execute".into(),
            title: "Payload downloads, extracts, and executes staged content".into(),
            severity: Severity::Critical,
            score: 45,
            evidence: if causal_download_evidence.is_empty() {
                vec!["input contains download, archive extraction, and execution stages".into()]
            } else {
                causal_download_evidence.clone()
            },
        });
    } else if !trusted_download_execution
        && (!causal_direct_execution_evidence.is_empty() || has_download && has_execution)
    {
        findings.push(Finding {
            rule_id: "chain.download-execute".into(),
            title: "Payload combines remote retrieval with subsequent execution".into(),
            severity: Severity::Critical,
            score: 45,
            evidence: if causal_direct_execution_evidence.is_empty() {
                vec!["input contains both download and execution primitives".into()]
            } else {
                causal_direct_execution_evidence
            },
        });
    }
    let network_evidence = unique_event_evidence(snapshot, EventKind::NetworkIntent);
    if !network_evidence.is_empty() {
        findings.push(Finding {
            rule_id: "behavior.network-intent".into(),
            title: "Payload attempted network access".into(),
            severity: Severity::Low,
            score: 5,
            evidence: network_evidence,
        });
        if !trusted_download_execution
            && contains_any(lowercase, &["-encodedcommand", " -enc ", " -e "])
        {
            findings.push(Finding {
                rule_id: "powershell.encoded-remote-command".into(),
                title: "Encoded PowerShell decoded into network-capable code".into(),
                severity: Severity::Critical,
                score: 25,
                evidence: vec![
                    "encoded PowerShell produced a modeled network request after decoding".into(),
                ],
            });
        }
        if !trusted_download_execution
            && snapshot
                .trace
                .iter()
                .any(|event| event.kind == EventKind::Decode)
            && contains_any(
                lowercase,
                &["base64", " bash", "|bash", " zsh", "|zsh", " sh"],
            )
        {
            findings.push(Finding {
                rule_id: "shell.encoded-remote-command".into(),
                title: "Encoded shell content produced network-capable execution".into(),
                severity: Severity::Critical,
                score: 40,
                evidence: vec!["decoded shell content produced a modeled network request".into()],
            });
        }
    }

    trusted_download_execution
}
