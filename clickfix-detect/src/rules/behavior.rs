use super::causal::{
    autorun_download_evidence, decode_write_execute_evidence, download_write_execute_evidence,
    CausalAdjacency, CausalExecutionPath,
};
use super::{contains_any, unique_event_evidence};
use crate::{Finding, Severity};
use emulator_core::{EventKind, HostSnapshot};
use std::collections::BTreeSet;

#[allow(clippy::too_many_lines)]
pub(super) fn add_behavior_findings(
    findings: &mut Vec<Finding>,
    snapshot: &HostSnapshot,
    causal_adjacency: &CausalAdjacency<'_>,
    causal_execution_chains: &[CausalExecutionPath],
    trusted_download_execution: bool,
) {
    let process_evidence = unique_event_evidence(snapshot, EventKind::ProcessIntent);
    if !process_evidence.is_empty() {
        findings.push(Finding {
            rule_id: "behavior.child-process".into(),
            title: "Payload attempted to launch a child process".into(),
            severity: Severity::Low,
            score: 5,
            evidence: process_evidence,
        });
    }

    let remote_proxy_evidence = snapshot
        .trace
        .iter()
        .filter(|event| event.kind == EventKind::ProcessIntent)
        .filter_map(|event| {
            let program = event.data.get("program")?;
            let program = program
                .trim_matches('"')
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(program)
                .to_ascii_lowercase();
            let command_line = event.data.get("command_line")?.to_ascii_lowercase();
            let proxy = matches!(
                program.as_str(),
                "mshta"
                    | "mshta.exe"
                    | "rundll32"
                    | "rundll32.exe"
                    | "regsvr32"
                    | "regsvr32.exe"
                    | "wscript"
                    | "wscript.exe"
                    | "cscript"
                    | "cscript.exe"
                    | "pcalua"
                    | "pcalua.exe"
            );
            let remote = contains_any(&command_line, &["http://", "https://", "hxxp", r"\\"]);
            (proxy && remote).then(|| event.message.clone())
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(10)
        .collect::<Vec<_>>();
    if !remote_proxy_evidence.is_empty() {
        findings.push(Finding {
            rule_id: "behavior.remote-execution-proxy".into(),
            title: "Dynamically resolved execution proxy launched remote content".into(),
            severity: Severity::Critical,
            score: 40,
            evidence: remote_proxy_evidence,
        });
    }

    let file_evidence = unique_event_evidence(snapshot, EventKind::FileWrite);
    if !file_evidence.is_empty() {
        findings.push(Finding {
            rule_id: "behavior.file-write".into(),
            title: "Payload created or modified a file".into(),
            severity: Severity::Low,
            score: 3,
            evidence: file_evidence,
        });
    }

    let autorun_evidence =
        autorun_download_evidence(causal_adjacency, snapshot.network_activity.len());
    if !autorun_evidence.is_empty() {
        findings.push(Finding {
            rule_id: "persistence.autorun-download".into(),
            title: "Network-sourced content was written to a Windows autorun folder".into(),
            severity: Severity::Critical,
            score: 55,
            evidence: autorun_evidence,
        });
    }

    let decode_evidence = unique_event_evidence(snapshot, EventKind::Decode);
    if !decode_evidence.is_empty() {
        findings.push(Finding {
            rule_id: "behavior.decoding".into(),
            title: "Payload decoded or unpacked embedded content".into(),
            severity: Severity::Medium,
            score: 8,
            evidence: decode_evidence,
        });
    }

    let decode_execution_evidence = decode_write_execute_evidence(snapshot, causal_adjacency);
    if !decode_execution_evidence.is_empty() {
        findings.push(Finding {
            rule_id: "chain.decode-write-execute".into(),
            title: "Decoded content was written and executed".into(),
            severity: Severity::Critical,
            score: 35,
            evidence: decode_execution_evidence,
        });
    }

    let execution_chain_evidence = download_write_execute_evidence(causal_execution_chains);
    if !trusted_download_execution && !execution_chain_evidence.is_empty() {
        if let Some(finding) = findings.iter_mut().find(|finding| {
            matches!(
                finding.rule_id.as_str(),
                "chain.download-execute" | "chain.download-extract-execute"
            )
        }) {
            finding.evidence.extend(execution_chain_evidence);
        } else {
            findings.push(Finding {
                rule_id: "chain.download-write-execute".into(),
                title: "Downloaded content was written and then executed".into(),
                severity: Severity::Critical,
                score: 45,
                evidence: execution_chain_evidence,
            });
        }
    }

    let invoke_expression = snapshot.trace.iter().find(|event| {
        event
            .message
            .to_ascii_lowercase()
            .contains("invoke-expression")
    });
    if let Some(event) = invoke_expression.filter(|_| !trusted_download_execution) {
        findings.push(Finding {
            rule_id: "powershell.dynamic-execution".into(),
            title: "Dynamically constructed PowerShell was executed".into(),
            severity: Severity::Critical,
            score: 40,
            evidence: vec![event.message.clone()],
        });
    }

    let persistence_evidence = snapshot
        .trace
        .iter()
        .filter(|event| event.kind == EventKind::RegistryWrite)
        .filter(|event| {
            let message = event.message.to_ascii_lowercase();
            message.contains(r"\run") || message.contains(r"\runonce")
        })
        .map(|event| event.message.clone())
        .collect::<Vec<_>>();
    if !persistence_evidence.is_empty() {
        findings.push(Finding {
            rule_id: "behavior.registry-persistence".into(),
            title: "Payload wrote a common autorun registry location".into(),
            severity: Severity::Critical,
            score: 35,
            evidence: persistence_evidence,
        });
    }

    let launchd_evidence = snapshot
        .trace
        .iter()
        .filter(|event| {
            event
                .data
                .get("persistence_kind")
                .is_some_and(|kind| kind == "macos_launchd")
        })
        .map(|event| event.message.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(10)
        .collect::<Vec<_>>();
    if !launchd_evidence.is_empty() {
        findings.push(Finding {
            rule_id: "macos.launchd-persistence".into(),
            title: "Payload loaded or modified macOS launchd persistence".into(),
            severity: Severity::Critical,
            score: 40,
            evidence: launchd_evidence,
        });
    }

    let linux_persistence_evidence = snapshot
        .trace
        .iter()
        .filter(|event| {
            event
                .data
                .get("persistence_kind")
                .is_some_and(|kind| kind.starts_with("linux_"))
        })
        .map(|event| event.message.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(10)
        .collect::<Vec<_>>();
    if !linux_persistence_evidence.is_empty() {
        findings.push(Finding {
            rule_id: "linux.persistence".into(),
            title: "Payload configured Linux service or scheduled-task persistence".into(),
            severity: Severity::Critical,
            score: 40,
            evidence: linux_persistence_evidence,
        });
    }

    let credential_evidence = snapshot
        .trace
        .iter()
        .filter(|event| {
            event
                .data
                .get("credential_access")
                .is_some_and(|value| value == "true")
        })
        .map(|event| event.message.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(10)
        .collect::<Vec<_>>();
    if !credential_evidence.is_empty() {
        findings.push(Finding {
            rule_id: "behavior.credential-access".into(),
            title: "Payload attempted credential authentication or access".into(),
            severity: Severity::High,
            score: 15,
            evidence: credential_evidence,
        });
    }
}
