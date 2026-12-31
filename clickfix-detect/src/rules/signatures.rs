use crate::{Finding, Severity};
use emulator_core::{HostSnapshot, ScriptSignatureRecord, ScriptSignatureStatus};

pub(crate) fn add_script_signature_findings(findings: &mut Vec<Finding>, snapshot: &HostSnapshot) {
    let invalid = snapshot
        .script_signatures
        .iter()
        .filter(|record| record.inspection.status == ScriptSignatureStatus::Invalid)
        .collect::<Vec<_>>();
    if !invalid.is_empty() {
        let hash_mismatch = invalid
            .iter()
            .any(|record| record.inspection.content_digest_valid == Some(false));
        findings.push(Finding {
            rule_id: "powershell.signature-invalid".into(),
            title: if hash_mismatch {
                "PowerShell script changed after it was signed".into()
            } else {
                "PowerShell script has a malformed or invalid signature".into()
            },
            severity: if hash_mismatch {
                Severity::High
            } else {
                Severity::Medium
            },
            score: if hash_mismatch { 20 } else { 10 },
            evidence: invalid
                .into_iter()
                .take(10)
                .map(script_signature_evidence)
                .collect(),
        });
    }

    let valid = snapshot
        .script_signatures
        .iter()
        .filter(|record| record.inspection.status == ScriptSignatureStatus::CryptographicallyValid)
        .take(10)
        .map(script_signature_evidence)
        .collect::<Vec<_>>();
    if !valid.is_empty() {
        findings.push(Finding {
            rule_id: "powershell.signature-valid".into(),
            title: "PowerShell script has valid content and signer cryptography".into(),
            severity: Severity::Info,
            score: 0,
            evidence: valid,
        });
    }

    let untrusted = snapshot
        .script_signatures
        .iter()
        .filter(|record| record.inspection.certificate_chain_valid == Some(false))
        .take(10)
        .map(script_signature_evidence)
        .collect::<Vec<_>>();
    if !untrusted.is_empty() {
        findings.push(Finding {
            rule_id: "powershell.signature-untrusted".into(),
            title: "PowerShell signature certificate chain is not trusted".into(),
            severity: Severity::Low,
            score: 2,
            evidence: untrusted,
        });
    }

    let incomplete = snapshot
        .script_signatures
        .iter()
        .filter(|record| {
            matches!(
                record.inspection.status,
                ScriptSignatureStatus::Parsed
                    | ScriptSignatureStatus::IntegrityValid
                    | ScriptSignatureStatus::Limited
                    | ScriptSignatureStatus::Unsupported
            )
        })
        .take(10)
        .map(script_signature_evidence)
        .collect::<Vec<_>>();
    if !incomplete.is_empty() {
        findings.push(Finding {
            rule_id: "powershell.signature-validation-incomplete".into(),
            title: "PowerShell signature could not be fully validated".into(),
            severity: Severity::Info,
            score: 0,
            evidence: incomplete,
        });
    }
}

fn script_signature_evidence(record: &ScriptSignatureRecord) -> String {
    let sources = record
        .sources
        .iter()
        .map(|source| source.name.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let signer = record
        .inspection
        .signers
        .first()
        .map(|signer| signer.subject.as_str())
        .filter(|subject| !subject.is_empty())
        .unwrap_or("unknown signer");
    let issues = if record.inspection.issues.is_empty() {
        String::new()
    } else {
        format!(": {}", record.inspection.issues.join("; "))
    };
    format!(
        "{sources} ({:?}, {signer}){issues}",
        record.inspection.status
    )
}
