use crate::{contains_any, Finding, Severity};
use emulator_core::HostSnapshot;

#[allow(clippy::too_many_lines)]
pub(super) fn add_input_findings(
    findings: &mut Vec<Finding>,
    lowercase: &str,
    snapshot: &HostSnapshot,
    trusted_remote_msi: bool,
    trusted_remote_script_host: bool,
) {
    add_text_rule(
        findings,
        lowercase,
        "powershell.encoded-command",
        "PowerShell encoded command",
        Severity::High,
        22,
        &["-encodedcommand", " -enc ", " -e "],
    );
    add_text_rule(
        findings,
        lowercase,
        "powershell.defense-evasion-flags",
        "PowerShell launched with hidden or policy-bypass options",
        Severity::Medium,
        5,
        &[
            "-executionpolicy bypass",
            "-ep bypass",
            "-windowstyle hidden",
            "-w hidden",
            "-noninteractive",
            "-noni",
        ],
    );
    add_text_rule(
        findings,
        lowercase,
        "linux.privilege-wrapper",
        "Linux privilege or detached-execution wrapper used",
        Severity::Low,
        4,
        &["sudo ", "nohup ", "setsid ", "chroot "],
    );
    add_text_rule(
        findings,
        lowercase,
        "linux.security-evasion",
        "Linux security controls or audit history modified",
        Severity::High,
        20,
        &[
            "history -c",
            "unset histfile",
            "iptables -f",
            "nft flush ruleset",
            "ufw disable",
            "setenforce 0",
            "chattr +i",
        ],
    );
    add_text_rule(
        findings,
        lowercase,
        "launcher.lolbin",
        "Windows native launcher or execution proxy used",
        Severity::Low,
        4,
        &["mshta", "rundll32", "regsvr32", "wscript", "cscript"],
    );
    add_text_rule(
        findings,
        lowercase,
        "macos.script-automation",
        "macOS AppleScript execution used",
        Severity::Medium,
        8,
        &["osascript", "do shell script"],
    );
    add_text_rule(
        findings,
        lowercase,
        "macos.security-bypass",
        "macOS quarantine or application security controls modified",
        Severity::High,
        20,
        &[
            "xattr -d com.apple.quarantine",
            "xattr -dr com.apple.quarantine",
            "spctl --master-disable",
        ],
    );
    add_text_rule(
        findings,
        lowercase,
        "powershell.download-cradle",
        "PowerShell download or remote execution cradle used",
        Severity::Medium,
        5,
        &[
            "invoke-webrequest",
            "invoke-restmethod",
            "downloadfile",
            "downloadstring",
            "net.webclient",
            "net.webrequest",
        ],
    );
    add_text_rule(
        findings,
        lowercase,
        "indicator.defanged-network",
        "Published payload contains a defanged network indicator",
        Severity::Low,
        4,
        &["hxxp", "[.]", "[:]"],
    );
    let deobfuscated = lowercase.replace('^', "");
    if deobfuscated.contains("%comspec%")
        && deobfuscated.contains("for /f")
        && deobfuscated.contains("finger")
    {
        findings.push(Finding {
            rule_id: "cmd.remote-command-substitution".into(),
            title: "Obfuscated cmd loop executes commands retrieved from a remote service".into(),
            severity: Severity::Critical,
            score: 50,
            evidence: vec![
                "input combines COMSPEC, FOR /F command substitution, finger, and caret obfuscation"
                    .into(),
            ],
        });
    }
    let finger_evidence = snapshot
        .network_activity
        .iter()
        .filter(|activity| activity.url.starts_with("finger://"))
        .map(|activity| format!("{} {}", activity.method, activity.url))
        .collect::<Vec<_>>();
    if lowercase.contains("finger") && lowercase.contains('@') && !finger_evidence.is_empty() {
        findings.push(Finding {
            rule_id: "network.finger-download".into(),
            title: "Finger protocol was used to retrieve a remote stage".into(),
            severity: Severity::Critical,
            score: 45,
            evidence: finger_evidence,
        });
    }
    if (lowercase.contains("rundll32") || lowercase.contains("regsvr32"))
        && lowercase.contains(r"\\")
    {
        findings.push(Finding {
            rule_id: "launcher.remote-unc".into(),
            title: "Windows launcher references a remote UNC payload".into(),
            severity: Severity::Critical,
            score: 50,
            evidence: vec!["input combines a DLL launcher with a UNC path".into()],
        });
    }
    if !trusted_remote_msi
        && lowercase.contains("msiexec")
        && (lowercase.contains("http://")
            || lowercase.contains("https://")
            || lowercase.contains(r"http:\\")
            || lowercase.contains(r"https:\\")
            || lowercase.contains("hxxp"))
    {
        findings.push(Finding {
            rule_id: "installer.remote-msi".into(),
            title: "Windows Installer references a remote package".into(),
            severity: Severity::High,
            score: 45,
            evidence: vec!["input combines msiexec with a remote package location".into()],
        });
        if contains_any(lowercase, &[" /q", " /qn", " /quiet"]) {
            findings.push(Finding {
                rule_id: "installer.silent-remote-msi".into(),
                title: "Remote MSI installation is configured to run silently".into(),
                severity: Severity::High,
                score: 10,
                evidence: vec!["remote msiexec command includes a quiet-install option".into()],
            });
        }
    }
    if lowercase.contains("conhost")
        && lowercase.contains("--headless")
        && (lowercase.contains("cmd") || lowercase.contains("powershell"))
    {
        findings.push(Finding {
            rule_id: "launcher.headless-conhost".into(),
            title: "Headless Console Host proxies a command interpreter".into(),
            severity: Severity::High,
            score: 30,
            evidence: vec!["input combines conhost --headless with a command interpreter".into()],
        });
    }
    if !trusted_remote_script_host
        && contains_any(lowercase, &["mshta", "wscript", "cscript"])
        && contains_any(lowercase, &["http://", "https://", "hxxp"])
    {
        findings.push(Finding {
            rule_id: "launcher.remote-script-host".into(),
            title: "Windows script host executes content from a remote location".into(),
            severity: Severity::Critical,
            score: 45,
            evidence: vec!["input combines a Windows script host with a remote URL".into()],
        });
    }
    if lowercase.contains("davclnt")
        && lowercase.contains("davsetcookie")
        && lowercase.contains("@ssl")
    {
        findings.push(Finding {
            rule_id: "launcher.remote-webdav".into(),
            title: "Rundll32 configures a remote WebDAV resource".into(),
            severity: Severity::Critical,
            score: 50,
            evidence: vec!["input invokes davclnt.dll DavSetCookie with @SSL".into()],
        });
    }
}

fn add_text_rule(
    findings: &mut Vec<Finding>,
    lowercase_input: &str,
    rule_id: &str,
    title: &str,
    severity: Severity,
    score: u8,
    needles: &[&str],
) {
    let evidence = needles
        .iter()
        .filter(|needle| lowercase_input.contains(**needle))
        .map(|needle| format!("input contains {needle:?}"))
        .collect::<Vec<_>>();
    if !evidence.is_empty() {
        findings.push(Finding {
            rule_id: rule_id.into(),
            title: title.into(),
            severity,
            score,
            evidence,
        });
    }
}
