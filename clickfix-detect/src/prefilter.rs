use super::{
    Detector, InputKind, PrefilterDecision, PrefilterResult, PrefilterSignal,
    MAX_DETECTOR_INPUT_BYTES,
};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use std::sync::LazyLock;

const PREFILTER_PATTERNS: &[(&str, PrefilterSignal)] = &[
    ("powershell", PrefilterSignal::CommandInterpreter),
    ("pwsh", PrefilterSignal::CommandInterpreter),
    ("cmd.exe", PrefilterSignal::CommandInterpreter),
    ("cmd /c", PrefilterSignal::CommandInterpreter),
    ("cmd /k", PrefilterSignal::CommandInterpreter),
    ("%comspec%", PrefilterSignal::CommandInterpreter),
    ("bash", PrefilterSignal::CommandInterpreter),
    ("sh -c", PrefilterSignal::CommandInterpreter),
    ("python", PrefilterSignal::CommandInterpreter),
    ("osascript", PrefilterSignal::CommandInterpreter),
    ("systemctl", PrefilterSignal::CommandInterpreter),
    ("service ", PrefilterSignal::CommandInterpreter),
    ("sudo ", PrefilterSignal::CommandInterpreter),
    ("#!/bin/bash", PrefilterSignal::CommandInterpreter),
    ("#!/bin/sh", PrefilterSignal::CommandInterpreter),
    ("#!/bin/zsh", PrefilterSignal::CommandInterpreter),
    ("mshta", PrefilterSignal::NativeLauncher),
    ("rundll32", PrefilterSignal::NativeLauncher),
    ("regsvr32", PrefilterSignal::NativeLauncher),
    ("wscript", PrefilterSignal::NativeLauncher),
    ("cscript", PrefilterSignal::NativeLauncher),
    ("msiexec", PrefilterSignal::NativeLauncher),
    ("conhost", PrefilterSignal::NativeLauncher),
    ("pcalua", PrefilterSignal::NativeLauncher),
    ("schtasks", PrefilterSignal::NativeLauncher),
    ("cmdkey", PrefilterSignal::NativeLauncher),
    ("wmic", PrefilterSignal::NativeLauncher),
    ("for /f", PrefilterSignal::NativeLauncher),
    ("forfiles", PrefilterSignal::NativeLauncher),
    ("cmstp", PrefilterSignal::NativeLauncher),
    ("msbuild", PrefilterSignal::NativeLauncher),
    ("installutil", PrefilterSignal::NativeLauncher),
    ("reg add", PrefilterSignal::NativeLauncher),
    ("reg.exe", PrefilterSignal::NativeLauncher),
    ("sc create", PrefilterSignal::NativeLauncher),
    ("sc.exe", PrefilterSignal::NativeLauncher),
    ("makecab", PrefilterSignal::NativeLauncher),
    ("extrac32", PrefilterSignal::NativeLauncher),
    ("launchctl", PrefilterSignal::NativeLauncher),
    ("spctl", PrefilterSignal::NativeLauncher),
    ("xattr", PrefilterSignal::NativeLauncher),
    ("chmod +x", PrefilterSignal::NativeLauncher),
    ("crontab", PrefilterSignal::NativeLauncher),
    ("nohup", PrefilterSignal::NativeLauncher),
    ("setsid", PrefilterSignal::NativeLauncher),
    ("apt-get", PrefilterSignal::NativeLauncher),
    ("dpkg", PrefilterSignal::NativeLauncher),
    ("yum ", PrefilterSignal::NativeLauncher),
    ("dnf ", PrefilterSignal::NativeLauncher),
    ("rpm ", PrefilterSignal::NativeLauncher),
    ("ssh ", PrefilterSignal::NativeLauncher),
    ("nc ", PrefilterSignal::NativeLauncher),
    ("invoke-webrequest", PrefilterSignal::PowerShellSyntax),
    ("invoke-restmethod", PrefilterSignal::PowerShellSyntax),
    ("invoke-expression", PrefilterSignal::PowerShellSyntax),
    ("iex ", PrefilterSignal::PowerShellSyntax),
    ("iex(", PrefilterSignal::PowerShellSyntax),
    ("(irm ", PrefilterSignal::PowerShellSyntax),
    ("irm(", PrefilterSignal::PowerShellSyntax),
    (" irm ", PrefilterSignal::PowerShellSyntax),
    ("(iwr ", PrefilterSignal::PowerShellSyntax),
    (" iwr ", PrefilterSignal::PowerShellSyntax),
    ("new-object", PrefilterSignal::PowerShellSyntax),
    ("frombase64string", PrefilterSignal::PowerShellSyntax),
    ("encodedcommand", PrefilterSignal::PowerShellSyntax),
    ("$env:", PrefilterSignal::PowerShellSyntax),
    ("$(", PrefilterSignal::PowerShellSyntax),
    ("[system.", PrefilterSignal::PowerShellSyntax),
    ("[text.", PrefilterSignal::PowerShellSyntax),
    ("downloadfile", PrefilterSignal::PowerShellSyntax),
    ("downloadstring", PrefilterSignal::PowerShellSyntax),
    ("start-bitstransfer", PrefilterSignal::PowerShellSyntax),
    ("start-process", PrefilterSignal::PowerShellSyntax),
    ("set-itemproperty", PrefilterSignal::PowerShellSyntax),
    ("new-itemproperty", PrefilterSignal::PowerShellSyntax),
    ("set-mppreference", PrefilterSignal::PowerShellSyntax),
    ("add-mppreference", PrefilterSignal::PowerShellSyntax),
    ("register-scheduledtask", PrefilterSignal::PowerShellSyntax),
    ("new-scheduledtask", PrefilterSignal::PowerShellSyntax),
    ("set-netfirewall", PrefilterSignal::PowerShellSyntax),
    ("add-type", PrefilterSignal::PowerShellSyntax),
    ("reflection.assembly", PrefilterSignal::PowerShellSyntax),
    ("curl", PrefilterSignal::NetworkTool),
    ("wget", PrefilterSignal::NetworkTool),
    ("bitsadmin", PrefilterSignal::NetworkTool),
    ("certutil", PrefilterSignal::NetworkTool),
    ("finger ", PrefilterSignal::NetworkTool),
    ("http://", PrefilterSignal::NetworkLocator),
    ("https://", PrefilterSignal::NetworkLocator),
    ("hxxp", PrefilterSignal::NetworkLocator),
    ("ftp://", PrefilterSignal::NetworkLocator),
    ("javascript:", PrefilterSignal::NetworkLocator),
    ("vbscript:", PrefilterSignal::NetworkLocator),
    ("\\\\", PrefilterSignal::NetworkLocator),
    ("&&", PrefilterSignal::ShellSyntax),
    ("||", PrefilterSignal::ShellSyntax),
    ("|", PrefilterSignal::ShellSyntax),
    ("^", PrefilterSignal::ShellSyntax),
    (">", PrefilterSignal::ShellSyntax),
    (".exe", PrefilterSignal::ExecutableOrScript),
    (".dll", PrefilterSignal::ExecutableOrScript),
    (".msi", PrefilterSignal::ExecutableOrScript),
    (".ps1", PrefilterSignal::ExecutableOrScript),
    (".hta", PrefilterSignal::ExecutableOrScript),
    (".vbs", PrefilterSignal::ExecutableOrScript),
    (".js", PrefilterSignal::ExecutableOrScript),
    (".sct", PrefilterSignal::ExecutableOrScript),
    (".cpl", PrefilterSignal::ExecutableOrScript),
    (".wsf", PrefilterSignal::ExecutableOrScript),
    (".jse", PrefilterSignal::ExecutableOrScript),
    (".vbe", PrefilterSignal::ExecutableOrScript),
    (".sh", PrefilterSignal::ExecutableOrScript),
    (".command", PrefilterSignal::ExecutableOrScript),
    (".dmg", PrefilterSignal::ExecutableOrScript),
    (".pkg", PrefilterSignal::ExecutableOrScript),
    ("/tmp/", PrefilterSignal::ExecutableOrScript),
    ("/library/launchagents", PrefilterSignal::ExecutableOrScript),
    (
        "/library/launchdaemons",
        PrefilterSignal::ExecutableOrScript,
    ),
    ("/etc/systemd/system", PrefilterSignal::ExecutableOrScript),
    ("/.config/systemd/user", PrefilterSignal::ExecutableOrScript),
    ("/etc/cron.", PrefilterSignal::ExecutableOrScript),
    ("/var/spool/cron", PrefilterSignal::ExecutableOrScript),
    ("/etc/rc.local", PrefilterSignal::ExecutableOrScript),
    (".service", PrefilterSignal::ExecutableOrScript),
    (".desktop", PrefilterSignal::ExecutableOrScript),
    ("\\currentversion\\run", PrefilterSignal::ExecutableOrScript),
    ("shell:startup", PrefilterSignal::ExecutableOrScript),
    (
        "start menu\\programs\\startup",
        PrefilterSignal::ExecutableOrScript,
    ),
    ("base64", PrefilterSignal::EncodingOrObfuscation),
    ("-enc ", PrefilterSignal::EncodingOrObfuscation),
    ("charcode", PrefilterSignal::EncodingOrObfuscation),
    ("gzip", PrefilterSignal::EncodingOrObfuscation),
    ("deflatestream", PrefilterSignal::EncodingOrObfuscation),
];

static PREFILTER_MATCHER: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .build(PREFILTER_PATTERNS.iter().map(|(pattern, _)| *pattern))
        .expect("prefilter patterns are valid")
});

impl Detector {
    #[must_use]
    pub fn prefilter(content: &str) -> PrefilterResult {
        Self::prefilter_with_limit(content, MAX_DETECTOR_INPUT_BYTES)
    }

    #[must_use]
    pub fn prefilter_with_limit(content: &str, limit: usize) -> PrefilterResult {
        if content.len() > limit {
            return PrefilterResult {
                decision: PrefilterDecision::Oversized,
                input_bytes: content.len(),
                signals: Vec::new(),
            };
        }
        if content.trim().is_empty() {
            return PrefilterResult {
                decision: PrefilterDecision::DefinitelyBenign,
                input_bytes: content.len(),
                signals: Vec::new(),
            };
        }
        let mut matched_signals = [false; 8];
        for matched in PREFILTER_MATCHER.find_iter(content) {
            let signal = PREFILTER_PATTERNS[matched.pattern().as_usize()].1;
            matched_signals[signal as usize] = true;
        }
        if contains_long_base64_token(content.as_bytes()) {
            matched_signals[PrefilterSignal::EncodingOrObfuscation as usize] = true;
        }
        if contains_powershell_call_syntax(content.as_bytes()) {
            matched_signals[PrefilterSignal::PowerShellSyntax as usize] = true;
        }
        let signals = prefilter_signals(matched_signals);
        let only_contextual = signals.iter().all(|signal| {
            matches!(
                signal,
                PrefilterSignal::NetworkLocator | PrefilterSignal::ShellSyntax
            )
        });
        let has_network = signals.contains(&PrefilterSignal::NetworkLocator);
        let has_shell = signals.contains(&PrefilterSignal::ShellSyntax);
        let decision = if signals.is_empty() || (only_contextual && !(has_network && has_shell)) {
            PrefilterDecision::DefinitelyBenign
        } else {
            PrefilterDecision::Candidate
        };
        PrefilterResult {
            decision,
            input_bytes: content.len(),
            signals,
        }
    }

    #[must_use]
    pub fn infer_input_kind(content: &str) -> InputKind {
        // A trailing line ending is transport framing (stdin, interactive
        // submission), not multiline syntax. Hashes and spans keep the input.
        let content = content.trim_end_matches(['\r', '\n']);
        let lowercase = content.to_ascii_lowercase();
        if looks_like_powershell_script(content, &lowercase) {
            return InputKind::PowerShellScript;
        }
        if looks_like_macos_shell(&lowercase) {
            return InputKind::BashScript;
        }
        if looks_like_linux_shell(content, &lowercase) {
            return InputKind::LinuxShellScript;
        }
        if Self::prefilter(content).decision == PrefilterDecision::DefinitelyBenign {
            return InputKind::RawCommand;
        }
        if content.contains('\n') || content.trim_start().starts_with('$') {
            InputKind::PowerShellScript
        } else {
            InputKind::RawCommand
        }
    }
}

pub(super) const fn input_kind_name(kind: InputKind) -> &'static str {
    match kind {
        InputKind::RawCommand => "raw_command",
        InputKind::PowerShellScript => "powershell_script",
        InputKind::BashScript => "bash_script",
        InputKind::LinuxShellScript => "linux_shell_script",
    }
}

fn looks_like_macos_shell(lowercase: &str) -> bool {
    lowercase.contains("launchctl")
        || lowercase.contains("osascript")
        || lowercase.contains("| zsh")
        || lowercase.contains("|zsh")
        || lowercase.contains("| /bin/zsh")
        || lowercase.contains("chmod +x")
        || lowercase.contains("/library/launchagents")
        || lowercase.contains("/library/launchdaemons")
        || lowercase.contains("/applications/")
        || lowercase.contains("com.apple.quarantine")
}

fn looks_like_linux_shell(content: &str, lowercase: &str) -> bool {
    lowercase.starts_with("#!/bin/bash")
        || lowercase.starts_with("#!/bin/sh")
        || lowercase.starts_with("#!/bin/zsh")
        || lowercase.starts_with("#!/usr/bin/env bash")
        || lowercase.starts_with("#!/usr/bin/env sh")
        || lowercase.starts_with("#!/usr/bin/env zsh")
        || lowercase.contains("systemctl")
        || lowercase.contains("crontab")
        || lowercase.contains("apt-get")
        || lowercase.contains("/etc/systemd/")
        || lowercase.contains("/var/spool/cron")
        || lowercase.contains("/proc/")
        || lowercase.contains("curl") && lowercase.contains("| bash")
        || lowercase.contains("wget") && lowercase.contains("| bash")
        || lowercase.contains("curl") && lowercase.contains("| sh")
        || lowercase.contains("wget") && lowercase.contains("| sh")
        || lowercase.contains("${") && !lowercase.contains("${env:")
        || contains_shell_assignment(content)
        || content.contains('\n')
            && (lowercase.contains("export ")
                || lowercase.contains("; then")
                || lowercase.contains("; do")
                || lowercase.contains("\nthen")
                || lowercase.contains("\ndo"))
}

fn looks_like_powershell_script(content: &str, lowercase: &str) -> bool {
    content.trim_start().starts_with('$')
        || lowercase.contains("$env:")
        || lowercase.contains("${env:")
        || lowercase.contains("invoke-webrequest")
        || lowercase.contains("invoke-restmethod")
        || lowercase.contains("invoke-expression")
        || lowercase.contains("set-content")
        || lowercase.contains("start-process")
        || lowercase.contains("[system.")
        || lowercase.contains("[text.")
        || lowercase.contains("[environment]::")
}

fn contains_shell_assignment(content: &str) -> bool {
    content
        .split([';', '\n', '\r'])
        .map(str::trim_start)
        .filter_map(|segment| segment.split_whitespace().next())
        .any(|word| {
            let Some((name, _)) = word.split_once('=') else {
                return false;
            };
            !name.is_empty()
                && name.chars().enumerate().all(|(index, ch)| {
                    ch == '_' || ch.is_ascii_alphanumeric() && (index > 0 || !ch.is_ascii_digit())
                })
        })
}

fn prefilter_signals(matched: [bool; 8]) -> Vec<PrefilterSignal> {
    const SIGNALS: [PrefilterSignal; 8] = [
        PrefilterSignal::CommandInterpreter,
        PrefilterSignal::NativeLauncher,
        PrefilterSignal::PowerShellSyntax,
        PrefilterSignal::NetworkTool,
        PrefilterSignal::NetworkLocator,
        PrefilterSignal::ShellSyntax,
        PrefilterSignal::ExecutableOrScript,
        PrefilterSignal::EncodingOrObfuscation,
    ];
    SIGNALS
        .into_iter()
        .filter(|signal| matched[*signal as usize])
        .collect()
}

fn contains_powershell_call_syntax(input: &[u8]) -> bool {
    input
        .windows(2)
        .any(|window| window[0] == b'&' && matches!(window[1], b'(' | b'\'' | b'"' | b'$'))
}

fn contains_long_base64_token(input: &[u8]) -> bool {
    let mut run = 0_usize;
    for byte in input {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'_' | b'-' | b'=') {
            run += 1;
            if run >= 128 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}
