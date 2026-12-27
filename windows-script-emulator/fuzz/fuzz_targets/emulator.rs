#![no_main]

use emulator_core::{AnalysisLimits, VirtualHost};
use libfuzzer_sys::fuzz_target;
use windows_script_emulator::{ScriptHost, ScriptLanguage, WindowsScriptEmulator};

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }
    // The first byte selects the language and host; the rest is the script.
    let Some((selector, data)) = data.split_first() else {
        return;
    };
    let Ok(source) = std::str::from_utf8(data) else {
        return;
    };
    let language = if selector % 2 == 0 {
        ScriptLanguage::JScript
    } else {
        ScriptLanguage::VBScript
    };
    let script_host = match (selector / 2) % 3 {
        0 => ScriptHost::WScript,
        1 => ScriptHost::CScript,
        _ => ScriptHost::Mshta,
    };
    let mut host = VirtualHost::new(AnalysisLimits {
        max_steps: 2_000,
        max_depth: 8,
        max_loop_iterations: 64,
        max_decode_passes: 8,
        max_child_processes: 16,
        max_artifact_bytes: 64 * 1024,
        max_virtual_files: 128,
        ..AnalysisLimits::default()
    });
    let mut emulator = WindowsScriptEmulator::new();
    let _ = emulator.emulate(
        source,
        language,
        script_host,
        &[] as &[String],
        &mut host,
        0,
    );
});
