#![no_main]

use bash_emulator::BashEmulator;
use emulator_core::{AnalysisLimits, VirtualHost};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }
    let Ok(source) = std::str::from_utf8(data) else {
        return;
    };
    let mut host = VirtualHost::macos(AnalysisLimits {
        max_steps: 2_000,
        max_depth: 8,
        max_loop_iterations: 64,
        max_decode_passes: 8,
        max_child_processes: 16,
        max_artifact_bytes: 64 * 1024,
        max_virtual_files: 128,
        ..AnalysisLimits::default()
    });
    // Run the input as two interactive submissions split at the first NUL so
    // state carried between submissions (functions, variables) is exercised.
    let mut emulator = BashEmulator::new();
    let (first, second) = source.split_once('\0').unwrap_or((source, ""));
    let _ = emulator.emulate(first, &mut host, 0);
    let _ = emulator.emulate(second, &mut host, 0);
});
