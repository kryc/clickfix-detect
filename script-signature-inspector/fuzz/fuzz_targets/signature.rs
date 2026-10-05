#![no_main]

use libfuzzer_sys::fuzz_target;
use script_signature_inspector::{inspect, ScriptSignatureLimits};

fuzz_target!(|data: &[u8]| {
    if data.len() > 8 * 1024 * 1024 {
        return;
    }
    let extensions = ["ps1", "psd1", "psm1", "ps1xml", "psc1", "cdxml", "xaml", "mof"];
    let extension = extensions[data.first().copied().unwrap_or_default() as usize % extensions.len()];
    let _ = inspect(data, extension, &ScriptSignatureLimits::default());
});
