#![no_main]

use libfuzzer_sys::fuzz_target;
use script_signature_inspector::{inspect, ScriptSignatureLimits};

fuzz_target!(|data: &[u8]| {
    if data.len() > 8 * 1024 * 1024 {
        return;
    }
    // The first byte selects the extension and is not part of the content, so
    // seed corpora exercise their own marker family regardless of content.
    let extensions = ["ps1", "psd1", "psm1", "ps1xml", "psc1", "cdxml", "xaml", "mof"];
    let Some((selector, content)) = data.split_first() else {
        return;
    };
    let extension = extensions[usize::from(*selector) % extensions.len()];
    let _ = inspect(content, extension, &ScriptSignatureLimits::default());
});
