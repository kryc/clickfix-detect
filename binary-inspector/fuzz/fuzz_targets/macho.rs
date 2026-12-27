#![no_main]

use binary_inspector::{inspect, BinaryInspectionLimits};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 8 * 1024 * 1024 {
        return;
    }
    // The first byte selects thin 32/64-bit or universal (fat 32/64) Mach-O magic.
    let magics: [[u8; 4]; 4] = [
        [0xcf, 0xfa, 0xed, 0xfe],
        [0xce, 0xfa, 0xed, 0xfe],
        [0xca, 0xfe, 0xba, 0xbe],
        [0xca, 0xfe, 0xba, 0xbf],
    ];
    let Some((selector, rest)) = data.split_first() else {
        return;
    };
    let mut bytes = magics[usize::from(*selector) % magics.len()].to_vec();
    bytes.extend_from_slice(rest);
    let _ = inspect(&bytes, &BinaryInspectionLimits::default());
});
