#![cfg(target_arch = "wasm32")]

use emulator_core::{ClockSource, Host, RandomSource, RunboxProfile, VirtualHost};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
#[must_use]
pub fn host_clock() -> String {
    let profile = RunboxProfile {
        clock: ClockSource::Host,
        ..RunboxProfile::default()
    };
    VirtualHost::from_profile(profile).virtual_time().iso8601
}

#[wasm_bindgen]
#[must_use]
pub fn cmd_random() -> String {
    let profile = RunboxProfile {
        randomness: RandomSource::Host,
        ..RunboxProfile::default()
    };
    let mut host = VirtualHost::from_profile(profile);
    match cmd_emulator::CmdEmulator::new().emulate("echo %RANDOM%", &mut host, 0) {
        Ok(result) => result.stdout.join(""),
        Err(error) => error.to_string(),
    }
}

#[wasm_bindgen]
#[must_use]
pub fn powershell_random(source: &str) -> String {
    let profile = RunboxProfile {
        randomness: RandomSource::Host,
        ..RunboxProfile::default()
    };
    let mut host = VirtualHost::from_profile(profile);
    match powershell_emulator::PowerShellEmulator::new().emulate(source, &mut host, 0) {
        Ok(result) => result
            .last_value
            .map_or_else(String::new, |value| value.as_string()),
        Err(error) => error.to_string(),
    }
}
