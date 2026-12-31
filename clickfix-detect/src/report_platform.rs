use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportHostPlatform {
    Windows,
    MacOs,
    Linux,
}

impl From<emulator_core::HostPlatform> for ReportHostPlatform {
    fn from(platform: emulator_core::HostPlatform) -> Self {
        match platform {
            emulator_core::HostPlatform::Windows => Self::Windows,
            emulator_core::HostPlatform::MacOs => Self::MacOs,
            emulator_core::HostPlatform::Linux => Self::Linux,
        }
    }
}
