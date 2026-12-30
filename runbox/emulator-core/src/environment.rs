use std::collections::BTreeMap;
use std::sync::Arc;

use crate::HostPlatform;

/// A copy-on-write snapshot of a virtual process environment.
#[derive(Debug, Clone, Default)]
pub struct EnvironmentSnapshot {
    pub(crate) entries: Arc<BTreeMap<String, String>>,
    pub(crate) platform: Option<HostPlatform>,
}

impl EnvironmentSnapshot {
    #[must_use]
    pub fn from_entries(entries: Vec<(String, String)>) -> Self {
        Self {
            entries: Arc::new(entries.into_iter().collect()),
            platform: None,
        }
    }

    #[must_use]
    pub fn entries(&self) -> Vec<(String, String)> {
        self.entries
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect()
    }
}
