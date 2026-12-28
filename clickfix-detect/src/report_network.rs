use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportNetworkOutcome {
    Attempted,
    Blocked,
    Fixture,
    Responded,
    Fetched,
    Failed,
}

impl From<emulator_core::NetworkOutcome> for ReportNetworkOutcome {
    fn from(outcome: emulator_core::NetworkOutcome) -> Self {
        match outcome {
            emulator_core::NetworkOutcome::Attempted => Self::Attempted,
            emulator_core::NetworkOutcome::Blocked => Self::Blocked,
            emulator_core::NetworkOutcome::Fixture => Self::Fixture,
            emulator_core::NetworkOutcome::Responded => Self::Responded,
            emulator_core::NetworkOutcome::Fetched => Self::Fetched,
            emulator_core::NetworkOutcome::Failed => Self::Failed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportNetworkActivity {
    pub method: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirect_urls: Vec<String>,
    pub origin: String,
    pub depth: usize,
    pub outcome: ReportNetworkOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl From<emulator_core::NetworkActivity> for ReportNetworkActivity {
    fn from(activity: emulator_core::NetworkActivity) -> Self {
        Self {
            method: activity.method,
            url: activity.url,
            final_url: activity.final_url,
            redirect_urls: activity.redirect_urls,
            origin: activity.origin,
            depth: activity.depth,
            outcome: activity.outcome.into(),
            status: activity.status,
            response_bytes: activity.response_bytes,
            error: activity.error,
        }
    }
}

pub(crate) fn map_network(
    activities: Vec<emulator_core::NetworkActivity>,
) -> Vec<ReportNetworkActivity> {
    activities
        .into_iter()
        .map(ReportNetworkActivity::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapping_preserves_complete_network_evidence() {
        let activity = emulator_core::NetworkActivity {
            method: "GET".into(),
            url: "https://example.invalid".into(),
            final_url: Some("https://final.invalid".into()),
            redirect_urls: vec!["https://redirect.invalid".into()],
            origin: "test".into(),
            depth: 2,
            outcome: emulator_core::NetworkOutcome::Failed,
            status: Some(503),
            response_bytes: Some(5),
            error: Some("error".into()),
        };
        let before = serde_json::to_value(&activity).unwrap();
        assert_eq!(
            serde_json::to_value(ReportNetworkActivity::from(activity)).unwrap(),
            before
        );
    }
}
