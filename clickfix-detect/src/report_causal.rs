use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReportCausalEntity {
    NetworkActivity { id: usize },
    Artifact { id: usize },
    VirtualFile { path: String },
    Process { command_line: String },
    TraceEvent { sequence: usize },
}

impl From<emulator_core::CausalEntity> for ReportCausalEntity {
    fn from(entity: emulator_core::CausalEntity) -> Self {
        match entity {
            emulator_core::CausalEntity::NetworkActivity { id } => Self::NetworkActivity { id },
            emulator_core::CausalEntity::Artifact { id } => Self::Artifact { id },
            emulator_core::CausalEntity::VirtualFile { path } => Self::VirtualFile { path },
            emulator_core::CausalEntity::Process { command_line } => Self::Process { command_line },
            emulator_core::CausalEntity::TraceEvent { sequence } => Self::TraceEvent { sequence },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportCausalRelation {
    Downloaded,
    Decoded,
    Written,
    Copied,
    Extracted,
    MarkedExecutable,
    Executed,
    Derived,
}

impl From<emulator_core::CausalRelation> for ReportCausalRelation {
    fn from(relation: emulator_core::CausalRelation) -> Self {
        match relation {
            emulator_core::CausalRelation::Downloaded => Self::Downloaded,
            emulator_core::CausalRelation::Decoded => Self::Decoded,
            emulator_core::CausalRelation::Written => Self::Written,
            emulator_core::CausalRelation::Copied => Self::Copied,
            emulator_core::CausalRelation::Extracted => Self::Extracted,
            emulator_core::CausalRelation::MarkedExecutable => Self::MarkedExecutable,
            emulator_core::CausalRelation::Executed => Self::Executed,
            emulator_core::CausalRelation::Derived => Self::Derived,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ReportCausalEdge {
    pub from: ReportCausalEntity,
    pub to: ReportCausalEntity,
    pub relation: ReportCausalRelation,
    pub depth: usize,
}

impl From<emulator_core::CausalEdge> for ReportCausalEdge {
    fn from(edge: emulator_core::CausalEdge) -> Self {
        Self {
            from: edge.from.into(),
            to: edge.to.into(),
            relation: edge.relation.into(),
            depth: edge.depth,
        }
    }
}

pub(crate) fn map_edges(edges: Vec<emulator_core::CausalEdge>) -> Vec<ReportCausalEdge> {
    edges.into_iter().map(ReportCausalEdge::from).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapping_preserves_serialized_causal_evidence() {
        let edge = emulator_core::CausalEdge {
            from: emulator_core::CausalEntity::VirtualFile {
                path: "/tmp/example".into(),
            },
            to: emulator_core::CausalEntity::Process {
                command_line: "echo test".into(),
            },
            relation: emulator_core::CausalRelation::Executed,
            depth: 2,
        };
        let before = serde_json::to_value(&edge).unwrap();
        assert_eq!(
            serde_json::to_value(ReportCausalEdge::from(edge)).unwrap(),
            before
        );
    }
}
