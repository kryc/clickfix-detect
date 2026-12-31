use super::network_activity_urls;
use crate::SafeSourcePolicy;
use emulator_core::{CausalEdge, CausalEntity, CausalRelation, HostSnapshot};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
pub(super) struct CausalExecutionPath {
    pub(super) start: CausalEntity,
    pub(super) entities: Vec<CausalEntity>,
    pub(super) relations: Vec<CausalRelation>,
    pub(super) process: String,
}

pub(super) type CausalAdjacency<'a> = BTreeMap<CausalEntity, Vec<&'a CausalEdge>>;

pub(super) fn causal_adjacency(snapshot: &HostSnapshot) -> CausalAdjacency<'_> {
    let mut adjacency = CausalAdjacency::new();
    for edge in &snapshot.causal_edges {
        adjacency.entry(edge.from.clone()).or_default().push(edge);
    }
    adjacency
}

pub(super) fn causal_execution_chains(
    adjacency: &CausalAdjacency<'_>,
    network_activity_count: usize,
) -> Vec<CausalExecutionPath> {
    causal_execution_paths(
        adjacency,
        (1..=network_activity_count).map(|id| CausalEntity::NetworkActivity { id }),
    )
}

fn causal_execution_paths(
    adjacency: &CausalAdjacency<'_>,
    starts: impl IntoIterator<Item = CausalEntity>,
) -> Vec<CausalExecutionPath> {
    let mut paths = Vec::new();
    for start in starts {
        let mut stack = vec![(
            start.clone(),
            vec![start.clone()],
            Vec::<CausalRelation>::new(),
        )];
        while let Some((node, entities, relations)) = stack.pop() {
            if entities.len() >= 16 {
                continue;
            }
            for edge in adjacency.get(&node).into_iter().flatten() {
                if entities.contains(&edge.to) {
                    continue;
                }
                let mut next_entities = entities.clone();
                next_entities.push(edge.to.clone());
                let mut next_relations = relations.clone();
                next_relations.push(edge.relation);
                if let CausalEntity::Process { command_line } = &edge.to {
                    if edge.relation == CausalRelation::Executed {
                        paths.push(CausalExecutionPath {
                            start: start.clone(),
                            entities: next_entities,
                            relations: next_relations,
                            process: command_line.clone(),
                        });
                    }
                } else {
                    stack.push((edge.to.clone(), next_entities, next_relations));
                }
            }
        }
    }
    paths.sort_by(|left, right| {
        left.process
            .cmp(&right.process)
            .then_with(|| left.entities.cmp(&right.entities))
    });
    paths.dedup_by(|left, right| left.process == right.process && left.entities == right.entities);
    paths
}

pub(super) fn causal_chain_is_safe(
    snapshot: &HostSnapshot,
    chain: &CausalExecutionPath,
    safe_sources: &SafeSourcePolicy,
) -> bool {
    let CausalEntity::NetworkActivity { id } = chain.start else {
        return false;
    };
    snapshot
        .network_activity
        .get(id.saturating_sub(1))
        .is_some_and(|activity| {
            network_activity_urls(activity).all(|url| safe_sources.is_safe(url))
        })
}

pub(super) fn safely_sourced_network_process(
    snapshot: &HostSnapshot,
    safe_sources: &SafeSourcePolicy,
    programs: &[&str],
) -> bool {
    let matching = snapshot
        .causal_edges
        .iter()
        .filter_map(|edge| {
            let CausalEntity::NetworkActivity { id } = edge.from else {
                return None;
            };
            let CausalEntity::Process { command_line } = &edge.to else {
                return None;
            };
            let program = command_line
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .trim_matches('"')
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or_default();
            programs
                .iter()
                .any(|candidate| program.eq_ignore_ascii_case(candidate))
                .then_some(id)
        })
        .collect::<Vec<_>>();
    !matching.is_empty()
        && matching.into_iter().all(|id| {
            snapshot
                .network_activity
                .get(id.saturating_sub(1))
                .is_some_and(|activity| {
                    network_activity_urls(activity).all(|url| safe_sources.is_safe(url))
                })
        })
}

pub(super) fn download_write_execute_evidence(chains: &[CausalExecutionPath]) -> Vec<String> {
    chains
        .iter()
        .filter_map(|chain| {
            let files = chain
                .entities
                .iter()
                .filter_map(|entity| match entity {
                    CausalEntity::VirtualFile { path } => Some(path.as_str()),
                    _ => None,
                })
                .collect::<Vec<_>>();
            (!files.is_empty()).then(|| {
                format!(
                    "network activity produced {} and executed {}",
                    files.join(", "),
                    chain.process
                )
            })
        })
        .take(10)
        .collect()
}

pub(super) fn decode_write_execute_evidence(
    snapshot: &HostSnapshot,
    adjacency: &CausalAdjacency<'_>,
) -> Vec<String> {
    causal_execution_paths(
        adjacency,
        snapshot
            .artifacts
            .iter()
            .map(|artifact| CausalEntity::Artifact { id: artifact.id }),
    )
    .into_iter()
    .filter(|path| path.relations.contains(&CausalRelation::Decoded))
    .map(|path| format!("decoded artifact was executed by {}", path.process))
    .take(10)
    .collect()
}

pub(super) fn autorun_download_evidence(
    adjacency: &CausalAdjacency<'_>,
    network_activity_count: usize,
) -> Vec<String> {
    let mut evidence = BTreeSet::new();
    for id in 1..=network_activity_count {
        let start = CausalEntity::NetworkActivity { id };
        let mut stack = vec![(start.clone(), vec![start])];
        while let Some((node, path)) = stack.pop() {
            if path.len() >= 16 {
                continue;
            }
            for edge in adjacency.get(&node).into_iter().flatten() {
                if path.contains(&edge.to) {
                    continue;
                }
                if let CausalEntity::VirtualFile { path: file } = &edge.to {
                    if is_autorun_path(&file.to_ascii_lowercase()) {
                        evidence.insert(format!("network content wrote autorun file {file}"));
                    }
                }
                if !matches!(edge.to, CausalEntity::Process { .. }) {
                    let mut next = path.clone();
                    next.push(edge.to.clone());
                    stack.push((edge.to.clone(), next));
                }
            }
        }
    }
    evidence.into_iter().take(10).collect()
}

fn is_autorun_path(path: &str) -> bool {
    [
        r"\start menu\programs\startup\",
        r"\windows\system32\tasks\",
        r"\windows\tasks\",
        "/library/launchagents/",
        "/library/launchdaemons/",
        "/users/analysis/library/launchagents/",
        "/etc/systemd/system/",
        "/lib/systemd/system/",
        "/home/analysis/.config/systemd/user/",
        "/etc/cron.d/",
        "/etc/cron.daily/",
        "/var/spool/cron/",
        "/home/analysis/.config/autostart/",
        "/etc/rc.local",
    ]
    .iter()
    .any(|location| path.contains(location))
}
