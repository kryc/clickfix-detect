use super::{CausalEdge, Engine, EventKind, Host, RetentionLimit, TraceEvent, VirtualHost};

impl VirtualHost {
    pub(super) fn record_limit(
        &mut self,
        engine: Engine,
        depth: usize,
        message: impl Into<String>,
    ) {
        self.limits_reached += 1;
        self.emit(TraceEvent::new(
            depth,
            engine,
            EventKind::LimitReached,
            message,
        ));
    }

    pub(super) fn record_evidence_limit(&mut self, depth: usize) {
        if self
            .retention_limits_reached
            .insert(RetentionLimit::Evidence)
        {
            self.record_limit(Engine::Runbox, depth, "evidence budget exhausted");
            self.push_bounded_warning("evidence budget exhausted".into());
        }
    }

    pub(super) fn push_bounded_warning(&mut self, warning: String) {
        if self.warnings.contains(&warning) {
            return;
        }
        if self.warnings.len() >= self.limits.max_warnings {
            if self
                .retention_limits_reached
                .insert(RetentionLimit::Warning)
            {
                self.limits_reached += 1;
            }
            return;
        }
        self.warnings.push(warning);
    }

    pub(super) fn push_causal_edge(&mut self, edge: CausalEdge) {
        if self.causal_edges.contains(&edge) {
            return;
        }
        if self.causal_edges.len() >= self.limits.max_causal_edges {
            if self
                .retention_limits_reached
                .insert(RetentionLimit::CausalEdge)
            {
                self.limits_reached += 1;
                self.push_bounded_warning("causal edge limit reached".into());
            }
            return;
        }
        self.causal_edges.push(edge);
    }

    /// Append an event to the trace, returning its index when it was retained.
    pub(super) fn emit_retained(&mut self, mut event: TraceEvent) -> Option<usize> {
        self.event_log.push(event.clone());
        if self.trace.len() >= self.limits.max_trace_events {
            if self.retention_limits_reached.insert(RetentionLimit::Trace) {
                self.limits_reached += 1;
                self.push_bounded_warning("trace event limit reached".into());
            }
            return None;
        }
        event.sequence = self.trace.len() + 1;
        self.trace.push(event);
        Some(self.trace.len() - 1)
    }
}
