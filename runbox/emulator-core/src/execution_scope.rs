use crate::VirtualHost;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

#[derive(Debug)]
pub(super) struct ExecutionIdentity(pub(super) Arc<()>);

impl Clone for ExecutionIdentity {
    fn clone(&self) -> Self {
        Self(Arc::new(()))
    }
}

/// A suspended outer execution scope and its accumulated step budget.
#[derive(Debug)]
pub struct SuspendedExecution {
    identity: Arc<()>,
    steps: Arc<AtomicUsize>,
}

#[derive(Debug, Default)]
pub(super) struct ExecutionCounter(pub(super) Arc<AtomicUsize>);

impl Clone for ExecutionCounter {
    fn clone(&self) -> Self {
        Self(Arc::new(AtomicUsize::new(self.0.load(Ordering::Relaxed))))
    }
}

impl VirtualHost {
    /// Whether an execution scope or process currently owns the host context.
    #[must_use]
    pub fn execution_context_active(&self) -> bool {
        self.execution_depth != 0 || !self.active_processes.is_empty()
    }

    /// Create a suspended child scope that shares the active execution budget.
    ///
    /// Returns `None` unless exactly one outer execution scope is active.
    #[must_use]
    pub fn fork_execution_scope(&self) -> Option<SuspendedExecution> {
        (self.execution_depth == 1)
            .then(|| self.capture_execution_scope())
            .flatten()
    }

    /// Capture the active execution budget for a queued child process.
    ///
    /// Unlike [`Self::fork_execution_scope`], this also works within a nested
    /// synchronous execution. The child can resume only after the active
    /// execution has yielded or completed.
    #[must_use]
    pub fn capture_execution_scope(&self) -> Option<SuspendedExecution> {
        (self.execution_depth > 0).then(|| SuspendedExecution {
            identity: Arc::clone(&self.execution_identity.0),
            steps: Arc::clone(&self.execution_steps.0),
        })
    }

    /// Suspend an outer execution scope, retaining its consumed step budget.
    ///
    /// Returns `None` if the scope is not outermost or a process is active.
    #[must_use]
    pub fn suspend_execution_scope(&mut self) -> Option<SuspendedExecution> {
        if self.execution_depth != 1 || !self.active_processes.is_empty() {
            return None;
        }
        self.execution_depth = 0;
        Some(SuspendedExecution {
            identity: Arc::clone(&self.execution_identity.0),
            steps: Arc::clone(&self.execution_steps.0),
        })
    }

    /// Resume a scope previously suspended on this host.
    ///
    /// # Errors
    ///
    /// Returns the unchanged token if another scope or process is active, or
    /// if the token belongs to a different host.
    pub fn resume_execution_scope(
        &mut self,
        suspended: SuspendedExecution,
    ) -> Result<(), SuspendedExecution> {
        if self.execution_depth != 0
            || !self.active_processes.is_empty()
            || !Arc::ptr_eq(&self.execution_identity.0, &suspended.identity)
        {
            return Err(suspended);
        }
        self.execution_steps = ExecutionCounter(suspended.steps);
        self.execution_depth = 1;
        Ok(())
    }
}
