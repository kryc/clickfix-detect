use std::sync::Arc;

use emulator_core::{Host, HostError, ProcessIntent, ProcessResult};

/// A virtual command or interpreter implementation supplied by an embedder.
///
/// The handler receives the original launch context and a virtual host. It
/// should report how many stdin bytes it consumed when known, and propagate
/// host resource errors rather than treating them as ordinary process exits.
pub trait CommandHandler: Send + Sync {
    /// Execute the modeled command.
    ///
    /// # Errors
    ///
    /// Returns host errors encountered while modeling the command.
    fn execute(
        &self,
        intent: &ProcessIntent,
        host: &mut dyn Host,
    ) -> Result<ProcessResult, HostError>;
}

#[derive(Clone)]
pub(crate) struct CommandHandlerHandle(pub(crate) Arc<dyn CommandHandler>);

impl std::fmt::Debug for CommandHandlerHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("CommandHandler")
    }
}
