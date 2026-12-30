use crate::HostError;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};

static NEXT_VIRTUAL_HANDLE_ID: AtomicU64 = AtomicU64::new(1);

pub(super) fn allocate_virtual_handle_id() -> Result<u64, HostError> {
    NEXT_VIRTUAL_HANDLE_ID
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
        .map_err(|_| HostError::FileHandleLimit)
}

/// An open read handle, valid only within the host that created it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VirtualReadHandle(pub(super) u64);

/// A read handle whose host can reclaim it after its final lease is dropped.
#[derive(Debug, Clone)]
pub struct VirtualReadLease {
    pub(super) handle: VirtualReadHandle,
    pub(super) lifetime: Arc<()>,
}

impl VirtualReadLease {
    /// Allocate an identity for a custom host's read handle.
    ///
    /// The host must enforce its own handle limit and use [`Self::downgrade`]
    /// to reclaim its handle state after the final lease is dropped.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::FileHandleLimit`] if handle identities are exhausted.
    pub fn allocate() -> Result<Self, HostError> {
        Ok(Self {
            handle: VirtualReadHandle(allocate_virtual_handle_id()?),
            lifetime: Arc::new(()),
        })
    }

    /// Return a non-owning reference for detecting when all leases are dropped.
    #[must_use]
    pub fn downgrade(&self) -> Weak<()> {
        Arc::downgrade(&self.lifetime)
    }

    #[must_use]
    pub fn handle(&self) -> VirtualReadHandle {
        self.handle
    }

    #[must_use]
    pub fn is_last(&self) -> bool {
        Arc::strong_count(&self.lifetime) == 1
    }
}

/// An open write handle, valid only within the host that created it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VirtualWriteHandle(pub(super) u64);

/// A write handle whose host can reclaim it after its final lease is dropped.
#[derive(Debug, Clone)]
pub struct VirtualWriteLease {
    pub(super) handle: VirtualWriteHandle,
    pub(super) lifetime: Arc<()>,
}

impl VirtualWriteLease {
    /// Allocate an identity for a custom host's write handle.
    ///
    /// The host must enforce its own handle limit and use [`Self::downgrade`]
    /// to reclaim its handle state after the final lease is dropped.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::FileHandleLimit`] if handle identities are exhausted.
    pub fn allocate() -> Result<Self, HostError> {
        Ok(Self {
            handle: VirtualWriteHandle(allocate_virtual_handle_id()?),
            lifetime: Arc::new(()),
        })
    }

    /// Return a non-owning reference for detecting when all leases are dropped.
    #[must_use]
    pub fn downgrade(&self) -> Weak<()> {
        Arc::downgrade(&self.lifetime)
    }

    #[must_use]
    pub fn handle(&self) -> VirtualWriteHandle {
        self.handle
    }

    #[must_use]
    pub fn is_last(&self) -> bool {
        Arc::strong_count(&self.lifetime) == 1
    }
}
