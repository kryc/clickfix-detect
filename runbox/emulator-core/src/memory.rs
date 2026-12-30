use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum BoundedReadError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("bounded read limit reached")]
    Limit,
    #[error("accounted memory limit reached")]
    MemoryLimit,
    #[error("unable to allocate bounded read buffer")]
    Allocation,
}

/// Read a stream into a fallibly allocated buffer, reserving logical bytes
/// against the optional shared budget until the read finishes.
///
/// # Errors
///
/// Returns an error if reading fails, either limit is exceeded, or allocation fails.
pub fn read_bounded(
    mut reader: impl std::io::Read,
    limit: usize,
    budget: Option<&MemoryBudget>,
) -> Result<Vec<u8>, BoundedReadError> {
    let mut output = Vec::new();
    let mut buffer = [0; 8192];
    let mut reservation = budget
        .map(|budget| budget.reserve(0))
        .transpose()
        .map_err(|_| BoundedReadError::MemoryLimit)?;
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        if count > limit.saturating_sub(output.len()) {
            return Err(BoundedReadError::Limit);
        }
        if let Some(reservation) = &mut reservation {
            reservation
                .grow(count)
                .map_err(|_| BoundedReadError::MemoryLimit)?;
        }
        output
            .try_reserve(count)
            .map_err(|_| BoundedReadError::Allocation)?;
        output.extend_from_slice(&buffer[..count]);
    }
    Ok(output)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("accounted memory limit reached")]
pub struct MemoryLimitExceeded;

/// Budget for explicitly accounted bytes. Cloning creates an independent budget
/// that carries forward retained allocations but not in-flight reservations.
#[derive(Debug)]
pub struct MemoryBudget {
    limit: Option<usize>,
    used: Arc<AtomicUsize>,
    retained: Arc<AtomicUsize>,
}

impl Clone for MemoryBudget {
    fn clone(&self) -> Self {
        let retained = self.retained.load(Ordering::Relaxed);
        Self {
            limit: self.limit,
            used: Arc::new(AtomicUsize::new(retained)),
            retained: Arc::new(AtomicUsize::new(retained)),
        }
    }
}

impl MemoryBudget {
    #[must_use]
    pub fn new(limit: Option<usize>) -> Self {
        Self {
            limit,
            used: Arc::new(AtomicUsize::new(0)),
            retained: Arc::new(AtomicUsize::new(0)),
        }
    }

    #[must_use]
    pub fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    pub(crate) const fn is_limited(&self) -> bool {
        self.limit.is_some()
    }

    /// Reserve accounted bytes until the returned guard is dropped.
    ///
    /// # Errors
    ///
    /// Returns an error when the configured limit would be exceeded.
    pub fn reserve(&self, bytes: usize) -> Result<MemoryReservation, MemoryLimitExceeded> {
        let mut reservation = MemoryReservation {
            limit: self.limit,
            used: Arc::clone(&self.used),
            bytes: 0,
        };
        reservation.grow(bytes)?;
        Ok(reservation)
    }

    pub(crate) fn retain(&self, mut reservation: MemoryReservation) {
        debug_assert!(Arc::ptr_eq(&self.used, &reservation.used));
        self.retained
            .fetch_add(reservation.bytes, Ordering::Relaxed);
        reservation.bytes = 0;
    }

    pub(crate) fn release_retained(&self, bytes: usize) {
        let retained = self.retained.fetch_sub(bytes, Ordering::Relaxed);
        debug_assert!(retained >= bytes);
        let used = self.used.fetch_sub(bytes, Ordering::Relaxed);
        debug_assert!(used >= bytes);
    }
}

#[derive(Debug)]
pub struct MemoryReservation {
    limit: Option<usize>,
    used: Arc<AtomicUsize>,
    bytes: usize,
}

impl MemoryReservation {
    /// Increase this reservation without exceeding the shared limit.
    ///
    /// # Errors
    ///
    /// Returns an error without changing the reservation when it cannot grow.
    pub fn grow(&mut self, bytes: usize) -> Result<(), MemoryLimitExceeded> {
        let total = self.bytes.checked_add(bytes).ok_or(MemoryLimitExceeded)?;
        self.used
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(bytes)
                    .filter(|next| self.limit.is_none_or(|limit| *next <= limit))
            })
            .map_err(|_| MemoryLimitExceeded)?;
        self.bytes = total;
        Ok(())
    }
}

impl Drop for MemoryReservation {
    fn drop(&mut self) {
        self.used.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_read_releases_reservations_on_io_error() {
        struct FailingReader(bool);
        impl std::io::Read for FailingReader {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                if self.0 {
                    return Err(std::io::Error::other("read failed"));
                }
                self.0 = true;
                buffer[..4].copy_from_slice(b"data");
                Ok(4)
            }
        }

        let budget = MemoryBudget::new(Some(4));
        assert!(matches!(
            read_bounded(FailingReader(false), 4, Some(&budget)),
            Err(BoundedReadError::Io(_))
        ));
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn bounded_read_distinguishes_output_and_memory_limits() {
        let budget = MemoryBudget::new(Some(2));
        assert!(matches!(
            read_bounded(&b"abc"[..], 2, Some(&budget)),
            Err(BoundedReadError::Limit)
        ));
        assert!(matches!(
            read_bounded(&b"abc"[..], 3, Some(&budget)),
            Err(BoundedReadError::MemoryLimit)
        ));
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn reservations_share_limit_and_release_on_drop() {
        let budget = MemoryBudget::new(Some(5));
        let mut first = budget.reserve(3).unwrap();
        let second = budget.reserve(2).unwrap();
        assert_eq!(budget.used(), 5);
        assert!(first.grow(1).is_err());
        assert_eq!(budget.used(), 5);
        drop(second);
        first.grow(2).unwrap();
        assert!(budget.reserve(1).is_err());
        drop(first);
        assert_eq!(budget.used(), 0);
        assert!(budget.reserve(5).is_ok());
    }

    #[test]
    fn cloned_budgets_are_independent() {
        let original = MemoryBudget::new(Some(1));
        let _reservation = original.reserve(1).unwrap();
        let cloned = original.clone();
        assert_eq!(cloned.used(), 0);
        assert!(cloned.reserve(1).is_ok());
        assert_eq!(original.used(), 1);
    }
}
