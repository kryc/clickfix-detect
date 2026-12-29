use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("accounted memory limit reached")]
pub struct MemoryLimitExceeded;

/// Budget for explicitly accounted bytes. Cloning creates an independent budget.
#[derive(Debug)]
pub struct MemoryBudget {
    limit: Option<usize>,
    used: Arc<AtomicUsize>,
}

impl Clone for MemoryBudget {
    fn clone(&self) -> Self {
        Self::new(self.limit)
    }
}

impl MemoryBudget {
    #[must_use]
    pub fn new(limit: Option<usize>) -> Self {
        Self {
            limit,
            used: Arc::new(AtomicUsize::new(0)),
        }
    }

    #[must_use]
    pub fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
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
