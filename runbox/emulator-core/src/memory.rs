use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use thiserror::Error;

/// Decode UTF-8 lossily with the output allocation reserved until its guard is dropped.
///
/// The caller remains responsible for accounting for the input while this runs.
///
/// # Errors
///
/// Returns an error when the output length overflows, the budget is exhausted,
/// or allocation fails.
pub fn decode_utf8_lossy_reserved(
    bytes: &[u8],
    budget: Option<&MemoryBudget>,
) -> Result<(String, Option<MemoryReservation>), MemoryLimitExceeded> {
    let mut remaining = bytes;
    let mut length = 0usize;
    loop {
        match std::str::from_utf8(remaining) {
            Ok(valid) => {
                length = length.checked_add(valid.len()).ok_or(MemoryLimitExceeded)?;
                break;
            }
            Err(error) => {
                length = length
                    .checked_add(error.valid_up_to())
                    .and_then(|length| length.checked_add(3))
                    .ok_or(MemoryLimitExceeded)?;
                let invalid = error
                    .error_len()
                    .unwrap_or(remaining.len() - error.valid_up_to());
                remaining = &remaining[error.valid_up_to() + invalid..];
            }
        }
    }
    let mut reservation = budget.map(|budget| budget.reserve(length)).transpose()?;
    let mut output = String::new();
    output
        .try_reserve_exact(length)
        .map_err(|_| MemoryLimitExceeded)?;
    if let Some(reservation) = &mut reservation {
        reservation.grow(output.capacity().saturating_sub(length))?;
    }
    remaining = bytes;
    loop {
        match std::str::from_utf8(remaining) {
            Ok(valid) => {
                output.push_str(valid);
                break;
            }
            Err(error) => {
                let valid = error.valid_up_to();
                output.push_str(
                    std::str::from_utf8(&remaining[..valid]).map_err(|_| MemoryLimitExceeded)?,
                );
                output.push('\u{fffd}');
                let invalid = error.error_len().unwrap_or(remaining.len() - valid);
                remaining = &remaining[valid + invalid..];
            }
        }
    }
    Ok((output, reservation))
}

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

/// Read a stream into a fallibly allocated buffer, reserving its capacity
/// against the optional shared budget until the read finishes.
///
/// # Errors
///
/// Returns an error if reading fails, either limit is exceeded, or allocation fails.
pub fn read_bounded(
    reader: impl std::io::Read,
    limit: usize,
    budget: Option<&MemoryBudget>,
) -> Result<Vec<u8>, BoundedReadError> {
    let (bytes, _reservation) = read_bounded_reserved(reader, limit, budget)?;
    Ok(bytes)
}

/// Read a bounded stream and return its memory reservation with the bytes.
///
/// The caller must retain the reservation while the returned allocation is
/// live and accounted. Without a budget, the reservation is `None`.
///
/// # Errors
///
/// Returns an error if reading fails, either limit is exceeded, or allocation fails.
pub fn read_bounded_reserved(
    mut reader: impl std::io::Read,
    limit: usize,
    budget: Option<&MemoryBudget>,
) -> Result<(Vec<u8>, Option<MemoryReservation>), BoundedReadError> {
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
        if let (Some(budget), Some(reservation)) = (budget, &mut reservation) {
            reserve_read_buffer(&mut output, count, limit, budget, reservation)?;
        } else {
            output
                .try_reserve(count)
                .map_err(|_| BoundedReadError::Allocation)?;
        }
        output.extend_from_slice(&buffer[..count]);
    }
    Ok((output, reservation))
}

fn reserve_read_buffer(
    output: &mut Vec<u8>,
    additional: usize,
    limit: usize,
    budget: &MemoryBudget,
    reservation: &mut MemoryReservation,
) -> Result<(), BoundedReadError> {
    let required = output
        .len()
        .checked_add(additional)
        .ok_or(BoundedReadError::MemoryLimit)?;
    let capacity = output.capacity();
    if required <= capacity {
        return Ok(());
    }
    let available = budget
        .limit
        .map_or(usize::MAX, |limit| limit.saturating_sub(budget.used()));
    let target = required
        .max(capacity.saturating_mul(2))
        .max(8)
        .min(limit)
        .min(capacity.saturating_add(available));
    if target < required {
        return Err(BoundedReadError::MemoryLimit);
    }
    reservation
        .grow(target - capacity)
        .map_err(|_| BoundedReadError::MemoryLimit)?;
    output
        .try_reserve_exact(target - output.len())
        .map_err(|_| BoundedReadError::Allocation)?;
    reservation
        .grow(output.capacity() - target)
        .map_err(|_| BoundedReadError::MemoryLimit)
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
    fn lossy_decode_matches_standard_library_and_respects_budget() {
        for first in 0..=u8::MAX {
            for second in 0..=u8::MAX {
                let bytes = [first, second];
                let expected = String::from_utf8_lossy(&bytes);
                let budget = MemoryBudget::new(None);
                let (actual, reservation) =
                    decode_utf8_lossy_reserved(&bytes, Some(&budget)).unwrap();
                assert_eq!(actual, expected);
                assert_eq!(budget.used(), actual.capacity());
                drop(actual);
                drop(reservation);
                assert_eq!(budget.used(), 0);
            }
        }
        let budget = MemoryBudget::new(Some(5));
        let input = budget.reserve(2).unwrap();
        assert!(decode_utf8_lossy_reserved(b"\xffA", Some(&budget)).is_err());
        assert_eq!(budget.used(), 2);
        drop(input);
        assert_eq!(budget.used(), 0);
    }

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
    fn bounded_read_accounts_for_allocated_buffer_capacity() {
        struct InspectingReader<'a> {
            budget: &'a MemoryBudget,
            observed: &'a std::cell::Cell<usize>,
            read: bool,
        }

        impl std::io::Read for InspectingReader<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                if self.read {
                    self.observed.set(self.budget.used());
                    return Ok(0);
                }
                self.read = true;
                buffer[0] = b'x';
                Ok(1)
            }
        }

        let budget = MemoryBudget::new(Some(64));
        let observed = std::cell::Cell::new(0);
        let output = read_bounded(
            InspectingReader {
                budget: &budget,
                observed: &observed,
                read: false,
            },
            64,
            Some(&budget),
        )
        .unwrap();
        assert_eq!(output, b"x");
        assert!(observed.get() >= output.capacity());
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn bounded_read_grows_within_the_available_budget() {
        struct SingleByteReader(usize);

        impl std::io::Read for SingleByteReader {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                if self.0 == 0 {
                    return Ok(0);
                }
                self.0 -= 1;
                buffer[0] = b'x';
                Ok(1)
            }
        }

        let budget = MemoryBudget::new(Some(19));
        let output = read_bounded(SingleByteReader(19), 20, Some(&budget)).unwrap();
        assert_eq!(output, b"xxxxxxxxxxxxxxxxxxx");
        assert_eq!(budget.used(), 0);
        assert!(matches!(
            read_bounded(SingleByteReader(20), 20, Some(&budget)),
            Err(BoundedReadError::MemoryLimit)
        ));
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn bounded_read_can_return_a_live_reservation() {
        let budget = MemoryBudget::new(Some(4));
        let (bytes, reservation) = read_bounded_reserved(&b"data"[..], 4, Some(&budget)).unwrap();
        assert_eq!(bytes, b"data");
        assert!(budget.used() >= bytes.capacity());
        assert!(budget.reserve(1).is_err());
        drop(bytes);
        drop(reservation);
        assert_eq!(budget.used(), 0);
        let (_, reservation) = read_bounded_reserved(&b"x"[..], 1, None).unwrap();
        assert!(reservation.is_none());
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
