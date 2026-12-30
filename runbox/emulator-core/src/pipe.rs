use crate::memory::{MemoryBudget, MemoryReservation};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PipeError {
    #[error("pipe capacity must be positive")]
    InvalidCapacity,
    #[error("pipe exceeds the accounted memory limit")]
    MemoryLimit,
    #[error("unable to allocate pipe buffer")]
    Allocation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeRead {
    Data(usize),
    Pending,
    Eof,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeWrite {
    Written(usize),
    Pending,
    Broken,
}

#[derive(Debug)]
struct PipeState {
    buffer: VecDeque<u8>,
    capacity: usize,
    readers: usize,
    writers: usize,
    reservation: Option<MemoryReservation>,
}

impl PipeState {
    fn release(&mut self, bytes: usize) {
        if let Some(reservation) = &mut self.reservation {
            reservation.shrink(bytes);
        }
    }
}

fn lock(state: &Mutex<PipeState>) -> MutexGuard<'_, PipeState> {
    state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// One reader endpoint of a bounded, nonblocking byte pipe.
#[derive(Debug)]
pub struct PipeReader(Arc<Mutex<PipeState>>);

/// One writer endpoint of a bounded, nonblocking byte pipe.
#[derive(Debug)]
pub struct PipeWriter(Arc<Mutex<PipeState>>);

/// Create a bounded byte pipe. Buffered bytes count against `budget` until
/// consumed or discarded; an empty pipe does not reserve logical bytes.
///
/// # Errors
///
/// Returns an error if the capacity is zero or the budget cannot be reserved.
pub fn byte_pipe(
    capacity: usize,
    budget: Option<&MemoryBudget>,
) -> Result<(PipeReader, PipeWriter), PipeError> {
    if capacity == 0 {
        return Err(PipeError::InvalidCapacity);
    }
    let reservation = budget
        .map(|budget| budget.reserve(0))
        .transpose()
        .map_err(|_| PipeError::MemoryLimit)?;
    let state = Arc::new(Mutex::new(PipeState {
        buffer: VecDeque::new(),
        capacity,
        readers: 1,
        writers: 1,
        reservation,
    }));
    Ok((PipeReader(Arc::clone(&state)), PipeWriter(state)))
}

impl PipeReader {
    /// Read available bytes, report `Pending` while writers remain, or `Eof`
    /// after all writers close and buffered bytes have been consumed.
    pub fn try_read(&self, output: &mut [u8]) -> PipeRead {
        if output.is_empty() {
            return PipeRead::Data(0);
        }
        let mut state = lock(&self.0);
        let count = output.len().min(state.buffer.len());
        if count == 0 {
            return if state.writers == 0 {
                PipeRead::Eof
            } else {
                PipeRead::Pending
            };
        }
        for byte in &mut output[..count] {
            if let Some(value) = state.buffer.pop_front() {
                *byte = value;
            }
        }
        state.release(count);
        PipeRead::Data(count)
    }
}

impl PipeWriter {
    /// Write as many bytes as fit without blocking. `Pending` means the pipe
    /// is full; `Broken` means the last reader has closed.
    ///
    /// # Errors
    ///
    /// Returns an error if the memory budget or allocation fails; no bytes are
    /// written in that case.
    pub fn try_write(&self, input: &[u8]) -> Result<PipeWrite, PipeError> {
        if input.is_empty() {
            return Ok(PipeWrite::Written(0));
        }
        let mut state = lock(&self.0);
        if state.readers == 0 {
            return Ok(PipeWrite::Broken);
        }
        let count = input.len().min(state.capacity - state.buffer.len());
        if count == 0 {
            return Ok(PipeWrite::Pending);
        }
        if let Some(reservation) = &mut state.reservation {
            reservation
                .grow(count)
                .map_err(|_| PipeError::MemoryLimit)?;
        }
        if state.buffer.try_reserve(count).is_err() {
            state.release(count);
            return Err(PipeError::Allocation);
        }
        state.buffer.extend(&input[..count]);
        Ok(PipeWrite::Written(count))
    }
}

impl Clone for PipeReader {
    fn clone(&self) -> Self {
        lock(&self.0).readers += 1;
        Self(Arc::clone(&self.0))
    }
}

impl Clone for PipeWriter {
    fn clone(&self) -> Self {
        lock(&self.0).writers += 1;
        Self(Arc::clone(&self.0))
    }
}

impl Drop for PipeReader {
    fn drop(&mut self) {
        let mut state = lock(&self.0);
        state.readers -= 1;
        if state.readers == 0 {
            let count = state.buffer.len();
            state.buffer = VecDeque::new();
            state.release(count);
        }
    }
}

impl Drop for PipeWriter {
    fn drop(&mut self) {
        lock(&self.0).writers -= 1;
    }
}
