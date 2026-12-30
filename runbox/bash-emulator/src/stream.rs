use emulator_core::memory::MemoryReservation;
use emulator_core::CausalEntity;
use std::sync::Arc;

/// Standard input for a command: the exact bytes plus a read cursor shared by
/// every command that reads from the same redirection or pipe.
#[derive(Debug, Clone, Default)]
pub(crate) struct InputStream {
    data: Arc<InputData>,
    cursor: usize,
}

#[derive(Debug, Default)]
struct InputData {
    bytes: Vec<u8>,
    _reservation: Option<MemoryReservation>,
    causes: Option<Vec<CausalEntity>>,
}

impl InputStream {
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self::with_reservation(bytes, None)
    }

    pub(crate) fn with_reservation(bytes: Vec<u8>, reservation: Option<MemoryReservation>) -> Self {
        Self {
            data: Arc::new(InputData {
                bytes,
                _reservation: reservation,
                causes: None,
            }),
            cursor: 0,
        }
    }

    pub(crate) fn with_causes(
        bytes: Vec<u8>,
        reservation: Option<MemoryReservation>,
        causes: Vec<CausalEntity>,
    ) -> Self {
        Self {
            data: Arc::new(InputData {
                bytes,
                _reservation: reservation,
                causes: Some(causes),
            }),
            cursor: 0,
        }
    }

    pub(crate) fn causes(&self) -> Option<&[CausalEntity]> {
        self.data.causes.as_deref()
    }

    pub(crate) fn remaining(&self) -> &[u8] {
        &self.data.bytes[self.cursor..]
    }

    /// Consume one line. Returns the line (without its terminator) and whether
    /// a newline terminated it, or `None` at end of input.
    pub(crate) fn read_line(&mut self) -> Option<(String, bool)> {
        let remaining = self.remaining();
        if remaining.is_empty() {
            return None;
        }
        let newline = remaining.iter().position(|byte| *byte == b'\n');
        let line = &remaining[..newline.unwrap_or(remaining.len())];
        let line = String::from_utf8_lossy(line).into_owned();
        self.cursor = newline.map_or(self.data.bytes.len(), |end| self.cursor + end + 1);
        Some((line, newline.is_some()))
    }

    pub(crate) fn consume_all(&mut self) {
        self.cursor = self.data.bytes.len();
    }

    pub(crate) fn consume(&mut self, count: usize) {
        self.cursor = self.cursor.saturating_add(count).min(self.data.bytes.len());
    }
}

/// Bytes written for line-oriented output with no exact byte form.
pub(crate) fn lines_to_bytes(lines: &[String]) -> Vec<u8> {
    if lines.is_empty() {
        Vec::new()
    } else {
        format!("{}\n", lines.join("\n")).into_bytes()
    }
}

pub(crate) fn bytes_to_lines(bytes: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .map(str::to_owned)
        .collect()
}
