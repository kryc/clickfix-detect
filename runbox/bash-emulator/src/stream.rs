/// Standard input for a command: the exact bytes plus a read cursor shared by
/// every command that reads from the same redirection or pipe.
#[derive(Debug, Clone, Default)]
pub(crate) struct InputStream {
    bytes: Vec<u8>,
    cursor: usize,
}

impl InputStream {
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self { bytes, cursor: 0 }
    }

    pub(crate) fn remaining(&self) -> &[u8] {
        &self.bytes[self.cursor..]
    }

    /// Lines of the unread input, for text-oriented commands.
    pub(crate) fn lines(&self) -> Vec<String> {
        bytes_to_lines(self.remaining())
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
        let line = String::from_utf8_lossy(line.strip_suffix(b"\r").unwrap_or(line)).into_owned();
        self.cursor = newline.map_or(self.bytes.len(), |end| self.cursor + end + 1);
        Some((line, newline.is_some()))
    }

    pub(crate) fn consume_all(&mut self) {
        self.cursor = self.bytes.len();
    }

    pub(crate) fn consume(&mut self, count: usize) {
        self.cursor = self.cursor.saturating_add(count).min(self.bytes.len());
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
