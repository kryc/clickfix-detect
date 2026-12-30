use std::ops::Deref;

#[derive(Debug, Clone, Default)]
pub(crate) struct OutputStream {
    lines: Vec<String>,
    bytes: Vec<Vec<u8>>,
}

impl OutputStream {
    pub(crate) fn from_bytes(bytes: &[u8]) -> Self {
        let mut output = Self::default();
        for line in bytes.split_inclusive(|byte| *byte == b'\n') {
            let text = if let Some(text) = line.strip_suffix(b"\n") {
                text.strip_suffix(b"\r").unwrap_or(text)
            } else {
                line
            };
            output
                .lines
                .push(String::from_utf8_lossy(text).into_owned());
            output.bytes.push(line.to_vec());
        }
        output
    }

    pub(crate) fn append(&mut self, other: &mut Self) {
        self.lines.append(&mut other.lines);
        self.bytes.append(&mut other.bytes);
    }

    pub(crate) fn extend(&mut self, other: impl Into<Self>) {
        self.append(&mut other.into());
    }

    pub(crate) fn push(&mut self, line: String) {
        let mut bytes = line.as_bytes().to_vec();
        bytes.extend_from_slice(b"\r\n");
        self.lines.push(line);
        self.bytes.push(bytes);
    }

    pub(crate) fn split_off(&mut self, index: usize) -> Self {
        Self {
            lines: self.lines.split_off(index),
            bytes: self.bytes.split_off(index),
        }
    }

    pub(crate) fn into_parts(self) -> (Vec<String>, Vec<u8>) {
        let bytes = self.bytes.concat();
        let lines = String::from_utf8_lossy(&bytes)
            .lines()
            .map(str::to_owned)
            .collect();
        (lines, bytes)
    }

    pub(crate) fn into_lines(self) -> Vec<String> {
        self.into_parts().0
    }

    pub(crate) fn byte_len(&self) -> Option<usize> {
        self.bytes
            .iter()
            .try_fold(0usize, |total, chunk| total.checked_add(chunk.len()))
    }

    pub(crate) fn try_into_bytes(self) -> Result<Vec<u8>, std::collections::TryReserveError> {
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(self.byte_len().unwrap_or(usize::MAX))?;
        for chunk in self.bytes {
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }
}

impl From<Vec<String>> for OutputStream {
    fn from(lines: Vec<String>) -> Self {
        let mut output = Self::default();
        for line in lines {
            output.push(line);
        }
        output
    }
}

impl FromIterator<String> for OutputStream {
    fn from_iter<T: IntoIterator<Item = String>>(lines: T) -> Self {
        let mut output = Self::default();
        for line in lines {
            output.push(line);
        }
        output
    }
}

impl Deref for OutputStream {
    type Target = [String];

    fn deref(&self) -> &Self::Target {
        &self.lines
    }
}

impl<'a> IntoIterator for &'a OutputStream {
    type Item = &'a String;
    type IntoIter = std::slice::Iter<'a, String>;

    fn into_iter(self) -> Self::IntoIter {
        self.lines.iter()
    }
}
