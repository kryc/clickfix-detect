use super::{
    bytes_to_lines, lines_to_bytes, BashError, CommandOutput, Engine, Host, HostError, InputStream,
};

fn append_stream(
    lines: &mut Vec<String>,
    raw: &mut Option<Vec<u8>>,
    normalized: &mut bool,
    other_lines: &mut Vec<String>,
    other_raw: &mut Option<Vec<u8>>,
) {
    if raw.is_none() && other_raw.is_none() {
        lines.append(other_lines);
        *normalized = false;
        return;
    }

    let had_raw = raw.is_some();
    let mut bytes = raw.take().unwrap_or_else(|| lines_to_bytes(lines));
    if !had_raw || !*normalized {
        *lines = bytes_to_lines(&bytes);
    }
    let appended = other_raw
        .take()
        .unwrap_or_else(|| lines_to_bytes(other_lines));
    other_lines.clear();
    if bytes.last().is_some_and(|byte| *byte != b'\n') {
        // A later chunk can complete at most three trailing UTF-8 bytes.
        let start = (bytes.len().saturating_sub(3)..bytes.len())
            .find(|&index| {
                std::str::from_utf8(&bytes[index..])
                    .is_err_and(|error| error.valid_up_to() == 0 && error.error_len().is_none())
            })
            .unwrap_or(bytes.len());
        let line = lines.last_mut().expect("nonempty unterminated line");
        if start < bytes.len() {
            debug_assert!(line.ends_with('\u{fffd}'));
            line.pop();
        }
        bytes.extend_from_slice(&appended);
        let text = String::from_utf8_lossy(&bytes[start..]);
        if let Some(newline) = text.find('\n') {
            line.push_str(&text[..newline]);
            if line.ends_with('\r') {
                line.pop();
            }
            lines.extend(text[newline + 1..].lines().map(str::to_owned));
        } else {
            line.push_str(&text);
        }
        *raw = Some(bytes);
        *normalized = true;
        return;
    }
    let start = bytes
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |index| index + 1);
    if start < bytes.len() {
        lines.pop();
    }
    bytes.extend_from_slice(&appended);
    lines.extend(bytes_to_lines(&bytes[start..]));
    *raw = Some(bytes);
    *normalized = true;
}

impl CommandOutput {
    pub(super) fn pipeline_input_len(&self) -> Option<usize> {
        self.raw_stdout.as_ref().map(Vec::len).or_else(|| {
            self.stdout.iter().try_fold(0_usize, |length, line| {
                length.checked_add(line.len())?.checked_add(1)
            })
        })
    }

    pub(super) fn take_pipeline_input(
        &mut self,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<InputStream, BashError> {
        let length = self.pipeline_input_len();
        let memory_error = |host: &mut dyn Host| {
            host.record_resource_limit(Engine::Bash, depth, "Bash pipeline memory limit reached");
            BashError::Host(HostError::MemoryLimit)
        };
        let length = length.ok_or_else(|| memory_error(host))?;
        let reservation = host
            .memory_budget()
            .map(|budget| budget.reserve(length))
            .transpose()
            .map_err(|_| memory_error(host))?;
        let bytes = if let Some(bytes) = self.raw_stdout.take() {
            bytes
        } else {
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(length)
                .map_err(|_| memory_error(host))?;
            for line in &self.stdout {
                bytes.extend_from_slice(line.as_bytes());
                bytes.push(b'\n');
            }
            bytes
        };
        self.stdout.clear();
        Ok(InputStream::with_reservation(bytes, reservation))
    }

    /// Append another command's stdout, keeping exact bytes when either side
    /// has them.
    pub(crate) fn append_stdout(&mut self, other: &mut CommandOutput) {
        append_stream(
            &mut self.stdout,
            &mut self.raw_stdout,
            &mut self.stdout_normalized,
            &mut other.stdout,
            &mut other.raw_stdout,
        );
    }

    pub(crate) fn append_stderr(&mut self, other: &mut CommandOutput) {
        append_stream(
            &mut self.stderr,
            &mut self.raw_stderr,
            &mut self.stderr_normalized,
            &mut other.stderr,
            &mut other.raw_stderr,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn old_append(
        lines: &mut Vec<String>,
        raw: &mut Option<Vec<u8>>,
        other_lines: &mut Vec<String>,
        other_raw: &mut Option<Vec<u8>>,
    ) {
        if raw.is_none() && other_raw.is_none() {
            lines.append(other_lines);
        } else {
            let mut bytes = raw.clone().unwrap_or_else(|| lines_to_bytes(lines));
            bytes.extend(
                other_raw
                    .take()
                    .unwrap_or_else(|| lines_to_bytes(other_lines)),
            );
            other_lines.clear();
            *lines = bytes_to_lines(&bytes);
            *raw = Some(bytes);
        }
    }

    #[test]
    fn stream_appends_preserve_binary_and_line_boundaries() {
        let chunks: &[(&[&str], Option<&[u8]>)] = &[
            (&[], None),
            (&[""], None),
            (&["line\r"], None),
            (&[], Some(b"")),
            (&["incorrect"], Some(b"a\r")),
            (&[], Some(b"\n")),
            (&[], Some(b"\r")),
            (&[], Some(b"tail\r\nnext")),
            (&[], Some(b"\n\n")),
            (&[], Some(b"\xf0\x9f")),
            (&[], Some(b"\x98\x80\n")),
            (&[], Some(b"\xc3\xa9\xf0\x9f\x98\x80")),
            (&[], Some(b"\xc2")),
            (&[], Some(b"a\nb\xff")),
            (&[], Some(b"\x80\r\n")),
        ];
        for &(initial_lines, initial_raw) in chunks {
            for &(first_lines, first_raw) in chunks {
                for &(second_lines, second_raw) in chunks {
                    let mut output = CommandOutput {
                        stdout: initial_lines.iter().map(|line| (*line).into()).collect(),
                        raw_stdout: initial_raw.map(<[u8]>::to_vec),
                        stderr: initial_lines.iter().map(|line| (*line).into()).collect(),
                        raw_stderr: initial_raw.map(<[u8]>::to_vec),
                        ..CommandOutput::default()
                    };
                    let mut expected = output.clone();
                    for (lines, raw) in [(first_lines, first_raw), (second_lines, second_raw)] {
                        let mut next = CommandOutput {
                            stdout: lines.iter().map(|line| (*line).into()).collect(),
                            raw_stdout: raw.map(<[u8]>::to_vec),
                            stderr: lines.iter().map(|line| (*line).into()).collect(),
                            raw_stderr: raw.map(<[u8]>::to_vec),
                            ..CommandOutput::default()
                        };
                        let mut old_next = next.clone();
                        output.append_stdout(&mut next);
                        output.append_stderr(&mut next);
                        old_append(
                            &mut expected.stdout,
                            &mut expected.raw_stdout,
                            &mut old_next.stdout,
                            &mut old_next.raw_stdout,
                        );
                        old_append(
                            &mut expected.stderr,
                            &mut expected.raw_stderr,
                            &mut old_next.stderr,
                            &mut old_next.raw_stderr,
                        );
                        assert_eq!(output.stdout, expected.stdout);
                        assert_eq!(output.raw_stdout, expected.raw_stdout);
                        assert_eq!(output.stderr, expected.stderr);
                        assert_eq!(output.raw_stderr, expected.raw_stderr);
                    }
                }
            }
        }
    }

    #[test]
    fn binary_stream_appends_match_full_lossy_decoding() {
        let alphabet = [
            0, b'a', b'\n', b'\r', 0x7f, 0x80, 0x9f, 0xbf, 0xc0, 0xc2, 0xdf, 0xe0, 0xed, 0xef,
            0xf0, 0xf4, 0xf5, 0xff,
        ];
        let mut state = 0x9e37_79b9_u64;
        for _ in 0..5_000 {
            let mut output = CommandOutput::default();
            let mut bytes = Vec::new();
            for _ in 0..8 {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                let length = (state >> 32) as usize % 8;
                let mut chunk = Vec::new();
                for _ in 0..length {
                    state = state
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1);
                    chunk.push(alphabet[(state >> 32) as usize % alphabet.len()]);
                }
                bytes.extend_from_slice(&chunk);
                let mut next = CommandOutput {
                    raw_stdout: Some(chunk),
                    ..CommandOutput::default()
                };
                output.append_stdout(&mut next);
                assert_eq!(output.raw_stdout.as_deref(), Some(bytes.as_slice()));
                assert_eq!(output.stdout, bytes_to_lines(&bytes));
            }
        }
    }
}
