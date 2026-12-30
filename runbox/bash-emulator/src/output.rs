use super::{
    bytes_to_lines, lines_to_bytes, BashError, CommandOutput, Engine, Host, HostError, InputStream,
};

impl CommandOutput {
    pub(super) fn pipeline_input_len(&self) -> Option<usize> {
        self.raw_stdout.as_ref().map(Vec::len).or_else(|| {
            self.stdout.iter().try_fold(0_usize, |length, line| {
                length.checked_add(line.len())?.checked_add(1)
            })
        })
    }

    pub(crate) fn stdout_bytes(&self) -> Vec<u8> {
        self.raw_stdout
            .clone()
            .unwrap_or_else(|| lines_to_bytes(&self.stdout))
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
        if self.raw_stdout.is_none() && other.raw_stdout.is_none() {
            self.stdout.append(&mut other.stdout);
            return;
        }
        let mut bytes = self.stdout_bytes();
        bytes.extend(other.stdout_bytes());
        other.stdout.clear();
        other.raw_stdout = None;
        self.stdout = bytes_to_lines(&bytes);
        self.raw_stdout = Some(bytes);
    }

    pub(crate) fn append_stderr(&mut self, other: &mut CommandOutput) {
        if self.raw_stderr.is_none() && other.raw_stderr.is_none() {
            self.stderr.append(&mut other.stderr);
            return;
        }
        let mut bytes = self
            .raw_stderr
            .take()
            .unwrap_or_else(|| lines_to_bytes(&self.stderr));
        bytes.extend(
            other
                .raw_stderr
                .take()
                .unwrap_or_else(|| lines_to_bytes(&other.stderr)),
        );
        other.stderr.clear();
        self.stderr = bytes_to_lines(&bytes);
        self.raw_stderr = Some(bytes);
    }
}
