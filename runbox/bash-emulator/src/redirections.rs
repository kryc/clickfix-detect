use super::{
    ast, lines_to_bytes, BashEmulator, BashError, CausalEdge, CausalEntity, CausalRelation,
    CommandOutput, Engine, EventKind, Host, HostError, InputStream, OutputRedirections,
    ParsedDocument, RedirectDestination, RedirectFile, RedirectInput, RedirectKind, Redirection,
    TraceEvent,
};

impl BashEmulator {
    pub(super) fn prepare_redirections(
        &mut self,
        document: &ParsedDocument,
        redirections: &[Redirection],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Result<(Option<InputStream>, OutputRedirections), CommandOutput>, BashError> {
        let (input, prepared) =
            match self.open_redirections(document, redirections, host, depth, true)? {
                Ok(opened) => opened,
                Err(output) => return Ok(Err(output)),
            };
        match Self::materialize_redirect_input(input.as_ref(), host, depth) {
            Ok(input) => Ok(Ok((input, prepared))),
            Err(error) => {
                prepared.close(host);
                Err(error)
            }
        }
    }

    pub(super) fn open_redirections(
        &mut self,
        document: &ParsedDocument,
        redirections: &[Redirection],
        host: &mut dyn Host,
        depth: usize,
        record_input_read: bool,
    ) -> Result<Result<(Option<RedirectInput>, OutputRedirections), CommandOutput>, BashError> {
        let mut input: Option<RedirectInput> = None;
        let mut prepared = OutputRedirections {
            destinations: [RedirectDestination::Stdout, RedirectDestination::Stderr],
            files: Vec::new(),
            redirected: false,
        };
        let result = (|| -> Result<Option<CommandOutput>, BashError> {
            for redirection in redirections {
                if redirection.fd != 0 {
                    if let Some(output) = self.prepare_output_redirections(
                        document,
                        std::slice::from_ref(redirection),
                        &mut prepared,
                        host,
                        depth,
                    )? {
                        return Ok(Some(output));
                    }
                    continue;
                }
                let next_input = match redirection.kind {
                    RedirectKind::Input => {
                        let Some(target) = &redirection.target else {
                            continue;
                        };
                        let target = self.expand_word(document, target, host, depth)?;
                        let path = self.runtime.resolve_access_path(&target);
                        match Self::open_input_redirection(&path, host, depth, record_input_read)? {
                            Ok(input) => Some(input),
                            Err(output) => return Ok(Some(output)),
                        }
                    }
                    RedirectKind::HereString => {
                        let Some(target) = &redirection.target else {
                            continue;
                        };
                        let value = self.expand_word(document, target, host, depth)?;
                        let length = value
                            .len()
                            .checked_add(1)
                            .ok_or_else(|| Self::redirect_input_memory_error(host, depth))?;
                        let reservation = Self::reserve_redirect_input(host, length, depth)?;
                        let mut bytes = value.into_bytes();
                        bytes
                            .try_reserve_exact(1)
                            .map_err(|_| Self::redirect_input_memory_error(host, depth))?;
                        bytes.push(b'\n');
                        Some(RedirectInput::Bytes(InputStream::with_causes(
                            bytes,
                            reservation,
                            Vec::new(),
                        )))
                    }
                    RedirectKind::HereDoc => {
                        let Some(here_doc) = &redirection.here_doc else {
                            continue;
                        };
                        let (mut body, mut reservation) =
                            Self::extract_heredoc_body(document.source(), here_doc, host, depth)?;
                        if here_doc.expand {
                            let expanded = self.expand_text(&body, host, depth)?;
                            let expanded_reservation =
                                Self::reserve_redirect_input(host, expanded.len(), depth)?;
                            body = expanded;
                            reservation = expanded_reservation;
                        }
                        Some(RedirectInput::Bytes(InputStream::with_causes(
                            body.into_bytes(),
                            reservation,
                            Vec::new(),
                        )))
                    }
                    _ => None,
                };
                if let Some(next_input) = next_input {
                    if let Some(previous) = input.replace(next_input) {
                        previous.close(host);
                    }
                }
            }
            Ok(None)
        })();
        match result {
            Ok(None) => {}
            Ok(Some(mut output)) => {
                if let Some(input) = &input {
                    input.close(host);
                }
                Self::apply_output_redirections(prepared, &mut output, host, depth)?;
                return Ok(Err(output));
            }
            Err(error) => {
                if let Some(input) = &input {
                    input.close(host);
                }
                prepared.close(host);
                return Err(error);
            }
        }
        Ok(Ok((input, prepared)))
    }

    fn materialize_redirect_input(
        input: Option<&RedirectInput>,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<InputStream>, BashError> {
        let result = match input {
            None => Ok(None),
            Some(RedirectInput::Bytes(bytes)) => Ok(Some(bytes.clone())),
            Some(RedirectInput::FallbackFile(path)) => {
                let (bytes, reservation) =
                    match host.try_read_file_reserved(path, Engine::Bash, depth) {
                        Ok(result) => result.ok_or(BashError::ClosedRedirectionHandle)?,
                        Err(HostError::UnsupportedOperation) => {
                            let bytes = host
                                .try_read_file(path, Engine::Bash, depth)?
                                .ok_or(BashError::ClosedRedirectionHandle)?;
                            let reservation = host
                                .memory_budget()
                                .map(|budget| budget.reserve(bytes.capacity()))
                                .transpose()
                                .map_err(|_| Self::redirect_input_memory_error(host, depth))?;
                            (bytes, reservation)
                        }
                        Err(error) => return Err(error.into()),
                    };
                Ok(Some(InputStream::with_causes(
                    bytes,
                    reservation,
                    vec![CausalEntity::VirtualFile { path: path.clone() }],
                )))
            }
            Some(RedirectInput::File(lease, path)) => {
                let mut bytes = Vec::new();
                let result =
                    (|| -> Result<Option<emulator_core::memory::MemoryReservation>, BashError> {
                        let mut reservation = host
                            .memory_budget()
                            .map(|budget| budget.reserve(0))
                            .transpose()
                            .map_err(|_| Self::redirect_input_memory_error(host, depth))?;
                        loop {
                            let (chunk, chunk_reservation) = match host
                                .read_virtual_file_handle_reserved(lease.handle(), 64 * 1024)
                            {
                                Ok(result) => result.ok_or(BashError::ClosedRedirectionHandle)?,
                                Err(HostError::UnsupportedOperation) => {
                                    let chunk = host
                                        .read_virtual_file_handle(lease.handle(), 64 * 1024)?
                                        .ok_or(BashError::ClosedRedirectionHandle)?;
                                    let reservation = host
                                        .memory_budget()
                                        .map(|budget| budget.reserve(chunk.capacity()))
                                        .transpose()
                                        .map_err(|_| {
                                            Self::redirect_input_memory_error(host, depth)
                                        })?;
                                    (chunk, reservation)
                                }
                                Err(error) => return Err(error.into()),
                            };
                            if chunk.is_empty() {
                                break;
                            }
                            if bytes.is_empty() {
                                reservation = chunk_reservation;
                                bytes = chunk;
                                continue;
                            }
                            let capacity = bytes.capacity();
                            let growth = bytes
                                .len()
                                .saturating_add(chunk.len())
                                .saturating_sub(capacity);
                            if let Some(reservation) = &mut reservation {
                                reservation
                                    .grow(growth)
                                    .map_err(|_| Self::redirect_input_memory_error(host, depth))?;
                            }
                            bytes
                                .try_reserve_exact(chunk.len())
                                .map_err(|_| Self::redirect_input_memory_error(host, depth))?;
                            if let Some(reservation) = &mut reservation {
                                reservation
                                    .grow(bytes.capacity().saturating_sub(capacity + growth))
                                    .map_err(|_| Self::redirect_input_memory_error(host, depth))?;
                            }
                            bytes.extend_from_slice(&chunk);
                            drop(chunk);
                            drop(chunk_reservation);
                        }
                        Ok(reservation)
                    })();
                result.map(|reservation| {
                    Some(InputStream::with_causes(
                        bytes,
                        reservation,
                        vec![CausalEntity::VirtualFile { path: path.clone() }],
                    ))
                })
            }
        };
        if let Some(input) = input {
            input.close(host);
        }
        result
    }

    fn redirect_input_memory_error(host: &mut dyn Host, depth: usize) -> BashError {
        host.record_resource_limit(
            Engine::Bash,
            depth,
            "Bash redirected input memory limit reached",
        );
        HostError::MemoryLimit.into()
    }

    fn reserve_redirect_input(
        host: &mut dyn Host,
        length: usize,
        depth: usize,
    ) -> Result<Option<emulator_core::memory::MemoryReservation>, BashError> {
        host.memory_budget()
            .map(|budget| budget.reserve(length))
            .transpose()
            .map_err(|_| Self::redirect_input_memory_error(host, depth))
    }

    fn open_input_redirection(
        path: &str,
        host: &mut dyn Host,
        depth: usize,
        record_read: bool,
    ) -> Result<Result<RedirectInput, CommandOutput>, BashError> {
        let reason = match host.lease_virtual_file_read(path, false, Engine::Bash, depth) {
            Ok(Some(lease)) => {
                if record_read {
                    host.emit(
                        TraceEvent::new(
                            depth,
                            Engine::Bash,
                            EventKind::FileRead,
                            format!("read virtual file {path}"),
                        )
                        .with_data("found", "true"),
                    );
                }
                return Ok(Ok(RedirectInput::File(lease, path.into())));
            }
            Ok(None) => match host.try_read_file(path, Engine::Bash, depth) {
                Ok(Some(_)) => return Ok(Ok(RedirectInput::FallbackFile(path.into()))),
                Ok(None) => "No such file or directory",
                Err(HostError::AccessDenied) => "Permission denied",
                Err(HostError::NotDirectory) => "Not a directory",
                Err(error) => return Err(error.into()),
            },
            Err(HostError::AccessDenied) => {
                host.emit(
                    TraceEvent::new(
                        depth,
                        Engine::Bash,
                        EventKind::FileRead,
                        format!("read virtual file {path}"),
                    )
                    .with_data("found", "false")
                    .with_data("access_denied", "true"),
                );
                "Permission denied"
            }
            Err(HostError::NotDirectory) => "Not a directory",
            Err(error) => return Err(error.into()),
        };
        Ok(Err(CommandOutput {
            stderr: vec![format!("bash: {path}: {reason}")],
            code: 1,
            ..CommandOutput::default()
        }))
    }

    fn extract_heredoc_body(
        source: &str,
        here_doc: &ast::HereDoc,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<(String, Option<emulator_core::memory::MemoryReservation>), BashError> {
        let raw = &source[here_doc.body.start..here_doc.body.end];
        let mut body = String::new();
        let mut reservation = Self::reserve_redirect_input(host, 0, depth)?;
        for line in raw.split_inclusive('\n') {
            let comparison = line
                .trim_end_matches(['\r', '\n'])
                .strip_prefix('\u{feff}')
                .unwrap_or_else(|| line.trim_end_matches(['\r', '\n']));
            let comparison = if here_doc.strip_tabs {
                comparison.trim_start_matches('\t')
            } else {
                comparison
            };
            if comparison == here_doc.delimiter {
                break;
            }
            let line = if here_doc.strip_tabs {
                line.trim_start_matches('\t')
            } else {
                line
            };
            if let Some(reservation) = &mut reservation {
                reservation
                    .grow(line.len())
                    .map_err(|_| Self::redirect_input_memory_error(host, depth))?;
            }
            body.try_reserve_exact(line.len())
                .map_err(|_| Self::redirect_input_memory_error(host, depth))?;
            body.push_str(line);
        }
        Ok((body, reservation))
    }

    fn prepare_output_redirections(
        &mut self,
        document: &ParsedDocument,
        redirections: &[Redirection],
        prepared: &mut OutputRedirections,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<CommandOutput>, BashError> {
        for redirection in redirections {
            if redirection.kind == RedirectKind::Merge {
                if let (1..=2, Some(source @ 1..=2)) = (redirection.fd, redirection.merge_fd) {
                    let destination = prepared.destinations[usize::from(source - 1)];
                    prepared.set_destination(usize::from(redirection.fd - 1), destination, host);
                    prepared.redirected = true;
                }
                continue;
            }
            if !matches!(
                redirection.kind,
                RedirectKind::Output | RedirectKind::Append
            ) {
                continue;
            }
            let Some(target) = &redirection.target else {
                continue;
            };
            if !matches!(redirection.fd, 1..=2) {
                continue;
            }
            let target = self.expand_word(document, target, host, depth)?;
            let path = self.runtime.resolve_access_path(&target);
            let append = redirection.kind == RedirectKind::Append;
            let opened =
                host.lease_virtual_file_write(&path, append, !append, true, Engine::Bash, depth);
            let opened = opened.and_then(|lease| {
                if lease.is_none() {
                    host.write_file(&path, &[], append, Engine::Bash, depth)?;
                }
                Ok(lease)
            });
            let lease = match opened {
                Ok(lease) => lease,
                Err(HostError::AccessDenied) => {
                    return Ok(Some(CommandOutput {
                        stderr: vec![format!("bash: {path}: Permission denied")],
                        code: 1,
                        ..CommandOutput::default()
                    }));
                }
                Err(HostError::IsDirectory) => {
                    return Ok(Some(CommandOutput {
                        stderr: vec![format!("bash: {path}: Is a directory")],
                        code: 1,
                        ..CommandOutput::default()
                    }));
                }
                Err(HostError::NotDirectory) => {
                    return Ok(Some(CommandOutput {
                        stderr: vec![format!("bash: {path}: Not a directory")],
                        code: 1,
                        ..CommandOutput::default()
                    }));
                }
                Err(HostError::NotFound) => {
                    return Ok(Some(CommandOutput {
                        stderr: vec![format!("bash: {path}: No such file or directory")],
                        code: 1,
                        ..CommandOutput::default()
                    }));
                }
                Err(error) => return Err(error.into()),
            };
            let index = prepared.files.len();
            prepared.files.push(RedirectFile {
                path,
                lease,
                bytes: Vec::new(),
                active: true,
                wrote: false,
            });
            prepared.set_destination(
                usize::from(redirection.fd - 1),
                RedirectDestination::File(index),
                host,
            );
            prepared.redirected = true;
        }
        Ok(None)
    }

    pub(super) fn apply_output_redirections(
        mut prepared: OutputRedirections,
        output: &mut CommandOutput,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<(), BashError> {
        let result = Self::write_output_redirections(&mut prepared, output, host, depth, true);
        prepared.close(host);
        result
    }

    pub(super) fn write_output_redirections(
        prepared: &mut OutputRedirections,
        output: &mut CommandOutput,
        host: &mut dyn Host,
        depth: usize,
        write_empty: bool,
    ) -> Result<(), BashError> {
        if !prepared.redirected {
            return Ok(());
        }

        let stdout = (std::mem::take(&mut output.stdout), output.raw_stdout.take());
        let stderr = (std::mem::take(&mut output.stderr), output.raw_stderr.take());
        for (destination, (lines, bytes)) in prepared.destinations.into_iter().zip([stdout, stderr])
        {
            match destination {
                RedirectDestination::Stdout => {
                    let mut stream = CommandOutput {
                        stdout: lines,
                        raw_stdout: bytes,
                        ..CommandOutput::default()
                    };
                    output.append_stdout(&mut stream);
                }
                RedirectDestination::Stderr => {
                    let mut stream = CommandOutput {
                        stderr: lines,
                        raw_stderr: bytes,
                        ..CommandOutput::default()
                    };
                    output.append_stderr(&mut stream);
                }
                RedirectDestination::File(index) => {
                    prepared.files[index]
                        .bytes
                        .extend(bytes.unwrap_or_else(|| lines_to_bytes(&lines)));
                }
            }
        }

        for file in &mut prepared.files {
            if !file.active || (file.bytes.is_empty() && (!write_empty || file.wrote)) {
                continue;
            }
            if let Some(lease) = &file.lease {
                if !host.write_virtual_file_handle(
                    lease.handle(),
                    &file.bytes,
                    Engine::Bash,
                    depth,
                )? {
                    return Err(BashError::ClosedRedirectionHandle);
                }
            } else {
                host.write_file(&file.path, &file.bytes, true, Engine::Bash, depth)?;
            }
            let target = CausalEntity::VirtualFile {
                path: file.path.clone(),
            };
            for source in &output.causes {
                host.add_causal_edge(CausalEdge {
                    from: source.clone(),
                    to: target.clone(),
                    relation: match source {
                        CausalEntity::NetworkActivity { .. } => CausalRelation::Downloaded,
                        CausalEntity::Artifact { .. } => CausalRelation::Decoded,
                        CausalEntity::VirtualFile { .. } => CausalRelation::Copied,
                        CausalEntity::Process { .. } | CausalEntity::TraceEvent { .. } => {
                            CausalRelation::Written
                        }
                    },
                    depth,
                });
            }
            file.bytes.clear();
            file.wrote = true;
        }
        Ok(())
    }
}
