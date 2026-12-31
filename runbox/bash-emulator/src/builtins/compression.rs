use super::files::{
    append_lossy_lines, bash_memory_error, read_utility_file, read_utility_file_reserved,
};
use super::{failure, success};
use crate::{BashEmulator, BashError, CommandOutput};
use base64::Engine as _;
use emulator_core::memory::{
    decode_utf8_lossy_reserved, read_bounded_reserved, BoundedReadError, MemoryReservation,
};
use emulator_core::{
    ArtifactKind, CausalEdge, CausalEntity, CausalRelation, Engine, EventKind, Host, HostError,
    TraceEvent,
};
use flate2::read::GzDecoder;
use std::borrow::Cow;

fn allocate_base64_buffer(
    capacity: usize,
    extra: usize,
    host: &mut dyn Host,
    depth: usize,
    message: &str,
) -> Result<(Vec<u8>, Option<MemoryReservation>), BashError> {
    let reserved = capacity
        .checked_add(extra)
        .ok_or_else(|| bash_memory_error(host, depth, message))?;
    let mut reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(reserved))
        .transpose()
        .map_err(|_| bash_memory_error(host, depth, message))?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(capacity)
        .map_err(|_| bash_memory_error(host, depth, message))?;
    if let Some(reservation) = &mut reservation {
        reservation
            .grow(bytes.capacity().saturating_sub(capacity))
            .map_err(|_| bash_memory_error(host, depth, message))?;
    }
    bytes.resize(capacity, 0);
    Ok((bytes, reservation))
}

fn encode_base64_output(
    bytes: &[u8],
    causes: Vec<CausalEntity>,
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    if bytes.is_empty() {
        return Ok(success());
    }
    let encoded_len = bytes
        .len()
        .checked_add(2)
        .and_then(|length| length.checked_div(3))
        .and_then(|length| length.checked_mul(4))
        .ok_or_else(|| bash_memory_error(host, depth, "base64 output memory limit reached"))?;
    let (mut encoded, mut reservation) = allocate_base64_buffer(
        encoded_len,
        std::mem::size_of::<String>(),
        host,
        depth,
        "base64 output memory limit reached",
    )?;
    let written = match base64::engine::general_purpose::STANDARD.encode_slice(bytes, &mut encoded)
    {
        Ok(written) => written,
        Err(error) => return Ok(failure(format!("base64: {error}"))),
    };
    encoded.truncate(written);
    let encoded = match String::from_utf8(encoded) {
        Ok(encoded) => encoded,
        Err(error) => return Ok(failure(format!("base64: {error}"))),
    };
    let mut stdout = Vec::new();
    stdout
        .try_reserve_exact(1)
        .map_err(|_| bash_memory_error(host, depth, "base64 output memory limit reached"))?;
    if let Some(reservation) = &mut reservation {
        let allocated = stdout
            .capacity()
            .saturating_mul(std::mem::size_of::<String>());
        reservation
            .grow(allocated.saturating_sub(std::mem::size_of::<String>()))
            .map_err(|_| bash_memory_error(host, depth, "base64 output memory limit reached"))?;
    }
    stdout.push(encoded);
    Ok(CommandOutput {
        stdout,
        causes,
        ..CommandOutput::default()
    })
}

struct PreparedBase64Input<'a> {
    text: Cow<'a, str>,
    _lossy_reservation: Option<MemoryReservation>,
    _filtered_reservation: Option<MemoryReservation>,
}

fn prepare_base64_input<'a>(
    bytes: &'a [u8],
    host: &mut dyn Host,
    depth: usize,
) -> Result<PreparedBase64Input<'a>, BashError> {
    let mut lossy_reservation = None;
    let lossy = if let Ok(valid) = std::str::from_utf8(bytes) {
        Cow::Borrowed(valid)
    } else {
        let (lossy, reservation) = decode_utf8_lossy_reserved(bytes, host.memory_budget())
            .map_err(|_| bash_memory_error(host, depth, "base64 decode memory limit reached"))?;
        lossy_reservation = reservation;
        Cow::Owned(lossy)
    };
    if !lossy.chars().any(char::is_whitespace) {
        return Ok(PreparedBase64Input {
            text: lossy,
            _lossy_reservation: lossy_reservation,
            _filtered_reservation: None,
        });
    }
    let length = lossy
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .try_fold(0usize, |length, ch| length.checked_add(ch.len_utf8()))
        .ok_or_else(|| bash_memory_error(host, depth, "base64 decode memory limit reached"))?;
    let mut reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(length))
        .transpose()
        .map_err(|_| bash_memory_error(host, depth, "base64 decode memory limit reached"))?;
    let mut filtered = String::new();
    filtered
        .try_reserve_exact(length)
        .map_err(|_| bash_memory_error(host, depth, "base64 decode memory limit reached"))?;
    if let Some(reservation) = &mut reservation {
        reservation
            .grow(filtered.capacity().saturating_sub(length))
            .map_err(|_| bash_memory_error(host, depth, "base64 decode memory limit reached"))?;
    }
    for ch in lossy.chars().filter(|ch| !ch.is_whitespace()) {
        filtered.push(ch);
    }
    Ok(PreparedBase64Input {
        text: Cow::Owned(filtered),
        _lossy_reservation: lossy_reservation,
        _filtered_reservation: reservation,
    })
}

fn decode_base64_input(
    bytes: &[u8],
    causes: &[CausalEntity],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let encoded = prepare_base64_input(bytes, host, depth)?;
    let capacity = encoded
        .text
        .len()
        .checked_add(3)
        .and_then(|length| length.checked_div(4))
        .and_then(|groups| groups.checked_mul(3))
        .ok_or_else(|| bash_memory_error(host, depth, "base64 decode memory limit reached"))?;
    let (mut decoded, _decoded_reservation) = allocate_base64_buffer(
        capacity,
        0,
        host,
        depth,
        "base64 decode memory limit reached",
    )?;
    let written = match base64::engine::general_purpose::STANDARD
        .decode_slice(encoded.text.as_bytes(), &mut decoded)
    {
        Ok(written) => written,
        Err(error) => return Ok(failure(format!("base64: invalid input: {error}"))),
    };
    decoded.truncate(written);
    let mut stdout = Vec::new();
    let mut stdout_reservation = None;
    append_lossy_lines(
        &decoded,
        &mut stdout,
        &mut stdout_reservation,
        host,
        depth,
        "base64 decode memory limit reached",
    )?;
    let artifact_id = host.add_artifact(
        if std::str::from_utf8(&decoded).is_ok() {
            ArtifactKind::DecodedText
        } else {
            ArtifactKind::Binary
        },
        "base64-decoded",
        "application/octet-stream",
        &decoded,
        depth,
    );
    let artifact = CausalEntity::Artifact { id: artifact_id };
    for source in causes {
        host.add_causal_edge(CausalEdge {
            from: source.clone(),
            to: artifact.clone(),
            relation: CausalRelation::Decoded,
            depth,
        });
    }
    host.emit(
        TraceEvent::new(
            depth,
            Engine::Bash,
            EventKind::Decode,
            "decoded Base64 with Bash base64 builtin",
        )
        .with_data("decoded_bytes", decoded.len().to_string()),
    );
    Ok(CommandOutput {
        stdout,
        raw_stdout: Some(decoded),
        causes: vec![artifact],
        ..CommandOutput::default()
    })
}

pub(super) fn base64_command(
    emulator: &BashEmulator,
    arguments: &[String],
    raw_input: Option<&[u8]>,
    input_causes: &[CausalEntity],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    let decode = arguments
        .iter()
        .any(|argument| matches!(argument.as_str(), "-d" | "-D" | "--decode"));
    let file = arguments.iter().find(|argument| !argument.starts_with('-'));
    let (bytes, causes, _input_reservation) = if let Some(path) = file {
        let path = emulator.runtime.resolve_access_path(path);
        let (bytes, reservation) = match read_utility_file_reserved(
            host,
            "base64",
            &path,
            "No such file or directory",
            depth,
        )? {
            Ok((bytes, reservation)) => (bytes, reservation),
            Err(output) => return Ok(output),
        };
        (
            Cow::Owned(bytes),
            vec![CausalEntity::VirtualFile { path }],
            reservation,
        )
    } else {
        (
            Cow::Borrowed(raw_input.unwrap_or_default()),
            input_causes.to_vec(),
            None,
        )
    };
    if !decode {
        return encode_base64_output(bytes.as_ref(), causes, host, depth);
    }
    decode_base64_input(bytes.as_ref(), &causes, host, depth)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn gzip_command(
    emulator: &BashEmulator,
    name: &str,
    arguments: &[String],
    raw_input: Option<&[u8]>,
    input_causes: &[CausalEntity],
    host: &mut dyn Host,
    depth: usize,
) -> Result<CommandOutput, BashError> {
    if !gzip_decompression(name, arguments) {
        return Ok(failure(
            "gzip: compression mode is not modeled; use -d for decompression",
        ));
    }
    let file = arguments.iter().find(|argument| !argument.starts_with('-'));
    let (file_bytes, mut causes) = if let Some(path) = file {
        let path = emulator.runtime.resolve_access_path(path);
        let bytes =
            match read_utility_file(host, "gzip", &path, "No such file or directory", depth)? {
                Ok(bytes) => bytes,
                Err(output) => return Ok(output),
            };
        (Some(bytes), vec![CausalEntity::VirtualFile { path }])
    } else {
        (None, input_causes.to_vec())
    };
    let Ok((compressed, _compressed_reservation)) =
        stage_gzip_input(file_bytes, raw_input, host, depth)
    else {
        return Err(BashError::Host(HostError::MemoryLimit));
    };
    let limit = host.limits().max_artifact_bytes;
    let (decoded, _decoded_reservation) = match read_bounded_reserved(
        GzDecoder::new(compressed.as_slice()),
        limit,
        host.memory_budget(),
    ) {
        Ok(decoded) => decoded,
        Err(BoundedReadError::MemoryLimit | BoundedReadError::Allocation) => {
            host.record_resource_limit(Engine::Bash, depth, "gzip expansion memory limit reached");
            return Err(BashError::Host(HostError::MemoryLimit));
        }
        Err(BoundedReadError::Limit) => {
            host.record_resource_limit(Engine::Bash, depth, "gzip expansion limit reached");
            host.warning(format!(
                "gzip expansion exceeded artifact limit: {limit} bytes"
            ));
            return Ok(failure(
                "gzip: decompressed output exceeded analysis limits",
            ));
        }
        Err(BoundedReadError::Io(error)) => {
            return Ok(failure(format!("gzip: invalid compressed data: {error}")))
        }
    };
    let artifact_id = host.add_artifact(
        if std::str::from_utf8(&decoded).is_ok() {
            ArtifactKind::DecodedText
        } else {
            ArtifactKind::Binary
        },
        "gzip-decoded",
        "application/octet-stream",
        &decoded,
        depth,
    );
    let artifact = CausalEntity::Artifact { id: artifact_id };
    for source in &causes {
        host.add_causal_edge(CausalEdge {
            from: source.clone(),
            to: artifact.clone(),
            relation: CausalRelation::Decoded,
            depth,
        });
    }
    causes.clear();
    causes.push(artifact);
    host.emit(
        TraceEvent::new(
            depth,
            Engine::Bash,
            EventKind::Decode,
            "decompressed GZip with Bash gzip builtin",
        )
        .with_data("decoded_bytes", decoded.len().to_string()),
    );
    Ok(CommandOutput {
        stdout: String::from_utf8_lossy(&decoded)
            .lines()
            .map(str::to_owned)
            .collect(),
        raw_stdout: Some(decoded),
        causes,
        ..CommandOutput::default()
    })
}

pub(super) fn gzip_decompression(name: &str, arguments: &[String]) -> bool {
    name == "gunzip"
        || arguments
            .iter()
            .any(|argument| matches!(argument.as_str(), "-d" | "-dc" | "-cd" | "--decompress"))
}

fn stage_gzip_input(
    file_bytes: Option<Vec<u8>>,
    raw_input: Option<&[u8]>,
    host: &mut dyn Host,
    depth: usize,
) -> Result<(Vec<u8>, Option<emulator_core::memory::MemoryReservation>), ()> {
    let input_len = file_bytes
        .as_ref()
        .map_or_else(|| raw_input.unwrap_or_default().len(), Vec::len);
    let reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(input_len))
        .transpose()
        .map_err(|_| ());
    let Ok(reservation) = reservation else {
        host.record_resource_limit(Engine::Bash, depth, "gzip input memory limit reached");
        return Err(());
    };
    let compressed = if let Some(bytes) = file_bytes {
        bytes
    } else {
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(input_len).is_err() {
            host.record_resource_limit(Engine::Bash, depth, "gzip input memory limit reached");
            return Err(());
        }
        bytes.extend_from_slice(raw_input.unwrap_or_default());
        bytes
    };
    Ok((compressed, reservation))
}
