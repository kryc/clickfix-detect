use crate::archives::{archive_output_path, extract_zip, ArchiveError};
use crate::transforms::{gzip_compress, gzip_decompress, zlib_compress, zlib_decompress};
use crate::{PowerShellEmulator, PowerShellError, Value};
use emulator_core::{Engine, Host};

impl PowerShellEmulator {
    pub(super) fn eval_static_compression_call(
        type_name: &str,
        method: &str,
        args: &[Value],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        let value = match (type_name, method) {
            ("io.compression.zipfile", "extracttodirectory") => {
                let archive = args.first().map_or_else(String::new, Value::as_string);
                let destination = args.get(1).map_or_else(String::new, Value::as_string);
                let bytes = host
                    .read_file(&archive, Engine::PowerShell, depth)
                    .unwrap_or_default();
                let files = match extract_zip(&bytes, host, depth) {
                    Ok(files) => files,
                    Err(ArchiveError::Limit | ArchiveError::Allocation) => {
                        return Ok(Some(Value::Null));
                    }
                    Err(error) => {
                        host.unsupported(
                            Engine::PowerShell,
                            depth,
                            &format!(
                                "[IO.Compression.ZipFile]::ExtractToDirectory could not parse {archive}: {error}"
                            ),
                        );
                        return Ok(Some(Value::Null));
                    }
                };
                for (entry, bytes) in files {
                    let path = archive_output_path(&destination, &entry, host.platform());
                    host.write_file(&path, &bytes, false, Engine::PowerShell, depth)?;
                }
                Value::Null
            }
            ("io.compression.gzipstream", "compress") => Value::Bytes(
                gzip_compress(&args.first().map_or_else(Vec::new, Value::as_bytes))
                    .map_err(|error| PowerShellError::Evaluation(error.to_string()))?,
            ),
            ("io.compression.gzipstream", "decompress") => Value::Bytes(
                gzip_decompress(
                    &args.first().map_or_else(Vec::new, Value::as_bytes),
                    host.limits().max_artifact_bytes,
                    host.memory_budget(),
                )
                .map_err(|error| Self::decompression_error(&error, host, depth))?,
            ),
            ("io.compression.deflatestream" | "io.compression.zlibstream", "compress") => {
                Value::Bytes(
                    zlib_compress(&args.first().map_or_else(Vec::new, Value::as_bytes))
                        .map_err(|error| PowerShellError::Evaluation(error.to_string()))?,
                )
            }
            ("io.compression.deflatestream" | "io.compression.zlibstream", "decompress") => {
                Value::Bytes(
                    zlib_decompress(
                        &args.first().map_or_else(Vec::new, Value::as_bytes),
                        host.limits().max_artifact_bytes,
                        host.memory_budget(),
                    )
                    .map_err(|error| Self::decompression_error(&error, host, depth))?,
                )
            }
            _ => return Ok(None),
        };
        Ok(Some(value))
    }
}
