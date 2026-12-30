use crate::archives::{archive_output_path, create_zip, extract_zip, read_archive_file};
use crate::parser::ParsedSource;
use crate::syntax::{find_switch, named_or_positional};
use crate::{PowerShellEmulator, PowerShellError, Value};
use emulator_core::{Engine, Host};

use super::BuiltinDispatch;

impl PowerShellEmulator {
    pub(super) fn execute_archive_builtins(
        &mut self,
        parser: &ParsedSource,
        command: &str,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<BuiltinDispatch, PowerShellError> {
        let value = match command {
            "expand-archive" => {
                let archive = named_or_positional(arguments, &["-path", "-literalpath"], 0)
                    .unwrap_or_default();
                let destination =
                    named_or_positional(arguments, &["-destinationpath"], 1).unwrap_or_default();
                let archive = self
                    .eval_expression(parser, archive, host, depth)?
                    .as_string();
                let destination = self
                    .eval_expression(parser, destination, host, depth)?
                    .as_string();
                let Some(bytes) = read_archive_file(host, &archive, depth)? else {
                    return Ok(BuiltinDispatch::Handled(Some(Value::Null)));
                };
                let files = match extract_zip(&bytes, host, depth) {
                    Ok(files) => files,
                    Err(
                        crate::archives::ArchiveError::Limit
                        | crate::archives::ArchiveError::Allocation,
                    ) => {
                        return Ok(BuiltinDispatch::Handled(Some(Value::Null)));
                    }
                    Err(error) => {
                        host.unsupported(
                            Engine::PowerShell,
                            depth,
                            &format!("Expand-Archive could not parse {archive}: {error}"),
                        );
                        return Ok(BuiltinDispatch::Handled(Some(Value::Null)));
                    }
                };
                let mut paths = Vec::new();
                for (entry, bytes) in files {
                    let path = archive_output_path(&destination, &entry, host.platform());
                    host.write_file(&path, &bytes, false, Engine::PowerShell, depth)?;
                    paths.push(Value::String(path));
                }
                if find_switch(arguments, "-passthru").is_some() {
                    Some(Value::Array(paths))
                } else {
                    Some(Value::Null)
                }
            }
            "compress-archive" => {
                let source = named_or_positional(arguments, &["-path", "-literalpath"], 0)
                    .unwrap_or_default();
                let destination =
                    named_or_positional(arguments, &["-destinationpath"], 1).unwrap_or_default();
                let source = self
                    .eval_expression(parser, source, host, depth)?
                    .as_string();
                let destination = self
                    .eval_expression(parser, destination, host, depth)?
                    .as_string();
                let Some(bytes) = read_archive_file(host, &source, depth)? else {
                    return Ok(BuiltinDispatch::Handled(Some(Value::Null)));
                };
                let name = if host.platform() == emulator_core::HostPlatform::Windows {
                    source.rsplit(['\\', '/']).next()
                } else {
                    source.rsplit('/').next()
                }
                .unwrap_or("artifact.bin");
                let result = create_zip(name, &bytes, host.memory_budget());
                if matches!(
                    result,
                    Err(crate::archives::ArchiveError::Limit
                        | crate::archives::ArchiveError::Allocation)
                ) {
                    host.record_resource_limit(
                        Engine::PowerShell,
                        depth,
                        "ZIP creation memory limit reached",
                    );
                }
                let (archive, _reservation) =
                    result.map_err(|error| PowerShellError::Evaluation(error.to_string()))?;
                host.write_file(&destination, &archive, false, Engine::PowerShell, depth)?;
                Some(Value::Null)
            }
            _ => return Ok(BuiltinDispatch::NotHandled),
        };
        Ok(BuiltinDispatch::Handled(value))
    }
}
