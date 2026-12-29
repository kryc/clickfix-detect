use base64::Engine as _;
use emulator_core::{ArtifactKind, Engine, EventKind, Host, HostError, ProcessIntent, TraceEvent};
use powershell_emulator::PowerShellEmulator;

use crate::command_line::find_argument;
use crate::{Runbox, RunboxError};

impl Runbox {
    pub(crate) fn dispatch_powershell_arguments(
        &mut self,
        intent: &ProcessIntent,
    ) -> Result<(), RunboxError> {
        if let Some(frame) = self.process_frames.last_mut() {
            frame.stdin_consumed = Some(0);
        }
        let (arguments, depth) = (&intent.args, intent.depth);
        if let Some(index) = find_argument(
            arguments,
            &["-encodedcommand", "-enc", "-e", "/encodedcommand"],
        ) {
            if let Some(encoded) = arguments.get(index + 1) {
                return self.emulate_powershell_encoded(encoded.trim(), intent);
            }
            self.record_process_error(
                Engine::Runbox,
                depth,
                "PowerShell -EncodedCommand requires an argument",
                1,
            );
            return Ok(());
        }

        if let Some(index) = find_argument(arguments, &["-file", "-f"]) {
            return self
                .dispatch_powershell_file(arguments.get(index + 1).map(String::as_str), intent);
        }

        if let Some(index) = find_argument(arguments, &["-command", "-c"]) {
            if index + 1 == arguments.len() {
                self.record_process_error(
                    Engine::Runbox,
                    depth,
                    "PowerShell -Command requires an argument",
                    1,
                );
                return Ok(());
            }
            if arguments[index + 1..] == ["-"] {
                return self.emulate_powershell_stdin(intent);
            }
            let (script, _reservation) = self.stage_process_command(
                arguments[index + 1..].iter().map(String::as_str),
                Engine::PowerShell,
                depth,
                "PowerShell command memory limit reached",
            )?;
            return self.emulate_powershell_with_stdin(
                &script,
                &intent.current_directory,
                &intent.stdin,
                depth,
            );
        }

        let (script, _reservation) = self.stage_process_command(
            arguments
                .iter()
                .filter(|argument| !is_powershell_flag(argument))
                .map(String::as_str),
            Engine::PowerShell,
            depth,
            "PowerShell command memory limit reached",
        )?;
        if !script.is_empty() {
            self.emulate_powershell_with_stdin(
                &script,
                &intent.current_directory,
                &intent.stdin,
                depth,
            )?;
        }
        Ok(())
    }

    fn emulate_powershell_encoded(
        &mut self,
        encoded: &str,
        intent: &ProcessIntent,
    ) -> Result<(), RunboxError> {
        let depth = intent.depth;
        let message = "PowerShell encoded command memory limit reached";
        let length = base64::decoded_len_estimate(encoded.len());
        let reservation = self
            .host
            .memory_budget()
            .map(|budget| budget.reserve(length))
            .transpose();
        let Ok(reservation) = reservation else {
            self.host
                .record_resource_limit(Engine::PowerShell, depth, message);
            return Err(HostError::MemoryLimit.into());
        };
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(length).is_err() {
            self.host
                .record_resource_limit(Engine::PowerShell, depth, message);
            return Err(HostError::MemoryLimit.into());
        }
        bytes.resize(length, 0);
        let length =
            match base64::engine::general_purpose::STANDARD.decode_slice(encoded, &mut bytes) {
                Ok(length) => length,
                Err(error) => {
                    let detail = match error {
                        base64::DecodeSliceError::DecodeError(error) => error.to_string(),
                        base64::DecodeSliceError::OutputSliceTooSmall => error.to_string(),
                    };
                    let message = format!("invalid PowerShell encoded command: {detail}");
                    self.host.unsupported(Engine::Runbox, depth, &message);
                    self.record_process_error(Engine::Runbox, depth, &message, 1);
                    return Ok(());
                }
            };
        bytes.truncate(length);
        let (script, _script_reservation) =
            self.decode_powershell_encoded_command(&bytes, depth)?;
        drop(bytes);
        drop(reservation);
        self.host.add_artifact(
            ArtifactKind::Script,
            "encoded-command.ps1",
            "text/x-powershell",
            script.as_bytes(),
            depth,
        );
        self.host.check_analysis_limit()?;
        self.host.emit(
            TraceEvent::new(
                depth,
                Engine::Runbox,
                EventKind::Decode,
                "decoded PowerShell -EncodedCommand",
            )
            .with_data("decoded_bytes", script.len().to_string()),
        );
        self.emulate_powershell_with_stdin(&script, &intent.current_directory, &intent.stdin, depth)
    }

    fn decode_powershell_encoded_command(
        &mut self,
        bytes: &[u8],
        depth: usize,
    ) -> Result<(String, Option<emulator_core::memory::MemoryReservation>), RunboxError> {
        let message = "PowerShell decoded command memory limit reached";
        if bytes.len() >= 2 && bytes.len() % 2 == 0 {
            let odd_zeroes = bytes
                .iter()
                .skip(1)
                .step_by(2)
                .filter(|byte| **byte == 0)
                .count();
            if odd_zeroes * 4 >= bytes.len() {
                return self.stage_process_utf16le(bytes, Engine::PowerShell, depth, message);
            }
        }
        self.stage_process_script(bytes, Engine::PowerShell, depth, message)
    }

    fn dispatch_powershell_file(
        &mut self,
        path: Option<&str>,
        intent: &ProcessIntent,
    ) -> Result<(), RunboxError> {
        let depth = intent.depth;
        let Some(path) = path else {
            self.record_process_error(
                Engine::Runbox,
                depth,
                "PowerShell -File requires an argument",
                1,
            );
            return Ok(());
        };
        if path == "-" {
            return self.emulate_powershell_stdin(intent);
        }
        let path = &self.resolve_launch_path(&intent.current_directory, path);
        match self.host.try_read_file(path, Engine::Runbox, depth) {
            Ok(Some(bytes)) => {
                let (script, _reservation) = self.stage_process_script(
                    &bytes,
                    Engine::PowerShell,
                    depth,
                    "PowerShell script memory limit reached",
                )?;
                drop(bytes);
                return self.emulate_powershell_with_stdin(
                    &script,
                    &intent.current_directory,
                    &intent.stdin,
                    depth,
                );
            }
            Err(HostError::AccessDenied | HostError::NotDirectory) => {
                self.record_process_error(
                    Engine::Runbox,
                    depth,
                    &format!("PowerShell cannot read file: {path}"),
                    1,
                );
                return Ok(());
            }
            Err(error) => return Err(error.into()),
            Ok(None) => {}
        }
        let message =
            format!("PowerShell -File target is absent from the virtual filesystem: {path}");
        self.host.unsupported(Engine::Runbox, depth, &message);
        self.record_process_error(Engine::Runbox, depth, &message, 1);
        Ok(())
    }

    fn emulate_powershell_stdin(&mut self, intent: &ProcessIntent) -> Result<(), RunboxError> {
        let (script, _reservation) = self.stage_process_script(
            &intent.stdin,
            Engine::PowerShell,
            intent.depth,
            "PowerShell stdin script memory limit reached",
        )?;
        let result = self.emulate_powershell(&script, &intent.current_directory, intent.depth);
        if let Some(frame) = self.process_frames.last_mut() {
            frame.stdin_consumed = Some(intent.stdin.len());
        }
        result
    }

    pub(crate) fn emulate_powershell(
        &mut self,
        script: &str,
        current_directory: &str,
        depth: usize,
    ) -> Result<(), RunboxError> {
        self.emulate_powershell_with_stdin(script, current_directory, &[], depth)
    }

    pub(crate) fn emulate_powershell_with_stdin(
        &mut self,
        script: &str,
        current_directory: &str,
        stdin: &[u8],
        depth: usize,
    ) -> Result<(), RunboxError> {
        let (staged_stdin, _reservation) = self.stage_process_stdin(
            stdin,
            Engine::PowerShell,
            depth,
            "PowerShell stdin memory limit reached",
        )?;
        let mut emulator = PowerShellEmulator::new();
        emulator.set_stdin(staged_stdin);
        if !current_directory.is_empty() {
            emulator.set_current_directory(current_directory);
        }
        let result = emulator.emulate(script, self, depth);
        if let Some(frame) = self.process_frames.last_mut() {
            frame.stdin_consumed = emulator.stdin_consumed();
        }
        let result = result?;
        let stderr_bytes = emulator.stderr_bytes();
        self.record_process_result_with_stream_bytes(
            &result.stdout,
            Some(&emulator.stdout_bytes()),
            &emulator.drain_stderr(),
            Some(&stderr_bytes),
            result.exit_code,
        );
        Ok(())
    }
}

fn is_powershell_flag(argument: &str) -> bool {
    [
        "-noprofile",
        "-nop",
        "-noninteractive",
        "-noni",
        "-windowstyle",
        "-w",
        "-executionpolicy",
        "-ep",
        "-sta",
        "-mta",
    ]
    .iter()
    .any(|flag| argument.eq_ignore_ascii_case(flag))
}
