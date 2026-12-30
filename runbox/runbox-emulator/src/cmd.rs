use cmd_emulator::CmdEmulator;
use emulator_core::{Engine, EventKind, Host, ProcessIntent, TraceEvent};

use crate::{Runbox, RunboxError};

impl Runbox {
    pub(crate) fn emulate_cmd(&mut self, intent: &ProcessIntent) -> Result<(), RunboxError> {
        if let Some(frame) = self.process_frames.last_mut() {
            frame.stdin_consumed = Some(0);
        }
        let (arguments, depth) = (&intent.args, intent.depth);
        let delayed_expansion = arguments
            .iter()
            .any(|argument| argument.eq_ignore_ascii_case("/v:on"));
        let command_start = arguments
            .iter()
            .position(|argument| {
                argument.eq_ignore_ascii_case("/c") || argument.eq_ignore_ascii_case("/k")
            })
            .map_or(0, |index| index + 1);
        let (command, _command_reservation) = self.stage_process_command(
            arguments[command_start..].iter().map(String::as_str),
            Engine::Cmd,
            depth,
            "cmd command memory limit reached",
        )?;
        if command.trim().is_empty() {
            self.host
                .unsupported(Engine::Cmd, depth, "cmd.exe command was empty");
            return Ok(());
        }
        let (stdin, _reservation) = self.stage_process_stdin(
            &intent.stdin,
            Engine::Cmd,
            depth,
            "cmd stdin memory limit reached",
        )?;
        let mut emulator = CmdEmulator::new().with_delayed_expansion(delayed_expansion);
        emulator.set_stdin(stdin);
        if !intent.current_directory.is_empty() {
            emulator.set_current_directory(&intent.current_directory);
        }
        let result = emulator.emulate(&command, self, depth)?;
        if let Some(frame) = self.process_frames.last_mut() {
            frame.stdin_consumed = emulator.stdin_consumed();
        }
        self.record_process_result_with_stream_bytes(
            &result.stdout,
            Some(&result.stdout_bytes),
            &result.stderr,
            Some(&result.stderr_bytes),
            result.exit_code,
        );
        self.host.emit(
            TraceEvent::new(depth, Engine::Cmd, EventKind::Command, "cmd.exe completed")
                .with_data("exit_code", result.exit_code.to_string()),
        );
        Ok(())
    }
}
