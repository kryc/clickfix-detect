use bash_emulator::BashEmulator;
use emulator_core::{ArtifactKind, Engine, EventKind, Host, ProcessIntent, TraceEvent};

use crate::{Runbox, RunboxError};

impl Runbox {
    pub(crate) fn dispatch_bash_arguments(
        &mut self,
        shell: &str,
        intent: &ProcessIntent,
    ) -> Result<(), RunboxError> {
        let (arguments, depth) = (&intent.args, intent.depth);
        if let Some(index) = arguments.iter().position(|argument| {
            argument == "-c"
                || argument.starts_with('-')
                    && !argument.starts_with("--")
                    && argument.chars().skip(1).any(|flag| flag == 'c')
        }) {
            let Some(script) = arguments.get(index + 1) else {
                self.host
                    .unsupported(Engine::Bash, depth, "shell -c command was empty");
                return Ok(());
            };
            let positional = arguments.get(index + 2..).unwrap_or_default();
            return self.emulate_bash_with_args_and_stdin(
                script,
                shell,
                positional,
                &intent.current_directory,
                &intent.stdin,
                depth,
            );
        }

        let script_index = arguments
            .iter()
            .position(|argument| !argument.starts_with('-'));
        if let Some(index) = script_index {
            let path = &self.resolve_launch_path(&intent.current_directory, &arguments[index]);
            let Some(bytes) = self.host.read_file(path, Engine::Bash, depth) else {
                self.host.unsupported(
                    Engine::Bash,
                    depth,
                    &format!("shell script is absent from the virtual filesystem: {path}"),
                );
                return Ok(());
            };
            let script = String::from_utf8_lossy(&bytes);
            self.host.add_artifact(
                ArtifactKind::Script,
                "shell-script.sh",
                "text/x-shellscript",
                script.as_bytes(),
                depth,
            );
            self.host.check_analysis_limit()?;
            return self.emulate_bash_with_args_and_stdin(
                &script,
                path,
                &arguments[index + 1..],
                &intent.current_directory,
                &intent.stdin,
                depth,
            );
        }

        if !intent.stdin.is_empty() {
            let result = self.emulate_bash_with_args(
                &String::from_utf8_lossy(&intent.stdin),
                shell,
                &[] as &[String],
                &intent.current_directory,
                depth,
            );
            if result.is_ok() {
                if let Some(frame) = self.process_frames.last_mut() {
                    frame.stdin_consumed = Some(intent.stdin.len());
                }
            }
            return result;
        }

        self.host.unsupported(
            Engine::Bash,
            depth,
            "interactive shell launch was not emulated",
        );
        Ok(())
    }

    pub(crate) fn emulate_bash(&mut self, script: &str, depth: usize) -> Result<(), RunboxError> {
        self.emulate_bash_with_args(script, "bash", &[], "", depth)
    }

    pub(crate) fn emulate_bash_with_args(
        &mut self,
        script: &str,
        script_name: &str,
        arguments: &[String],
        current_directory: &str,
        depth: usize,
    ) -> Result<(), RunboxError> {
        self.emulate_bash_with_args_and_stdin(
            script,
            script_name,
            arguments,
            current_directory,
            &[],
            depth,
        )
    }

    pub(crate) fn emulate_bash_with_args_and_stdin(
        &mut self,
        script: &str,
        script_name: &str,
        arguments: &[String],
        current_directory: &str,
        stdin: &[u8],
        depth: usize,
    ) -> Result<(), RunboxError> {
        let mut emulator = BashEmulator::new();
        if !current_directory.is_empty() {
            emulator.set_current_directory(current_directory);
        }
        emulator.set_stdin(stdin.to_vec());
        let result = emulator.emulate_with_args(script, script_name, arguments, self, depth)?;
        self.record_process_result_with_stream_bytes(
            &result.stdout,
            result.stdout_bytes.as_deref(),
            &result.stderr,
            result.stderr_bytes.as_deref(),
            result.exit_code,
        );
        if let Some(frame) = self.process_frames.last_mut() {
            frame.stdin_consumed = Some(result.stdin_consumed);
        }
        self.host.emit(
            TraceEvent::new(depth, Engine::Bash, EventKind::Command, "Bash completed")
                .with_data("exit_code", result.exit_code.to_string()),
        );
        Ok(())
    }
}
