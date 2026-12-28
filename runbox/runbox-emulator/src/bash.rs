use bash_emulator::BashEmulator;
use emulator_core::{ArtifactKind, Engine, EventKind, Host, HostError, ProcessIntent, TraceEvent};

use crate::{Runbox, RunboxError};

pub(crate) struct BashLaunch {
    pub script: String,
    pub name: String,
    pub arguments: Vec<String>,
    pub stdin: Vec<u8>,
    pub stdin_consumed: Option<usize>,
}

impl Runbox {
    pub(crate) fn dispatch_bash_arguments(
        &mut self,
        shell: &str,
        intent: &ProcessIntent,
    ) -> Result<(), RunboxError> {
        let Some(launch) = self.prepare_bash_launch(shell, intent)? else {
            return Ok(());
        };
        self.emulate_bash_with_args_and_stdin(
            &launch.script,
            &launch.name,
            &launch.arguments,
            &intent.current_directory,
            &launch.stdin,
            intent.depth,
        )?;
        if let Some(consumed) = launch.stdin_consumed {
            if let Some(frame) = self.process_frames.last_mut() {
                frame.stdin_consumed = Some(consumed);
            }
        }
        Ok(())
    }

    pub(crate) fn prepare_bash_launch(
        &mut self,
        shell: &str,
        intent: &ProcessIntent,
    ) -> Result<Option<BashLaunch>, RunboxError> {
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
                self.record_process_error(
                    Engine::Bash,
                    depth,
                    &format!("{shell}: -c: option requires an argument"),
                    2,
                );
                return Ok(None);
            };
            return Ok(Some(BashLaunch {
                script: script.clone(),
                name: shell.into(),
                arguments: arguments[index + 2..].to_vec(),
                stdin: intent.stdin.clone(),
                stdin_consumed: None,
            }));
        }

        let script_index = arguments
            .iter()
            .position(|argument| !argument.starts_with('-'));
        if let Some(index) = script_index {
            let path = &self.resolve_launch_path(&intent.current_directory, &arguments[index]);
            let access_path =
                self.resolve_launch_access_path(&intent.current_directory, &arguments[index]);
            let bytes = match self.host.try_read_file(&access_path, Engine::Bash, depth) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => {
                    self.host.unsupported(
                        Engine::Bash,
                        depth,
                        &format!("shell script is absent from the virtual filesystem: {path}"),
                    );
                    self.record_process_error(
                        Engine::Bash,
                        depth,
                        &format!("{shell}: {path}: No such file or directory"),
                        127,
                    );
                    return Ok(None);
                }
                Err(HostError::AccessDenied) => {
                    self.record_process_error(
                        Engine::Bash,
                        depth,
                        &format!("{shell}: {path}: Permission denied"),
                        126,
                    );
                    return Ok(None);
                }
                Err(error) => return Err(error.into()),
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
            return Ok(Some(BashLaunch {
                script: script.into_owned(),
                name: path.clone(),
                arguments: arguments[index + 1..].to_vec(),
                stdin: intent.stdin.clone(),
                stdin_consumed: None,
            }));
        }

        if !intent.stdin.is_empty() {
            return Ok(Some(BashLaunch {
                script: String::from_utf8_lossy(&intent.stdin).into_owned(),
                name: shell.into(),
                arguments: Vec::new(),
                stdin: Vec::new(),
                stdin_consumed: Some(intent.stdin.len()),
            }));
        }

        self.host.unsupported(
            Engine::Bash,
            depth,
            "interactive shell launch was not emulated",
        );
        Ok(None)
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
