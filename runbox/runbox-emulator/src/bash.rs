use bash_emulator::BashEmulator;
use emulator_core::{ArtifactKind, Engine, EventKind, Host, HostError, ProcessIntent, TraceEvent};

use crate::{Runbox, RunboxError};

pub(crate) struct BashLaunch {
    pub script: String,
    pub name: String,
    pub arguments: Vec<String>,
    pub stdin: Vec<u8>,
    pub stdin_consumed: Option<usize>,
    pub stdin_reservation: Option<emulator_core::memory::MemoryReservation>,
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
        let BashLaunch {
            script,
            name,
            arguments,
            stdin,
            stdin_consumed,
            stdin_reservation: _reservation,
        } = launch;
        self.emulate_bash_with_owned_stdin(
            &script,
            &name,
            &arguments,
            &intent.current_directory,
            stdin,
            intent.depth,
        )?;
        if let Some(consumed) = stdin_consumed {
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
            return self
                .bash_launch_with_stdin(
                    intent,
                    script.clone(),
                    shell.into(),
                    arguments[index + 2..].to_vec(),
                )
                .map(Some);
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
            return self
                .bash_launch_with_stdin(
                    intent,
                    script.into_owned(),
                    path.clone(),
                    arguments[index + 1..].to_vec(),
                )
                .map(Some);
        }

        if !intent.stdin.is_empty() {
            return self.bash_launch_from_stdin(shell, intent).map(Some);
        }

        self.host.unsupported(
            Engine::Bash,
            depth,
            "interactive shell launch was not emulated",
        );
        Ok(None)
    }

    fn bash_launch_from_stdin(
        &mut self,
        shell: &str,
        intent: &ProcessIntent,
    ) -> Result<BashLaunch, RunboxError> {
        let message = "Bash stdin script memory limit reached";
        let length = intent.stdin.utf8_chunks().try_fold(0usize, |total, chunk| {
            total
                .checked_add(chunk.valid().len())?
                .checked_add(if chunk.invalid().is_empty() { 0 } else { 3 })
        });
        let Some(length) = length else {
            self.host
                .record_resource_limit(Engine::Bash, intent.depth, message);
            return Err(HostError::MemoryLimit.into());
        };
        let reservation = self
            .host
            .memory_budget()
            .map(|budget| budget.reserve(length))
            .transpose();
        let Ok(reservation) = reservation else {
            self.host
                .record_resource_limit(Engine::Bash, intent.depth, message);
            return Err(HostError::MemoryLimit.into());
        };
        let mut script = String::new();
        if script.try_reserve_exact(length).is_err() {
            self.host
                .record_resource_limit(Engine::Bash, intent.depth, message);
            return Err(HostError::MemoryLimit.into());
        }
        for chunk in intent.stdin.utf8_chunks() {
            script.push_str(chunk.valid());
            if !chunk.invalid().is_empty() {
                script.push('\u{fffd}');
            }
        }
        Ok(BashLaunch {
            script,
            name: shell.into(),
            arguments: Vec::new(),
            stdin: Vec::new(),
            stdin_consumed: Some(intent.stdin.len()),
            stdin_reservation: reservation,
        })
    }

    fn bash_launch_with_stdin(
        &mut self,
        intent: &ProcessIntent,
        script: String,
        name: String,
        arguments: Vec<String>,
    ) -> Result<BashLaunch, RunboxError> {
        let (stdin, stdin_reservation) = self.stage_process_stdin(
            &intent.stdin,
            Engine::Bash,
            intent.depth,
            "Bash stdin memory limit reached",
        )?;
        Ok(BashLaunch {
            script,
            name,
            arguments,
            stdin,
            stdin_consumed: None,
            stdin_reservation,
        })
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
        let (stdin, _reservation) = self.stage_process_stdin(
            stdin,
            Engine::Bash,
            depth,
            "Bash stdin memory limit reached",
        )?;
        self.emulate_bash_with_owned_stdin(
            script,
            script_name,
            arguments,
            current_directory,
            stdin,
            depth,
        )
    }

    fn emulate_bash_with_owned_stdin(
        &mut self,
        script: &str,
        script_name: &str,
        arguments: &[String],
        current_directory: &str,
        stdin: Vec<u8>,
        depth: usize,
    ) -> Result<(), RunboxError> {
        let mut emulator = BashEmulator::new();
        if !current_directory.is_empty() {
            emulator.set_current_directory(current_directory);
        }
        emulator.set_stdin(stdin);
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
