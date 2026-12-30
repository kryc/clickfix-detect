use emulator_core::{ArtifactKind, Engine, EventKind, Host, ProcessIntent, TraceEvent};
use regex::Regex;
use std::sync::LazyLock;

use crate::{Runbox, RunboxError};

static DO_SHELL_SCRIPT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)do\s+shell\s+script\s+["']([^"']+)["']"#)
        .expect("valid AppleScript shell regex")
});

impl Runbox {
    pub(crate) fn dispatch_macos_utility(
        &mut self,
        program: &str,
        intent: &ProcessIntent,
    ) -> Result<bool, RunboxError> {
        match program {
            "osascript" => self.emulate_osascript(intent)?,
            "launchctl" => self.emulate_launchctl(intent),
            "open" => self.emulate_open(intent),
            "chmod" => self.emulate_posix_chmod(intent)?,
            "base64" => self.emulate_posix_base64(intent)?,
            "sudo" | "nohup" | "setsid" | "timeout" => {
                self.emulate_posix_wrapper(program, intent)?;
            }
            "dscl" | "security" => self.emulate_macos_credential_utility(program, intent),
            "xattr" => self.emulate_xattr(intent)?,
            "spctl" | "defaults" | "scutil" => {
                self.host.emit(
                    TraceEvent::new(
                        intent.depth,
                        Engine::Runbox,
                        EventKind::Command,
                        format!("modeled macOS utility {program}"),
                    )
                    .with_data("arguments", intent.args.join(" ")),
                );
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn emulate_xattr(&mut self, intent: &ProcessIntent) -> Result<(), RunboxError> {
        if let Some(frame) = self.process_frames.last_mut() {
            frame.stdin_consumed = Some(0);
        }
        let args = &intent.args;
        let (operation, name, value, path) = match args.as_slice() {
            [path] if !path.starts_with('-') => ("list", "", "", path),
            [option, name, path] if option == "-p" => ("print", name.as_str(), "", path),
            [option, name, value, path] if option == "-w" => {
                ("write", name.as_str(), value.as_str(), path)
            }
            [option, name, path] if option == "-d" => ("delete", name.as_str(), "", path),
            [option, path] if option == "-c" => ("clear", "", "", path),
            _ => {
                self.unsupported_executable(intent.depth, "xattr: options are not modeled");
                return Ok(());
            }
        };
        let resolved = self.resolve_launch_access_path(&intent.current_directory, path);
        let mut stdout = Vec::new();
        let result = match operation {
            "list" => self.host.list_extended_attributes(&resolved).map(|names| {
                if let Some(names) = names {
                    for name in names {
                        stdout.extend_from_slice(name.as_bytes());
                        stdout.push(b'\n');
                    }
                    true
                } else {
                    false
                }
            }),
            "print" => self
                .host
                .read_extended_attribute(&resolved, name)
                .map(|value| {
                    if let Some(value) = value {
                        stdout.extend_from_slice(&value);
                        stdout.push(b'\n');
                        true
                    } else {
                        false
                    }
                }),
            "write" => self.host.set_extended_attribute(
                &resolved,
                name,
                value.as_bytes(),
                Engine::Runbox,
                intent.depth,
            ),
            "delete" => {
                self.host
                    .remove_extended_attribute(&resolved, name, Engine::Runbox, intent.depth)
            }
            "clear" => match self.host.list_extended_attributes(&resolved)? {
                Some(names) => {
                    for name in names {
                        self.host.remove_extended_attribute(
                            &resolved,
                            &name,
                            Engine::Runbox,
                            intent.depth,
                        )?;
                    }
                    Ok(true)
                }
                None => Ok(false),
            },
            _ => unreachable!("xattr operation was parsed"),
        };
        let errors = match result {
            Ok(true) => Vec::new(),
            Ok(false) => vec![format!("xattr: {path}: file or attribute not found")],
            Err(error) => vec![format!("xattr: {path}: {error}")],
        };
        let code = i32::from(!errors.is_empty());
        self.record_process_result_with_stdout_bytes(&[], Some(&stdout), &errors, code);
        for line in String::from_utf8_lossy(&stdout).lines() {
            self.host.emit(
                TraceEvent::new(intent.depth, Engine::Runbox, EventKind::Output, line)
                    .with_data("stream", "stdout")
                    .with_data("exit_code", code.to_string()),
            );
        }
        for line in errors {
            self.host.emit(
                TraceEvent::new(intent.depth, Engine::Runbox, EventKind::Output, line)
                    .with_data("stream", "stderr")
                    .with_data("exit_code", code.to_string()),
            );
        }
        self.host.check_analysis_limit()?;
        Ok(())
    }

    fn emulate_osascript(&mut self, intent: &ProcessIntent) -> Result<(), RunboxError> {
        let script = intent
            .args
            .windows(2)
            .filter(|pair| pair[0] == "-e")
            .map(|pair| pair[1].as_str())
            .collect::<Vec<_>>()
            .join("\n");
        if !script.is_empty() {
            self.host.add_artifact(
                ArtifactKind::Script,
                "osascript.applescript",
                "text/x-applescript",
                script.as_bytes(),
                intent.depth,
            );
            self.host.check_analysis_limit()?;
            self.record_urls(&script, "osascript", intent.depth);
            for captures in DO_SHELL_SCRIPT_RE.captures_iter(&script) {
                let command = captures.get(1).map_or("", |capture| capture.as_str());
                self.host.process_intent(ProcessIntent {
                    program: "bash".into(),
                    args: vec!["-c".into(), command.into()],
                    command_line: format!("bash -c {command:?}"),
                    origin: "AppleScript do shell script".into(),
                    depth: intent.depth + 1,
                    stdin: Vec::new(),
                    current_directory: intent.current_directory.clone(),
                    causes: intent.causes.clone(),
                })?;
            }
        }
        self.host.emit(
            TraceEvent::new(
                intent.depth,
                Engine::Runbox,
                EventKind::Command,
                "modeled osascript execution",
            )
            .with_data("script_bytes", script.len().to_string()),
        );
        Ok(())
    }

    fn emulate_launchctl(&mut self, intent: &ProcessIntent) {
        let action = intent.args.first().map_or("", String::as_str);
        self.host.emit(
            TraceEvent::new(
                intent.depth,
                Engine::Runbox,
                EventKind::Persistence,
                format!("modeled launchctl {action}"),
            )
            .with_data("arguments", intent.args.join(" "))
            .with_data("persistence_kind", "macos_launchd"),
        );
        self.record_urls(&intent.command_line, "launchctl arguments", intent.depth);
    }

    fn emulate_open(&mut self, intent: &ProcessIntent) {
        self.record_urls(&intent.command_line, "macOS open", intent.depth);
        self.host.emit(
            TraceEvent::new(
                intent.depth,
                Engine::Runbox,
                EventKind::Command,
                "modeled macOS open request",
            )
            .with_data("arguments", intent.args.join(" ")),
        );
    }

    fn emulate_macos_credential_utility(&mut self, program: &str, intent: &ProcessIntent) {
        self.host.emit(
            TraceEvent::new(
                intent.depth,
                Engine::Runbox,
                EventKind::Command,
                format!("modeled macOS credential utility {program}"),
            )
            .with_data(
                "operation",
                intent.args.first().cloned().unwrap_or_default(),
            )
            .with_data("credential_access", "true")
            .with_data("exit_code", "0"),
        );
    }
}
