use base64::Engine as _;
use emulator_core::{
    ArtifactKind, Engine, EventKind, Host, HostError, NetworkIntent, ProcessIntent, TraceEvent,
};
use regex::Regex;
use std::sync::LazyLock;

use crate::command_line::basename;
use crate::{Runbox, RunboxError};

static SCRIPT_SHELL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)(?:system|popen|run)\s*\(\s*["']([^"']+)["']"#)
        .expect("valid interpreter shell execution regex")
});

impl Runbox {
    pub(crate) fn dispatch_linux_utility(
        &mut self,
        program: &str,
        intent: &ProcessIntent,
    ) -> Result<bool, RunboxError> {
        match program {
            "sudo" | "nohup" | "setsid" | "timeout" | "chroot" => {
                self.emulate_posix_wrapper(program, intent)?;
            }
            "systemctl" => self.emulate_systemctl(intent)?,
            "service" | "update-rc.d" | "chkconfig" => self.emulate_linux_service(program, intent),
            "crontab" | "at" => self.emulate_linux_scheduler(program, intent)?,
            "apt" | "apt-get" | "dpkg" | "yum" | "dnf" | "rpm" | "snap" => {
                self.emulate_linux_package_manager(program, intent);
            }
            "python" | "python3" | "perl" | "ruby" => {
                self.emulate_linux_interpreter(program, intent)?;
            }
            "base64" => self.emulate_posix_base64(intent)?,
            "uname" | "whoami" | "id" | "hostname" | "hostnamectl" => {
                self.emulate_linux_identity(program, intent);
            }
            "ls" => self.emulate_linux_ls(intent)?,
            "find" => self.emulate_linux_find(intent)?,
            "ssh" | "scp" | "nc" | "netcat" => self.emulate_linux_network_tool(program, intent),
            "chmod" => self.emulate_posix_chmod(intent)?,
            "chown" | "chgrp" | "chattr" | "mount" | "umount" | "iptables" | "nft" | "ufw"
            | "setenforce" => self.emulate_linux_system_utility(program, intent),
            "date" => self.emit_linux_output(
                &["Tue Sep 29 00:00:00 UTC 2026".into()],
                &[],
                0,
                intent.depth,
            ),
            "sleep" | "kill" | "killall" | "pkill" => {
                self.host.emit(
                    TraceEvent::new(
                        intent.depth,
                        Engine::Runbox,
                        EventKind::Command,
                        format!("modeled Linux utility {program}"),
                    )
                    .with_data("arguments", intent.args.join(" ")),
                );
                self.emit_linux_output(&[], &[], 0, intent.depth);
            }
            _ => return Ok(false),
        }
        if matches!(
            program,
            "uname"
                | "whoami"
                | "id"
                | "hostname"
                | "hostnamectl"
                | "date"
                | "sleep"
                | "kill"
                | "killall"
                | "pkill"
                | "ls"
                | "find"
                | "chmod"
                | "chown"
                | "chgrp"
                | "chattr"
        ) {
            if let Some(frame) = self.process_frames.last_mut() {
                frame.stdin_consumed = Some(0);
            }
        }
        Ok(true)
    }

    pub(crate) fn emulate_posix_wrapper(
        &mut self,
        program: &str,
        intent: &ProcessIntent,
    ) -> Result<(), RunboxError> {
        let mut index = 0;
        match program {
            "sudo" => {
                while let Some(argument) = intent.args.get(index) {
                    if matches!(argument.as_str(), "-u" | "-g" | "-h" | "-p") {
                        index += 2;
                    } else if argument.starts_with('-') {
                        index += 1;
                    } else {
                        break;
                    }
                }
            }
            "timeout" => {
                while intent
                    .args
                    .get(index)
                    .is_some_and(|argument| argument.starts_with('-'))
                {
                    index += 1;
                }
                index = index.saturating_add(1);
            }
            "chroot" => index = 1,
            "nohup" | "setsid" => {
                while intent
                    .args
                    .get(index)
                    .is_some_and(|argument| argument.starts_with('-'))
                {
                    index += 1;
                }
            }
            _ => {}
        }
        let Some(command) = intent.args.get(index) else {
            self.host.unsupported(
                Engine::Runbox,
                intent.depth,
                &format!("{program} did not include a nested command"),
            );
            return Ok(());
        };
        let nested = ProcessIntent {
            program: command.clone(),
            args: intent.args[index + 1..].to_vec(),
            command_line: intent.args[index..].join(" "),
            origin: format!("POSIX {program} wrapper"),
            depth: intent.depth + 1,
            stdin: intent.stdin.clone(),
            current_directory: intent.current_directory.clone(),
            causes: intent.causes.clone(),
        };
        let consumed = self.dispatch_child_process(&nested)?;
        if let Some(frame) = self.process_frames.last_mut() {
            frame.stdin_consumed = consumed;
        }
        Ok(())
    }

    fn emulate_systemctl(&mut self, intent: &ProcessIntent) -> Result<(), RunboxError> {
        let action = intent
            .args
            .iter()
            .find(|argument| !argument.starts_with('-'))
            .map_or("", String::as_str);
        let persistence = matches!(
            action,
            "enable" | "reenable" | "link" | "preset" | "start" | "restart"
        );
        let mut event = TraceEvent::new(
            intent.depth,
            Engine::Runbox,
            if persistence {
                EventKind::Persistence
            } else {
                EventKind::Command
            },
            format!("modeled systemctl {action}"),
        )
        .with_data("arguments", intent.args.join(" "));
        if persistence {
            event = event.with_data("persistence_kind", "linux_systemd");
        }
        self.host.emit(event);
        for argument in &intent.args {
            if std::path::Path::new(argument)
                .extension()
                .is_some_and(|extension| extension == "service" || extension == "timer")
            {
                let path = resolve_linux_access_path(&intent.current_directory, argument);
                if let Some(bytes) = self
                    .host
                    .try_read_file(&path, Engine::Runbox, intent.depth)?
                {
                    self.host.add_artifact(
                        ArtifactKind::Script,
                        "systemd-unit",
                        "text/plain",
                        &bytes,
                        intent.depth,
                    );
                    self.host.check_analysis_limit()?;
                }
            }
        }
        self.emit_linux_output(&[], &[], 0, intent.depth);
        Ok(())
    }

    fn emulate_linux_service(&mut self, program: &str, intent: &ProcessIntent) {
        self.host.emit(
            TraceEvent::new(
                intent.depth,
                Engine::Runbox,
                EventKind::Persistence,
                format!("modeled Linux service utility {program}"),
            )
            .with_data("arguments", intent.args.join(" "))
            .with_data("persistence_kind", "linux_service"),
        );
        self.emit_linux_output(&[], &[], 0, intent.depth);
    }

    fn emulate_linux_scheduler(
        &mut self,
        program: &str,
        intent: &ProcessIntent,
    ) -> Result<(), RunboxError> {
        let content = if program == "crontab" {
            let file = intent
                .args
                .iter()
                .find(|argument| !argument.starts_with('-') && argument.as_str() != "-");
            if let Some(path) = file {
                let Some(content) = self.read_posix_file_operand(program, path, intent)? else {
                    return Ok(());
                };
                content
            } else {
                intent.stdin.clone()
            }
        } else {
            intent.stdin.clone()
        };
        if !content.is_empty() {
            self.host.add_artifact(
                ArtifactKind::Script,
                if program == "crontab" {
                    "crontab"
                } else {
                    "at-job"
                },
                "text/plain",
                &content,
                intent.depth,
            );
            self.host.check_analysis_limit()?;
            self.record_urls(&String::from_utf8_lossy(&content), program, intent.depth);
        }
        self.host.emit(
            TraceEvent::new(
                intent.depth,
                Engine::Runbox,
                EventKind::Persistence,
                format!("modeled Linux scheduler {program}"),
            )
            .with_data("arguments", intent.args.join(" "))
            .with_data("persistence_kind", "linux_cron"),
        );
        self.emit_linux_output(&[], &[], 0, intent.depth);
        Ok(())
    }

    fn emulate_linux_package_manager(&mut self, program: &str, intent: &ProcessIntent) {
        self.record_urls(
            &intent.command_line,
            &format!("Linux package manager {program}"),
            intent.depth,
        );
        self.host.emit(
            TraceEvent::new(
                intent.depth,
                Engine::Runbox,
                EventKind::Command,
                format!("modeled Linux package manager {program}"),
            )
            .with_data("arguments", intent.args.join(" "))
            .with_data("package_operation", "true"),
        );
        self.emit_linux_output(&[], &[], 0, intent.depth);
    }

    fn emulate_linux_interpreter(
        &mut self,
        program: &str,
        intent: &ProcessIntent,
    ) -> Result<(), RunboxError> {
        let switch = if program == "perl" || program == "ruby" {
            "-e"
        } else {
            "-c"
        };
        let script = intent
            .args
            .iter()
            .position(|argument| argument == switch)
            .and_then(|index| intent.args.get(index + 1))
            .cloned();
        if let Some(script) = script {
            self.host.add_artifact(
                ArtifactKind::Script,
                &format!("{program}-inline-script"),
                "text/plain",
                script.as_bytes(),
                intent.depth,
            );
            self.host.check_analysis_limit()?;
            self.record_urls(&script, &format!("{program} inline script"), intent.depth);
            for captures in SCRIPT_SHELL_RE.captures_iter(&script) {
                let command = captures.get(1).map_or("", |capture| capture.as_str());
                self.process_intent(ProcessIntent {
                    program: "bash".into(),
                    args: vec!["-c".into(), command.into()],
                    command_line: format!("bash -c {command:?}"),
                    origin: format!("{program} shell execution"),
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
                format!("inspected {program} invocation"),
            )
            .with_data("arguments", intent.args.join(" ")),
        );
        self.emit_linux_output(&[], &[], 0, intent.depth);
        Ok(())
    }

    fn read_posix_file_operand(
        &mut self,
        program: &str,
        path: &str,
        intent: &ProcessIntent,
    ) -> Result<Option<Vec<u8>>, RunboxError> {
        if let Some(frame) = self.process_frames.last_mut() {
            frame.stdin_consumed = Some(0);
        }
        let error = match self.host.try_read_file(
            &resolve_linux_access_path(&intent.current_directory, path),
            Engine::Runbox,
            intent.depth,
        ) {
            Ok(Some(bytes)) => return Ok(Some(bytes)),
            Ok(None) => "No such file or directory",
            Err(HostError::AccessDenied) => "Permission denied",
            Err(error) => return Err(error.into()),
        };
        self.emit_linux_output(
            &[],
            &[format!("{program}: {path}: {error}")],
            1,
            intent.depth,
        );
        Ok(None)
    }

    pub(crate) fn emulate_posix_base64(
        &mut self,
        intent: &ProcessIntent,
    ) -> Result<(), RunboxError> {
        let decode = intent
            .args
            .iter()
            .any(|argument| matches!(argument.as_str(), "-d" | "-D" | "--decode"));
        let file = intent
            .args
            .iter()
            .find(|argument| !argument.starts_with('-'));
        let file_bytes = if let Some(path) = file {
            let Some(bytes) = self.read_posix_file_operand("base64", path, intent)? else {
                return Ok(());
            };
            Some(bytes)
        } else {
            None
        };
        if let Some(frame) = self.process_frames.last_mut() {
            frame.stdin_consumed = Some(if file_bytes.is_some() {
                0
            } else {
                intent.stdin.len()
            });
        }
        let bytes = file_bytes.unwrap_or_else(|| intent.stdin.clone());
        if decode {
            match base64::engine::general_purpose::STANDARD.decode(
                String::from_utf8_lossy(&bytes)
                    .chars()
                    .filter(|ch| !ch.is_whitespace())
                    .collect::<String>(),
            ) {
                Ok(decoded) => {
                    self.host.add_artifact(
                        if std::str::from_utf8(&decoded).is_ok() {
                            ArtifactKind::DecodedText
                        } else {
                            ArtifactKind::Binary
                        },
                        "base64-decoded",
                        "application/octet-stream",
                        &decoded,
                        intent.depth,
                    );
                    self.host.check_analysis_limit()?;
                    self.host.emit(
                        TraceEvent::new(
                            intent.depth,
                            Engine::Runbox,
                            EventKind::Decode,
                            "decoded Base64 with POSIX base64 utility",
                        )
                        .with_data("decoded_bytes", decoded.len().to_string()),
                    );
                    let output = String::from_utf8_lossy(&decoded)
                        .lines()
                        .map(str::to_owned)
                        .collect::<Vec<_>>();
                    self.emit_linux_output_with_bytes(
                        &output,
                        Some(&decoded),
                        &[],
                        0,
                        intent.depth,
                    );
                }
                Err(error) => self.emit_linux_output(
                    &[],
                    &[format!("base64: invalid input: {error}")],
                    1,
                    intent.depth,
                ),
            }
        } else {
            let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
            let output = if encoded.is_empty() {
                Vec::new()
            } else {
                vec![encoded]
            };
            let bytes = if output.is_empty() {
                Vec::new()
            } else {
                format!("{}\n", output[0]).into_bytes()
            };
            self.emit_linux_output_with_bytes(&output, Some(&bytes), &[], 0, intent.depth);
        }
        Ok(())
    }

    fn emulate_linux_identity(&mut self, program: &str, intent: &ProcessIntent) {
        let line = match program {
            "uname" if intent.args.iter().any(|argument| argument == "-a") => {
                "Linux analysis-linux 6.8.0-analysis #1 SMP x86_64 GNU/Linux"
            }
            "uname" => "Linux",
            "whoami" => "analysis",
            "id" => "uid=1000(analysis) gid=1000(analysis) groups=1000(analysis)",
            "hostname" => "analysis-linux",
            "hostnamectl" => "Static hostname: analysis-linux",
            _ => "",
        };
        self.emit_linux_output(&[line.into()], &[], 0, intent.depth);
    }

    fn emulate_linux_ls(&mut self, intent: &ProcessIntent) -> Result<(), RunboxError> {
        let requested = intent
            .args
            .iter()
            .find(|argument| !argument.starts_with('-'))
            .map_or(".", String::as_str);
        let mut root = resolve_linux_access_path(&intent.current_directory, requested);
        if requested.ends_with('/') && !root.ends_with('/') {
            root.push('/');
        }
        if !self.linux_search_path(&root, requested, "ls", 2, intent.depth)? {
            return Ok(());
        }
        match self.host.access_directory_for_read(&root, false) {
            Ok(true) => {}
            Ok(false) if requested.ends_with('/') && self.host.virtual_file_id(&root).is_some() => {
                self.emit_linux_output(
                    &[],
                    &[format!("ls: {requested}: Not a directory")],
                    2,
                    intent.depth,
                );
                return Ok(());
            }
            Ok(false)
                if self.host.virtual_file_id(&root).is_some()
                    || self.host.is_symbolic_link(&root) =>
            {
                self.emit_linux_output(&[requested.into()], &[], 0, intent.depth);
                return Ok(());
            }
            Ok(false) => {
                self.emit_linux_output(
                    &[],
                    &[format!("ls: {requested}: No such file or directory")],
                    2,
                    intent.depth,
                );
                return Ok(());
            }
            Err(HostError::AccessDenied) => {
                self.emit_linux_output(
                    &[],
                    &[format!("ls: {requested}: Permission denied")],
                    2,
                    intent.depth,
                );
                return Ok(());
            }
            Err(HostError::NotDirectory) => {
                self.emit_linux_output(
                    &[],
                    &[format!("ls: {requested}: Not a directory")],
                    2,
                    intent.depth,
                );
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        }
        let root = emulator_core::normalize_posix_path(&self.host.resolve_symbolic_links(&root)?);
        let prefix = format!("{}/", root.trim_end_matches('/'));
        let mut entries = self
            .host
            .list_directories(&root, Engine::Runbox, intent.depth)
            .into_iter()
            .chain(self.host.list_files(&root, Engine::Runbox, intent.depth))
            .chain(
                self.host
                    .list_symbolic_links(&root, Engine::Runbox, intent.depth),
            )
            .filter_map(|path| {
                let remainder = path.strip_prefix(&prefix)?;
                (!remainder.is_empty() && !remainder.contains('/')).then(|| remainder.to_owned())
            })
            .collect::<Vec<_>>();
        entries.sort();
        entries.dedup();
        self.emit_linux_output(&entries, &[], 0, intent.depth);
        Ok(())
    }

    fn emulate_linux_find(&mut self, intent: &ProcessIntent) -> Result<(), RunboxError> {
        let mut root = intent
            .args
            .first()
            .filter(|argument| !argument.starts_with('-'))
            .map_or_else(
                || resolve_linux_access_path(&intent.current_directory, "."),
                |path| resolve_linux_access_path(&intent.current_directory, path),
            );
        if intent.args.first().is_some_and(|path| path.ends_with('/')) && !root.ends_with('/') {
            root.push('/');
        }
        let pattern = intent
            .args
            .windows(2)
            .find(|pair| pair[0] == "-name")
            .map(|pair| pair[1].as_str());
        if !self.linux_find_valid_root(&root, intent.depth)? {
            return Ok(());
        }
        let is_link = self.host.is_symbolic_link(&root);
        let is_directory = !is_link && self.host.directory_exists(&root);
        let physical_root = if is_directory {
            Some(self.host.resolve_symbolic_links(&root)?)
        } else {
            None
        };
        let is_file = self.host.virtual_file_id(&root).is_some();
        let root = if root.split('/').any(|component| component == "..") {
            root.trim_end_matches('/').to_owned()
        } else {
            emulator_core::normalize_posix_path(&root)
        };
        if !is_directory && !is_link && !is_file {
            self.emit_linux_output(
                &[],
                &[format!("find: {root}: No such file or directory")],
                1,
                intent.depth,
            );
            return Ok(());
        }

        let mut paths = vec![root.clone()];
        let mut directories = physical_root
            .map(|physical| vec![(root, emulator_core::normalize_posix_path(&physical))])
            .unwrap_or_default();
        let mut errors = Vec::new();
        while let Some((directory, physical)) = directories.pop() {
            self.host
                .consume_step(Engine::Runbox, intent.depth, "traversing find directory")?;
            match self.host.access_directory_for_read(&physical, true) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(HostError::AccessDenied) => {
                    errors.push(format!("find: {directory}: Permission denied"));
                    continue;
                }
                Err(HostError::NotDirectory) => {
                    errors.push(format!("find: {directory}: Not a directory"));
                    continue;
                }
                Err(error) => return Err(error.into()),
            }
            let prefix = format!("{}/", physical.trim_end_matches('/'));
            let display_child = |path: &str| {
                let name = path.strip_prefix(&prefix)?;
                (!name.is_empty() && !name.contains('/'))
                    .then(|| format!("{}/{}", directory.trim_end_matches('/'), name))
            };
            let children = self
                .host
                .list_directories(&physical, Engine::Runbox, intent.depth)
                .into_iter()
                .filter_map(|path| {
                    let display = display_child(&path)?;
                    Some((display, path))
                })
                .collect::<Vec<_>>();
            paths.extend(children.iter().map(|(display, _)| display.clone()));
            directories.extend(children);
            paths.extend(
                self.host
                    .list_files(&physical, Engine::Runbox, intent.depth)
                    .into_iter()
                    .chain(
                        self.host
                            .list_symbolic_links(&physical, Engine::Runbox, intent.depth),
                    )
                    .filter_map(|path| display_child(&path)),
            );
        }
        if let Some(pattern) = pattern {
            paths.retain(|path| linux_wildcard_match(basename(path), pattern));
        }
        paths.sort();
        paths.dedup();
        self.emit_linux_output(&paths, &errors, i32::from(!errors.is_empty()), intent.depth);
        Ok(())
    }

    fn linux_find_valid_root(&mut self, root: &str, depth: usize) -> Result<bool, RunboxError> {
        if !self.linux_search_path(root, root, "find", 1, depth)? {
            return Ok(false);
        }
        if root.ends_with('/') && self.host.virtual_file_id(root).is_some() {
            self.emit_linux_output(&[], &[format!("find: {root}: Not a directory")], 1, depth);
            return Ok(false);
        }
        Ok(true)
    }

    fn linux_search_path(
        &mut self,
        path: &str,
        displayed: &str,
        program: &str,
        code: i32,
        depth: usize,
    ) -> Result<bool, RunboxError> {
        let message = match self.host.check_path_search(path) {
            Ok(()) => return Ok(true),
            Err(HostError::NotDirectory) => "Not a directory",
            Err(HostError::AccessDenied) => "Permission denied",
            Err(HostError::NotFound) => "No such file or directory",
            Err(error) => return Err(error.into()),
        };
        self.emit_linux_output(
            &[],
            &[format!("{program}: {displayed}: {message}")],
            code,
            depth,
        );
        Ok(false)
    }

    fn emulate_linux_network_tool(&mut self, program: &str, intent: &ProcessIntent) {
        let target = match program {
            "ssh" => intent
                .args
                .iter()
                .find(|argument| !argument.starts_with('-'))
                .map(|value| value.rsplit('@').next().unwrap_or(value.as_str()))
                .unwrap_or_default(),
            "scp" => intent
                .args
                .iter()
                .find_map(|argument| argument.split_once(':').map(|(host, _)| host))
                .unwrap_or_default(),
            "nc" | "netcat" => intent
                .args
                .iter()
                .find(|argument| !argument.starts_with('-'))
                .map_or("", String::as_str),
            _ => "",
        };
        if !target.is_empty() {
            self.host.network_intent(NetworkIntent {
                method: "CONNECT".into(),
                url: format!("tcp://{target}"),
                origin: format!("Linux {program}"),
                depth: intent.depth,
            });
        }
        self.host.emit(
            TraceEvent::new(
                intent.depth,
                Engine::Runbox,
                EventKind::Command,
                format!("modeled Linux network utility {program}"),
            )
            .with_data("arguments", intent.args.join(" ")),
        );
        self.emit_linux_output(&[], &[], 0, intent.depth);
    }

    pub(crate) fn emulate_posix_chmod(
        &mut self,
        intent: &ProcessIntent,
    ) -> Result<(), RunboxError> {
        if let Some(frame) = self.process_frames.last_mut() {
            frame.stdin_consumed = Some(0);
        }
        let Some(mode) = intent.args.first() else {
            self.emit_utility_result(&[], &["chmod: missing mode".into()], 1, intent.depth);
            return Ok(());
        };
        if intent.args.len() < 2 {
            self.emit_utility_result(&[], &["chmod: missing file".into()], 1, intent.depth);
            return Ok(());
        }
        let current_directory = if intent.current_directory.is_empty() {
            self.host.environment("HOME").unwrap_or("/home/analysis")
        } else {
            &intent.current_directory
        }
        .to_owned();
        let mut errors = Vec::new();
        let umask = self.host.creation_umask().unwrap_or(0o022);
        for path in &intent.args[1..] {
            let path = resolve_linux_access_path(&current_directory, path);
            let update = match emulator_core::permissions::apply_to_path_with_umask(
                &mut self.host,
                &path,
                mode,
                umask,
                Engine::Bash,
                intent.depth,
            ) {
                Ok(update) => update,
                Err(HostError::AccessDenied) => {
                    errors.push(format!("chmod: {path}: Permission denied"));
                    continue;
                }
                Err(HostError::NotDirectory) => {
                    errors.push(format!("chmod: {path}: Not a directory"));
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            match update {
                emulator_core::permissions::ModeUpdate::Applied => {}
                emulator_core::permissions::ModeUpdate::Invalid => {
                    errors.push(format!("chmod: invalid mode: {mode}"));
                    break;
                }
                emulator_core::permissions::ModeUpdate::Missing => {
                    errors.push(format!("chmod: file not found: {path}"));
                }
                emulator_core::permissions::ModeUpdate::Unsupported => {
                    self.host
                        .unsupported(Engine::Bash, intent.depth, "chmod mode is unavailable");
                    errors.push(format!("chmod: unsupported mode: {path}"));
                }
            }
        }
        self.emit_utility_result(&[], &errors, i32::from(!errors.is_empty()), intent.depth);
        Ok(())
    }

    fn emulate_linux_system_utility(&mut self, program: &str, intent: &ProcessIntent) {
        self.host.emit(
            TraceEvent::new(
                intent.depth,
                Engine::Runbox,
                EventKind::Command,
                format!("modeled Linux system utility {program}"),
            )
            .with_data("arguments", intent.args.join(" "))
            .with_data("security_control", "true"),
        );
        self.emit_linux_output(&[], &[], 0, intent.depth);
    }

    fn emit_linux_output(
        &mut self,
        stdout: &[String],
        stderr: &[String],
        exit_code: i32,
        depth: usize,
    ) {
        self.emit_linux_output_with_bytes(stdout, None, stderr, exit_code, depth);
    }

    fn emit_linux_output_with_bytes(
        &mut self,
        stdout: &[String],
        stdout_bytes: Option<&[u8]>,
        stderr: &[String],
        exit_code: i32,
        depth: usize,
    ) {
        self.record_process_result_with_stdout_bytes(stdout, stdout_bytes, stderr, exit_code);
        for line in stdout {
            self.host.emit(
                TraceEvent::new(depth, Engine::Runbox, EventKind::Output, line)
                    .with_data("stream", "stdout")
                    .with_data("exit_code", exit_code.to_string()),
            );
        }
        for line in stderr {
            self.host.emit(
                TraceEvent::new(depth, Engine::Runbox, EventKind::Output, line)
                    .with_data("stream", "stderr")
                    .with_data("exit_code", exit_code.to_string()),
            );
        }
        if stdout.is_empty() && stderr.is_empty() {
            self.host.emit(
                TraceEvent::new(
                    depth,
                    Engine::Runbox,
                    EventKind::Command,
                    "Linux utility completed",
                )
                .with_data("exit_code", exit_code.to_string()),
            );
        }
    }
}

fn resolve_linux_access_path(current_directory: &str, path: &str) -> String {
    let path = if path.starts_with('/') {
        path.into()
    } else {
        let current = if current_directory.is_empty() {
            "/home/analysis"
        } else {
            current_directory
        };
        format!("{}/{}", current.trim_end_matches('/'), path)
    };
    if path.split('/').any(|component| component == "..") {
        path
    } else {
        emulator_core::normalize_posix_path(&path)
    }
}

fn linux_wildcard_match(value: &str, pattern: &str) -> bool {
    emulator_core::pattern::wildcard_match(value, pattern, false)
}
