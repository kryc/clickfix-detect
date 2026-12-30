use base64::Engine as _;
use emulator_core::{
    normalize_path_for, ArtifactKind, CausalEntity, CausalRelation, Engine, EventKind, Host,
    HostError, HostPlatform, NetworkIntent, ProcessIntent, TraceEvent, VirtualFileAttributes,
};
use std::collections::BTreeSet;
use windows_script_emulator::ScriptLanguage;

use crate::artifacts::{first_url, urls};
use crate::command_line::{find_argument, infer_http_method, resolve_process_path, wildcard_match};
use crate::{Runbox, RunboxError};

fn text_utility_operand(argument: &str, platform: HostPlatform, options: &[&str]) -> bool {
    !argument.starts_with('/')
        || (platform != HostPlatform::Windows
            && !options
                .iter()
                .any(|option| argument.eq_ignore_ascii_case(option)))
}

impl Runbox {
    pub(crate) fn dispatch_lolbin_utility(
        &mut self,
        program: &str,
        intent: &ProcessIntent,
    ) -> bool {
        match program {
            "where" | "where.exe" => self.emulate_where(intent),
            "finger" | "finger.exe" => self.emulate_finger(intent),
            _ => return false,
        }
        true
    }

    pub(crate) fn emulate_finger(&mut self, intent: &ProcessIntent) {
        let Some(target) = intent
            .args
            .iter()
            .find(|argument| !argument.starts_with('/'))
        else {
            self.emit_utility_result(&[], &["FINGER: target is required".into()], 1, intent.depth);
            return;
        };
        let Some((user, host)) = target.rsplit_once('@') else {
            self.emit_utility_result(&[], &["FINGER: expected user@host".into()], 1, intent.depth);
            return;
        };
        let Some(response) = self.host.network_request(NetworkIntent {
            method: "FINGER".into(),
            url: format!("finger://{host}/{user}"),
            origin: "runbox finger.exe".into(),
            depth: intent.depth,
        }) else {
            self.emit_utility_result(
                &[],
                &["FINGER: network response unavailable".into()],
                1,
                intent.depth,
            );
            return;
        };
        let stdout = String::from_utf8_lossy(&response.body)
            .replace("\r\n", "\n")
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        self.emit_utility_result(&stdout, &[], 0, intent.depth);
    }

    pub(crate) fn emulate_certutil(
        &mut self,
        arguments: &[String],
        depth: usize,
    ) -> Result<(), RunboxError> {
        if let Some(index) = find_argument(arguments, &["-decode", "-decodehex"]) {
            let Some(source) = arguments.get(index + 1) else {
                return Ok(());
            };
            let Some(destination) = arguments.get(index + 2) else {
                return Ok(());
            };
            if let Some(bytes) = self.host.read_file(source, Engine::Cmd, depth) {
                let text = String::from_utf8_lossy(&bytes);
                let decoded = if arguments[index].eq_ignore_ascii_case("-decode") {
                    base64::engine::general_purpose::STANDARD
                        .decode(text.split_whitespace().collect::<String>())
                        .ok()
                } else {
                    decode_hex(&text)
                };
                if let Some(decoded) = decoded {
                    self.host.write_file_from(
                        destination,
                        &decoded,
                        false,
                        Engine::Cmd,
                        depth,
                        &[CausalEntity::VirtualFile {
                            path: source.clone(),
                        }],
                        CausalRelation::Decoded,
                    )?;
                    self.host.emit(
                        TraceEvent::new(
                            depth,
                            Engine::Cmd,
                            EventKind::Decode,
                            "emulated certutil decoding",
                        )
                        .with_data("source", source)
                        .with_data("destination", destination),
                    );
                } else {
                    self.host.unsupported(
                        Engine::Cmd,
                        depth,
                        "certutil input could not be decoded",
                    );
                }
            }
            return Ok(());
        }
        if find_argument(arguments, &["-urlcache"]).is_some() {
            self.record_urls(&arguments.join(" "), "cmd.exe certutil -urlcache", depth);
            self.host
                .unsupported(Engine::Cmd, depth, "certutil URL content is not downloaded");
            return Ok(());
        }
        self.host
            .unsupported(Engine::Cmd, depth, "unsupported certutil mode");
        Ok(())
    }

    pub(crate) fn emulate_downloader(
        &mut self,
        program: &str,
        arguments: &[String],
        depth: usize,
    ) -> Result<(), RunboxError> {
        let command_line = arguments.join(" ");
        let Some(url) = first_url(&command_line) else {
            self.host.unsupported(
                Engine::Runbox,
                depth,
                &format!("{program} invocation did not contain a modeled URL"),
            );
            return Ok(());
        };
        let method = infer_http_method(arguments);
        let output = find_argument(arguments, &["-o", "--output", "-outfile"])
            .and_then(|index| arguments.get(index + 1))
            .cloned()
            .or_else(|| {
                (program.starts_with("wget"))
                    .then(|| url.rsplit('/').next().unwrap_or("index.html").to_string())
            });
        let response = self.host.network_request(NetworkIntent {
            method,
            url,
            origin: format!("runbox {program}"),
            depth,
        });
        if response.is_none() {
            let exit_code = if program.starts_with("wget") { 4 } else { 7 };
            self.emit_utility_result(
                &[],
                &[format!("{program}: network response unavailable")],
                exit_code,
                depth,
            );
            return Ok(());
        }
        if let Some(response) = response {
            if program.starts_with("wget") && response.status >= 400 {
                self.emit_utility_result(
                    &[],
                    &[format!("{program}: HTTP status {}", response.status)],
                    8,
                    depth,
                );
                return Ok(());
            }
            if let Some(output) = output {
                self.write_network_file(&output, &response.body, Engine::Runbox, depth)?;
            } else if let Some(pipe) = arguments.iter().position(|argument| argument == "|") {
                let mut nested = arguments[pipe + 1..].iter();
                let program = nested
                    .find(|argument| !argument.contains('='))
                    .cloned()
                    .unwrap_or_default();
                if !program.is_empty() {
                    let args = nested.cloned().collect::<Vec<_>>();
                    self.host.process_intent(ProcessIntent {
                        program: program.clone(),
                        args: args.clone(),
                        command_line: std::iter::once(program.clone())
                            .chain(args.iter().cloned())
                            .collect::<Vec<_>>()
                            .join(" "),
                        origin: format!("runbox {program} pipeline"),
                        depth: depth + 1,
                        stdin: response.body.clone(),
                        current_directory: String::new(),
                        causes: self.latest_network_source(),
                    })?;
                }
            } else {
                for line in String::from_utf8_lossy(&response.body).lines() {
                    self.record_process_result(&[line.to_owned()], &[], 0);
                    self.host.emit(
                        TraceEvent::new(depth, Engine::Runbox, EventKind::Output, line)
                            .with_data("stream", "stdout")
                            .with_data("exit_code", "0"),
                    );
                }
            }
        }
        Ok(())
    }

    pub(crate) fn emulate_bitsadmin(
        &mut self,
        arguments: &[String],
        depth: usize,
    ) -> Result<(), RunboxError> {
        let command_line = arguments.join(" ");
        let urls = urls(&command_line).collect::<Vec<_>>();
        let mut errors = Vec::new();
        for url in urls {
            let response = self.host.network_request(NetworkIntent {
                method: "GET".into(),
                url,
                origin: "runbox bitsadmin".into(),
                depth,
            });
            if let Some(response) = response.as_ref().filter(|response| response.status < 400) {
                if let Some(destination) = arguments.last().filter(|value| {
                    !value.starts_with('/') && !value.to_ascii_lowercase().starts_with("http")
                }) {
                    let sources = self.latest_network_source();
                    self.host.write_file_from(
                        destination,
                        &response.body,
                        false,
                        Engine::Runbox,
                        depth,
                        &sources,
                        CausalRelation::Downloaded,
                    )?;
                }
            } else {
                errors.push(response.map_or_else(
                    || "BITSADMIN: network response unavailable".into(),
                    |response| format!("BITSADMIN: HTTP status {}", response.status),
                ));
            }
        }
        self.host.emit(
            TraceEvent::new(
                depth,
                Engine::Runbox,
                EventKind::Command,
                "modeled bitsadmin invocation",
            )
            .with_data("arguments", command_line),
        );
        if !errors.is_empty() {
            self.emit_utility_result(&[], &errors, 1, depth);
        }
        Ok(())
    }

    fn windows_text_file_lines(
        &mut self,
        files: &[&String],
        intent: &ProcessIntent,
    ) -> Result<(Vec<String>, Vec<String>), RunboxError> {
        let mut lines = Vec::new();
        let mut errors = Vec::new();
        for file in files {
            let path = self.resolve_launch_path(&intent.current_directory, file);
            match self.host.try_read_file(&path, Engine::Runbox, intent.depth) {
                Ok(Some(bytes)) => lines.extend(
                    String::from_utf8_lossy(&bytes)
                        .replace("\r\n", "\n")
                        .lines()
                        .map(str::to_string),
                ),
                Ok(None) | Err(HostError::AccessDenied | HostError::NotDirectory) => {
                    errors.push(format!("{}: cannot read {path}", intent.program));
                }
                Err(error) => return Err(error.into()),
            }
        }
        Ok((lines, errors))
    }

    pub(crate) fn emulate_find(
        &mut self,
        intent: &ProcessIntent,
        regex_mode: bool,
    ) -> Result<(), RunboxError> {
        if let Some(frame) = self.process_frames.last_mut() {
            frame.stdin_consumed = Some(0);
        }
        let ignore_case = intent
            .args
            .iter()
            .any(|argument| argument.eq_ignore_ascii_case("/i"));
        let invert = intent
            .args
            .iter()
            .any(|argument| argument.eq_ignore_ascii_case("/v"));
        let literal = intent
            .args
            .iter()
            .any(|argument| argument.eq_ignore_ascii_case("/l"))
            || !regex_mode;
        let values = intent
            .args
            .iter()
            .filter(|argument| {
                text_utility_operand(
                    argument,
                    self.host.platform(),
                    &[
                        "/b", "/c", "/e", "/i", "/l", "/m", "/n", "/o", "/p", "/r", "/s", "/v",
                        "/x", "/off", "/offline", "/?",
                    ],
                )
            })
            .collect::<Vec<_>>();
        let Some(pattern) = values.first() else {
            self.emit_utility_result(
                &[],
                &["FIND: Parameter format not correct".into()],
                1,
                intent.depth,
            );
            return Ok(());
        };
        let use_stdin = values.len() == 1;
        if let Some(frame) = self.process_frames.last_mut() {
            frame.stdin_consumed = Some(if use_stdin { intent.stdin.len() } else { 0 });
        }
        let (input, errors) = if use_stdin {
            (intent.stdin_lines(), Vec::new())
        } else {
            self.windows_text_file_lines(&values[1..], intent)?
        };
        let pattern_value = pattern.trim_matches('"');
        let regex = (!literal)
            .then(|| {
                regex::RegexBuilder::new(pattern_value)
                    .case_insensitive(ignore_case)
                    .build()
                    .ok()
            })
            .flatten();
        let normalized_pattern = if ignore_case {
            pattern_value.to_ascii_lowercase()
        } else {
            pattern_value.into()
        };
        let stdout = input
            .into_iter()
            .filter(|line| {
                let matched = regex.as_ref().map_or_else(
                    || {
                        if ignore_case {
                            line.to_ascii_lowercase().contains(&normalized_pattern)
                        } else {
                            line.contains(&normalized_pattern)
                        }
                    },
                    |regex| regex.is_match(line),
                );
                matched != invert
            })
            .collect::<Vec<_>>();
        let exit_code = if errors.is_empty() {
            i32::from(stdout.is_empty())
        } else {
            2
        };
        self.emit_utility_result(&stdout, &errors, exit_code, intent.depth);
        Ok(())
    }

    pub(crate) fn emulate_more(&mut self, intent: &ProcessIntent) -> Result<(), RunboxError> {
        let files = intent
            .args
            .iter()
            .filter(|argument| {
                text_utility_operand(
                    argument,
                    self.host.platform(),
                    &["/c", "/e", "/p", "/s", "/t", "/?"],
                )
            })
            .collect::<Vec<_>>();
        let use_stdin = files.is_empty();
        if let Some(frame) = self.process_frames.last_mut() {
            frame.stdin_consumed = Some(if use_stdin { intent.stdin.len() } else { 0 });
        }
        let (stdout, errors) = if use_stdin {
            (intent.stdin_lines(), Vec::new())
        } else {
            self.windows_text_file_lines(&files, intent)?
        };
        self.emit_utility_result(
            &stdout,
            &errors,
            i32::from(!errors.is_empty()),
            intent.depth,
        );
        Ok(())
    }

    pub(crate) fn emulate_sort(&mut self, intent: &ProcessIntent) -> Result<(), RunboxError> {
        let files = intent
            .args
            .iter()
            .filter(|argument| {
                text_utility_operand(
                    argument,
                    self.host.platform(),
                    &["/r", "/m", "/l", "/rec", "/t", "/o", "/?"],
                )
            })
            .collect::<Vec<_>>();
        let use_stdin = files.is_empty();
        if let Some(frame) = self.process_frames.last_mut() {
            frame.stdin_consumed = Some(if use_stdin { intent.stdin.len() } else { 0 });
        }
        let (mut stdout, errors) = if use_stdin {
            (intent.stdin_lines(), Vec::new())
        } else {
            self.windows_text_file_lines(&files, intent)?
        };
        stdout.sort_by_key(|line| line.to_ascii_lowercase());
        if intent
            .args
            .iter()
            .any(|argument| argument.eq_ignore_ascii_case("/r"))
        {
            stdout.reverse();
        }
        self.emit_utility_result(
            &stdout,
            &errors,
            i32::from(!errors.is_empty()),
            intent.depth,
        );
        Ok(())
    }

    pub(crate) fn emulate_where(&mut self, intent: &ProcessIntent) {
        let patterns = intent
            .args
            .iter()
            .filter(|argument| !argument.starts_with('/'))
            .cloned()
            .collect::<Vec<_>>();
        let mut directories = vec![if intent.current_directory.is_empty() {
            r"C:\Users\analysis".into()
        } else {
            intent.current_directory.clone()
        }];
        directories.extend(
            self.host
                .environment("PATH")
                .unwrap_or_default()
                .split(';')
                .filter(|value| !value.is_empty())
                .map(str::to_string),
        );
        let extensions = self
            .host
            .environment("PATHEXT")
            .unwrap_or(".COM;.EXE;.BAT;.CMD")
            .split(';')
            .map(str::to_ascii_lowercase)
            .collect::<Vec<_>>();
        let mut stdout = Vec::new();
        for directory in directories {
            for file in self
                .host
                .list_files(&directory, Engine::Runbox, intent.depth)
            {
                let name = file.rsplit('\\').next().unwrap_or(&file);
                if patterns.iter().any(|pattern| {
                    wildcard_match(name, pattern)
                        || (!pattern.contains('.')
                            && extensions.iter().any(|extension| {
                                wildcard_match(name, &format!("{pattern}{extension}"))
                            }))
                }) && !stdout.contains(&file)
                {
                    stdout.push(file);
                }
            }
        }
        let exit_code = i32::from(stdout.is_empty());
        self.emit_utility_result(&stdout, &[], exit_code, intent.depth);
    }

    pub(crate) fn emulate_copy_utility(
        &mut self,
        program: &str,
        intent: &ProcessIntent,
    ) -> Result<(), RunboxError> {
        let values = intent
            .args
            .iter()
            .filter(|argument| !argument.starts_with('/'))
            .collect::<Vec<_>>();
        let (source, destination) = if program.starts_with("robocopy") {
            let [source, destination, ..] = values.as_slice() else {
                self.emit_utility_result(
                    &[],
                    &["ERROR: Invalid Parameter".into()],
                    16,
                    intent.depth,
                );
                return Ok(());
            };
            (*source, *destination)
        } else {
            let [source, destination, ..] = values.as_slice() else {
                self.emit_utility_result(
                    &[],
                    &["Invalid number of parameters".into()],
                    4,
                    intent.depth,
                );
                return Ok(());
            };
            (*source, *destination)
        };
        let source = resolve_process_path(&intent.current_directory, source);
        let destination = resolve_process_path(&intent.current_directory, destination);
        let copied = if let Some(bytes) = self.read_copy_source(&source, intent.depth)? {
            let target = if destination.ends_with('\\') {
                format!(
                    "{}{}",
                    destination,
                    source.rsplit('\\').next().unwrap_or("file.bin")
                )
            } else {
                destination
            };
            self.host
                .write_file(&target, &bytes, false, Engine::Runbox, intent.depth)?;
            1
        } else {
            self.copy_directory_files(&source, &destination, intent)?
        };
        let exit_code = if program.starts_with("robocopy") {
            i32::from(copied > 0)
        } else {
            i32::from(copied == 0)
        };
        self.emit_utility_result(
            &[format!("{copied} file(s) copied.")],
            &[],
            exit_code,
            intent.depth,
        );
        Ok(())
    }

    fn copy_directory_files(
        &mut self,
        source: &str,
        destination: &str,
        intent: &ProcessIntent,
    ) -> Result<usize, RunboxError> {
        let recursive = intent.args.iter().any(|argument| {
            ["/s", "/e", "/mir"]
                .iter()
                .any(|flag| argument.eq_ignore_ascii_case(flag))
        });
        let platform = self.host.platform();
        let separator = if matches!(platform, HostPlatform::Windows) {
            '\\'
        } else {
            '/'
        };
        let directory = normalize_path_for(platform, source);
        let directory = directory.trim_end_matches(separator);
        let children = format!("{directory}{separator}");
        let mut copied = 0;
        for file in self
            .host
            .list_files(directory, Engine::Runbox, intent.depth)
        {
            let Some(relative) = file.strip_prefix(&children) else {
                continue;
            };
            if !recursive && relative.contains(separator) {
                continue;
            }
            if let Some(bytes) = self.read_copy_source(&file, intent.depth)? {
                self.host.write_file(
                    &format!(
                        "{}\\{}",
                        destination.trim_end_matches('\\'),
                        relative.replace('/', "\\")
                    ),
                    &bytes,
                    false,
                    Engine::Runbox,
                    intent.depth,
                )?;
                copied += 1;
            }
        }
        Ok(copied)
    }

    fn read_copy_source(
        &mut self,
        path: &str,
        depth: usize,
    ) -> Result<Option<Vec<u8>>, RunboxError> {
        match self.host.try_read_file(path, Engine::Runbox, depth) {
            Ok(bytes) => Ok(bytes),
            Err(HostError::AccessDenied | HostError::IsDirectory | HostError::NotDirectory) => {
                Ok(None)
            }
            Err(error) => Err(error.into()),
        }
    }

    pub(crate) fn emulate_attrib(&mut self, intent: &ProcessIntent) -> Result<(), RunboxError> {
        self.host.emit(
            TraceEvent::new(
                intent.depth,
                Engine::Runbox,
                EventKind::Command,
                "modeled attrib.exe invocation",
            )
            .with_data("arguments", intent.args.join(" ")),
        );
        let mut changes = Vec::new();
        let mut patterns = Vec::new();
        let mut recursive = false;
        let mut include_directories = false;
        for argument in &intent.args {
            let bytes = argument.as_bytes();
            if matches!(bytes.first(), Some(b'+' | b'-')) {
                if bytes.len() != 2
                    || !matches!(bytes[1].to_ascii_lowercase(), b'r' | b'h' | b's' | b'a')
                {
                    self.emit_utility_result(
                        &[],
                        &["Unsupported attrib option".into()],
                        1,
                        intent.depth,
                    );
                    return Ok(());
                }
                changes.push((bytes[1].to_ascii_lowercase(), bytes[0] == b'+'));
            } else if argument.eq_ignore_ascii_case("/s") {
                recursive = true;
            } else if argument.eq_ignore_ascii_case("/d") {
                include_directories = true;
            } else if argument.starts_with('/') {
                self.emit_utility_result(
                    &[],
                    &["Unsupported attrib option".into()],
                    1,
                    intent.depth,
                );
                return Ok(());
            } else {
                patterns.push(resolve_process_path(&intent.current_directory, argument));
            }
        }
        if patterns.is_empty() {
            patterns.push(resolve_process_path(&intent.current_directory, "*"));
        }
        let mut paths = BTreeSet::new();
        let mut stderr = Vec::new();
        for pattern in patterns {
            let Some((directory, name)) = pattern.rsplit_once('\\') else {
                stderr.push(format!("File not found - {pattern}"));
                continue;
            };
            if directory.contains(['*', '?']) {
                stderr.push(format!("Unsupported attrib directory pattern - {pattern}"));
                continue;
            }
            let matches = self.attrib_file_matches(
                &pattern,
                directory,
                name,
                recursive,
                include_directories,
                intent.depth,
            )?;
            if matches.is_empty() {
                stderr.push(format!("File not found - {pattern}"));
            }
            paths.extend(matches);
        }
        let (stdout, result_errors) = self.apply_attrib_changes(paths, &changes, intent.depth)?;
        stderr.extend(result_errors);
        self.emit_utility_result(
            &stdout,
            &stderr,
            i32::from(!stderr.is_empty()),
            intent.depth,
        );
        Ok(())
    }

    fn apply_attrib_changes(
        &mut self,
        paths: BTreeSet<(String, bool)>,
        changes: &[(u8, bool)],
        depth: usize,
    ) -> Result<(Vec<String>, Vec<String>), RunboxError> {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        for (path, directory) in paths {
            let attributes = if directory {
                self.host.virtual_directory_attributes(&path)
            } else {
                self.host.virtual_file_attributes(&path)
            };
            let Some(mut attributes) = attributes else {
                stderr.push(format!("File not found - {path}"));
                continue;
            };
            if changes.is_empty() {
                let display = if directory {
                    self.host.virtual_directory_display_path(&path)
                } else {
                    self.host.virtual_file_display_path(&path)
                };
                stdout.push(Self::format_attrib(attributes, display.unwrap_or(&path)));
            } else {
                for &(attribute, value) in changes {
                    match attribute {
                        b'r' => attributes.read_only = value,
                        b'h' => attributes.hidden = value,
                        b's' => attributes.system = value,
                        b'a' => attributes.archive = value,
                        _ => unreachable!("attribute validated above"),
                    }
                }
                if directory {
                    self.host.set_virtual_directory_attributes_from(
                        &path,
                        attributes,
                        Engine::Runbox,
                        depth,
                    )?;
                } else {
                    self.host.set_virtual_file_attributes_from(
                        &path,
                        attributes,
                        Engine::Runbox,
                        depth,
                    )?;
                }
            }
        }
        Ok((stdout, stderr))
    }

    fn format_attrib(attributes: VirtualFileAttributes, path: &str) -> String {
        format!(
            "{}  {}  {}  {}  {path}",
            if attributes.archive { 'A' } else { ' ' },
            if attributes.system { 'S' } else { ' ' },
            if attributes.hidden { 'H' } else { ' ' },
            if attributes.read_only { 'R' } else { ' ' },
        )
    }

    fn attrib_file_matches(
        &mut self,
        pattern: &str,
        directory: &str,
        name: &str,
        recursive: bool,
        include_directories: bool,
        depth: usize,
    ) -> Result<Vec<(String, bool)>, RunboxError> {
        if !recursive && !name.contains(['*', '?']) {
            let normalized = normalize_path_for(HostPlatform::Windows, pattern);
            let mut matches = Vec::new();
            if self.host.virtual_file_attributes(pattern).is_some() {
                matches.push((normalized.clone(), false));
            }
            if include_directories && self.host.virtual_directory_attributes(pattern).is_some() {
                matches.push((normalized, true));
            }
            return Ok(matches);
        }
        let directory = normalize_path_for(HostPlatform::Windows, directory);
        let prefix = format!("{}\\", directory.trim_end_matches('\\'));
        let mut matches = Vec::new();
        let mut candidates = self
            .host
            .list_files(&directory, Engine::Runbox, depth)
            .into_iter()
            .map(|path| (path, false))
            .collect::<Vec<_>>();
        if include_directories {
            candidates.extend(
                self.host
                    .list_directories(&directory, Engine::Runbox, depth)
                    .into_iter()
                    .map(|path| (path, true)),
            );
        }
        for (candidate, is_directory) in candidates {
            self.host
                .consume_step(Engine::Runbox, depth, "enumerating attrib files")?;
            let Some(relative) = candidate.strip_prefix(&prefix) else {
                continue;
            };
            if !recursive && relative.contains('\\') {
                continue;
            }
            let candidate_name = relative.rsplit('\\').next().unwrap_or(relative);
            if wildcard_match(candidate_name, if name == "*.*" { "*" } else { name }) {
                matches.push((candidate, is_directory));
            }
        }
        Ok(matches)
    }

    pub(crate) fn emulate_chcp(&mut self, intent: &ProcessIntent) {
        let code_page = intent
            .args
            .first()
            .map_or_else(|| "437".into(), |value| value.trim().to_string());
        self.host.set_environment("CMD_CODEPAGE", &code_page);
        self.emit_utility_result(
            &[format!("Active code page: {code_page}")],
            &[],
            0,
            intent.depth,
        );
    }

    pub(crate) fn emit_utility_result(
        &mut self,
        stdout: &[String],
        stderr: &[String],
        exit_code: i32,
        depth: usize,
    ) {
        self.record_process_result(stdout, stderr, exit_code);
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
                    "modeled utility completed",
                )
                .with_data("exit_code", exit_code.to_string()),
            );
        }
    }

    pub(crate) fn emulate_reg(&mut self, arguments: &[String], depth: usize) {
        let Some(operation) = arguments.first() else {
            return;
        };
        let path = arguments.get(1).cloned().unwrap_or_default();
        if operation.eq_ignore_ascii_case("add") {
            let name = find_argument(arguments, &["/v"])
                .and_then(|index| arguments.get(index + 1))
                .cloned()
                .unwrap_or_else(|| "(Default)".into());
            let value = find_argument(arguments, &["/d"])
                .and_then(|index| arguments.get(index + 1))
                .cloned()
                .unwrap_or_default();
            self.host
                .write_registry(&format!(r"{path}\{name}"), &value, Engine::Cmd, depth);
        } else if operation.eq_ignore_ascii_case("query") {
            self.host.read_registry(&path, Engine::Cmd, depth);
        } else {
            self.host.unsupported(
                Engine::Cmd,
                depth,
                &format!("unsupported reg.exe operation: {operation}"),
            );
        }
    }

    pub(crate) fn emulate_rundll32(
        &mut self,
        arguments: &[String],
        depth: usize,
    ) -> Result<(), RunboxError> {
        self.host
            .consume_step(Engine::Rundll32, depth, "emulating rundll32")?;
        let target = arguments.join(" ");
        self.record_urls(&target, "rundll32 arguments", depth);
        if let Some(index) = target.to_ascii_lowercase().find("javascript:") {
            return self.emulate_script_language(
                &target[index + "javascript:".len()..],
                ScriptLanguage::JScript,
                depth + 1,
            );
        }
        if let Some(first) = arguments.first() {
            let path = first.split(',').next().unwrap_or(first).trim_matches('"');
            self.inspect_pe(path, Engine::Rundll32, depth);
        }
        self.host.unsupported(
            Engine::Rundll32,
            depth,
            "native DLL exports are not executed; only static metadata and known patterns are modeled",
        );
        Ok(())
    }

    pub(crate) fn emulate_regsvr32(
        &mut self,
        arguments: &[String],
        depth: usize,
    ) -> Result<(), RunboxError> {
        self.host
            .consume_step(Engine::Regsvr32, depth, "emulating regsvr32")?;
        let target = arguments.join(" ");
        self.record_urls(&target, "regsvr32 arguments", depth);
        if target.to_ascii_lowercase().contains("scrobj.dll") {
            self.host.emit(TraceEvent::new(
                depth,
                Engine::Regsvr32,
                EventKind::Command,
                "modeled regsvr32 scriptlet invocation",
            ));
            if let Some(url) = first_url(&target) {
                let response = self.host.network_request(NetworkIntent {
                    method: "GET".into(),
                    url,
                    origin: "regsvr32 remote scriptlet".into(),
                    depth,
                });
                if let Some(response) = response.as_ref().filter(|response| response.status < 400) {
                    self.host.add_artifact(
                        ArtifactKind::Script,
                        "remote.sct",
                        "application/xml",
                        &response.body,
                        depth,
                    );
                    self.host.check_analysis_limit()?;
                    self.emulate_scriptlet(
                        &String::from_utf8_lossy(&response.body),
                        ScriptLanguage::JScript,
                        depth + 1,
                    )?;
                } else {
                    let message = response.map_or_else(
                        || "REGSVR32: network response unavailable".into(),
                        |response| format!("REGSVR32: HTTP status {}", response.status),
                    );
                    self.emit_utility_result(&[], &[message], 1, depth);
                    return Ok(());
                }
            } else if let Some(path) = arguments
                .iter()
                .rev()
                .find(|argument| extension_is(argument, "sct"))
            {
                if let Some(bytes) = self.host.read_file(path, Engine::Regsvr32, depth) {
                    self.emulate_scriptlet(
                        &String::from_utf8_lossy(&bytes),
                        ScriptLanguage::JScript,
                        depth + 1,
                    )?;
                }
            }
        }
        if let Some(path) = arguments
            .iter()
            .rev()
            .find(|argument| !argument.starts_with('/') && !argument.starts_with('-'))
        {
            if !path.to_ascii_lowercase().starts_with("http") && !extension_is(path, "sct") {
                self.inspect_pe(path.trim_matches('"'), Engine::Regsvr32, depth);
            }
        }
        self.host.unsupported(
            Engine::Regsvr32,
            depth,
            "native registration code is not executed",
        );
        Ok(())
    }
}

fn extension_is(path: &str, requested: &str) -> bool {
    path.trim_matches('"')
        .rsplit_once('.')
        .is_some_and(|(_, extension)| extension.eq_ignore_ascii_case(requested))
}

fn decode_hex(input: &str) -> Option<Vec<u8>> {
    let normalized = input
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<String>()
        .replace([' ', '\t', '\r', '\n', '-', ':'], "");
    if normalized.len() % 2 != 0 {
        return None;
    }
    normalized
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}
