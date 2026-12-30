use emulator_core::{
    normalize_path_for, Engine, EventKind, Host, HostPlatform, ProcessIntent, TraceEvent,
    VirtualFileAttributes,
};
use std::collections::BTreeSet;

use crate::command_line::{resolve_process_path, wildcard_match};
use crate::{Runbox, RunboxError};

impl Runbox {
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
}
