use super::{display_provider_path, normalize_windows_path, parent_path, provider_name, Provider};
use crate::provider_paths::{is_absolute_windows_path, parse_explicit_provider_path, ProviderPath};
use crate::{PowerShellEmulator, Value};

impl PowerShellEmulator {
    pub(crate) fn resolve_provider_path(&self, input: &str) -> ProviderPath {
        if self
            .host_platform
            .is_some_and(|platform| platform != emulator_core::HostPlatform::Windows)
        {
            if let Some(path) = parse_explicit_provider_path(input) {
                if path.provider != Provider::FileSystem || is_absolute_windows_path(input) {
                    return path;
                }
            }
            let path = if input.is_empty() || input == "." {
                self.current_location.clone()
            } else if input.starts_with('/') {
                input.to_owned()
            } else {
                format!("{}/{}", self.current_location.trim_end_matches('/'), input)
            };
            return ProviderPath {
                provider: Provider::FileSystem,
                path: if path.split('/').any(|component| component == "..") {
                    path
                } else {
                    emulator_core::normalize_posix_path(&path)
                },
            };
        }
        let input = input.trim().trim_matches(['\'', '"']);
        let input = if input.is_empty() || input == "." {
            self.current_location.as_str()
        } else {
            input
        };
        if let Some(path) = parse_explicit_provider_path(input) {
            return path;
        }
        if let Some(current) = parse_explicit_provider_path(&self.current_location) {
            if current.provider != Provider::FileSystem {
                return ProviderPath {
                    provider: current.provider,
                    path: super::join_provider_path(&current.path, input),
                };
            }
        }
        let path = if is_absolute_windows_path(input) {
            input.to_owned()
        } else if input == ".." {
            if self.current_location.starts_with("\\\\") {
                format!("{}\\..", self.current_location.trim_end_matches('\\'))
            } else {
                parent_path(&self.current_location)
            }
        } else {
            format!(
                "{}\\{}",
                self.current_location.trim_end_matches(['\\', '/']),
                input.trim_start_matches(['\\', '/'])
            )
        };
        ProviderPath {
            provider: Provider::FileSystem,
            path: normalize_windows_path(&path),
        }
    }

    /// Sets the virtual starting directory without changing the host environment.
    pub fn set_current_directory(&mut self, path: &str) {
        if self.host_platform.is_none() && path.starts_with('/') {
            self.current_location = emulator_core::normalize_posix_path(path);
            self.sync_pwd();
            return;
        }
        self.set_current_location(path);
    }

    pub(super) fn set_current_location(&mut self, path: &str) {
        let target = self.resolve_provider_path(path);
        self.current_location = display_provider_path(&target);
        self.sync_pwd();
    }

    pub(crate) fn sync_pwd(&mut self) {
        self.variables
            .insert("pwd".into(), Value::String(self.current_location.clone()));
    }

    pub(super) fn location_value(&self) -> Value {
        let target = self.resolve_provider_path(&self.current_location);
        Value::Map(
            [
                ("Path".into(), Value::String(self.current_location.clone())),
                (
                    "Provider".into(),
                    Value::String(provider_name(target.provider).into()),
                ),
            ]
            .into_iter()
            .collect(),
        )
    }

    pub(super) fn file_item(path: &str, size: usize, directory: bool) -> Value {
        let posix = path.starts_with('/');
        let separator = if posix { '/' } else { '\\' };
        let normalized = if posix {
            emulator_core::normalize_posix_path(path)
        } else {
            normalize_windows_path(path)
        };
        let name = normalized
            .trim_end_matches(separator)
            .rsplit(separator)
            .next()
            .unwrap_or(&normalized)
            .to_owned();
        let directory_name = if posix {
            normalized.rsplit_once('/').map_or_else(
                || normalized.clone(),
                |(parent, _)| {
                    if parent.is_empty() {
                        "/".into()
                    } else {
                        parent.into()
                    }
                },
            )
        } else {
            parent_path(&normalized)
        };
        let extension = if directory {
            String::new()
        } else {
            name.rsplit_once('.')
                .filter(|(stem, extension)| !stem.is_empty() && !extension.is_empty())
                .map_or_else(String::new, |(_, extension)| format!(".{extension}"))
        };
        Value::Map(
            [
                ("__type".into(), Value::String("FileSystemInfo".into())),
                ("PSProvider".into(), Value::String("FileSystem".into())),
                ("PSPath".into(), Value::String(normalized.clone())),
                ("FullName".into(), Value::String(normalized)),
                ("Name".into(), Value::String(name)),
                ("Extension".into(), Value::String(extension)),
                (
                    "Length".into(),
                    Value::Number(i64::try_from(size).unwrap_or(i64::MAX)),
                ),
                ("DirectoryName".into(), Value::String(directory_name)),
                ("PSIsContainer".into(), Value::Bool(directory)),
            ]
            .into_iter()
            .collect(),
        )
    }
}
