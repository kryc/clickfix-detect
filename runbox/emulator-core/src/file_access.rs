use crate::{normalize_posix_path, HostError, HostPlatform, VirtualHost};

impl VirtualHost {
    pub(super) fn write_protected_path(&self, path: &str) -> bool {
        self.platform == HostPlatform::Windows
            && self
                .file_at(&self.normalize_path(path))
                .is_some_and(|file| file.attributes.read_only)
    }

    pub(super) fn parent_is_file(&self, path: &str) -> bool {
        let windows = self.platform == HostPlatform::Windows;
        let spelling = if windows {
            path.trim().trim_matches('"')
        } else {
            path
        };
        spelling
            .char_indices()
            .filter(|(index, ch)| *index > 0 && (*ch == '/' || (windows && *ch == '\\')))
            .any(|(index, _)| self.is_file_path(&self.normalize_path(&spelling[..index])))
    }

    /// Check directories traversed before `..` in a POSIX path.
    ///
    /// Returns false for a missing traversed directory. This does not check
    /// the final path or missing components after the final `..`; Windows
    /// paths are left unchanged.
    ///
    /// # Errors
    ///
    /// Returns an access error or an error for a file-valued component.
    pub fn check_posix_parent_traversal(&self, path: &str) -> Result<bool, HostError> {
        self.existing_posix_parents(path)
    }

    pub(super) fn existing_posix_parents(&self, path: &str) -> Result<bool, HostError> {
        if self.platform == HostPlatform::Windows || !path.split('/').any(|part| part == "..") {
            return Ok(true);
        }
        let mut current = if path.starts_with('/') { "/" } else { "." }.to_owned();
        let mut remaining_parents = path.split('/').filter(|part| *part == "..").count();
        let mut parts = path.split('/').filter(|part| !part.is_empty()).peekable();
        while let Some(part) = parts.next() {
            if self
                .directories
                .get(&current)
                .is_some_and(|entry| entry.posix_mode & 0o100 == 0)
            {
                return Err(HostError::AccessDenied);
            }
            if part == ".." {
                remaining_parents -= 1;
            }
            if parts.peek().is_none() || remaining_parents == 0 {
                break;
            }
            current = normalize_posix_path(&format!("{current}/{part}"));
            if self.is_file_path(&current) {
                return Err(HostError::NotDirectory);
            }
            if current != "."
                && !current.split('/').all(|component| component == "..")
                && !self.directories.contains_key(&current)
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn parent_search_denied(&self, path: &str) -> bool {
        if self.parent_is_file(path) {
            return true;
        }
        if self.platform == HostPlatform::Windows {
            return false;
        }
        let spelling = path;
        if spelling.split('/').any(|part| part == "..") {
            let mut current = if spelling.starts_with('/') { "/" } else { "." }.to_owned();
            for part in spelling.split('/').filter(|part| !part.is_empty()) {
                if self
                    .directories
                    .get(&current)
                    .is_some_and(|entry| entry.posix_mode & 0o100 == 0)
                {
                    return true;
                }
                current = normalize_posix_path(&format!("{current}/{part}"));
            }
        }
        let normalized = self.normalize_path(path);
        let mut current = normalized.as_str();
        while let Some((parent, _)) = current.rsplit_once('/') {
            let directory = if parent.is_empty() { "/" } else { parent };
            if self
                .directories
                .get(directory)
                .is_some_and(|entry| entry.posix_mode & 0o100 == 0)
            {
                return true;
            }
            if parent.is_empty() {
                break;
            }
            current = parent;
        }
        false
    }

    pub(super) fn parent_write_denied(&self, path: &str) -> bool {
        if self.platform == HostPlatform::Windows {
            return false;
        }
        let normalized = self.normalize_path(path);
        let mut current = normalized.as_str();
        while let Some((parent, _)) = current.rsplit_once('/') {
            let directory = if parent.is_empty() { "/" } else { parent };
            if let Some(entry) = self.directories.get(directory) {
                return entry.posix_mode & 0o200 == 0;
            }
            if parent.is_empty() {
                break;
            }
            current = parent;
        }
        false
    }

    pub(super) fn move_permission_denied(&self, source: &str, destination: &str) -> bool {
        self.parent_search_denied(source)
            || self.parent_search_denied(destination)
            || self.parent_write_denied(source)
            || self.parent_write_denied(destination)
    }

    pub(super) fn directory_removal_denied(&self, path: &str, recurse: bool) -> bool {
        if self.platform == HostPlatform::Windows {
            return false;
        }
        let normalized = self.normalize_path(path);
        if self.parent_search_denied(path)
            || (self.directories.contains_key(&normalized) && self.parent_write_denied(path))
        {
            return true;
        }
        if !recurse {
            return false;
        }
        let prefix = format!("{}/", normalized.trim_end_matches('/'));
        self.directories
            .iter()
            .filter(|(candidate, _)| *candidate == &normalized || candidate.starts_with(&prefix))
            .any(|(candidate, directory)| {
                directory.posix_mode & 0o500 != 0o500
                    || self.parent_search_denied(candidate)
                    || self.parent_write_denied(candidate)
            })
            || self.file_ids_by_path.keys().any(|candidate| {
                candidate.starts_with(&prefix)
                    && (self.parent_search_denied(candidate) || self.parent_write_denied(candidate))
            })
    }

    pub(super) fn content_write_protected_path(&self, path: &str) -> bool {
        self.parent_search_denied(path)
            || self.write_protected_path(path)
            || (self.platform != HostPlatform::Windows
                && self
                    .file_at(&self.normalize_path(path))
                    .is_some_and(|file| file.posix_mode & 0o200 == 0))
    }

    pub(super) fn content_read_protected_path(&self, path: &str) -> bool {
        self.parent_search_denied(path)
            || (self.platform != HostPlatform::Windows
                && self
                    .file_at(&self.normalize_path(path))
                    .is_some_and(|file| file.posix_mode & 0o400 == 0))
    }
}
