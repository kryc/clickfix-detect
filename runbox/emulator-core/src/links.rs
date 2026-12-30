use crate::{
    display_path_for, Engine, EventKind, Host, HostError, HostPlatform, TraceEvent, VirtualHost,
};
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, VecDeque};
use std::hash::BuildHasher;

const MAX_SYMBOLIC_LINKS_FOLLOWED: usize = 40;
pub(super) const SYMBOLIC_LINK_INDEX_BYTES: usize = std::mem::size_of::<(u64, usize)>();

/// Path hashes of the live links. Each link costs one fixed-size entry however
/// deep its path is, so the index is bounded by the virtual entry limit.
#[derive(Debug, Clone, Default)]
pub(crate) struct SymbolicLinkIndex {
    hasher: RandomState,
    /// Number of links per path hash; hits are confirmed against the link map.
    links: BTreeMap<u64, usize>,
}

impl SymbolicLinkIndex {
    fn root(&self, absolute: bool) -> u64 {
        self.hasher.hash_one(absolute)
    }

    fn child(&self, parent: u64, component: &str) -> u64 {
        self.hasher.hash_one((parent, component))
    }

    fn key(&self, path: &str) -> u64 {
        path.split('/')
            .filter(|part| !part.is_empty())
            .fold(self.root(path.starts_with('/')), |hash, part| {
                self.child(hash, part)
            })
    }

    fn may_contain(&self, hash: u64) -> bool {
        self.links.contains_key(&hash)
    }

    pub(crate) fn insert(&mut self, path: &str) {
        *self.links.entry(self.key(path)).or_default() += 1;
    }

    /// Removes a path previously passed to `insert`.
    pub(crate) fn remove(&mut self, path: &str) {
        let key = self.key(path);
        if let Some(count) = self.links.get_mut(&key) {
            *count -= 1;
            if *count == 0 {
                self.links.remove(&key);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.links.len()
    }
}

/// The resolved prefix while walking a path one component at a time.
struct Resolution {
    absolute: bool,
    path: String,
    components: Vec<String>,
    /// Per component: the previous path length and the prefix hash.
    frames: Vec<(usize, u64)>,
    pending: VecDeque<String>,
    followed: usize,
    require_component_checks: bool,
}

impl Resolution {
    fn new(path: &str, require_component_checks: bool) -> Self {
        let absolute = path.starts_with('/');
        Self {
            absolute,
            path: String::from(if absolute { "/" } else { "" }),
            components: Vec::new(),
            frames: Vec::new(),
            pending: path.split('/').map(str::to_owned).collect(),
            followed: 0,
            require_component_checks,
        }
    }

    fn hash(&self, index: &SymbolicLinkIndex) -> u64 {
        self.frames
            .last()
            .map_or_else(|| index.root(self.absolute), |frame| frame.1)
    }

    fn push(&mut self, component: String, index: &SymbolicLinkIndex) {
        let hash = index.child(self.hash(index), &component);
        self.frames.push((self.path.len(), hash));
        if !self.path.is_empty() && self.path != "/" {
            self.path.push('/');
        }
        self.path.push_str(&component);
        self.components.push(component);
    }

    fn pop(&mut self) {
        self.components.pop();
        if let Some((length, _)) = self.frames.pop() {
            self.path.truncate(length);
        }
    }

    /// Replaces the link just pushed with the components of its target.
    fn follow(&mut self, target: &str) -> Result<(), HostError> {
        self.followed += 1;
        if self.followed > MAX_SYMBOLIC_LINKS_FOLLOWED {
            return Err(HostError::TooManySymbolicLinks);
        }
        if target.is_empty() {
            return Err(HostError::NotFound);
        }
        if target.starts_with('/') {
            self.absolute = true;
            self.components.clear();
            self.frames.clear();
            self.path.clear();
            self.path.push('/');
        } else {
            self.pop();
        }
        self.require_component_checks |= target.split('/').any(|part| part == "..");
        let mut replacement: VecDeque<String> = target.split('/').map(str::to_owned).collect();
        replacement.append(&mut self.pending);
        self.pending = replacement;
        Ok(())
    }
}

impl VirtualHost {
    fn allocate_symbolic_link(
        &mut self,
        target: &str,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<(String, String, crate::memory::MemoryReservation), HostError> {
        let accounted_bytes = target
            .len()
            .checked_add(path.len())
            .and_then(|bytes| bytes.checked_add(SYMBOLIC_LINK_INDEX_BYTES))
            .ok_or_else(|| {
                self.record_limit(
                    engine,
                    depth,
                    "symbolic link exceeds accounted memory limit",
                );
                HostError::MemoryLimit
            })?;
        let reservation = self.memory_budget.reserve(accounted_bytes).map_err(|_| {
            self.record_limit(
                engine,
                depth,
                "symbolic link exceeds accounted memory limit",
            );
            HostError::MemoryLimit
        })?;
        let mut stored_target = String::new();
        let mut stored_path = String::new();
        if stored_target.try_reserve_exact(target.len()).is_err()
            || stored_path.try_reserve_exact(path.len()).is_err()
        {
            self.record_limit(engine, depth, "symbolic link allocation failed");
            return Err(HostError::MemoryLimit);
        }
        stored_target.push_str(target);
        stored_path.push_str(path);
        Ok((stored_path, stored_target, reservation))
    }

    pub(crate) fn reject_unlink_directory_syntax(&self, path: &str) -> Result<(), HostError> {
        if self.platform == HostPlatform::Windows {
            return Ok(());
        }
        let last = path.rsplit('/').next().unwrap_or_default();
        if !path.ends_with('/') && !matches!(last, "." | "..") {
            return Ok(());
        }
        let resolved = self.resolve_symbolic_link_path(path, true)?;
        let normalized = self.normalize_path(&resolved);
        if self.directories.contains_key(&normalized) {
            Err(HostError::IsDirectory)
        } else if self.is_file_path(&normalized) || self.symbolic_links.contains_key(&normalized) {
            Err(HostError::NotDirectory)
        } else {
            Err(HostError::NotFound)
        }
    }

    fn check_symbolic_link_component_parent(
        &self,
        current_path: &str,
        components: &[String],
        absolute: bool,
        require_existing: bool,
    ) -> Result<(), HostError> {
        if !absolute && components.first().is_some_and(|part| part == "..") {
            return Ok(());
        }
        let current = if current_path.is_empty() {
            "."
        } else {
            current_path
        };
        if self.is_file_path(current) {
            return Err(HostError::NotDirectory);
        }
        if self.platform != HostPlatform::Windows
            && self.denied_search_directories.contains(current)
        {
            return Err(HostError::AccessDenied);
        }
        if require_existing && !self.directories.contains_key(current) {
            let is_context_root = (absolute && current == "/")
                || (!absolute && (current == "." || current_path.is_empty()));
            if !is_context_root {
                return Err(HostError::NotFound);
            }
        }
        Ok(())
    }

    fn check_symbolic_link_search_parents(
        &self,
        components: &[String],
        absolute: bool,
    ) -> Result<(), HostError> {
        let mut current_path = if absolute {
            "/".to_owned()
        } else {
            String::new()
        };
        for (index, component) in components.iter().enumerate() {
            self.check_symbolic_link_component_parent(
                &current_path,
                &components[..index],
                absolute,
                false,
            )?;
            if !current_path.is_empty() && current_path != "/" {
                current_path.push('/');
            }
            current_path.push_str(component);
        }
        self.check_symbolic_link_component_parent(&current_path, components, absolute, false)
    }

    /// Creates a POSIX symbolic link, retaining its target verbatim.
    ///
    /// The target may be absent and may be relative to the link's parent.
    /// Symbolic links are available on Linux and macOS virtual hosts.
    ///
    /// # Errors
    ///
    /// Returns path, access, or resource errors.
    pub fn create_symbolic_link(
        &mut self,
        target: &str,
        link_path: &str,
    ) -> Result<bool, HostError> {
        self.create_symbolic_link_from(target, link_path, Engine::Runbox, 0)
    }

    /// Returns the stored target for a symbolic-link directory entry.
    #[must_use]
    pub fn symbolic_link_target(&self, path: &str) -> Option<&str> {
        let path = self.resolve_symbolic_link_path(path, false).ok()?;
        self.symbolic_links
            .get(&self.normalize_path(&path))
            .map(String::as_str)
    }

    pub(crate) fn resolve_symbolic_link_path(
        &self,
        path: &str,
        follow_final: bool,
    ) -> Result<String, HostError> {
        let has_dotdot = path.split('/').any(|part| part == "..");
        if self.platform == HostPlatform::Windows || (self.symbolic_links.is_empty() && !has_dotdot)
        {
            return Ok(path.to_owned());
        }
        let mut walk = Resolution::new(path, has_dotdot);
        while let Some(component) = walk.pending.pop_front() {
            match component.as_str() {
                "" | "." => {}
                ".." => self.resolve_parent_component(&mut walk, component)?,
                _ => self.resolve_named_component(&mut walk, component, follow_final)?,
            }
        }
        if walk.followed == 0 {
            return Ok(path.to_owned());
        }
        if !walk.absolute && walk.path.is_empty() {
            return Ok(".".into());
        }
        Ok(walk.path)
    }

    fn resolve_parent_component(
        &self,
        walk: &mut Resolution,
        component: String,
    ) -> Result<(), HostError> {
        self.check_symbolic_link_component_parent(
            &walk.path,
            &walk.components,
            walk.absolute,
            true,
        )?;
        if walk.components.last().is_some_and(|part| part != "..") {
            walk.pop();
        } else if !walk.absolute {
            walk.push(component, &self.symbolic_link_index);
        }
        Ok(())
    }

    fn resolve_named_component(
        &self,
        walk: &mut Resolution,
        component: String,
        follow_final: bool,
    ) -> Result<(), HostError> {
        if walk.followed > 0 || walk.require_component_checks {
            self.check_symbolic_link_component_parent(
                &walk.path,
                &walk.components,
                walk.absolute,
                walk.require_component_checks,
            )?;
        }
        walk.push(component, &self.symbolic_link_index);
        let is_link = self
            .symbolic_link_index
            .may_contain(walk.hash(&self.symbolic_link_index))
            && self.symbolic_links.contains_key(&walk.path);
        if is_link && walk.followed == 0 && !walk.require_component_checks {
            let parents = &walk.components[..walk.components.len() - 1];
            self.check_symbolic_link_search_parents(parents, walk.absolute)?;
        }
        if is_link && (follow_final || !walk.pending.is_empty()) {
            if let Some(target) = self.symbolic_links.get(&walk.path) {
                walk.follow(target)?;
            }
        }
        Ok(())
    }

    pub(crate) fn create_symbolic_link_from(
        &mut self,
        target: &str,
        link_path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        if !matches!(self.platform, HostPlatform::Linux | HostPlatform::MacOs) {
            return Ok(false);
        }
        if target.is_empty() {
            return Err(HostError::NotFound);
        }
        let link_path = match self.resolve_symbolic_link_path(link_path, false) {
            Ok(path) => path,
            Err(HostError::NotFound) => return Ok(false),
            Err(error) => return Err(error),
        };
        if !self.existing_posix_parents(&link_path)? {
            return Ok(false);
        }
        if self.parent_is_file(&link_path) {
            return Err(HostError::NotDirectory);
        }
        if self
            .parent_directory_key(&link_path)
            .is_some_and(|parent| !self.directories.contains_key(&parent))
        {
            return Ok(false);
        }
        if self.parent_search_denied(&link_path) || self.parent_write_denied(&link_path) {
            return Err(HostError::AccessDenied);
        }
        let link_path = self.normalize_path(&link_path);
        if self.is_file_path(&link_path)
            || self.directories.contains_key(&link_path)
            || self.symbolic_links.contains_key(&link_path)
        {
            return Err(HostError::AlreadyExists);
        }
        if self.retained_virtual_entry_count() >= self.limits.max_virtual_files {
            self.record_limit(engine, depth, "virtual file limit reached");
            return Err(HostError::FileLimit);
        }
        let target_len = target.len();
        let Some(retained_bytes) =
            self.retained_file_bytes
                .checked_add(target_len)
                .filter(|&bytes| {
                    target_len <= self.limits.max_artifact_bytes
                        && bytes <= self.limits.max_total_virtual_file_bytes
                })
        else {
            self.record_limit(
                engine,
                depth,
                "symbolic link target exceeds virtual file budget",
            );
            return Err(HostError::DiskFull);
        };
        let volume_used = self.volume_after_write(0, target_len, engine, depth)?;
        let (stored_path, stored_target, reservation) =
            self.allocate_symbolic_link(target, &link_path, engine, depth)?;
        self.symbolic_links.insert(stored_path, stored_target);
        self.symbolic_link_index.insert(&link_path);
        self.memory_budget.retain(reservation);
        self.retained_file_bytes = retained_bytes;
        self.volume_used_bytes = volume_used;
        self.mark_parent_directory_modified(&link_path);
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileWrite,
                format!("created symbolic link {link_path}"),
            )
            .with_data("path", &link_path)
            .with_data("target", target)
            .with_data("entry_type", "symbolic_link"),
        );
        Ok(true)
    }

    /// Creates a second directory entry for the same virtual file.
    ///
    /// Hard links share file identity, content, and metadata. Linking an
    /// already-retained file consumes no additional file or byte quota;
    /// linking a baseline file promotes its identity under the normal quotas.
    /// Intermediate symbolic links are resolved, but a final source symlink
    /// is not hard-linked and returns `false`.
    ///
    /// # Errors
    ///
    /// Returns access, path-type, file-count, byte, or analysis-limit errors.
    /// Returns [`HostError::AlreadyExists`] when the destination is occupied.
    pub fn create_hard_link(&mut self, source: &str, destination: &str) -> Result<bool, HostError> {
        self.create_hard_link_from(source, destination, Engine::Runbox, 0)
    }

    pub(crate) fn create_hard_link_from(
        &mut self,
        source: &str,
        destination: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<bool, HostError> {
        self.check_analysis_limit()?;
        let source = match self.resolve_symbolic_link_path(source, false) {
            Ok(path) => path,
            Err(HostError::NotFound) => return Ok(false),
            Err(error) => return Err(error),
        };
        let destination = match self.resolve_symbolic_link_path(destination, false) {
            Ok(path) => path,
            Err(HostError::NotFound) => return Ok(false),
            Err(error) => return Err(error),
        };
        if !self.existing_posix_parents(&source)? || !self.existing_posix_parents(&destination)? {
            return Ok(false);
        }
        if self.parent_is_file(&source) || self.parent_is_file(&destination) {
            return Err(HostError::NotDirectory);
        }
        if self.parent_search_denied(&source) {
            return Err(HostError::AccessDenied);
        }
        let source_key = self.normalize_path(&source);
        let destination_key = self.normalize_path(&destination);
        let Some(source_file) = self.file_at(&source_key) else {
            return Ok(false);
        };
        let file_id = source_file.id;
        let source_baseline = source_file.baseline;
        if self.parent_search_denied(&destination) {
            return Err(HostError::AccessDenied);
        }
        if self.directories.contains_key(&destination_key) {
            return Err(HostError::IsDirectory);
        }
        if self.is_file_path(&destination_key) {
            return Err(HostError::AlreadyExists);
        }
        if self.symbolic_links.contains_key(&destination_key) {
            return Err(HostError::AlreadyExists);
        }
        if self.parent_write_denied(&destination) {
            return Err(HostError::AccessDenied);
        }
        if let Some(parent) = self.parent_directory_key(&destination_key) {
            if !self.directories.contains_key(&parent) {
                return Ok(false);
            }
        }
        let hard_link_count = self
            .file_ids_by_path
            .len()
            .saturating_sub(self.file_links_by_id.len());
        if hard_link_count >= self.limits.max_virtual_hard_links {
            self.record_limit(engine, depth, "virtual hard-link limit reached");
            return Err(HostError::HardLinkLimit);
        }
        let promoted_len = if source_baseline {
            if self.retained_virtual_entry_count() >= self.limits.max_virtual_files {
                self.record_limit(engine, depth, "virtual file limit reached");
                return Err(HostError::FileLimit);
            }
            self.reserve_baseline_promotion(&source_key, engine, depth)?
        } else {
            0
        };
        let display = self.display_path(&display_path_for(self.platform, &destination));
        self.file_links_by_id
            .entry(file_id)
            .or_default()
            .insert(destination_key.clone());
        self.file_ids_by_path
            .insert(destination_key.clone(), file_id);
        self.file_display_paths_by_path
            .insert(destination_key.clone(), display);
        if source_baseline {
            self.file_at_mut(&source_key)
                .expect("source file remains linked")
                .baseline = false;
            self.retained_file_count += 1;
            self.retained_file_bytes += promoted_len;
        }
        self.mark_parent_directory_modified(&destination_key);
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::FileWrite,
                format!("created hard link {destination_key}"),
            )
            .with_data("path", destination_key)
            .with_data("source", source_key),
        );
        Ok(true)
    }

    pub(super) fn parent_directory_key(&self, path: &str) -> Option<String> {
        let separator = self.path_separator();
        let (parent, _) = path.rsplit_once(separator)?;
        if self.platform == HostPlatform::Windows && parent.ends_with(':') {
            Some(format!("{parent}{separator}"))
        } else if parent.is_empty() {
            Some(separator.to_string())
        } else {
            Some(parent.to_owned())
        }
    }
}
