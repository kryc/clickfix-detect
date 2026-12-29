use crate::HostPlatform;

#[must_use]
pub fn normalize_path_for(platform: HostPlatform, path: &str) -> String {
    match platform {
        HostPlatform::Windows => normalize_windows_path(path),
        HostPlatform::MacOs | HostPlatform::Linux => normalize_posix_path(path),
    }
}

#[must_use]
pub fn normalize_posix_path(path: &str) -> String {
    let path = path.trim().trim_matches('"').replace('\\', "/");
    let absolute = path.starts_with('/');
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|last| *last != "..") {
                    parts.pop();
                } else if !absolute {
                    parts.push(part);
                }
            }
            _ => parts.push(part),
        }
    }
    if absolute {
        if parts.is_empty() {
            "/".into()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else if parts.is_empty() {
        ".".into()
    } else {
        parts.join("/")
    }
}

#[must_use]
pub fn normalize_windows_path(path: &str) -> String {
    display_windows_path(path).to_ascii_lowercase()
}

pub(crate) fn display_path_for(platform: HostPlatform, path: &str) -> String {
    match platform {
        HostPlatform::Windows => display_windows_path(path),
        HostPlatform::MacOs | HostPlatform::Linux => normalize_posix_path(path),
    }
}

fn display_windows_path(path: &str) -> String {
    let mut normalized = path.trim().trim_matches('"').replace('/', "\\");
    while normalized.contains("\\\\") {
        normalized = normalized.replace("\\\\", "\\");
    }
    normalized
}
