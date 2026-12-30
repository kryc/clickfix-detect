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
    if normalized.as_bytes().get(1) != Some(&b':')
        || normalized.as_bytes().get(2) != Some(&b'\\')
        || !normalized[3..]
            .split('\\')
            .any(|part| matches!(part, "." | ".."))
    {
        return normalized;
    }
    let mut parts = Vec::new();
    for part in normalized[3..].split('\\') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    let mut result = normalized[..3].to_owned();
    result.push_str(&parts.join("\\"));
    if !parts.is_empty() && normalized.ends_with('\\') {
        result.push('\\');
    }
    result
}
