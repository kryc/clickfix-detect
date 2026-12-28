//! POSIX file-mode operations shared by shell models.

use crate::{Engine, Host, HostError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeUpdate {
    Applied,
    Invalid,
    Missing,
    Unsupported,
}

/// Applies a mode to a file or directory through a host's optional permission APIs.
///
/// # Errors
///
/// Returns host resource-limit errors.
pub fn apply_to_path(
    host: &mut dyn Host,
    path: &str,
    specification: &str,
    engine: Engine,
    depth: usize,
) -> Result<ModeUpdate, HostError> {
    if !host.can_search_path(path) {
        return Err(HostError::AccessDenied);
    }
    if host.file_mode(path).is_some() || !host.directory_exists(path) {
        return apply_to_file(host, path, specification, engine, depth);
    }
    if apply_mode(0, specification).is_none() {
        return Ok(ModeUpdate::Invalid);
    }
    let Some(current) = host.directory_mode(path) else {
        return Ok(ModeUpdate::Unsupported);
    };
    let Some(mode) = apply_mode(current, specification) else {
        return Ok(ModeUpdate::Invalid);
    };
    Ok(if host.set_directory_mode(path, mode, engine, depth)? {
        ModeUpdate::Applied
    } else {
        ModeUpdate::Unsupported
    })
}

/// Applies a mode to a file through a host's optional permission API.
///
/// # Errors
///
/// Returns host resource-limit errors.
pub fn apply_to_file(
    host: &mut dyn Host,
    path: &str,
    specification: &str,
    engine: Engine,
    depth: usize,
) -> Result<ModeUpdate, HostError> {
    if !host.can_search_path(path) {
        return Err(HostError::AccessDenied);
    }
    if apply_mode(0, specification).is_none() {
        return Ok(ModeUpdate::Invalid);
    }
    let Some(current) = host.file_mode(path) else {
        return Ok(
            if host.directory_exists(path) || host.read_file(path, engine, depth).is_some() {
                ModeUpdate::Unsupported
            } else {
                ModeUpdate::Missing
            },
        );
    };
    let Some(mode) = apply_mode(current, specification) else {
        return Ok(ModeUpdate::Invalid);
    };
    Ok(if host.set_file_mode(path, mode, engine, depth)? {
        ModeUpdate::Applied
    } else {
        ModeUpdate::Unsupported
    })
}

/// Applies a numeric mode or comma-separated symbolic `rwxst` clauses.
///
/// An omitted class applies to all classes; an emulated umask is not modeled.
#[must_use]
pub fn apply_mode(current: u16, specification: &str) -> Option<u16> {
    if specification.is_empty() || current > 0o7777 {
        return None;
    }
    if specification.bytes().all(|byte| byte.is_ascii_digit()) {
        return u16::from_str_radix(specification, 8)
            .ok()
            .filter(|mode| *mode <= 0o7777);
    }
    let mut mode = current;
    for clause in specification.split(',') {
        let bytes = clause.as_bytes();
        let mut index = 0;
        let mut classes = 0;
        while let Some(&byte) = bytes.get(index) {
            let class = match byte {
                b'u' => 0b100,
                b'g' => 0b010,
                b'o' => 0b001,
                b'a' => 0b111,
                _ => break,
            };
            classes |= class;
            index += 1;
        }
        if classes == 0 {
            classes = 0b111;
        }
        let operation = *bytes.get(index)?;
        if !matches!(operation, b'+' | b'-' | b'=') {
            return None;
        }
        index += 1;
        let mut bits = 0;
        for &permission in &bytes[index..] {
            match permission {
                b'r' | b'w' | b'x' => {
                    let bit = match permission {
                        b'r' => 4,
                        b'w' => 2,
                        _ => 1,
                    };
                    if classes & 0b100 != 0 {
                        bits |= bit << 6;
                    }
                    if classes & 0b010 != 0 {
                        bits |= bit << 3;
                    }
                    if classes & 0b001 != 0 {
                        bits |= bit;
                    }
                }
                b's' => {
                    if classes & 0b100 != 0 {
                        bits |= 0o4000;
                    }
                    if classes & 0b010 != 0 {
                        bits |= 0o2000;
                    }
                }
                b't' if classes & 0b001 != 0 => bits |= 0o1000,
                _ => return None,
            }
        }
        let mask = (if classes & 0b100 != 0 { 0o4700 } else { 0 })
            | (if classes & 0b010 != 0 { 0o2070 } else { 0 })
            | (if classes & 0b001 != 0 { 0o1007 } else { 0 });
        mode = match operation {
            b'+' => mode | bits,
            b'-' => mode & !bits,
            b'=' => (mode & !mask) | bits,
            _ => return None,
        };
    }
    Some(mode)
}

#[cfg(test)]
mod tests {
    use super::apply_mode;

    #[test]
    fn applies_numeric_and_symbolic_modes() {
        assert_eq!(apply_mode(0o644, "750"), Some(0o750));
        assert_eq!(apply_mode(0o750, "u-x,g-w"), Some(0o650));
        assert_eq!(apply_mode(0o6755, "u=rw"), Some(0o2655));
        assert_eq!(apply_mode(0o644, "+x"), Some(0o755));
        assert_eq!(apply_mode(0o644, "a+st"), Some(0o7644));
        assert_eq!(apply_mode(0o644, "888"), None);
        assert_eq!(apply_mode(0o644, "u+z"), None);
        assert_eq!(apply_mode(0o644, "u+x,"), None);
    }
}
