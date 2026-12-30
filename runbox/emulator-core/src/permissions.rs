//! POSIX file-mode operations shared by shell models.

use crate::{Engine, Host, HostError, HostPlatform};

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
/// Returns path traversal or host resource-limit errors.
pub fn apply_to_path(
    host: &mut dyn Host,
    path: &str,
    specification: &str,
    engine: Engine,
    depth: usize,
) -> Result<ModeUpdate, HostError> {
    apply_to_path_with_umask(host, path, specification, 0, engine, depth)
}

/// Applies a mode using `umask` for symbolic clauses with no class specified.
///
/// # Errors
///
/// Returns path traversal or host resource-limit errors.
pub fn apply_to_path_with_umask(
    host: &mut dyn Host,
    path: &str,
    specification: &str,
    umask: u16,
    engine: Engine,
    depth: usize,
) -> Result<ModeUpdate, HostError> {
    if umask > 0o777 {
        return Ok(ModeUpdate::Invalid);
    }
    match host.check_path_search(path) {
        Ok(()) => {}
        Err(HostError::NotFound) => return Ok(ModeUpdate::Missing),
        Err(error) => return Err(error),
    }
    if host.file_mode(path).is_some() || !host.directory_exists(path) {
        return apply_to_file_with_umask(host, path, specification, umask, engine, depth);
    }
    if apply_mode(0, specification).is_none() {
        return Ok(ModeUpdate::Invalid);
    }
    let Some(current) = host.directory_mode(path) else {
        return Ok(ModeUpdate::Unsupported);
    };
    let Some(mode) = apply_mode_for_path(
        current,
        specification,
        true,
        umask,
        host.platform() == HostPlatform::Linux,
    ) else {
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
/// Returns path traversal or host resource-limit errors.
pub fn apply_to_file(
    host: &mut dyn Host,
    path: &str,
    specification: &str,
    engine: Engine,
    depth: usize,
) -> Result<ModeUpdate, HostError> {
    apply_to_file_with_umask(host, path, specification, 0, engine, depth)
}

fn apply_to_file_with_umask(
    host: &mut dyn Host,
    path: &str,
    specification: &str,
    umask: u16,
    engine: Engine,
    depth: usize,
) -> Result<ModeUpdate, HostError> {
    match host.check_path_search(path) {
        Ok(()) => {}
        Err(HostError::NotFound) => return Ok(ModeUpdate::Missing),
        Err(error) => return Err(error),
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
    let Some(mode) = apply_mode_for_path(
        current,
        specification,
        false,
        umask,
        host.platform() == HostPlatform::Linux,
    ) else {
        return Ok(ModeUpdate::Invalid);
    };
    Ok(if host.set_file_mode(path, mode, engine, depth)? {
        ModeUpdate::Applied
    } else {
        ModeUpdate::Unsupported
    })
}

/// Applies a numeric mode or comma-separated symbolic permission clauses to a file.
///
/// An omitted class applies to all classes; an emulated umask is not modeled.
#[must_use]
pub fn apply_mode(current: u16, specification: &str) -> Option<u16> {
    apply_mode_for_path(current, specification, false, 0, false)
}

fn apply_mode_for_path(
    current: u16,
    specification: &str,
    directory: bool,
    umask: u16,
    linux: bool,
) -> Option<u16> {
    if specification.is_empty() || current > 0o7777 {
        return None;
    }
    if specification.bytes().all(|byte| byte.is_ascii_digit()) {
        let mode = u16::from_str_radix(specification, 8)
            .ok()
            .filter(|mode| *mode <= 0o7777)?;
        return Some(if directory && linux && specification.len() < 5 {
            mode | (current & 0o6000)
        } else {
            mode
        });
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
        let omitted_classes = classes == 0;
        if omitted_classes {
            classes = 0b111;
        }
        if index == bytes.len() {
            return None;
        }
        while index < bytes.len() {
            let operation = bytes[index];
            if !matches!(operation, b'+' | b'-' | b'=') {
                return None;
            }
            index += 1;
            let start = index;
            while index < bytes.len() && !matches!(bytes[index], b'+' | b'-' | b'=') {
                index += 1;
            }
            let conditional_execute =
                directory || (if linux { mode } else { current }) & 0o111 != 0;
            let mut bits = symbolic_bits(mode, classes, &bytes[start..index], conditional_execute)?;
            if omitted_classes {
                bits &= !umask;
            }
            let mut mask = (if classes & 0b100 != 0 { 0o4700 } else { 0 })
                | (if classes & 0b010 != 0 { 0o2070 } else { 0 })
                | (if classes & 0b001 != 0 { 0o1007 } else { 0 });
            if directory && linux && !bytes[start..index].contains(&b's') {
                mask &= !0o6000;
            }
            mode = match operation {
                b'+' => mode | bits,
                b'-' => mode & !bits,
                b'=' => (mode & !mask) | bits,
                _ => unreachable!("operation was validated"),
            };
        }
    }
    Some(mode)
}

fn symbolic_bits(
    mode: u16,
    classes: u8,
    permissions: &[u8],
    conditional_execute: bool,
) -> Option<u16> {
    let mut bits = 0;
    if let [source @ (b'u' | b'g' | b'o')] = permissions {
        let shift = match source {
            b'u' => 6,
            b'g' => 3,
            _ => 0,
        };
        let permissions = (mode >> shift) & 0o7;
        if classes & 0b100 != 0 {
            bits |= permissions << 6;
        }
        if classes & 0b010 != 0 {
            bits |= permissions << 3;
        }
        if classes & 0b001 != 0 {
            bits |= permissions;
        }
    } else {
        for &permission in permissions {
            match permission {
                b'X' if !conditional_execute => {}
                b'r' | b'w' | b'x' | b'X' => {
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
    }
    Some(bits)
}

#[cfg(test)]
mod tests {
    use super::{apply_mode, apply_to_path, apply_to_path_with_umask, ModeUpdate};
    use crate::{AnalysisLimits, Engine, VirtualHost};

    #[test]
    fn omitted_classes_apply_umask_without_masking_special_bits() {
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        host.add_virtual_file("/tmp/file", b"").unwrap();
        host.set_virtual_file_mode("/tmp/file", 0).unwrap();
        assert_eq!(
            apply_to_path_with_umask(&mut host, "/tmp/file", "+wst", 0o077, Engine::Bash, 0)
                .unwrap(),
            ModeUpdate::Applied
        );
        assert_eq!(host.virtual_file_mode("/tmp/file"), Some(0o7200));
        assert_eq!(
            apply_to_path_with_umask(&mut host, "/tmp/file", "a+w", 0o077, Engine::Bash, 0)
                .unwrap(),
            ModeUpdate::Applied
        );
        assert_eq!(host.virtual_file_mode("/tmp/file"), Some(0o7222));
        assert_eq!(
            apply_to_path_with_umask(&mut host, "/tmp/file", "+x", 0o1000, Engine::Bash, 0)
                .unwrap(),
            ModeUpdate::Invalid
        );
    }

    #[test]
    fn conditional_execute_uses_original_mode_and_directory_type() {
        assert_eq!(apply_mode(0o644, "a+X"), Some(0o644));
        assert_eq!(apply_mode(0o744, "a+X"), Some(0o755));
        assert_eq!(apply_mode(0o644, "u+x,g+X"), Some(0o744));
        assert_eq!(apply_mode(0o744, "a-x,g+X"), Some(0o654));

        let mut host = VirtualHost::linux(AnalysisLimits::default());
        host.add_virtual_directory("/tmp/dir").unwrap();
        host.set_virtual_directory_mode("/tmp/dir", 0o600).unwrap();
        assert_eq!(
            apply_to_path(&mut host, "/tmp/dir", "a+X", Engine::Runbox, 0).unwrap(),
            ModeUpdate::Applied
        );
        assert_eq!(host.virtual_directory_mode("/tmp/dir"), Some(0o711));
    }

    #[test]
    fn symbolic_permissions_copy_selected_classes_between_clauses() {
        assert_eq!(apply_mode(0o740, "g=u"), Some(0o770));
        assert_eq!(apply_mode(0o740, "o+g"), Some(0o744));
        assert_eq!(apply_mode(0o754, "u-g"), Some(0o254));
        assert_eq!(apply_mode(0o740, "g=u,o=g"), Some(0o777));
        assert_eq!(apply_mode(0o740, "g=ur"), None);
    }

    #[test]
    fn symbolic_permissions_allow_multiple_actions_per_class() {
        assert_eq!(apply_mode(0o640, "u=rw+x"), Some(0o740));
        assert_eq!(apply_mode(0o640, "g=u-w"), Some(0o640));
        assert_eq!(apply_mode(0o640, "u+r-w+g"), Some(0o440));
        assert_eq!(apply_mode(0o640, "u+x+X,g+X"), Some(0o740));
        assert_eq!(apply_mode(0o640, "u+r+z"), None);
    }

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
