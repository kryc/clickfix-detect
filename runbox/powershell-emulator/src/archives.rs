use emulator_core::{Engine, Host, HostPlatform};
use std::io::{Cursor, Read, Write};
use thiserror::Error;
use zip::write::FileOptions;

#[derive(Debug, Error)]
pub(crate) enum ArchiveError {
    #[error(transparent)]
    Zip(#[from] zip::result::ZipError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("expanded archive limit reached")]
    Limit,
    #[error("unable to allocate expanded archive")]
    Allocation,
}

pub(crate) fn extract_zip(
    bytes: &[u8],
    host: &mut dyn Host,
    depth: usize,
) -> Result<Vec<(String, Vec<u8>)>, ArchiveError> {
    let result = extract_zip_with_limit(
        bytes,
        host.limits().max_total_virtual_file_bytes,
        host.limits().max_virtual_files,
        host.platform(),
    );
    if matches!(result, Err(ArchiveError::Limit | ArchiveError::Allocation)) {
        host.record_resource_limit(Engine::PowerShell, depth, "expanded archive limit reached");
    }
    result
}

fn extract_zip_with_limit(
    bytes: &[u8],
    limit: usize,
    file_limit: usize,
    platform: HostPlatform,
) -> Result<Vec<(String, Vec<u8>)>, ArchiveError> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))?;
    let mut files = Vec::new();
    let mut total = 0usize;
    for index in 0..archive.len() {
        let mut file = archive.by_index(index)?;
        if file.is_dir() {
            continue;
        }
        let Some(path) = file.enclosed_name().map(std::path::Path::to_path_buf) else {
            continue;
        };
        if files.len() >= file_limit {
            return Err(ArchiveError::Limit);
        }
        let mut contents = Vec::new();
        let mut buffer = [0; 8192];
        loop {
            let count = file.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            if count > limit.saturating_sub(total) {
                return Err(ArchiveError::Limit);
            }
            contents
                .try_reserve(count)
                .map_err(|_| ArchiveError::Allocation)?;
            contents.extend_from_slice(&buffer[..count]);
            total += count;
        }
        files.try_reserve(1).map_err(|_| ArchiveError::Allocation)?;
        let name = path.to_string_lossy();
        let name = if platform == HostPlatform::Windows {
            name.replace('/', "\\")
        } else {
            name.into_owned()
        };
        files.push((name, contents));
    }
    Ok(files)
}

pub(crate) fn archive_output_path(
    destination: &str,
    entry: &str,
    platform: HostPlatform,
) -> String {
    if platform == HostPlatform::Windows {
        format!(
            "{}\\{}",
            destination.trim_end_matches(['\\', '/']),
            entry.trim_start_matches(['\\', '/'])
        )
    } else {
        format!(
            "{}/{}",
            destination.trim_end_matches('/'),
            entry.trim_start_matches('/')
        )
    }
}

pub(crate) fn create_zip(name: &str, bytes: &[u8]) -> Result<Vec<u8>, ArchiveError> {
    let mut output = Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut output);
        writer.start_file(name, FileOptions::default())?;
        writer.write_all(bytes)?;
        writer.finish()?;
    }
    Ok(output.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zip_round_trip_is_deterministic() {
        let archive = create_zip("safe.txt", b"safe").unwrap();
        let files = extract_zip_with_limit(&archive, 4, 1, HostPlatform::Windows).unwrap();

        assert_eq!(files, vec![("safe.txt".into(), b"safe".to_vec())]);
        assert!(matches!(
            extract_zip_with_limit(&archive, 3, 1, HostPlatform::Windows),
            Err(ArchiveError::Limit)
        ));
        assert!(matches!(
            extract_zip_with_limit(&archive, 4, 0, HostPlatform::Windows),
            Err(ArchiveError::Limit)
        ));
    }
}
