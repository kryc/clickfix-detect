use emulator_core::memory::{MemoryBudget, MemoryReservation};
use emulator_core::{Engine, Host, HostError, HostPlatform};
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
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

pub(crate) fn read_archive_file(
    host: &mut dyn Host,
    path: &str,
    depth: usize,
) -> Result<Option<Vec<u8>>, HostError> {
    match host.try_read_file(path, Engine::PowerShell, depth) {
        Err(HostError::AccessDenied | HostError::IsDirectory | HostError::NotDirectory) => Ok(None),
        result => result,
    }
}

pub(crate) fn extract_zip(
    bytes: &[u8],
    host: &mut dyn Host,
    depth: usize,
) -> Result<ExtractedArchive, ArchiveError> {
    let result = extract_zip_with_limit(
        bytes,
        host.limits().max_total_virtual_file_bytes,
        host.limits().max_virtual_files,
        host.platform(),
        host.memory_budget(),
    );
    if matches!(result, Err(ArchiveError::Limit | ArchiveError::Allocation)) {
        host.record_resource_limit(Engine::PowerShell, depth, "expanded archive limit reached");
    }
    result
}

pub(crate) struct ExtractedArchive {
    files: Vec<(String, Vec<u8>)>,
    reservation: Option<MemoryReservation>,
}

pub(crate) struct ExtractedArchiveIter {
    files: std::vec::IntoIter<(String, Vec<u8>)>,
    _reservation: Option<MemoryReservation>,
}

impl IntoIterator for ExtractedArchive {
    type Item = (String, Vec<u8>);
    type IntoIter = ExtractedArchiveIter;

    fn into_iter(self) -> Self::IntoIter {
        ExtractedArchiveIter {
            files: self.files.into_iter(),
            _reservation: self.reservation,
        }
    }
}

impl Iterator for ExtractedArchiveIter {
    type Item = (String, Vec<u8>);

    fn next(&mut self) -> Option<Self::Item> {
        self.files.next()
    }
}

fn extract_zip_with_limit(
    bytes: &[u8],
    limit: usize,
    file_limit: usize,
    platform: HostPlatform,
    budget: Option<&MemoryBudget>,
) -> Result<ExtractedArchive, ArchiveError> {
    let mut reservation = budget
        .map(|budget| budget.reserve(bytes.len()))
        .transpose()
        .map_err(|_| ArchiveError::Limit)?;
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
            if let Some(reservation) = &mut reservation {
                reservation.grow(count).map_err(|_| ArchiveError::Limit)?;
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
    Ok(ExtractedArchive { files, reservation })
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

#[derive(Debug, Error)]
enum ZipBufferError {
    #[error("ZIP staging memory limit reached")]
    Limit,
    #[error("unable to allocate ZIP staging buffer")]
    Allocation,
}

struct ZipBuffer {
    output: Cursor<Vec<u8>>,
    reservation: Option<MemoryReservation>,
    discard: bool,
}

impl ZipBuffer {
    fn fail(&mut self, error: ZipBufferError) -> io::Error {
        // ZipWriter retries finalization on drop after a write error.
        self.discard = true;
        io::Error::other(error)
    }
}

impl Write for ZipBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.discard {
            if let Some(position) = self.output.position().checked_add(bytes.len() as u64) {
                self.output.set_position(position);
            }
            return Ok(bytes.len());
        }
        let Ok(position) = usize::try_from(self.output.position()) else {
            return Err(self.fail(ZipBufferError::Limit));
        };
        let Some(end) = position.checked_add(bytes.len()) else {
            return Err(self.fail(ZipBufferError::Limit));
        };
        let additional = end.saturating_sub(self.output.get_ref().len());
        if let Some(reservation) = &mut self.reservation {
            if reservation.grow(additional).is_err() {
                return Err(self.fail(ZipBufferError::Limit));
            }
        }
        if self.output.get_mut().try_reserve_exact(additional).is_err() {
            return Err(self.fail(ZipBufferError::Allocation));
        }
        self.output.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

impl Seek for ZipBuffer {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.output.seek(position)
    }
}

fn zip_io_error(error: io::Error) -> ArchiveError {
    match error
        .get_ref()
        .and_then(|error| error.downcast_ref::<ZipBufferError>())
    {
        Some(ZipBufferError::Limit) => ArchiveError::Limit,
        Some(ZipBufferError::Allocation) => ArchiveError::Allocation,
        None => ArchiveError::Io(error),
    }
}

fn zip_write_error(error: zip::result::ZipError) -> ArchiveError {
    match error {
        zip::result::ZipError::Io(error) => zip_io_error(error),
        error => ArchiveError::Zip(error),
    }
}

pub(crate) fn create_zip(
    name: &str,
    bytes: &[u8],
    budget: Option<&MemoryBudget>,
) -> Result<(Vec<u8>, Option<MemoryReservation>), ArchiveError> {
    let reservation = budget
        .map(|budget| budget.reserve(bytes.len()))
        .transpose()
        .map_err(|_| ArchiveError::Limit)?;
    let output = ZipBuffer {
        output: Cursor::new(Vec::new()),
        reservation,
        discard: false,
    };
    let mut writer = zip::ZipWriter::new(output);
    writer
        .start_file(name, FileOptions::default())
        .map_err(zip_write_error)?;
    writer.write_all(bytes).map_err(zip_io_error)?;
    let output = writer.finish().map_err(zip_write_error)?;
    if output.discard {
        return Err(ArchiveError::Limit);
    }
    Ok((output.output.into_inner(), output.reservation))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zip_buffer_accounts_growth_but_not_overwrites() {
        let budget = MemoryBudget::new(Some(5));
        let held = budget.reserve(2).unwrap();
        let mut output = ZipBuffer {
            output: Cursor::new(Vec::new()),
            reservation: Some(budget.reserve(0).unwrap()),
            discard: false,
        };
        output.write_all(b"abc").unwrap();
        output.seek(SeekFrom::Start(0)).unwrap();
        output.write_all(b"z").unwrap();
        assert_eq!(output.output.get_ref(), b"zbc");
        assert_eq!(budget.used(), 5);
        output.seek(SeekFrom::End(0)).unwrap();
        assert!(output.write_all(b"x").is_err());
        assert_eq!(budget.used(), 5);
        output.write_all(b"discarded").unwrap();
        assert_eq!(output.output.get_ref(), b"zbc");
        drop(output);
        assert_eq!(budget.used(), 2);
        drop(held);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn zip_input_and_extracted_files_share_memory_budget() {
        let contents = vec![b'a'; 9_000];
        let (archive, _reservation) = create_zip("data.txt", &contents, None).unwrap();
        let total = archive.len() + contents.len();
        let budget = MemoryBudget::new(Some(total - 1));
        assert!(matches!(
            extract_zip_with_limit(
                &archive,
                contents.len(),
                1,
                HostPlatform::Windows,
                Some(&budget)
            ),
            Err(ArchiveError::Limit)
        ));
        assert_eq!(budget.used(), 0);

        let budget = MemoryBudget::new(Some(total));
        let files = extract_zip_with_limit(
            &archive,
            contents.len(),
            1,
            HostPlatform::Windows,
            Some(&budget),
        )
        .unwrap();
        assert_eq!(budget.used(), total);
        assert_eq!(
            files.into_iter().collect::<Vec<_>>(),
            vec![("data.txt".into(), contents)]
        );
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn zip_round_trip_is_deterministic() {
        let (archive, _reservation) = create_zip("safe.txt", b"safe", None).unwrap();
        let files = extract_zip_with_limit(&archive, 4, 1, HostPlatform::Windows, None).unwrap();

        assert_eq!(
            files.into_iter().collect::<Vec<_>>(),
            vec![("safe.txt".into(), b"safe".to_vec())]
        );
        assert!(matches!(
            extract_zip_with_limit(&archive, 3, 1, HostPlatform::Windows, None),
            Err(ArchiveError::Limit)
        ));
        assert!(matches!(
            extract_zip_with_limit(&archive, 4, 0, HostPlatform::Windows, None),
            Err(ArchiveError::Limit)
        ));
    }
}
