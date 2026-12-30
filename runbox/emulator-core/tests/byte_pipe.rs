use emulator_core::memory::MemoryBudget;
use emulator_core::pipe::{byte_pipe, PipeError, PipeRead, PipeWrite};
use emulator_core::{AnalysisLimits, Engine, Host, HostError, VirtualHost};

#[test]
fn bounded_pipe_streams_bytes_with_backpressure_and_eof() {
    let budget = MemoryBudget::new(Some(4));
    let (reader, writer) = byte_pipe(3, Some(&budget)).unwrap();
    let writer_clone = writer.clone();
    let mut buffer = [0; 4];

    assert_eq!(reader.try_read(&mut buffer), PipeRead::Pending);
    assert_eq!(writer.try_write(b"a\0bc"), PipeWrite::Written(3));
    assert_eq!(budget.used(), 3);
    assert_eq!(writer.try_write(b"d"), PipeWrite::Pending);
    assert_eq!(reader.try_read(&mut buffer[..2]), PipeRead::Data(2));
    assert_eq!(&buffer[..2], b"a\0");
    assert_eq!(budget.used(), 3);
    assert_eq!(writer.try_write(b"de"), PipeWrite::Written(2));
    drop(writer);
    assert_eq!(reader.try_read(&mut buffer), PipeRead::Data(3));
    assert_eq!(&buffer[..3], b"bde");
    assert_eq!(reader.try_read(&mut buffer), PipeRead::Pending);
    drop(writer_clone);
    assert_eq!(reader.try_read(&mut buffer), PipeRead::Eof);
    assert_eq!(budget.used(), 0);
}

#[test]
fn last_reader_drop_discards_buffer_and_writers_observe_broken_pipe() {
    let budget = MemoryBudget::new(Some(8));
    let (reader, writer) = byte_pipe(8, Some(&budget)).unwrap();
    let other_reader = reader.clone();
    assert_eq!(writer.try_write(b"abc"), PipeWrite::Written(3));
    drop(reader);
    assert_eq!(budget.used(), 8);
    drop(other_reader);
    assert_eq!(budget.used(), 0);
    assert_eq!(writer.try_write(b"x"), PipeWrite::Broken);
}

#[test]
fn pipe_memory_contention_is_recoverable_without_losing_data() {
    let budget = MemoryBudget::new(Some(4));
    let external = budget.reserve(2).unwrap();
    assert_eq!(
        byte_pipe(4, Some(&budget)).unwrap_err(),
        PipeError::MemoryLimit
    );
    drop(external);
    let (reader, writer) = byte_pipe(4, Some(&budget)).unwrap();
    assert_eq!(writer.try_write(b"abcd"), PipeWrite::Written(4));
    let mut data = [0; 4];
    assert_eq!(reader.try_read(&mut data), PipeRead::Data(4));
    assert_eq!(&data, b"abcd");
    assert_eq!(budget.used(), 4);
    drop(writer);
    assert_eq!(budget.used(), 0);
    assert_eq!(byte_pipe(0, None).unwrap_err(), PipeError::InvalidCapacity);
}

#[test]
fn pipe_allocation_remains_accounted_after_partial_consumption() {
    let budget = MemoryBudget::new(Some(4));
    let (reader, writer) = byte_pipe(4, Some(&budget)).unwrap();
    assert_eq!(budget.used(), 4);
    assert_eq!(writer.try_write(b"abcd"), PipeWrite::Written(4));
    let mut data = [0; 3];
    assert_eq!(reader.try_read(&mut data), PipeRead::Data(3));
    assert_eq!(budget.used(), 4);
    assert!(budget.reserve(1).is_err());
    drop(reader);
    assert_eq!(budget.used(), 0);
}

#[test]
fn host_pipes_obey_profile_and_shared_memory_limits() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_pipe_buffer_bytes: 4,
        max_accounted_memory_bytes: Some(4),
        ..AnalysisLimits::default()
    });
    assert!(matches!(
        host.create_pipe(5, Engine::Bash, 0),
        Err(HostError::PipeLimit)
    ));
    assert!(matches!(
        host.create_pipe(0, Engine::Bash, 0),
        Err(HostError::PipeLimit)
    ));
    let (reader, writer) = host.create_pipe(4, Engine::Bash, 0).unwrap();
    assert!(matches!(
        host.create_pipe(1, Engine::Bash, 0),
        Err(HostError::MemoryLimit)
    ));
    assert_eq!(writer.try_write(b"data"), PipeWrite::Written(4));
    drop(reader);
    assert!(host.create_pipe(4, Engine::Bash, 0).is_ok());
    assert_eq!(host.snapshot().limits_reached, 3);
}
