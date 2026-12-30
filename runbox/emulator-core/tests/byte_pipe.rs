use emulator_core::memory::MemoryBudget;
use emulator_core::pipe::{byte_pipe, PipeError, PipeRead, PipeWrite};

#[test]
fn bounded_pipe_streams_bytes_with_backpressure_and_eof() {
    let budget = MemoryBudget::new(Some(4));
    let (reader, writer) = byte_pipe(3, Some(&budget)).unwrap();
    let writer_clone = writer.clone();
    let mut buffer = [0; 4];

    assert_eq!(reader.try_read(&mut buffer), PipeRead::Pending);
    assert_eq!(writer.try_write(b"a\0bc").unwrap(), PipeWrite::Written(3));
    assert_eq!(budget.used(), 3);
    assert_eq!(writer.try_write(b"d").unwrap(), PipeWrite::Pending);
    assert_eq!(reader.try_read(&mut buffer[..2]), PipeRead::Data(2));
    assert_eq!(&buffer[..2], b"a\0");
    assert_eq!(budget.used(), 1);
    assert_eq!(writer.try_write(b"de").unwrap(), PipeWrite::Written(2));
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
    assert_eq!(writer.try_write(b"abc").unwrap(), PipeWrite::Written(3));
    drop(reader);
    assert_eq!(budget.used(), 3);
    drop(other_reader);
    assert_eq!(budget.used(), 0);
    assert_eq!(writer.try_write(b"x").unwrap(), PipeWrite::Broken);
}

#[test]
fn pipe_memory_contention_is_recoverable_without_losing_data() {
    let budget = MemoryBudget::new(Some(4));
    let external = budget.reserve(2).unwrap();
    let (reader, writer) = byte_pipe(4, Some(&budget)).unwrap();
    assert_eq!(writer.try_write(b"ab").unwrap(), PipeWrite::Written(2));
    assert_eq!(writer.try_write(b"c"), Err(PipeError::MemoryLimit));
    drop(external);
    assert_eq!(writer.try_write(b"cd").unwrap(), PipeWrite::Written(2));
    let mut data = [0; 4];
    assert_eq!(reader.try_read(&mut data), PipeRead::Data(4));
    assert_eq!(&data, b"abcd");
    assert_eq!(budget.used(), 0);
    assert_eq!(byte_pipe(0, None).unwrap_err(), PipeError::InvalidCapacity);
}
