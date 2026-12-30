use super::*;
use emulator_core::{AnalysisLimits, VirtualHost};

#[test]
fn text_file_streams_advance_independently_across_reads_and_writes() {
    let mut runtime = Runtime::default();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\test.txt", b"old").unwrap();
    let file = call_fso(
        &mut runtime,
        "opentextfile",
        &[Value::String(r"C:\test.txt".into()), Value::Number(2.0)],
        &mut host,
        0,
    )
    .unwrap();
    let Value::Com(ref writer_reference) = file else {
        panic!("expected stream")
    };
    let writer = writer_reference.id;
    call(
        &mut runtime,
        writer,
        "write",
        &[Value::String("one".into())],
        &mut host,
        0,
    )
    .unwrap();
    call(
        &mut runtime,
        writer,
        "writeline",
        &[Value::String("two".into())],
        &mut host,
        0,
    )
    .unwrap();
    assert_eq!(
        host.virtual_file(r"C:\test.txt"),
        Some(b"onetwo\r\n".as_slice())
    );
    let file = call_fso(
        &mut runtime,
        "opentextfile",
        &[Value::String(r"C:\test.txt".into()), Value::Number(1.0)],
        &mut host,
        0,
    )
    .unwrap();
    let Value::Com(ref reader_reference) = file else {
        panic!("expected stream")
    };
    let reader = reader_reference.id;
    assert_eq!(
        call(&mut runtime, reader, "readline", &[], &mut host, 0).unwrap(),
        Value::String("onetwo".into())
    );
    assert_eq!(
        call(&mut runtime, reader, "readall", &[], &mut host, 0).unwrap(),
        Value::String(String::new())
    );
    let file = call_fso(
        &mut runtime,
        "opentextfile",
        &[Value::String(r"C:\test.txt".into()), Value::Number(1.0)],
        &mut host,
        0,
    )
    .unwrap();
    let Value::Com(ref other_reader_reference) = file else {
        panic!("expected stream")
    };
    let other_reader = other_reader_reference.id;
    assert_eq!(
        call(&mut runtime, other_reader, "readall", &[], &mut host, 0).unwrap(),
        Value::String("onetwo\r\n".into())
    );
    assert_eq!(
        call(&mut runtime, other_reader, "readall", &[], &mut host, 0).unwrap(),
        Value::String(String::new())
    );
    call(&mut runtime, reader, "close", &[], &mut host, 0).unwrap();
    assert!(call(&mut runtime, reader, "readall", &[], &mut host, 0).is_err());
}

#[test]
fn text_file_writers_keep_independent_positions_and_reject_large_writes() {
    let mut runtime = Runtime::default();
    let mut host = VirtualHost::new(AnalysisLimits {
        max_artifact_bytes: 3,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\test", b"").unwrap();
    for _ in 0..2 {
        call_fso(
            &mut runtime,
            "opentextfile",
            &[Value::String(r"C:\test".into()), Value::Number(2.0)],
            &mut host,
            0,
        )
        .unwrap();
    }
    call(
        &mut runtime,
        0,
        "write",
        &[Value::String("abc".into())],
        &mut host,
        0,
    )
    .unwrap();
    call(
        &mut runtime,
        1,
        "write",
        &[Value::String("z".into())],
        &mut host,
        0,
    )
    .unwrap();
    assert_eq!(host.virtual_file(r"C:\test"), Some(b"zbc".as_slice()));
    assert!(call(
        &mut runtime,
        0,
        "write",
        &[Value::String("d".into())],
        &mut host,
        0
    )
    .is_err());
    assert_eq!(host.virtual_file(r"C:\test"), Some(b"zbc".as_slice()));
}

#[test]
fn oversized_positioned_write_records_the_host_limit() {
    let mut runtime = Runtime::default();
    let mut host = VirtualHost::new(AnalysisLimits {
        max_artifact_bytes: 3,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\test", b"").unwrap();
    for _ in 0..2 {
        call_fso(
            &mut runtime,
            "opentextfile",
            &[Value::String(r"C:\test".into()), Value::Number(2.0)],
            &mut host,
            0,
        )
        .unwrap();
    }
    call(
        &mut runtime,
        0,
        "write",
        &[Value::String("abc".into())],
        &mut host,
        0,
    )
    .unwrap();
    assert!(call(
        &mut runtime,
        1,
        "write",
        &[Value::String("long".into())],
        &mut host,
        0
    )
    .is_err());
    assert_eq!(host.virtual_file(r"C:\test"), Some(b"abc".as_slice()));
    assert!(host.snapshot().limits_reached > 0);
}

#[test]
fn text_file_end_of_stream_tracks_the_current_file_length() {
    let mut runtime = Runtime::default();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\test", b"one").unwrap();
    let file = call_fso(
        &mut runtime,
        "opentextfile",
        &[Value::String(r"C:\test".into()), Value::Number(1.0)],
        &mut host,
        0,
    )
    .unwrap();
    let Value::Com(ref reader_reference) = file else {
        panic!("expected stream")
    };
    let reader = reader_reference.id;
    assert_eq!(
        get(&runtime, reader, "atendofstream", &mut host, 0).unwrap(),
        Value::Bool(false)
    );
    call(&mut runtime, reader, "readall", &[], &mut host, 0).unwrap();
    assert_eq!(
        get(&runtime, reader, "atendofstream", &mut host, 0).unwrap(),
        Value::Bool(true)
    );
    host.write_file(r"C:\test", b"two", true, runtime.engine(), 0)
        .unwrap();
    assert_eq!(
        get(&runtime, reader, "atendofstream", &mut host, 0).unwrap(),
        Value::Bool(false)
    );
}

#[test]
fn text_file_read_and_skip_line_advance_the_cursor() {
    let mut runtime = Runtime::default();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\test", "héllo\r\nnext".as_bytes())
        .unwrap();
    let file = call_fso(
        &mut runtime,
        "opentextfile",
        &[Value::String(r"C:\test".into()), Value::Number(1.0)],
        &mut host,
        0,
    )
    .unwrap();
    let Value::Com(ref reader_reference) = file else {
        panic!("expected stream")
    };
    let reader = reader_reference.id;
    assert_eq!(
        call(
            &mut runtime,
            reader,
            "read",
            &[Value::Number(2.0)],
            &mut host,
            0
        )
        .unwrap(),
        Value::String("hé".into())
    );
    call(&mut runtime, reader, "skipline", &[], &mut host, 0).unwrap();
    assert_eq!(
        call(&mut runtime, reader, "readall", &[], &mut host, 0).unwrap(),
        Value::String("next".into())
    );
    host.add_virtual_file(r"C:\invalid", b"a\xff\xfez").unwrap();
    let file = call_fso(
        &mut runtime,
        "opentextfile",
        &[Value::String(r"C:\invalid".into()), Value::Number(1.0)],
        &mut host,
        0,
    )
    .unwrap();
    let Value::Com(ref reader_reference) = file else {
        panic!("expected stream")
    };
    let reader = reader_reference.id;
    assert_eq!(
        call(
            &mut runtime,
            reader,
            "read",
            &[Value::Number(2.0)],
            &mut host,
            0
        )
        .unwrap(),
        Value::String("a\u{fffd}".into())
    );
    assert_eq!(
        call(&mut runtime, reader, "readall", &[], &mut host, 0).unwrap(),
        Value::String("\u{fffd}z".into())
    );
}

#[test]
fn open_text_file_honors_the_create_argument() {
    let mut runtime = Runtime::default();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let path = Value::String(r"C:\missing".into());
    assert!(call_fso(&mut runtime, "opentextfile", &[path.clone()], &mut host, 0).is_err());
    assert!(call_fso(
        &mut runtime,
        "opentextfile",
        &[path.clone(), Value::Number(2.0)],
        &mut host,
        0,
    )
    .is_err());
    assert!(call_fso(
        &mut runtime,
        "opentextfile",
        &[path.clone(), Value::Number(8.0)],
        &mut host,
        0,
    )
    .is_err());
    assert!(host.virtual_file(r"C:\missing").is_none());
    call_fso(
        &mut runtime,
        "opentextfile",
        &[path, Value::Number(1.0), Value::Bool(true)],
        &mut host,
        0,
    )
    .unwrap();
    assert_eq!(host.virtual_file(r"C:\missing"), Some(b"".as_slice()));
}

#[test]
fn process_stream_sequential_reads_keep_cursor_and_output() {
    let mut runtime = Runtime::default();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let lines: Vec<_> = (0..2_048)
        .map(|index| format!("{index:04}-{}", "x".repeat(128)))
        .collect();
    runtime.com_objects.push(ComObject::ProcessStream {
        lines: lines.clone(),
        cursor: 0,
    });
    for expected in lines.iter().take(2_045) {
        assert_eq!(
            call(&mut runtime, 0, "readline", &[], &mut host, 0).unwrap(),
            Value::String(expected.clone())
        );
    }
    assert_eq!(
        get(&runtime, 0, "atendofstream", &mut host, 0).unwrap(),
        Value::Bool(false)
    );
    call(&mut runtime, 0, "skipline", &[], &mut host, 0).unwrap();
    assert_eq!(
        call(&mut runtime, 0, "readall", &[], &mut host, 0).unwrap(),
        Value::String(lines[2_046..].join("\r\n"))
    );
    assert_eq!(
        get(&runtime, 0, "atendofstream", &mut host, 0).unwrap(),
        Value::Bool(true)
    );
    assert_eq!(
        call(&mut runtime, 0, "readline", &[], &mut host, 0).unwrap(),
        Value::String(String::new())
    );
}
