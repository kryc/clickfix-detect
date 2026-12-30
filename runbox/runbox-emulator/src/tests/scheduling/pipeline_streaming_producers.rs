use super::*;

#[test]
fn text_tool_producers_stream_before_their_group_finishes() {
    for (command, first_output) in [
        ("grep aa /tmp/input", &b"aa\n"[..]),
        ("head -c 3 /tmp/input", &b"aa\n"[..]),
        ("tail -n 1 /tmp/input", &b"bb\n"[..]),
        ("sort /tmp/input", &b"aa\nbb\n"[..]),
        ("uniq /tmp/input", &b"aa\nbb\n"[..]),
        ("wc -c /tmp/input", &b"6 /tmp/input\n"[..]),
    ] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/input", b"aa\nbb\n")
            .unwrap();
        runbox
            .process_intent(scheduled_bash(&format!(
                "{{ {command}; printf Z; }} | cat > /tmp/streamed"
            )))
            .unwrap();
        assert!(runbox
            .run_next_process_slice()
            .unwrap()
            .unwrap()
            .result
            .is_none());
        assert_eq!(
            runbox.host().virtual_file("/tmp/streamed"),
            Some(first_output),
            "{command}"
        );
        while runbox.run_next_process_slice().unwrap().is_some() {}
        let mut expected = first_output.to_vec();
        expected.push(b'Z');
        assert_eq!(
            runbox.host().virtual_file("/tmp/streamed"),
            Some(&*expected)
        );
    }
}

#[test]
fn file_utility_producers_stream_before_their_group_finishes() {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(b"a\0bc").unwrap();
    let compressed = encoder.finish().unwrap();
    for command in [
        "base64 /tmp/input",
        "gzip -d /tmp/compressed",
        "gunzip /tmp/compressed",
        "ls /tmp/input",
        "tee /tmp/copied",
        "type echo",
    ] {
        let make_runbox = || {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
            runbox
                .host_mut()
                .add_virtual_file("/tmp/input", b"a\0bc")
                .unwrap();
            runbox
                .host_mut()
                .add_virtual_file("/tmp/compressed", &compressed)
                .unwrap();
            runbox
        };
        let mut direct = make_runbox();
        let mut direct_intent = scheduled_bash(command);
        direct_intent.stdin = b"a\0bc".to_vec();
        let direct_result = direct.process_request(direct_intent).unwrap().unwrap();
        assert_eq!(direct_result.exit_code, 0, "{command}");
        assert!(!direct_result.stdout.is_empty(), "{command}");

        let mut runbox = make_runbox();
        let mut intent =
            scheduled_bash(&format!("{{ {command}; printf Z; }} | cat > /tmp/streamed"));
        intent.stdin = b"a\0bc".to_vec();
        runbox.process_intent(intent).unwrap();
        assert!(runbox
            .run_next_process_slice()
            .unwrap()
            .unwrap()
            .result
            .is_none());
        assert_eq!(
            runbox.host().virtual_file("/tmp/streamed"),
            Some(direct_result.stdout.as_slice()),
            "{command}"
        );
        while runbox.run_next_process_slice().unwrap().is_some() {}
        let mut expected = direct_result.stdout;
        expected.push(b'Z');
        assert_eq!(
            runbox.host().virtual_file("/tmp/streamed"),
            Some(&*expected)
        );
        if command.starts_with("tee ") {
            assert_eq!(
                runbox.host().virtual_file("/tmp/copied"),
                Some(&b"a\0bc"[..])
            );
        }
    }
}

#[test]
fn mutating_builtin_group_streams_and_preserves_virtual_filesystem_effects() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 1,
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash(
            "{ printf A; mkdir /tmp/work; touch /tmp/work/a; cp /tmp/work/a /tmp/work/b; mv /tmp/work/b /tmp/work/c; ln /tmp/work/c /tmp/work/d; chmod 600 /tmp/work/d; rm /tmp/work/c; printf B; } | cat > /tmp/streamed",
        ))
        .unwrap();
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    assert_eq!(runbox.host().virtual_file("/tmp/streamed"), Some(&b"A"[..]));
    assert!(!runbox.host().directory_exists("/tmp/work"));
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"AB"[..])
    );
    assert_eq!(runbox.host().virtual_file("/tmp/work/a"), Some(&b""[..]));
    assert_eq!(runbox.host().virtual_file("/tmp/work/c"), None);
    assert_eq!(runbox.host().virtual_file("/tmp/work/d"), Some(&b""[..]));
    assert_eq!(runbox.host().virtual_file_mode("/tmp/work/d"), Some(0o600));
}

#[test]
fn mutating_builtin_pipeline_keeps_shell_state_isolated() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "x=outer; { unset x; x=inner; printf \"$x\"; } | cat; printf \":$x\"",
        ))
        .unwrap();
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"inner:outer");
    assert_eq!(result.exit_code, 0);
}

#[test]
fn pipeline_producer_assignments_stream_and_stay_isolated() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 1,
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash(
            "x=outer; { x=A; TMP=value printf \"$x\"; printf Z > /tmp/progress; x=B; printf \"$x\"; } | cat > /tmp/streamed; printf \"$x\"",
        ))
        .unwrap();
    let mut observed = false;
    let result = loop {
        let slice = runbox.run_next_process_slice().unwrap().unwrap();
        if let Some(result) = slice.result {
            break result;
        }
        if runbox.host().virtual_file("/tmp/streamed") == Some(&b"A"[..])
            && runbox.host().virtual_file("/tmp/progress").is_none()
        {
            observed = true;
        }
    };
    assert!(observed);
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"AB"[..])
    );
    assert_eq!(result.stdout, b"outer");
    assert_eq!(result.exit_code, 0);
}

#[test]
fn input_redirected_compound_producer_streams_and_restores_stdin() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 1,
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file("/tmp/input", b"A\nB\n")
        .unwrap();
    let mut intent = scheduled_bash(
        "{ read x; printf \"$x\"; printf Z > /tmp/progress; read x; printf \"$x\"; } < /tmp/input | cat > /tmp/streamed; read y; printf \"$y\"",
    );
    intent.stdin = b"parent\n".to_vec();
    runbox.process_intent(intent).unwrap();
    let mut observed = false;
    let result = loop {
        let slice = runbox.run_next_process_slice().unwrap().unwrap();
        if let Some(result) = slice.result {
            break result;
        }
        if runbox.host().virtual_file("/tmp/streamed") == Some(&b"A"[..])
            && runbox.host().virtual_file("/tmp/progress").is_none()
        {
            observed = true;
        }
    };
    assert!(observed);
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"AB"[..])
    );
    assert_eq!(result.stdout, b"parent");
    assert_eq!(result.stdin_consumed, Some(7));
    assert_eq!(result.exit_code, 0);
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
}

#[test]
fn stderr_redirected_group_producer_streams_stdout() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 1,
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash(
            "{ printf A; cat /tmp/missing; printf B; } 2> /tmp/errors | cat > /tmp/streamed",
        ))
        .unwrap();
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    assert_eq!(runbox.host().virtual_file("/tmp/streamed"), Some(&b"A"[..]));
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert!(result.stderr.is_empty());
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"AB"[..])
    );
    assert!(
        String::from_utf8_lossy(runbox.host().virtual_file("/tmp/errors").unwrap())
            .contains("No such file")
    );
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
}

#[test]
fn simple_text_tool_pipeline_streams_binary_output() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 2,
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file("/tmp/input", b"a\0bcdef")
        .unwrap();
    runbox
        .process_intent(scheduled_bash("head -c 4 /tmp/input | cat > /tmp/streamed"))
        .unwrap();
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"a\0"[..])
    );
    while runbox.run_next_process_slice().unwrap().is_some() {}
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"a\0bc"[..])
    );
    assert!(runbox.host().snapshot().causal_edges.iter().any(|edge| {
        edge.from
            == emulator_core::CausalEntity::VirtualFile {
                path: "/tmp/input".into(),
            }
            && edge.to
                == emulator_core::CausalEntity::VirtualFile {
                    path: "/tmp/streamed".into(),
                }
    }));
}

#[test]
fn shadowed_text_tool_keeps_buffered_pipeline_fallback() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "head() { printf custom; }; { head; printf Z; } | cat > /tmp/streamed",
        ))
        .unwrap();
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    assert_eq!(runbox.host().virtual_file("/tmp/streamed"), None);
    while runbox.run_next_process_slice().unwrap().is_some() {}
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"customZ"[..])
    );
}
