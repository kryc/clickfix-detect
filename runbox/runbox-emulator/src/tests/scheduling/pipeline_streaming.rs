use super::*;

#[test]
fn pipeline_cat_writes_before_the_producer_group_finishes() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 2,
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash(
            "{ printf A; printf BC; printf D; } | cat > /tmp/streamed",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(runbox.host().virtual_file("/tmp/streamed"), Some(&b"A"[..]));
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.exit_code, 0);
    assert!(result.stdout.is_empty());
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"ABCD"[..])
    );
}

#[test]
fn simple_builtin_pipeline_streams_over_multiple_slices() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 2,
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash("printf ABCDE | cat > /tmp/streamed"))
        .unwrap();
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"AB"[..])
    );
    while runbox.run_next_process_slice().unwrap().is_some() {}
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"ABCDE"[..])
    );
}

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
fn for_loop_pipeline_producers_stream_before_completion() {
    for (script, expected) in [
        (
            "for x in A B C; do printf \"$x\"; done | cat > /tmp/streamed",
            &b"ABC"[..],
        ),
        (
            "{ for x in A B C; do printf \"$x\"; done; printf Z; } | cat > /tmp/streamed",
            &b"ABCZ"[..],
        ),
        (
            "for x in A B; do for y in 1 2; do printf \"$x$y\"; done; done | cat > /tmp/streamed",
            &b"A1A2B1B2"[..],
        ),
    ] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_pipe_buffer_bytes: 1,
            ..AnalysisLimits::default()
        });
        runbox.process_intent(scheduled_bash(script)).unwrap();
        let mut observed_partial = false;
        loop {
            let slice = runbox.run_next_process_slice().unwrap().unwrap();
            if let Some(result) = slice.result {
                assert_eq!(result.exit_code, 0, "{script}");
                break;
            }
            if runbox
                .host()
                .virtual_file("/tmp/streamed")
                .is_some_and(|bytes| !bytes.is_empty() && bytes.len() < expected.len())
            {
                observed_partial = true;
            }
        }
        assert!(observed_partial, "{script}");
        assert_eq!(runbox.host().virtual_file("/tmp/streamed"), Some(expected));
        assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
    }
}

#[test]
fn loop_pipeline_keeps_output_and_shell_environment_isolated() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 1,
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash(
            "x=outer; for x in A B; do printf \"$x\"; done | cat; printf \":$x\"",
        ))
        .unwrap();
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"AB:outer");
    assert_eq!(result.exit_code, 0);
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn loop_pipeline_writes_before_later_iterations_run() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 1,
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash(
            "for x in A B C; do printf \"$x\"; printf \"$x\" >> /tmp/progress; done | cat > /tmp/streamed",
        ))
        .unwrap();
    loop {
        let slice = runbox.run_next_process_slice().unwrap().unwrap();
        assert!(slice.result.is_none());
        if runbox.host().virtual_file("/tmp/streamed") == Some(&b"A"[..]) {
            assert_ne!(
                runbox.host().virtual_file("/tmp/progress"),
                Some(&b"ABC"[..])
            );
            break;
        }
    }
    while runbox.run_next_process_slice().unwrap().is_some() {}
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"ABC"[..])
    );
}

#[test]
fn while_and_arithmetic_pipeline_producers_stream_between_iterations() {
    for (script, stdin, expected) in [
        (
            "while read x; do printf \"$x\"; printf \"$x\" >> /tmp/progress; done | cat > /tmp/streamed",
            &b"A\nB\nC\n"[..],
            &b"ABC"[..],
        ),
        (
            "for ((i=0; i<3; i++)); do printf \"$i\"; printf \"$i\" >> /tmp/progress; done | cat > /tmp/streamed",
            &b""[..],
            &b"012"[..],
        ),
    ] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_pipe_buffer_bytes: 1,
            ..AnalysisLimits::default()
        });
        let mut intent = scheduled_bash(script);
        intent.stdin = stdin.to_vec();
        runbox.process_intent(intent).unwrap();
        let mut observed_partial = false;
        loop {
            let slice = runbox.run_next_process_slice().unwrap().unwrap();
            if let Some(result) = slice.result {
                assert_eq!(result.exit_code, 0, "{script}");
                break;
            }
            if runbox.host().virtual_file("/tmp/streamed") == Some(&expected[..1])
                && runbox.host().virtual_file("/tmp/progress") != Some(expected)
            {
                observed_partial = true;
            }
        }
        assert!(observed_partial, "{script}");
        assert_eq!(runbox.host().virtual_file("/tmp/streamed"), Some(expected));
    }
}

#[test]
fn loop_control_pipeline_producers_stream_incrementally() {
    for (script, expected) in [
        (
            "for x in A B; do printf \"$x\"; continue; printf wrong; done | cat > /tmp/streamed",
            &b"AB"[..],
        ),
        (
            "for x in A B; do printf \"$x\"; break; done | cat > /tmp/streamed",
            &b"A"[..],
        ),
    ] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_pipe_buffer_bytes: 1,
            ..AnalysisLimits::default()
        });
        runbox.process_intent(scheduled_bash(script)).unwrap();
        let mut observed = false;
        loop {
            let slice = runbox.run_next_process_slice().unwrap().unwrap();
            if let Some(result) = slice.result {
                assert_eq!(result.exit_code, 0, "{script}");
                break;
            }
            if runbox.host().virtual_file("/tmp/streamed") == Some(&b"A"[..]) {
                observed = true;
            }
        }
        assert!(observed, "{script}");
        assert_eq!(runbox.host().virtual_file("/tmp/streamed"), Some(expected));
    }
}

#[test]
fn nested_loop_control_preserves_input_and_output() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 1,
        ..AnalysisLimits::default()
    });
    let mut intent = scheduled_bash(
        "while read x; do if test \"$x\" = B; then break; fi; printf \"$x\"; done | cat",
    );
    intent.stdin = b"A\nB\nC\n".to_vec();
    runbox.process_intent(intent).unwrap();
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"A");
    assert_eq!(result.stdin_consumed, Some(4));
    assert_eq!(result.exit_code, 0);
}

#[test]
fn streamed_loop_conditions_preserve_output_and_stdin_consumption() {
    for (script, stdin, expected) in [
        (
            "while { printf C; read x; }; do printf \"$x\"; done | cat",
            &b"A\nB\n"[..],
            &b"CACBC"[..],
        ),
        (
            "x=start; until test \"$x\" = end; do read x; printf \"$x\"; done | cat",
            &b"A\nend\n"[..],
            &b"Aend"[..],
        ),
    ] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_pipe_buffer_bytes: 1,
            ..AnalysisLimits::default()
        });
        let mut intent = scheduled_bash(script);
        intent.stdin = stdin.to_vec();
        runbox.process_intent(intent).unwrap();
        let result = loop {
            if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
                break result;
            }
        };
        assert_eq!(result.stdout, expected, "{script}");
        assert_eq!(result.stdin_consumed, Some(stdin.len()), "{script}");
        assert_eq!(result.exit_code, 0, "{script}");
        assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn conditional_pipeline_producers_stream_before_branch_finishes() {
    for (script, first, expected) in [
        (
            "if { printf C; true; }; then printf A; printf Z > /tmp/progress; else printf no; fi | cat > /tmp/streamed",
            &b"C"[..],
            &b"CA"[..],
        ),
        (
            "case x in x) printf A; printf Z > /tmp/progress;; *) printf no;; esac | cat > /tmp/streamed",
            &b"A"[..],
            &b"A"[..],
        ),
    ] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_pipe_buffer_bytes: 1,
            ..AnalysisLimits::default()
        });
        runbox.process_intent(scheduled_bash(script)).unwrap();
        let mut observed_partial = false;
        loop {
            let slice = runbox.run_next_process_slice().unwrap().unwrap();
            if let Some(result) = slice.result {
                assert_eq!(result.exit_code, 0, "{script}");
                break;
            }
            if runbox.host().virtual_file("/tmp/streamed") == Some(first)
                && runbox.host().virtual_file("/tmp/progress").is_none()
            {
                observed_partial = true;
            }
        }
        assert!(observed_partial, "{script}");
        assert_eq!(runbox.host().virtual_file("/tmp/streamed"), Some(expected));
    }
}

#[test]
fn arithmetic_and_conditional_expressions_allow_streaming() {
    for (script, first, expected) in [
        (
            "i=0; while ((i<3)); do printf \"$i\"; ((i++)); printf \"$i\" >> /tmp/progress; done | cat > /tmp/streamed",
            &b"0"[..],
            &b"012"[..],
        ),
        (
            "for x in A B; do if [[ \"$x\" == A ]]; then printf \"$x\"; fi; printf \"$x\" >> /tmp/progress; done | cat > /tmp/streamed",
            &b"A"[..],
            &b"A"[..],
        ),
    ] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_pipe_buffer_bytes: 1,
            ..AnalysisLimits::default()
        });
        runbox.process_intent(scheduled_bash(script)).unwrap();
        let mut observed = false;
        loop {
            let slice = runbox.run_next_process_slice().unwrap().unwrap();
            if let Some(result) = slice.result {
                assert_eq!(result.exit_code, 0, "{script}");
                break;
            }
            if runbox.host().virtual_file("/tmp/streamed") == Some(first)
                && runbox.host().virtual_file("/tmp/progress").is_none()
            {
                observed = true;
            }
        }
        assert!(observed, "{script}");
        assert_eq!(runbox.host().virtual_file("/tmp/streamed"), Some(expected));
    }
}

#[test]
fn interrupting_streamed_loop_releases_resources() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 1,
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash(
            "for x in A B C; do printf \"$x\"; done | cat > /tmp/streamed",
        ))
        .unwrap();
    loop {
        let slice = runbox.run_next_process_slice().unwrap().unwrap();
        assert!(slice.result.is_none());
        if runbox.host().virtual_file("/tmp/streamed") == Some(&b"A"[..]) {
            assert!(runbox.interrupt_suspended_process(slice.id).unwrap());
            break;
        }
    }
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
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

#[test]
fn unredirected_cat_pipeline_streams_and_returns_exact_output() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 2,
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file("/tmp/input", b"a\0bcdef")
        .unwrap();
    runbox
        .process_intent(scheduled_bash("cat /tmp/input | cat -"))
        .unwrap();
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"a\0bcdef");
    assert_eq!(result.exit_code, 0);
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn unredirected_cat_pipeline_releases_memory_on_budget_exhaustion() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 2,
        max_accounted_memory_bytes: Some(32),
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash("printf ABCDEFG | cat"))
        .unwrap();
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    assert!(matches!(
        runbox.run_next_process_slice(),
        Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
    ));
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn unredirected_cat_falls_back_when_only_buffered_input_fits() {
    let script = "printf hello | cat";
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(script.len() + 5),
        ..AnalysisLimits::default()
    });
    runbox.process_intent(scheduled_bash(script)).unwrap();
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"hello");
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
    assert_eq!(runbox.host().snapshot().limits_reached, 0);
}

#[test]
fn empty_unredirected_pipeline_runs_when_no_pipe_memory_is_available() {
    let script = "true | cat";
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(script.len()),
        ..AnalysisLimits::default()
    });
    runbox.process_intent(scheduled_bash(script)).unwrap();
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert!(result.stdout.is_empty());
    assert_eq!(result.exit_code, 0);
    assert_eq!(runbox.host().snapshot().limits_reached, 0);
}

#[test]
fn simple_cat_pipeline_streams_binary_stdin_and_reports_consumption() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 2,
        ..AnalysisLimits::default()
    });
    let mut intent = scheduled_bash("cat | cat - > /tmp/streamed");
    intent.stdin = b"a\0bcdef".to_vec();
    runbox.process_intent(intent).unwrap();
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
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdin_consumed, Some(7));
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"a\0bcdef"[..])
    );
}

#[test]
fn shadowed_producer_uses_buffered_pipeline_fallback() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "printf() { echo shadowed; }; printf A | cat > /tmp/streamed",
        ))
        .unwrap();
    while runbox.run_next_process_slice().unwrap().is_some() {}
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"shadowed\n"[..])
    );
}

#[test]
fn another_process_observes_streamed_pipeline_output_between_slices() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 2,
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash(
            "{ printf A; printf B; } | cat > /tmp/streamed",
        ))
        .unwrap();
    runbox
        .process_intent(scheduled_bash("cat /tmp/streamed > /tmp/seen"))
        .unwrap();
    let producer = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(producer.result.is_none());
    let observer = runbox.run_next_process_slice().unwrap().unwrap();
    assert_ne!(observer.id, producer.id);
    assert_eq!(observer.result.unwrap().exit_code, 0);
    assert_eq!(runbox.host().virtual_file("/tmp/seen"), Some(&b"A"[..]));
    while runbox.run_next_process_slice().unwrap().is_some() {}
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"AB"[..])
    );
}

#[test]
fn pipeline_cat_stdin_operand_streams_incrementally() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 2,
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash(
            "{ printf A; printf B; } | cat - > /tmp/streamed",
        ))
        .unwrap();
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    assert_eq!(runbox.host().virtual_file("/tmp/streamed"), Some(&b"A"[..]));
    while runbox.run_next_process_slice().unwrap().is_some() {}
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"AB"[..])
    );
    assert!(runbox.host().snapshot().trace.iter().any(|event| {
        event.message == "emulating Bash command cat"
            && event.data.get("arguments").map(String::as_str) == Some("-")
    }));
}

#[test]
fn streamed_pipeline_expands_its_destination_in_the_sink_stage() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            r#"{ printf A; printf B; } | cat > "${DEST:=/tmp/streamed}"; echo "$DEST""#,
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
    assert_eq!(result.stdout, b"\n");
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"AB"[..])
    );
}

#[test]
fn streamed_pipeline_expands_command_substitution_in_destination() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            r#"{ printf A; printf B; } | cat - > "$(printf /tmp/streamed)""#,
        ))
        .unwrap();
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    assert_eq!(runbox.host().virtual_file("/tmp/streamed"), Some(&b"A"[..]));
    while runbox.run_next_process_slice().unwrap().is_some() {}
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"AB"[..])
    );
}

#[test]
fn streamed_pipeline_destination_uses_launch_environment() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            r#"export DEST=/tmp/original; { export DEST=/tmp/changed; printf A; printf B; } | cat > "$DEST"; echo "$DEST""#,
        ))
        .unwrap();
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    assert_eq!(runbox.host().virtual_file("/tmp/original"), Some(&b""[..]));
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"/tmp/original\n");
    assert_eq!(
        runbox.host().virtual_file("/tmp/original"),
        Some(&b"AB"[..])
    );
    assert_eq!(runbox.host().virtual_file("/tmp/changed"), None);
}

#[test]
fn pipeline_output_process_substitution_uses_buffered_fallback() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "{ printf A; printf B; } | cat > >(cat > /tmp/actual)",
        ))
        .unwrap();
    while runbox.run_next_process_slice().unwrap().is_some() {}
    assert_eq!(runbox.host().virtual_file("/tmp/actual"), Some(&b"AB"[..]));
}
