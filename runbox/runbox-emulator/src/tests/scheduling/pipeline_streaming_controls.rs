use super::*;

#[test]
fn streamed_control_producers_match_synchronous_results() {
    for (script, stdin) in [
        (
            "{ x=A; printf \"$x\"; x=B; printf \"$x\"; } | cat",
            &b""[..],
        ),
        ("for x in A B; do printf \"$x\"; done | cat", &b""[..]),
        (
            "for x in A B; do printf \"$x\"; break; done | cat",
            &b""[..],
        ),
        (
            "for ((i=0; i<3; i++)); do printf \"$i\"; done | cat",
            &b""[..],
        ),
        ("while read x; do printf \"$x\"; done | cat", &b"A\nB\n"[..]),
        (
            "if false; then printf wrong; else printf ok; fi | cat",
            &b""[..],
        ),
        (
            "case A in A) printf ok;; *) printf wrong;; esac | cat",
            &b""[..],
        ),
        ("{ cat; printf Z; } < /tmp/input | cat", &b"unused"[..]),
        (
            "{ printf A; cat /tmp/missing; } 2> /tmp/errors | cat",
            &b""[..],
        ),
    ] {
        let run = |scheduled| {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_pipe_buffer_bytes: 1,
                ..AnalysisLimits::default()
            });
            runbox
                .host_mut()
                .add_virtual_file("/tmp/input", b"a\0bc")
                .unwrap();
            let mut intent = scheduled_bash(script);
            intent.stdin = stdin.to_vec();
            let result = if scheduled {
                runbox.process_intent(intent).unwrap();
                loop {
                    if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
                        break result;
                    }
                }
            } else {
                runbox.process_request(intent).unwrap().unwrap()
            };
            (
                result,
                runbox
                    .host()
                    .virtual_file("/tmp/errors")
                    .map(<[u8]>::to_vec),
            )
        };
        assert_eq!(run(true), run(false), "{script}");
    }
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
