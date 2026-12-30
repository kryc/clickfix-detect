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
fn pipeline_cat_streams_with_end_of_options() {
    for sink in ["cat --", "cat -- -"] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_pipe_buffer_bytes: 1,
            ..AnalysisLimits::default()
        });
        runbox
            .process_intent(scheduled_bash(&format!(
                "{{ printf A; printf B; }} | {sink} > /tmp/streamed"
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
            Some(b"A".as_slice()),
            "{sink}"
        );
        let result = loop {
            if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
                break result;
            }
        };
        assert_eq!(result.exit_code, 0, "{sink}");
        assert_eq!(
            runbox.host().virtual_file("/tmp/streamed"),
            Some(b"AB".as_slice()),
            "{sink}"
        );
        assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
    }
}

#[test]
fn pipeline_cat_streams_with_repeated_stdin_operands() {
    for sink in ["cat - -", "cat -- - -", "cat - - -", "cat -- - - - -"] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_pipe_buffer_bytes: 1,
            ..AnalysisLimits::default()
        });
        runbox
            .process_intent(scheduled_bash(&format!(
                "{{ printf A; printf B; }} | {sink} > /tmp/streamed"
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
            Some(b"A".as_slice()),
            "{sink}"
        );
        let result = loop {
            if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
                break result;
            }
        };
        assert_eq!(result.exit_code, 0, "{sink}");
        assert_eq!(
            runbox.host().virtual_file("/tmp/streamed"),
            Some(b"AB".as_slice()),
            "{sink}"
        );
        assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
    }
}

#[test]
fn repeated_stdin_cat_stream_preserves_binary_output() {
    for sink in ["cat - -", "cat -- - -", "cat - - -", "cat -- - - - -"] {
        let script = format!("cat | {sink}");
        let mut intent = scheduled_bash(&script);
        intent.stdin = vec![0, 0xff, b'A', b'\n'];
        let mut direct = Runbox::new_linux(AnalysisLimits::default());
        let expected = direct.process_request(intent.clone()).unwrap().unwrap();
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_pipe_buffer_bytes: 1,
            ..AnalysisLimits::default()
        });
        runbox.process_intent(intent).unwrap();
        let actual = loop {
            if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
                break result;
            }
        };
        assert_eq!(actual.stdout, expected.stdout, "{sink}");
        assert_eq!(actual.stderr, expected.stderr, "{sink}");
        assert_eq!(actual.exit_code, expected.exit_code, "{sink}");
        assert_eq!(actual.stdout, [0, 0xff, b'A', b'\n']);
        assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
        assert!(runbox.host().snapshot().trace.iter().any(|event| {
            event.message == "emulating Bash command cat"
                && event.data.get("arguments").map(String::as_str) == Some(&sink[4..])
        }));
    }
}

#[test]
fn cat_pipeline_with_file_operand_stays_buffered() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .write_file("/tmp/input", b"file", false, Engine::Bash, 0)
        .unwrap();
    runbox
        .process_intent(scheduled_bash(
            "{ printf A; printf B; } | cat - /tmp/input > /tmp/output",
        ))
        .unwrap();
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    assert_eq!(runbox.host().virtual_file("/tmp/output"), None);
    loop {
        if runbox
            .run_next_process_slice()
            .unwrap()
            .unwrap()
            .result
            .is_some()
        {
            break;
        }
    }
    assert_eq!(
        runbox.host().virtual_file("/tmp/output"),
        Some(&b"ABfile"[..])
    );
}

#[test]
fn pipeline_cat_streams_with_stdout_and_stderr_file_redirections() {
    for sink in [
        "cat > /tmp/streamed 2> /tmp/errors",
        "cat 2> /tmp/errors > /tmp/streamed",
        "cat >> /tmp/streamed 2>> /tmp/errors",
    ] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_pipe_buffer_bytes: 1,
            ..AnalysisLimits::default()
        });
        runbox
            .process_intent(scheduled_bash(&format!(
                "{{ printf A; printf B; }} | {sink}"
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
            Some(&b"A"[..]),
            "{sink}"
        );
        assert_eq!(
            runbox.host().virtual_file("/tmp/errors"),
            Some(&b""[..]),
            "{sink}"
        );
        let result = loop {
            if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
                break result;
            }
        };
        assert_eq!(result.exit_code, 0, "{sink}");
        assert!(result.stdout.is_empty(), "{sink}");
        assert!(result.stderr.is_empty(), "{sink}");
        assert_eq!(
            runbox.host().virtual_file("/tmp/streamed"),
            Some(&b"AB"[..]),
            "{sink}"
        );
        assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
    }
}

#[test]
fn pipeline_cat_streams_with_stderr_only_redirection() {
    for sink in ["cat 2> /tmp/errors", "cat - 2>> /tmp/errors"] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_pipe_buffer_bytes: 1,
            ..AnalysisLimits::default()
        });
        runbox
            .process_intent(scheduled_bash(&format!(
                "{{ printf A; printf B; }} | {sink}"
            )))
            .unwrap();
        assert!(runbox
            .run_next_process_slice()
            .unwrap()
            .unwrap()
            .result
            .is_none());
        assert_eq!(
            runbox.host().virtual_file("/tmp/errors"),
            Some(b"".as_slice()),
            "{sink}"
        );
        let result = loop {
            if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
                break result;
            }
        };
        assert_eq!(result.exit_code, 0, "{sink}");
        assert_eq!(result.stdout, b"AB", "{sink}");
        assert!(result.stderr.is_empty(), "{sink}");
        assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
    }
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
        max_accounted_memory_bytes: Some(script.len() + 64),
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
fn stderr_redirected_cat_falls_back_when_only_buffered_input_fits() {
    let script = "printf hello | cat 2>/tmp/errors";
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
    assert_eq!(result.exit_code, 0);
    assert_eq!(result.stdout, b"hello");
    assert_eq!(runbox.host().virtual_file("/tmp/errors"), Some(&b""[..]));
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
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
