use super::*;

#[test]
fn streamed_pipeline_observes_prior_output_within_the_producer() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            r#"{ printf A; printf "$(cat /tmp/streamed)"; } | cat > /tmp/streamed"#,
        ))
        .unwrap();
    while runbox.run_next_process_slice().unwrap().is_some() {}
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"AA"[..])
    );
}

#[test]
fn streamed_pipeline_keeps_producer_errors_and_last_stage_status() {
    for (script, exit_code, stderr) in [
        (
            "{ cat /tmp/missing; } | cat > /tmp/streamed",
            0,
            "No such file",
        ),
        ("! { printf A; } | cat > /tmp/streamed", 1, ""),
        ("{ printf A; } | cat > /tmp", 1, "Is a directory"),
    ] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox.process_intent(scheduled_bash(script)).unwrap();
        let result = loop {
            if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
                break result;
            }
        };
        assert_eq!(result.exit_code, exit_code, "{script}");
        assert!(
            String::from_utf8_lossy(&result.stderr).contains(stderr),
            "{script}: {:?}",
            result.stderr
        );
        assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
    }
}

#[test]
fn interrupting_streamed_pipeline_closes_pipe_and_file() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 2,
        max_accounted_memory_bytes: Some(100),
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash(
            "{ printf ABCDE; printf Z; } | cat > /tmp/streamed",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"AB"[..])
    );
    assert_eq!(runbox.host().open_virtual_file_count(), Some(1));
    assert!(runbox.interrupt_suspended_process(first.id).unwrap());
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn dual_redirected_streamed_sink_cleans_up_on_interruption() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 1,
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash(
            "{ printf ABC; printf Z; } | cat > /tmp/streamed 2> /tmp/errors",
        ))
        .unwrap();
    let slice = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(slice.result.is_none());
    assert_eq!(runbox.host().virtual_file("/tmp/streamed"), Some(&b"A"[..]));
    assert_eq!(runbox.host().open_virtual_file_count(), Some(2));
    assert!(runbox.interrupt_suspended_process(slice.id).unwrap());
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn stderr_redirected_captured_sink_cleans_up_on_interruption() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 1,
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash(
            "{ printf ABC; printf Z; } | cat 2> /tmp/errors",
        ))
        .unwrap();
    let slice = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(slice.result.is_none());
    assert_eq!(runbox.host().open_virtual_file_count(), Some(1));
    assert!(runbox.interrupt_suspended_process(slice.id).unwrap());
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn stderr_redirected_captured_sink_reports_setup_failure() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "{ printf A; printf Z > /tmp/progress; } | cat 2> /tmp",
        ))
        .unwrap();
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.exit_code, 1);
    assert!(String::from_utf8_lossy(&result.stderr).contains("Is a directory"));
    assert!(result.stdout.is_empty());
    assert_eq!(runbox.host().virtual_file("/tmp/progress"), Some(&b"Z"[..]));
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
}

#[test]
fn stderr_redirected_sink_does_not_capture_producer_errors() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "{ cat /tmp/missing; printf A; } | cat 2> /tmp/errors",
        ))
        .unwrap();
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.exit_code, 0);
    assert_eq!(result.stdout, b"A");
    assert!(String::from_utf8_lossy(&result.stderr).contains("No such file"));
    assert_eq!(runbox.host().virtual_file("/tmp/errors"), Some(&b""[..]));
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
}

#[test]
fn dual_redirected_streamed_sink_reports_redirection_failure() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "{ printf A; printf Z > /tmp/progress; } | cat > /tmp/streamed 2> /tmp",
        ))
        .unwrap();
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.exit_code, 1);
    assert!(String::from_utf8_lossy(&result.stderr).contains("Is a directory"));
    assert_eq!(runbox.host().virtual_file("/tmp/streamed"), Some(&b""[..]));
    assert_eq!(runbox.host().virtual_file("/tmp/progress"), Some(&b"Z"[..]));
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
}

#[test]
fn dual_redirected_streamed_sink_respects_error_redirection_order() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash("{ printf A; } | cat 2> /tmp/errors > /tmp"))
        .unwrap();
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.exit_code, 1);
    assert!(result.stderr.is_empty());
    assert!(
        String::from_utf8_lossy(runbox.host().virtual_file("/tmp/errors").unwrap())
            .contains("Is a directory")
    );
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
}

#[test]
fn input_redirected_streamed_producer_preserves_causes_and_cleans_up() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 1,
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file("/tmp/input", b"ABC")
        .unwrap();
    runbox
        .process_intent(scheduled_bash(
            "{ cat; printf Z; } < /tmp/input | cat > /tmp/streamed",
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
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn stderr_redirected_streamed_producer_cleans_up_and_keeps_causes() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 1,
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file("/tmp/input", b"ABC")
        .unwrap();
    runbox
        .process_intent(scheduled_bash(
            "{ cat /tmp/input; printf Z; } 2> /tmp/errors | cat > /tmp/streamed",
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
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn input_redirected_streamed_producer_reports_missing_input() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "{ printf wrong; } < /tmp/missing | cat > /tmp/streamed",
        ))
        .unwrap();
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.exit_code, 0);
    assert!(String::from_utf8_lossy(&result.stderr).contains("No such file"));
    assert_eq!(runbox.host().virtual_file("/tmp/streamed"), Some(&b""[..]));
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
}

#[test]
fn conditional_with_unsupported_branch_keeps_buffered_fallback() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "if true; then printf A; printf Z > /tmp/progress; else unknown; fi | cat > /tmp/streamed",
        ))
        .unwrap();
    let mut observed_buffered = false;
    loop {
        let slice = runbox.run_next_process_slice().unwrap().unwrap();
        if slice.result.is_some() {
            break;
        }
        if runbox.host().virtual_file("/tmp/progress") == Some(&b"Z"[..])
            && runbox.host().virtual_file("/tmp/streamed").is_none()
        {
            observed_buffered = true;
        }
    }
    assert!(observed_buffered);
    assert_eq!(runbox.host().virtual_file("/tmp/streamed"), Some(&b"A"[..]));
}

#[test]
fn shadowed_loop_command_uses_buffered_fallback() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "head() { printf custom; }; for x in A B; do head; done | cat > /tmp/streamed",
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
        Some(&b"customcustom"[..])
    );
}

#[test]
fn shadowed_loop_control_uses_buffered_fallback() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "break() { printf custom; }; for x in A B; do break; printf \"$x\" >> /tmp/progress; done | cat > /tmp/streamed",
        ))
        .unwrap();
    let mut observed_buffered = false;
    loop {
        let slice = runbox.run_next_process_slice().unwrap().unwrap();
        if slice.result.is_some() {
            break;
        }
        if runbox.host().virtual_file("/tmp/progress") == Some(&b"AB"[..])
            && runbox.host().virtual_file("/tmp/streamed").is_none()
        {
            observed_buffered = true;
        }
    }
    assert!(observed_buffered);
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"customcustom"[..])
    );
}

#[test]
fn assignment_prefixed_shadowed_producer_uses_buffered_fallback() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "printf() { echo custom; }; { TMP=value printf ignored; echo Z > /tmp/progress; } | cat > /tmp/streamed",
        ))
        .unwrap();
    let mut observed_buffered = false;
    loop {
        let slice = runbox.run_next_process_slice().unwrap().unwrap();
        if slice.result.is_some() {
            break;
        }
        if runbox.host().virtual_file("/tmp/progress") == Some(&b"Z\n"[..])
            && runbox.host().virtual_file("/tmp/streamed").is_none()
        {
            observed_buffered = true;
        }
    }
    assert!(observed_buffered);
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"custom\n"[..])
    );
}

#[test]
fn streamed_pipeline_adapts_pipe_size_to_a_small_memory_budget() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(100),
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash(
            "{ printf A; printf B; } | cat > /tmp/streamed",
        ))
        .unwrap();
    while runbox.run_next_process_slice().unwrap().is_some() {}
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"AB"[..])
    );
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn streamed_pipeline_releases_resources_on_limit_errors() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_steps: 1,
        max_pipe_buffer_bytes: 2,
        max_accounted_memory_bytes: Some(100),
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash(
            "{ printf A; printf B; } | cat > /tmp/streamed",
        ))
        .unwrap();
    assert!(matches!(
        runbox.run_next_process_slice(),
        Err(RunboxError::Host(emulator_core::HostError::StepLimit))
    ));
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn rejected_stream_pipe_does_not_truncate_destination() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 0,
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file("/tmp/streamed", b"existing")
        .unwrap();
    runbox
        .process_intent(scheduled_bash("{ printf A; } | cat > /tmp/streamed"))
        .unwrap();
    assert!(matches!(
        runbox.run_next_process_slice(),
        Err(RunboxError::Host(emulator_core::HostError::PipeLimit))
    ));
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"existing"[..])
    );
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
}

#[test]
fn unsupported_pipeline_shapes_keep_the_buffered_fallback() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/static", b"fixed")
        .unwrap();
    runbox
        .process_intent(scheduled_bash(
            "{ printf A; printf B; } | cat /tmp/static > /tmp/streamed",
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
        Some(&b"fixed"[..])
    );

    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "cat() { printf shadowed; }; { printf A; } | cat > /tmp/streamed",
        ))
        .unwrap();
    while runbox.run_next_process_slice().unwrap().is_some() {}
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"shadowed"[..])
    );
}
