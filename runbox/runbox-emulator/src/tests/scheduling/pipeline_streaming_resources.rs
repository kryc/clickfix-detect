use super::*;

#[test]
fn streamed_pipeline_preserves_binary_bytes_and_appends() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 2,
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file("/tmp/binary", b"a\0bcdef")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file("/tmp/streamed", b"prefix")
        .unwrap();
    runbox
        .process_intent(scheduled_bash(
            "{ cat /tmp/binary; printf Z; } | cat >> /tmp/streamed",
        ))
        .unwrap();
    let mut slices = 0;
    loop {
        let slice = runbox.run_next_process_slice().unwrap().unwrap();
        slices += 1;
        if let Some(result) = slice.result {
            assert_eq!(result.exit_code, 0);
            assert!(result.stdout.is_empty());
            break;
        }
    }
    assert!(slices > 4);
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"prefixa\0bcdefZ"[..])
    );
    assert!(runbox.host().snapshot().causal_edges.iter().any(|edge| {
        edge.from
            == emulator_core::CausalEntity::VirtualFile {
                path: "/tmp/binary".into(),
            }
            && edge.to
                == emulator_core::CausalEntity::VirtualFile {
                    path: "/tmp/streamed".into(),
                }
            && edge.relation == emulator_core::CausalRelation::Copied
    }));
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn streamed_file_utilities_keep_input_causes_and_errors() {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(b"a\0bc").unwrap();
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 2,
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file("/tmp/compressed", &encoder.finish().unwrap())
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file("/tmp/input", b"xyz")
        .unwrap();
    runbox
        .process_intent(scheduled_bash(
            "{ gzip -d /tmp/compressed; base64 /tmp/input; cat /tmp/missing; } | cat > /tmp/streamed",
        ))
        .unwrap();
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.exit_code, 0);
    assert!(String::from_utf8_lossy(&result.stderr).contains("No such file"));
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"a\0bceHl6\n"[..])
    );
    let edges = runbox.host().snapshot().causal_edges;
    let destination = emulator_core::CausalEntity::VirtualFile {
        path: "/tmp/streamed".into(),
    };
    assert!(edges.iter().any(|edge| {
        edge.from
            == emulator_core::CausalEntity::VirtualFile {
                path: "/tmp/input".into(),
            }
            && edge.to == destination
    }));
    assert!(edges.iter().any(|edge| {
        edge.from
            == emulator_core::CausalEntity::VirtualFile {
                path: "/tmp/compressed".into(),
            }
            && edges
                .iter()
                .any(|next| next.from == edge.to && next.to == destination)
    }));
}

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
fn streamed_pipeline_preserves_causes_for_enclosing_pipelines() {
    let script = "{ { cat /tmp/input; } | cat > /tmp/streamed; printf Z; } | cat > /tmp/final";
    let has_cause = |runbox: &Runbox| {
        runbox.host().snapshot().causal_edges.iter().any(|edge| {
            edge.from
                == emulator_core::CausalEntity::VirtualFile {
                    path: "/tmp/input".into(),
                }
                && edge.to
                    == emulator_core::CausalEntity::VirtualFile {
                        path: "/tmp/final".into(),
                    }
        })
    };
    let mut direct = Runbox::new_linux(AnalysisLimits::default());
    direct
        .host_mut()
        .add_virtual_file("/tmp/input", b"ABC")
        .unwrap();
    direct.process_request(scheduled_bash(script)).unwrap();
    assert!(has_cause(&direct));

    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 2,
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file("/tmp/input", b"ABC")
        .unwrap();
    runbox.process_intent(scheduled_bash(script)).unwrap();
    while runbox.run_next_process_slice().unwrap().is_some() {}
    assert!(has_cause(&runbox));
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
fn redirected_file_input_preserves_provenance() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/input", b"ABC")
            .unwrap();
        let intent = scheduled_bash("cat < /tmp/input > /tmp/output");
        if scheduled {
            runbox.process_intent(intent).unwrap();
            while runbox.run_next_process_slice().unwrap().is_some() {}
        } else {
            runbox.process_request(intent).unwrap();
        }
        assert!(
            runbox.host().snapshot().causal_edges.iter().any(|edge| {
                edge.from
                    == emulator_core::CausalEntity::VirtualFile {
                        path: "/tmp/input".into(),
                    }
                    && edge.to
                        == emulator_core::CausalEntity::VirtualFile {
                            path: "/tmp/output".into(),
                        }
            }),
            "scheduled={scheduled}"
        );
    }
}

#[test]
fn last_input_redirection_controls_provenance() {
    for (script, expected, source) in [
        (
            "cat < /tmp/a < /tmp/b > /tmp/output",
            &b"B"[..],
            Some("/tmp/b"),
        ),
        (
            "{ cat <<< literal; } < /tmp/a | cat > /tmp/output",
            &b"literal\n"[..],
            None,
        ),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
            runbox.host_mut().add_virtual_file("/tmp/a", b"A").unwrap();
            runbox.host_mut().add_virtual_file("/tmp/b", b"B").unwrap();
            let intent = scheduled_bash(script);
            if scheduled {
                runbox.process_intent(intent).unwrap();
                while runbox.run_next_process_slice().unwrap().is_some() {}
            } else {
                runbox.process_request(intent).unwrap();
            }
            assert_eq!(runbox.host().virtual_file("/tmp/output"), Some(expected));
            let edges = runbox.host().snapshot().causal_edges;
            for path in ["/tmp/a", "/tmp/b"] {
                let present = edges.iter().any(|edge| {
                    edge.from == emulator_core::CausalEntity::VirtualFile { path: path.into() }
                        && edge.to
                            == emulator_core::CausalEntity::VirtualFile {
                                path: "/tmp/output".into(),
                            }
                });
                assert_eq!(
                    present,
                    source == Some(path),
                    "{script}, scheduled={scheduled}"
                );
            }
        }
    }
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
fn streamed_loop_pipeline_preserves_all_input_causes() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 1,
        ..AnalysisLimits::default()
    });
    runbox.host_mut().add_virtual_file("/tmp/a", b"A").unwrap();
    runbox.host_mut().add_virtual_file("/tmp/b", b"B").unwrap();
    runbox
        .process_intent(scheduled_bash(
            "for x in a b; do cat /tmp/$x; done | cat > /tmp/streamed",
        ))
        .unwrap();
    while runbox.run_next_process_slice().unwrap().is_some() {}
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"AB"[..])
    );
    let edges = runbox.host().snapshot().causal_edges;
    for path in ["/tmp/a", "/tmp/b"] {
        assert!(
            edges.iter().any(|edge| {
                edge.from == emulator_core::CausalEntity::VirtualFile { path: path.into() }
                    && edge.to
                        == emulator_core::CausalEntity::VirtualFile {
                            path: "/tmp/streamed".into(),
                        }
            }),
            "{path}: {edges:?}"
        );
    }
}

#[test]
fn streamed_while_and_arithmetic_loops_preserve_input_causes() {
    for (script, stdin, expected, sources) in [
        (
            "while { cat /tmp/c; read x; }; do cat /tmp/$x; done | cat > /tmp/streamed",
            &b"a\n"[..],
            &b"CAC"[..],
            &["/tmp/c", "/tmp/a"][..],
        ),
        (
            "for ((i=0; i<2; i++)); do cat /tmp/$i; done | cat > /tmp/streamed",
            &b""[..],
            &b"AB"[..],
            &["/tmp/0", "/tmp/1"][..],
        ),
    ] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_pipe_buffer_bytes: 1,
            ..AnalysisLimits::default()
        });
        for (path, bytes) in [
            ("/tmp/c", &b"C"[..]),
            ("/tmp/a", &b"A"[..]),
            ("/tmp/0", &b"A"[..]),
            ("/tmp/1", &b"B"[..]),
        ] {
            runbox.host_mut().add_virtual_file(path, bytes).unwrap();
        }
        let mut intent = scheduled_bash(script);
        intent.stdin = stdin.to_vec();
        runbox.process_intent(intent).unwrap();
        while runbox.run_next_process_slice().unwrap().is_some() {}
        assert_eq!(runbox.host().virtual_file("/tmp/streamed"), Some(expected));
        let edges = runbox.host().snapshot().causal_edges;
        for path in sources {
            assert!(
                edges.iter().any(|edge| {
                    edge.from
                        == emulator_core::CausalEntity::VirtualFile {
                            path: (*path).into(),
                        }
                        && edge.to
                            == emulator_core::CausalEntity::VirtualFile {
                                path: "/tmp/streamed".into(),
                            }
                }),
                "{script}: {path}: {edges:?}"
            );
        }
    }
}

#[test]
fn streamed_conditional_preserves_condition_and_branch_causes() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 1,
        ..AnalysisLimits::default()
    });
    for (path, bytes) in [
        ("/tmp/condition1", &b"1"[..]),
        ("/tmp/condition2", &b"2"[..]),
        ("/tmp/selected", &b"3"[..]),
    ] {
        runbox.host_mut().add_virtual_file(path, bytes).unwrap();
    }
    runbox
        .process_intent(scheduled_bash(
            "if { cat /tmp/condition1; false; }; then printf wrong; elif { cat /tmp/condition2; true; }; then cat /tmp/selected; else printf wrong; fi | cat > /tmp/streamed",
        ))
        .unwrap();
    while runbox.run_next_process_slice().unwrap().is_some() {}
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"123"[..])
    );
    let edges = runbox.host().snapshot().causal_edges;
    for path in ["/tmp/condition1", "/tmp/condition2", "/tmp/selected"] {
        assert!(
            edges.iter().any(|edge| {
                edge.from == emulator_core::CausalEntity::VirtualFile { path: path.into() }
                    && edge.to
                        == emulator_core::CausalEntity::VirtualFile {
                            path: "/tmp/streamed".into(),
                        }
            }),
            "{path}: {edges:?}"
        );
    }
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
