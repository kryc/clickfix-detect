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
