use super::*;

#[test]
fn background_launched_from_cooperative_subshell_inherits_its_environment() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox.host_mut().set_environment("TEST", "host");
    runbox
        .process_intent(scheduled_bash(
            "export TEST=outer; (export TEST=inner; bash -c 'echo $TEST > /tmp/child-env' & wait); bash -c 'echo $TEST > /tmp/parent-env'",
        ))
        .unwrap();
    runbox
        .process_intent(scheduled_bash(
            "export TEST=sibling; bash -c 'echo $TEST > /tmp/sibling-env'",
        ))
        .unwrap();
    while runbox.run_next_process_slice().unwrap().is_some() {}
    for (path, expected) in [
        ("/tmp/child-env", &b"inner\n"[..]),
        ("/tmp/parent-env", &b"outer\n"[..]),
        ("/tmp/sibling-env", &b"sibling\n"[..]),
    ] {
        assert_eq!(runbox.host().virtual_file(path), Some(expected), "{path}");
    }
    assert_eq!(runbox.host().environment("TEST"), Some("host"));
}

#[test]
fn cooperative_shell_forks_keep_environment_across_slices() {
    for script in [
        "export TEST=outer; (export TEST=inner; bash -c 'echo child:$TEST'); bash -c 'echo parent:$TEST'",
        "export TEST=outer; (export TEST=inner; echo \"$TEST\") > /tmp/out; bash -c 'echo parent:$TEST'",
        "export TEST=outer; { export TEST=inner; echo \"$TEST\"; } | cat; bash -c 'echo parent:$TEST'",
    ] {
        let mut direct = Runbox::new_linux(AnalysisLimits::default());
        let expected = direct.process_request(scheduled_bash(script)).unwrap().unwrap();
        let mut scheduled = Runbox::new_linux(AnalysisLimits::default());
        scheduled.process_intent(scheduled_bash(script)).unwrap();
        let actual = loop {
            let slice = scheduled.run_next_process_slice().unwrap().unwrap();
            if let Some(result) = slice.result {
                break result;
            }
        };
        assert_eq!(actual.stdout, expected.stdout, "{script}");
        assert_eq!(actual.exit_code, expected.exit_code, "{script}");
        assert_eq!(
            scheduled.host().virtual_file("/tmp/out"),
            direct.host().virtual_file("/tmp/out"),
            "{script}"
        );
    }
}

#[test]
fn scheduled_process_environments_are_inherited_and_isolated() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox.host_mut().set_environment("TEST", "host");
    runbox
        .process_intent(scheduled_bash(
            "export TEST=first; bash -c 'echo child:$TEST'; echo first:$TEST",
        ))
        .unwrap();
    runbox
        .process_intent(scheduled_bash("export TEST=second; echo second:$TEST"))
        .unwrap();
    let mut outputs = Vec::new();
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if let Some(result) = slice.result {
            outputs.push(result.stdout);
        }
    }
    assert!(outputs.contains(&b"child:first\nfirst:first\n".to_vec()));
    assert!(outputs.contains(&b"second:second\n".to_vec()));
    assert_eq!(runbox.host().environment("TEST"), Some("host"));
}

#[test]
fn background_children_keep_launch_environment_without_changing_parent() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "export TEST=parent; { export TEST=child; bash -c 'echo $TEST > /tmp/child-env'; } & export TEST=after; wait; bash -c 'echo $TEST > /tmp/parent-env'",
        ))
        .unwrap();
    while runbox.run_next_process_slice().unwrap().is_some() {}
    assert_eq!(
        runbox.host().virtual_file("/tmp/child-env"),
        Some(&b"child\n"[..])
    );
    assert_eq!(
        runbox.host().virtual_file("/tmp/parent-env"),
        Some(&b"after\n"[..])
    );
    assert_eq!(runbox.host().environment("TEST"), None);
}

#[test]
fn cooperative_slices_interleave_preserve_output_and_child_parentage() {
    use emulator_core::ProcessState;

    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "printf A >> /tmp/order; printf C >> /tmp/order; missing-program",
        ))
        .unwrap();
    runbox
        .process_intent(scheduled_bash(
            "printf B >> /tmp/order; printf D >> /tmp/order; echo done",
        ))
        .unwrap();

    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(runbox.host().processes()[0].state, ProcessState::Suspended);
    let second = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(second.result.is_none());
    assert_ne!(first.id, second.id);
    assert_eq!(runbox.host().processes()[1].state, ProcessState::Suspended);
    assert_eq!(
        runbox.run_next_process_slice().unwrap().unwrap().id,
        first.id
    );
    assert_eq!(
        runbox.run_next_process_slice().unwrap().unwrap().id,
        second.id
    );
    assert_eq!(
        runbox.host_mut().read_file("/tmp/order", Engine::Runbox, 0),
        Some(b"ABCD".to_vec())
    );

    let finished_first = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(finished_first.id, first.id);
    assert_ne!(finished_first.result.unwrap().exit_code, 0);
    let finished_second = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(finished_second.id, second.id);
    assert_eq!(finished_second.result.unwrap().stdout, b"done\n");
    let processes = runbox.host().processes();
    assert!(processes.iter().any(|process| {
        process.program == "missing-program" && process.parent == Some(first.id)
    }));
    assert!(runbox.run_next_process_slice().unwrap().is_none());
}

#[test]
fn cooperative_slices_yield_inside_bash_brace_groups() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "{ printf A >> /tmp/order; printf C >> /tmp/order; }; echo done",
        ))
        .unwrap();
    runbox
        .process_intent(scheduled_bash(
            "printf B >> /tmp/order; printf D >> /tmp/order",
        ))
        .unwrap();

    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox.host_mut().read_file("/tmp/order", Engine::Runbox, 0),
        Some(b"A".to_vec())
    );
    let second = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(second.result.is_none());
    assert_ne!(first.id, second.id);
    assert_eq!(
        runbox.run_next_process_slice().unwrap().unwrap().id,
        first.id
    );
    assert_eq!(
        runbox.run_next_process_slice().unwrap().unwrap().id,
        second.id
    );
    assert_eq!(
        runbox.host_mut().read_file("/tmp/order", Engine::Runbox, 0),
        Some(b"ABCD".to_vec())
    );
    let completed = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(completed.id, first.id);
    assert_eq!(completed.result.unwrap().stdout, b"done\n");
}

#[test]
fn redirected_bash_group_exposes_output_between_slices() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "{ printf A; printf C; } > /tmp/redirect; echo done",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(runbox.host().virtual_file("/tmp/redirect"), Some(&b"A"[..]));
    let second = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(second.id, first.id);
    assert!(second.result.is_none());
    assert_eq!(
        runbox.host().virtual_file("/tmp/redirect"),
        Some(&b"AC"[..])
    );
    let last = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(last.result.unwrap().stdout, b"done\n");
}

#[test]
fn redirected_bash_group_preserves_command_trace_depths() {
    let script = "{ printf A; printf B; } > /tmp/redirect";
    let mut direct = Runbox::new_linux(AnalysisLimits::default());
    direct.process_request(scheduled_bash(script)).unwrap();
    let mut scheduled = Runbox::new_linux(AnalysisLimits::default());
    scheduled.process_intent(scheduled_bash(script)).unwrap();
    while scheduled.run_next_process_slice().unwrap().is_some() {}
    let events = |runbox: &Runbox| {
        runbox
            .host()
            .snapshot()
            .trace
            .into_iter()
            .filter(|event| {
                event.engine == Engine::Bash
                    && matches!(event.kind, EventKind::Command | EventKind::Output)
            })
            .map(|event| (event.depth, event.kind, event.message, event.data))
            .collect::<Vec<_>>()
    };
    assert_eq!(events(&scheduled), events(&direct));
}

#[test]
fn redirected_group_reads_prior_output_in_direct_and_scheduled_runs() {
    let script = r#"{ printf A; printf "$(cat /tmp/out)"; } > /tmp/out"#;
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let intent = scheduled_bash(script);
        if scheduled {
            runbox.process_intent(intent).unwrap();
            while runbox.run_next_process_slice().unwrap().is_some() {}
        } else {
            runbox.process_request(intent).unwrap().unwrap();
        }
        assert_eq!(runbox.host().virtual_file("/tmp/out"), Some(&b"AA"[..]));
    }
}

#[test]
fn redirected_group_streams_cat_output_before_later_commands() {
    let script = r#"{ cat /tmp/input; printf "$(cat /tmp/out)"; } > /tmp/out"#;
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/input", b"A")
            .unwrap();
        let intent = scheduled_bash(script);
        if scheduled {
            runbox.process_intent(intent).unwrap();
            let first = runbox.run_next_process_slice().unwrap().unwrap();
            assert!(first.result.is_none());
            assert_eq!(runbox.host().virtual_file("/tmp/out"), Some(&b"A"[..]));
            while runbox.run_next_process_slice().unwrap().is_some() {}
        } else {
            runbox.process_request(intent).unwrap().unwrap();
        }
        assert_eq!(runbox.host().virtual_file("/tmp/out"), Some(&b"AA"[..]));
    }
}

#[test]
fn redirected_group_with_cat_restores_input_and_handles_errors() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let mut intent = scheduled_bash(
            "{ cat; cat /tmp/missing; } < /tmp/input > /tmp/out 2>&1; /usr/bin/base64",
        );
        runbox
            .host_mut()
            .add_virtual_file("/tmp/input", b"data")
            .unwrap();
        intent.stdin = b"abc".to_vec();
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
        assert_eq!(result.stdout, b"YWJj\n");
        let written = runbox.host().virtual_file("/tmp/out").unwrap();
        assert!(written.starts_with(b"data"));
        assert!(written
            .windows(b"No such file".len())
            .any(|w| w == b"No such file"));
    }
}

#[test]
fn redirected_group_streams_across_conditional_status_commands() {
    for (script, expected, status) in [
        (
            r#"{ printf A; false || printf "$(cat /tmp/out)"; true && printf B; } > /tmp/out"#,
            &b"AAB"[..],
            0,
        ),
        (
            "{ printf A; :; false && printf skipped; false; } > /tmp/out",
            &b"A"[..],
            1,
        ),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
            let intent = scheduled_bash(script);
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
            assert_eq!(result.exit_code, status);
            assert_eq!(runbox.host().virtual_file("/tmp/out"), Some(expected));
        }
    }
}

#[test]
fn redirected_group_streams_around_read_and_preserves_shell_state() {
    for (script, expected) in [
        (
            r#"{ printf A; read value; printf "$(cat /tmp/out)$value"; } > /tmp/out; echo "$value""#,
            &b"B\n"[..],
        ),
        (
            r#"( printf A; read value; printf "$(cat /tmp/out)$value"; ) > /tmp/out; echo "$value""#,
            &b"\n"[..],
        ),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
            let mut intent = scheduled_bash(script);
            intent.stdin = b"B\n".to_vec();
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
            assert_eq!(result.stdout, expected);
            assert_eq!(result.stdin_consumed, Some(2));
            assert_eq!(runbox.host().virtual_file("/tmp/out"), Some(&b"AAB"[..]));
        }
    }
}

#[test]
fn redirected_group_streams_around_shell_state_commands() {
    let script = r#"{ printf A; cd /tmp; pwd; export VALUE=B; printf "$(cat /tmp/out)$VALUE"; } > /tmp/out; echo "$VALUE""#;
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let intent = scheduled_bash(script);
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
        assert_eq!(result.stdout, b"B\n");
        assert_eq!(
            runbox.host().virtual_file("/tmp/out"),
            Some(&b"A/tmp\nA/tmpB"[..])
        );
    }
}

#[test]
fn redirected_empty_bash_group_preserves_file_write_trace() {
    let script = "{ printf ''; printf ''; } > /tmp/empty";
    let mut direct = Runbox::new_linux(AnalysisLimits::default());
    direct.process_request(scheduled_bash(script)).unwrap();
    let mut scheduled = Runbox::new_linux(AnalysisLimits::default());
    scheduled.process_intent(scheduled_bash(script)).unwrap();
    while scheduled.run_next_process_slice().unwrap().is_some() {}
    let events = |runbox: &Runbox| {
        runbox
            .host()
            .snapshot()
            .trace
            .into_iter()
            .filter(|event| event.engine == Engine::Bash && event.kind == EventKind::FileWrite)
            .map(|event| (event.depth, event.message, event.data))
            .collect::<Vec<_>>()
    };
    assert_eq!(events(&scheduled), events(&direct));
}

#[test]
fn redirected_bash_groups_preserve_descriptor_order() {
    for (redirection, expected_file, expected_stdout) in [
        ("> /tmp/redirect 2>&1", &b"AB"[..], &b""[..]),
        ("2>&1 > /tmp/redirect", &b"B"[..], &b"A"[..]),
    ] {
        let script = format!("{{ printf A >&2; printf B; }} {redirection}");
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
            let intent = scheduled_bash(&script);
            let result = if scheduled {
                runbox.process_intent(intent).unwrap();
                let first = runbox.run_next_process_slice().unwrap().unwrap();
                assert!(first.result.is_none());
                runbox
                    .run_next_process_slice()
                    .unwrap()
                    .unwrap()
                    .result
                    .unwrap()
            } else {
                runbox.process_request(intent).unwrap().unwrap()
            };
            assert_eq!(result.stdout, expected_stdout);
            assert!(result.stderr.is_empty());
            assert_eq!(
                runbox.host().virtual_file("/tmp/redirect"),
                Some(expected_file)
            );
        }
    }
}

#[test]
fn redirected_bash_group_restores_inherited_stdin() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/input", b"other")
            .unwrap();
        let mut intent =
            scheduled_bash("{ printf A; printf B; } < /tmp/input > /tmp/redirect; /usr/bin/base64");
        intent.stdin = b"abc".to_vec();
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            loop {
                let slice = runbox.run_next_process_slice().unwrap().unwrap();
                if let Some(result) = slice.result {
                    break result;
                }
            }
        } else {
            runbox.process_request(intent).unwrap().unwrap()
        };
        assert_eq!(result.stdout, b"YWJj\n");
        assert_eq!(
            runbox.host().virtual_file("/tmp/redirect"),
            Some(&b"AB"[..])
        );
    }
}

#[test]
fn redirected_bash_group_falls_back_for_overridden_builtins() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "printf() { echo custom; }; { printf A; printf B; } > /tmp/redirect",
        ))
        .unwrap();
    let result = loop {
        let slice = runbox.run_next_process_slice().unwrap().unwrap();
        if let Some(result) = slice.result {
            break result;
        }
    };
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        runbox.host().virtual_file("/tmp/redirect"),
        Some(&b"custom\ncustom\n"[..])
    );
}

#[test]
fn interrupted_redirected_bash_group_keeps_written_bytes_and_releases_handle() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_open_virtual_files: 1,
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash("{ printf A; printf B; } > /tmp/redirect"))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert!(runbox.interrupt_suspended_process(first.id).unwrap());
    assert_eq!(runbox.host().virtual_file("/tmp/redirect"), Some(&b"A"[..]));
    let lease = Host::lease_virtual_file_write(
        &mut runbox,
        "/tmp/other",
        false,
        true,
        true,
        Engine::Bash,
        0,
    )
    .unwrap()
    .unwrap();
    Host::close_virtual_file_write_handle(&mut runbox, lease.handle());
}

#[test]
fn redirected_bash_group_stops_and_closes_handle_on_write_failure() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_total_virtual_file_bytes: 1,
            max_open_virtual_files: 1,
            ..AnalysisLimits::default()
        });
        let intent = scheduled_bash("{ printf A; printf B; } > /tmp/redirect; echo after");
        if scheduled {
            runbox.process_intent(intent).unwrap();
            assert!(runbox
                .run_next_process_slice()
                .unwrap()
                .unwrap()
                .result
                .is_none());
            assert!(matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::DiskFull))
            ));
        } else {
            let result = runbox.process_request(intent).unwrap().unwrap();
            assert_ne!(result.exit_code, 0);
            assert!(!result.stdout.windows(b"after".len()).any(|w| w == b"after"));
        }
        assert_eq!(runbox.host().virtual_file("/tmp/redirect"), Some(&b"A"[..]));
        let lease = Host::lease_virtual_file_write(
            &mut runbox,
            "/tmp/redirect",
            true,
            false,
            false,
            Engine::Bash,
            0,
        )
        .unwrap()
        .unwrap();
        Host::close_virtual_file_write_handle(&mut runbox, lease.handle());
    }
}

#[test]
fn cooperative_bash_function_body_yields_between_pipelines() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "f() { printf A >> /tmp/function-order; printf B >> /tmp/function-order; }; f; echo done",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    let function = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(function.id, first.id);
    assert!(function.result.is_none());
    assert_eq!(
        runbox
            .host_mut()
            .read_file("/tmp/function-order", Engine::Runbox, 0),
        Some(b"A".to_vec())
    );
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"done\n");
    assert_eq!(
        runbox.host().virtual_file("/tmp/function-order"),
        Some(&b"AB"[..])
    );
}

#[test]
fn cooperative_bash_pipeline_stage_waits_for_background_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "{ false & wait \"$!\"; echo \"status:$?\"; } | cat",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    for _ in 0..32 {
        let Some(slice) = runbox.run_next_process_slice().unwrap() else {
            break;
        };
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"status:1\n");
    assert!(runbox
        .host()
        .processes()
        .iter()
        .any(|process| process.parent == Some(parent)));
}

#[test]
fn interrupted_bash_pipeline_releases_its_input_buffer() {
    let script = "printf hello | cat";
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(script.len() + 5),
        ..AnalysisLimits::default()
    });
    runbox.process_intent(scheduled_bash(script)).unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox.host().memory_budget().unwrap().used(),
        script.len() + 5
    );
    assert!(runbox.interrupt_suspended_process(first.id).unwrap());
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn cooperative_bash_pipeline_yields_within_stages() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "{ printf A >> /tmp/pipeline-order; printf B >> /tmp/pipeline-order; printf done; } | cat",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox.host().virtual_file("/tmp/pipeline-order"),
        Some(&b"A"[..])
    );
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"done");
    assert_eq!(
        runbox.host().virtual_file("/tmp/pipeline-order"),
        Some(&b"AB"[..])
    );
}

#[test]
fn cooperative_bash_input_redirected_compounds_yield_between_pipelines() {
    for compound in [
        "for x in one; do printf A >> /tmp/compound-order; printf B >> /tmp/compound-order; done",
        "if true; then printf A >> /tmp/compound-order; printf B >> /tmp/compound-order; fi",
        "case x in x) printf A >> /tmp/compound-order; printf B >> /tmp/compound-order;; esac",
        "while read -r value; do printf A >> /tmp/compound-order; printf B >> /tmp/compound-order; done",
        "for ((i=0; i<1; i++)); do printf A >> /tmp/compound-order; printf B >> /tmp/compound-order; done",
    ] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .process_intent(scheduled_bash(&format!("{compound} <<< one")))
            .unwrap();
        let mut saw_first = false;
        let mut complete = false;
        for _ in 0..32 {
            let slice = runbox.run_next_process_slice().unwrap().unwrap();
            if runbox.host().virtual_file("/tmp/compound-order") == Some(&b"A"[..]) {
                saw_first = true;
                assert!(slice.result.is_none(), "{compound}");
            }
            if slice.result.is_some() {
                complete = true;
                break;
            }
        }
        assert!(saw_first && complete, "{compound}");
        assert_eq!(
            runbox.host().virtual_file("/tmp/compound-order"),
            Some(&b"AB"[..]),
            "{compound}"
        );
    }
}

#[test]
fn cooperative_bash_input_redirected_compound_waits_for_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "for x in one; do false & wait \"$!\"; read -r value; echo \"$value:$?\"; done <<< hello",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    for _ in 0..32 {
        let Some(slice) = runbox.run_next_process_slice().unwrap() else {
            break;
        };
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"hello:0\n");
    assert!(runbox
        .host()
        .processes()
        .iter()
        .any(|process| process.parent == Some(parent)));
}

#[test]
fn cooperative_bash_input_redirected_groups_yield_and_restore_stdin() {
    for (open, close) in [("{", "}"), ("(", ")")] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/group-input", b"redirected\n")
            .unwrap();
        let mut intent = scheduled_bash(&format!(
            "{open} read -r value; printf \"$value\" >> /tmp/group-order; {close} < /tmp/group-input; read -r value; echo \"$value\""
        ));
        intent.stdin = b"original\n".to_vec();
        runbox.process_intent(intent).unwrap();
        assert!(runbox
            .run_next_process_slice()
            .unwrap()
            .unwrap()
            .result
            .is_none());
        assert_eq!(runbox.host().virtual_file("/tmp/group-order"), None);
        let result = loop {
            if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
                break result;
            }
        };
        assert_eq!(result.stdout, b"original\n");
        assert_eq!(
            runbox.host().virtual_file("/tmp/group-order"),
            Some(&b"redirected"[..])
        );
    }
}

#[test]
fn cooperative_bash_function_with_input_redirection_yields_and_restores_stdin() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/function-input", b"redirected\n")
        .unwrap();
    let mut intent = scheduled_bash(
        "f() { read -r value; printf \"$value\" >> /tmp/function-input-order; }; f < /tmp/function-input; read -r value; echo \"$value\"",
    );
    intent.stdin = b"original\n".to_vec();
    runbox.process_intent(intent).unwrap();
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
    assert_eq!(
        runbox.host().virtual_file("/tmp/function-input-order"),
        None
    );
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"original\n");
    assert_eq!(
        runbox.host().virtual_file("/tmp/function-input-order"),
        Some(&b"redirected"[..])
    );
}

#[test]
fn cooperative_bash_function_with_assignment_prefix_yields() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "f() { printf \"$value:$1;\" >> /tmp/function-prefix; printf B >> /tmp/function-prefix; }; value=old; value=new f \"$value\"; echo \"$value\"",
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
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    assert_eq!(
        runbox.host().virtual_file("/tmp/function-prefix"),
        Some(&b"new:old;"[..])
    );
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"new\n");
    assert_eq!(
        runbox.host().virtual_file("/tmp/function-prefix"),
        Some(&b"new:old;B"[..])
    );
}

#[test]
fn cooperative_bash_function_waits_for_its_background_job() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "f() { false & wait \"$!\"; echo \"function:$1:$?\"; }; f argument; echo done",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    for _ in 0..32 {
        let Some(slice) = runbox.run_next_process_slice().unwrap() else {
            break;
        };
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"function:argument:1\ndone\n");
    assert!(runbox
        .host()
        .processes()
        .iter()
        .any(|process| process.parent == Some(parent)));
}

#[test]
fn cooperative_bash_if_conditions_yield_between_pipelines() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "if printf A >> /tmp/if-order; printf B >> /tmp/if-order; true; \
             then echo yes; fi; echo done",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox
            .host_mut()
            .read_file("/tmp/if-order", Engine::Runbox, 0),
        Some(b"A".to_vec())
    );
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"yes\ndone\n");
    assert_eq!(
        runbox.host().virtual_file("/tmp/if-order"),
        Some(&b"AB"[..])
    );
}

#[test]
fn cooperative_bash_if_preserves_branch_flow_and_status() {
    for (script, expected, status) in [
        ("if false; then echo wrong; elif echo condition; true; then echo selected; else echo wrong; fi", "condition\nselected\n", 0),
        ("if false; then echo wrong; else echo fallback; fi", "fallback\n", 0),
        ("if false; then echo wrong; fi; echo $?", "0\n", 0),
        ("if true; then false; fi; echo $?", "1\n", 0),
        ("! if false; then echo wrong; fi; echo $?", "1\n", 0),
        ("if exit 7; then echo wrong; fi; echo wrong", "", 7),
        ("for x in a b; do if true; then echo \"$x\"; break; fi; done; echo after", "a\nafter\n", 0),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
            let intent = scheduled_bash(script);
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
            assert_eq!(result.stdout, expected.as_bytes(), "{script}, scheduled={scheduled}");
            assert_eq!(result.exit_code, status, "{script}, scheduled={scheduled}");
        }
    }
}

#[test]
fn cooperative_if_condition_waits_for_background_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "if true & wait \"$!\"; then echo selected; fi",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    for _ in 0..32 {
        let Some(slice) = runbox.run_next_process_slice().unwrap() else {
            break;
        };
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"selected\n");
    assert!(runbox
        .host()
        .processes()
        .iter()
        .any(|process| process.parent == Some(parent)));
}

#[test]
fn cooperative_bash_case_body_yields_between_pipelines() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "case x in x) printf A >> /tmp/case-order; printf B >> /tmp/case-order;; esac; echo done",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox
            .host_mut()
            .read_file("/tmp/case-order", Engine::Runbox, 0),
        Some(b"A".to_vec())
    );
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"done\n");
    assert_eq!(
        runbox.host().virtual_file("/tmp/case-order"),
        Some(&b"AB"[..])
    );
}

#[test]
fn cooperative_bash_case_preserves_matching_flow_and_status() {
    for (script, expected) in [
        (
            "case ab in a*) echo matched;; *) echo wrong;; esac",
            "matched\n",
        ),
        ("case x in y) echo wrong;; esac; echo $?", "0\n"),
        ("! case x in y) echo wrong;; esac; echo $?", "1\n"),
        (
            "value=before; case x in x) value=after;; esac; echo \"$value\"",
            "after\n",
        ),
        (
            "for x in a b; do case \"$x\" in a) echo first; break;; esac; done; echo after",
            "first\nafter\n",
        ),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
            let intent = scheduled_bash(script);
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
            assert_eq!(
                result.stdout,
                expected.as_bytes(),
                "{script}, scheduled={scheduled}"
            );
            assert_eq!(result.exit_code, 0, "{script}, scheduled={scheduled}");
        }
    }
}

#[test]
fn cooperative_case_waits_for_background_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "case x in x) true & wait \"$!\"; echo \"$?\";; esac",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    for _ in 0..32 {
        let Some(slice) = runbox.run_next_process_slice().unwrap() else {
            break;
        };
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"0\n");
    assert!(runbox
        .host()
        .processes()
        .iter()
        .any(|process| process.parent == Some(parent)));
}

#[test]
fn cooperative_arithmetic_for_loop_yields_between_iterations() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "for ((i=0; i<2; i++)); do printf \"$i\" >> /tmp/arithmetic-order; done; echo \"$i\"",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox
            .host_mut()
            .read_file("/tmp/arithmetic-order", Engine::Runbox, 0),
        Some(b"0".to_vec())
    );
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"2\n");
    assert_eq!(
        runbox.host().virtual_file("/tmp/arithmetic-order"),
        Some(&b"01"[..])
    );
}

#[test]
fn cooperative_arithmetic_for_loops_preserve_flow_and_limits() {
    for (script, limit, expected, status) in [
        (
            "for ((i=0; i<2; i++)); do echo \"$i\"; continue; done; echo \"$i\"",
            8,
            "0\n1\n2\n",
            0,
        ),
        (
            "for ((i=0; i<2; i++)); do break; done; echo \"$i\"",
            8,
            "0\n",
            0,
        ),
        (
            "for ((i=0; ; i++)); do break; done; echo \"$i\"",
            8,
            "0\n",
            0,
        ),
        (
            "for ((i=9; i<0; i++)); do echo wrong; done; echo \"$i\"",
            8,
            "9\n",
            0,
        ),
        (
            "! for ((i=0; i<0; i++)); do echo wrong; done; echo $?",
            8,
            "1\n",
            0,
        ),
        (
            "for ((i=0; i<2; i++)); do exit 7; done; echo wrong",
            8,
            "",
            7,
        ),
        (
            "for ((i=3; i<5; i++)); do echo wrong; done; echo \"$i\"",
            0,
            "3\n",
            0,
        ),
        ("for ((i=0; i<1; i++)); do true; done; echo wrong", 1, "", 1),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_loop_iterations: limit,
                ..AnalysisLimits::default()
            });
            let intent = scheduled_bash(script);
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
            assert_eq!(
                result.stdout,
                expected.as_bytes(),
                "{script}, scheduled={scheduled}"
            );
            assert_eq!(result.exit_code, status, "{script}, scheduled={scheduled}");
        }
    }
}

#[test]
fn cooperative_arithmetic_for_waits_for_background_jobs() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "for ((i=0; i<2; i++)); do true & wait \"$!\"; echo \"$i:$?\"; done",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    for _ in 0..64 {
        let Some(slice) = runbox.run_next_process_slice().unwrap() else {
            break;
        };
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"0:0\n1:0\n");
    assert_eq!(
        runbox
            .host()
            .processes()
            .iter()
            .filter(|process| process.parent == Some(parent))
            .count(),
        2
    );
}

#[test]
fn cooperative_bash_while_conditions_yield_between_pipelines() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "while printf A >> /tmp/while-order; printf B >> /tmp/while-order; false; \
             do echo wrong; done; echo done",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox
            .host_mut()
            .read_file("/tmp/while-order", Engine::Runbox, 0),
        Some(b"A".to_vec())
    );
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"done\n");
    assert_eq!(
        runbox.host().virtual_file("/tmp/while-order"),
        Some(&b"AB"[..])
    );
}

#[test]
fn cooperative_bash_while_and_until_preserve_flow_and_results() {
    for (script, expected, status) in [
        (
            "x=0; while [ \"$x\" -lt 2 ]; do echo \"$x\"; x=$((x + 1)); done",
            "0\n1\n",
            0,
        ),
        (
            "x=0; until [ \"$x\" -ge 2 ]; do x=$((x + 1)); echo \"$x\"; done",
            "1\n2\n",
            0,
        ),
        (
            "x=0; while echo \"c$x\"; [ \"$x\" -lt 2 ]; do echo \"b$x\"; x=$((x + 1)); done",
            "c0\nb0\nc1\nb1\nc2\n",
            0,
        ),
        (
            "x=0; while [ \"$x\" -lt 2 ]; do x=$((x + 1)); continue; echo wrong; done; echo \"$x\"",
            "2\n",
            0,
        ),
        (
            "while true; do echo first; break; done; echo after",
            "first\nafter\n",
            0,
        ),
        ("while true; do exit 7; done; echo wrong", "", 7),
        ("while exit 7; do echo wrong; done; echo wrong", "", 7),
        ("while false; do echo wrong; done; echo $?", "0\n", 0),
        ("! until true; do echo wrong; done; echo $?", "1\n", 0),
        (
            "for x in a b; do while true; do echo \"$x\"; break; done; done",
            "a\nb\n",
            0,
        ),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
            let intent = scheduled_bash(script);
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
            assert_eq!(
                result.stdout,
                expected.as_bytes(),
                "{script}, scheduled={scheduled}"
            );
            assert_eq!(result.exit_code, status, "{script}, scheduled={scheduled}");
        }
    }
}

#[test]
fn cooperative_while_condition_waits_for_background_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "while true & wait \"$!\"; do echo once; break; done",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    for _ in 0..32 {
        let Some(slice) = runbox.run_next_process_slice().unwrap() else {
            break;
        };
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"once\n");
    assert!(runbox
        .host()
        .processes()
        .iter()
        .any(|process| process.parent == Some(parent)));
}

#[test]
fn cooperative_while_preserves_loop_limits() {
    for (limit, script, expected, status) in [
        (
            0,
            "while true; do echo wrong; done; echo after",
            "after\n",
            0,
        ),
        (
            1,
            "while false; do echo wrong; done; echo after",
            "after\n",
            0,
        ),
        (1, "while true; do break; done; echo after", "after\n", 0),
        (1, "while true; do true; done; echo wrong", "", 1),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_loop_iterations: limit,
                ..AnalysisLimits::default()
            });
            let intent = scheduled_bash(script);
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
            assert_eq!(
                result.stdout,
                expected.as_bytes(),
                "{script}, scheduled={scheduled}"
            );
            assert_eq!(result.exit_code, status, "{script}, scheduled={scheduled}");
        }
    }
}

#[test]
fn cooperative_bash_for_loop_yields_between_iterations() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "for value in A C; do printf \"$value\" >> /tmp/for-order; done; echo done",
        ))
        .unwrap();
    runbox
        .process_intent(scheduled_bash(
            "printf B >> /tmp/for-order; printf D >> /tmp/for-order",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox
            .host_mut()
            .read_file("/tmp/for-order", Engine::Runbox, 0),
        Some(b"A".to_vec())
    );
    let second = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(second.result.is_none());
    assert_ne!(first.id, second.id);
    assert_eq!(
        runbox.run_next_process_slice().unwrap().unwrap().id,
        first.id
    );
    assert_eq!(
        runbox.run_next_process_slice().unwrap().unwrap().id,
        second.id
    );
    assert_eq!(
        runbox.host().virtual_file("/tmp/for-order"),
        Some(&b"ABCD"[..])
    );
    let completed = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(completed.id, first.id);
    assert_eq!(completed.result.unwrap().stdout, b"done\n");
}

#[test]
fn cooperative_bash_for_loops_preserve_flow_and_results() {
    for (script, expected, status) in [
        (
            "for x in a b; do echo \"$x\"; done; echo \"$x\"",
            "a\nb\nb\n",
            0,
        ),
        (
            "for x in a b; do echo \"$x\"; continue; echo wrong; done",
            "a\nb\n",
            0,
        ),
        (
            "for x in a b; do for y in 1 2; do echo \"$x$y\"; done; done",
            "a1\na2\nb1\nb2\n",
            0,
        ),
        ("set --; for x; do echo wrong; done; echo $?", "0\n", 0),
        ("set --; ! for x; do echo wrong; done; echo $?", "1\n", 0),
        (
            "for x in a b; do echo \"$x\"; break; done; echo after",
            "a\nafter\n",
            0,
        ),
        ("for x in a b; do exit 7; done; echo wrong", "", 7),
        ("! for x in a b; do false; done; echo $?", "0\n", 0),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
            let intent = scheduled_bash(script);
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
            assert_eq!(
                result.stdout,
                expected.as_bytes(),
                "{script}, scheduled={scheduled}"
            );
            assert_eq!(result.exit_code, status, "{script}, scheduled={scheduled}");
        }
    }
}

#[test]
fn cooperative_bash_for_loop_preserves_iteration_limits() {
    for (limit, success) in [(1, false), (2, true)] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_loop_iterations: limit,
            ..AnalysisLimits::default()
        });
        runbox
            .process_intent(scheduled_bash(
                "for x in a b; do printf \"$x\" >> /tmp/loop-limit; done",
            ))
            .unwrap();
        let result = loop {
            match runbox.run_next_process_slice().unwrap() {
                Some(slice) if slice.result.is_some() => break slice.result.unwrap(),
                Some(_) => {}
                None => panic!("loop did not complete"),
            }
        };
        assert_eq!(result.exit_code == 0, success, "limit={limit}");
        assert_eq!(
            runbox.host().virtual_file("/tmp/loop-limit"),
            Some(if success { b"ab".as_slice() } else { b"a" })
        );
    }
}

#[test]
fn cooperative_for_loops_wait_for_background_jobs() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "for x in a b; do true & wait \"$!\"; echo \"$x:$?\"; done",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    for _ in 0..64 {
        let Some(slice) = runbox.run_next_process_slice().unwrap() else {
            break;
        };
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"a:0\nb:0\n");
    assert_eq!(
        runbox
            .host()
            .processes()
            .iter()
            .filter(|process| process.parent == Some(parent))
            .count(),
        2
    );
}

#[test]
fn cooperative_for_loop_retains_jobs_between_iterations() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "for x in a b; do printf \"$x\" >> /tmp/for-jobs & done; wait; cat /tmp/for-jobs",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    for _ in 0..64 {
        let Some(slice) = runbox.run_next_process_slice().unwrap() else {
            break;
        };
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let mut output = result.unwrap().stdout;
    output.sort_unstable();
    assert_eq!(output, b"ab");
    assert_eq!(
        runbox
            .host()
            .processes()
            .iter()
            .filter(|process| process.parent == Some(parent))
            .count(),
        2
    );
}

#[test]
fn cooperative_bash_subshell_groups_yield_without_leaking_state() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "(printf A >> /tmp/subshell; printf B >> /tmp/subshell; value=inner); \
             echo \"<$value>\"",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox
            .host_mut()
            .read_file("/tmp/subshell", Engine::Runbox, 0),
        Some(b"A".to_vec())
    );
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"<>\n");
    assert_eq!(
        runbox.host().virtual_file("/tmp/subshell"),
        Some(&b"AB"[..])
    );
}

#[test]
fn cooperative_subshell_background_jobs_and_exit_remain_isolated() {
    for (script, expected) in [
        ("(true &); echo \"<$!>\"", "<>\n"),
        (
            "(true & wait \"$!\"; echo \"$?\"); echo \"<$!>\"",
            "0\n<>\n",
        ),
        ("(exit 7); echo \"$?\"", "7\n"),
    ] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox.process_intent(scheduled_bash(script)).unwrap();
        let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
        let mut result = None;
        for _ in 0..32 {
            let Some(slice) = runbox.run_next_process_slice().unwrap() else {
                break;
            };
            if slice.id == parent && slice.result.is_some() {
                result = slice.result;
            }
        }
        assert_eq!(result.unwrap().stdout, expected.as_bytes(), "{script}");
    }
}

#[test]
fn cooperative_bash_negated_groups_yield_and_invert_status() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "! { printf A >> /tmp/negated; printf B >> /tmp/negated; false; }; echo $?",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox
            .host_mut()
            .read_file("/tmp/negated", Engine::Runbox, 0),
        Some(b"A".to_vec())
    );
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"0\n");
    assert_eq!(runbox.host().virtual_file("/tmp/negated"), Some(&b"AB"[..]));
}

#[test]
fn cooperative_bash_groups_preserve_shell_state_and_wait_for_children() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "{ value=outer; { value=inner; echo nested; }; \
             printf child > /tmp/group-child & wait; echo $?; false; } \
             || echo recovered; echo \"$value\"; cat /tmp/group-child",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let result = result.unwrap();
    assert_eq!(result.stdout, b"nested\n0\nrecovered\ninner\nchild");
    assert_eq!(result.exit_code, 0);
    assert!(runbox
        .host()
        .processes()
        .iter()
        .any(|process| process.parent == Some(parent)));
}

#[test]
fn cooperative_bash_groups_preserve_status_and_stdin() {
    for (script, input, expected, consumed) in [
        (
            "{ false && echo wrong; }; echo $?",
            b"".as_slice(),
            b"1\n".as_slice(),
            0,
        ),
        ("false && { echo wrong; }; echo done", b"", b"done\n", 0),
        ("! { true; }; echo $?", b"", b"1\n", 0),
        ("! { false; } && echo inverted", b"", b"inverted\n", 0),
        (
            r#"(read -r value; echo "$value"); read -r value; echo "$value""#,
            b"one\ntwo\n",
            b"one\ntwo\n",
            8,
        ),
        (
            r#"{ read -r value; printf '<%s>' "$value"; }; printf end"#,
            b"one\nrest\n",
            b"<one>end",
            4,
        ),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
            let mut intent = scheduled_bash(script);
            intent.stdin = input.to_vec();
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
            assert_eq!(result.stdout, expected, "{script}, scheduled={scheduled}");
            assert_eq!(result.stdin_consumed, Some(consumed), "{script}");
        }
    }
}

#[test]
fn interrupted_bash_group_releases_nested_wait_redirection() {
    for script in [
        "{ true && true && true && true & wait > /tmp/group-wait; }",
        "(true && true && true && true & wait > /tmp/group-wait)",
        "while true && true && true && true & wait > /tmp/group-wait; do break; done",
        "for ((i=0; i<1; i++)); do true && true && true && true & wait > /tmp/group-wait; done",
        "case x in x) true && true && true && true & wait > /tmp/group-wait;; esac",
        "if true && true && true && true & wait > /tmp/group-wait; then true; fi",
    ] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox.process_intent(scheduled_bash(script)).unwrap();
        let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
        runbox.run_next_process_slice().unwrap().unwrap();
        let waiting = runbox.run_next_process_slice().unwrap().unwrap();
        assert_eq!(waiting.id, parent);
        assert!(waiting.result.is_none());
        assert_eq!(runbox.host().open_virtual_file_count(), Some(1));
        assert!(runbox.interrupt_suspended_process(parent).unwrap());
        assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
    }
}

#[test]
fn cooperative_slices_retain_per_process_budgets_and_pending_work() {
    use emulator_core::ProcessState;

    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_execution_steps: Some(4),
        ..AnalysisLimits::default()
    });
    for _ in 0..2 {
        runbox
            .process_intent(scheduled_bash("echo one; echo two; echo three"))
            .unwrap();
    }
    let first = runbox.run_next_process_slice().unwrap().unwrap().id;
    let second = runbox.run_next_process_slice().unwrap().unwrap().id;
    assert_eq!(runbox.run_next_process_slice().unwrap().unwrap().id, first);
    assert_eq!(runbox.run_next_process_slice().unwrap().unwrap().id, second);
    assert!(runbox.run_next_process_slice().is_err());
    assert_eq!(
        runbox.host().processes()[0].state,
        ProcessState::Interrupted
    );
    assert_eq!(runbox.host().processes()[1].state, ProcessState::Suspended);

    runbox.process_intent(scheduled_bash("echo fresh")).unwrap();
    let fresh = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(fresh.result.unwrap().stdout, b"fresh\n");
    assert_eq!(runbox.host().processes()[1].state, ProcessState::Suspended);
    assert!(runbox.run_next_process_slice().is_err());
    assert_eq!(
        runbox.host().processes()[1].state,
        ProcessState::Interrupted
    );
}

#[test]
fn cooperative_scheduler_handles_synchronous_work_and_legacy_draining() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash("echo one; echo two"))
        .unwrap();
    let mut utility = scheduled_bash("");
    utility.program = "missing-program".into();
    utility.args.clear();
    runbox.process_intent(utility).unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert!(matches!(
        runbox.emulate(RunboxInput::BashScript("echo separate".into())),
        Err(RunboxError::SchedulerBusy)
    ));
    let synchronous = runbox.run_next_process_slice().unwrap().unwrap();
    assert_ne!(synchronous.id, first.id);
    assert_eq!(synchronous.result.unwrap().exit_code, 1);
    assert!(runbox.run_next_process().unwrap());
    assert!(!runbox.run_next_process().unwrap());
    assert!(runbox
        .emulate(RunboxInput::BashScript("echo separate".into()))
        .is_ok());
}

#[test]
fn cooperative_scheduler_preserves_queued_work_on_error_and_busy_context() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let mut first = scheduled_bash("echo one");
    first.depth = runbox.host().limits().max_depth + 1;
    runbox.process_intent(first).unwrap();
    runbox.process_intent(scheduled_bash("echo two")).unwrap();

    runbox.host_mut().begin_execution();
    assert!(matches!(
        runbox.run_next_process_slice(),
        Err(RunboxError::SchedulerBusy)
    ));
    runbox.host_mut().end_execution();
    assert!(runbox.run_next_process_slice().is_err());
    assert_eq!(
        runbox.host().processes()[1].state,
        emulator_core::ProcessState::Queued
    );
    let result = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(result.result.unwrap().stdout, b"two\n");
}

#[test]
fn queued_interpreter_input_limits_interrupt_and_preserve_pending_work() {
    for (program, arguments) in [
        ("bash", vec!["-c", "echo too long"]),
        ("cmd.exe", vec!["/c", "echo too long"]),
        ("cscript.exe", vec!["/tmp/long.js"]),
    ] {
        for cooperative in [true, false] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_input_bytes: 3,
                ..AnalysisLimits::default()
            });
            runbox
                .host_mut()
                .write_file(
                    "/tmp/long.js",
                    b"WScript.Echo('too long')",
                    false,
                    Engine::Runbox,
                    0,
                )
                .unwrap();
            let mut first = scheduled_bash("");
            first.program = program.into();
            first.args = arguments
                .iter()
                .map(|argument| (*argument).into())
                .collect();
            runbox.process_intent(first).unwrap();
            runbox.process_intent(scheduled_bash("ok")).unwrap();
            let result = if cooperative {
                runbox.run_next_process_slice().map(|_| ())
            } else {
                runbox.run_next_process().map(|_| ())
            };
            assert!(matches!(
                result,
                Err(RunboxError::Host(
                    emulator_core::HostError::InputLimit { .. }
                ))
            ));
            assert_eq!(
                runbox.host().processes()[0].state,
                emulator_core::ProcessState::Interrupted
            );
            assert_eq!(
                runbox.host().processes()[1].state,
                emulator_core::ProcessState::Queued
            );
        }
    }
}

#[test]
fn cooperative_shell_file_and_stdin_scripts_yield_between_pipelines() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .write_file(
            "/tmp/script.sh",
            b"printf A >> /tmp/order; echo \"$1\"",
            false,
            Engine::Runbox,
            0,
        )
        .unwrap();
    let mut file = scheduled_bash("");
    file.args = vec!["script.sh".into(), "argument".into()];
    let mut stdin = scheduled_bash("");
    stdin.args.clear();
    stdin.stdin = b"printf B >> /tmp/order; echo input".to_vec();
    runbox.process_intent(file).unwrap();
    runbox.process_intent(stdin.clone()).unwrap();

    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    let second = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(second.result.is_none());
    assert_eq!(
        runbox.host_mut().read_file("/tmp/order", Engine::Runbox, 0),
        Some(b"AB".to_vec())
    );
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(first.result.unwrap().stdout, b"argument\n");
    let second = runbox.run_next_process_slice().unwrap().unwrap();
    let result = second.result.unwrap();
    assert_eq!(result.stdout, b"input\n");
    assert_eq!(result.stdin_consumed, Some(stdin.stdin.len()));
}

#[test]
fn suspended_process_can_be_interrupted_without_running_remaining_commands() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "echo started; echo never > /tmp/should-not-exist",
        ))
        .unwrap();
    runbox.process_intent(scheduled_bash("echo next")).unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    runbox.host_mut().begin_execution();
    assert!(matches!(
        runbox.interrupt_suspended_process(first.id),
        Err(RunboxError::SchedulerBusy)
    ));
    runbox.host_mut().end_execution();
    assert!(runbox.interrupt_suspended_process(first.id).unwrap());
    assert!(!runbox.interrupt_suspended_process(first.id).unwrap());
    assert_eq!(
        runbox.host().processes()[0].state,
        emulator_core::ProcessState::Interrupted
    );
    assert!(runbox
        .host()
        .virtual_file("/tmp/should-not-exist")
        .is_none());
    assert_eq!(
        runbox
            .run_next_process_slice()
            .unwrap()
            .unwrap()
            .result
            .unwrap()
            .stdout,
        b"next\n"
    );
}
#[test]
fn bash_external_process_receives_exact_binary_stdin() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .write_file(
            "/tmp/input.bin",
            &[0, 0xff, b'\n', b'x'],
            false,
            Engine::Bash,
            0,
        )
        .unwrap();
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), "/usr/bin/base64 < /tmp/input.bin".into()],
            command_line: "bash -c '/usr/bin/base64 < /tmp/input.bin'".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout_lines(), ["AP8KeA=="]);
}

#[test]
fn cooperative_bash_background_pipeline_runs_as_isolated_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "value=child; echo \"$value\" > /tmp/child & value=parent; echo \"$value\" > /tmp/parent",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    let records = runbox.host().processes();
    assert_eq!(records.len(), 2);
    assert_eq!(records[1].parent, Some(parent));
    assert_eq!(records[1].command_line, "echo \"$value\" > /tmp/child");
    let child = records[1].id;
    let child_result = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(child_result.id, child);
    assert_eq!(child_result.result.unwrap().exit_code, 0);
    while runbox.run_next_process_slice().unwrap().is_some() {}
    assert_eq!(
        runbox.host_mut().read_file("/tmp/child", Engine::Runbox, 0),
        Some(b"child\n".to_vec())
    );
    assert_eq!(
        runbox
            .host_mut()
            .read_file("/tmp/parent", Engine::Runbox, 0),
        Some(b"parent\n".to_vec())
    );
}

#[test]
fn background_child_shares_parent_execution_budget() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_execution_steps: Some(4),
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash("echo child & echo parent"))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let child = runbox.run_next_process_slice().unwrap().unwrap();
    assert_ne!(child.id, parent);
    assert_eq!(child.result.unwrap().stdout, b"child\n");
    assert!(matches!(
        runbox.run_next_process_slice(),
        Err(RunboxError::Host(
            emulator_core::HostError::ExecutionStepLimit
        ))
    ));
    assert_eq!(
        runbox.host().processes()[0].state,
        emulator_core::ProcessState::Interrupted
    );
}

#[test]
fn background_failure_does_not_change_parent_launch_status() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash("false & echo \"$?\""))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let child = runbox.run_next_process_slice().unwrap().unwrap();
    assert_ne!(child.id, parent);
    assert_eq!(child.result.unwrap().exit_code, 1);
    let parent_result = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(parent_result.id, parent);
    assert_eq!(parent_result.result.unwrap().stdout, b"0\n");
}

#[test]
fn background_pid_expands_to_the_registered_process_id() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash("true & echo \"${!}:$!suffix\""))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let child = runbox.run_next_process_slice().unwrap().unwrap();
    assert_ne!(child.id, parent);
    let expected = format!("{}:{}suffix\n", child.id.0, child.id.0);
    let parent = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(parent.result.unwrap().stdout, expected.as_bytes());
}

#[test]
fn background_pid_is_initially_unset_and_tracks_the_latest_job() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "echo \"${!}\"; true & echo \"$!\"; false & echo \"$!\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let children: Vec<_> = runbox
        .host()
        .processes()
        .iter()
        .filter(|process| process.parent == Some(parent))
        .map(|process| process.id.0)
        .collect();
    assert_eq!(children.len(), 2);
    assert_eq!(
        result.unwrap().stdout,
        format!("\n{}\n{}\n", children[0], children[1]).as_bytes()
    );
}

#[test]
fn background_launch_limit_stops_parent_and_preserves_pending_work() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_child_processes: 2,
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash("echo child & echo parent"))
        .unwrap();
    runbox
        .process_intent(scheduled_bash("echo pending"))
        .unwrap();
    assert!(matches!(
        runbox.run_next_process_slice(),
        Err(RunboxError::Host(
            emulator_core::HostError::ChildProcessLimit
        ))
    ));
    assert_eq!(
        runbox.host().processes()[0].state,
        emulator_core::ProcessState::Interrupted
    );
    assert_eq!(
        runbox.host().processes()[1].state,
        emulator_core::ProcessState::Queued
    );
}

#[test]
fn background_stdin_is_isolated_and_parent_retains_its_input() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let mut intent = scheduled_bash("read child & read parent; echo \"$parent\"");
    intent.stdin = b"hello\n".to_vec();
    runbox.process_intent(intent).unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let child = runbox.run_next_process_slice().unwrap().unwrap();
    assert_ne!(child.id, parent);
    assert_ne!(child.result.unwrap().exit_code, 0);
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    let result = runbox.run_next_process_slice().unwrap().unwrap();
    let result = result.result.unwrap();
    assert_eq!(result.stdout, b"hello\n");
    assert_eq!(result.stdin_consumed, Some(6));
}

#[test]
fn final_background_pipeline_outlives_completed_parent() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash("echo child &"))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(parent.result.unwrap().exit_code, 0);
    let child = runbox.run_next_process_slice().unwrap().unwrap();
    assert_ne!(child.id, parent.id);
    assert_eq!(child.result.unwrap().stdout, b"child\n");
    assert!(runbox.run_next_process_slice().unwrap().is_none());
}

#[test]
fn background_pipeline_external_process_has_background_parent() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash("missing-program &"))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let child = runbox.run_next_process_slice().unwrap().unwrap().id;
    let records = runbox.host().processes();
    assert_eq!(records[1].parent, Some(parent));
    assert_eq!(records[2].program, "missing-program");
    assert_eq!(records[2].parent, Some(child));
}

#[test]
fn conditional_background_list_runs_wholly_in_a_cooperative_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "printf A >> /tmp/order && printf B >> /tmp/order & printf P >> /tmp/order",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    assert_eq!(runbox.host().processes().len(), 2);
    assert!(runbox.host().virtual_file("/tmp/order").is_none());
    let child = runbox.host().processes()[1].id;
    assert_eq!(runbox.host().processes()[1].parent, Some(parent));
    assert_eq!(
        runbox.host().processes()[1].command_line,
        "printf A >> /tmp/order && printf B >> /tmp/order"
    );
    assert_eq!(runbox.run_next_process_slice().unwrap().unwrap().id, child);
    assert_eq!(runbox.run_next_process_slice().unwrap().unwrap().id, parent);
    assert_eq!(runbox.run_next_process_slice().unwrap().unwrap().id, child);
    assert_eq!(
        runbox.host_mut().read_file("/tmp/order", Engine::Runbox, 0),
        Some(b"APB".to_vec())
    );
}

#[test]
fn conditional_background_lists_short_circuit_in_child() {
    for (condition, expected_code) in [("false &&", 1), ("true ||", 0)] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .process_intent(scheduled_bash(&format!(
                "{condition} echo skipped & echo after"
            )))
            .unwrap();
        let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
        let child = runbox.host().processes()[1].id;
        let mut parent_result = None;
        let mut child_result = None;
        while let Some(slice) = runbox.run_next_process_slice().unwrap() {
            if slice.id == parent {
                parent_result = slice.result;
            } else if slice.id == child {
                child_result = slice.result;
            }
        }
        assert_eq!(parent_result.unwrap().stdout, b"after\n");
        let child_result = child_result.unwrap();
        assert_eq!(child_result.exit_code, expected_code);
        assert!(child_result.stdout.is_empty());
    }
}

#[test]
fn cooperative_bash_waits_for_child_and_returns_its_exit_status() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "false && echo skipped & wait \"$!\"; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut parent_result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            parent_result = slice.result;
        }
    }
    assert_eq!(parent_result.unwrap().stdout, b"1\n");
    assert_eq!(runbox.host().processes().len(), 2);
}

#[test]
fn cooperative_bash_wait_without_arguments_waits_for_all_children() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "printf A >> /tmp/order && printf B >> /tmp/order && printf C >> /tmp/order & wait; printf P >> /tmp/order",
        ))
        .unwrap();
    while runbox.run_next_process_slice().unwrap().is_some() {}
    assert_eq!(
        runbox.host_mut().read_file("/tmp/order", Engine::Runbox, 0),
        Some(b"ABCP".to_vec())
    );
}

#[test]
fn cooperative_bash_wait_reports_invalid_and_completed_jobs() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "wait 999; echo \"$?\"; wait nope; echo \"$?\"; false & echo started; wait \"$!\"; echo \"$?\"; wait \"$!\"; echo \"$?\"",
        ))
        .unwrap();
    let mut parent_result = None;
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            parent_result = slice.result;
        }
    }
    let result = parent_result.unwrap();
    assert_eq!(result.stdout, b"127\n1\nstarted\n1\n1\n");
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("not a child of this shell"));
    assert!(stderr.contains("numeric argument required"));
}

#[test]
fn cooperative_bash_wait_honors_user_defined_function() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash("wait() { echo custom; }; wait"))
        .unwrap();
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"custom\n");
    assert_eq!(runbox.host().processes().len(), 1);
}

#[test]
fn cooperative_bash_wait_reports_unsupported_options_without_spawning() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash("wait -x; echo \"$?\""))
        .unwrap();
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"2\n");
    assert_eq!(runbox.host().processes().len(), 1);
    assert!(runbox
        .host()
        .trace_events()
        .iter()
        .any(|event| { event.message == "wait options are not modeled" }));
}

#[test]
fn cooperative_bash_wait_handles_redirection_failures_and_stream_merges() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_directory("/tmp/locked")
        .unwrap();
    runbox
        .host_mut()
        .set_virtual_directory_mode("/tmp/locked", 0o500)
        .unwrap();
    runbox
        .process_intent(scheduled_bash(
            "true & wait -n > /tmp/locked/output; echo \"$?\"; wait -n 999 2>&1; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let result = result.unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(stdout.starts_with("1\n"), "{stdout}");
    assert!(stdout.contains("not a child"), "{stdout}");
    assert!(stdout.ends_with("127\n"), "{stdout}");
    assert!(String::from_utf8_lossy(&result.stderr).contains("Permission denied"));
    assert!(runbox.host().virtual_file("/tmp/locked/output").is_none());
}

#[test]
fn cooperative_bash_wait_applies_output_redirections() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "false && echo skipped & wait -n > /tmp/wait-output; echo \"$?\"; wait -n 999 2> /tmp/wait-error; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let result = result.unwrap();
    assert_eq!(result.stdout, b"1\n127\n");
    assert!(result.stderr.is_empty());
    assert_eq!(
        runbox.host().virtual_file("/tmp/wait-output"),
        Some(&b""[..])
    );
    let error = String::from_utf8_lossy(runbox.host().virtual_file("/tmp/wait-error").unwrap());
    assert!(error.contains("not a child"), "{error}");
}

#[test]
fn cooperative_bash_wait_releases_redirection_on_interrupt() {
    use emulator_core::Host;

    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "true && true && true && true & wait > /tmp/wait-interrupted",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    runbox.run_next_process_slice().unwrap().unwrap();
    let waiting = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(waiting.id, parent);
    assert!(waiting.result.is_none());
    assert_eq!(runbox.host().open_virtual_file_count(), Some(1));
    assert!(runbox.interrupt_suspended_process(parent).unwrap());
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
}

#[test]
fn cooperative_bash_wait_input_failure_does_not_consume_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "true && true & wait < /tmp/no-such-input; echo \"$?\"; wait \"$!\"; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let result = result.unwrap();
    assert_eq!(result.stdout, b"1\n0\n");
    assert!(!result.stderr.is_empty());
}

#[test]
fn cooperative_bash_wait_keeps_input_open_without_reading_it() {
    use emulator_core::{Engine, Host, VirtualTimestamps};

    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .write_file("/tmp/wait-input", b"data", false, Engine::Bash, 0)
        .unwrap();
    let times = VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    runbox
        .host_mut()
        .set_virtual_file_timestamps("/tmp/wait-input", times)
        .unwrap();
    runbox
        .process_intent(scheduled_bash(
            "true && true && true && true & wait < /tmp/wait-input > /tmp/wait-output",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    runbox.run_next_process_slice().unwrap().unwrap();
    let waiting = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(waiting.id, parent);
    assert!(waiting.result.is_none());
    assert_eq!(
        runbox.host().virtual_file_timestamps("/tmp/wait-input"),
        Some(times)
    );
    assert!(!runbox.host().snapshot().trace.iter().any(|event| {
        event.kind == emulator_core::EventKind::FileRead
            && event.message.contains("/tmp/wait-input")
    }));
    assert_eq!(runbox.host().open_virtual_file_count(), Some(2));
    assert!(runbox.interrupt_suspended_process(parent).unwrap());
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
    while runbox.run_next_process_slice().unwrap().is_some() {}
    runbox
        .process_intent(scheduled_bash(
            "true && true & wait < /tmp/wait-input > /tmp/wait-output",
        ))
        .unwrap();
    while runbox.run_next_process_slice().unwrap().is_some() {}
    assert_eq!(
        runbox.host().virtual_file_timestamps("/tmp/wait-input"),
        Some(times)
    );
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
}

#[test]
fn cooperative_bash_wait_next_prefers_first_completed_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "true && true && true && true && true && true && true && true & slow=$!; false & fast=$!; true; true; true; true; true; true; true; true; true; true; true; true; wait -n \"$slow\" \"$fast\"; echo \"$?\"; wait -n \"$slow\" \"$fast\"; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"1\n0\n");
}

#[test]
fn cooperative_bash_wait_next_returns_one_unwaited_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "false && echo skipped & wait -n; echo \"$?\"; wait -n; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let result = result.unwrap();
    assert_eq!(result.stdout, b"1\n127\n");
    assert!(result.stderr.is_empty());
}

#[test]
fn cooperative_bash_wait_next_filters_and_tracks_children() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "false && echo skipped & first=$!; true && true && true && true && true && true & second=$!; wait -nf -- \"$first\" \"$second\"; echo \"$?\"; wait -n \"$second\"; echo \"$?\"; wait -n; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let result = result.unwrap();
    assert_eq!(result.stdout, b"1\n0\n127\n");
    assert!(result.stderr.is_empty());
}

#[test]
fn cooperative_bash_wait_next_excludes_explicitly_waited_children() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "false & wait \"$!\"; wait -n; echo \"$?\"; true & wait; wait -n; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"127\n127\n");
}

#[test]
fn cooperative_bash_wait_next_does_not_wait_for_every_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "true && true && true && true && true && true && true && true && true && true && true && true && true && true && true && true && true && true && true && true & slow=$!; false && echo skipped & fast=$!; wait -n \"$slow\" \"$fast\"; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let slow = runbox.host().processes()[1].id;
    loop {
        let slice = runbox.run_next_process_slice().unwrap().unwrap();
        if slice.id == parent {
            if let Some(result) = slice.result {
                assert_eq!(result.stdout, b"1\n");
                assert!(matches!(
                    runbox.host().process_state(slow),
                    Some(emulator_core::ProcessState::Suspended)
                ));
                break;
            }
        }
    }
}

#[test]
fn cooperative_bash_wait_next_sets_and_clears_result_variable() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "false && echo skipped & wait -np result; echo \"$result:$?\"; result=old; wait -n -p result; echo \"<$result>:$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let child = runbox.host().processes()[1].id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(
        String::from_utf8(result.unwrap().stdout).unwrap(),
        format!("{}:1\n<>:127\n", child.0)
    );
}

#[test]
fn cooperative_bash_wait_result_variable_validates_arguments() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "wait -p; echo \"$?\"; wait -p 123; echo \"$?\"; wait -p result 999; echo \"<$result>:$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let result = result.unwrap();
    assert_eq!(result.stdout, b"2\n1\n<>:127\n");
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("option requires an argument"));
    assert!(stderr.contains("not a valid identifier"));
    assert!(stderr.contains("not a child of this shell"));
}

#[test]
fn cooperative_bash_wait_handles_multiple_process_ids_in_order() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "false && echo skipped & first=$!; true && echo child & second=$!; wait \"$first\" \"$second\"; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let result = result.unwrap();
    assert_eq!(result.stdout, b"0\n");
    assert!(result.stderr.is_empty());
    assert_eq!(runbox.host().processes().len(), 3);
}

#[test]
fn cooperative_bash_wait_f_waits_for_termination() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "false & wait -f -- \"$!\"; echo \"$?\"; wait -ff; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let result = result.unwrap();
    assert_eq!(result.stdout, b"1\n0\n");
    assert!(result.stderr.is_empty());
}

#[test]
fn cooperative_bash_wait_accepts_end_of_options() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "false & wait -- \"$!\"; echo \"$?\"; wait --; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let result = result.unwrap();
    assert_eq!(result.stdout, b"1\n0\n");
    assert!(result.stderr.is_empty());
}

#[test]
fn cooperative_bash_wait_reports_invalid_operands_but_returns_last_status() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "true & job=$!; wait 999 \"$job\"; echo \"$?\"; wait \"$job\" 999; echo \"$?\"; wait nope \"$job\"; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let result = result.unwrap();
    assert_eq!(result.stdout, b"0\n127\n0\n");
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert_eq!(stderr.matches("not a child of this shell").count(), 2);
    assert_eq!(stderr.matches("numeric argument required").count(), 1);
}

#[test]
fn interrupted_background_child_unblocks_wait() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "echo first && echo second && echo third & wait \"$!\"; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let child = runbox.run_next_process_slice().unwrap().unwrap().id;
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    assert!(runbox.interrupt_suspended_process(child).unwrap());
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"1\n");
}
