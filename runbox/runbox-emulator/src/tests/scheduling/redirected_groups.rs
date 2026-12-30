use super::*;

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
fn externally_finished_suspended_bash_releases_redirect_handle() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_open_virtual_files: 1,
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash("{ printf A; printf B; } > /tmp/redirect"))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(runbox.host().open_virtual_file_count(), Some(1));
    assert!(runbox.host_mut().resume_process(first.id));
    assert!(runbox.host_mut().finish_process(first.id, Some(0)));
    assert!(matches!(
        runbox.run_next_process_slice(),
        Err(RunboxError::SchedulerState)
    ));
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
    assert_eq!(runbox.host().virtual_file("/tmp/redirect"), Some(&b"A"[..]));
    runbox.process_intent(scheduled_bash("printf ok")).unwrap();
    assert_eq!(
        runbox
            .run_next_process_slice()
            .unwrap()
            .unwrap()
            .result
            .unwrap()
            .stdout,
        b"ok"
    );
}

#[test]
fn interrupting_externally_finished_bash_releases_redirect_handle() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_open_virtual_files: 1,
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash("{ printf A; printf B; } > /tmp/redirect"))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert!(runbox.host_mut().resume_process(first.id));
    assert!(runbox.host_mut().finish_process(first.id, Some(0)));
    assert!(matches!(
        runbox.interrupt_suspended_process(first.id),
        Err(RunboxError::SchedulerState)
    ));
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
    assert!(runbox.run_next_process_slice().unwrap().is_none());
}

#[test]
fn interrupting_externally_running_bash_retains_suspended_execution() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash("{ printf A; printf B; } > /tmp/redirect"))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert!(runbox.host_mut().resume_process(first.id));
    assert!(matches!(
        runbox.interrupt_suspended_process(first.id),
        Err(RunboxError::SchedulerBusy)
    ));
    assert_eq!(runbox.host().open_virtual_file_count(), Some(1));
    assert!(runbox.host_mut().suspend_process(first.id));
    assert!(runbox.interrupt_suspended_process(first.id).unwrap());
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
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
