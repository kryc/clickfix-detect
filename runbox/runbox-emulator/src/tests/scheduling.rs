use super::*;

mod background_jobs;
mod control_flow;
mod pipeline_streaming;
mod pipeline_streaming_controls;
mod pipeline_streaming_producers;
mod pipeline_streaming_provenance;
mod pipeline_streaming_resources;
mod redirected_groups;

#[test]
fn shell_umasks_are_isolated_across_processes_groups_and_pipelines() {
    for (macos, scheduled, symbolic) in [
        (false, false, false),
        (false, true, false),
        (true, false, false),
        (true, true, false),
        (false, false, true),
        (false, true, true),
        (true, false, true),
        (true, true, true),
    ] {
        let script = if symbolic {
            "umask u=rwx,g=,o=; (umask a=rwx,o-w; touch /tmp/sub; bash -c 'touch /tmp/child'); echo x | (umask u=rwx,g=rx,o=; touch /tmp/stage); umask a=rwx,o-w | cat; touch /tmp/parent; chmod 000 /tmp/parent; command /usr/bin/chmod +rw /tmp/parent"
        } else {
            "umask 077; (umask 002; touch /tmp/sub; bash -c 'touch /tmp/child'); echo x | (umask 027; touch /tmp/stage); umask 002 | cat; touch /tmp/parent; chmod 000 /tmp/parent; command /usr/bin/chmod +rw /tmp/parent"
        };
        let mut runbox = if macos {
            Runbox::new_macos(AnalysisLimits::default())
        } else {
            Runbox::new_linux(AnalysisLimits::default())
        };
        let result = if scheduled {
            runbox.process_intent(scheduled_bash(script)).unwrap();
            loop {
                if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
                    break result;
                }
            }
        } else {
            runbox
                .process_request(scheduled_bash(script))
                .unwrap()
                .unwrap()
        };
        assert_eq!(result.exit_code, 0, "{macos}, {scheduled}: {result:?}");
        for (path, expected) in [
            ("/tmp/sub", 0o664),
            ("/tmp/child", 0o664),
            ("/tmp/stage", 0o640),
            ("/tmp/parent", 0o600),
        ] {
            assert_eq!(
                runbox.host().virtual_file_mode(path),
                Some(expected),
                "{macos}, {scheduled}: {path}"
            );
        }
        assert_eq!(runbox.host().creation_umask(), Some(0o022));
    }
}

#[test]
fn background_shells_inherit_the_launching_subshell_umask() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "umask 077; (umask 002; bash -c 'touch /tmp/background-mask' & wait); touch /tmp/parent-mask",
        ))
        .unwrap();
    runbox
        .process_intent(scheduled_bash("umask 027; touch /tmp/sibling-mask"))
        .unwrap();
    while runbox.run_next_process_slice().unwrap().is_some() {}
    for (path, expected) in [
        ("/tmp/background-mask", 0o664),
        ("/tmp/parent-mask", 0o600),
        ("/tmp/sibling-mask", 0o640),
    ] {
        assert_eq!(
            runbox.host().virtual_file_mode(path),
            Some(expected),
            "{path}"
        );
    }
    assert_eq!(runbox.host().creation_umask(), Some(0o022));
}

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
fn cooperative_pipeline_stages_have_distinct_child_process_records() {
    use emulator_core::ProcessState;

    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/input", b"B")
        .unwrap();
    runbox
        .process_intent(scheduled_bash("printf A | cat /tmp/input"))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());

    let stages = runbox
        .host()
        .processes()
        .iter()
        .filter(|process| process.parent == Some(first.id))
        .collect::<Vec<_>>();
    assert_eq!(stages.len(), 2);
    assert_eq!(stages[0].command_line, "printf A");
    assert_eq!(stages[0].state, ProcessState::Exited(0));
    assert_eq!(stages[1].command_line, "cat /tmp/input");
    assert_eq!(stages[1].state, ProcessState::Queued);

    let second = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(second.id, first.id);
    assert_eq!(second.result.unwrap().stdout, b"B");
    assert!(runbox
        .host()
        .processes()
        .iter()
        .filter(|process| process.parent == Some(first.id))
        .all(|process| process.state == ProcessState::Exited(0)));
    assert!(runbox.run_next_process_slice().unwrap().is_none());
    assert!(runbox.run_next_process_slice().unwrap().is_none());
}

#[test]
fn pipeline_stage_records_obey_the_child_process_limit() {
    use emulator_core::ProcessState;

    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_child_processes: 2,
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash("printf A | cat /tmp/input"))
        .unwrap();
    assert!(matches!(
        runbox.run_next_process_slice(),
        Err(RunboxError::Host(
            emulator_core::HostError::ChildProcessLimit
        ))
    ));
    assert_eq!(runbox.host().processes().len(), 2);
    assert_eq!(
        runbox.host().processes()[0].state,
        ProcessState::Interrupted
    );
    assert_eq!(runbox.host().processes()[1].state, ProcessState::Exited(0));
}

#[test]
fn synchronous_bash_pipelines_record_their_stage_processes() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/input", b"B")
        .unwrap();
    let result = runbox
        .process_request(scheduled_bash("printf A | cat /tmp/input"))
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout, b"B");
    let records = runbox.host().processes();
    assert_eq!(records.len(), 3);
    assert_eq!(records[1].parent, Some(records[0].id));
    assert_eq!(records[2].parent, Some(records[0].id));
    assert!(records
        .iter()
        .all(|process| process.state == emulator_core::ProcessState::Exited(0)));
}

#[test]
fn streamed_pipeline_stages_resume_and_exit_with_distinct_lifecycles() {
    use emulator_core::ProcessState;

    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 2,
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash("printf ABCDE | cat > /tmp/streamed"))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    let stages = runbox
        .host()
        .processes()
        .iter()
        .filter(|process| process.parent == Some(first.id))
        .collect::<Vec<_>>();
    assert_eq!(stages.len(), 2);
    assert!(stages
        .iter()
        .all(|process| process.parent == Some(first.id)));
    assert_eq!(stages[0].state, ProcessState::Exited(0));
    assert_eq!(stages[1].state, ProcessState::Suspended);

    let result = loop {
        let slice = runbox.run_next_process_slice().unwrap().unwrap();
        if let Some(result) = slice.result {
            break result;
        }
    };
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        runbox.host().virtual_file("/tmp/streamed"),
        Some(&b"ABCDE"[..])
    );
    assert!(runbox
        .host()
        .processes()
        .iter()
        .filter(|process| process.parent == Some(first.id))
        .all(|process| process.state == ProcessState::Exited(0)));
}

#[test]
fn interrupting_streamed_pipeline_interrupts_its_suspended_stage() {
    use emulator_core::ProcessState;

    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 2,
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash("printf ABCDE | cat > /tmp/streamed"))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(runbox.host().processes().len(), 3);
    assert!(runbox.interrupt_suspended_process(first.id).unwrap());
    let stages = runbox
        .host()
        .processes()
        .iter()
        .filter(|process| process.parent == Some(first.id))
        .collect::<Vec<_>>();
    assert_eq!(stages[0].state, ProcessState::Exited(0));
    assert_eq!(stages[1].state, ProcessState::Interrupted);
    assert!(runbox.run_next_process_slice().unwrap().is_none());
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
