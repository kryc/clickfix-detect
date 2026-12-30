use super::*;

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
fn cooperative_bash_nonreading_builtin_does_not_read_input() {
    use emulator_core::{Engine, Host, VirtualTimestamps};

    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .write_file("/tmp/input", b"data", false, Engine::Bash, 0)
        .unwrap();
    let times = VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    runbox
        .host_mut()
        .set_virtual_file_timestamps("/tmp/input", times)
        .unwrap();
    runbox
        .process_intent(scheduled_bash("echo ok < /tmp/input"))
        .unwrap();
    let result = runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .unwrap();
    assert_eq!(result.stdout, b"ok\n");
    assert_eq!(
        runbox.host().virtual_file_timestamps("/tmp/input"),
        Some(times)
    );
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
    assert!(!runbox.host().snapshot().trace.iter().any(|event| {
        event.kind == emulator_core::EventKind::FileRead && event.message.contains("/tmp/input")
    }));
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
