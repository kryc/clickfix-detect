use bash_emulator::BashEmulator;
use emulator_core::{AnalysisLimits, EventKind, Host, VirtualHost};
use flate2::{write::GzEncoder, Compression};
use std::io::Write;

#[test]
fn nonreading_builtins_open_redirected_input_without_reading_it() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/input", b"line\n").unwrap();
    host.add_virtual_file("/tmp/other", b"line\n").unwrap();
    let times = emulator_core::VirtualTimestamps {
        created_millis: 10,
        modified_millis: 11,
        accessed_millis: 12,
    };
    for command in [
        ":",
        "true",
        "false",
        "echo message",
        "printf message",
        "pwd",
        "test -e /tmp/input",
        "mkdir /tmp/new",
        "cat /tmp/other",
        "cat -- /tmp/other",
        "grep line /tmp/other",
        "grep -m 1 line /tmp/other",
        "base64 /tmp/other",
    ] {
        host.set_virtual_file_timestamps("/tmp/input", times)
            .unwrap();
        let result = BashEmulator::new()
            .emulate(&format!("{command} < /tmp/input"), &mut host, 0)
            .unwrap();
        assert_eq!(result.exit_code, i32::from(command == "false"));
        assert_eq!(host.virtual_file_timestamps("/tmp/input"), Some(times));
        assert_eq!(host.open_virtual_file_count(), Some(0));
    }

    let mut emulator = BashEmulator::new();
    let result = emulator
        .emulate(
            "true() { read value; echo \"$value\"; }; true < /tmp/input",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["line"]);
    assert_ne!(host.virtual_file_timestamps("/tmp/input"), Some(times));

    for command in [
        "cat",
        "cat - /tmp/other",
        "cat -- - /tmp/other",
        "eval 'read value; echo \"$value\"'",
    ] {
        host.set_virtual_file_timestamps("/tmp/input", times)
            .unwrap();
        let result = BashEmulator::new()
            .emulate(&format!("{command} < /tmp/input"), &mut host, 0)
            .unwrap();
        let expected = if command.starts_with("cat ") {
            vec!["line", "line"]
        } else {
            vec!["line"]
        };
        assert_eq!(result.stdout, expected, "{command}");
        assert_ne!(host.virtual_file_timestamps("/tmp/input"), Some(times));
    }

    let missing = BashEmulator::new()
        .emulate("echo skipped < /tmp/missing", &mut host, 0)
        .unwrap();
    assert_eq!(missing.exit_code, 1);
    assert!(missing.stdout.is_empty());
    assert_eq!(host.open_virtual_file_count(), Some(0));
}

#[test]
fn nonreading_builtin_does_not_buffer_redirected_input() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(0),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file("/tmp/input", b"nonempty").unwrap();
    for command in ["true", "printf ok", "test -e /tmp/input", "mkdir /tmp/new"] {
        let result = BashEmulator::new()
            .emulate(&format!("{command} < /tmp/input"), &mut host, 0)
            .unwrap();
        assert_eq!(result.exit_code, 0, "{command}");
        assert_eq!(host.open_virtual_file_count(), Some(0));
    }
}

#[test]
fn nonreading_builtin_records_denied_input_open() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/denied", b"secret").unwrap();
    host.set_virtual_file_mode("/tmp/denied", 0o200).unwrap();
    let result = BashEmulator::new()
        .emulate("echo skipped < /tmp/denied", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 1);
    assert!(result.stdout.is_empty());
    assert!(host.snapshot().trace.iter().any(|event| {
        event.kind == EventKind::FileRead
            && event.data.get("access_denied").map(String::as_str) == Some("true")
    }));
    assert_eq!(host.open_virtual_file_count(), Some(0));
}

#[test]
fn arithmetic_division_and_remainder_wrap_signed_minimum() {
    for (expression, expected) in [
        ("echo \"$((x / -1))\"", "-9223372036854775808"),
        ("echo \"$((x % -1))\"", "0"),
        ("((x /= -1)); echo \"$x\"", "-9223372036854775808"),
        ("((x %= -1)); echo \"$x\"", "0"),
        ("echo \"$((x / 0))\"", "0"),
        ("echo \"$((x % 0))\"", "0"),
        ("((x /= 0)); echo \"$x\"", "0"),
        ("((x %= 0)); echo \"$x\"", "0"),
    ] {
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        let result = BashEmulator::new()
            .emulate(
                &format!("x=-9223372036854775808; {expression}"),
                &mut host,
                0,
            )
            .unwrap();
        assert_eq!(result.stdout, [expected], "{expression}");
    }
}

#[test]
fn nested_command_wrappers_use_bounded_native_stack() {
    const CHILD: &str = "RUNBOX_TEST_NESTED_COMMAND_WRAPPERS";
    if std::env::var_os(CHILD).is_some() {
        std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(|| {
                let mut host = VirtualHost::linux(AnalysisLimits {
                    max_trace_events: 0,
                    ..AnalysisLimits::default()
                });
                let command = format!("{}echo ok", "command builtin ".repeat(1_000));
                let result = BashEmulator::new().emulate(&command, &mut host, 0).unwrap();
                assert_eq!(result.stdout, ["ok"]);
                assert_eq!(result.exit_code, 0);
            })
            .unwrap()
            .join()
            .unwrap();
        return;
    }

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "nested_command_wrappers_use_bounded_native_stack",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "child failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("test result: ok. 1 passed;"),
        "child did not run exactly one test: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn cooperative_pipeline_stages_inherit_the_launch_environment() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.set_environment("TEST", "original");
    let mut execution = BashEmulator::new()
        .start_execution(
            "{ echo first; echo second; } | { echo \"$TEST\"; }; echo \"$TEST\"",
            "bash",
            &[] as &[&str],
            &mut host,
            0,
        )
        .unwrap();
    execution.enable_cooperative_background();
    assert!(execution.step(&mut host).unwrap().is_none());
    host.set_environment("TEST", "changed");
    let result = loop {
        if let Some(result) = execution.step(&mut host).unwrap() {
            break result;
        }
    };
    assert_eq!(result.stdout, ["original", "changed"]);
    assert_eq!(host.environment("TEST"), Some("changed"));
}

#[test]
fn cooperative_subshell_preserves_changes_between_slices() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.set_environment("TEST", "original");
    let mut execution = BashEmulator::new()
        .start_execution(
            "(export TEST=inner; echo \"$TEST\"); echo \"$TEST\"",
            "bash",
            &[] as &[&str],
            &mut host,
            0,
        )
        .unwrap();
    execution.enable_cooperative_background();
    assert!(execution.step(&mut host).unwrap().is_none());
    assert_eq!(host.environment("TEST"), Some("original"));
    host.set_environment("TEST", "changed");
    let result = loop {
        if let Some(result) = execution.step(&mut host).unwrap() {
            break result;
        }
    };
    assert_eq!(result.stdout, ["inner", "changed"]);
    assert_eq!(host.environment("TEST"), Some("changed"));
}

#[test]
fn cooperative_pipelines_match_synchronous_results_and_isolate_stage_state() {
    for source in [
        "printf abc | wc -c",
        "printf hello | cat | wc -c",
        "echo error 1>&2 | cat",
        "! true | false; echo \"$?\"",
        "value=outer; { value=inner; echo \"$value\"; } | cat; echo \"$value\"",
        "f() { echo \"$1\"; echo again; }; f 'two words' | cat; echo \"$1\"",
        "{ read -r value; echo \"$value\"; } | cat; read -r value; echo \"$value\"",
        "printf 'abc\\n' | { read -r value; echo \"$value\"; }",
        "exit 7 | cat; echo still-running",
    ] {
        let mut direct_host = VirtualHost::linux(AnalysisLimits::default());
        let mut direct = BashEmulator::new();
        direct.set_stdin(b"first\nsecond\n".to_vec());
        let expected = direct
            .emulate_with_args(source, "bash", &["original"], &mut direct_host, 0)
            .unwrap();
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        let mut emulator = BashEmulator::new();
        emulator.set_stdin(b"first\nsecond\n".to_vec());
        host.begin_execution();
        let mut execution = emulator
            .start_execution(source, "bash", &["original"], &mut host, 0)
            .unwrap();
        execution.enable_cooperative_background();
        let actual = loop {
            if let Some(result) = execution.step(&mut host).unwrap() {
                break result;
            }
        };
        host.end_execution();
        assert_eq!(actual, expected, "{source}");
        let events = |host: &VirtualHost| {
            host.trace_events()
                .iter()
                .map(|event| {
                    (
                        event.depth,
                        event.engine,
                        event.kind,
                        event.message.clone(),
                        event.data.clone(),
                    )
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(events(&host), events(&direct_host), "{source}");
    }
}

#[test]
fn abandoning_a_pipeline_preserves_caller_state_and_consumed_stdin() {
    for steps in [1, 2] {
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        host.begin_execution();
        let mut emulator = BashEmulator::new();
        emulator.set_stdin(b"first\nsecond\n".to_vec());
        let mut execution = emulator
            .start_execution(
                "value=original; { value=stage; read -r line; echo \"$line\"; } | cat",
                "bash",
                &[] as &[&str],
                &mut host,
                0,
            )
            .unwrap();
        execution.enable_cooperative_background();
        assert!(execution.step(&mut host).unwrap().is_none());
        for _ in 0..steps {
            assert!(execution.step(&mut host).unwrap().is_none());
        }
        let mut emulator = execution.into_emulator();
        let result = emulator
            .emulate("read -r line; echo \"$value:$line\"", &mut host, 0)
            .unwrap();
        let expected = if steps == 1 {
            "original:first"
        } else {
            "original:second"
        };
        assert_eq!(result.stdout, [expected]);
        host.end_execution();
    }
}

#[test]
fn bash_pipeline_buffers_respect_the_memory_budget() {
    let wc_output = std::mem::size_of::<String>() + 1;
    let source_metadata = std::mem::size_of::<&str>()
        + std::mem::size_of::<Vec<u8>>()
        + std::mem::size_of::<Option<emulator_core::memory::MemoryReservation>>();
    let wc_inline = 10 + wc_output + source_metadata;
    for (script, size) in [
        ("printf hello | wc -c", wc_inline),
        ("echo hi | wc -c", 6 + wc_output + source_metadata),
        (
            "printf hello | cat | wc -c",
            wc_inline.max(3 * 5 + std::mem::size_of::<String>()),
        ),
    ] {
        for enough in [false, true] {
            let mut host = VirtualHost::linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(size - usize::from(!enough)),
                ..AnalysisLimits::default()
            });
            let result = BashEmulator::new().emulate(script, &mut host, 0);
            if enough {
                assert_eq!(
                    result.unwrap().stdout,
                    [if script.starts_with("echo ") {
                        "3"
                    } else {
                        "5"
                    }],
                    "{script}"
                );
            } else {
                assert!(
                    matches!(
                        result,
                        Err(bash_emulator::BashError::Host(
                            emulator_core::HostError::MemoryLimit
                        ))
                    ),
                    "{script}: {result:?}"
                );
            }
            assert_eq!(host.memory_budget().unwrap().used(), 0, "{script}");
        }
    }
}

#[test]
fn bash_pipeline_and_redirected_input_share_the_memory_budget() {
    let source = "{ printf hello | wc -c; } < /tmp/input";
    let source_metadata = std::mem::size_of::<&str>()
        + std::mem::size_of::<Vec<u8>>()
        + std::mem::size_of::<Option<emulator_core::memory::MemoryReservation>>();
    let inline_threshold = 15 + std::mem::size_of::<String>() + 1 + source_metadata;
    for scheduled in [false, true] {
        let cases = if scheduled {
            vec![(11, false)]
        } else {
            vec![(inline_threshold - 1, false), (inline_threshold, true)]
        };
        for (limit, expect_success) in cases {
            let mut host = VirtualHost::linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit),
                ..AnalysisLimits::default()
            });
            host.add_virtual_file("/tmp/input", b"data\n").unwrap();
            let result = if scheduled {
                host.begin_execution();
                let mut execution = BashEmulator::new()
                    .start_execution(source, "bash", &[] as &[&str], &mut host, 0)
                    .unwrap();
                execution.enable_cooperative_background();
                let result = loop {
                    match execution.step(&mut host) {
                        Ok(Some(result)) => break Ok(result),
                        Ok(None) => {}
                        Err(error) => break Err(error),
                    }
                };
                host.end_execution();
                result
            } else {
                BashEmulator::new().emulate(source, &mut host, 0)
            };
            if expect_success {
                assert!(
                    result.is_ok(),
                    "scheduled={scheduled}, limit={limit}: {result:?}"
                );
                assert_eq!(
                    result.unwrap().stdout,
                    ["5"],
                    "scheduled={scheduled}, limit={limit}"
                );
            } else {
                assert!(matches!(
                    result,
                    Err(bash_emulator::BashError::Host(
                        emulator_core::HostError::MemoryLimit
                    ))
                ));
            }
            assert_eq!(host.memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn expanded_bash_heredoc_accounts_for_both_live_buffers() {
    let source = "value=ab; { read -r value; true; } <<EOF\n$value\nEOF\n";
    for limit in [9, 10] {
        let mut host = VirtualHost::linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        host.begin_execution();
        let mut execution = BashEmulator::new()
            .start_execution(source, "bash", &[] as &[&str], &mut host, 0)
            .unwrap();
        execution.enable_cooperative_background();
        assert!(execution.step(&mut host).unwrap().is_none());
        if limit == 9 {
            assert!(execution.step(&mut host).is_err());
        } else {
            assert!(execution.step(&mut host).unwrap().is_none());
            assert_eq!(host.memory_budget().unwrap().used(), 3);
            assert!(execution.step(&mut host).unwrap().is_some());
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
        host.end_execution();
    }
}

#[test]
fn bash_here_input_buffers_share_the_memory_budget() {
    for source in [
        "{ read -r value; true; } <<< data",
        "{ read -r value; true; } <<'EOF'\ndata\nEOF\n",
    ] {
        for limit in [4, 5] {
            let mut host = VirtualHost::linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit),
                ..AnalysisLimits::default()
            });
            host.begin_execution();
            let mut execution = BashEmulator::new()
                .start_execution(source, "bash", &[] as &[&str], &mut host, 0)
                .unwrap();
            execution.enable_cooperative_background();
            if limit == 4 {
                assert!(execution.step(&mut host).is_err(), "{source}");
            } else {
                assert!(execution.step(&mut host).unwrap().is_none(), "{source}");
                assert_eq!(host.memory_budget().unwrap().used(), 5, "{source}");
                assert!(execution.step(&mut host).unwrap().is_some(), "{source}");
            }
            assert_eq!(host.memory_budget().unwrap().used(), 0, "{source}");
            host.end_execution();
        }
    }
}

#[test]
fn suspended_bash_file_redirection_keeps_its_memory_reservation() {
    for (open, close) in [("{", "}"), ("(", ")")] {
        for cancel in [false, true] {
            let mut host = VirtualHost::linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(5),
                ..AnalysisLimits::default()
            });
            host.add_virtual_file("/tmp/input", b"data\n").unwrap();
            host.begin_execution();
            let mut execution = BashEmulator::new()
                .start_execution(
                    &format!("{open} read -r value; echo \"$value\"; {close} < /tmp/input"),
                    "bash",
                    &[] as &[&str],
                    &mut host,
                    0,
                )
                .unwrap();
            execution.enable_cooperative_background();
            assert!(execution.step(&mut host).unwrap().is_none());
            assert_eq!(host.memory_budget().unwrap().used(), 5);
            assert!(host.memory_budget().unwrap().reserve(1).is_err());
            if cancel {
                execution.cancel(&mut host);
            } else {
                assert_eq!(execution.step(&mut host).unwrap().unwrap().stdout, ["data"]);
            }
            assert_eq!(host.memory_budget().unwrap().used(), 0);
            host.end_execution();
        }
    }
}

#[test]
fn bash_redirected_file_chunks_share_the_memory_budget() {
    let size = 65_537;
    let mut state = 0x1234_5678_u32;
    let bytes: Vec<u8> = (0..size)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_le_bytes()[0]
        })
        .collect();
    for extra in [0, 1] {
        let mut host = VirtualHost::linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(size + extra),
            ..AnalysisLimits::default()
        });
        host.add_virtual_file("/tmp/large-input", &bytes).unwrap();
        host.begin_execution();
        let mut execution = BashEmulator::new()
            .start_execution(
                "{ true; true; } < /tmp/large-input",
                "bash",
                &[] as &[&str],
                &mut host,
                0,
            )
            .unwrap();
        execution.enable_cooperative_background();
        if extra == 0 {
            assert!(execution.step(&mut host).is_err());
            assert_eq!(host.memory_budget().unwrap().used(), 0);
        } else {
            assert!(execution.step(&mut host).unwrap().is_none());
            assert_eq!(host.memory_budget().unwrap().used(), size);
            assert!(execution.step(&mut host).unwrap().is_some());
            assert_eq!(host.memory_budget().unwrap().used(), 0);
        }
        host.end_execution();
    }
}

#[test]
fn cooperative_input_redirected_groups_match_direct_execution() {
    for source in [
        "{ read -r value; echo \"$value\"; } <<< 'hello world'; read -r value; echo \"$value\"",
        "(read -r value; echo \"$value\") <<< redirected; read -r value; echo \"$value\"",
        "! { echo wrong; } < /tmp/missing-group-input; echo \"status:$?\"",
        "value=outer; (value=inner; echo \"$value\") <<< ignored; echo \"$value\"",
        "for x in a b; do read -r value; echo \"$x:$value\"; done <<< hello; echo done",
        "if read -r value; then echo \"$value\"; fi <<< hello; echo done",
        "case x in x) read -r value; echo \"$value\";; esac <<< hello; echo done",
        "while read -r value; do echo \"$value\"; done <<< hello; echo done",
        "for ((i=0; i<1; i++)); do read -r value; echo \"$value\"; done <<< hello",
    ] {
        let mut direct_host = VirtualHost::linux(AnalysisLimits::default());
        let mut direct = BashEmulator::new();
        direct.set_stdin(b"original\n".to_vec());
        let expected = direct.emulate(source, &mut direct_host, 0).unwrap();
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        let mut emulator = BashEmulator::new();
        emulator.set_stdin(b"original\n".to_vec());
        host.begin_execution();
        let mut execution = emulator
            .start_execution(source, "bash", &[] as &[&str], &mut host, 0)
            .unwrap();
        execution.enable_cooperative_background();
        let actual = loop {
            if let Some(result) = execution.step(&mut host).unwrap() {
                break result;
            }
        };
        host.end_execution();
        assert_eq!(actual, expected, "{source}");
    }
}

#[test]
fn abandoning_input_redirected_groups_restores_inherited_stdin() {
    for source in [
        "{ read -r value; echo later; } <<< redirected",
        "(read -r value; echo later) <<< redirected",
    ] {
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        host.begin_execution();
        let mut emulator = BashEmulator::new();
        emulator.set_stdin(b"original\n".to_vec());
        let mut execution = emulator
            .start_execution(source, "bash", &[] as &[&str], &mut host, 0)
            .unwrap();
        execution.enable_cooperative_background();
        assert!(execution.step(&mut host).unwrap().is_none());
        let mut emulator = execution.into_emulator();
        let result = emulator
            .emulate("read -r value; echo \"$value\"", &mut host, 0)
            .unwrap();
        assert_eq!(result.stdout, ["original"], "{source}");
        host.end_execution();
    }
}

#[test]
fn cooperative_functions_match_direct_execution_and_keep_defining_source() {
    let definition = "inner() { echo \"inner:$1\"; return 3; }; \
        outer() { echo \"before:$1\"; inner nested; echo \"after:$1:$?\"; return 7; }";
    for source in [
        "outer argument; echo \"caller:$1:$?\"",
        "! outer argument; echo \"status:$?\"",
        "outer argument > /tmp/function-output; cat /tmp/function-output",
        "f() { echo first; exit 4; echo wrong; }; f; echo wrong",
        "export() { echo \"count:$# first:$1 second:$2\"; }; value='one two'; export name=$value",
        "value='old value'; value='new value' outer \"$value\"; echo \"$value\"",
        "f() { read -r value; echo \"$value\"; }; f <<< 'hello world'; echo done",
        "! outer argument < /tmp/missing-function-input; echo \"status:$?\"",
    ] {
        let mut direct_host = VirtualHost::linux(AnalysisLimits::default());
        let mut direct = BashEmulator::new();
        direct.emulate(definition, &mut direct_host, 0).unwrap();
        let expected = direct
            .emulate_with_args(source, "bash", &["original"], &mut direct_host, 0)
            .unwrap();

        let mut host = VirtualHost::linux(AnalysisLimits::default());
        let mut emulator = BashEmulator::new();
        emulator.emulate(definition, &mut host, 0).unwrap();
        host.begin_execution();
        let mut execution = emulator
            .start_execution(source, "bash", &["original"], &mut host, 0)
            .unwrap();
        execution.enable_cooperative_background();
        let actual = loop {
            if let Some(result) = execution.step(&mut host).unwrap() {
                break result;
            }
        };
        host.end_execution();
        assert_eq!(actual, expected, "{source}");
        assert_eq!(
            host.virtual_file("/tmp/function-output"),
            direct_host.virtual_file("/tmp/function-output"),
            "{source}"
        );
    }
}

#[test]
fn abandoning_a_suspended_group_keeps_the_current_shell_state() {
    for (script, expected) in [
        ("{ value=one; value=two; }", "one"),
        ("(value=one; value=two)", ""),
    ] {
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        host.begin_execution();
        let mut execution = BashEmulator::new()
            .start_execution(script, "bash", &[] as &[&str], &mut host, 0)
            .unwrap();
        execution.enable_cooperative_background();
        assert!(execution.step(&mut host).unwrap().is_none());
        let mut emulator = execution.into_emulator();
        let result = emulator.emulate("echo \"$value\"", &mut host, 0).unwrap();
        assert_eq!(result.stdout, [expected]);
        host.end_execution();
    }
}

#[test]
fn background_fallback_is_reported_for_the_preceding_pipeline() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.begin_execution();
    let mut execution = BashEmulator::new()
        .start_execution("echo one & echo two", "bash", &[] as &[&str], &mut host, 0)
        .unwrap();
    assert!(execution.step(&mut host).unwrap().is_none());
    assert_eq!(
        host.trace_events()
            .iter()
            .filter(|event| event.message == "background command was emulated synchronously")
            .count(),
        1
    );
    assert!(execution.step(&mut host).unwrap().is_some());
    assert_eq!(
        host.trace_events()
            .iter()
            .filter(|event| event.message == "background command was emulated synchronously")
            .count(),
        1
    );
    host.end_execution();

    for source in [
        "echo one &",
        "(echo one &)",
        "case x in x) echo one &;; esac",
    ] {
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        BashEmulator::new().emulate(source, &mut host, 0).unwrap();
        assert_eq!(
            host.trace_events()
                .iter()
                .filter(|event| event.message == "background command was emulated synchronously")
                .count(),
            1,
            "{source}"
        );
    }
}

#[test]
fn explicitly_set_starting_directory_is_not_overridden_by_host_pwd() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let mut emulator = BashEmulator::new();
    emulator.set_current_directory("/tmp/work");
    let first = emulator.emulate("pwd", &mut host, 0).unwrap();
    let second = emulator.emulate("pwd", &mut host, 0).unwrap();
    assert_eq!(first.stdout, ["/tmp/work"]);
    assert_eq!(second.stdout, ["/tmp/work"]);
}

#[test]
fn metadata_queries_do_not_read_file_contents() {
    for limit in [None, Some(0)] {
        let mut host = VirtualHost::linux(AnalysisLimits {
            max_accounted_memory_bytes: limit,
            ..AnalysisLimits::default()
        });
        host.add_virtual_file("/tmp/metadata", b"data").unwrap();
        let timestamps = emulator_core::VirtualTimestamps {
            created_millis: 10,
            modified_millis: 20,
            accessed_millis: 30,
        };
        host.set_virtual_file_timestamps("/tmp/metadata", timestamps)
            .unwrap();
        let result = BashEmulator::new()
            .emulate(
                "test -e /tmp/metadata; echo $?; test -f /tmp/metadata; echo $?; \
                 test -s /tmp/metadata; echo $?; ls -l /tmp/metadata",
                &mut host,
                0,
            )
            .unwrap();
        assert_eq!(&result.stdout[..3], ["0", "0", "0"]);
        assert_eq!(result.exit_code, 0);
        assert_eq!(
            host.virtual_file_timestamps("/tmp/metadata"),
            Some(timestamps)
        );
        assert_eq!(host.snapshot().limits_reached, 0);
    }
}

#[test]
fn functions_loops_conditionals_and_redirection_work_together() {
    let mut host = VirtualHost::macos(AnalysisLimits::default());
    let mut emulator = BashEmulator::new();
    let result = emulator
        .emulate(
            r#"
emit() { echo "item:$1"; }
for value in one two; do
  if test -n "$value"; then emit "$value"; fi
done > /tmp/items
cat /tmp/items
"#,
            &mut host,
            0,
        )
        .unwrap();

    assert_eq!(result.stdout, ["item:one", "item:two"]);
    assert!(host.snapshot().trace.iter().any(|event| {
        event.kind == EventKind::FileWrite && event.message.contains("/tmp/items")
    }));
}

#[test]
fn external_commands_are_typed_process_intents() {
    let mut host = VirtualHost::macos(AnalysisLimits::default());
    let mut emulator = BashEmulator::new();
    let result = emulator
        .emulate("osascript -e 'display dialog \"hello\"'", &mut host, 0)
        .unwrap();

    assert_eq!(result.exit_code, 127);
    assert!(host.snapshot().trace.iter().any(|event| {
        event.kind == EventKind::ProcessIntent
            && event
                .data
                .get("program")
                .is_some_and(|program| program == "osascript")
    }));
}

#[test]
fn synchronous_shell_forks_do_not_change_parent_environment() {
    for source in [
        "(export TEST=inner NEW=value; unset KEEP; echo \"$TEST\"); echo \"$TEST\"",
        "(export TEST=inner; echo \"$TEST\") > /tmp/out; echo \"$TEST\"",
        "echo \"$(export TEST=inner; echo \"$TEST\")\"; echo \"$TEST\"",
        "cat <(export TEST=inner; echo data); echo \"$TEST\"",
        "echo data > >(export TEST=inner; cat); echo \"$TEST\"",
        "export TEST=inner | cat; echo \"$TEST\"",
    ] {
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        host.set_environment("TEST", "outer");
        host.set_environment("KEEP", "present");
        let result = BashEmulator::new().emulate(source, &mut host, 0).unwrap();
        assert_eq!(
            result.stdout.last().map(String::as_str),
            Some("outer"),
            "{source}"
        );
        assert_eq!(host.environment("TEST"), Some("outer"), "{source}");
        assert_eq!(host.environment("KEEP"), Some("present"), "{source}");
        assert_eq!(host.environment("NEW"), None, "{source}");
    }
}

#[test]
fn synchronous_shell_fork_restores_environment_after_error() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_loop_iterations: 2,
        ..AnalysisLimits::default()
    });
    host.set_environment("TEST", "outer");
    let result = BashEmulator::new().emulate(
        "(export TEST=inner NEW=value; while true; do :; done)",
        &mut host,
        0,
    );
    assert!(result.is_err());
    assert_eq!(host.environment("TEST"), Some("outer"));
    assert_eq!(host.environment("NEW"), None);
}

#[test]
fn substitutions_and_pipeline_stages_are_isolated() {
    let mut host = VirtualHost::macos(AnalysisLimits::default());
    let mut emulator = BashEmulator::new();
    let result = emulator
        .emulate(
            "value=outer; echo \"$(value=inner; echo $value)\"; echo hi | read piped; echo \"${value}:${piped:-missing}\"",
            &mut host,
            0,
        )
        .unwrap();

    assert_eq!(result.stdout, ["inner", "outer:missing"]);
}

#[test]
fn file_test_predicates_use_the_virtual_macos_host() {
    let mut host = VirtualHost::macos(AnalysisLimits::default());
    let mut emulator = BashEmulator::new();
    let result = emulator
        .emulate(
            "touch /tmp/present; if test -f /tmp/present; then echo found; fi",
            &mut host,
            0,
        )
        .unwrap();

    assert_eq!(result.stdout, ["found"]);
}

#[test]
fn brace_and_process_substitution_feed_real_commands() {
    let mut host = VirtualHost::macos(AnalysisLimits::default());
    let mut emulator = BashEmulator::new();
    let result = emulator
        .emulate(
            "for value in {1..3}; do cat <(echo \"item:$value\"); done",
            &mut host,
            0,
        )
        .unwrap();

    assert_eq!(result.stdout, ["item:1", "item:2", "item:3"]);
}

#[test]
fn ls_lists_virtual_files_without_runbox_on_macos() {
    let mut host = VirtualHost::macos(AnalysisLimits::default());
    let mut emulator = BashEmulator::new();
    let result = emulator
        .emulate(
            "mkdir /tmp/items; touch /tmp/items/visible /tmp/items/.hidden; chmod +x /tmp/items/visible; ls -1 /tmp/items; ls -A /tmp/items; ls -l /tmp/items/visible",
            &mut host,
            0,
        )
        .unwrap();

    assert_eq!(
        result.stdout,
        [
            "visible",
            ".hidden",
            "visible",
            "-rwxr-xr-x 1 analysis analysis        0 Jan  1 00:00 /tmp/items/visible"
        ]
    );
}

#[test]
fn ls_reports_invalid_file_parent_and_continues() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/parent", b"file").unwrap();
    host.add_virtual_file("/tmp/other", b"data").unwrap();
    let result = BashEmulator::new()
        .emulate("ls /tmp/parent/../other /tmp/other", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 2);
    assert!(result
        .stderr
        .iter()
        .any(|line| line.contains("Not a directory")));
    assert_eq!(result.stdout, ["/tmp/other"]);
}

#[test]
fn ls_rejects_empty_operand_without_listing_working_directory() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/present", b"data").unwrap();
    let mut emulator = BashEmulator::new();
    emulator.set_current_directory("/tmp");
    let times = emulator_core::VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    host.set_virtual_directory_timestamps("/tmp", times)
        .unwrap();
    let result = emulator
        .emulate("ls '' /tmp/present", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 2);
    assert!(result
        .stderr
        .iter()
        .any(|line| line.contains("No such file")));
    assert!(result.stdout.iter().any(|line| line == "/tmp/present"));
    assert_eq!(host.virtual_directory_timestamps("/tmp"), Some(times));
}

#[test]
fn ls_lists_virtual_files_without_runbox_on_linux() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let mut emulator = BashEmulator::new();
    let result = emulator
        .emulate(
            "mkdir -p /home/analysis/items/subdir; echo payload > /home/analysis/items/file; cd /home/analysis/items; ls -la",
            &mut host,
            0,
        )
        .unwrap();

    assert_eq!(
        result.stdout,
        [
            "drwxr-xr-x 1 analysis analysis        0 Jan  1 00:00 .",
            "drwxr-xr-x 1 analysis analysis        0 Jan  1 00:00 ..",
            "-rw-r--r-- 1 analysis analysis        8 Jan  1 00:00 file",
            "drwxr-xr-x 1 analysis analysis        0 Jan  1 00:00 subdir",
        ]
    );
}

#[test]
fn umask_reports_and_validates_numeric_values() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let mut bash = BashEmulator::new();
    let result = bash
        .emulate("umask 0027; umask; umask -p; umask -S", &mut host, 0)
        .unwrap();
    assert_eq!(result.stdout, ["0027", "umask 0027", "u=rwx,g=rx,o="]);
    for argument in ["888", "1000"] {
        let result = bash
            .emulate(&format!("umask {argument}"), &mut host, 0)
            .unwrap();
        assert_ne!(result.exit_code, 0);
        assert_eq!(host.creation_umask(), Some(0o027));
    }
}

#[test]
fn symbolic_umask_changes_permissions_and_rejects_invalid_modes_atomically() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let mut bash = BashEmulator::new();
    let result = bash
        .emulate(
            "umask 022; umask u=rwx,g=rx,o=; umask -p -S; umask -- -w; umask; umask +x; umask; touch /tmp/symbolic",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(result.stdout, ["umask -S u=rwx,g=rx,o=", "0227", "0226"]);
    assert_eq!(host.virtual_file_mode("/tmp/symbolic"), Some(0o440));
    for mode in ["u=rwx,g=z", "u=g", "u+r-w", "u+X", "u+s", "u=r,"] {
        let result = bash
            .emulate(&format!("umask {mode}"), &mut host, 0)
            .unwrap();
        assert_ne!(result.exit_code, 0, "{mode}");
        assert_eq!(host.creation_umask(), Some(0o226), "{mode}");
    }
}

#[test]
fn umask_controls_creation_chmod_and_subshell_isolation() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let mut bash = BashEmulator::new();
    let result = bash
        .emulate(
            "umask 077; umask; touch /tmp/private; mkdir /tmp/private-dir; (umask 002; touch /tmp/subshell); touch /tmp/parent",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(result.stdout, ["0077"]);
    assert_eq!(host.virtual_file_mode("/tmp/private"), Some(0o600));
    assert_eq!(host.virtual_directory_mode("/tmp/private-dir"), Some(0o700));
    assert_eq!(host.virtual_file_mode("/tmp/subshell"), Some(0o664));
    assert_eq!(host.virtual_file_mode("/tmp/parent"), Some(0o600));
    assert_eq!(host.creation_umask(), Some(0o077));
    bash.emulate("chmod 000 /tmp/parent; chmod +rw /tmp/parent", &mut host, 0)
        .unwrap();
    assert_eq!(host.virtual_file_mode("/tmp/parent"), Some(0o600));
}

#[test]
fn chmod_conditional_execute_uses_platform_clause_semantics() {
    for (mut host, first, second) in [
        (VirtualHost::linux(AnalysisLimits::default()), 0o754, 0o644),
        (VirtualHost::macos(AnalysisLimits::default()), 0o744, 0o654),
    ] {
        host.add_virtual_file("/tmp/file", b"data").unwrap();
        host.set_virtual_file_mode("/tmp/file", 0o644).unwrap();
        assert_eq!(
            BashEmulator::new()
                .emulate("chmod u+x,g+X /tmp/file", &mut host, 0)
                .unwrap()
                .exit_code,
            0
        );
        assert_eq!(host.virtual_file_mode("/tmp/file"), Some(first));
        host.set_virtual_file_mode("/tmp/file", 0o744).unwrap();
        assert_eq!(
            BashEmulator::new()
                .emulate("chmod a-x,g+X /tmp/file", &mut host, 0)
                .unwrap()
                .exit_code,
            0
        );
        assert_eq!(host.virtual_file_mode("/tmp/file"), Some(second));
    }
}

#[test]
fn linux_chmod_preserves_directory_setid_bits_unless_explicit() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/dir").unwrap();
    let mut bash = BashEmulator::new();
    host.set_virtual_directory_mode("/tmp/dir", 0o6755).unwrap();
    assert_eq!(
        bash.emulate("chmod u=rw /tmp/dir", &mut host, 0)
            .unwrap()
            .exit_code,
        0
    );
    assert_eq!(host.virtual_directory_mode("/tmp/dir"), Some(0o6655));
    assert_eq!(
        bash.emulate("chmod 755 /tmp/dir", &mut host, 0)
            .unwrap()
            .exit_code,
        0
    );
    assert_eq!(host.virtual_directory_mode("/tmp/dir"), Some(0o6755));
    assert_eq!(
        bash.emulate("chmod 00755 /tmp/dir", &mut host, 0)
            .unwrap()
            .exit_code,
        0
    );
    assert_eq!(host.virtual_directory_mode("/tmp/dir"), Some(0o755));
    host.set_virtual_directory_mode("/tmp/dir", 0o6755).unwrap();
    assert_eq!(
        bash.emulate("chmod g-s /tmp/dir", &mut host, 0)
            .unwrap()
            .exit_code,
        0
    );
    assert_eq!(host.virtual_directory_mode("/tmp/dir"), Some(0o4755));

    let mut macos = VirtualHost::macos(AnalysisLimits::default());
    macos.add_virtual_directory("/tmp/dir").unwrap();
    macos
        .set_virtual_directory_mode("/tmp/dir", 0o4755)
        .unwrap();
    assert_eq!(
        BashEmulator::new()
            .emulate("chmod u=rw /tmp/dir", &mut macos, 0)
            .unwrap()
            .exit_code,
        0
    );
    assert_eq!(macos.virtual_directory_mode("/tmp/dir"), Some(0o655));
}

#[test]
fn chmod_omitted_classes_obey_default_umask() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/file", b"data").unwrap();
    host.add_virtual_directory("/tmp/dir").unwrap();
    let mut bash = BashEmulator::new();
    for (command, expected) in [
        ("chmod 000 /tmp/file; chmod +w /tmp/file", 0o200),
        ("chmod 777 /tmp/file; chmod -w /tmp/file", 0o577),
        ("chmod 777 /tmp/file; chmod =rw /tmp/file", 0o644),
        ("chmod 000 /tmp/file; chmod a+w /tmp/file", 0o222),
    ] {
        assert_eq!(bash.emulate(command, &mut host, 0).unwrap().exit_code, 0);
        assert_eq!(
            host.virtual_file_mode("/tmp/file"),
            Some(expected),
            "{command}"
        );
    }
    assert_eq!(
        bash.emulate("chmod 000 /tmp/dir; chmod +w /tmp/dir", &mut host, 0)
            .unwrap()
            .exit_code,
        0
    );
    assert_eq!(host.virtual_directory_mode("/tmp/dir"), Some(0o200));

    let mut macos = VirtualHost::macos(AnalysisLimits::default());
    macos.add_virtual_file("/tmp/file", b"data").unwrap();
    assert_eq!(
        BashEmulator::new()
            .emulate("chmod 777 /tmp/file; chmod =rw /tmp/file", &mut macos, 0)
            .unwrap()
            .exit_code,
        0
    );
    assert_eq!(macos.virtual_file_mode("/tmp/file"), Some(0o644));
}

#[test]
fn chmod_updates_numeric_and_symbolic_file_permissions() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/tool", b"script").unwrap();
    let mut emulator = BashEmulator::new();
    emulator
        .emulate("chmod 750 /tmp/tool", &mut host, 0)
        .unwrap();
    assert_eq!(host.virtual_file_mode("/tmp/tool"), Some(0o750));
    assert!(host.is_executable("/tmp/tool"));
    emulator
        .emulate("chmod u-x,g-w /tmp/tool", &mut host, 0)
        .unwrap();
    assert_eq!(host.virtual_file_mode("/tmp/tool"), Some(0o650));
    assert!(host.is_executable("/tmp/tool"));
    emulator
        .emulate("chmod a-x /tmp/tool", &mut host, 0)
        .unwrap();
    assert_eq!(host.virtual_file_mode("/tmp/tool"), Some(0o640));
    assert!(!host.is_executable("/tmp/tool"));
    let result = emulator
        .emulate("chmod +x /tmp/missing", &mut host, 0)
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(host.virtual_file("/tmp/missing").is_none());
    let result = emulator
        .emulate("chmod 700 /tmp/missing /tmp/tool", &mut host, 0)
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert_eq!(host.virtual_file_mode("/tmp/tool"), Some(0o700));
    let result = emulator
        .emulate("chmod u+z /tmp/tool", &mut host, 0)
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert_eq!(host.virtual_file_mode("/tmp/tool"), Some(0o700));
    let result = emulator
        .emulate("chmod a+X /tmp/tool", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(host.virtual_file_mode("/tmp/tool"), Some(0o711));
    let result = emulator
        .emulate("chmod g=u,o=g /tmp/tool", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(host.virtual_file_mode("/tmp/tool"), Some(0o777));
    let result = emulator
        .emulate("chmod u=rw+x,g=u-w /tmp/tool", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(host.virtual_file_mode("/tmp/tool"), Some(0o757));
}

#[test]
fn unreadable_files_still_have_metadata_but_cannot_be_read() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/unreadable", b"secret").unwrap();
    let mut emulator = BashEmulator::new();
    let result = emulator
        .emulate(
            "chmod 200 /tmp/unreadable; \
             if [ -e /tmp/unreadable ]; then echo exists; fi; \
             if [ -f /tmp/unreadable ]; then echo file; fi; \
             if [ -s /tmp/unreadable ]; then echo nonempty; fi; \
             if [[ -f /tmp/unreadable ]]; then echo conditional; fi; \
             ls /tmp/unreadable",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        [
            "exists",
            "file",
            "nonempty",
            "conditional",
            "/tmp/unreadable"
        ]
    );
    let result = emulator
        .emulate("cat /tmp/unreadable", &mut host, 0)
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(result.stdout.is_empty());
    assert_eq!(result.stderr, ["cat: /tmp/unreadable: Permission denied"]);
}

#[test]
fn chmod_reports_file_parent_and_continues() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/parent", b"").unwrap();
    host.add_virtual_file("/tmp/target", b"").unwrap();
    let result = BashEmulator::new()
        .emulate("chmod 700 /tmp/parent/../target /tmp/target", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 1);
    assert!(result
        .stderr
        .iter()
        .any(|line| line.contains("Not a directory")));
    assert_eq!(host.virtual_file_mode("/tmp/target"), Some(0o700));
}

#[test]
fn touch_rejects_file_parent_in_target_paths() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/parent", b"file").unwrap();
    host.add_virtual_file("/tmp/target", b"unchanged").unwrap();
    for command in [
        "touch /tmp/parent/child",
        "touch -c /tmp/parent/child",
        "touch /tmp/parent/../target",
    ] {
        let result = BashEmulator::new().emulate(command, &mut host, 0).unwrap();
        assert_ne!(result.exit_code, 0, "{command}");
        assert!(
            result
                .stderr
                .iter()
                .any(|line| line.contains("Not a directory")),
            "{command}: {:?}",
            result.stderr
        );
    }
    assert_eq!(host.virtual_file("/tmp/target"), Some(&b"unchanged"[..]));
}

#[test]
fn touch_reference_reports_file_parent_as_not_directory() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/parent", b"file").unwrap();
    let result = BashEmulator::new()
        .emulate("touch -r /tmp/parent/child /tmp/new", &mut host, 0)
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(result
        .stderr
        .iter()
        .any(|line| line.contains("Not a directory")));
    assert!(host.virtual_file("/tmp/new").is_none());
}

#[test]
fn touch_updates_read_only_file_metadata_without_writing_contents() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/read-only", b"unchanged")
        .unwrap();
    host.set_virtual_file_mode("/tmp/read-only", 0o444).unwrap();
    let original = emulator_core::VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    host.set_virtual_file_timestamps("/tmp/read-only", original)
        .unwrap();
    let now = host.virtual_time().unix_millis;
    let result = BashEmulator::new()
        .emulate("touch /tmp/read-only", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0, "{:?}", result.stderr);
    assert_eq!(host.virtual_file("/tmp/read-only"), Some(&b"unchanged"[..]));
    assert_eq!(
        host.virtual_file_timestamps("/tmp/read-only"),
        Some(emulator_core::VirtualTimestamps {
            created_millis: original.created_millis,
            modified_millis: now,
            accessed_millis: now,
        })
    );
}

#[test]
fn touch_rejects_empty_reference_without_creating_target() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let result = BashEmulator::new()
        .emulate("touch --reference= /tmp/new", &mut host, 0)
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(result
        .stderr
        .iter()
        .any(|line| line.contains("No such file")));
    assert!(host.virtual_file("/tmp/new").is_none());
}

#[test]
fn touch_rejects_empty_target_without_touching_working_directory() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let original = emulator_core::VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    host.set_virtual_directory_timestamps("/home/analysis", original)
        .unwrap();
    let mut emulator = BashEmulator::new();
    emulator.set_current_directory("/home/analysis");
    let result = emulator.emulate("touch '' /tmp/new", &mut host, 0).unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(result
        .stderr
        .iter()
        .any(|line| line.contains("No such file")));
    assert_eq!(
        host.virtual_directory_timestamps("/home/analysis"),
        Some(original)
    );
    assert!(host.virtual_file("/tmp/new").is_some());
    let result = emulator.emulate("touch -c ''", &mut host, 0).unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        host.virtual_directory_timestamps("/home/analysis"),
        Some(original)
    );
}

#[test]
fn rm_does_not_remove_working_directory_for_empty_operand() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/work").unwrap();
    host.add_virtual_file("/tmp/work/data", b"data").unwrap();
    let mut emulator = BashEmulator::new();
    emulator.set_current_directory("/tmp/work");
    let result = emulator.emulate("rm -r ''", &mut host, 0).unwrap();
    assert_ne!(result.exit_code, 0);
    assert_eq!(host.virtual_file("/tmp/work/data"), Some(&b"data"[..]));
    let result = emulator.emulate("rm -rf ''", &mut host, 0).unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(host.virtual_file("/tmp/work/data"), Some(&b"data"[..]));
}

#[test]
fn rm_requires_recursive_option_for_directories_even_with_force() {
    for command in ["rm /tmp/dir", "rm -f /tmp/dir"] {
        for populated in [false, true] {
            let mut host = VirtualHost::linux(AnalysisLimits::default());
            host.add_virtual_directory("/tmp/dir").unwrap();
            if populated {
                host.add_virtual_file("/tmp/dir/file", b"data").unwrap();
            }
            let result = BashEmulator::new().emulate(command, &mut host, 0).unwrap();
            assert_ne!(result.exit_code, 0, "{command}, populated={populated}");
            assert!(result
                .stderr
                .iter()
                .any(|line| line.contains("is a directory")));
            assert!(host.directory_exists("/tmp/dir"));
            if populated {
                assert_eq!(host.virtual_file("/tmp/dir/file"), Some(&b"data"[..]));
            }
        }
    }

    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/dir/file", b"data").unwrap();
    let result = BashEmulator::new()
        .emulate("rm -rf /tmp/dir", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert!(!host.directory_exists("/tmp/dir"));
}

#[test]
fn rm_continues_after_operand_errors_and_preserves_failure_status() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/dir").unwrap();
    host.add_virtual_file("/tmp/parent", b"parent").unwrap();
    host.add_virtual_file("/tmp/one", b"one").unwrap();
    host.add_virtual_file("/tmp/two", b"two").unwrap();
    let result = BashEmulator::new()
        .emulate(
            "rm -f /tmp/dir /tmp/one /tmp/parent/child /tmp/two",
            &mut host,
            0,
        )
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(result
        .stderr
        .iter()
        .any(|line| line.contains("is a directory")));
    assert!(result
        .stderr
        .iter()
        .any(|line| line.contains("Not a directory")));
    assert!(host.directory_exists("/tmp/dir"));
    assert!(host.virtual_file("/tmp/one").is_none());
    assert!(host.virtual_file("/tmp/two").is_none());
    assert_eq!(host.virtual_file("/tmp/parent"), Some(&b"parent"[..]));

    host.add_virtual_file("/tmp/locked/file", b"evidence")
        .unwrap();
    host.set_virtual_directory_mode("/tmp/locked", 0o500)
        .unwrap();
    host.add_virtual_file("/tmp/three", b"three").unwrap();
    let result = BashEmulator::new()
        .emulate("rm -f /tmp/locked/file /tmp/three", &mut host, 0)
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(result
        .stderr
        .iter()
        .any(|line| line.contains("Permission denied")));
    assert!(host.virtual_file("/tmp/three").is_none());
    assert_eq!(
        host.virtual_file("/tmp/locked/file"),
        Some(&b"evidence"[..])
    );

    host.add_virtual_file("/tmp/four", b"four").unwrap();
    let result = BashEmulator::new()
        .emulate("rm /tmp/missing /tmp/four", &mut host, 0)
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(result
        .stderr
        .iter()
        .any(|line| line.contains("No such file")));
    assert!(host.virtual_file("/tmp/four").is_none());
}

#[test]
fn rm_does_not_treat_f_in_a_filename_as_force() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let result = BashEmulator::new()
        .emulate("rm /tmp/missing-file", &mut host, 0)
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(result
        .stderr
        .iter()
        .any(|line| line.contains("No such file")));

    host.add_virtual_file("/tmp/-f", b"data").unwrap();
    let mut emulator = BashEmulator::new();
    emulator.set_current_directory("/tmp");
    let result = emulator.emulate("rm -- -f", &mut host, 0).unwrap();
    assert_eq!(result.exit_code, 0, "{:?}", result.stderr);
    assert!(host.virtual_file("/tmp/-f").is_none());
    let result = emulator.emulate("rm -- -f", &mut host, 0).unwrap();
    assert_ne!(result.exit_code, 0);
    let result = emulator
        .emulate("rm --force /tmp/missing-file", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0);
}

#[test]
fn directory_commands_reject_empty_operands() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/work").unwrap();
    let mut emulator = BashEmulator::new();
    emulator.set_current_directory("/tmp/work");
    for command in ["rmdir ''", "mkdir -p ''"] {
        let result = emulator.emulate(command, &mut host, 0).unwrap();
        assert_ne!(result.exit_code, 0, "{command}");
        assert!(host.directory_exists("/tmp/work"), "{command}");
    }
}

#[test]
fn rmdir_reports_file_parent_without_stopping_the_shell() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/parent", b"parent").unwrap();
    host.add_virtual_directory("/tmp/dir").unwrap();
    let result = BashEmulator::new()
        .emulate("rmdir /tmp/parent/../dir; echo continued", &mut host, 0)
        .unwrap();
    assert!(result
        .stderr
        .iter()
        .any(|line| line.contains("Not a directory")));
    assert_eq!(result.stdout, ["continued"]);
    assert!(host.directory_exists("/tmp/dir"));
}

#[test]
fn cd_reports_file_parent_without_changing_directory() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/parent", b"parent").unwrap();
    host.add_virtual_directory("/tmp/dir").unwrap();
    let result = BashEmulator::new()
        .emulate("cd /tmp/parent/../dir; pwd", &mut host, 0)
        .unwrap();
    assert!(result
        .stderr
        .iter()
        .any(|line| line.contains("Not a directory")));
    assert_eq!(result.stdout, ["/home/analysis"]);
}

#[test]
fn cd_and_popd_report_file_targets_without_changing_state() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/file", b"file").unwrap();
    host.add_virtual_directory("/tmp/old").unwrap();
    host.add_virtual_directory("/tmp/new").unwrap();
    let mut emulator = BashEmulator::new();
    emulator.set_current_directory("/tmp/old");
    let result = emulator.emulate("cd /tmp/file; pwd", &mut host, 0).unwrap();
    assert!(result
        .stderr
        .iter()
        .any(|line| line.contains("Not a directory")));
    assert_eq!(result.stdout, ["/tmp/old"]);

    emulator.emulate("cd /tmp/new", &mut host, 0).unwrap();
    assert!(host.delete_directory("/tmp/old", false, emulator_core::Engine::Bash, 0));
    host.add_virtual_file("/tmp/old", b"replacement").unwrap();
    for _ in 0..2 {
        let result = emulator.emulate("popd; pwd", &mut host, 0).unwrap();
        assert!(result
            .stderr
            .iter()
            .any(|line| line.contains("Not a directory")));
        assert_eq!(result.stdout, ["/tmp/new"]);
    }
}

#[test]
fn chmod_empty_operand_does_not_change_working_directory() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/work").unwrap();
    host.add_virtual_file("/tmp/target", b"data").unwrap();
    let original = host.virtual_directory_mode("/tmp/work");
    let mut emulator = BashEmulator::new();
    emulator.set_current_directory("/tmp/work");
    let result = emulator
        .emulate("chmod 000 '' /tmp/target", &mut host, 0)
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert_eq!(host.virtual_directory_mode("/tmp/work"), original);
    assert_eq!(host.virtual_file_mode("/tmp/target"), Some(0));
}

#[test]
fn bash_paths_preserve_spaces_in_quoted_file_operands() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/file", b"parent").unwrap();
    let result = BashEmulator::new()
        .emulate(
            "printf data > '/tmp/ name '; printf other > '/tmp/file\\child'; cat '/tmp/ name '",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.exit_code, 0, "{:?}", result.stderr);
    assert_eq!(host.virtual_file("/tmp/ name "), Some(&b"data"[..]));
    assert!(host.virtual_file("/tmp/ name").is_none());
    assert_eq!(host.virtual_file("/tmp/file\\child"), Some(&b"other"[..]));
}

#[test]
fn touch_reference_copies_selected_times_and_preserves_creation() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/reference", b"ref").unwrap();
    host.add_virtual_file("/tmp/target", b"target").unwrap();
    host.add_virtual_directory("/tmp/dir").unwrap();
    let reference = emulator_core::VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    let original = emulator_core::VirtualTimestamps {
        created_millis: 40,
        modified_millis: 50,
        accessed_millis: 60,
    };
    host.set_virtual_file_timestamps("/tmp/reference", reference)
        .unwrap();
    for (flags, expected) in [
        (
            "-r /tmp/reference",
            emulator_core::VirtualTimestamps {
                accessed_millis: 30,
                modified_millis: 20,
                ..original
            },
        ),
        (
            "-ar/tmp/reference",
            emulator_core::VirtualTimestamps {
                accessed_millis: 30,
                ..original
            },
        ),
        (
            "-m --reference=/tmp/reference",
            emulator_core::VirtualTimestamps {
                modified_millis: 20,
                ..original
            },
        ),
    ] {
        host.set_virtual_file_timestamps("/tmp/target", original)
            .unwrap();
        host.set_virtual_directory_timestamps("/tmp/dir", original)
            .unwrap();
        let result = BashEmulator::new()
            .emulate(&format!("touch {flags} /tmp/target /tmp/dir"), &mut host, 0)
            .unwrap();
        assert_eq!(result.exit_code, 0, "{flags}: {:?}", result.stderr);
        assert_eq!(
            host.virtual_file_timestamps("/tmp/target"),
            Some(expected),
            "{flags}"
        );
        assert_eq!(
            host.virtual_directory_timestamps("/tmp/dir"),
            Some(expected),
            "{flags}"
        );
    }
    let result = BashEmulator::new()
        .emulate("touch -r /tmp/missing /tmp/new", &mut host, 0)
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(host.virtual_file("/tmp/new").is_none());
}

#[test]
fn touch_explicit_timestamp_updates_selected_times_and_validates_dates() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/target", b"data").unwrap();
    host.add_virtual_directory("/tmp/dir").unwrap();
    let original = emulator_core::VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    host.set_virtual_file_timestamps("/tmp/target", original)
        .unwrap();
    host.set_virtual_directory_timestamps("/tmp/dir", original)
        .unwrap();
    let result = BashEmulator::new()
        .emulate("touch -at2402291234.56 /tmp/target /tmp/dir", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0, "{:?}", result.stderr);
    let expected = emulator_core::VirtualTimestamps {
        accessed_millis: 1_709_210_096_000,
        ..original
    };
    assert_eq!(host.virtual_file_timestamps("/tmp/target"), Some(expected));
    assert_eq!(
        host.virtual_directory_timestamps("/tmp/dir"),
        Some(expected)
    );

    for (stamp, millis) in [("7001010000", 0), ("01010000", 1_704_067_200_000)] {
        let result = BashEmulator::new()
            .emulate(&format!("touch -mt {stamp} /tmp/target"), &mut host, 0)
            .unwrap();
        assert_eq!(result.exit_code, 0, "{stamp}: {:?}", result.stderr);
        assert_eq!(
            host.virtual_file_timestamps("/tmp/target")
                .unwrap()
                .modified_millis,
            millis
        );
    }
    for stamp in ["202302290000", "202401012460", "202401010000.99", "abc"] {
        let result = BashEmulator::new()
            .emulate(&format!("touch -t {stamp} /tmp/new"), &mut host, 0)
            .unwrap();
        assert_ne!(result.exit_code, 0, "{stamp}");
        assert!(host.virtual_file("/tmp/new").is_none(), "{stamp}");
    }
    for command in ["touch -t", "touch -r /tmp/target -t 202401010000 /tmp/new"] {
        let result = BashEmulator::new().emulate(command, &mut host, 0).unwrap();
        assert_ne!(result.exit_code, 0, "{command}");
        assert!(host.virtual_file("/tmp/new").is_none(), "{command}");
    }
}

#[test]
fn touch_no_create_and_option_terminator_work_together() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/existing", b"data").unwrap();
    let original = emulator_core::VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    host.set_virtual_file_timestamps("/tmp/existing", original)
        .unwrap();
    let result = BashEmulator::new()
        .emulate("touch -ac /tmp/missing /tmp/existing", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert!(host.virtual_file("/tmp/missing").is_none());
    assert_eq!(
        host.virtual_file_timestamps("/tmp/existing"),
        Some(emulator_core::VirtualTimestamps {
            accessed_millis: emulator_core::Host::virtual_time(&host).unix_millis,
            ..original
        })
    );
    let result = BashEmulator::new()
        .emulate("cd /tmp; touch -- -a", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(host.virtual_file("/tmp/-a"), Some(&b""[..]));
}

#[test]
fn touch_can_update_only_access_or_modification_time() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/file", b"data").unwrap();
    host.add_virtual_directory("/tmp/dir").unwrap();
    let original = emulator_core::VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    let now = emulator_core::Host::virtual_time(&host).unix_millis;
    for (flag, expected) in [
        (
            "-a",
            emulator_core::VirtualTimestamps {
                accessed_millis: now,
                ..original
            },
        ),
        (
            "-m",
            emulator_core::VirtualTimestamps {
                modified_millis: now,
                ..original
            },
        ),
        (
            "-am",
            emulator_core::VirtualTimestamps {
                accessed_millis: now,
                modified_millis: now,
                ..original
            },
        ),
    ] {
        host.set_virtual_file_timestamps("/tmp/file", original)
            .unwrap();
        host.set_virtual_directory_timestamps("/tmp/dir", original)
            .unwrap();
        let output = BashEmulator::new()
            .emulate(&format!("touch {flag} /tmp/file /tmp/dir"), &mut host, 0)
            .unwrap();
        assert_eq!(output.exit_code, 0, "{flag}");
        assert_eq!(
            host.virtual_file_timestamps("/tmp/file"),
            Some(expected),
            "{flag}"
        );
        assert_eq!(
            host.virtual_directory_timestamps("/tmp/dir"),
            Some(expected),
            "{flag}"
        );
        assert_eq!(host.virtual_file("/tmp/file"), Some(&b"data"[..]));
    }
}

#[test]
fn glob_expansion_updates_readable_directory_access_time() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/glob/file.txt", b"data")
        .unwrap();
    let original = emulator_core::VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    host.set_virtual_directory_timestamps("/tmp/glob", original)
        .unwrap();
    let result = BashEmulator::new()
        .emulate("echo /tmp/glob/*.txt", &mut host, 0)
        .unwrap();
    assert_eq!(result.stdout, ["/tmp/glob/file.txt"]);
    assert_eq!(
        host.virtual_directory_timestamps("/tmp/glob"),
        Some(emulator_core::VirtualTimestamps {
            accessed_millis: emulator_core::Host::virtual_time(&host).unix_millis,
            ..original
        })
    );
    host.set_virtual_directory_timestamps("/tmp/glob", original)
        .unwrap();
    host.set_virtual_directory_mode("/tmp/glob", 0o100).unwrap();
    let result = BashEmulator::new()
        .emulate("echo /tmp/glob/*.txt", &mut host, 0)
        .unwrap();
    assert_eq!(result.stdout, ["/tmp/glob/*.txt"]);
    assert_eq!(
        host.virtual_directory_timestamps("/tmp/glob"),
        Some(original)
    );
}

#[test]
fn directory_listing_updates_access_time_only_when_readable() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/clock-dir").unwrap();
    host.add_virtual_file("/tmp/clock-dir/file", b"data")
        .unwrap();
    let original = emulator_core::VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    host.set_virtual_directory_timestamps("/tmp/clock-dir", original)
        .unwrap();
    let result = BashEmulator::new()
        .emulate("ls /tmp/clock-dir/file", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        host.virtual_directory_timestamps("/tmp/clock-dir"),
        Some(original)
    );
    let result = BashEmulator::new()
        .emulate("ls /tmp/clock-dir", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        host.virtual_directory_timestamps("/tmp/clock-dir"),
        Some(emulator_core::VirtualTimestamps {
            accessed_millis: emulator_core::Host::virtual_time(&host).unix_millis,
            ..original
        })
    );
    host.set_virtual_directory_timestamps("/tmp/clock-dir", original)
        .unwrap();
    host.set_virtual_directory_mode("/tmp/clock-dir", 0o300)
        .unwrap();
    let result = BashEmulator::new()
        .emulate("ls /tmp/clock-dir", &mut host, 0)
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert_eq!(
        host.virtual_directory_timestamps("/tmp/clock-dir"),
        Some(original)
    );
}

#[test]
fn file_parent_errors_do_not_abort_shell_execution() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/file", b"keep").unwrap();
    host.add_virtual_file("/tmp/input", b"data\n").unwrap();
    for script in [
        "cat /tmp/file/../input",
        "head /tmp/file/child",
        "source /tmp/file/child",
        "echo data > /tmp/file/child",
        "echo data < /tmp/file/child",
        "mkdir /tmp/file/child",
        "touch /tmp/file/child",
        "cp /tmp/input /tmp/file/child",
        "mv /tmp/input /tmp/file/child",
        "echo data | tee /tmp/file/child",
        "uniq /tmp/input /tmp/file/child",
    ] {
        let output = BashEmulator::new()
            .emulate(&format!("{script} || echo continued"), &mut host, 0)
            .unwrap_or_else(|error| panic!("{script}: {error}"));
        assert!(
            output.stdout.iter().any(|line| line == "continued"),
            "{script}"
        );
        assert!(
            output
                .stderr
                .iter()
                .any(|line| line.contains("Not a directory")),
            "{script}: {:?}",
            output.stderr
        );
    }
    assert_eq!(host.virtual_file("/tmp/file"), Some(&b"keep"[..]));
    assert_eq!(host.virtual_file("/tmp/input"), Some(&b"data\n"[..]));
}

#[test]
fn file_utilities_report_unreadable_operands() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/no-read", b"secret").unwrap();
    host.set_virtual_file_mode("/tmp/no-read", 0o200).unwrap();
    for (script, command) in [
        ("base64 /tmp/no-read", "base64"),
        ("gzip -d /tmp/no-read", "gzip"),
        ("cp /tmp/no-read /tmp/copied", "cp"),
    ] {
        let output = BashEmulator::new().emulate(script, &mut host, 0).unwrap();
        assert_ne!(output.exit_code, 0, "{script}");
        assert!(output.stdout.is_empty(), "{script}");
        assert_eq!(
            output.stderr,
            [format!("{command}: /tmp/no-read: Permission denied")],
            "{script}"
        );
    }
    assert!(host.virtual_file("/tmp/copied").is_none());
}

#[test]
fn sourcing_unreadable_script_reports_permission_denied() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/no-source", b"echo should-not-run")
        .unwrap();
    host.set_virtual_file_mode("/tmp/no-source", 0o200).unwrap();
    let output = BashEmulator::new()
        .emulate("source /tmp/no-source", &mut host, 0)
        .unwrap();
    assert_ne!(output.exit_code, 0);
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, ["bash: /tmp/no-source: Permission denied"]);
}

#[test]
fn text_tools_report_unreadable_operands_and_continue() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/no-read", b"secret").unwrap();
    host.add_virtual_file("/tmp/readable", b"visible\n")
        .unwrap();
    host.set_virtual_file_mode("/tmp/no-read", 0o200).unwrap();
    for command in ["head", "tail", "sort", "uniq", "wc"] {
        let script = format!("{command} /tmp/no-read");
        let output = BashEmulator::new().emulate(&script, &mut host, 0).unwrap();
        assert_ne!(output.exit_code, 0, "{script}");
        assert_eq!(
            output.stderr,
            [format!("{command}: /tmp/no-read: Permission denied")],
            "{script}"
        );
    }
    let output = BashEmulator::new()
        .emulate("grep visible /tmp/no-read /tmp/readable", &mut host, 0)
        .unwrap();
    assert_ne!(output.exit_code, 0);
    assert_eq!(output.stderr, ["grep: /tmp/no-read: Permission denied"]);
    assert_eq!(output.stdout, ["/tmp/readable:visible"]);
}

#[test]
fn executable_file_tests_use_owner_execute_permission() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/tool", b"script").unwrap();
    host.add_virtual_directory("/tmp/dir").unwrap();
    host.set_virtual_file_mode("/tmp/tool", 0o001).unwrap();
    host.set_virtual_directory_mode("/tmp/dir", 0o001).unwrap();
    let mut emulator = BashEmulator::new();
    let output = emulator
        .emulate(
            "if [ -x /tmp/tool ]; then echo leaked; fi; \
             if [[ -x /tmp/dir ]]; then echo leaked; fi",
            &mut host,
            0,
        )
        .unwrap();
    assert!(output.stdout.is_empty());
    host.set_virtual_file_mode("/tmp/tool", 0o100).unwrap();
    host.set_virtual_directory_mode("/tmp/dir", 0o100).unwrap();
    let output = emulator
        .emulate(
            "if [ -x /tmp/tool ]; then echo file; fi; \
             if [[ -x /tmp/dir ]]; then echo directory; fi",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(output.stdout, ["file", "directory"]);
}

#[test]
fn chmod_reports_unsearchable_parent_without_changing_modes() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/private/file", b"evidence")
        .unwrap();
    host.add_virtual_directory("/tmp/private/child").unwrap();
    host.set_virtual_directory_mode("/tmp/private", 0o400)
        .unwrap();
    let output = BashEmulator::new()
        .emulate(
            "chmod 777 /tmp/private/file /tmp/private/child /tmp/private/missing",
            &mut host,
            0,
        )
        .unwrap();
    assert_ne!(output.exit_code, 0);
    assert_eq!(
        output.stderr,
        [
            "chmod: /tmp/private/file: Permission denied",
            "chmod: /tmp/private/child: Permission denied",
            "chmod: /tmp/private/missing: Permission denied",
        ]
    );
    assert_eq!(host.virtual_file_mode("/tmp/private/file"), Some(0o644));
    assert_eq!(
        host.virtual_directory_mode("/tmp/private/child"),
        Some(0o755)
    );
}

#[test]
fn ls_long_format_displays_virtual_permission_and_special_bits() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/entries/file", b"data").unwrap();
    host.add_virtual_directory("/tmp/entries/dir").unwrap();
    host.set_virtual_file_mode("/tmp/entries/file", 0o4751)
        .unwrap();
    host.set_virtual_directory_mode("/tmp/entries/dir", 0o2700)
        .unwrap();
    let output = BashEmulator::new()
        .emulate("ls -l /tmp/entries", &mut host, 0)
        .unwrap();
    assert_eq!(
        output.stdout,
        [
            "drwx--S--- 1 analysis analysis        0 Jan  1 00:00 dir",
            "-rwsr-x--x 1 analysis analysis        4 Jan  1 00:00 file",
        ]
    );
}

#[test]
fn metadata_queries_respect_parent_search_permission() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/private/file", b"evidence")
        .unwrap();
    host.add_virtual_directory("/tmp/private/child").unwrap();
    host.set_virtual_directory_mode("/tmp/private", 0o400)
        .unwrap();
    let mut emulator = BashEmulator::new();
    let output = emulator
        .emulate(
            "if [ -e /tmp/private/file ]; then echo leaked; fi; \
             if [ -d /tmp/private/child ]; then echo leaked; fi; \
             if [[ -f /tmp/private/file ]]; then echo leaked; fi; \
             if [[ -d /tmp/private/child ]]; then echo leaked; fi",
            &mut host,
            0,
        )
        .unwrap();
    assert!(output.stdout.is_empty());
    let output = emulator
        .emulate("ls /tmp/private/file", &mut host, 0)
        .unwrap();
    assert_ne!(output.exit_code, 0);
    assert_eq!(
        output.stderr,
        ["ls: cannot access '/tmp/private/file': Permission denied"]
    );
    assert_eq!(
        host.virtual_file("/tmp/private/file"),
        Some(&b"evidence"[..])
    );
}

#[test]
fn popd_denial_preserves_the_directory_stack() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/first").unwrap();
    host.add_virtual_directory("/tmp/second").unwrap();
    let mut emulator = BashEmulator::new();
    emulator
        .emulate("cd /tmp/first; cd /tmp/second", &mut host, 0)
        .unwrap();
    host.set_virtual_directory_mode("/tmp/first", 0o400)
        .unwrap();
    let output = emulator.emulate("popd", &mut host, 0).unwrap();
    assert_ne!(output.exit_code, 0);
    assert_eq!(output.stderr, ["bash: popd: /tmp/first: Permission denied"]);
    assert_eq!(
        emulator.emulate("pwd", &mut host, 0).unwrap().stdout,
        ["/tmp/second"]
    );
    host.set_virtual_directory_mode("/tmp/first", 0o700)
        .unwrap();
    let output = emulator
        .emulate("popd; echo \"$PWD\"", &mut host, 0)
        .unwrap();
    assert_eq!(output.exit_code, 0);
    assert_eq!(output.stdout, ["/tmp/first", "/tmp/first"]);
}

#[test]
fn directory_listing_and_cd_honor_distinct_read_and_search_permissions() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/permissions/file", b"data")
        .unwrap();
    host.set_virtual_directory_mode("/tmp/permissions", 0o300)
        .unwrap();
    let mut emulator = BashEmulator::new();
    let output = emulator
        .emulate("ls /tmp/permissions", &mut host, 0)
        .unwrap();
    assert_ne!(output.exit_code, 0);
    assert_eq!(
        output.stderr,
        ["ls: cannot open directory '/tmp/permissions': Permission denied"]
    );
    assert_eq!(
        emulator
            .emulate("cd /tmp/permissions", &mut host, 0)
            .unwrap()
            .exit_code,
        0
    );
    host.set_virtual_directory_mode("/tmp/permissions", 0o400)
        .unwrap();
    let output = emulator
        .emulate("ls /tmp/permissions", &mut host, 0)
        .unwrap();
    assert_eq!(output.exit_code, 0);
    assert_eq!(output.stdout, ["file"]);
    let output = emulator
        .emulate("cd /tmp/permissions", &mut host, 0)
        .unwrap();
    assert_ne!(output.exit_code, 0);
    assert_eq!(
        output.stderr,
        ["bash: cd: /tmp/permissions: Permission denied"]
    );
}

#[test]
fn directory_removal_reports_parent_and_recursive_permission_failure() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/locked/empty/nested")
        .unwrap();
    host.set_virtual_directory_mode("/tmp/locked", 0o500)
        .unwrap();
    let output = BashEmulator::new()
        .emulate("rmdir /tmp/locked/empty", &mut host, 0)
        .unwrap();
    assert_ne!(output.exit_code, 0);
    assert_eq!(
        output.stderr,
        ["rmdir: /tmp/locked/empty: Permission denied"]
    );
    host.set_virtual_directory_mode("/tmp/locked", 0o700)
        .unwrap();
    host.set_virtual_directory_mode("/tmp/locked/empty", 0o500)
        .unwrap();
    let output = BashEmulator::new()
        .emulate("rm -rf /tmp/locked/empty", &mut host, 0)
        .unwrap();
    assert_ne!(output.exit_code, 0);
    assert_eq!(output.stderr, ["rm: /tmp/locked/empty: Permission denied"]);
    assert!(emulator_core::Host::directory_exists(
        &host,
        "/tmp/locked/empty/nested"
    ));
}

#[test]
fn mkdir_reports_parent_directory_permission_failure() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/no-create").unwrap();
    host.set_virtual_directory_mode("/tmp/no-create", 0o500)
        .unwrap();
    let output = BashEmulator::new()
        .emulate("mkdir -p /tmp/no-create/child/grandchild", &mut host, 0)
        .unwrap();
    assert_ne!(output.exit_code, 0);
    assert_eq!(
        output.stderr,
        ["mkdir: /tmp/no-create/child: Permission denied"]
    );
    assert!(!emulator_core::Host::directory_exists(
        &host,
        "/tmp/no-create/child"
    ));
}

#[test]
fn forced_remove_reports_directory_permission_denial() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/no-delete/file", b"evidence")
        .unwrap();
    host.set_virtual_directory_mode("/tmp/no-delete", 0o500)
        .unwrap();
    let output = BashEmulator::new()
        .emulate("rm -f /tmp/no-delete/file", &mut host, 0)
        .unwrap();
    assert_ne!(output.exit_code, 0);
    assert_eq!(
        output.stderr,
        ["rm: /tmp/no-delete/file: Permission denied"]
    );
    assert_eq!(
        host.virtual_file("/tmp/no-delete/file"),
        Some(&b"evidence"[..])
    );
    let output = BashEmulator::new()
        .emulate("rm -f /tmp/no-delete/missing", &mut host, 0)
        .unwrap();
    assert_eq!(output.exit_code, 0);
}

#[test]
fn move_reports_parent_directory_permission_failure() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/from/file", b"source").unwrap();
    host.add_virtual_directory("/tmp/to").unwrap();
    host.set_virtual_directory_mode("/tmp/to", 0o500).unwrap();
    let output = BashEmulator::new()
        .emulate("mv /tmp/from/file /tmp/to/file", &mut host, 0)
        .unwrap();
    assert_ne!(output.exit_code, 0);
    assert_eq!(
        output.stderr,
        ["mv: cannot move /tmp/from/file to /tmp/to/file: Permission denied"]
    );
    assert_eq!(host.virtual_file("/tmp/from/file"), Some(&b"source"[..]));
    assert!(host.virtual_file("/tmp/to/file").is_none());
}

#[test]
fn move_does_not_require_read_permission_on_source() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/no-read", b"secret").unwrap();
    host.set_virtual_file_mode("/tmp/no-read", 0o200).unwrap();
    let output = BashEmulator::new()
        .emulate("mv /tmp/no-read /tmp/moved", &mut host, 0)
        .unwrap();
    assert_eq!(output.exit_code, 0);
    assert_eq!(host.virtual_file("/tmp/moved"), Some(&b"secret"[..]));
    assert!(host.virtual_file("/tmp/no-read").is_none());
}

#[test]
fn directory_write_permission_blocks_new_redirect_targets_but_not_existing_files() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/no-create/existing", b"before")
        .unwrap();
    host.set_virtual_directory_mode("/tmp/no-create", 0o500)
        .unwrap();
    let output = BashEmulator::new()
        .emulate("echo data > /tmp/no-create/new", &mut host, 0)
        .unwrap();
    assert_ne!(output.exit_code, 0);
    assert_eq!(
        output.stderr,
        ["bash: /tmp/no-create/new: Permission denied"]
    );
    let output = BashEmulator::new()
        .emulate("echo data > /tmp/no-create/existing", &mut host, 0)
        .unwrap();
    assert_eq!(output.exit_code, 0);
    assert_eq!(
        host.virtual_file("/tmp/no-create/existing"),
        Some(&b"data\n"[..])
    );
}

#[test]
fn inaccessible_parent_directory_blocks_file_reads_and_writes() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/private/file", b"secret")
        .unwrap();
    host.set_virtual_directory_mode("/tmp/private", 0o600)
        .unwrap();
    for script in [
        "cat /tmp/private/file",
        "echo ignored > /tmp/private/new",
        "echo ignored < /tmp/private/missing",
    ] {
        let output = BashEmulator::new().emulate(script, &mut host, 0).unwrap();
        assert_ne!(output.exit_code, 0, "{script}");
        assert!(output.stdout.is_empty(), "{script}");
        assert!(output.stderr[0].ends_with("Permission denied"), "{script}");
    }
    assert!(host.virtual_file("/tmp/private/new").is_none());
}

#[test]
fn failed_input_redirections_do_not_execute_commands() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/no-read", b"secret").unwrap();
    host.set_virtual_file_mode("/tmp/no-read", 0o200).unwrap();
    for (script, message) in [
        (
            "echo ran < /tmp/missing",
            "bash: /tmp/missing: No such file or directory",
        ),
        (
            "echo ran < /tmp/no-read",
            "bash: /tmp/no-read: Permission denied",
        ),
        (
            "{ echo ran; } < /tmp/no-read",
            "bash: /tmp/no-read: Permission denied",
        ),
    ] {
        let output = BashEmulator::new().emulate(script, &mut host, 0).unwrap();
        assert_ne!(output.exit_code, 0, "{script}");
        assert!(output.stdout.is_empty(), "{script}");
        assert_eq!(output.stderr, [message], "{script}");
    }
}

#[test]
fn bash_globs_require_directory_read_access() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/private/example.txt", b"data")
        .unwrap();
    host.set_virtual_directory_mode("/tmp/private", 0o100)
        .unwrap();
    let command = "echo /tmp/private/*.txt";
    let denied = BashEmulator::new().emulate(command, &mut host, 0).unwrap();
    assert_eq!(denied.stdout, ["/tmp/private/*.txt"]);
    host.set_virtual_directory_mode("/tmp/private", 0o700)
        .unwrap();
    let allowed = BashEmulator::new().emulate(command, &mut host, 0).unwrap();
    assert_eq!(allowed.stdout, ["/tmp/private/example.txt"]);
}

#[test]
fn bash_globs_do_not_cross_unsearchable_parent_components() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/locked").unwrap();
    host.add_virtual_file("/tmp/example.txt", b"data").unwrap();
    host.set_virtual_directory_mode("/tmp/locked", 0o400)
        .unwrap();
    let command = "echo /tmp/locked/../*.txt";
    let denied = BashEmulator::new().emulate(command, &mut host, 0).unwrap();
    assert_eq!(denied.stdout, ["/tmp/locked/../*.txt"]);
    host.set_virtual_directory_mode("/tmp/locked", 0o700)
        .unwrap();
    let allowed = BashEmulator::new().emulate(command, &mut host, 0).unwrap();
    assert_eq!(allowed.stdout, ["/tmp/example.txt"]);
}

#[test]
fn bash_file_utilities_check_search_before_parent_components() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/locked").unwrap();
    host.add_virtual_file("/tmp/data", b"evidence").unwrap();
    host.set_virtual_directory_mode("/tmp/locked", 0o400)
        .unwrap();
    for script in [
        "head /tmp/locked/../data",
        "base64 /tmp/locked/../data",
        "cp /tmp/locked/../data /tmp/copied",
        "mv /tmp/locked/../data /tmp/moved",
        "touch /tmp/locked/../new",
        "mkdir /tmp/locked/../newdir",
        "rm /tmp/locked/../data",
        "chmod 600 /tmp/locked/../data",
        "ls /tmp/locked/../data",
        "test -e /tmp/locked/../data",
        "cd /tmp/locked/..",
    ] {
        let output = BashEmulator::new().emulate(script, &mut host, 0).unwrap();
        assert_ne!(output.exit_code, 0, "{script}");
        assert_eq!(
            host.virtual_file("/tmp/data"),
            Some(&b"evidence"[..]),
            "{script}"
        );
        assert!(host.virtual_file("/tmp/copied").is_none());
        assert!(host.virtual_file("/tmp/moved").is_none());
        assert!(host.virtual_file("/tmp/new").is_none());
        assert!(!host.directory_exists("/tmp/newdir"));
        assert_eq!(host.virtual_file_mode("/tmp/data"), Some(0o644));
    }
    host.set_virtual_directory_mode("/tmp/locked", 0o700)
        .unwrap();
    let output = BashEmulator::new()
        .emulate(
            "cd /tmp/locked/..; pwd; ls /tmp/locked/../data; cp /tmp/locked/../data /tmp/copied",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(output.exit_code, 0);
    assert_eq!(output.stdout, ["/tmp", "/tmp/locked/../data"]);
    assert_eq!(host.virtual_file("/tmp/copied"), Some(&b"evidence"[..]));
}

#[test]
fn bash_reads_and_redirects_check_search_before_parent_components() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/locked").unwrap();
    host.add_virtual_file("/tmp/data", b"evidence").unwrap();
    host.set_virtual_directory_mode("/tmp/locked", 0o400)
        .unwrap();
    for script in [
        "cat /tmp/locked/../data",
        "source /tmp/locked/../data",
        "cat < /tmp/locked/../data",
        "echo changed > /tmp/locked/../data",
    ] {
        let output = BashEmulator::new().emulate(script, &mut host, 0).unwrap();
        assert_ne!(output.exit_code, 0, "{script}");
        assert!(
            output
                .stderr
                .iter()
                .any(|line| line.contains("Permission denied")),
            "{script}: {:?}",
            output.stderr
        );
        assert_eq!(host.virtual_file("/tmp/data"), Some(&b"evidence"[..]));
    }
}

#[test]
fn uniq_reports_denied_output_file() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/input", b"one\none\n").unwrap();
    host.add_virtual_file("/tmp/output", b"keep").unwrap();
    host.set_virtual_file_mode("/tmp/output", 0o400).unwrap();
    let result = BashEmulator::new()
        .emulate("uniq /tmp/input /tmp/output || echo failed", &mut host, 0)
        .unwrap();
    assert_eq!(result.stdout, ["failed"]);
    assert_eq!(result.stderr, ["uniq: /tmp/output: Permission denied"]);
    assert_eq!(host.virtual_file("/tmp/output"), Some(&b"keep"[..]));
}

#[test]
fn tee_reports_denied_destinations_and_preserves_output() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/protected", b"keep").unwrap();
    host.set_virtual_file_mode("/tmp/protected", 0o400).unwrap();
    let result = BashEmulator::new()
        .emulate(
            "printf data | tee /tmp/protected /tmp/allowed",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.exit_code, 1);
    assert_eq!(result.stdout_bytes.as_deref(), Some(&b"data"[..]));
    assert_eq!(result.stderr, ["tee: /tmp/protected: Permission denied"]);
    assert_eq!(host.virtual_file("/tmp/protected"), Some(&b"keep"[..]));
    assert_eq!(host.virtual_file("/tmp/allowed"), Some(&b"data"[..]));
}

#[test]
fn copy_and_move_target_directories_and_reject_empty_paths() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/destination").unwrap();
    host.add_virtual_file("/tmp/copy-source", b"copy").unwrap();
    host.add_virtual_file("/tmp/move-source", b"move").unwrap();
    let mut emulator = BashEmulator::new();
    let result = emulator
        .emulate(
            "cp /tmp/copy-source /tmp/destination; mv /tmp/move-source /tmp/destination",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        host.virtual_file("/tmp/destination/copy-source"),
        Some(&b"copy"[..])
    );
    assert_eq!(
        host.virtual_file("/tmp/destination/move-source"),
        Some(&b"move"[..])
    );
    assert!(host.virtual_file("/tmp/move-source").is_none());
    for command in [
        "cp '' /tmp/destination",
        "cp /tmp/copy-source ''",
        "mv '' /tmp/destination",
        "mv /tmp/copy-source ''",
    ] {
        let output = emulator.emulate(command, &mut host, 0).unwrap();
        assert_ne!(output.exit_code, 0, "{command}");
        assert!(output
            .stderr
            .iter()
            .any(|message| message.contains("No such file")));
        assert_eq!(host.virtual_file("/tmp/copy-source"), Some(&b"copy"[..]));
    }
    host.add_virtual_file("/tmp/conflict", b"unchanged")
        .unwrap();
    host.add_virtual_directory("/tmp/destination/conflict")
        .unwrap();
    for command in [
        "cp /tmp/conflict /tmp/destination || echo failed",
        "mv /tmp/conflict /tmp/destination || echo failed",
    ] {
        let output = emulator.emulate(command, &mut host, 0).unwrap();
        assert_eq!(output.stdout, ["failed"]);
        assert!(output
            .stderr
            .iter()
            .any(|message| message.contains("Is a directory")));
        assert_eq!(host.virtual_file("/tmp/conflict"), Some(&b"unchanged"[..]));
    }
}

#[test]
fn copy_reports_denied_destination_without_aborting() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/source", b"source").unwrap();
    host.add_virtual_file("/tmp/target", b"keep").unwrap();
    host.set_virtual_file_mode("/tmp/target", 0o400).unwrap();
    let result = BashEmulator::new()
        .emulate("cp /tmp/source /tmp/target || echo failed", &mut host, 0)
        .unwrap();
    assert_eq!(result.stdout, ["failed"]);
    assert_eq!(result.stderr, ["cp: /tmp/target: Permission denied"]);
    assert_eq!(host.virtual_file("/tmp/target"), Some(&b"keep"[..]));
}

#[test]
fn touch_reports_denied_creation_and_continues_other_operands() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/locked").unwrap();
    host.set_virtual_directory_mode("/tmp/locked", 0o500)
        .unwrap();
    let result = BashEmulator::new()
        .emulate("touch /tmp/locked/new /tmp/created", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 1);
    assert_eq!(result.stderr, ["touch: /tmp/locked/new: Permission denied"]);
    assert!(host.virtual_file("/tmp/locked/new").is_none());
    assert_eq!(host.virtual_file("/tmp/created"), Some(&b""[..]));
}

#[test]
fn touching_unreadable_files_preserves_their_contents() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/unreadable-touch", b"keep me")
        .unwrap();
    host.set_virtual_file_mode("/tmp/unreadable-touch", 0o200)
        .unwrap();
    let result = BashEmulator::new()
        .emulate("touch /tmp/unreadable-touch", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        host.virtual_file("/tmp/unreadable-touch"),
        Some(&b"keep me"[..])
    );
}

#[test]
fn touch_updates_access_and_modification_times_without_changing_creation() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/clock", b"unchanged").unwrap();
    host.set_virtual_file_timestamps(
        "/tmp/clock",
        emulator_core::VirtualTimestamps {
            created_millis: 10,
            modified_millis: 20,
            accessed_millis: 30,
        },
    )
    .unwrap();
    BashEmulator::new()
        .emulate("touch /tmp/clock", &mut host, 0)
        .unwrap();
    let now = host.virtual_time().unix_millis;
    assert_eq!(
        host.virtual_file_timestamps("/tmp/clock"),
        Some(emulator_core::VirtualTimestamps {
            created_millis: 10,
            modified_millis: now,
            accessed_millis: now,
        })
    );
    assert_eq!(host.virtual_file("/tmp/clock"), Some(&b"unchanged"[..]));
}

#[test]
fn touch_updates_directory_timestamps_without_creating_a_file() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/clock-dir").unwrap();
    host.set_virtual_directory_timestamps(
        "/tmp/clock-dir",
        emulator_core::VirtualTimestamps {
            created_millis: 10,
            modified_millis: 20,
            accessed_millis: 30,
        },
    )
    .unwrap();
    BashEmulator::new()
        .emulate("touch /tmp/clock-dir", &mut host, 0)
        .unwrap();
    let now = host.virtual_time().unix_millis;
    assert_eq!(
        host.virtual_directory_timestamps("/tmp/clock-dir"),
        Some(emulator_core::VirtualTimestamps {
            created_millis: 10,
            modified_millis: now,
            accessed_millis: now,
        })
    );
    assert!(host.virtual_file("/tmp/clock-dir").is_none());
}

#[test]
fn touch_and_chmod_follow_directory_symlinks() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/real").unwrap();
    host.create_symbolic_link("real", "/tmp/link").unwrap();
    let original = emulator_core::VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    host.set_virtual_directory_timestamps("/tmp/real", original)
        .unwrap();
    let result = BashEmulator::new()
        .emulate("touch /tmp/link; chmod 750 /tmp/link", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0, "{:?}", result.stderr);
    assert_eq!(host.virtual_directory_mode("/tmp/real"), Some(0o750));
    assert_eq!(
        host.virtual_directory_timestamps("/tmp/real"),
        Some(emulator_core::VirtualTimestamps {
            created_millis: original.created_millis,
            modified_millis: host.virtual_time().unix_millis,
            accessed_millis: host.virtual_time().unix_millis,
        })
    );
    assert_eq!(host.symbolic_link_target("/tmp/link"), Some("real"));
}

#[test]
fn path_type_collisions_report_shell_errors_without_aborting() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/directory").unwrap();
    host.add_virtual_file("/tmp/file", b"unchanged").unwrap();
    let result = BashEmulator::new()
        .emulate(
            "echo bad > /tmp/directory; mkdir /tmp/file; echo after",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["after"]);
    assert!(result
        .stderr
        .iter()
        .any(|line| line.contains("Is a directory")));
    assert!(result
        .stderr
        .iter()
        .any(|line| line.contains("File exists")));
    assert!(host.virtual_file("/tmp/directory").is_none());
    assert_eq!(host.virtual_file("/tmp/file"), Some(&b"unchanged"[..]));
}

#[test]
fn chmod_readonly_blocks_redirected_writes() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/protected", b"original")
        .unwrap();
    let output = BashEmulator::new()
        .emulate(
            "chmod 444 /tmp/protected; touch /tmp/should-not-exist > /tmp/protected",
            &mut host,
            0,
        )
        .unwrap();
    assert_ne!(output.exit_code, 0);
    assert_eq!(output.stderr, ["bash: /tmp/protected: Permission denied"]);
    assert_eq!(host.virtual_file("/tmp/protected"), Some(&b"original"[..]));
    assert!(host.virtual_file("/tmp/should-not-exist").is_none());
}

#[test]
fn output_redirection_opens_before_execution_and_keeps_its_handle() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/same", b"before").unwrap();
    let output = BashEmulator::new()
        .emulate("cat /tmp/same > /tmp/same", &mut host, 0)
        .unwrap();
    assert_eq!(output.exit_code, 0);
    assert_eq!(host.virtual_file("/tmp/same"), Some(&b""[..]));

    let output = BashEmulator::new()
        .emulate(
            "{ chmod 400 /tmp/same; echo after; } > /tmp/same",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(output.exit_code, 0);
    assert_eq!(host.virtual_file("/tmp/same"), Some(&b"after\n"[..]));
    assert_eq!(emulator_core::Host::open_virtual_file_count(&host), Some(0));
}

#[test]
fn input_and_output_redirections_are_opened_in_order() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/first", b"before").unwrap();
    let output = BashEmulator::new()
        .emulate("echo ran > /tmp/first < /tmp/missing", &mut host, 0)
        .unwrap();
    assert_ne!(output.exit_code, 0);
    assert_eq!(host.virtual_file("/tmp/first"), Some(&b""[..]));

    host.add_virtual_file("/tmp/same", b"before").unwrap();
    let output = BashEmulator::new()
        .emulate("cat < /tmp/same > /tmp/same", &mut host, 0)
        .unwrap();
    assert_eq!(output.exit_code, 0);
    assert_eq!(host.virtual_file("/tmp/same"), Some(&b""[..]));
    assert_eq!(emulator_core::Host::open_virtual_file_count(&host), Some(0));
    host.add_virtual_file("/tmp/second", b"before").unwrap();
    let output = BashEmulator::new()
        .emulate("echo ran < /tmp/missing > /tmp/second", &mut host, 0)
        .unwrap();
    assert_ne!(output.exit_code, 0);
    assert_eq!(host.virtual_file("/tmp/second"), Some(&b"before"[..]));
}

#[test]
fn replaced_output_descriptors_release_their_handles() {
    let limits = AnalysisLimits {
        max_open_virtual_files: 2,
        ..AnalysisLimits::default()
    };
    let mut host = VirtualHost::linux(limits);
    let output = BashEmulator::new()
        .emulate(
            "echo final > /tmp/one > /tmp/two > /tmp/three",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(output.exit_code, 0);
    assert_eq!(host.virtual_file("/tmp/one"), Some(&b""[..]));
    assert_eq!(host.virtual_file("/tmp/two"), Some(&b""[..]));
    assert_eq!(host.virtual_file("/tmp/three"), Some(&b"final\n"[..]));
    assert_eq!(emulator_core::Host::open_virtual_file_count(&host), Some(0));
    let output = BashEmulator::new()
        .emulate("cat /tmp/missing > /tmp/one 2>&1 > /tmp/two", &mut host, 0)
        .unwrap();
    assert_ne!(output.exit_code, 0);
    assert_eq!(
        host.virtual_file("/tmp/one"),
        Some(&b"cat: /tmp/missing: No such file\n"[..])
    );
    assert_eq!(host.virtual_file("/tmp/two"), Some(&b""[..]));
}

#[test]
fn failed_output_redirection_releases_previously_opened_handles() {
    let limits = AnalysisLimits {
        max_open_virtual_files: 1,
        ..AnalysisLimits::default()
    };
    let mut host = VirtualHost::linux(limits);
    let error = BashEmulator::new()
        .emulate("echo x > /tmp/one 2> /tmp/two", &mut host, 0)
        .unwrap_err();
    assert!(matches!(
        error,
        bash_emulator::BashError::Host(emulator_core::HostError::FileHandleLimit)
    ));
    assert_eq!(emulator_core::Host::open_virtual_file_count(&host), Some(0));
    assert_eq!(host.virtual_file("/tmp/one"), Some(&b""[..]));
}

#[test]
fn redirection_failures_follow_prior_stderr_redirects() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let output = BashEmulator::new()
        .emulate("echo ran 2> /tmp/errors < /tmp/missing", &mut host, 0)
        .unwrap();
    assert_ne!(output.exit_code, 0);
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
    assert_eq!(
        host.virtual_file("/tmp/errors"),
        Some(&b"bash: /tmp/missing: No such file or directory\n"[..])
    );
    assert_eq!(emulator_core::Host::open_virtual_file_count(&host), Some(0));
}

#[test]
fn failed_mixed_redirections_release_input_and_output_handles() {
    let limits = AnalysisLimits {
        max_open_virtual_files: 1,
        ..AnalysisLimits::default()
    };
    let mut host = VirtualHost::linux(limits);
    host.add_virtual_file("/tmp/input", b"data").unwrap();
    let error = BashEmulator::new()
        .emulate("echo x < /tmp/input > /tmp/output", &mut host, 0)
        .unwrap_err();
    assert!(matches!(
        error,
        bash_emulator::BashError::Host(emulator_core::HostError::FileHandleLimit)
    ));
    assert_eq!(emulator_core::Host::open_virtual_file_count(&host), Some(0));
    assert!(host.virtual_file("/tmp/output").is_none());
}

#[test]
fn chmod_updates_directory_permissions() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/dir").unwrap();
    let mut emulator = BashEmulator::new();
    let result = emulator
        .emulate("chmod 700 /tmp/dir", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(host.virtual_directory_mode("/tmp/dir"), Some(0o700));
    let result = emulator
        .emulate("chmod g+rx /tmp/dir", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(host.virtual_directory_mode("/tmp/dir"), Some(0o750));
}

#[test]
fn arithmetic_for_loops_update_variables_and_honor_conditions() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let mut emulator = BashEmulator::new();
    let result = emulator
        .emulate(
            "for ((i=0; i<3; i++)); do echo \"item:$i\"; done; echo \"final:$i\"",
            &mut host,
            0,
        )
        .unwrap();

    assert_eq!(result.stdout, ["item:0", "item:1", "item:2", "final:3"]);
}

#[test]
fn heredocs_supply_stdin_with_expansion_and_quoted_delimiters() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let mut emulator = BashEmulator::new();
    let result = emulator
        .emulate(
            "name=world\ncat <<EOF\nhello $name\nEOF\ncat <<'EOF'\nliteral $name\nEOF\ncat <<-EOF\n\tindented\n\tEOF\n",
            &mut host,
            0,
        )
        .unwrap();

    assert_eq!(result.stdout, ["hello world", "literal $name", "indented"]);
}

#[test]
fn arrays_ifs_and_virtual_globs_expand_deterministically() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let mut emulator = BashEmulator::new();
    let result = emulator
        .emulate(
            r#"
values=(one "two words" three)
for value in "${values[@]}"; do echo "array:$value"; done
echo "count:${#values[@]}"
IFS=,
joined=alpha,beta
for value in $joined; do echo "ifs:$value"; done
for value in alpha,beta; do echo "literal:$value"; done
touch /tmp/b.txt /tmp/a.txt /tmp/ignored.bin
for path in /tmp/*.txt; do echo "glob:$path"; done
"#,
            &mut host,
            0,
        )
        .unwrap();

    assert_eq!(
        result.stdout,
        [
            "array:one",
            "array:two words",
            "array:three",
            "count:3",
            "ifs:alpha",
            "ifs:beta",
            "literal:alpha,beta",
            "glob:/tmp/a.txt",
            "glob:/tmp/b.txt",
        ]
    );
}

#[test]
fn quoted_assignments_keep_spaces_and_only_expansions_split() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let mut emulator = BashEmulator::new();
    let result = emulator
        .emulate(
            r#"
title="one two"; echo "$title"
pair='a b' other=$title; echo "$pair|$other"
for word in $title; do echo "word:$word"; done
export greeting="hi there"; echo "$greeting"
IFS=,; v=alpha,beta; echo $v
echo alpha,beta
empty=""; set -- $empty "" x$empty; echo "$#"
"#,
            &mut host,
            0,
        )
        .unwrap();

    assert_eq!(
        result.stdout,
        [
            "one two",
            "a b|one two",
            "word:one",
            "word:two",
            "hi there",
            "alpha beta",
            "alpha,beta",
            "2",
        ]
    );
    assert!(result.stderr.is_empty(), "{:?}", result.stderr);
}

#[test]
fn ifs_non_whitespace_delimiters_preserve_empty_fields() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let result = BashEmulator::new()
        .emulate(
            r#"IFS=,; value=",a,,b,"; set -- $value
echo "$#"; echo "<$1>|<$2>|<$3>|<$4>"
value="one two"; set -- pre${value}" tail"; echo "$#"; echo "$1|$2"
"#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        ["4", "<>|<a>|<>|<b>", "1", "preone two tail|"]
    );
}

#[test]
fn unsupported_gzip_compression_does_not_consume_stdin() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let mut emulator = BashEmulator::new();
    emulator.set_stdin(b"remaining\n".to_vec());
    let result = emulator
        .emulate("gzip; read value; echo \"$value\"", &mut host, 0)
        .unwrap();
    assert_eq!(result.stdout, ["remaining"]);
    assert!(result
        .stderr
        .iter()
        .any(|line| line.contains("not modeled")));

    let mut emulator = BashEmulator::new();
    emulator.set_stdin(b"invalid gzip\n".to_vec());
    let result = emulator
        .emulate("gzip -d; read value; echo \"$value\"", &mut host, 0)
        .unwrap();
    assert_eq!(result.stdout, [""]);
    assert_eq!(result.stdin_consumed, 13);
}

#[test]
fn base64_tracks_the_source_actually_read() {
    use emulator_core::{CausalEntity, CausalRelation, Engine};

    for (script, source) in [
        ("cat /tmp/decoy | base64 -d /tmp/encoded", "/tmp/encoded"),
        ("cat /tmp/encoded | base64 -d", "/tmp/encoded"),
        ("cat /tmp/encoded | base64 | base64 -d", "/tmp/encoded"),
    ] {
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        host.write_file("/tmp/decoy", b"decoy", false, Engine::Bash, 0)
            .unwrap();
        host.write_file("/tmp/encoded", b"aGVsbG8=", false, Engine::Bash, 0)
            .unwrap();
        let result = BashEmulator::new().emulate(script, &mut host, 0).unwrap();
        assert_eq!(result.exit_code, 0, "{script}");
        let decoded_sources: Vec<_> = host
            .snapshot()
            .causal_edges
            .into_iter()
            .filter(|edge| edge.relation == CausalRelation::Decoded)
            .map(|edge| edge.from)
            .collect();
        assert_eq!(
            decoded_sources,
            [CausalEntity::VirtualFile {
                path: source.into()
            }],
            "{script}"
        );
    }
}

#[test]
fn cat_interleaves_files_and_standard_input_once() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    for (path, bytes) in [
        ("/tmp/a", &b"A"[..]),
        ("/tmp/b", &b"B"[..]),
        ("/tmp/-file", &b"F"[..]),
    ] {
        host.write_file(path, bytes, false, emulator_core::Engine::Bash, 0)
            .unwrap();
    }
    let mut emulator = BashEmulator::new();
    emulator.set_stdin(vec![0xff, b'\n']);
    let result = emulator
        .emulate("cat /tmp/a - /tmp/b -", &mut host, 0)
        .unwrap();
    assert_eq!(result.stdout_bytes, Some(vec![b'A', 0xff, b'\n', b'B']));
    assert_eq!(result.stdin_consumed, 2);

    let mut emulator = BashEmulator::new();
    emulator.set_stdin(b"remaining\n".to_vec());
    let result = emulator
        .emulate(
            "cd /tmp; cat -- -file; read value; echo \"$value\"",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout_bytes, Some(b"Fremaining\n".to_vec()));
}

#[test]
fn input_streams_advance_reads_and_keep_bytes_faithful() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.write_file(
        "/tmp/binary",
        &[0, 255, b'\n', 1, b'\r'],
        false,
        emulator_core::Engine::Bash,
        0,
    )
    .unwrap();
    let mut emulator = BashEmulator::new();
    let result = emulator
        .emulate(
            r#"
printf 'one\ntwo\n' > /tmp/lines
{ read first; read second; } < /tmp/lines
echo "$first,$second"
while read line; do echo "loop:$line"; done < /tmp/lines
{ read skipped; cat; } < /tmp/lines
touch /tmp/empty; read nothing < /tmp/empty; echo "eof:$?"
printf last > /tmp/partial; read partial < /tmp/partial; echo "partial:$?:$partial"
printf hello > /tmp/count
wc -c < /tmp/count
printf hello | wc -c
echo hello | wc -c
printf a; printf 'b\n'
cat < /tmp/binary > /tmp/redirected
cat /tmp/binary | cat > /tmp/piped
{ cat; } < /tmp/binary > /tmp/grouped
echo hi | base64
printf hello | tee /tmp/teed > /dev/null
"#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        [
            "one,two",
            "loop:one",
            "loop:two",
            "two",
            "eof:1",
            "partial:1:last",
            "5",
            "5",
            "6",
            "ab",
            "aGkK",
        ]
    );
    assert_eq!(host.virtual_file("/tmp/count"), Some(&b"hello"[..]));
    assert_eq!(host.virtual_file("/tmp/teed"), Some(&b"hello"[..]));
    assert_eq!(host.virtual_file("/tmp/partial"), Some(&b"last"[..]));
    for path in ["/tmp/redirected", "/tmp/piped", "/tmp/grouped"] {
        assert_eq!(
            host.virtual_file(path),
            Some(&[0, 255, b'\n', 1, b'\r'][..]),
            "{path}"
        );
    }
}

#[test]
fn read_preserves_non_ifs_whitespace() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let mut emulator = BashEmulator::new();
    emulator.set_stdin("first\r\nsecond\u{a0}value\n".as_bytes().to_vec());
    let result = emulator
        .emulate(
            r#"read -r first; read -r second; printf '<%s>|<%s>' "$first" "$second""#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout_bytes.as_deref(),
        Some("<first\r>|<second\u{a0}value>".as_bytes())
    );
}

#[test]
fn read_uses_ifs_and_preserves_last_variable_remainder() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let mut emulator = BashEmulator::new();
    emulator.set_stdin(b",a,,b,\n  one  two  three   \n a,b \n".to_vec());
    let result = emulator
        .emulate(
            r#"IFS=,; read -r a b c; printf '<%s>|<%s>|<%s>\n' "$a" "$b" "$c"
IFS=' '; read -r a b; printf '<%s>|<%s>\n' "$a" "$b"
IFS=; read -r a b; printf '<%s>|<%s>\n' "$a" "$b""#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout_bytes.as_deref(),
        Some(b"<>|<a>|<,b,>\n<one>|<two  three>\n< a,b >|<>\n".as_slice())
    );
}

#[test]
fn read_handles_trailing_and_adjacent_ifs_delimiters() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let mut emulator = BashEmulator::new();
    emulator.set_stdin(b"x,\nx,,\n,,\nx,y,\nx,y,,\n".to_vec());
    let result = emulator
        .emulate(
            r#"IFS=,
read -r a; printf '<%s>\n' "$a"
read -r a; printf '<%s>\n' "$a"
read -r a; printf '<%s>\n' "$a"
read -r a b; printf '<%s>|<%s>\n' "$a" "$b"
read -r a b; printf '<%s>|<%s>\n' "$a" "$b""#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout_bytes.as_deref(),
        Some(b"<x>\n<x,,>\n<,,>\n<x>|<y>\n<x>|<y,,>\n".as_slice())
    );
}

#[test]
fn read_without_names_sets_reply_without_splitting() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let mut emulator = BashEmulator::new();
    emulator.set_stdin(b"  alpha,beta  \n".to_vec());
    let result = emulator
        .emulate(r#"IFS=,; read -r; printf '<%s>' "$REPLY""#, &mut host, 0)
        .unwrap();
    assert_eq!(
        result.stdout_bytes.as_deref(),
        Some(b"<  alpha,beta  >".as_slice())
    );
}

#[test]
fn read_at_eof_clears_destination_variables() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let mut emulator = BashEmulator::new();
    emulator.set_stdin(Vec::new());
    let result = emulator
        .emulate(
            r#"x=old; y=old; REPLY=old; read -r x y; printf '<%s>|<%s>|%s\n' "$x" "$y" "$?"; read -r; printf '<%s>|%s\n' "$REPLY" "$?""#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout_bytes.as_deref(),
        Some(b"<>|<>|1\n<>|1\n".as_slice())
    );
}

#[test]
fn read_interprets_backslashes_unless_raw_mode_is_requested() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let mut emulator = BashEmulator::new();
    emulator.set_stdin(b"one\\ two,three\\,four\njoin\\\ncontinued\nraw\\ space\n".to_vec());
    let result = emulator
        .emulate(
            r#"IFS=' ,'; read a b; printf '<%s>|<%s>\n' "$a" "$b"
IFS=; read joined; printf '<%s>\n' "$joined"
read -r raw; printf '<%s>\n' "$raw""#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout_bytes.as_deref(),
        Some(b"<one two>|<three,four>\n<joincontinued>\n<raw\\ space>\n".as_slice())
    );
}

#[test]
fn read_escape_handling_preserves_reply_and_eof_status() {
    for (input, expected) in [
        (b"\\  value\\ \n".as_slice(), b"<  value >|0".as_slice()),
        (b"abc\\\n".as_slice(), b"<abc>|1".as_slice()),
        (b"abc\\".as_slice(), b"<abc>|1".as_slice()),
    ] {
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        let mut emulator = BashEmulator::new();
        emulator.set_stdin(input.to_vec());
        let result = emulator
            .emulate(r#"read; printf '<%s>|%s' "$REPLY" "$?""#, &mut host, 0)
            .unwrap();
        assert_eq!(result.stdout_bytes.as_deref(), Some(expected));
    }
}

#[test]
fn failed_redirected_commands_restore_stdin() {
    for source in [
        "{ while true; do echo loop; done; } < /tmp/lines",
        "fail() { while true; do echo loop; done; }; fail < /tmp/lines",
    ] {
        let mut host = VirtualHost::linux(AnalysisLimits {
            max_loop_iterations: 2,
            ..AnalysisLimits::default()
        });
        host.write_file(
            "/tmp/lines",
            b"leaked\n",
            false,
            emulator_core::Engine::Bash,
            0,
        )
        .unwrap();
        let mut emulator = BashEmulator::new();
        assert!(emulator.emulate(source, &mut host, 0).is_err());
        let result = emulator
            .emulate("read word; echo \"$?:$word\"", &mut host, 0)
            .unwrap();
        assert_eq!(result.stdout, ["1:"], "{source}");
    }
}

#[test]
fn subshell_reads_advance_inherited_input() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let result = BashEmulator::new()
        .emulate(
            "printf 'one\\ntwo\\n' > /tmp/lines; { ( read first ); read second; echo \"$second\"; } < /tmp/lines",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["two"]);
}

#[test]
fn text_tools_read_virtual_file_operands() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let mut emulator = BashEmulator::new();
    let result = emulator
        .emulate(
            r#"
printf 'b\na\nb\nb\n' > /tmp/data
printf 'z\n' > /tmp/other
head -n 1 /tmp/data
tail -n 2 /tmp/data
grep a /tmp/data
sort /tmp/data
uniq /tmp/data
wc -l /tmp/data
wc -c /tmp/data /tmp/other
echo piped | head -n 1 -
echo piped | grep -i P - /tmp/other /tmp/data
head -n 1 /tmp/data /tmp/other
cd /tmp && sort other data | uniq
head /tmp/missing; echo "head:$?"
grep a /tmp/data /tmp/missing; echo "grep:$?"
wc /tmp/missing; echo "wc:$?"
uniq /tmp/data /tmp/unique
"#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        [
            "b",
            "b",
            "b",
            "a",
            "a",
            "b",
            "b",
            "b",
            "b",
            "a",
            "b",
            "4 /tmp/data",
            "8 /tmp/data",
            "2 /tmp/other",
            "10 total",
            "piped",
            "(standard input):piped",
            "==> /tmp/data <==",
            "b",
            "",
            "==> /tmp/other <==",
            "z",
            "a",
            "b",
            "z",
            "head:1",
            "/tmp/data:a",
            "grep:2",
            "wc:1",
        ]
    );
    assert_eq!(
        result.stderr,
        [
            "head: /tmp/missing: No such file or directory",
            "grep: /tmp/missing: No such file or directory",
            "wc: /tmp/missing: No such file or directory",
        ]
    );
    assert_eq!(host.virtual_file("/tmp/unique"), Some(&b"b\na\nb\n"[..]));
}

#[test]
fn text_tool_file_operands_do_not_consume_unrelated_stdin() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let result = BashEmulator::new()
        .emulate(
            r#"
printf 'b\na\n' > /tmp/data
printf 'first\nsecond\n' > /tmp/input
{ head -n 1 /tmp/data; read x; echo "head:$x"; } < /tmp/input
{ tail -n 1 /tmp/data; read x; echo "tail:$x"; } < /tmp/input
{ grep a /tmp/data; read x; echo "grep:$x"; } < /tmp/input
{ sort /tmp/data; read x; echo "sort:$x"; } < /tmp/input
{ uniq /tmp/data; read x; echo "uniq:$x"; } < /tmp/input
{ wc -l /tmp/data; read x; echo "wc:$x"; } < /tmp/input
printf 'b\na\n' | sort - -
"#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        [
            "b",
            "head:first",
            "a",
            "tail:first",
            "a",
            "grep:first",
            "a",
            "b",
            "sort:first",
            "b",
            "a",
            "uniq:first",
            "2 /tmp/data",
            "wc:first",
            "a",
            "b",
        ]
    );
}

#[test]
fn head_and_tail_preserve_file_bytes_without_final_newline() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.write_file(
        "/tmp/input",
        b"one\ntwo",
        false,
        emulator_core::Engine::Bash,
        0,
    )
    .unwrap();
    let result = BashEmulator::new()
        .emulate(
            "head -n 2 /tmp/input | wc -c; tail -n 1 /tmp/input | wc -c; \
             head -c 2 /tmp/input | wc -c; tail -c 2 /tmp/input | wc -c",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["7", "3", "2", "2"]);
}

#[test]
fn output_process_substitution_consumes_virtual_output() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let mut emulator = BashEmulator::new();
    let result = emulator
        .emulate(
            "echo captured > >(cat > /tmp/captured); cat /tmp/captured",
            &mut host,
            0,
        )
        .unwrap();

    assert_eq!(result.stdout, ["captured"]);
}

#[test]
fn output_process_substitution_propagates_read_limits() {
    let minimum = 4 + std::mem::size_of::<String>() + 3;
    for (limit, succeeds) in [(3, false), (minimum, true)] {
        let mut host = VirtualHost::linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = BashEmulator::new().emulate(
            "echo abc > >(cat > /tmp/output); echo after",
            &mut host,
            0,
        );
        if succeeds {
            assert_eq!(result.unwrap().stdout, ["after"]);
            assert_eq!(host.virtual_file("/tmp/output"), Some(b"abc\n".as_slice()));
            assert_eq!(host.snapshot().limits_reached, 0);
        } else {
            assert!(matches!(
                result,
                Err(bash_emulator::BashError::Host(
                    emulator_core::HostError::MemoryLimit
                ))
            ));
            assert!(host.virtual_file("/tmp/output").is_none());
            assert_eq!(host.snapshot().limits_reached, 1);
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn redirected_group_output_is_visible_to_later_commands() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    BashEmulator::new()
        .emulate(
            r#"{ printf A; printf "$(cat /tmp/out)"; } > /tmp/out"#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(host.virtual_file("/tmp/out"), Some(&b"AA"[..]));
}

#[test]
fn external_command_stdin_copy_respects_shared_memory_budget() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(2),
        ..AnalysisLimits::default()
    });
    let mut shell = BashEmulator::new();
    shell.set_stdin(b"abc".to_vec());
    assert!(matches!(
        shell.emulate("missing-tool; echo after", &mut host, 0),
        Err(bash_emulator::BashError::Host(
            emulator_core::HostError::MemoryLimit
        ))
    ));
    assert_eq!(host.memory_budget().unwrap().used(), 0);

    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(3),
        ..AnalysisLimits::default()
    });
    let result = shell.emulate("missing-tool", &mut host, 0).unwrap();
    assert_eq!(result.exit_code, 127);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn nested_sourced_scripts_share_memory_budget() {
    let outer = b"source /tmp/inner";
    let inner = b":";
    for enough in [false, true] {
        let mut host = VirtualHost::linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(outer.len() + inner.len() - usize::from(!enough)),
            ..AnalysisLimits::default()
        });
        host.add_virtual_file("/tmp/outer", outer).unwrap();
        host.add_virtual_file("/tmp/inner", inner).unwrap();
        let result = BashEmulator::new().emulate("source /tmp/outer; echo after", &mut host, 0);
        if enough {
            assert_eq!(result.unwrap().stdout, ["after"]);
        } else {
            assert!(matches!(
                result,
                Err(bash_emulator::BashError::Host(
                    emulator_core::HostError::MemoryLimit
                ))
            ));
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }

    let invalid_utf8 = b"#\xff\n:";
    let decoded_len = "#\u{fffd}\n:".len();
    for enough in [false, true] {
        let mut host = VirtualHost::linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(
                invalid_utf8.len() + decoded_len - usize::from(!enough),
            ),
            ..AnalysisLimits::default()
        });
        host.add_virtual_file("/tmp/invalid", invalid_utf8).unwrap();
        let result = BashEmulator::new().emulate("source /tmp/invalid", &mut host, 0);
        if enough {
            assert_eq!(result.unwrap().exit_code, 0);
        } else {
            assert!(matches!(
                result,
                Err(bash_emulator::BashError::Host(
                    emulator_core::HostError::MemoryLimit
                ))
            ));
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn env_passes_inherited_stdin_to_nested_commands() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let mut shell = BashEmulator::new();
    shell.set_stdin(b"abc".to_vec());
    let result = shell.emulate("env cat; cat", &mut host, 0).unwrap();
    assert_eq!(result.stdout_bytes.as_deref(), Some(&b"abc"[..]));
}

#[test]
fn env_assignments_do_not_escape_to_the_parent() {
    for command in [
        "env KEEP=temporary NEW=value",
        "env KEEP=temporary KEEP=again NEW=value printf ok",
    ] {
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        host.set_environment("KEEP", "original");
        let result = BashEmulator::new().emulate(command, &mut host, 0).unwrap();
        assert_eq!(result.exit_code, 0);
        if command == "env KEEP=temporary NEW=value" {
            assert!(result.stdout.iter().any(|line| line == "KEEP=temporary"));
            assert!(result.stdout.iter().any(|line| line == "NEW=value"));
        }
        assert_eq!(host.environment("KEEP"), Some("original"));
        assert_eq!(host.environment("NEW"), None);
    }

    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(0),
        ..AnalysisLimits::default()
    });
    host.set_environment("KEEP", "original");
    let mut shell = BashEmulator::new();
    shell.set_stdin(b"x".to_vec());
    assert!(matches!(
        shell.emulate("env KEEP=temporary NEW=value missing-tool", &mut host, 0),
        Err(bash_emulator::BashError::Host(
            emulator_core::HostError::MemoryLimit
        ))
    ));
    assert_eq!(host.environment("KEEP"), Some("original"));
    assert_eq!(host.environment("NEW"), None);
}

#[test]
fn ln_creates_shared_hard_links_without_copying_content() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_virtual_files: 1,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file("/tmp/source", b"before").unwrap();
    let result = BashEmulator::new()
        .emulate(
            "ln /tmp/source /tmp/alias; printf after > /tmp/alias; cat /tmp/source",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["after"]);
    assert_eq!(
        host.virtual_file_id("/tmp/source"),
        host.virtual_file_id("/tmp/alias")
    );
    assert_eq!(host.virtual_file("/tmp/source"), Some(&b"after"[..]));
}

#[test]
fn ln_reports_errors_and_continues_multiple_sources() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/source", b"data").unwrap();
    host.add_virtual_directory("/tmp/target").unwrap();
    let result = BashEmulator::new()
        .emulate("ln /tmp/missing /tmp/source /tmp/target", &mut host, 0)
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(!result.stderr.is_empty());
    assert_eq!(
        host.virtual_file_id("/tmp/source"),
        host.virtual_file_id("/tmp/target/source")
    );
}

#[test]
fn ln_uses_current_directory_for_a_single_source() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/source", b"data").unwrap();
    host.add_virtual_directory("/tmp/target").unwrap();
    let result = BashEmulator::new()
        .emulate("cd /tmp/target; ln /tmp/source", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        host.virtual_file_id("/tmp/source"),
        host.virtual_file_id("/tmp/target/source")
    );
}

#[test]
fn ln_symbolic_links_follow_absolute_and_relative_targets() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/target", b"absolute\n").unwrap();
    host.add_virtual_directory("/tmp/real").unwrap();
    host.add_virtual_directory("/tmp/sub").unwrap();
    host.add_virtual_file("/tmp/real/file", b"relative\n")
        .unwrap();
    let result = BashEmulator::new()
        .emulate(
            "ln -s /tmp/target /tmp/absolute; ln -s ../real /tmp/sub/relative; printf 'changed\\n' > /tmp/absolute; printf 'written\\n' > /tmp/sub/relative/new; cat /tmp/target /tmp/real/new /tmp/sub/relative/file",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.exit_code, 0, "{}", result.stderr.join("\n"));
    assert_eq!(result.stdout, ["changed", "written", "relative"]);
}

#[test]
fn ln_symbolic_links_can_dangle_until_target_is_created() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let result = BashEmulator::new()
        .emulate("ln -s later /tmp/dangling", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0, "{}", result.stderr.join("\n"));
    assert_eq!(host.symbolic_link_target("/tmp/dangling"), Some("later"));
    assert!(host.virtual_file("/tmp/dangling").is_none());
    let result = BashEmulator::new()
        .emulate("cat /tmp/dangling", &mut host, 0)
        .unwrap();
    assert_ne!(result.exit_code, 0);
    host.add_virtual_file("/tmp/later", b"created").unwrap();
    let result = BashEmulator::new()
        .emulate("cat /tmp/dangling", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0, "{}", result.stderr.join("\n"));
    assert_eq!(result.stdout, ["created"]);
}

#[test]
fn ln_force_symbolic_replaces_files_and_links_with_evidence() {
    for options in ["-sf", "-fs", "--symbolic --force"] {
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        host.add_virtual_file("/tmp/file", b"old-file").unwrap();
        host.create_symbolic_link("old-target", "/tmp/link")
            .unwrap();
        let script = format!(
            "ln {options} new-file /tmp/file; ln {options} new-link /tmp/link; readlink /tmp/file /tmp/link"
        );
        let result = BashEmulator::new().emulate(&script, &mut host, 0).unwrap();
        assert_eq!(result.exit_code, 0, "{options}: {:?}", result.stderr);
        assert_eq!(result.stdout, ["new-file", "new-link"]);
        assert_eq!(
            host.deleted_file_content(1).unwrap(),
            Some(b"old-file".to_vec())
        );
        assert_eq!(
            host.deleted_symbolic_link_content(1).unwrap(),
            Some(b"old-target".to_vec())
        );
    }
}

#[test]
fn ln_force_symbolic_stops_on_evidence_exhaustion_and_preserves_target() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_total_evidence_bytes: 3,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file("/tmp/file", b"old").unwrap();
    let error = BashEmulator::new()
        .emulate("ln -sf new /tmp/file; echo later", &mut host, 0)
        .unwrap_err();
    assert!(matches!(
        error,
        bash_emulator::BashError::Host(emulator_core::HostError::EvidenceLimit)
    ));
    assert_eq!(host.deleted_file_content(1).unwrap(), Some(b"old".to_vec()));
    assert!(host.symbolic_link_target("/tmp/file").is_none());
    assert!(host.virtual_file("/tmp/file").is_none());
}

#[test]
fn ln_force_symbolic_respects_directory_permissions() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/locked").unwrap();
    host.add_virtual_file("/tmp/locked/file", b"old").unwrap();
    host.set_virtual_directory_mode("/tmp/locked", 0o500)
        .unwrap();
    let result = BashEmulator::new()
        .emulate("ln -sf new /tmp/locked/file", &mut host, 0)
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert_eq!(
        host.virtual_file("/tmp/locked/file"),
        Some(b"old".as_slice())
    );
    assert!(host.deleted_files().is_empty());
}

#[test]
fn ln_force_hard_link_replaces_file_without_losing_source() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/source", b"new").unwrap();
    host.add_virtual_file("/tmp/destination", b"old").unwrap();
    let result = BashEmulator::new()
        .emulate("ln -f /tmp/source /tmp/destination", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0, "{:?}", result.stderr);
    assert_eq!(
        host.virtual_file_id("/tmp/source"),
        host.virtual_file_id("/tmp/destination")
    );
    assert_eq!(host.deleted_file_content(1).unwrap(), Some(b"old".to_vec()));
}

#[test]
fn ln_force_hard_link_never_unlinks_the_source_entry() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/real").unwrap();
    host.add_virtual_file("/tmp/real/source", b"data").unwrap();
    host.create_symbolic_link("/tmp/real", "/tmp/view").unwrap();
    for destination in ["/tmp/real/source", "/tmp/view/source"] {
        let result = BashEmulator::new()
            .emulate(
                &format!("ln -f /tmp/real/source {destination}"),
                &mut host,
                0,
            )
            .unwrap();
        assert_ne!(result.exit_code, 0, "{destination}");
        assert_eq!(
            host.virtual_file("/tmp/real/source"),
            Some(b"data".as_slice())
        );
        assert!(host.deleted_files().is_empty());
    }
}

#[test]
fn ln_force_hard_link_replaces_other_entries_without_following_them() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/source", b"data").unwrap();
    host.create_hard_link("/tmp/source", "/tmp/alias").unwrap();
    host.add_virtual_file("/tmp/referent", b"keep").unwrap();
    host.create_symbolic_link("/tmp/referent", "/tmp/link")
        .unwrap();
    let result = BashEmulator::new()
        .emulate(
            "ln -f /tmp/source /tmp/alias; ln --force /tmp/source /tmp/link",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.exit_code, 0, "{:?}", result.stderr);
    assert_eq!(
        host.virtual_file_id("/tmp/source"),
        host.virtual_file_id("/tmp/alias")
    );
    assert_eq!(
        host.virtual_file_id("/tmp/source"),
        host.virtual_file_id("/tmp/link")
    );
    assert_eq!(host.virtual_file("/tmp/referent"), Some(b"keep".as_slice()));
    assert_eq!(
        host.deleted_symbolic_link_content(1).unwrap(),
        Some(b"/tmp/referent".to_vec())
    );
}

#[test]
fn ln_force_hard_link_stops_on_evidence_exhaustion() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_total_evidence_bytes: 3,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file("/tmp/source", b"new").unwrap();
    host.add_virtual_file("/tmp/destination", b"old").unwrap();
    let error = BashEmulator::new()
        .emulate("ln -f /tmp/source /tmp/destination", &mut host, 0)
        .unwrap_err();
    assert!(matches!(
        error,
        bash_emulator::BashError::Host(emulator_core::HostError::EvidenceLimit)
    ));
    assert_eq!(host.virtual_file("/tmp/source"), Some(b"new".as_slice()));
    assert!(host.virtual_file("/tmp/destination").is_none());
    assert_eq!(host.deleted_file_content(1).unwrap(), Some(b"old".to_vec()));
}

fn run_ls(host: &mut VirtualHost, script: &str) -> bash_emulator::BashResult {
    BashEmulator::new().emulate(script, host, 0).unwrap()
}

fn linked_listing_host() -> VirtualHost {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/real/sub").unwrap();
    host.add_virtual_file("/tmp/real/file", b"data").unwrap();
    host.create_symbolic_link("/tmp/real", "/tmp/dirlink")
        .unwrap();
    host.create_symbolic_link("../absent", "/tmp/real/dangling")
        .unwrap();
    host.create_symbolic_link("loop", "/tmp/loop").unwrap();
    host
}

#[test]
fn ls_lists_live_and_dangling_links() {
    let mut host = linked_listing_host();
    let result = run_ls(&mut host, "ls /tmp/real");
    assert_eq!(result.stdout, ["dangling", "file", "sub"]);

    let result = run_ls(&mut host, "ls /tmp/real/dangling /tmp/loop");
    assert_eq!(result.exit_code, 0, "{:?}", result.stderr);
    assert_eq!(result.stdout, ["/tmp/real/dangling", "/tmp/loop"]);

    let result = run_ls(&mut host, "ls -l /tmp/real");
    assert_eq!(
        result.stdout[0],
        "lrwxrwxrwx 1 analysis analysis        9 Jan  1 00:00 dangling -> ../absent"
    );
    assert!(result.stdout[1].ends_with(" file"));
}

#[test]
fn cd_follows_directory_symlinks_and_checks_target_permissions() {
    let mut host = linked_listing_host();
    let result = run_ls(&mut host, "cd /tmp/dirlink; pwd; cat file");
    assert_eq!(result.exit_code, 0, "{:?}", result.stderr);
    assert_eq!(result.stdout, ["/tmp/dirlink", "data"]);

    host.set_virtual_directory_mode("/tmp/real", 0o600).unwrap();
    let result = run_ls(&mut host, "cd /tmp/dirlink");
    assert_ne!(result.exit_code, 0);
    assert!(result
        .stderr
        .iter()
        .any(|line| line.contains("Permission denied")));
}

#[test]
fn ls_follows_directory_links_except_as_long_format_operands() {
    let mut host = linked_listing_host();
    for script in [
        "ls /tmp/dirlink",
        "ls /tmp/dirlink/",
        "ls /tmp/dirlink/sub/..",
        "cd /tmp; ls dirlink",
    ] {
        let result = run_ls(&mut host, script);
        assert_eq!(result.stdout, ["dangling", "file", "sub"], "{script}");
    }

    let result = run_ls(&mut host, "ls -l /tmp/dirlink");
    assert_eq!(
        result.stdout,
        ["lrwxrwxrwx 1 analysis analysis        9 Jan  1 00:00 /tmp/dirlink -> /tmp/real"]
    );
    let result = run_ls(&mut host, "ls -l /tmp/dirlink/ /tmp/dirlink/file");
    assert_eq!(result.exit_code, 0, "{:?}", result.stderr);
    assert!(result.stdout.iter().any(|line| line.ends_with(" file")));
    assert!(result
        .stdout
        .last()
        .unwrap()
        .ends_with("4 Jan  1 00:00 /tmp/dirlink/file"));
    assert!(!host.directory_exists("/tmp/real/dirlink"));
    assert_eq!(host.symbolic_link_target("/tmp/dirlink"), Some("/tmp/real"));
}

#[test]
fn ls_directory_option_lists_operands_without_reading_directories() {
    let mut host = linked_listing_host();
    host.set_virtual_directory_mode("/tmp/real", 0o300).unwrap();
    let result = run_ls(
        &mut host,
        "ls -d /tmp/real /tmp/dirlink /tmp/real/dangling /tmp/dirlink/",
    );
    assert_eq!(result.exit_code, 0, "{:?}", result.stderr);
    assert_eq!(
        result.stdout,
        [
            "/tmp/real",
            "/tmp/dirlink",
            "/tmp/real/dangling",
            "/tmp/dirlink/"
        ]
    );
    let result = run_ls(&mut host, "ls -ld /tmp/dirlink /tmp/dirlink/");
    assert_eq!(result.exit_code, 0, "{:?}", result.stderr);
    assert!(result.stdout[0].starts_with('l'));
    assert!(result.stdout[0].ends_with("/tmp/dirlink -> /tmp/real"));
    assert!(result.stdout[1].starts_with('d'));
    assert!(result.stdout[1].ends_with("/tmp/dirlink/"));
    let result = run_ls(&mut host, "ls --directory /tmp/real/file /tmp/missing");
    assert_eq!(result.exit_code, 2);
    assert_eq!(result.stdout, ["/tmp/real/file"]);
    assert!(result.stderr[0].ends_with("No such file or directory"));
    assert_eq!(run_ls(&mut host, "ls -d").stdout, ["."]);
}

#[test]
fn ls_classifies_files_directories_and_links() {
    let mut host = linked_listing_host();
    host.add_virtual_file("/tmp/real/executable", b"").unwrap();
    host.set_virtual_file_mode("/tmp/real/executable", 0o610)
        .unwrap();
    for option in ["-F", "--classify"] {
        let result = run_ls(&mut host, &format!("ls {option} /tmp/real"));
        assert_eq!(result.exit_code, 0, "{option}: {:?}", result.stderr);
        assert_eq!(result.stdout, ["dangling@", "executable*", "file", "sub/"]);
    }
    let result = run_ls(&mut host, "ls -F /tmp/dirlink /tmp/dirlink/");
    assert_eq!(result.exit_code, 0, "{:?}", result.stderr);
    assert_eq!(result.stdout[0], "/tmp/dirlink@");
    assert!(result.stdout.iter().any(|line| line == "sub/"));
    let result = run_ls(&mut host, "ls -ldF /tmp/dirlink /tmp/dirlink/");
    assert!(result.stdout[0].ends_with("/tmp/dirlink@ -> /tmp/real"));
    assert!(result.stdout[1].ends_with("/tmp/dirlink//"));
}

#[test]
fn ls_all_takes_precedence_over_almost_all_in_either_order() {
    let mut host = linked_listing_host();
    for options in ["-aA", "-Aa"] {
        let result = run_ls(&mut host, &format!("ls {options} /tmp/real"));
        assert_eq!(&result.stdout[..2], [".", ".."], "{options}");
    }
}

#[test]
fn ls_reports_unfollowable_link_operands() {
    let mut host = linked_listing_host();
    for (operand, message) in [
        ("/tmp/loop/", "Too many levels of symbolic links"),
        ("/tmp/real/dangling/", "No such file or directory"),
        ("/tmp/dirlink/file/", "Not a directory"),
    ] {
        let result = run_ls(&mut host, &format!("ls {operand}"));
        assert_eq!(result.exit_code, 2, "{operand}: {:?}", result.stdout);
        assert_eq!(
            result.stderr,
            [format!("ls: cannot access '{operand}': {message}")]
        );
    }
}

#[test]
fn ls_through_links_keeps_search_and_read_permissions() {
    for (directory, mode) in [("/tmp/real", 0o300), ("/tmp/private", 0o600)] {
        let mut host = linked_listing_host();
        host.add_virtual_directory("/tmp/private").unwrap();
        host.create_symbolic_link("/tmp/real", "/tmp/private/link")
            .unwrap();
        host.set_virtual_directory_mode(directory, mode).unwrap();
        let result = run_ls(&mut host, "ls /tmp/private/link/");
        assert_eq!(result.exit_code, 2, "{directory}");
        assert!(result.stdout.is_empty(), "{directory}");
        assert!(result.stderr[0].ends_with("Permission denied"));
    }
}

#[test]
fn ls_shows_a_link_without_reading_an_inaccessible_target() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/private").unwrap();
    host.create_symbolic_link("/tmp/private/missing", "/tmp/link")
        .unwrap();
    host.set_virtual_directory_mode("/tmp/private", 0o600)
        .unwrap();
    let result = run_ls(&mut host, "ls /tmp/link");
    assert_eq!(result.exit_code, 0);
    assert_eq!(result.stdout, ["/tmp/link"]);
}

#[test]
fn ls_long_link_output_counts_the_complete_line_against_its_limit() {
    for (option, expected) in [
        (
            "-l",
            "lrwxrwxrwx 1 analysis analysis        7 Jan  1 00:00 /tmp/link -> missing",
        ),
        (
            "-lF",
            "lrwxrwxrwx 1 analysis analysis        7 Jan  1 00:00 /tmp/link@ -> missing",
        ),
    ] {
        for (limit, succeeds) in [(expected.len(), false), (expected.len() + 1, true)] {
            let mut host = VirtualHost::linux(AnalysisLimits {
                max_total_artifact_bytes: limit,
                ..AnalysisLimits::default()
            });
            host.create_symbolic_link("missing", "/tmp/link").unwrap();
            let result = run_ls(&mut host, &format!("ls {option} /tmp/link"));
            assert_eq!(result.exit_code == 0, succeeds, "{option}, limit: {limit}");
            if succeeds {
                assert_eq!(result.stdout, [expected]);
            }
        }
    }
}

#[test]
fn ls_bounds_long_format_link_target_output() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_total_artifact_bytes: 8,
        ..AnalysisLimits::default()
    });
    host.create_symbolic_link("missing", "/tmp/link").unwrap();
    let result = run_ls(&mut host, "ls -l /tmp/link /tmp/link");
    assert_ne!(result.exit_code, 0);
    assert!(result.stdout.is_empty());
}

#[test]
fn readlink_prints_the_stored_target_without_following_it() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let result = BashEmulator::new()
        .emulate(
            "ln -s ../missing /tmp/link; readlink /tmp/link",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(result.stdout, ["../missing"]);
}

#[test]
fn mkdir_parents_follows_directory_links_without_shadowing_them() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/real").unwrap();
    host.create_symbolic_link("/tmp/real", "/tmp/link").unwrap();
    let result = BashEmulator::new()
        .emulate("mkdir -p /tmp/link/new", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0, "{:?}", result.stderr);
    assert!(host.directory_exists("/tmp/real/new"));
    assert_eq!(host.symbolic_link_target("/tmp/link"), Some("/tmp/real"));
}

#[test]
fn rmdir_follows_linked_parents_but_rejects_the_link_itself() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/real/child").unwrap();
    host.create_symbolic_link("/tmp/real", "/tmp/link").unwrap();
    let mut bash = BashEmulator::new();
    let result = bash.emulate("rmdir /tmp/link/child", &mut host, 0).unwrap();
    assert_eq!(result.exit_code, 0);
    let result = bash.emulate("rmdir /tmp/link", &mut host, 0).unwrap();
    assert_eq!(result.exit_code, 1);
    assert!(result.stderr[0].ends_with("Not a directory"));
    assert!(host.directory_exists("/tmp/real"));
    assert_eq!(host.symbolic_link_target("/tmp/link"), Some("/tmp/real"));
    let result = bash.emulate("rmdir /tmp/link/", &mut host, 0).unwrap();
    assert_eq!(result.exit_code, 1);
    assert!(result.stderr[0].ends_with("Not a directory"));
    assert!(host.directory_exists("/tmp/real"));
}

#[test]
fn rmdir_preserves_a_trailing_separator_on_a_symbolic_link() {
    let mut host = VirtualHost::macos(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/real").unwrap();
    host.create_symbolic_link("/tmp/real", "/tmp/link").unwrap();
    let mut bash = BashEmulator::new();
    let result = bash.emulate("rmdir /tmp/link/", &mut host, 0).unwrap();
    assert_eq!(result.exit_code, 0);
    assert!(!host.directory_exists("/tmp/real"));
    assert_eq!(host.symbolic_link_target("/tmp/link"), Some("/tmp/real"));
}

#[test]
fn rmdir_rejects_final_dot_components_without_stopping_the_shell() {
    for path in [
        "/tmp/link/.",
        "/tmp/real/.",
        "/tmp/real/./",
        "/tmp/real/child/..",
    ] {
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        host.add_virtual_directory(if path.contains("/child/") {
            "/tmp/real/child"
        } else {
            "/tmp/real"
        })
        .unwrap();
        host.create_symbolic_link("/tmp/real", "/tmp/link").unwrap();
        let mut bash = BashEmulator::new();
        let result = bash
            .emulate(&format!("rmdir {path}; echo continued"), &mut host, 0)
            .unwrap();
        assert_eq!(result.stdout, ["continued"]);
        assert_eq!(result.stderr.len(), 1, "{path}");
        assert!(host.directory_exists("/tmp/real"), "{path}");
        if path.contains("/child/") {
            assert!(host.directory_exists("/tmp/real/child"), "{path}");
        }
        assert_eq!(host.symbolic_link_target("/tmp/link"), Some("/tmp/real"));
    }
}

#[test]
fn rmdir_reports_regular_files_as_not_directories() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/file", b"content").unwrap();
    let mut bash = BashEmulator::new();
    let result = bash.emulate("rmdir /tmp/file", &mut host, 0).unwrap();
    assert_eq!(result.exit_code, 1);
    assert_eq!(result.stderr, ["rmdir: /tmp/file: Not a directory"]);
    assert_eq!(
        host.virtual_file_content_range("/tmp/file", 0, 7).unwrap(),
        Some(b"content".to_vec())
    );
}

#[test]
fn mv_file_replaces_symbolic_link_and_retains_target_evidence() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/file", b"data").unwrap();
    host.create_symbolic_link("missing", "/tmp/link").unwrap();
    let mut bash = BashEmulator::new();
    let result = bash
        .emulate("mv /tmp/file /tmp/link; echo continued", &mut host, 0)
        .unwrap();
    assert_eq!(result.stdout, ["continued"]);
    assert!(result.stderr.is_empty());
    assert_eq!(host.symbolic_link_target("/tmp/link"), None);
    assert_eq!(host.virtual_file("/tmp/link"), Some(b"data".as_slice()));
    assert_eq!(
        host.displaced_symbolic_link_content(1).unwrap(),
        Some(b"missing".to_vec())
    );
}

#[test]
fn mv_symbolic_link_replaces_file_and_retains_displaced_evidence() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/file", b"data").unwrap();
    host.create_symbolic_link("missing", "/tmp/link").unwrap();
    let result = BashEmulator::new()
        .emulate("mv /tmp/link /tmp/file; readlink /tmp/file", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0, "{:?}", result.stderr);
    assert_eq!(result.stdout, ["missing"]);
    assert_eq!(
        host.displaced_file_content(1).unwrap(),
        Some(b"data".to_vec())
    );
}

#[test]
fn recursive_rm_rejects_final_dot_components_even_with_force() {
    for path in [
        "/tmp/real/.",
        "/tmp/real/./",
        "/tmp/link/.",
        "/tmp/real/child/..",
        ".",
        "..",
    ] {
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        host.add_virtual_directory("/tmp/real/child").unwrap();
        host.create_symbolic_link("/tmp/real", "/tmp/link").unwrap();
        let mut bash = BashEmulator::new();
        let result = bash
            .emulate(&format!("rm -rf {path}"), &mut host, 0)
            .unwrap();
        assert_eq!(result.exit_code, 1, "{path}");
        assert_eq!(result.stderr.len(), 1, "{path}");
        assert!(host.directory_exists("/tmp/real/child"), "{path}");
        assert_eq!(host.symbolic_link_target("/tmp/link"), Some("/tmp/real"));
    }
}

#[test]
fn readlink_handles_missing_entries_and_directory_suffixes() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.create_symbolic_link("missing", "/tmp/-link").unwrap();
    let result = BashEmulator::new()
        .emulate(
            "readlink -- /tmp/-link /tmp/-link/ /tmp/missing",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.exit_code, 1);
    assert_eq!(result.stdout, ["missing"]);
}

#[test]
fn readlink_requires_search_permission_on_the_link_parent() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/private").unwrap();
    host.create_symbolic_link("secret", "/tmp/private/link")
        .unwrap();
    host.set_virtual_directory_mode("/tmp/private", 0o600)
        .unwrap();
    let result = BashEmulator::new()
        .emulate("readlink /tmp/private/link", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 1);
    assert!(result.stdout.is_empty());
}

#[test]
fn readlink_stages_target_output_within_the_memory_limit() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(
            30 + "/tmp/link".len() + std::mem::size_of::<(u64, usize)>(),
        ),
        ..AnalysisLimits::default()
    });
    host.create_symbolic_link("missing", "/tmp/link").unwrap();
    let result = BashEmulator::new().emulate("readlink /tmp/link", &mut host, 0);
    assert!(matches!(
        result,
        Err(bash_emulator::BashError::Host(
            emulator_core::HostError::MemoryLimit
        ))
    ));
}

#[test]
fn readlink_rejects_output_over_the_artifact_limit() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_total_artifact_bytes: 8,
        ..AnalysisLimits::default()
    });
    host.create_symbolic_link("missing", "/tmp/link").unwrap();
    let result = BashEmulator::new()
        .emulate("readlink /tmp/link /tmp/link", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 1);
    assert!(result.stdout.is_empty());
}

#[test]
fn ln_symbolic_link_cycles_fail_without_hanging() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let result =
        BashEmulator::new().emulate("ln -s b /tmp/a; ln -s a /tmp/b; cat /tmp/a", &mut host, 0);
    assert!(matches!(
        result,
        Err(bash_emulator::BashError::Host(
            emulator_core::HostError::TooManySymbolicLinks
        ))
    ));
}

#[test]
fn rm_unlinks_a_symbolic_link_without_removing_its_target() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/target", b"preserved").unwrap();
    let result = BashEmulator::new()
        .emulate("ln -s /tmp/target /tmp/link; rm /tmp/link", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0, "{}", result.stderr.join("\n"));
    assert_eq!(host.virtual_file("/tmp/target"), Some(&b"preserved"[..]));
    assert!(host.virtual_file("/tmp/link").is_none());
    assert!(host.symbolic_link_target("/tmp/link").is_none());
}

#[test]
fn rm_unlinks_a_directory_symlink_without_traversing_its_target() {
    for remove in ["rm /tmp/link", "rm -r /tmp/link"] {
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        host.add_virtual_directory("/tmp/target").unwrap();
        host.add_virtual_file("/tmp/target/keep", b"preserved")
            .unwrap();
        let result = BashEmulator::new()
            .emulate(
                &format!("ln -s /tmp/target /tmp/link; {remove}"),
                &mut host,
                0,
            )
            .unwrap();
        assert_eq!(
            result.exit_code,
            0,
            "{}: {}",
            remove,
            result.stderr.join("\n")
        );
        assert!(!host.is_symbolic_link("/tmp/link"));
        assert!(host.directory_exists("/tmp/target"));
        assert_eq!(
            host.virtual_file("/tmp/target/keep"),
            Some(&b"preserved"[..])
        );
    }
}

#[test]
fn rm_does_not_unlink_a_symlink_with_a_directory_traversal_suffix() {
    for suffix in ["/", "/."] {
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        host.add_virtual_file("/tmp/file", b"preserved").unwrap();
        host.add_virtual_directory("/tmp/directory").unwrap();
        let script = format!(
            "ln -s /tmp/file /tmp/file-link; ln -s /tmp/directory /tmp/directory-link; rm /tmp/file-link{suffix}; rm -r /tmp/directory-link{suffix}"
        );
        let result = BashEmulator::new().emulate(&script, &mut host, 0).unwrap();
        assert_ne!(result.exit_code, 0, "{suffix}");
        assert!(host.is_symbolic_link("/tmp/file-link"), "{suffix}");
        assert!(host.is_symbolic_link("/tmp/directory-link"), "{suffix}");
        assert_eq!(
            host.virtual_file("/tmp/file"),
            Some(b"preserved".as_slice()),
            "{suffix}"
        );
        assert!(host.directory_exists("/tmp/directory"), "{suffix}");
    }
}

#[test]
fn ln_respects_option_termination_and_rejects_unknown_options() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/-source", b"data").unwrap();
    let result = BashEmulator::new()
        .emulate(
            "cd /tmp; ln -- -source -alias; ln -s -source fake",
            &mut host,
            0,
        )
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert_eq!(
        host.virtual_file_id("/tmp/-source"),
        host.virtual_file_id("/tmp/-alias")
    );
    assert!(host.virtual_file("/tmp/fake").is_none());
    assert!(host.snapshot().unsupported_operations > 0);
}

#[test]
fn ln_still_parses_options_after_hard_link_operands() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/source", b"data").unwrap();
    let result = BashEmulator::new()
        .emulate("ln /tmp/source -f /tmp/target", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0, "{:?}", result.stderr);
    assert_eq!(
        host.virtual_file_id("/tmp/target"),
        host.virtual_file_id("/tmp/source")
    );
    assert_eq!(host.virtual_file("/tmp/source"), Some(b"data".as_slice()));
}

#[test]
fn ln_propagates_hard_link_limits() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_virtual_hard_links: 0,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file("/tmp/source", b"data").unwrap();
    let result = BashEmulator::new().emulate(
        "ln /tmp/source /tmp/alias; echo continued > /tmp/continued",
        &mut host,
        0,
    );
    assert!(matches!(
        result,
        Err(bash_emulator::BashError::Host(
            emulator_core::HostError::HardLinkLimit
        ))
    ));
    assert!(host.virtual_file("/tmp/alias").is_none());
    assert!(host.virtual_file("/tmp/continued").is_none());
}

#[test]
fn ln_does_not_ignore_trailing_directory_separators() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/source", b"data").unwrap();
    let result = BashEmulator::new()
        .emulate("ln /tmp/source /tmp/absent/", &mut host, 0)
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(host.virtual_file("/tmp/absent").is_none());
    let result = BashEmulator::new()
        .emulate("ln /tmp/source/ /tmp/alias", &mut host, 0)
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(host.virtual_file("/tmp/alias").is_none());
}

#[test]
fn gzip_memory_exhaustion_stops_following_commands() {
    let data = vec![b'a'; 9_000];
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&data).unwrap();
    let compressed = encoder.finish().unwrap();
    for budget in [compressed.len() - 1, compressed.len() + data.len() - 1] {
        let mut host = VirtualHost::linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(budget),
            ..AnalysisLimits::default()
        });
        let mut emulator = BashEmulator::new();
        emulator.set_stdin(compressed.clone());
        let result = emulator.emulate("gzip -dc; echo continued > /tmp/continued", &mut host, 0);
        assert!(matches!(
            result,
            Err(bash_emulator::BashError::Host(
                emulator_core::HostError::MemoryLimit
            ))
        ));
        assert!(host.virtual_file("/tmp/continued").is_none());
        assert_eq!(host.snapshot().limits_reached, 1);
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn gzip_artifact_limit_remains_a_command_failure() {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(b"12345").unwrap();
    let mut emulator = BashEmulator::new();
    emulator.set_stdin(encoder.finish().unwrap());
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_artifact_bytes: 4,
        ..AnalysisLimits::default()
    });
    let result = emulator
        .emulate("gzip -dc; echo continued", &mut host, 0)
        .unwrap();
    assert_eq!(result.stdout, ["continued"]);
    assert_eq!(host.snapshot().limits_reached, 1);
}

#[test]
fn gzip_expansion_uses_shared_memory_budget() {
    let data = vec![b'a'; 9_000];
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&data).unwrap();
    let compressed = encoder.finish().unwrap();
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(data.len() + compressed.len()),
        max_trace_events: 0,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file("/tmp/input.gz", &compressed).unwrap();
    let reservation = host.memory_budget().unwrap().reserve(1).unwrap();
    let result = BashEmulator::new().emulate("gzip -dc /tmp/input.gz", &mut host, 0);
    assert!(matches!(
        result,
        Err(bash_emulator::BashError::Host(
            emulator_core::HostError::MemoryLimit
        ))
    ));
    assert!(host.snapshot().limits_reached > 0);
    assert_eq!(host.memory_budget().unwrap().used(), 1);

    drop(reservation);
    let result = BashEmulator::new()
        .emulate("gzip -dc /tmp/input.gz", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(result.stdout_bytes.as_deref(), Some(data.as_slice()));
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn gzip_input_and_decoded_output_share_memory_budget() {
    let data = vec![b'a'; 9_000];
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&data).unwrap();
    let compressed = encoder.finish().unwrap();
    let limit = compressed.len() + data.len();

    for file_input in [false, true] {
        for (budget, expected_success) in [(limit - 1, false), (limit, true)] {
            let mut host = VirtualHost::linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(budget),
                max_trace_events: 0,
                ..AnalysisLimits::default()
            });
            let mut emulator = BashEmulator::new();
            let command = if file_input {
                host.add_virtual_file("/tmp/input.gz", &compressed).unwrap();
                "gzip -dc /tmp/input.gz"
            } else {
                emulator.set_stdin(compressed.clone());
                "gzip -dc"
            };
            let result = emulator.emulate(command, &mut host, 0);
            if expected_success {
                let result = result.unwrap();
                assert_eq!(result.exit_code, 0);
                assert_eq!(result.stdout_bytes.as_deref(), Some(data.as_slice()));
            } else {
                assert!(matches!(
                    result,
                    Err(bash_emulator::BashError::Host(
                        emulator_core::HostError::MemoryLimit
                    ))
                ));
                assert!(host.snapshot().limits_reached > 0);
            }
            assert_eq!(host.memory_budget().unwrap().used(), 0);
        }
    }

    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(compressed.len() - 1),
        ..AnalysisLimits::default()
    });
    let mut emulator = BashEmulator::new();
    emulator.set_stdin(compressed);
    let result = emulator.emulate("gzip -dc", &mut host, 0);
    assert!(matches!(
        result,
        Err(bash_emulator::BashError::Host(
            emulator_core::HostError::MemoryLimit
        ))
    ));
    assert!(host.snapshot().limits_reached > 0);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn gzip_builtin_preserves_binary_input_and_emits_decoded_text() {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(b"echo gzip-stage\n").unwrap();
    let compressed = encoder.finish().unwrap();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.write_file(
        "/tmp/stage.gz",
        &compressed,
        false,
        emulator_core::Engine::Bash,
        0,
    )
    .unwrap();
    let mut emulator = BashEmulator::new();
    let result = emulator
        .emulate("cat /tmp/stage.gz | gzip -dc", &mut host, 0)
        .unwrap();

    assert_eq!(result.stdout, ["echo gzip-stage"]);
    assert!(host
        .snapshot()
        .trace
        .iter()
        .any(|event| event.kind == EventKind::Decode && event.message.contains("GZip")));
}

#[test]
fn functions_run_from_their_defining_source_in_later_submissions() {
    let mut host = VirtualHost::macos(AnalysisLimits::default());
    let mut emulator = BashEmulator::new();
    emulator
        .emulate("greet() { echo \"hello $1\"; }", &mut host, 0)
        .unwrap();
    let result = emulator
        .emulate("set -- outer; greet world; echo \"$1\"", &mut host, 0)
        .unwrap();
    assert_eq!(result.stdout, ["hello world", "outer"]);

    host.write_file(
        "/tmp/lib.sh",
        b"   \n   \nshout() { echo \"loud $1\"; }\n",
        false,
        emulator_core::Engine::Bash,
        0,
    )
    .unwrap();
    emulator.emulate(". /tmp/lib.sh", &mut host, 0).unwrap();
    let result = emulator.emulate("shout again", &mut host, 0).unwrap();
    assert_eq!(result.stdout, ["loud again"]);
}
#[test]
fn base64_empty_input_writes_no_bytes() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    BashEmulator::new()
        .emulate("printf '' | base64 > /tmp/empty", &mut host, 0)
        .unwrap();
    assert_eq!(host.virtual_file("/tmp/empty"), Some(&b""[..]));
}

#[test]
fn base64_file_encoding_respects_the_shared_memory_budget() {
    let mut probe = VirtualHost::linux(AnalysisLimits::default());
    let (_, reservation) = probe
        .try_read_file_reserved("/etc/os-release", emulator_core::Engine::Bash, 0)
        .unwrap()
        .unwrap();
    let input_memory = probe.memory_budget().unwrap().used();
    drop(reservation);

    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(input_memory),
        ..AnalysisLimits::default()
    });
    assert!(matches!(
        BashEmulator::new().emulate("base64 /etc/os-release", &mut host, 0),
        Err(bash_emulator::BashError::Host(
            emulator_core::HostError::MemoryLimit
        ))
    ));
    assert!(host.snapshot().limits_reached > 0);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn base64_file_decoding_respects_the_shared_memory_budget() {
    let path = "/tmp/encoded";
    let mut probe = VirtualHost::linux(AnalysisLimits::default());
    probe.add_virtual_file(path, b"AP8=").unwrap();
    let retained = probe.memory_budget().unwrap().used();
    let (_, reservation) = probe
        .try_read_file_reserved(path, emulator_core::Engine::Bash, 0)
        .unwrap()
        .unwrap();
    let input_read = probe.memory_budget().unwrap().used() - retained;
    drop(reservation);

    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(retained + input_read),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(path, b"AP8=").unwrap();
    assert!(matches!(
        BashEmulator::new().emulate("base64 -d /tmp/encoded", &mut host, 0),
        Err(bash_emulator::BashError::Host(
            emulator_core::HostError::MemoryLimit
        ))
    ));
    assert!(host.snapshot().limits_reached > 0);
    assert_eq!(host.memory_budget().unwrap().used(), retained);
}

#[test]
fn base64_decoded_text_respects_the_shared_memory_budget() {
    let path = "/tmp/encoded";
    let mut probe = VirtualHost::linux(AnalysisLimits::default());
    probe.add_virtual_file(path, b"YWJj").unwrap();
    let retained = probe.memory_budget().unwrap().used();
    let (_, reservation) = probe
        .try_read_file_reserved(path, emulator_core::Engine::Bash, 0)
        .unwrap()
        .unwrap();
    let input_read = probe.memory_budget().unwrap().used() - retained;
    drop(reservation);

    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(retained + input_read + 3),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(path, b"YWJj").unwrap();
    assert!(matches!(
        BashEmulator::new().emulate("base64 -d /tmp/encoded", &mut host, 0),
        Err(bash_emulator::BashError::Host(
            emulator_core::HostError::MemoryLimit
        ))
    ));
    assert!(host.snapshot().limits_reached > 0);
    assert_eq!(host.snapshot().artifacts.len(), 0);
    assert_eq!(host.memory_budget().unwrap().used(), retained);
}

#[test]
fn cat_file_output_respects_the_shared_memory_budget() {
    let path = "/tmp/cat-input";
    let mut probe = VirtualHost::linux(AnalysisLimits::default());
    probe.add_virtual_file(path, b"data").unwrap();
    let retained = probe.memory_budget().unwrap().used();
    let (_, reservation) = probe
        .try_read_file_reserved(path, emulator_core::Engine::Bash, 0)
        .unwrap()
        .unwrap();
    let input_read = probe.memory_budget().unwrap().used() - retained;
    drop(reservation);

    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(retained + input_read),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(path, b"data").unwrap();
    assert!(matches!(
        BashEmulator::new().emulate("cat /tmp/cat-input", &mut host, 0),
        Err(bash_emulator::BashError::Host(
            emulator_core::HostError::MemoryLimit
        ))
    ));
    assert!(host.snapshot().limits_reached > 0);
    assert_eq!(host.memory_budget().unwrap().used(), retained);
}

#[test]
fn head_file_output_respects_the_shared_memory_budget() {
    let path = "/tmp/head-input";
    let mut probe = VirtualHost::linux(AnalysisLimits::default());
    probe.add_virtual_file(path, b"abc\n").unwrap();
    let retained = probe.memory_budget().unwrap().used();
    let (_, reservation) = probe
        .try_read_file_reserved(path, emulator_core::Engine::Bash, 0)
        .unwrap()
        .unwrap();
    let input_read = probe.memory_budget().unwrap().used() - retained;
    drop(reservation);

    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(retained + input_read),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(path, b"abc\n").unwrap();
    assert!(matches!(
        BashEmulator::new().emulate("head -n 1 /tmp/head-input", &mut host, 0),
        Err(bash_emulator::BashError::Host(
            emulator_core::HostError::MemoryLimit
        ))
    ));
    assert!(host.snapshot().limits_reached > 0);
    assert_eq!(host.memory_budget().unwrap().used(), retained);
}

#[test]
fn text_tool_keeps_file_read_reserved_while_building_output() {
    let path = "/tmp/head-input";
    let contents = b"abc\n";
    let mut probe = VirtualHost::linux(AnalysisLimits::default());
    probe.add_virtual_file(path, contents).unwrap();
    let retained = probe.memory_budget().unwrap().used();
    let (_, reservation) = probe
        .try_read_file_reserved(path, emulator_core::Engine::Bash, 0)
        .unwrap()
        .unwrap();
    let input_read = probe.memory_budget().unwrap().used() - retained;
    drop(reservation);
    let output_memory = contents.len() + std::mem::size_of::<String>() + 3;

    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(retained + output_memory),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(path, contents).unwrap();
    assert!(matches!(
        BashEmulator::new().emulate("head -n 1 /tmp/head-input", &mut host, 0),
        Err(bash_emulator::BashError::Host(
            emulator_core::HostError::MemoryLimit
        ))
    ));
    assert!(input_read > 0);
    assert!(host.snapshot().limits_reached > 0);
    assert_eq!(host.memory_budget().unwrap().used(), retained);
}

#[test]
fn grep_file_output_respects_the_shared_memory_budget() {
    let path = "/tmp/grep-input";
    let mut probe = VirtualHost::linux(AnalysisLimits::default());
    probe.add_virtual_file(path, b"match\n").unwrap();
    let retained = probe.memory_budget().unwrap().used();
    let (_, reservation) = probe
        .try_read_file_reserved(path, emulator_core::Engine::Bash, 0)
        .unwrap()
        .unwrap();
    let input_read = probe.memory_budget().unwrap().used() - retained;
    drop(reservation);

    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(retained + input_read),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(path, b"match\n").unwrap();
    assert!(matches!(
        BashEmulator::new().emulate("grep match /tmp/grep-input", &mut host, 0),
        Err(bash_emulator::BashError::Host(
            emulator_core::HostError::MemoryLimit
        ))
    ));
    assert!(host.snapshot().limits_reached > 0);
    assert_eq!(host.memory_budget().unwrap().used(), retained);
}

#[test]
fn sort_and_uniq_line_buffers_respect_the_shared_memory_budget() {
    for (command, contents) in [
        ("sort /tmp/line-input", b"z\na\n".as_slice()),
        ("uniq /tmp/line-input", b"same\nsame\n".as_slice()),
    ] {
        let mut probe = VirtualHost::linux(AnalysisLimits::default());
        probe.add_virtual_file("/tmp/line-input", contents).unwrap();
        let retained = probe.memory_budget().unwrap().used();
        let (_, reservation) = probe
            .try_read_file_reserved("/tmp/line-input", emulator_core::Engine::Bash, 0)
            .unwrap()
            .unwrap();
        let input_read = probe.memory_budget().unwrap().used() - retained;
        drop(reservation);

        let mut host = VirtualHost::linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(retained + input_read),
            ..AnalysisLimits::default()
        });
        host.add_virtual_file("/tmp/line-input", contents).unwrap();
        assert!(matches!(
            BashEmulator::new().emulate(command, &mut host, 0),
            Err(bash_emulator::BashError::Host(
                emulator_core::HostError::MemoryLimit
            ))
        ));
        assert!(host.snapshot().limits_reached > 0, "{command}");
        assert_eq!(host.memory_budget().unwrap().used(), retained, "{command}");
    }
}

#[test]
fn uniq_output_file_staging_respects_the_shared_memory_budget() {
    let path = "/tmp/uniq-input";
    let contents = b"a\na\n";
    let mut probe = VirtualHost::linux(AnalysisLimits::default());
    probe.add_virtual_file(path, contents).unwrap();
    let retained = probe.memory_budget().unwrap().used();
    let (_, reservation) = probe
        .try_read_file_reserved(path, emulator_core::Engine::Bash, 0)
        .unwrap()
        .unwrap();
    let input_read = probe.memory_budget().unwrap().used() - retained;
    drop(reservation);
    let mut lines = Vec::<String>::new();
    let mut line_bytes = 0;
    for _ in 0..2 {
        lines.try_reserve_exact(1).unwrap();
        let mut line = String::new();
        line.try_reserve_exact(1).unwrap();
        line.push('a');
        line_bytes += line.capacity();
    }
    let line_buffers = lines.capacity() * std::mem::size_of::<String>() + line_bytes;

    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(retained + input_read + line_buffers),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(path, contents).unwrap();
    assert!(matches!(
        BashEmulator::new().emulate("uniq /tmp/uniq-input /tmp/uniq-output", &mut host, 0),
        Err(bash_emulator::BashError::Host(
            emulator_core::HostError::MemoryLimit
        ))
    ));
    assert!(host.snapshot().limits_reached > 0);
    assert!(host.virtual_file("/tmp/uniq-output").is_none());
    assert_eq!(host.memory_budget().unwrap().used(), retained);
}

#[test]
fn wc_lossy_word_count_respects_the_shared_memory_budget() {
    let path = "/tmp/wc-invalid";
    let contents = [0xff; 64];
    let mut probe = VirtualHost::linux(AnalysisLimits::default());
    probe.add_virtual_file(path, &contents).unwrap();
    let retained = probe.memory_budget().unwrap().used();
    let (_, reservation) = probe
        .try_read_file_reserved(path, emulator_core::Engine::Bash, 0)
        .unwrap()
        .unwrap();
    let input_read = probe.memory_budget().unwrap().used() - retained;
    drop(reservation);

    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(retained + input_read),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(path, &contents).unwrap();
    assert!(matches!(
        BashEmulator::new().emulate("wc -w /tmp/wc-invalid", &mut host, 0),
        Err(bash_emulator::BashError::Host(
            emulator_core::HostError::MemoryLimit
        ))
    ));
    assert!(host.snapshot().limits_reached > 0);
    assert_eq!(host.memory_budget().unwrap().used(), retained);
}

#[test]
fn wc_output_respects_the_shared_memory_budget() {
    let path = "/tmp/wc-output-input";
    let contents = b"a";
    let mut probe = VirtualHost::linux(AnalysisLimits::default());
    probe.add_virtual_file(path, contents).unwrap();
    let retained = probe.memory_budget().unwrap().used();
    let (_, reservation) = probe
        .try_read_file_reserved(path, emulator_core::Engine::Bash, 0)
        .unwrap()
        .unwrap();
    let input_read = probe.memory_budget().unwrap().used() - retained;
    drop(reservation);

    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(retained + input_read),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(path, contents).unwrap();
    assert!(matches!(
        BashEmulator::new().emulate("wc -c /tmp/wc-output-input", &mut host, 0),
        Err(bash_emulator::BashError::Host(
            emulator_core::HostError::MemoryLimit
        ))
    ));
    assert!(host.snapshot().limits_reached > 0);
    assert_eq!(host.memory_budget().unwrap().used(), retained);
}

#[test]
fn text_source_metadata_respects_the_shared_memory_budget() {
    let paths: Vec<_> = (0..8)
        .map(|index| format!("/tmp/empty-source-{index}"))
        .collect();
    let mut probe = VirtualHost::linux(AnalysisLimits::default());
    for path in &paths {
        probe.add_virtual_file(path, b"").unwrap();
    }
    let retained = probe.memory_budget().unwrap().used();
    let mut operand_refs = Vec::<&String>::new();
    operand_refs.try_reserve_exact(paths.len()).unwrap();
    let operand_bytes = operand_refs.capacity() * std::mem::size_of::<&String>();

    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(retained + operand_bytes),
        ..AnalysisLimits::default()
    });
    for path in &paths {
        host.add_virtual_file(path, b"").unwrap();
    }
    let command = format!("sort {}", paths.join(" "));
    assert!(matches!(
        BashEmulator::new().emulate(&command, &mut host, 0),
        Err(bash_emulator::BashError::Host(
            emulator_core::HostError::MemoryLimit
        ))
    ));
    assert!(host.snapshot().limits_reached > 0);
    assert_eq!(host.memory_budget().unwrap().used(), retained);
}

#[test]
fn binary_stdout_redirected_to_stderr_preserves_bytes() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    BashEmulator::new()
        .emulate("printf AP8= | base64 -d 2>/tmp/err 1>&2", &mut host, 0)
        .unwrap();
    assert_eq!(host.virtual_file("/tmp/err"), Some(&b"\0\xff"[..]));
}

#[test]
fn binary_stderr_can_be_merged_back_into_stdout() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    BashEmulator::new()
        .emulate(
            "{ printf AP8= | base64 -d 1>&2; } 2>&1 | base64 > /tmp/encoded",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(host.virtual_file("/tmp/encoded"), Some(&b"AP8=\n"[..]));
}

#[test]
fn descriptor_duplication_uses_destination_at_redirection_time() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let result = BashEmulator::new()
        .emulate("printf hi 1>&2 2>/tmp/err", &mut host, 0)
        .unwrap();
    assert_eq!(host.virtual_file("/tmp/err"), Some(&b""[..]));
    assert_eq!(result.stderr_bytes, Some(b"hi".to_vec()));

    let result = BashEmulator::new()
        .emulate(
            "{ printf hi; echo error 1>&2; } 2>&1 > /tmp/out",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(host.virtual_file("/tmp/out"), Some(&b"hi"[..]));
    assert_eq!(result.stdout, ["error"]);

    BashEmulator::new()
        .emulate(
            "{ printf hi; echo error 1>&2; } > /tmp/both 2>&1",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(host.virtual_file("/tmp/both"), Some(&b"hierror\n"[..]));
}

#[test]
fn resumable_bash_submissions_interleave_at_pipeline_boundaries() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.begin_execution();
    let mut first = BashEmulator::new()
        .start_execution(
            "printf a >> /tmp/order; printf b >> /tmp/order",
            "bash",
            &[] as &[String],
            &mut host,
            0,
        )
        .unwrap();
    let mut second = BashEmulator::new()
        .start_execution(
            "printf x >> /tmp/order; printf y >> /tmp/order",
            "bash",
            &[] as &[String],
            &mut host,
            0,
        )
        .unwrap();
    assert!(first.step(&mut host).unwrap().is_none());
    assert!(second.step(&mut host).unwrap().is_none());
    assert!(first.step(&mut host).unwrap().is_some());
    assert!(second.step(&mut host).unwrap().is_some());
    host.end_execution();
    assert_eq!(host.virtual_file("/tmp/order"), Some(&b"axby"[..]));
}

#[test]
fn resumable_bash_preserves_control_flow_and_emulator_state() {
    let script = "value=hello; false && echo wrong || echo \"$value\"; exit 7; echo wrong";
    let mut expected_host = VirtualHost::linux(AnalysisLimits::default());
    let expected = BashEmulator::new()
        .emulate(script, &mut expected_host, 0)
        .unwrap();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.begin_execution();
    let mut execution = BashEmulator::new()
        .start_execution(script, "bash", &[] as &[String], &mut host, 0)
        .unwrap();
    let result = loop {
        if let Some(result) = execution.step(&mut host).unwrap() {
            break result;
        }
    };
    host.end_execution();
    assert_eq!(result, expected);
    assert_eq!(execution.step(&mut host).unwrap(), Some(expected));
    let mut emulator = execution.into_emulator();
    assert_eq!(
        emulator
            .emulate("echo \"$value\"", &mut host, 0)
            .unwrap()
            .stdout,
        ["hello"]
    );
}

#[test]
fn resumable_bash_keeps_execution_budget_across_steps() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_execution_steps: Some(3),
        ..AnalysisLimits::default()
    });
    host.begin_execution();
    let mut execution = BashEmulator::new()
        .start_execution(
            "echo one; echo two; echo three",
            "bash",
            &[] as &[String],
            &mut host,
            0,
        )
        .unwrap();
    assert!(execution.step(&mut host).unwrap().is_none());
    assert!(execution.step(&mut host).unwrap().is_none());
    assert!(execution.step(&mut host).is_err());
    assert!(matches!(
        execution.step(&mut host),
        Err(bash_emulator::BashError::ExecutionStopped)
    ));
    host.end_execution();
    assert!(BashEmulator::new().emulate("echo ok", &mut host, 0).is_ok());
}
