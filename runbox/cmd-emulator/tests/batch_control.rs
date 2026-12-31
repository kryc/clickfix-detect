use cmd_emulator::{CmdEmulator, CmdError};
use emulator_core::{AnalysisLimits, Engine, Host, HostError, VirtualHost};

fn host() -> VirtualHost {
    VirtualHost::new(AnalysisLimits::default())
}

#[test]
fn for_group_preserves_environment_and_loop_expansions() {
    let mut host = host();
    host.set_environment("NAME", "suffix");
    let mut emulator = CmdEmulator::new();
    let result = emulator
        .emulate("for %A in (one two) do (echo %A-%NAME%)", &mut host, 0)
        .unwrap();
    assert_eq!(result.stdout, ["one-suffix", "two-suffix"]);
}

#[test]
fn for_redirect_targets_expand_per_iteration() {
    let mut host = host();
    let mut emulator = CmdEmulator::new();
    emulator
        .emulate(r"for %A in (one two) do echo %A > C:\%A.txt", &mut host, 0)
        .unwrap();
    assert_eq!(host.virtual_file(r"C:\one.txt"), Some(&b"one\r\n"[..]));
    assert_eq!(host.virtual_file(r"C:\two.txt"), Some(&b"two\r\n"[..]));
}

#[test]
fn batch_for_group_redirects_per_iteration() {
    let mut host = host();
    CmdEmulator::new()
        .emulate_batch(
            r"for %%A in (one two) do (echo %%A) > C:\%%A.txt",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(host.virtual_file(r"C:\one.txt"), Some(&b"one\r\n"[..]));
    assert_eq!(host.virtual_file(r"C:\two.txt"), Some(&b"two\r\n"[..]));
}

#[test]
fn redirected_literal_batch_calls_do_not_need_native_recursion() {
    use emulator_core::EventKind::{Command, FileWrite, Output};

    let script = "call :body > C:\\out.txt 2> C:\\err.txt\n\
                  echo after\n\
                  goto :eof\n\
                  :body\n\
                  echo message\n\
                  echo failure 1>&2\n\
                  exit /b 7\n";
    let mut limited = VirtualHost::new(AnalysisLimits {
        max_cmd_native_call_depth: 0,
        ..AnalysisLimits::default()
    });
    let actual = CmdEmulator::new()
        .emulate_batch(script, &mut limited, 0)
        .unwrap();
    assert_eq!(actual.stdout, ["after"]);
    assert!(actual.stderr.is_empty());
    assert_eq!(actual.exit_code, 0);
    assert_eq!(
        limited.virtual_file(r"C:\out.txt"),
        Some(&b"message\r\n"[..])
    );
    assert_eq!(
        limited.virtual_file(r"C:\err.txt"),
        Some(&b"failure\r\n"[..])
    );
    let snapshot = limited.snapshot();
    let events = snapshot
        .trace
        .iter()
        .map(|event| {
            (
                event.depth,
                event.kind,
                event
                    .data
                    .get("command")
                    .map_or(event.message.as_str(), String::as_str),
                event.data.get("stream").map(String::as_str),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        events,
        [
            (0, Command, "call :body", None),
            (1, Command, "echo message", None),
            (1, Output, "message", Some("stdout")),
            (1, Command, "echo failure", None),
            (1, Output, "failure", Some("stderr")),
            (1, Command, "exit /b 7", None),
            (0, FileWrite, r"wrote virtual file c:\err.txt", None),
            (0, FileWrite, r"wrote virtual file c:\out.txt", None),
            (0, Command, "echo after", None),
            (0, Output, "after", Some("stdout")),
            (0, Command, "goto :eof", None),
        ]
    );
}

#[test]
fn input_redirected_batch_call_preserves_input_and_avoids_native_recursion() {
    use emulator_core::EventKind::{Command, FileRead, FileWrite, Output, ProcessIntent};

    let script = "call :body < C:\\input.txt > C:\\out.txt 2> C:\\err.txt\n\
                  tool.exe\n\
                  goto :eof\n\
                  :body\n\
                  tool.exe\n\
                  exit /b\n";
    let mut host = VirtualHost::new(AnalysisLimits {
        max_cmd_native_call_depth: 0,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\input.txt", b"redirected")
        .unwrap();
    let mut emulator = CmdEmulator::new();
    emulator.set_stdin(b"inherited".to_vec());
    let result = emulator.emulate_batch(script, &mut host, 0).unwrap();
    let intents = host.take_process_intents();
    assert_eq!(intents.len(), 2);
    assert_eq!(intents[0].stdin, b"redirected");
    assert_eq!(intents[1].stdin, b"inherited");
    assert_eq!(result.exit_code, 0);
    assert!(host.virtual_file(r"C:\out.txt").is_some());
    assert!(host.virtual_file(r"C:\err.txt").is_some());
    let snapshot = host.snapshot();
    let events = snapshot
        .trace
        .iter()
        .map(|event| {
            (
                event.depth,
                event.kind,
                event
                    .data
                    .get("command")
                    .map_or(event.message.as_str(), String::as_str),
                event.data.get("stream").map(String::as_str),
            )
        })
        .collect::<Vec<_>>();
    let not_found = "'tool.exe' is not recognized as an internal or external command,\n\
                     operable program or batch file.";
    assert_eq!(
        events,
        [
            (0, FileWrite, r"wrote virtual file c:\input.txt", None),
            (0, FileRead, r"read virtual file c:\input.txt", None),
            (0, Command, "call :body", None),
            (1, Command, "tool.exe", None),
            (1, ProcessIntent, "requested process launch: tool.exe", None),
            (1, Output, not_found, Some("stderr")),
            (1, Command, "exit /b", None),
            (0, FileWrite, r"wrote virtual file c:\err.txt", None),
            (0, FileWrite, r"wrote virtual file c:\out.txt", None),
            (0, Command, "tool.exe", None),
            (0, ProcessIntent, "requested process launch: tool.exe", None),
            (0, Output, not_found, Some("stderr")),
            (0, Command, "goto :eof", None),
        ]
    );
}

#[test]
fn nested_input_redirected_calls_restore_each_input() {
    let script = "call :outer < C:\\outer.txt\n\
                  tool.exe\n\
                  goto :eof\n\
                  :outer\n\
                  tool.exe\n\
                  call :inner < C:\\inner.txt\n\
                  tool.exe\n\
                  exit /b\n\
                  :inner\n\
                  tool.exe\n\
                  exit /b\n";
    let mut host = VirtualHost::new(AnalysisLimits {
        max_cmd_native_call_depth: 0,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\outer.txt", b"outer").unwrap();
    host.add_virtual_file(r"C:\inner.txt", b"inner").unwrap();
    let mut emulator = CmdEmulator::new();
    emulator.set_stdin(b"inherited".to_vec());
    emulator.emulate_batch(script, &mut host, 0).unwrap();
    let inputs = host
        .take_process_intents()
        .into_iter()
        .map(|intent| intent.stdin)
        .collect::<Vec<_>>();
    assert_eq!(
        inputs,
        [b"outer".as_slice(), b"inner", b"outer", b"inherited"]
    );
}

#[test]
fn for_calls_with_dynamic_input_redirection_do_not_use_native_recursion() {
    use emulator_core::EventKind::{Command, FileRead, FileWrite, Output, ProcessIntent};

    let script = "for %%A in (one two) do call :body < C:\\%%A.txt\n\
                  goto :eof\n\
                  :body\n\
                  tool.exe\n\
                  exit /b\n";
    let mut host = VirtualHost::new(AnalysisLimits {
        max_cmd_native_call_depth: 0,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\one.txt", b"first").unwrap();
    host.add_virtual_file(r"C:\two.txt", b"second").unwrap();
    CmdEmulator::new()
        .emulate_batch(script, &mut host, 0)
        .unwrap();
    let inputs = host
        .take_process_intents()
        .into_iter()
        .map(|intent| intent.stdin)
        .collect::<Vec<_>>();
    assert_eq!(inputs, [b"first".as_slice(), b"second"]);
    let snapshot = host.snapshot();
    let events = snapshot
        .trace
        .iter()
        .map(|event| {
            (
                event.depth,
                event.kind,
                event
                    .data
                    .get("command")
                    .map_or(event.message.as_str(), String::as_str),
            )
        })
        .collect::<Vec<_>>();
    let not_found = "'tool.exe' is not recognized as an internal or external command,\n\
                     operable program or batch file.";
    assert_eq!(
        events,
        [
            (0, FileWrite, r"wrote virtual file c:\one.txt"),
            (0, FileWrite, r"wrote virtual file c:\two.txt"),
            (0, Command, r"for %A in (one two) do call :body < C:\%A.txt"),
            (1, FileRead, r"read virtual file c:\one.txt"),
            (1, Command, "call :body"),
            (1, Command, "tool.exe"),
            (1, ProcessIntent, "requested process launch: tool.exe"),
            (1, Output, not_found),
            (1, Command, "exit /b"),
            (1, Output, not_found),
            (1, Output, not_found),
            (1, FileRead, r"read virtual file c:\two.txt"),
            (1, Command, "call :body"),
            (1, Command, "tool.exe"),
            (1, ProcessIntent, "requested process launch: tool.exe"),
            (1, Output, not_found),
            (1, Command, "exit /b"),
            (1, Output, not_found),
            (1, Output, not_found),
            (0, Output, not_found),
            (0, Output, not_found),
            (0, Output, not_found),
            (0, Output, not_found),
            (0, Command, "goto :eof"),
        ]
    );
}

#[test]
fn dynamic_for_input_redirection_skips_missing_files_and_restores_input() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_cmd_native_call_depth: 0,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\one.txt", b"first").unwrap();
    let result = CmdEmulator::new()
        .emulate_batch(
            "for %%A in (one missing) do call :body < C:\\%%A.txt\n\
             tool.exe\n\
             goto :eof\n\
             :body\n\
             tool.exe\n\
             exit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert!(result
        .stderr
        .iter()
        .any(|line| line == "Cannot open input file: C:\\missing.txt"));
    let inputs = host
        .take_process_intents()
        .into_iter()
        .map(|intent| intent.stdin)
        .collect::<Vec<_>>();
    assert_eq!(inputs, [b"first".as_slice(), b""]);
    assert_eq!(
        host.snapshot()
            .trace
            .iter()
            .filter(|event| {
                event.depth == 1
                    && event.kind == emulator_core::EventKind::Output
                    && event.message == "Cannot open input file: C:\\missing.txt"
            })
            .count(),
        2
    );
}

#[test]
fn for_calls_with_static_input_redirection_do_not_use_native_recursion() {
    use emulator_core::EventKind::{Command, FileRead, FileWrite, Output, ProcessIntent};

    let script = "for %%A in (one two) do call :body < C:\\input.txt\n\
                  goto :eof\n\
                  :body\n\
                  tool.exe\n\
                  exit /b\n";
    let mut host = VirtualHost::new(AnalysisLimits {
        max_cmd_native_call_depth: 0,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\input.txt", b"redirected")
        .unwrap();
    CmdEmulator::new()
        .emulate_batch(script, &mut host, 0)
        .unwrap();
    let inputs = host
        .take_process_intents()
        .into_iter()
        .map(|intent| intent.stdin)
        .collect::<Vec<_>>();
    assert_eq!(inputs, [b"redirected".as_slice(), b"redirected"]);
    let snapshot = host.snapshot();
    let events = snapshot
        .trace
        .iter()
        .map(|event| {
            (
                event.depth,
                event.kind,
                event
                    .data
                    .get("command")
                    .map_or(event.message.as_str(), String::as_str),
            )
        })
        .collect::<Vec<_>>();
    let not_found = "'tool.exe' is not recognized as an internal or external command,\n\
                     operable program or batch file.";
    assert_eq!(
        events,
        [
            (0, FileWrite, r"wrote virtual file c:\input.txt"),
            (
                0,
                Command,
                r"for %A in (one two) do call :body < C:\input.txt"
            ),
            (1, FileRead, r"read virtual file c:\input.txt"),
            (1, Command, "call :body"),
            (1, Command, "tool.exe"),
            (1, ProcessIntent, "requested process launch: tool.exe"),
            (1, Output, not_found),
            (1, Command, "exit /b"),
            (1, Output, not_found),
            (1, FileRead, r"read virtual file c:\input.txt"),
            (1, Command, "call :body"),
            (1, Command, "tool.exe"),
            (1, ProcessIntent, "requested process launch: tool.exe"),
            (1, Output, not_found),
            (1, Command, "exit /b"),
            (1, Output, not_found),
            (0, Output, not_found),
            (0, Output, not_found),
            (0, Output, not_found),
            (0, Output, not_found),
            (0, Command, "goto :eof"),
        ]
    );
}

#[test]
fn for_calls_with_missing_input_skip_each_subroutine() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_cmd_native_call_depth: 0,
        ..AnalysisLimits::default()
    });
    let result = CmdEmulator::new()
        .emulate_batch(
            "for %%A in (one two) do call :body < C:\\missing.txt\n\
             goto :eof\n\
             :body\n\
             tool.exe\n\
             exit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stderr,
        [
            "Cannot open input file: C:\\missing.txt",
            "Cannot open input file: C:\\missing.txt",
        ]
    );
    assert!(host.take_process_intents().is_empty());
}

#[test]
fn nested_for_calls_with_input_redirection_use_bounded_native_stack() {
    const CHILD: &str = "RUNBOX_TEST_FOR_INPUT_NATIVE_LIMIT";
    if std::env::var_os(CHILD).is_some() {
        std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(|| {
                let mut script = String::from("call :level0\ngoto :eof\n");
                for index in 0..20 {
                    let variable = char::from(b'A' + u8::try_from(index).unwrap());
                    script.push_str(&format!(
                        ":level{index}\nfor %%{variable} in (one) do call :level{} < C:\\input.txt\nexit /b\n",
                        index + 1
                    ));
                }
                script.push_str(":level20\ntool.exe\nexit /b\n");
                let mut host = VirtualHost::new(AnalysisLimits {
                    max_cmd_native_call_depth: 0,
                    max_depth: 1000,
                    max_trace_events: 0,
                    ..AnalysisLimits::default()
                });
                host.add_virtual_file(r"C:\input.txt", b"input").unwrap();
                CmdEmulator::new()
                    .emulate_batch(&script, &mut host, 0)
                    .unwrap();
                assert_eq!(host.take_process_intents()[0].stdin, b"input");
            })
            .unwrap()
            .join()
            .unwrap();
        return;
    }

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "nested_for_calls_with_input_redirection_use_bounded_native_stack",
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
fn missing_input_redirect_skips_call_and_redirects_error() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_cmd_native_call_depth: 0,
        ..AnalysisLimits::default()
    });
    let result = CmdEmulator::new()
        .emulate_batch(
            "call :body < C:\\missing.txt 2> C:\\err.txt\n\
             echo after\n\
             goto :eof\n\
             :body\n\
             tool.exe\n\
             exit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["after"]);
    assert!(result.stderr.is_empty());
    assert!(host.take_process_intents().is_empty());
    assert_eq!(
        host.virtual_file(r"C:\err.txt"),
        Some(&b"Cannot open input file: C:\\missing.txt\r\n"[..])
    );
}

#[test]
fn nested_dynamic_for_input_redirection_uses_bounded_native_stack() {
    const CHILD: &str = "RUNBOX_TEST_DYNAMIC_FOR_INPUT_STACK";
    if std::env::var_os(CHILD).is_some() {
        std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(|| {
                let mut script = String::from("call :level0\ngoto :eof\n");
                for index in 0..20 {
                    let variable = char::from(b'A' + u8::try_from(index).unwrap());
                    script.push_str(&format!(
                        ":level{index}\nfor %%{variable} in (one) do call :level{} < C:\\%%{variable}.txt\nexit /b\n",
                        index + 1
                    ));
                }
                script.push_str(":level20\ntool.exe\nexit /b\n");
                let mut host = VirtualHost::new(AnalysisLimits {
                    max_cmd_native_call_depth: 0,
                    max_depth: 1000,
                    max_trace_events: 0,
                    ..AnalysisLimits::default()
                });
                host.add_virtual_file(r"C:\one.txt", b"input").unwrap();
                CmdEmulator::new()
                    .emulate_batch(&script, &mut host, 0)
                    .unwrap();
                assert_eq!(host.take_process_intents()[0].stdin, b"input");
            })
            .unwrap()
            .join()
            .unwrap();
        return;
    }

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "nested_dynamic_for_input_redirection_uses_bounded_native_stack",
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
fn failed_redirected_call_releases_input_and_restores_emulator() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_cmd_native_call_depth: 0,
        max_accounted_memory_bytes: Some(1024),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\input.txt", b"redirected")
        .unwrap();
    host.add_virtual_file(r"C:\locked.txt", b"original")
        .unwrap();
    host.set_virtual_file_attributes(
        r"C:\locked.txt",
        emulator_core::VirtualFileAttributes {
            read_only: true,
            ..Default::default()
        },
    )
    .unwrap();
    let mut emulator = CmdEmulator::new();
    emulator.set_stdin(b"inherited".to_vec());
    assert!(matches!(
        emulator.emulate_batch(
            "call :outer < C:\\input.txt\n\
             goto :eof\n\
             :outer\n\
             call :inner < C:\\input.txt > C:\\locked.txt\n\
             exit /b\n\
             :inner\n\
             echo changed\n\
             exit /b\n",
            &mut host,
            0,
        ),
        Err(CmdError::Host(HostError::AccessDenied))
    ));
    assert_eq!(host.memory_budget().unwrap().used(), 0);
    emulator.emulate("tool.exe", &mut host, 0).unwrap();
    assert_eq!(host.take_process_intents()[0].stdin, b"inherited");
}

#[test]
fn deeply_nested_input_redirected_calls_use_bounded_native_stack() {
    const CHILD: &str = "RUNBOX_TEST_INPUT_REDIRECTED_NATIVE_LIMIT";
    if std::env::var_os(CHILD).is_some() {
        std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(|| {
                let mut script = String::from("call :level0 < C:\\input.txt\ngoto :eof\n");
                for index in 0..400 {
                    script.push_str(&format!(
                        ":level{index}\ncall :level{} < C:\\input.txt\nexit /b\n",
                        index + 1
                    ));
                }
                script.push_str(":level400\ntool.exe\nexit /b\n");
                let mut host = VirtualHost::new(AnalysisLimits {
                    max_cmd_native_call_depth: 0,
                    max_depth: 500,
                    max_trace_events: 0,
                    ..AnalysisLimits::default()
                });
                host.add_virtual_file(r"C:\input.txt", b"input").unwrap();
                CmdEmulator::new()
                    .emulate_batch(&script, &mut host, 0)
                    .unwrap();
                assert_eq!(host.take_process_intents()[0].stdin, b"input");
            })
            .unwrap()
            .join()
            .unwrap();
        return;
    }

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "deeply_nested_input_redirected_calls_use_bounded_native_stack",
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
fn redirected_literal_calls_preserve_streams_arguments_and_expansion() {
    let cases = [
        (
            "call :body > C:\\out.txt\necho after\ngoto :eof\n:body\necho message\necho failure 1>&2\nexit /b 7\n",
            r"C:\out.txt",
            &b"message\r\n"[..],
            vec!["after"],
            vec!["failure"],
        ),
        (
            "call :body >> C:\\out.txt 2>&1\ngoto :eof\n:body\necho message\necho failure 1>&2\nexit /b 7\n",
            r"C:\out.txt",
            &b"message\r\nfailure\r\n"[..],
            vec![],
            vec![],
        ),
        (
            "set F=old.txt\ncall :body > C:\\%F%\ngoto :eof\n:body\nset F=new.txt\necho message\nexit /b 7\n",
            r"C:\new.txt",
            &b"message\r\n"[..],
            vec![],
            vec![],
        ),
        (
            "call :body alpha > C:\\out.txt\ngoto :eof\n:body\necho %1\nexit /b 7\n",
            r"C:\out.txt",
            &b"alpha\r\n"[..],
            vec![],
            vec![],
        ),
    ];
    for (script, path, contents, stdout, stderr) in cases {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_cmd_native_call_depth: 0,
            ..AnalysisLimits::default()
        });
        let actual = CmdEmulator::new()
            .emulate_batch(script, &mut host, 0)
            .unwrap();
        assert_eq!(actual.stdout, stdout, "{script}");
        assert_eq!(actual.stderr, stderr, "{script}");
        assert_eq!(host.virtual_file(path), Some(contents), "{script}");
        if path == r"C:\new.txt" {
            assert_eq!(host.virtual_file(r"C:\old.txt"), None);
        }
    }
}

#[test]
fn redirected_literal_call_propagates_write_failure_and_restores_state() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_cmd_native_call_depth: 0,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\locked.txt", b"original")
        .unwrap();
    host.set_virtual_file_attributes(
        r"C:\locked.txt",
        emulator_core::VirtualFileAttributes {
            read_only: true,
            ..Default::default()
        },
    )
    .unwrap();
    let mut emulator = CmdEmulator::new();
    assert!(matches!(
        emulator.emulate_batch(
            "call :body > C:\\locked.txt\ngoto :eof\n:body\necho changed\nexit /b\n",
            &mut host,
            0
        ),
        Err(CmdError::Host(HostError::AccessDenied))
    ));
    assert_eq!(host.virtual_file(r"C:\locked.txt"), Some(&b"original"[..]));
    assert_eq!(
        emulator
            .emulate_batch("echo recovered", &mut host, 0)
            .unwrap()
            .stdout,
        ["recovered"]
    );
}

#[test]
fn deeply_nested_redirected_calls_use_bounded_native_stack() {
    const CHILD: &str = "RUNBOX_TEST_REDIRECTED_NATIVE_LIMIT";
    if std::env::var_os(CHILD).is_some() {
        std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(|| {
                let mut script = String::from("call :level0 > C:\\level0.txt\ngoto :eof\n");
                for index in 0..400 {
                    script.push_str(&format!(
                        ":level{index}\ncall :level{} > C:\\level{}.txt\nexit /b\n",
                        index + 1,
                        index + 1
                    ));
                }
                script.push_str(":level400\necho reached\nexit /b\n");
                let mut host = VirtualHost::new(AnalysisLimits {
                    max_cmd_native_call_depth: 0,
                    max_depth: 500,
                    max_trace_events: 0,
                    max_virtual_files: 1024,
                    ..AnalysisLimits::default()
                });
                let result = CmdEmulator::new()
                    .emulate_batch(&script, &mut host, 0)
                    .unwrap();
                assert!(result.stdout.is_empty());
                assert_eq!(
                    host.virtual_file(r"C:\level400.txt"),
                    Some(&b"reached\r\n"[..])
                );
            })
            .unwrap()
            .join()
            .unwrap();
        return;
    }

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "deeply_nested_redirected_calls_use_bounded_native_stack",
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
fn for_literal_call_with_static_redirect_preserves_fallback_trace_without_native_recursion() {
    use emulator_core::EventKind::{Command, FileWrite, Output};

    let script = "for %%A in (one two) do call :body > C:\\fixed.txt\n\
                  goto :eof\n\
                  :body\n\
                  echo message\n\
                  echo failure 1>&2\n\
                  exit /b\n";
    let mut host = VirtualHost::new(AnalysisLimits {
        max_cmd_native_call_depth: 0,
        ..AnalysisLimits::default()
    });
    let output = CmdEmulator::new()
        .emulate_batch(script, &mut host, 0)
        .unwrap();
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, ["failure", "failure"]);
    assert_eq!(output.exit_code, 0);
    assert_eq!(
        host.virtual_file(r"C:\fixed.txt"),
        Some(&b"message\r\n"[..])
    );
    let snapshot = host.snapshot();
    let events = snapshot
        .trace
        .iter()
        .map(|event| {
            (
                event.depth,
                event.kind,
                event
                    .data
                    .get("command")
                    .map_or(event.message.as_str(), String::as_str),
                event.data.get("stream").map(String::as_str),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        events,
        [
            (
                0,
                Command,
                r"for %A in (one two) do call :body > C:\fixed.txt",
                None
            ),
            (1, Command, "call :body", None),
            (1, Command, "echo message", None),
            (1, Output, "message", Some("stdout")),
            (1, Command, "echo failure", None),
            (1, Output, "failure", Some("stderr")),
            (1, Command, "exit /b", None),
            (1, FileWrite, r"wrote virtual file c:\fixed.txt", None),
            (1, Output, "failure", Some("stderr")),
            (1, Command, "call :body", None),
            (1, Command, "echo message", None),
            (1, Output, "message", Some("stdout")),
            (1, Command, "echo failure", None),
            (1, Output, "failure", Some("stderr")),
            (1, Command, "exit /b", None),
            (1, FileWrite, r"wrote virtual file c:\fixed.txt", None),
            (1, Output, "failure", Some("stderr")),
            (0, Output, "failure", Some("stderr")),
            (0, Output, "failure", Some("stderr")),
            (0, Output, "failure", Some("stderr")),
            (0, Output, "failure", Some("stderr")),
            (0, Command, "goto :eof", None),
        ]
    );
}

#[test]
fn for_literal_call_with_input_and_output_redirects_uses_bounded_continuations() {
    let script =
        "for %%A in (one two) do call :body < C:\\input.txt > C:\\out.txt 2> C:\\err.txt\n\
                  goto :eof\n\
                  :body\n\
                  tool.exe\n\
                  echo message\n\
                  echo failure 1>&2\n\
                  exit /b\n";
    let run = |max_cmd_native_call_depth| {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_cmd_native_call_depth,
            ..AnalysisLimits::default()
        });
        host.add_virtual_file(r"C:\input.txt", b"redirected")
            .unwrap();
        let result = CmdEmulator::new()
            .emulate_batch(script, &mut host, 0)
            .unwrap();
        (result, host)
    };
    let (expected, mut fallback) = run(16);
    let (actual, mut iterative) = run(0);

    assert_eq!(actual.stdout, expected.stdout);
    assert_eq!(actual.stderr, expected.stderr);
    assert_eq!(actual.exit_code, expected.exit_code);
    assert_eq!(
        iterative.virtual_file(r"C:\out.txt"),
        fallback.virtual_file(r"C:\out.txt")
    );
    assert_eq!(
        iterative.virtual_file(r"C:\err.txt"),
        fallback.virtual_file(r"C:\err.txt")
    );
    let inputs = |host: &mut VirtualHost| {
        host.take_process_intents()
            .into_iter()
            .map(|intent| intent.stdin)
            .collect::<Vec<_>>()
    };
    assert_eq!(inputs(&mut iterative), inputs(&mut fallback));
    let trace = |host: &VirtualHost| {
        host.snapshot()
            .trace
            .into_iter()
            .map(|event| {
                (
                    event.depth,
                    event.engine,
                    event.kind,
                    event.message,
                    event.data,
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(trace(&iterative), trace(&fallback));
}

#[test]
fn for_literal_call_with_dynamic_redirect_keeps_fallback_routing() {
    let mut host = host();
    let output = CmdEmulator::new()
        .emulate_batch(
            "for %%A in (one two) do call :body > C:\\%%A.txt 2>&1\n\
             goto :eof\n\
             :body\n\
             echo message\n\
             echo failure 1>&2\n\
             exit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(output.stdout, ["failure", "failure"]);
    assert!(output.stderr.is_empty());
    assert_eq!(host.virtual_file(r"C:\one.txt"), Some(&b"message\r\n"[..]));
    assert_eq!(host.virtual_file(r"C:\two.txt"), Some(&b"message\r\n"[..]));
}

#[test]
fn for_literal_call_with_simple_dynamic_redirect_uses_bounded_continuations() {
    use emulator_core::EventKind::{Command, FileWrite, Output};

    let script = "for %%A in (one two) do call :body > C:\\%%A.txt\n\
                  goto :eof\n\
                  :body\n\
                  echo message\n\
                  echo failure 1>&2\n\
                  exit /b\n";
    let mut host = VirtualHost::new(AnalysisLimits {
        max_cmd_native_call_depth: 0,
        ..AnalysisLimits::default()
    });
    let output = CmdEmulator::new()
        .emulate_batch(script, &mut host, 0)
        .unwrap();
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, ["failure", "failure"]);
    assert_eq!(output.exit_code, 0);
    assert_eq!(host.virtual_file(r"C:\one.txt"), Some(&b"message\r\n"[..]));
    assert_eq!(host.virtual_file(r"C:\two.txt"), Some(&b"message\r\n"[..]));
    let snapshot = host.snapshot();
    let events = snapshot
        .trace
        .iter()
        .map(|event| {
            (
                event.depth,
                event.kind,
                event
                    .data
                    .get("command")
                    .map_or(event.message.as_str(), String::as_str),
                event.data.get("stream").map(String::as_str),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        events,
        [
            (
                0,
                Command,
                r"for %A in (one two) do call :body > C:\%A.txt",
                None
            ),
            (1, Command, "call :body", None),
            (1, Command, "echo message", None),
            (1, Output, "message", Some("stdout")),
            (1, Command, "echo failure", None),
            (1, Output, "failure", Some("stderr")),
            (1, Command, "exit /b", None),
            (1, FileWrite, r"wrote virtual file c:\one.txt", None),
            (1, Output, "failure", Some("stderr")),
            (1, Output, "failure", Some("stderr")),
            (1, Command, "call :body", None),
            (1, Command, "echo message", None),
            (1, Output, "message", Some("stdout")),
            (1, Command, "echo failure", None),
            (1, Output, "failure", Some("stderr")),
            (1, Command, "exit /b", None),
            (1, FileWrite, r"wrote virtual file c:\two.txt", None),
            (1, Output, "failure", Some("stderr")),
            (1, Output, "failure", Some("stderr")),
            (0, Output, "failure", Some("stderr")),
            (0, Output, "failure", Some("stderr")),
            (0, Output, "failure", Some("stderr")),
            (0, Output, "failure", Some("stderr")),
            (0, Command, "goto :eof", None),
        ]
    );
}

#[test]
fn for_literal_call_with_dynamic_redirect_preserves_streams_and_append() {
    for (script, path, contents, stdout, stderr) in [
        (
            "for %%A in (one two) do call :body 2> C:\\%%A.txt",
            r"C:\two.txt",
            &b"failure\r\n"[..],
            vec!["message", "message"],
            vec![],
        ),
        (
            "for %%a in (one one) do call :body >> C:\\%%a.txt",
            r"C:\one.txt",
            &b"message\r\nmessage\r\n"[..],
            vec![],
            vec!["failure", "failure"],
        ),
        (
            "for %%A in (one two) do call :body > C:\\%%A-%%A.txt",
            r"C:\two-two.txt",
            &b"message\r\n"[..],
            vec![],
            vec!["failure", "failure"],
        ),
    ] {
        for trace_limit in [0, 1000] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_cmd_native_call_depth: 0,
                max_trace_events: trace_limit,
                ..AnalysisLimits::default()
            });
            let script =
                format!("{script}\ngoto :eof\n:body\necho message\necho failure 1>&2\nexit /b 7\n");
            let result = CmdEmulator::new()
                .emulate_batch(&script, &mut host, 0)
                .unwrap();
            assert_eq!(result.stdout, stdout, "{script}");
            assert_eq!(result.stderr, stderr, "{script}");
            assert_eq!(host.virtual_file(path), Some(contents), "{script}");
        }
    }
}

#[test]
fn dynamic_for_redirect_keeps_complex_shapes_on_fallback() {
    for command in [
        "for %%A in (one+two) do call :body > C:\\%%A.txt",
        "for %%A in (one two) do call :body > C:\\%%A.txt 2>&1",
        "for %%A in (one two) do call :body > C:\\%%A-!NAME!.txt",
    ] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_cmd_native_call_depth: 0,
            ..AnalysisLimits::default()
        });
        let script = format!("{command}\ngoto :eof\n:body\necho message\nexit /b\n");
        assert!(matches!(
            CmdEmulator::new().emulate_batch(&script, &mut host, 0),
            Err(CmdError::Host(HostError::CmdNativeCallLimit { limit: 0 }))
        ));
    }
}

#[test]
fn dynamic_for_redirect_accepts_simple_dotted_values() {
    use emulator_core::EventKind::{Command, FileWrite, Output};

    let script = "for %%A in (one.two) do call :body > C:\\%%A.txt\n\
                  goto :eof\n:body\necho message\nexit /b\n";
    let mut host = VirtualHost::new(AnalysisLimits {
        max_cmd_native_call_depth: 0,
        ..AnalysisLimits::default()
    });
    let result = CmdEmulator::new()
        .emulate_batch(script, &mut host, 0)
        .unwrap();
    assert!(result.stdout.is_empty());
    assert!(result.stderr.is_empty());
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        host.virtual_file(r"C:\one.two.txt"),
        Some(&b"message\r\n"[..])
    );
    let snapshot = host.snapshot();
    let events = snapshot
        .trace
        .iter()
        .map(|event| {
            (
                event.depth,
                event.kind,
                event
                    .data
                    .get("command")
                    .map_or(event.message.as_str(), String::as_str),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        events,
        [
            (0, Command, r"for %A in (one.two) do call :body > C:\%A.txt"),
            (1, Command, "call :body"),
            (1, Command, "echo message"),
            (1, Output, "message"),
            (1, Command, "exit /b"),
            (1, FileWrite, r"wrote virtual file c:\one.two.txt"),
            (0, Command, "goto :eof"),
        ]
    );
}

#[test]
fn dynamic_for_redirect_propagates_write_errors_and_restores_state() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_cmd_native_call_depth: 0,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\one.txt", b"original").unwrap();
    host.set_virtual_file_attributes(
        r"C:\one.txt",
        emulator_core::VirtualFileAttributes {
            read_only: true,
            ..Default::default()
        },
    )
    .unwrap();
    let mut emulator = CmdEmulator::new();
    assert!(matches!(
        emulator.emulate_batch(
            "for %%A in (one two) do call :body > C:\\%%A.txt\n\
             goto :eof\n:body\necho changed\nexit /b\n",
            &mut host,
            0,
        ),
        Err(CmdError::Host(HostError::AccessDenied))
    ));
    assert_eq!(host.virtual_file(r"C:\one.txt"), Some(&b"original"[..]));
    assert_eq!(host.virtual_file(r"C:\two.txt"), None);
    assert_eq!(
        emulator
            .emulate_batch("echo recovered", &mut host, 0)
            .unwrap()
            .stdout,
        ["recovered"]
    );
}

#[test]
fn dynamic_for_redirect_stops_at_iteration_limit() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_cmd_native_call_depth: 0,
        max_loop_iterations: 1,
        ..AnalysisLimits::default()
    });
    assert!(matches!(
        CmdEmulator::new().emulate_batch(
            "for %%A in (one two) do call :body > C:\\%%A.txt\n\
             goto :eof\n:body\necho message\nexit /b\n",
            &mut host,
            0,
        ),
        Err(CmdError::LoopLimit { limit: 1 })
    ));
    assert_eq!(host.virtual_file(r"C:\one.txt"), Some(&b"message\r\n"[..]));
    assert_eq!(host.virtual_file(r"C:\two.txt"), None);
}

#[test]
fn nested_dynamic_for_redirects_use_bounded_native_stack() {
    const CHILD: &str = "RUNBOX_TEST_DYNAMIC_FOR_REDIRECT_STACK";
    if std::env::var_os(CHILD).is_some() {
        std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(|| {
                let mut script =
                    String::from("for %%A in (one) do call :level0 > C:\\%%A-0.txt\ngoto :eof\n");
                for index in 0u8..19 {
                    let variable = char::from(b'B' + index);
                    script.push_str(&format!(
                        ":level{index}\nfor %%{variable} in (one) do call :level{} > C:\\%%{variable}-{}.txt\nexit /b\n",
                        index + 1,
                        index + 1,
                    ));
                }
                script.push_str(":level19\necho reached\nexit /b\n");
                let mut host = VirtualHost::new(AnalysisLimits {
                    max_cmd_native_call_depth: 0,
                    max_depth: 64,
                    max_trace_events: 0,
                    ..AnalysisLimits::default()
                });
                let output = CmdEmulator::new()
                    .emulate_batch(&script, &mut host, 0)
                    .unwrap();
                assert!(output.stdout.is_empty());
                assert_eq!(
                    host.virtual_file(r"C:\one-19.txt"),
                    Some(&b"reached\r\n"[..])
                );
            })
            .unwrap()
            .join()
            .unwrap();
        return;
    }

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "nested_dynamic_for_redirects_use_bounded_native_stack",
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
fn for_literal_call_with_static_stderr_append_preserves_output_and_status() {
    for trace_limit in [0, 1000] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_cmd_native_call_depth: 0,
            max_trace_events: trace_limit,
            ..AnalysisLimits::default()
        });
        let output = CmdEmulator::new()
            .emulate_batch(
                "for %%A in (one two) do call :body 2>> C:\\err.txt\n\
                 goto :eof\n\
                 :body\n\
                 echo message\n\
                 echo failure 1>&2\n\
                 exit /b 7\n",
                &mut host,
                0,
            )
            .unwrap();
        assert_eq!(output.stdout, ["message", "message"]);
        assert!(output.stderr.is_empty());
        assert_eq!(output.exit_code, 0);
        assert_eq!(
            host.virtual_file(r"C:\err.txt"),
            Some(&b"failure\r\nfailure\r\n"[..])
        );
    }
}

#[test]
fn for_literal_call_with_static_redirect_restores_state_after_write_error() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_cmd_native_call_depth: 0,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\locked.txt", b"original")
        .unwrap();
    host.set_virtual_file_attributes(
        r"C:\locked.txt",
        emulator_core::VirtualFileAttributes {
            read_only: true,
            ..Default::default()
        },
    )
    .unwrap();
    let mut emulator = CmdEmulator::new();
    assert!(matches!(
        emulator.emulate_batch(
            "for %%A in (one two) do call :body > C:\\locked.txt\n\
             goto :eof\n\
             :body\n\
             echo changed\n\
             exit /b\n",
            &mut host,
            0,
        ),
        Err(CmdError::Host(HostError::AccessDenied))
    ));
    assert_eq!(host.virtual_file(r"C:\locked.txt"), Some(&b"original"[..]));
    assert_eq!(
        emulator
            .emulate_batch("echo recovered", &mut host, 0)
            .unwrap()
            .stdout,
        ["recovered"]
    );
}

#[test]
fn iterative_for_calls_preserve_outer_output_trace() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_cmd_native_call_depth: 0,
        ..AnalysisLimits::default()
    });
    let output = CmdEmulator::new()
        .emulate_batch(
            "for %%A in (one two) do call :body %%A\ngoto :eof\n:body\necho %1\nexit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(output.stdout, ["one", "two"]);
    let snapshot = host.snapshot();
    let first = &snapshot.trace[0];
    assert_eq!(
        first.data.get("command").map(String::as_str),
        Some("for %A in (one two) do call :body %A")
    );
    let output_events = snapshot
        .trace
        .iter()
        .filter(|event| event.kind == emulator_core::EventKind::Output && event.depth == 0)
        .map(|event| event.message.as_str())
        .collect::<Vec<_>>();
    assert_eq!(output_events, ["one", "two", "one", "two"]);
}

#[test]
fn iterative_for_calls_preserve_stderr_trace_and_status() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_cmd_native_call_depth: 0,
        ..AnalysisLimits::default()
    });
    let output = CmdEmulator::new()
        .emulate_batch(
            "for %%A in (one two) do call :body\ngoto :eof\n:body\necho failure 1>&2\nexit /b 7\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(output.stderr, ["failure", "failure"]);
    let snapshot = host.snapshot();
    let events = snapshot
        .trace
        .iter()
        .filter(|event| event.kind == emulator_core::EventKind::Output && event.depth == 0)
        .map(|event| {
            (
                event.message.as_str(),
                event.data.get("stream").map(String::as_str),
                event.data.get("exit_code").map(String::as_str),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(events, [("failure", Some("stderr"), Some("7")); 4]);
}

#[test]
fn batch_arguments_shift_and_path_modifiers_work() {
    let mut host = host();
    let mut emulator = CmdEmulator::new();
    let result = emulator
        .emulate_batch_with_args(
            "echo %0^|%1^|%2^|%*\necho %~f1^|%~d1^|%~p1^|%~n1^|%~x1\nshift\necho %1\necho %~dp0\necho %~nx1",
            r"C:\Scripts\demo.cmd",
            &[r"C:\Temp\name.txt", "two words"],
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        [
            r#"C:\Scripts\demo.cmd|C:\Temp\name.txt|two words|C:\Temp\name.txt "two words""#,
            r"C:\Temp\name.txt|C:|\Temp\|name|.txt",
            "two words",
            r"C:\Scripts\",
            "two words"
        ]
    );
}

#[test]
fn goto_call_exit_b_and_double_expansion_work() {
    let mut host = host();
    let mut emulator = CmdEmulator::new();
    let result = emulator
        .emulate_batch(
            r"
set VALUE=expanded
call echo %%VALUE%%
call :sub first second
echo after-%ERRORLEVEL%
goto :eof
:sub
echo sub-%1
shift
echo shifted-%1
exit /b 7
echo unreachable
",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        ["expanded", "sub-first", "shifted-second", "after-7"]
    );
}

#[test]
fn nested_calls_preserve_output_trace() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            "call :first\ngoto :eof\n:first\necho before\ncall :second\necho after\nexit /b\n:second\necho inner\nexit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["before", "inner", "after"]);
    let output_events = host
        .snapshot()
        .trace
        .into_iter()
        .filter(|event| event.kind == emulator_core::EventKind::Output)
        .map(|event| (event.depth, event.message))
        .collect::<Vec<_>>();
    assert_eq!(
        output_events,
        [
            (1, "before".into()),
            (2, "inner".into()),
            (1, "inner".into()),
            (1, "after".into()),
            (0, "before".into()),
            (0, "inner".into()),
            (0, "after".into()),
        ]
    );
}

#[test]
fn chained_calls_preserve_output_trace_and_exit_status() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            "call :first && echo wrong || echo failed\ngoto :eof\n:first\necho inner\nexit /b 3\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["inner", "failed"]);
    let output_events = host
        .snapshot()
        .trace
        .into_iter()
        .filter(|event| event.kind == emulator_core::EventKind::Output)
        .map(|event| (event.depth, event.message))
        .collect::<Vec<_>>();
    assert_eq!(
        output_events,
        [
            (1, "inner".into()),
            (0, "inner".into()),
            (0, "failed".into())
        ]
    );
}

#[test]
fn later_chained_calls_preserve_prelude_and_output_trace() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            "echo before & call :first && echo after\ngoto :eof\n:first\necho inner\nexit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["before", "inner", "after"]);
    let output_events = host
        .snapshot()
        .trace
        .into_iter()
        .filter(|event| event.kind == emulator_core::EventKind::Output)
        .map(|event| (event.depth, event.message))
        .collect::<Vec<_>>();
    assert_eq!(
        output_events,
        [
            (0, "before".into()),
            (1, "inner".into()),
            (0, "inner".into()),
            (0, "after".into()),
        ]
    );
}

#[test]
fn conditional_chained_calls_follow_prior_status_without_extra_expansion() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            "echo pass && call :ok & echo A\nmissing-tool && call :bad & echo B\nmissing-tool || call :ok & echo C\necho pass || call :bad & echo D\ngoto :eof\n:ok\necho ok\nexit /b\n:bad\necho wrong\nexit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        ["pass", "ok", "A", "B", "ok", "C", "pass", "D"]
    );

    let mut expected_host = self::host();
    let expected = CmdEmulator::new()
        .emulate_batch("echo pass & echo %RANDOM%", &mut expected_host, 0)
        .unwrap()
        .stdout;
    let mut actual_host = self::host();
    let actual = CmdEmulator::new()
        .emulate_batch(
            "echo pass || call :%RANDOM% & echo %RANDOM%",
            &mut actual_host,
            0,
        )
        .unwrap()
        .stdout;
    assert_eq!(actual, expected);
}

#[test]
fn multiple_chained_calls_keep_output_order_and_short_circuiting() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            "call :first & call :second & echo end\ncall :failed && call :wrong || call :second\ngoto :eof\n:first\necho first\nexit /b\n:second\necho second\nexit /b\n:failed\nexit /b 3\n:wrong\necho wrong\nexit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["first", "second", "end", "second"]);
    let output_events = host
        .snapshot()
        .trace
        .into_iter()
        .filter(|event| event.kind == emulator_core::EventKind::Output)
        .map(|event| (event.depth, event.message))
        .collect::<Vec<_>>();
    assert_eq!(
        output_events,
        [
            (1, "first".into()),
            (0, "first".into()),
            (1, "second".into()),
            (0, "second".into()),
            (0, "end".into()),
            (1, "second".into()),
            (0, "second".into()),
        ]
    );
}

#[test]
fn nested_grouped_batch_call_preserves_output_and_trace() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            "((call :first)) & echo after\ngoto :eof\n:first\necho body\nexit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["body", "after"]);
    let events = host
        .snapshot()
        .trace
        .into_iter()
        .filter(|event| event.kind == emulator_core::EventKind::Output)
        .map(|event| (event.depth, event.message))
        .collect::<Vec<_>>();
    assert_eq!(
        events,
        [
            (1, "body".into()),
            (2, "body".into()),
            (1, "body".into()),
            (0, "body".into()),
            (0, "after".into()),
        ]
    );
}

#[test]
fn grouped_batch_call_traces_the_prelude_and_subroutine_together() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            "(echo before & call :first) & echo after\ngoto :eof\n:first\necho body\nexit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["before", "body", "after"]);
    let events = host
        .snapshot()
        .trace
        .into_iter()
        .filter(|event| event.kind == emulator_core::EventKind::Output)
        .map(|event| (event.depth, event.message))
        .collect::<Vec<_>>();
    assert_eq!(
        events,
        [
            (1, "before".into()),
            (1, "body".into()),
            (1, "body".into()),
            (0, "before".into()),
            (0, "body".into()),
            (0, "after".into()),
        ]
    );
}

#[test]
fn grouped_batch_call_resumes_inner_chain_before_group_trace() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            "(echo before & call :first & echo inner) & echo after\ngoto :eof\n:first\necho body\nexit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["before", "body", "inner", "after"]);
    let events = host
        .snapshot()
        .trace
        .into_iter()
        .filter(|event| event.kind == emulator_core::EventKind::Output)
        .map(|event| (event.depth, event.message))
        .collect::<Vec<_>>();
    assert_eq!(
        events,
        [
            (1, "before".into()),
            (1, "body".into()),
            (1, "body".into()),
            (1, "inner".into()),
            (0, "before".into()),
            (0, "body".into()),
            (0, "inner".into()),
            (0, "after".into()),
        ]
    );
}

#[test]
fn conditional_batch_calls_resume_branch_chains_after_return() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            "if 1==1 (call :first & echo first-after)\nif 1==2 (call :wrong) else (call :second & echo second-after)\necho status-%ERRORLEVEL%\ngoto :eof\n:first\necho first\nexit /b 0\n:second\necho second\nexit /b 3\n:wrong\necho wrong\nexit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        ["first", "first-after", "second", "second-after", "status-0"]
    );
    assert_eq!(result.exit_code, 0);
}

#[test]
fn conditional_batch_call_shortcut_matches_expanded_fallback() {
    let condition = "if %RUN%==yes (echo post-%RANDOM% & call :target %RANDOM%) else (echo skipped-%RANDOM% & call :alternate %RANDOM%)";
    let tail = "echo status-%STATUS%\necho final-%RANDOM%\nexit /b %STATUS%\ngoto :eof\n:target\necho target-%1\nexit /b 7\n:alternate\necho alternate-%1\nexit /b 4\n";

    for (run, exit_code) in [("yes", 7), ("no", 4)] {
        let shortcut = format!(
            "set RUN={run}\necho pre\ncall :noop & {condition}\nset STATUS=%ERRORLEVEL%\necho tail\n{tail}:noop\nexit /b\n"
        );
        let fallback = format!(
            "set RUN={run}\necho pre\ncall :noop & {condition} & set STATUS=%ERRORLEVEL% & echo tail\n{tail}:noop\nexit /b\n"
        );
        let mut shortcut_host = host();
        let mut fallback_host = host();
        let actual = CmdEmulator::new()
            .emulate_batch(&shortcut, &mut shortcut_host, 0)
            .unwrap();
        let expected = CmdEmulator::new()
            .emulate_batch(&fallback, &mut fallback_host, 0)
            .unwrap();
        assert_eq!(actual, expected, "{run}");
        assert_eq!(actual.exit_code, exit_code, "{run}");

        let events = |host: &VirtualHost| {
            host.snapshot()
                .trace
                .into_iter()
                .filter(|event| {
                    matches!(
                        event.kind,
                        emulator_core::EventKind::Command | emulator_core::EventKind::Output
                    )
                })
                .map(|event| (event.depth, event.kind, event.message, event.data))
                .collect::<Vec<_>>()
        };
        let shortcut_events = events(&shortcut_host);
        let fallback_events = events(&fallback_host);
        assert_eq!(shortcut_events, fallback_events, "{run}");
        let if_commands = shortcut_events
            .iter()
            .filter(|(_, kind, _, data)| {
                *kind == emulator_core::EventKind::Command
                    && data
                        .get("command")
                        .is_some_and(|command| command.to_ascii_lowercase().starts_with("if "))
            })
            .collect::<Vec<_>>();
        assert_eq!(if_commands.len(), 1, "{run}");
        assert!(!if_commands[0].3["command"].contains("%RUN%"), "{run}");
    }
}

#[test]
fn grouped_batch_continuations_preserve_short_circuit_and_returns() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            "(call :fail || echo recovered & call :second & echo inner) & echo after\ngoto :eof\n:fail\nexit /b 3\n:second\necho second\nexit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["recovered", "second", "inner", "after"]);

    let result = CmdEmulator::new()
        .emulate_batch(
            "call :outer & echo after\ngoto :eof\n:outer\n(call :nested & exit /b 7 & echo unreachable) & echo unreachable\n:nested\necho body\nexit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["body", "after"]);
}

#[test]
fn conditional_grouped_calls_preserve_skipped_and_taken_paths() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            "(type missing.txt && call :target || echo skipped) & echo after\n(type missing.txt || call :target) & echo done\ngoto :eof\n:target\necho body\nexit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["skipped", "after", "body", "done"]);
    assert_eq!(result.stderr.len(), 2);
}

#[test]
fn grouped_batch_call_prelude_preserves_failure_and_return() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            "call :first & echo after\ngoto :eof\n:first\n(echo before & exit /b 3 & call :missing) & echo unreachable\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["before", "after"]);
    assert!(result.stderr.is_empty());

    let result = CmdEmulator::new()
        .emulate_batch(
            "(echo before & call :missing) || echo failed\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["before", "failed"]);
    assert_eq!(result.stderr.len(), 1);
}

#[test]
fn nested_grouped_calls_preserve_failure_and_exit_flow() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            "((call :missing)) || call :first & echo after\n((call :last)) & exit\necho unreachable\ngoto :eof\n:first\necho body\nexit /b\n:last\necho last\nexit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["body", "after", "last"]);
    assert_eq!(result.stderr.len(), 1);
    assert!(result.stderr[0].contains("missing"));
    assert!(result.exited);
}

#[test]
fn grouped_batch_call_preserves_output_and_trace() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            "(call :first) & echo after\ngoto :eof\n:first\necho body\nexit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["body", "after"]);
    let events = host
        .snapshot()
        .trace
        .into_iter()
        .filter(|event| event.kind == emulator_core::EventKind::Output)
        .map(|event| (event.depth, event.message))
        .collect::<Vec<_>>();
    assert_eq!(
        events,
        [
            (1, "body".into()),
            (1, "body".into()),
            (0, "body".into()),
            (0, "after".into()),
        ]
    );
}

#[test]
fn grouped_batch_calls_preserve_failure_and_exit_flow() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            "(call :missing) || call :first & echo after\n(call :last) & exit\necho unreachable\ngoto :eof\n:first\necho body\nexit /b\n:last\necho last\nexit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["body", "after", "last"]);
    assert_eq!(result.stderr.len(), 1);
    assert!(result.stderr[0].contains("missing"));
    assert!(result.exited);
}

#[test]
fn failed_and_skipped_calls_continue_with_correct_status() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            "call :missing && call :wrong || call :ok & echo after\ncall :ok || call :wrong & call :ok\ngoto :eof\n:ok\necho body\nexit /b\n:wrong\necho wrong\nexit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["body", "after", "body", "body"]);
    assert_eq!(result.stderr.len(), 1);
    assert!(result.stderr[0].contains("missing"));
    assert_eq!(result.exit_code, 0);
}

#[test]
fn chained_prelude_can_return_before_call() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            "call :first\necho after-%ERRORLEVEL%\ngoto :eof\n:first\necho before & exit /b 7 & call :second\n:second\necho unreachable\nexit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["before", "after-7"]);
}

#[test]
fn chained_call_continuation_can_exit_after_subroutine_reaches_eof() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            "call :last & exit\necho unreachable\ngoto :eof\n:last\necho inner\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["inner"]);
    assert!(result.exited);
}

#[test]
fn chained_call_continuation_can_return_from_enclosing_subroutine() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            "call :outer\necho after-%ERRORLEVEL%\ngoto :eof\n:outer\ncall :inner & exit /b 7\necho unreachable\nexit /b\n:inner\necho inner\nexit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["inner", "after-7"]);
}

#[test]
fn chained_call_fallback_preserves_missing_labels_and_expansion() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            "call :missing & echo after-missing\nset NAME=present\ncall :%NAME% & echo after-call\ngoto :eof\n:present\necho body\nexit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["after-missing", "body", "after-call"]);
    assert_eq!(result.stderr.len(), 1);
    assert!(result.stderr[0].contains("missing"));
}

#[test]
fn expanded_chained_call_preserves_trace_and_fallback_expansion() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            "set NAME=first\ncall :%NAME% & echo after\ngoto :eof\n:first\necho inner\nexit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["inner", "after"]);
    let output_events = host
        .snapshot()
        .trace
        .into_iter()
        .filter(|event| event.kind == emulator_core::EventKind::Output)
        .map(|event| (event.depth, event.message))
        .collect::<Vec<_>>();
    assert_eq!(
        output_events,
        [
            (1, "inner".into()),
            (0, "inner".into()),
            (0, "inner".into()),
            (0, "after".into()),
        ]
    );

    let mut expected_host = self::host();
    let expected = CmdEmulator::new()
        .emulate_batch("echo %RANDOM% & echo %RANDOM%", &mut expected_host, 0)
        .unwrap()
        .stdout;
    let mut actual_host = self::host();
    let actual = CmdEmulator::new()
        .emulate_batch("call echo %RANDOM% & echo %RANDOM%", &mut actual_host, 0)
        .unwrap()
        .stdout;
    assert_eq!(actual, expected);
}

#[test]
fn expanded_batch_calls_preserve_output_trace() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            "set NAME=first\ncall :%NAME%\ngoto :eof\n:first\necho output\nexit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["output"]);
    let output_events = host
        .snapshot()
        .trace
        .into_iter()
        .filter(|event| event.kind == emulator_core::EventKind::Output)
        .map(|event| (event.depth, event.message))
        .collect::<Vec<_>>();
    assert_eq!(
        output_events,
        [
            (1, "output".into()),
            (0, "output".into()),
            (0, "output".into()),
        ]
    );
}

#[test]
fn double_expanded_batch_calls_preserve_output_trace() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            "set NAME=first\ncall :%%NAME%%\ngoto :eof\n:first\necho output\nexit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["output"]);
    let output_events = host
        .snapshot()
        .trace
        .into_iter()
        .filter(|event| event.kind == emulator_core::EventKind::Output)
        .map(|event| (event.depth, event.message))
        .collect::<Vec<_>>();
    assert_eq!(
        output_events,
        [
            (1, "output".into()),
            (0, "output".into()),
            (0, "output".into()),
            (0, "output".into()),
        ]
    );
}

#[test]
fn expanded_call_fallback_does_not_repeat_expansion() {
    let mut first_host = host();
    let expected = CmdEmulator::new()
        .emulate_batch("echo %RANDOM%\necho %RANDOM%", &mut first_host, 0)
        .unwrap()
        .stdout;
    let mut host = host();
    let actual = CmdEmulator::new()
        .emulate_batch("call echo %RANDOM%\necho %RANDOM%", &mut host, 0)
        .unwrap()
        .stdout;
    assert_eq!(actual, expected);

    host.set_environment("PAYLOAD", "echo first & echo second");
    let result = CmdEmulator::new()
        .emulate_batch("call %PAYLOAD%", &mut host, 0)
        .unwrap();
    assert_eq!(result.stdout, ["first", "second"]);

    let mut expected_host = self::host();
    let expected = CmdEmulator::new()
        .emulate_batch("echo %RANDOM%\necho %RANDOM%", &mut expected_host, 0)
        .unwrap()
        .stdout;
    let mut actual_host = self::host();
    let actual = CmdEmulator::new()
        .emulate_batch("call echo %%RANDOM%%\necho %RANDOM%", &mut actual_host, 0)
        .unwrap()
        .stdout;
    assert_eq!(actual, expected);

    let result = CmdEmulator::new()
        .emulate_batch("call :%%MISSING%%", &mut actual_host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 1);
    assert!(!result.stderr.is_empty());
}

#[test]
fn grouped_calls_before_pipelines_preserve_results_and_short_circuits() {
    for (command, expected) in [
        (
            "(call :body) & echo input | findstr nope || echo recovered & echo end",
            vec!["body", "recovered", "end"],
        ),
        (
            "((call :body)) && echo input | echo final && echo end",
            vec!["body", "final", "end"],
        ),
        (
            "(echo before & call :body & echo inside) & echo input | echo final & echo end",
            vec!["before", "body", "inside", "final", "end"],
        ),
        (
            "(echo before & call :body & missing-tool || echo recovered) & echo input | echo final",
            vec!["before", "body", "recovered", "final"],
        ),
    ] {
        for trace_limit in [0, 1000] {
            let script = format!("{command}\ngoto :eof\n:body\necho body\nexit /b\n");
            let fallback = script.replace("call :body", "call :body%UNSET%");
            let mut fast_host = VirtualHost::new(AnalysisLimits {
                max_trace_events: trace_limit,
                ..AnalysisLimits::default()
            });
            let mut fallback_host = VirtualHost::new(AnalysisLimits {
                max_trace_events: trace_limit,
                ..AnalysisLimits::default()
            });
            let fast = CmdEmulator::new()
                .emulate_batch(&script, &mut fast_host, 0)
                .unwrap();
            let slow = CmdEmulator::new()
                .emulate_batch(&fallback, &mut fallback_host, 0)
                .unwrap();
            assert_eq!(fast, slow, "{command}");
            assert_eq!(fast.stdout, expected, "{command}");
        }
    }
}

#[test]
fn skipped_call_pipelines_preserve_status_and_later_calls() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            "missing-tool && call :noop | echo wrong && call :noop | echo wrong || call :yes | echo piped & echo end\ngoto :eof\n:noop\necho wrong\nexit /b\n:yes\nset MARK=yes\nexit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["piped", "end"]);
    assert_eq!(host.environment("MARK"), Some("yes"));
    assert_eq!(result.exit_code, 0);
}

#[test]
fn expanded_calls_before_pipelines_match_fallback() {
    for call in ["call :inner %1", "call :%TARGET% %1"] {
        for argument in ["alpha123", "dash_value-1.2", ""] {
            for trace_limit in [0, 1000] {
                let script = format!(
                    "call :outer {argument}\ngoto :eof\n:outer\nset TARGET=inner\n{call} & echo input | echo final & echo after-%RECEIVED%\nexit /b\n:inner\nset RECEIVED=%1\necho body\nexit /b\n"
                );
                let fallback = script.replace(call, &call.replace("%1", "%1%UNSET%"));
                let mut actual_host = VirtualHost::new(AnalysisLimits {
                    max_trace_events: trace_limit,
                    ..AnalysisLimits::default()
                });
                let mut fallback_host = VirtualHost::new(AnalysisLimits {
                    max_trace_events: trace_limit,
                    ..AnalysisLimits::default()
                });
                let actual = CmdEmulator::new()
                    .emulate_batch(&script, &mut actual_host, 0)
                    .unwrap();
                let expected = CmdEmulator::new()
                    .emulate_batch(&fallback, &mut fallback_host, 0)
                    .unwrap();
                assert_eq!(actual, expected, "{call}, {argument}");
                assert_eq!(
                    actual.stdout,
                    ["body", "final", &format!("after-{argument}")],
                    "{call}, {argument}"
                );
            }
        }
    }
}

#[test]
fn expanded_grouped_calls_before_pipelines_match_fallback() {
    for call in [
        "(call :inner %1)",
        "((call :%TARGET% %1))",
        "(echo before & call :inner %1 & echo inside)",
        "(echo before & call :%TARGET% %1 && echo inside)",
        "(echo %RECEIVED% & call :inner %1 & echo %RECEIVED%)",
        "(echo %MISSING% & call :inner %1 & echo %MISSING%)",
    ] {
        for argument in ["alpha123", "dash_value-1.2", ""] {
            for trace_limit in [0, 1000] {
                for exit_code in [0, 1] {
                    let script = format!(
                        "call :outer {argument}\ngoto :eof\n:outer\nset TARGET=inner\nset RECEIVED=original\n{call} && echo input | echo final || echo failed & echo after-%RECEIVED%\nexit /b\n:inner\nset RECEIVED=%1\necho body\nexit /b {exit_code}\n"
                    );
                    let fallback = script.replace(call, &call.replace("%1", "%1%UNSET%"));
                    let limits = AnalysisLimits {
                        max_trace_events: trace_limit,
                        ..AnalysisLimits::default()
                    };
                    let mut actual_host = VirtualHost::new(limits.clone());
                    let mut fallback_host = VirtualHost::new(limits);
                    let actual = CmdEmulator::new()
                        .emulate_batch(&script, &mut actual_host, 0)
                        .unwrap();
                    let expected = CmdEmulator::new()
                        .emulate_batch(&fallback, &mut fallback_host, 0)
                        .unwrap();
                    assert_eq!(actual, expected, "{call}, {argument}, {exit_code}");
                    if call.contains("echo %RECEIVED%") {
                        assert_eq!(
                            actual
                                .stdout
                                .iter()
                                .filter(|line| *line == "original")
                                .count(),
                            2
                        );
                    }
                    let events = |host: &VirtualHost| {
                        host.snapshot()
                            .trace
                            .into_iter()
                            .filter(|event| {
                                matches!(
                                    event.kind,
                                    emulator_core::EventKind::Command
                                        | emulator_core::EventKind::Output
                                )
                            })
                            .map(|event| (event.depth, event.kind, event.message, event.data))
                            .collect::<Vec<_>>()
                    };
                    assert_eq!(
                        events(&actual_host),
                        events(&fallback_host),
                        "{call}, {argument}, {exit_code}"
                    );
                }
            }
        }
    }
}

#[test]
fn expanded_grouped_call_fallback_does_not_repeat_volatile_expansion() {
    let mut expected_host = host();
    let expected = CmdEmulator::new()
        .emulate_batch("echo %RANDOM%\necho %RANDOM%", &mut expected_host, 0)
        .unwrap()
        .stdout;
    let mut actual_host = host();
    let actual = CmdEmulator::new()
        .emulate_batch(
            "(call echo %RANDOM%) & echo input | echo final\necho %RANDOM%",
            &mut actual_host,
            0,
        )
        .unwrap()
        .stdout;
    assert_eq!(
        actual,
        [expected[0].clone(), "final".into(), expected[1].clone()]
    );

    let mut actual_host = host();
    let actual = CmdEmulator::new()
        .emulate_batch(
            "set TARGET=body\n(echo %RANDOM% & call :%TARGET%) & echo input | echo final\necho %RANDOM%\ngoto :eof\n:body\nexit /b\n",
            &mut actual_host,
            0,
        )
        .unwrap()
        .stdout;
    assert_eq!(
        actual,
        [expected[0].clone(), "final".into(), expected[1].clone()]
    );
}

#[test]
fn expanded_pipeline_calls_match_fallback_and_preserve_arguments() {
    for argument in ["alpha123", "dash_value-1.2", ""] {
        let script = format!(
            "call :outer {argument}\ngoto :eof\n:outer\ncall :inner %1 | echo piped & echo after-%RECEIVED%\nexit /b\n:inner\nset RECEIVED=%1\nexit /b\n"
        );
        let fallback = script.replace("call :inner %1 |", "call :inner %1%UNSET% |");
        let mut actual_host = host();
        let mut fallback_host = host();
        let actual = CmdEmulator::new()
            .emulate_batch(&script, &mut actual_host, 0)
            .unwrap();
        let expected = CmdEmulator::new()
            .emulate_batch(&fallback, &mut fallback_host, 0)
            .unwrap();
        assert_eq!(actual, expected);
        assert_eq!(actual.stdout, ["piped", &format!("after-{argument}")]);
    }
}

#[test]
fn many_skipped_call_pipelines_use_bounded_native_stack() {
    const CHILD: &str = "RUNBOX_TEST_SKIPPED_CALL_PIPELINES";
    if std::env::var_os(CHILD).is_some() {
        std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(|| {
                let mut script = String::from("missing-tool");
                for _ in 0..400 {
                    script.push_str(" && call :noop | echo wrong");
                }
                script.push_str(" || echo recovered\ngoto :eof\n:noop\necho wrong\nexit /b\n");
                let mut host = VirtualHost::new(AnalysisLimits {
                    max_trace_events: 0,
                    ..AnalysisLimits::default()
                });
                let result = CmdEmulator::new()
                    .emulate_batch(&script, &mut host, 0)
                    .unwrap();
                assert_eq!(result.stdout, ["recovered"]);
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
            "many_skipped_call_pipelines_use_bounded_native_stack",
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
fn deeply_nested_for_calls_use_bounded_native_stack() {
    const CHILD: &str = "RUNBOX_TEST_FOR_NATIVE_LIMIT";
    if std::env::var_os(CHILD).is_some() {
        std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(|| {
                let mut script = String::from("call :level0\ngoto :eof\n");
                for index in 0..400 {
                    script.push_str(&format!(
                        ":level{index}\nfor %%A in (1) do call :level{}\nexit /b\n",
                        index + 1
                    ));
                }
                script.push_str(":level400\necho reached\nexit /b\n");
                let mut host = VirtualHost::new(AnalysisLimits {
                    max_depth: 500,
                    max_trace_events: 0,
                    ..AnalysisLimits::default()
                });
                let result = CmdEmulator::new()
                    .emulate_batch(&script, &mut host, 0)
                    .unwrap();
                assert_eq!(result.stdout, ["reached"]);
            })
            .unwrap()
            .join()
            .unwrap();
        return;
    }

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "deeply_nested_for_calls_use_bounded_native_stack",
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
fn native_batch_call_limit_is_configurable_and_restored_after_errors() {
    let script = "call :first\ngoto :eof\n:first\n\
                  cmd /c call :second\nexit /b\n\
                  :second\ncmd /c call :third\nexit /b\n\
                  :third\necho success\nexit /b\n";
    let mut emulator = CmdEmulator::new();
    let mut limited = VirtualHost::new(AnalysisLimits {
        max_cmd_native_call_depth: 1,
        ..AnalysisLimits::default()
    });
    for _ in 0..2 {
        assert!(matches!(
            emulator.emulate_batch(script, &mut limited, 0),
            Err(CmdError::Host(HostError::CmdNativeCallLimit { limit: 1 }))
        ));
    }

    let mut allowed = VirtualHost::new(AnalysisLimits {
        max_cmd_native_call_depth: 2,
        ..AnalysisLimits::default()
    });
    assert_eq!(
        emulator
            .emulate_batch(script, &mut allowed, 0)
            .unwrap()
            .stdout,
        ["success"]
    );
    let mut iterative_only = VirtualHost::new(AnalysisLimits {
        max_cmd_native_call_depth: 0,
        ..AnalysisLimits::default()
    });
    assert_eq!(
        emulator
            .emulate_batch(
                "call :label\ngoto :eof\n:label\necho safe\nexit /b\n",
                &mut iterative_only,
                0,
            )
            .unwrap()
            .stdout,
        ["safe"]
    );
}

#[test]
fn deeply_nested_plain_calls_use_bounded_native_stack() {
    const CHILD: &str = "RUNBOX_TEST_DEEP_PLAIN_CALLS";
    if std::env::var_os(CHILD).is_some() {
        std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(|| {
                let mut script = String::from("call :level0\necho after\ngoto :eof\n");
                for index in 0..400 {
                    script.push_str(&format!(
                        ":level{index}\ncall :level{}\nexit /b\n",
                        index + 1
                    ));
                }
                script.push_str(":level400\necho inner\nexit /b\n");
                let mut host = VirtualHost::new(AnalysisLimits {
                    max_depth: 500,
                    max_trace_events: 0,
                    ..AnalysisLimits::default()
                });
                let result = CmdEmulator::new()
                    .emulate_batch(&script, &mut host, 0)
                    .unwrap();
                assert_eq!(result.stdout, ["inner", "after"]);

                let mut script = String::from("call :level0 argument\ngoto :eof\n");
                for index in 0..400 {
                    script.push_str(&format!(
                        ":level{index}\ncall :level{} %1\nexit /b\n",
                        index + 1
                    ));
                }
                script.push_str(":level400\necho %1\nexit /b\n");
                let mut host = VirtualHost::new(AnalysisLimits {
                    max_depth: 500,
                    max_trace_events: 0,
                    ..AnalysisLimits::default()
                });
                let result = CmdEmulator::new()
                    .emulate_batch(&script, &mut host, 0)
                    .unwrap();
                assert_eq!(result.stdout, ["argument"]);

                let mut script = String::from("call :level0\ngoto :eof\n");
                for index in 0..400 {
                    script.push_str(&format!(
                        ":level{index}\nset NEXT=level{}\ncall :%%NEXT%%\nexit /b\n",
                        index + 1
                    ));
                }
                script.push_str(":level400\necho double-expanded\nexit /b\n");
                let mut host = VirtualHost::new(AnalysisLimits {
                    max_depth: 500,
                    max_trace_events: 0,
                    ..AnalysisLimits::default()
                });
                let result = CmdEmulator::new()
                    .emulate_batch(&script, &mut host, 0)
                    .unwrap();
                assert_eq!(result.stdout, ["double-expanded"]);

                check_deep_chained_calls();
                check_deep_piped_calls();
            })
            .unwrap()
            .join()
            .unwrap();
        return;
    }

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "deeply_nested_plain_calls_use_bounded_native_stack",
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
fn deeply_nested_resumed_if_calls_use_bounded_native_stack() {
    const CHILD: &str = "RUNBOX_TEST_DEEP_RESUMED_IF_CALLS";
    if std::env::var_os(CHILD).is_some() {
        std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(|| {
                let mut script = String::from("call :level0\necho returned\ngoto :eof\n");
                for index in 0..400 {
                    script.push_str(&format!(
                        ":level{index}\ncall :noop & if 1==1 (call :level{} & echo continued)\nexit /b\n",
                        index + 1
                    ));
                }
                script.push_str(":level400\necho inner\nexit /b\n:noop\nexit /b\n");
                let mut host = VirtualHost::new(AnalysisLimits {
                    max_depth: 500,
                    max_trace_events: 0,
                    ..AnalysisLimits::default()
                });
                let result = CmdEmulator::new()
                    .emulate_batch(&script, &mut host, 0)
                    .unwrap();
                assert_eq!(result.stdout.len(), 402);
                assert_eq!(result.stdout[0], "inner");
                assert!(result.stdout[1..401].iter().all(|line| line == "continued"));
                assert_eq!(result.stdout[401], "returned");
            })
            .unwrap()
            .join()
            .unwrap();
        return;
    }

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "deeply_nested_resumed_if_calls_use_bounded_native_stack",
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
fn deeply_nested_if_calls_use_bounded_native_stack() {
    const CHILD: &str = "RUNBOX_TEST_DEEP_IF_CALLS";
    if std::env::var_os(CHILD).is_some() {
        std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(|| {
                let mut script = String::from("call :level0\necho returned\ngoto :eof\n");
                for index in 0..400 {
                    script.push_str(&format!(
                        ":level{index}\nif 1==1 (call :level{} & echo continued)\nexit /b\n",
                        index + 1
                    ));
                }
                script.push_str(":level400\necho inner\nexit /b\n");
                let mut host = VirtualHost::new(AnalysisLimits {
                    max_depth: 500,
                    max_trace_events: 0,
                    ..AnalysisLimits::default()
                });
                let result = CmdEmulator::new()
                    .emulate_batch(&script, &mut host, 0)
                    .unwrap();
                assert_eq!(result.stdout.len(), 402);
                assert_eq!(result.stdout[0], "inner");
                assert!(result.stdout[1..401].iter().all(|line| line == "continued"));
                assert_eq!(result.stdout[401], "returned");
            })
            .unwrap()
            .join()
            .unwrap();
        return;
    }

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "deeply_nested_if_calls_use_bounded_native_stack"])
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

fn check_deep_piped_calls() {
    for mode in 0..27 {
        let mut script = String::from(if mode == 22 {
            "set SNAPSHOT=old\ncall :level0 argument\ngoto :eof\n"
        } else if mode >= 25 {
            "call :level0 dash_value-1.2\ngoto :eof\n"
        } else if mode >= 23 {
            "call :level0\ngoto :eof\n"
        } else if mode >= 12 {
            "call :level0 argument\ngoto :eof\n"
        } else {
            "call :level0\ngoto :eof\n"
        });
        for index in 0..400 {
            let call = match mode {
                0 => format!("call :level{} | echo piped", index + 1),
                1 => format!("echo piped | call :level{}", index + 1),
                2 => format!("echo before & call :level{} | echo piped", index + 1),
                3 => format!("call :noop & call :level{} | echo piped", index + 1),
                4 => format!("echo before && call :level{} | echo piped", index + 1),
                5 => format!("call :noop && call :level{} | echo piped", index + 1),
                6 => format!(
                    "call :fail && call :noop | echo skipped & call :level{}",
                    index + 1
                ),
                7 => format!("call :noop | call :level{}", index + 1),
                8 => format!("call :level{} | call :noop", index + 1),
                9 => format!("(call :level{}) & echo piped | echo final", index + 1),
                10 => format!("((call :level{})) & echo piped | echo final", index + 1),
                11 => format!(
                    "(echo before & call :level{} & echo inside) & echo piped | echo final",
                    index + 1
                ),
                12 => format!("call :level{} %1 | echo piped", index + 1),
                13 => format!("echo piped | call :level{} %1", index + 1),
                14 => format!("echo before & call :level{} %1 | echo piped", index + 1),
                15 => format!(
                    "set TARGET=level{}\ncall :%TARGET% %1 | echo piped",
                    index + 1
                ),
                16 | 23 | 25 => {
                    format!("call :level{} %1 & echo piped | echo final", index + 1)
                }
                17 => format!(
                    "set TARGET=level{}\ncall :%TARGET% %1 & echo piped | echo final",
                    index + 1
                ),
                18 => format!("(call :level{} %1) & echo piped | echo final", index + 1),
                19 => format!(
                    "set TARGET=level{}\n((call :%TARGET% %1)) & echo piped | echo final",
                    index + 1
                ),
                20 => format!(
                    "(echo before & call :level{} %1 & echo inside) & echo piped | echo final",
                    index + 1
                ),
                21 => format!(
                    "set TARGET=level{}\n(echo before & call :%TARGET% %1 & echo inside) & echo piped | echo final",
                    index + 1
                ),
                22 => format!(
                    "(echo %SNAPSHOT% & call :level{} %1 & echo %SNAPSHOT%) & echo piped | echo final",
                    index + 1
                ),
                24 => format!(
                    "(echo %MISSING% & call :level{} %1 & echo %MISSING%) & echo piped | echo final",
                    index + 1
                ),
                _ => format!(
                    "(echo %1 & call :level{} %1 & echo %1) & echo piped | echo final",
                    index + 1
                ),
            };
            script.push_str(&format!(":level{index}\n{call} & echo returned\nexit /b\n"));
        }
        script.push_str(
            ":level400\nset SNAPSHOT=new\necho inner\nexit /b\n:noop\nexit /b\n:fail\nexit /b 1\n",
        );
        let mut host = VirtualHost::new(AnalysisLimits {
            max_depth: 500,
            max_trace_events: 0,
            ..AnalysisLimits::default()
        });
        let result = CmdEmulator::new()
            .emulate_batch(&script, &mut host, 0)
            .unwrap();
        assert_deep_piped_output(mode, &result.stdout);
    }
}

fn assert_deep_piped_output(mode: usize, output: &[String]) {
    match mode {
        1 | 6 | 7 | 13 => {
            assert_eq!(output.len(), 401);
            assert_eq!(output.first().map(String::as_str), Some("inner"));
        }
        2 | 4 | 14 => {
            assert_eq!(output, ["before", "piped", "returned"]);
        }
        8 => assert_eq!(output, ["returned"]),
        9 | 10 | 16 | 17 | 18 | 19 | 23 | 25 => {
            assert_eq!(output.len(), 801);
            assert_eq!(output.first().map(String::as_str), Some("inner"));
            assert_eq!(output.last().map(String::as_str), Some("returned"));
        }
        11 | 20 | 21 => {
            assert_eq!(output.len(), 1601);
            assert_eq!(output.first().map(String::as_str), Some("before"));
            assert_eq!(output.last().map(String::as_str), Some("returned"));
        }
        22 => {
            assert_eq!(output.len(), 1601);
            assert_eq!(output.iter().filter(|line| *line == "old").count(), 800);
            assert!(!output.iter().any(|line| line == "new"));
        }
        24 => assert_eq!(output.len(), 1601),
        26 => {
            assert_eq!(output.len(), 1601);
            assert_eq!(
                output
                    .iter()
                    .filter(|line| *line == "dash_value-1.2")
                    .count(),
                800
            );
        }
        _ => assert_eq!(output, ["piped", "returned"]),
    }
}

fn check_deep_chained_calls() {
    for mode in 0..13 {
        let mut script = String::from("call :level0\ngoto :eof\n");
        for index in 0..400 {
            match mode {
                1 => script.push_str(&format!(
                    ":level{index}\nset TARGET=level{}\ncall :%TARGET% & echo returned\nexit /b\n",
                    index + 1
                )),
                2 => script.push_str(&format!(
                    ":level{index}\nset TARGET=level{}\ncall :%%TARGET%% & echo returned\nexit /b\n",
                    index + 1
                )),
                3 => script.push_str(&format!(
                    ":level{index}\necho before & call :level{} & echo returned\nexit /b\n",
                    index + 1
                )),
                4 => script.push_str(&format!(
                    ":level{index}\necho before && call :level{} & echo returned\nexit /b\n",
                    index + 1
                )),
                5 => script.push_str(&format!(
                    ":level{index}\ncall :noop & call :level{} & echo returned\nexit /b\n",
                    index + 1
                )),
                6 => script.push_str(&format!(
                    ":level{index}\ncall :missing & call :level{} & echo returned\nexit /b\n",
                    index + 1
                )),
                7 => script.push_str(&format!(
                    ":level{index}\ncall :noop || call :noop & call :level{} & echo returned\nexit /b\n",
                    index + 1
                )),
                8 => script.push_str(&format!(
                    ":level{index}\n(call :level{}) & echo returned\nexit /b\n",
                    index + 1
                )),
                9 => script.push_str(&format!(
                    ":level{index}\n((call :level{})) & echo returned\nexit /b\n",
                    index + 1
                )),
                10 => script.push_str(&format!(
                    ":level{index}\n(echo before & call :level{}) & echo returned\nexit /b\n",
                    index + 1
                )),
                11 => script.push_str(&format!(
                    ":level{index}\n(echo before & call :level{} & echo inside) & echo returned\nexit /b\n",
                    index + 1
                )),
                12 => script.push_str(&format!(
                    ":level{index}\n(echo before && call :level{} & echo inside) & echo returned\nexit /b\n",
                    index + 1
                )),
                _ => script.push_str(&format!(
                    ":level{index}\ncall :level{} & echo returned\nexit /b\n",
                    index + 1
                )),
            }
        }
        script.push_str(":level400\necho inner\nexit /b\n");
        if matches!(mode, 5 | 7) {
            script.push_str(":noop\nexit /b\n");
        }
        let mut host = VirtualHost::new(AnalysisLimits {
            max_depth: 500,
            max_trace_events: 0,
            ..AnalysisLimits::default()
        });
        let result = CmdEmulator::new()
            .emulate_batch(&script, &mut host, 0)
            .unwrap();
        assert_eq!(
            result.stdout.len(),
            if matches!(mode, 11 | 12) {
                1201
            } else if matches!(mode, 3 | 4 | 10) {
                801
            } else {
                401
            }
        );
        assert_eq!(
            result.stdout.first().map(String::as_str),
            Some(if matches!(mode, 3 | 4 | 10 | 11 | 12) {
                "before"
            } else {
                "inner"
            })
        );
        assert_eq!(
            result.stdout.iter().filter(|line| *line == "inner").count(),
            1
        );
        assert_eq!(result.stdout.last().map(String::as_str), Some("returned"));
    }
}

#[test]
fn environment_replacement_and_substring_expansion_work() {
    let mut host = host();
    host.set_environment("VALUE", "abcdefabc");
    let mut emulator = CmdEmulator::new();
    let result = emulator
        .emulate(
            "echo %VALUE:abc=XY% & echo %VALUE:~2,4% & echo %VALUE:~-3%",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["XYdefXY", "cdef", "abc"]);
}

#[test]
fn if_forms_and_else_blocks_respect_conditions() {
    let mut host = host();
    host.set_environment("FLAG", "yes");
    host.write_file(
        r"C:\Users\analysis\present.txt",
        b"safe",
        false,
        Engine::Cmd,
        0,
    )
    .unwrap();
    let mut emulator = CmdEmulator::new();
    let result = emulator
        .emulate_batch(
            r#"
type missing.txt
if errorlevel 1 echo error
if exist present.txt echo exists
if defined flag (echo defined) else (echo wrong)
if not defined absent echo absent
if "A"=="A" echo equal
if /i "A"=="a" echo iequal
if 10 GTR 2 echo greater
if beta LSS gamma echo lexical
if 2 GEQ 9 (echo wrong) else (echo else)
"#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        ["error", "exists", "defined", "absent", "equal", "iequal", "greater", "lexical", "else"]
    );
}

#[test]
fn for_simple_linear_recursive_and_text_modes_work() {
    let mut host = host();
    host.write_file(
        r"C:\Users\analysis\data.csv",
        b";ignored\r\none,two\r\nthree,four\r\n",
        false,
        Engine::Cmd,
        0,
    )
    .unwrap();
    host.write_file(r"C:\Users\analysis\tree\a.txt", b"a", false, Engine::Cmd, 0)
        .unwrap();
    host.write_file(r"C:\Users\analysis\tree\b.log", b"b", false, Engine::Cmd, 0)
        .unwrap();
    let mut emulator = CmdEmulator::new();
    let result = emulator
        .emulate_batch(
            r#"
for %%A in (one two) do echo simple-%%A
for /L %%N in (1,2,5) do echo number-%%N
for /F "tokens=1,2 delims=, skip=1 eol=;" %%A in (data.csv) do echo csv-%%A-%%B
for /F "tokens=1,2 delims=," %%A in ("left,right") do echo text-%%A-%%B
for /F "tokens=1" %%A in ('echo command-output') do echo command-%%A
for /R tree %%F in (*.txt) do echo recursive-%%~nxF
"#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        [
            "simple-one",
            "simple-two",
            "number-1",
            "number-3",
            "number-5",
            "csv-one-two",
            "csv-three-four",
            "text-left-right",
            "command-command-output",
            "recursive-a.txt"
        ]
    );
}

#[test]
fn cyclic_goto_stops_at_step_limit_and_cleans_context() {
    let mut limited_host = VirtualHost::new(AnalysisLimits {
        max_steps: 20,
        ..AnalysisLimits::default()
    });
    let mut emulator = CmdEmulator::new();
    let error = emulator
        .emulate_batch(":again\ngoto again", &mut limited_host, 0)
        .unwrap_err();
    assert!(matches!(error, CmdError::Host(HostError::StepLimit)));

    let mut fresh_host = host();
    assert_eq!(
        emulator
            .emulate("echo recovered", &mut fresh_host, 0)
            .unwrap()
            .stdout,
        ["recovered"]
    );
}

#[test]
fn zero_step_for_stops_at_loop_limit() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_loop_iterations: 4,
        ..AnalysisLimits::default()
    });
    let mut emulator = CmdEmulator::new();
    let error = emulator
        .emulate("for /L %A in (1,0,2) do echo %A", &mut host, 0)
        .unwrap_err();
    assert!(matches!(error, CmdError::LoopLimit { limit: 4 }));
}

#[test]
fn linear_for_stops_when_increment_would_overflow() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_loop_iterations: 4,
        ..AnalysisLimits::default()
    });
    let result = CmdEmulator::new()
        .emulate_batch(
            "for /L %%A in (9223372036854775806,2,9223372036854775807) do echo %%A\nfor /L %%A in (-9223372036854775807,-2,-9223372036854775808) do echo %%A\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        ["9223372036854775806", "-9223372036854775807"]
    );
}

#[test]
fn linear_for_does_not_materialize_unused_iterations() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_loop_iterations: usize::MAX,
        ..AnalysisLimits::default()
    });
    let result = CmdEmulator::new()
        .emulate_batch(
            "call :first\necho returned\ngoto :eof\n:first\nfor /L %%A in (1,1,9223372036854775807) do exit /b\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["returned"]);
}

#[test]
fn recursive_batch_calls_stop_at_depth_limit() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_depth: 2,
        ..AnalysisLimits::default()
    });
    let mut emulator = CmdEmulator::new();
    let error = emulator
        .emulate_batch("call :again\ngoto :eof\n:again\ncall :again", &mut host, 0)
        .unwrap_err();
    assert!(matches!(
        error,
        CmdError::Host(HostError::DepthLimit { .. })
    ));
}

#[test]
fn for_batch_call_goto_eof_stops_remaining_loop() {
    let script = r"for %%A in (outer) do for %%A in (inner) do call :body
echo unreachable
goto :eof
:body
    goto :eof
";
    let mut actual_host = host();
    let actual = CmdEmulator::new()
        .emulate_batch(script, &mut actual_host, 0)
        .unwrap();
    assert_eq!(actual.stdout, ["unreachable"]);
    assert_eq!(actual.exit_code, 0);
}

#[test]
fn for_batch_call_chained_body_matches_fallback() {
    let script = r"for %%A in (one two) do call :body %%A & echo chain-%%A-%ERRORLEVEL%
echo done-%ERRORLEVEL%
goto :eof
:body
echo body-%1
exit /b
";
    let fallback = script.replace("call :body %%A", "call :body %%A%UNSET%");
    let mut actual_host = host();
    let actual = CmdEmulator::new()
        .emulate_batch(script, &mut actual_host, 0)
        .unwrap();
    let mut fallback_host = host();
    let expected = CmdEmulator::new()
        .emulate_batch(&fallback, &mut fallback_host, 0)
        .unwrap();
    assert_eq!(actual.stdout, expected.stdout);
    assert_eq!(actual.exit_code, expected.exit_code);
}

#[test]
fn for_batch_call_trace_preserves_nested_and_outer_layers() {
    let script = r"for %%A in (one two) do call :body %%A
echo done
goto :eof
:body
echo body-%1
exit /b
";
    let mut actual_host = host();
    let actual = CmdEmulator::new()
        .emulate_batch(script, &mut actual_host, 0)
        .unwrap();
    assert_eq!(actual.stdout, ["body-one", "body-two", "done"]);
    let actual_trace = actual_host
        .snapshot()
        .trace
        .into_iter()
        .filter(|event| event.kind == emulator_core::EventKind::Output)
        .map(|event| (event.depth, event.message))
        .collect::<Vec<_>>();
    assert_eq!(
        actual_trace,
        [
            (1, "body-one".into()),
            (1, "body-one".into()),
            (1, "body-one".into()),
            (1, "body-one".into()),
            (1, "body-two".into()),
            (1, "body-two".into()),
            (1, "body-two".into()),
            (1, "body-two".into()),
            (0, "body-one".into()),
            (0, "body-two".into()),
            (0, "body-one".into()),
            (0, "body-two".into()),
            (0, "done".into()),
        ]
    );
}

#[test]
fn for_batch_calls_preserve_status_and_expansion() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            r"set SUFFIX=env
for %%A in (one two) do call :body %%A
echo done-%ERRORLEVEL%
goto :eof
:body
echo body-%1-%SUFFIX%
exit /b 7
",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["body-one-env", "body-two-env", "done-7"]);
}

#[test]
fn nested_for_batch_calls_restore_loop_variables_after_return() {
    let mut host = host();
    let result = CmdEmulator::new()
        .emulate_batch(
            r"for %%A in (outer1 outer2) do for %%A in (inner1 inner2) do call :body %%A
echo done
goto :eof
:body
echo body-%1
exit /b 7
",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        [
            "body-inner1",
            "body-inner2",
            "body-inner1",
            "body-inner2",
            "done"
        ]
    );
}

#[test]
fn for_batch_call_loop_limit_remains_a_resource_failure() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_loop_iterations: 2,
        ..AnalysisLimits::default()
    });
    let error = CmdEmulator::new()
        .emulate_batch(
            r"for %%A in (one two three) do call :body
goto :eof
:body
echo %A
exit /b
",
            &mut host,
            0,
        )
        .unwrap_err();
    assert!(matches!(error, CmdError::LoopLimit { limit: 2 }));
}

#[test]
fn failed_for_batch_calls_restore_loop_variables() {
    let scripts = [
        "for %%A in (outer) do call :body\ngoto :eof\n:body\necho work\nexit /b\n",
        "for %%A in (outer) do for %%A in (inner) do call :body\ngoto :eof\n:body\necho work\nexit /b\n",
    ];
    for script in scripts {
        let mut errors = 0;
        for max_steps in 1..30 {
            let mut emulator = CmdEmulator::new();
            let mut limited = VirtualHost::new(AnalysisLimits {
                max_steps,
                ..AnalysisLimits::default()
            });
            if let Err(error) = emulator.emulate_batch(script, &mut limited, 0) {
                assert!(matches!(error, CmdError::Host(HostError::StepLimit)));
                errors += 1;
                let mut after_host = host();
                let actual = emulator.emulate("echo %A", &mut after_host, 0).unwrap();
                let mut fresh_host = host();
                let expected = CmdEmulator::new()
                    .emulate("echo %A", &mut fresh_host, 0)
                    .unwrap();
                assert_eq!(actual.stdout, expected.stdout, "step limit {max_steps}");
            }
        }
        assert!(errors > 0);
    }
}

#[test]
fn linear_for_batch_calls_bound_materialization() {
    for range in ["1,1,9223372036854775807", "1,0,2"] {
        let script = format!("for /L %%A in ({range}) do call :body\ngoto :eof\n:body\nexit /b\n");
        let mut host = VirtualHost::new(AnalysisLimits {
            max_loop_iterations: 2,
            ..AnalysisLimits::default()
        });
        let error = CmdEmulator::new()
            .emulate_batch(&script, &mut host, 0)
            .unwrap_err();
        assert!(matches!(error, CmdError::LoopLimit { limit: 2 }), "{range}");
    }
}

#[test]
fn linear_for_batch_calls_stay_lazy_with_early_exit() {
    for (range, stop, expected) in [
        ("1,1,9223372036854775807", 2, vec!["1", "2"]),
        ("1,0,2", 1, vec!["1"]),
    ] {
        let script = format!(
            "for /L %%A in ({range}) do call :body\necho unreachable\ngoto :eof\n:body\necho %A\nif %A=={stop} exit 9\nexit /b\n"
        );
        let mut host = VirtualHost::new(AnalysisLimits {
            max_loop_iterations: usize::MAX,
            max_cmd_native_call_depth: 0,
            ..AnalysisLimits::default()
        });
        let result = CmdEmulator::new()
            .emulate_batch(&script, &mut host, 0)
            .unwrap();
        assert_eq!(result.stdout, expected, "{range}");
        assert_eq!(result.exit_code, 9);
        assert!(result.exited);
    }
}

#[test]
fn multiline_blocks_keep_statement_boundaries() {
    let mut host = host();
    let mut emulator = CmdEmulator::new();
    let result = emulator
        .emulate_batch(
            "if 1==1 (\r\n  echo one\r\n  :: note\r\n  echo two\r\n) else (\r\n  echo wrong\r\n)\r\nfor %%A in (a b) do (\n  echo loop-%%A\n  echo ^\ncontinued-%%A\n)\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        [
            "one",
            "two",
            "loop-a",
            "continued-a",
            "loop-b",
            "continued-b"
        ]
    );
}

#[test]
fn call_resumes_command_chain_and_loop_after_return() {
    let mut host = host();
    let mut emulator = CmdEmulator::new();
    let result = emulator
        .emulate_batch(
            r"
call :say first & echo after
for %%A in (1 2) do (call :say loop && echo next)
echo done-%ERRORLEVEL%
goto :eof
:say
echo say-%1
exit /b 0
",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        [
            "say-first",
            "after",
            "say-loop",
            "next",
            "say-loop",
            "next",
            "done-0"
        ]
    );
}
