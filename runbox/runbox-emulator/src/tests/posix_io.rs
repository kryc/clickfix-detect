use super::*;

#[test]
fn chmod_conditional_execute_obeys_platform_through_dispatch() {
    for (macos, scheduled) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut runbox = if macos {
            Runbox::new_macos(AnalysisLimits::default())
        } else {
            Runbox::new_linux(AnalysisLimits::default())
        };
        runbox
            .host_mut()
            .add_virtual_file("/tmp/file", b"data")
            .unwrap();
        runbox
            .host_mut()
            .set_virtual_file_mode("/tmp/file", 0o644)
            .unwrap();
        let intent = ProcessIntent {
            program: "/usr/bin/chmod".into(),
            args: vec!["u+x,g+X".into(), "/tmp/file".into()],
            command_line: "chmod u+x,g+X /tmp/file".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            runbox
                .run_next_process_slice()
                .unwrap()
                .unwrap()
                .result
                .unwrap()
        } else {
            runbox.process_request(intent).unwrap().unwrap()
        };
        assert_eq!(result.exit_code, 0);
        assert_eq!(
            runbox.host().virtual_file_mode("/tmp/file"),
            Some(if macos { 0o744 } else { 0o754 })
        );
    }
}

#[test]
fn chmod_preserves_linux_directory_setid_bits_through_dispatch() {
    for (macos, scheduled) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut runbox = if macos {
            Runbox::new_macos(AnalysisLimits::default())
        } else {
            Runbox::new_linux(AnalysisLimits::default())
        };
        runbox.host_mut().add_virtual_directory("/tmp/dir").unwrap();
        runbox
            .host_mut()
            .set_virtual_directory_mode("/tmp/dir", 0o4755)
            .unwrap();
        let intent = ProcessIntent {
            program: "/usr/bin/chmod".into(),
            args: vec!["u=rw".into(), "/tmp/dir".into()],
            command_line: "chmod u=rw /tmp/dir".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            runbox
                .run_next_process_slice()
                .unwrap()
                .unwrap()
                .result
                .unwrap()
        } else {
            runbox.process_request(intent).unwrap().unwrap()
        };
        assert_eq!(result.exit_code, 0);
        assert_eq!(
            runbox.host().virtual_directory_mode("/tmp/dir"),
            Some(if macos { 0o655 } else { 0o4655 })
        );
    }
}

#[test]
fn chmod_omitted_classes_obey_default_umask_through_dispatch() {
    for (macos, scheduled) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut runbox = if macos {
            Runbox::new_macos(AnalysisLimits::default())
        } else {
            Runbox::new_linux(AnalysisLimits::default())
        };
        runbox
            .host_mut()
            .add_virtual_file("/tmp/file", b"data")
            .unwrap();
        for (initial, specification, expected) in [(0, "+w", 0o200), (0o777, "=rw", 0o644)] {
            runbox
                .host_mut()
                .set_virtual_file_mode("/tmp/file", initial)
                .unwrap();
            let intent = ProcessIntent {
                program: "/usr/bin/chmod".into(),
                args: vec![specification.into(), "/tmp/file".into()],
                command_line: format!("chmod {specification} /tmp/file"),
                origin: "test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: "/".into(),
                causes: Vec::new(),
            };
            let result = if scheduled {
                runbox.process_intent(intent).unwrap();
                runbox
                    .run_next_process_slice()
                    .unwrap()
                    .unwrap()
                    .result
                    .unwrap()
            } else {
                runbox.process_request(intent).unwrap().unwrap()
            };
            assert_eq!(result.exit_code, 0);
            assert_eq!(runbox.host().virtual_file_mode("/tmp/file"), Some(expected));
        }
    }
}

#[test]
fn bash_child_inherits_stdin_bytes_and_newline_fidelity() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    for command in ["command /usr/bin/base64", "command builtin /usr/bin/base64"] {
        for input in [&b"abc"[..], &b"abc\n"[..], &b"\0\xff\n"[..], &b""[..]] {
            let result = runbox
                .process_request(ProcessIntent {
                    program: "bash".into(),
                    args: vec!["-c".into(), command.into()],
                    command_line: format!("bash -c '{command}'"),
                    origin: "test".into(),
                    depth: 0,
                    stdin: input.to_vec(),
                    current_directory: "/".into(),
                    causes: Vec::new(),
                })
                .unwrap()
                .unwrap();
            if input.is_empty() {
                assert!(result.stdout.is_empty());
            } else {
                assert_eq!(
                    result.stdout_lines(),
                    [base64::engine::general_purpose::STANDARD.encode(input)]
                );
            }
        }
    }
}

#[test]
fn bash_external_pipeline_and_command_consume_stdin() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec![
                "-c".into(),
                "printf 'hi\\n' | /usr/bin/base64; command /usr/bin/base64; /usr/bin/base64".into(),
            ],
            command_line: "bash -c pipeline".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"xyz".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout_lines(), ["aGkK", "eHl6"]);
}

#[test]
fn bash_external_pipeline_preserves_binary_stdout() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), "/usr/bin/base64 -d | /usr/bin/base64".into()],
            command_line: "bash -c binary-pipeline".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"AP8KeA==".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout_lines(), ["AP8KeA=="]);
}

#[test]
fn nested_bash_preserves_stdout_bytes_and_binary_redirection() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), "bash -c 'printf hi' | /usr/bin/base64".into()],
            command_line: "bash -c binary-redirection".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"AP8KeA==".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout_lines(), ["aGk="]);
    runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), "/usr/bin/base64 -d > /tmp/output.bin".into()],
            command_line: "bash -c binary-redirection".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"AP8KeA==".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(
        runbox
            .host_mut()
            .read_file("/tmp/output.bin", Engine::Bash, 0),
        Some(vec![0, 0xff, b'\n', b'x'])
    );
}

#[test]
fn associated_shell_script_inherits_binary_stdin() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .write_file("/tmp/read.sh", b"/usr/bin/base64", false, Engine::Bash, 0)
        .unwrap();
    runbox
        .host_mut()
        .set_virtual_file_mode("/tmp/read.sh", 0o755)
        .unwrap();
    let result = runbox
        .process_request(ProcessIntent {
            program: "/tmp/read.sh".into(),
            args: Vec::new(),
            command_line: "/tmp/read.sh".into(),
            origin: "test".into(),
            depth: 0,
            stdin: vec![0, 0xff, b'\n', b'x'],
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout_lines(), ["AP8KeA=="]);
}

#[test]
fn nested_bash_consumes_only_stdin_it_actually_reads() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec![
                "-c".into(),
                "bash -c 'printf first'; bash -c 'read x; echo \"$x\"'; /usr/bin/base64".into(),
            ],
            command_line: "bash -c inherited-input".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"foo\nxyz".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout_lines(), ["firstfoo", "eHl6"]);
}

#[test]
fn bash_script_read_from_stdin_reports_consumption() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let input = b"printf hi";
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: Vec::new(),
            command_line: "bash".into(),
            origin: "test".into(),
            depth: 0,
            stdin: input.to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdin_consumed, Some(input.len()));
}

#[test]
fn posix_wrapper_propagates_child_stdin_consumption() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec![
                "-c".into(),
                "/usr/bin/nohup bash -c 'read x; echo \"$x\"'; /usr/bin/base64".into(),
            ],
            command_line: "bash -c wrapper-input".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"foo\nxyz".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout_lines(), ["foo", "eHl6"]);
}

#[test]
fn linux_identity_commands_do_not_consume_stdin() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), "/usr/bin/whoami; /usr/bin/base64".into()],
            command_line: "bash -c identity-input".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"xyz".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout_lines(), ["analysis", "eHl6"]);
}

#[test]
fn base64_file_operand_does_not_consume_stdin() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .write_file("/tmp/input", b"hello", false, Engine::Bash, 0)
        .unwrap();
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec![
                "-c".into(),
                "/usr/bin/base64 /tmp/input; /usr/bin/base64".into(),
            ],
            command_line: "bash -c base64-file".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"xyz".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout_lines(), ["aGVsbG8=", "eHl6"]);
}

#[test]
fn posix_base64_empty_input_produces_no_stdout_bytes() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "/usr/bin/base64".into(),
            args: Vec::new(),
            command_line: "/usr/bin/base64".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert!(result.stdout.is_empty());
    assert_eq!(result.stdout, b"");
}

#[test]
fn nested_bash_preserves_binary_stderr() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec![
                "-c".into(),
                "bash -c 'printf AP8= | base64 -d 1>&2' 2>/tmp/err".into(),
            ],
            command_line: "bash -c nested-binary-stderr".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(
        runbox.host_mut().read_file("/tmp/err", Engine::Bash, 0),
        Some(vec![0, 0xff])
    );
}

#[test]
fn process_result_exposes_exact_bash_stderr_bytes() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec![
                "-c".into(),
                "printf AP8= | base64 -d 1>&2; printf xyz 1>&2".into(),
            ],
            command_line: "bash -c binary-stderr".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stderr, b"\0\xffxyz");
}

#[test]
fn powershell_child_preserves_nested_process_stderr_bytes() {
    for (trace_limit, scheduled) in [(0, false), (100, false), (0, true), (100, true)] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_trace_events: trace_limit,
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file("/tmp/nested.sh", b"printf AP8KQQ0KQg== | base64 -d 1>&2")
            .unwrap();
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec![
                "-command".into(),
                "Write-Error before; & 'bash' '/tmp/nested.sh'; Write-Error after".into(),
            ],
            command_line: "pwsh -command nested-binary-stderr".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            runbox
                .run_next_process_slice()
                .unwrap()
                .unwrap()
                .result
                .unwrap()
        } else {
            runbox.process_request(intent).unwrap().unwrap()
        };
        assert_eq!(
            result.stderr, b"before\n\0\xff\nA\r\nBafter\n",
            "trace {trace_limit}, scheduled {scheduled}"
        );
    }
}

#[test]
fn powershell_stderr_byte_access_preserves_line_drain_and_redirection() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/nested.sh", b"printf AP8KQQ0KQg== | base64 -d 1>&2")
        .unwrap();
    let mut emulator = PowerShellEmulator::new();
    emulator
        .emulate(
            "Write-Error before; & 'bash' '/tmp/nested.sh'; Write-Error after",
            &mut runbox,
            0,
        )
        .unwrap();
    assert_eq!(emulator.stderr_bytes(), b"before\n\0\xff\nA\r\nBafter\n");
    assert_eq!(
        emulator.drain_stderr(),
        ["before", "\0\u{fffd}", "A", "B", "after"]
    );
    assert!(emulator.stderr_bytes().is_empty());

    emulator
        .emulate("& 'bash' '/tmp/nested.sh' 2>/tmp/errors", &mut runbox, 0)
        .unwrap();
    assert!(emulator.stderr_bytes().is_empty());
}
