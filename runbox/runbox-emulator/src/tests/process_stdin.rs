use super::*;

#[test]
fn bash_read_preserves_carriage_returns_through_runbox() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let mut intent = scheduled_bash(r#"read -r line; printf '<%s>' "$line""#);
        intent.stdin = b"value\r\n".to_vec();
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
        assert_eq!(result.stdout, b"<value\r>");
        assert_eq!(result.stdin_consumed, Some(7));
    }
}

#[test]
fn bash_read_uses_custom_ifs_through_runbox() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let mut intent =
            scheduled_bash(r#"IFS=,; read -r a b c; printf '<%s>|<%s>|<%s>' "$a" "$b" "$c""#);
        intent.stdin = b",a,,b,\n".to_vec();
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
        assert_eq!(result.stdout, b"<>|<a>|<,b,>");
        assert_eq!(result.stdin_consumed, Some(7));
    }
}

#[test]
fn powershell_can_pipe_to_argumentless_native_utility() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), "Write-Output 'pipe' | more.com".into()],
            command_line: "powershell native utility test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout, b"pipe\n");
    assert_eq!(result.exit_code, 0);
}

#[test]
fn windows_text_utilities_report_access_denied() {
    for (program, args) in [
        ("find.exe", vec!["needle", "data.txt"]),
        ("findstr.exe", vec!["needle", "data.txt"]),
        ("more.com", vec!["data.txt"]),
        ("sort.exe", vec!["data.txt"]),
    ] {
        let intent = ProcessIntent {
            program: program.into(),
            args: args.iter().map(|arg| (*arg).into()).collect(),
            command_line: program.into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"retained\n".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        let mut denied = Runbox::new_linux(AnalysisLimits::default());
        denied
            .host_mut()
            .add_virtual_file("/data.txt", b"needle")
            .unwrap();
        denied
            .host_mut()
            .set_virtual_file_mode("/data.txt", 0o200)
            .unwrap();
        let result = denied.process_request(intent).unwrap().unwrap();
        assert_ne!(result.exit_code, 0, "{program}");
        assert!(!result.stderr.is_empty(), "{program}");
        assert_eq!(result.stdin_consumed, Some(0), "{program}");
    }
}

#[test]
fn windows_text_utilities_accept_absolute_posix_file_operands() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        for (program, args, expected) in [
            (
                "find.exe",
                vec!["/i", "needle", "/data.txt"],
                b"Needle file\n".as_slice(),
            ),
            (
                "findstr.exe",
                vec!["/i", "needle", "/data.txt"],
                b"Needle file\n".as_slice(),
            ),
            ("more.com", vec!["/data.txt"], b"Needle file\n".as_slice()),
            (
                "sort.exe",
                vec!["/r", "/data.txt"],
                b"Needle file\n".as_slice(),
            ),
            ("find.exe", vec!["needle", "/missing.txt"], b"".as_slice()),
        ] {
            for scheduled in [false, true] {
                let mut runbox = match platform {
                    HostPlatform::Linux => Runbox::new_linux(AnalysisLimits::default()),
                    HostPlatform::MacOs => Runbox::new_macos(AnalysisLimits::default()),
                    HostPlatform::Windows => unreachable!(),
                };
                runbox
                    .host_mut()
                    .add_virtual_file("/data.txt", b"Needle file\n")
                    .unwrap();
                let intent = ProcessIntent {
                    program: program.into(),
                    args: args.iter().map(|arg| (*arg).into()).collect(),
                    command_line: program.into(),
                    origin: "test".into(),
                    depth: 0,
                    stdin: b"needle stdin\n".to_vec(),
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
                    result.stdin_consumed,
                    Some(0),
                    "{platform:?}: {program} {args:?}"
                );
                assert_eq!(result.stdout, expected, "{platform:?}: {program} {args:?}");
            }
        }
    }
}

#[test]
fn associated_script_launches_report_unread_stdin() {
    let mut runbox = Runbox::new(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file(r"C:\Temp\script.vbs", b"WScript.Echo \"ok\"")
        .unwrap();
    for path in [
        r"C:\Temp\missing.ps1",
        r"C:\Temp\missing.sh",
        r"C:\Temp\missing.js",
        r"C:\Temp\script.vbs",
    ] {
        let result = runbox
            .process_request(ProcessIntent {
                program: path.into(),
                args: Vec::new(),
                command_line: path.into(),
                origin: "test".into(),
                depth: 0,
                stdin: b"retained".to_vec(),
                current_directory: r"C:\Temp".into(),
                causes: Vec::new(),
            })
            .unwrap()
            .unwrap();
        assert_eq!(result.stdin_consumed, Some(0), "{path}");
    }

    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), "./missing.sh; cat".into()],
            command_line: "bash -c missing-script-test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"retained\n".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout, b"retained\n");
}

#[test]
fn windows_script_hosts_report_unread_stdin() {
    let mut runbox = Runbox::new(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file(r"C:\Temp\script.vbs", b"WScript.Echo \"ok\"")
        .unwrap();
    for (program, args) in [
        ("cscript.exe", vec!["script.vbs"]),
        ("wscript.exe", vec!["missing.vbs"]),
        ("cscript.exe", vec![]),
        ("mshta.exe", vec!["javascript:1"]),
        ("mshta.exe", vec!["missing.hta"]),
    ] {
        let result = runbox
            .process_request(ProcessIntent {
                program: program.into(),
                args: args.iter().map(|arg| (*arg).into()).collect(),
                command_line: program.into(),
                origin: "test".into(),
                depth: 0,
                stdin: b"retained".to_vec(),
                current_directory: r"C:\Temp".into(),
                causes: Vec::new(),
            })
            .unwrap()
            .unwrap();
        assert_eq!(result.stdin_consumed, Some(0), "{program}: {args:?}");
    }

    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), "cscript.exe missing.vbs; cat".into()],
            command_line: "bash -c wscript-stdin-test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"retained\n".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout, b"retained\n");
}

struct ReadOne;
impl crate::CommandHandler for ReadOne {
    fn execute(
        &self,
        intent: &ProcessIntent,
        host: &mut dyn Host,
    ) -> Result<ProcessResult, emulator_core::HostError> {
        host.write_file("/seen", &intent.stdin, true, Engine::Runbox, intent.depth)?;
        host.write_file("/seen", b"|", true, Engine::Runbox, intent.depth)?;
        Ok(ProcessResult {
            stdin_consumed: Some(intent.stdin.len().min(1)),
            ..ProcessResult::default()
        })
    }
}

#[test]
fn cmd_inherits_stdin_for_external_children() {
    for (script, expected_seen, expected_consumed) in [
        ("readone & readone", b"a\xffz|\xffz|".as_slice(), 2),
        (
            "echo piped | readone & readone",
            b"piped\r\n|a\xffz|".as_slice(),
            1,
        ),
        (
            "echo abc | (readone & readone)",
            b"abc\r\n|bc\r\n|".as_slice(),
            0,
        ),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
            runbox.register_command("readone", ReadOne);
            let intent = ProcessIntent {
                program: "cmd.exe".into(),
                args: vec!["/c".into(), script.into()],
                command_line: "cmd stdin test".into(),
                origin: "test".into(),
                depth: 0,
                stdin: b"a\xffz".to_vec(),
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
            assert_eq!(result.stdin_consumed, Some(expected_consumed), "{script}");
            assert_eq!(runbox.host().virtual_file("/seen"), Some(expected_seen));
        }
    }

    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox.register_command("readone", ReadOne);
    let mut cmd = cmd_emulator::CmdEmulator::new();
    cmd.set_stdin(b"input".to_vec());
    cmd.emulate_batch(
        "@echo abc | call :work\n@goto :eof\n:work\n@readone & readone\n@exit /b",
        &mut runbox,
        0,
    )
    .unwrap();
    assert_eq!(
        runbox.host().virtual_file("/seen"),
        Some(b"abc\r\n|bc\r\n|".as_slice())
    );
    assert_eq!(cmd.stdin_consumed(), Some(0));

    let mut runbox = Runbox::new(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file(r"C:\Temp\script.bat", b"findstr needle")
        .unwrap();
    let result = runbox
        .process_request(ProcessIntent {
            program: r"C:\Temp\script.bat".into(),
            args: Vec::new(),
            command_line: "script.bat".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"needle\n".to_vec(),
            current_directory: r"C:\Temp".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout, b"needle\n");
    assert_eq!(result.stdin_consumed, Some(7));

    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox.register_command("readone", ReadOne);
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), "cmd.exe /c readone; cat".into()],
            command_line: "bash cmd-stdin test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"abc".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout, b"bc");
    assert_eq!(
        runbox.host().virtual_file("/seen"),
        Some(b"abc|".as_slice())
    );
}

#[test]
fn cmd_input_redirection_uses_virtual_file_and_restores_stdin() {
    for (script, expected_seen, expected_consumed) in [
        (
            "readone < data.txt & readone",
            b"file|inherited|".as_slice(),
            1,
        ),
        (
            "echo ignored | (readone & readone) < data.txt",
            b"file|ile|".as_slice(),
            0,
        ),
        (
            "set INPUT=data.txt & readone < %INPUT%",
            b"file|".as_slice(),
            0,
        ),
    ] {
        let mut runbox = Runbox::new(AnalysisLimits::default());
        runbox.register_command("readone", ReadOne);
        runbox
            .host_mut()
            .add_virtual_file(r"C:\Temp\data.txt", b"file")
            .unwrap();
        let result = runbox
            .process_request(ProcessIntent {
                program: "cmd.exe".into(),
                args: vec!["/c".into(), script.into()],
                command_line: script.into(),
                origin: "test".into(),
                depth: 0,
                stdin: b"inherited".to_vec(),
                current_directory: r"C:\Temp".into(),
                causes: Vec::new(),
            })
            .unwrap()
            .unwrap();
        assert_eq!(result.exit_code, 0, "{script}");
        assert_eq!(result.stdin_consumed, Some(expected_consumed), "{script}");
        assert_eq!(runbox.host().virtual_file("/seen"), Some(expected_seen));
    }

    let mut runbox = Runbox::new(AnalysisLimits::default());
    runbox.register_command("readone", ReadOne);
    let result = runbox
        .process_request(ProcessIntent {
            program: "cmd.exe".into(),
            args: vec!["/c".into(), "readone < missing.txt".into()],
            command_line: "readone < missing.txt".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"inherited".to_vec(),
            current_directory: r"C:\Temp".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(!result.stderr.is_empty());
    assert_eq!(result.stdin_consumed, Some(0));
    assert!(runbox.host().virtual_file("/seen").is_none());
    let result = runbox
        .process_request(ProcessIntent {
            program: "cmd.exe".into(),
            args: vec!["/c".into(), "readone < missing.txt 2> error.txt".into()],
            command_line: "readone < missing.txt 2> error.txt".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"inherited".to_vec(),
            current_directory: r"C:\Temp".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(result.stderr.is_empty());
    assert!(!runbox
        .host()
        .virtual_file(r"C:\Temp\error.txt")
        .unwrap()
        .is_empty());
}

#[test]
fn cmd_restores_stdin_after_redirected_child_error() {
    let mut runbox = Runbox::new(AnalysisLimits::default());
    runbox.register_command("limited", LimitedCommand);
    runbox.register_command("readone", ReadOne);
    runbox
        .host_mut()
        .add_virtual_file(r"C:\Temp\data.txt", b"file")
        .unwrap();
    let mut cmd = cmd_emulator::CmdEmulator::new();
    cmd.set_current_directory(r"C:\Temp");
    cmd.set_stdin(b"inherited".to_vec());
    assert!(cmd.emulate("limited < data.txt", &mut runbox, 0).is_err());
    cmd.emulate("readone", &mut runbox, 0).unwrap();
    assert_eq!(
        runbox.host().virtual_file("/seen"),
        Some(b"inherited|".as_slice())
    );
    assert_eq!(cmd.stdin_consumed(), Some(1));
}

#[test]
fn cmd_batch_call_inherits_redirected_input() {
    let mut runbox = Runbox::new(AnalysisLimits::default());
    runbox.register_command("readone", ReadOne);
    runbox
        .host_mut()
        .add_virtual_file(r"C:\Temp\data.txt", b"file")
        .unwrap();
    let mut cmd = cmd_emulator::CmdEmulator::new();
    cmd.set_current_directory(r"C:\Temp");
    cmd.set_stdin(b"inherited".to_vec());
    cmd.emulate_batch(
        "@call :sub < data.txt\n@readone\n@goto :eof\n:sub\n@readone & readone\n@exit /b",
        &mut runbox,
        0,
    )
    .unwrap();
    assert_eq!(
        runbox.host().virtual_file("/seen"),
        Some(b"file|ile|inherited|".as_slice())
    );
    assert_eq!(cmd.stdin_consumed(), Some(1));
}

#[test]
fn cmd_reports_unknown_external_stdin_consumption() {
    struct Unknown;
    impl crate::CommandHandler for Unknown {
        fn execute(
            &self,
            _intent: &ProcessIntent,
            _host: &mut dyn Host,
        ) -> Result<ProcessResult, emulator_core::HostError> {
            Ok(ProcessResult::default())
        }
    }

    for (script, stdin, expected) in [
        ("unknown", b"abc".as_slice(), None),
        ("unknown", b"".as_slice(), Some(0)),
        ("echo hi | unknown", b"abc".as_slice(), Some(0)),
    ] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox.register_command("unknown", Unknown);
        let result = runbox
            .process_request(ProcessIntent {
                program: "cmd.exe".into(),
                args: vec!["/c".into(), script.into()],
                command_line: script.into(),
                origin: "test".into(),
                depth: 0,
                stdin: stdin.to_vec(),
                current_directory: "/".into(),
                causes: Vec::new(),
            })
            .unwrap()
            .unwrap();
        assert_eq!(result.stdin_consumed, expected, "{script}");
    }
}

#[test]
fn powershell_child_exit_status_is_preserved_without_tracing() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_trace_events: 0,
        ..AnalysisLimits::default()
    });
    for (script, expected) in [
        ("exit 7", 7),
        ("exit -4", -4),
        ("exit 0", 0),
        ("exit", 0),
        ("Write-Output ok", 0),
    ] {
        for scheduled in [false, true] {
            let intent = ProcessIntent {
                program: "powershell".into(),
                args: vec!["-Command".into(), script.into()],
                command_line: format!("powershell -Command {script}"),
                origin: "test".into(),
                depth: 1,
                stdin: Vec::new(),
                current_directory: r"C:\Temp".into(),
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
                result.exit_code, expected,
                "{script}, scheduled {scheduled}"
            );
            assert_eq!(
                result.stdout_lines(),
                if script == "Write-Output ok" {
                    vec!["ok"]
                } else {
                    vec![]
                },
                "{script}, scheduled {scheduled}"
            );
        }
    }
}
