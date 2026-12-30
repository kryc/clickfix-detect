use std::collections::BTreeMap;

use base64::Engine as _;
use emulator_core::{
    AnalysisLimits, BinaryFormat, CausalRelation, Engine, EventKind, Host, HostPlatform,
    NetworkResponse, ProcessIntent, ProcessResult,
};
use flate2::{write::GzEncoder, Compression};
use powershell_emulator::PowerShellEmulator;
use std::io::Write;

use crate::{Runbox, RunboxError, RunboxInput, RunboxProfile};

mod named_streams;
mod posix_dispatch;
mod powershell_values;
mod profiles;
mod windows_dispatch;

fn minimal_elf64() -> Vec<u8> {
    let mut bytes = vec![0_u8; 120];
    bytes[0..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    bytes[16..18].copy_from_slice(&2_u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
    bytes[24..32].copy_from_slice(&0x0040_0078_u64.to_le_bytes());
    bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
    bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&1_u16.to_le_bytes());
    bytes[58..60].copy_from_slice(&64_u16.to_le_bytes());
    bytes[64..68].copy_from_slice(&1_u32.to_le_bytes());
    bytes[68..72].copy_from_slice(&5_u32.to_le_bytes());
    bytes[80..88].copy_from_slice(&0x0040_0000_u64.to_le_bytes());
    bytes[88..96].copy_from_slice(&0x0040_0000_u64.to_le_bytes());
    bytes[96..104].copy_from_slice(&120_u64.to_le_bytes());
    bytes[104..112].copy_from_slice(&120_u64.to_le_bytes());
    bytes[112..120].copy_from_slice(&0x1000_u64.to_le_bytes());
    bytes
}

fn child_result(limits: AnalysisLimits, program: &str, args: &[&str]) -> ProcessResult {
    let mut runbox = Runbox::new(limits);
    let command_line = std::iter::once(program)
        .chain(args.iter().copied())
        .collect::<Vec<_>>()
        .join(" ");
    runbox
        .process_request(ProcessIntent {
            program: program.into(),
            args: args.iter().map(|argument| (*argument).to_owned()).collect(),
            command_line,
            origin: "test".into(),
            depth: 1,
            stdin: Vec::new(),
            current_directory: String::new(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap()
}

#[test]
fn bash_children_start_in_the_callers_directory() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/work/data", b"from work\n")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file("/tmp/work/script.sh", b"cat data\n")
        .unwrap();
    runbox
        .host_mut()
        .set_virtual_file_mode("/tmp/work/script.sh", 0o755)
        .unwrap();
    let request = |program: &str, args: &[&str]| ProcessIntent {
        program: program.into(),
        args: args.iter().map(|arg| (*arg).into()).collect(),
        command_line: format!("{program} {}", args.join(" ")),
        origin: "test".into(),
        depth: 1,
        stdin: Vec::new(),
        current_directory: "/tmp/work".into(),
        causes: Vec::new(),
    };
    for (program, args) in [
        ("bash", &["-c", "cat data"][..]),
        ("bash", &["script.sh"][..]),
        ("script.sh", &[][..]),
    ] {
        let result = runbox
            .process_request(request(program, args))
            .unwrap()
            .unwrap();
        assert_eq!(result.stdout_lines(), ["from work"], "{program} {args:?}");
        assert_eq!(result.exit_code, 0);
    }
}

#[test]
fn cmd_children_start_in_the_callers_directory() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\work\data", b"from work\r\n")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\work\script.cmd", b"@type data\r\n")
        .unwrap();
    for (program, args) in [
        ("cmd.exe", &["/c", "type data"][..]),
        ("script.cmd", &[][..]),
    ] {
        let intent = ProcessIntent {
            program: program.into(),
            args: args.iter().map(|arg| (*arg).into()).collect(),
            command_line: format!("{program} {}", args.join(" ")),
            origin: "test".into(),
            depth: 1,
            stdin: Vec::new(),
            current_directory: r"C:\work".into(),
            causes: Vec::new(),
        };
        let result = runbox.process_request(intent).unwrap().unwrap();
        assert_eq!(result.stdout_lines(), ["from work"], "{program}");
        assert_eq!(result.exit_code, 0);
    }
}

#[test]
fn powershell_children_start_in_the_callers_directory() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\work\data", b"from work\r\n")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\work\script.ps1", b"Get-Content data")
        .unwrap();
    for (program, args) in [
        ("powershell.exe", &["-Command", "Get-Content data"][..]),
        ("powershell.exe", &["-File", "script.ps1"][..]),
        ("script.ps1", &[][..]),
    ] {
        let intent = ProcessIntent {
            program: program.into(),
            args: args.iter().map(|arg| (*arg).into()).collect(),
            command_line: format!("{program} {}", args.join(" ")),
            origin: "test".into(),
            depth: 1,
            stdin: Vec::new(),
            current_directory: r"C:\work".into(),
            causes: Vec::new(),
        };
        let result = runbox.process_request(intent).unwrap().unwrap();
        assert_eq!(result.stdout_lines(), ["from work"], "{program} {args:?}");
        assert_eq!(result.exit_code, 0);
    }
}

#[test]
fn powershell_launched_children_inherit_the_current_directory() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\work\data", b"from work\r\n")
        .unwrap();
    let result = runbox
        .emulate(RunboxInput::PowerShellScript(
            r"Set-Location C:\work; cmd.exe /c 'type data'".into(),
        ))
        .unwrap();
    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| { event.kind == EventKind::Output && event.message == "from work" }));
}

#[test]
fn powershell_launch_errors_fail_without_depending_on_trace() {
    for args in [
        vec!["-File", r"C:\Temp\missing.ps1"],
        vec!["-File"],
        vec!["-EncodedCommand", "not-base64!"],
        vec!["-EncodedCommand"],
        vec!["-Command"],
    ] {
        for (trace_limit, scheduled) in [(0, false), (100, false), (0, true), (100, true)] {
            let mut runbox = Runbox::new(AnalysisLimits {
                max_trace_events: trace_limit,
                ..AnalysisLimits::default()
            });
            let intent = ProcessIntent {
                program: "powershell".into(),
                args: args.iter().map(|arg| (*arg).into()).collect(),
                command_line: "powershell".into(),
                origin: "test".into(),
                depth: 1,
                stdin: Vec::new(),
                current_directory: r"C:\Temp".into(),
                causes: Vec::new(),
            };
            let result = if scheduled {
                runbox.process_intent(intent).unwrap();
                let result = runbox
                    .run_next_process_slice()
                    .unwrap()
                    .unwrap()
                    .result
                    .unwrap();
                assert_eq!(
                    runbox.host().processes()[0].state,
                    emulator_core::ProcessState::Exited(result.exit_code)
                );
                result
            } else {
                runbox.process_request(intent).unwrap().unwrap()
            };
            assert_ne!(
                result.exit_code, 0,
                "{args:?}, trace {trace_limit}, scheduled {scheduled}"
            );
            assert!(
                !result.stderr.is_empty(),
                "{args:?}, trace {trace_limit}, scheduled {scheduled}"
            );
        }
    }
}

#[test]
fn cmd_preserves_child_and_file_stream_bytes() {
    let data = b"a\xff\r\nb\nlast";
    for scheduled in [false, true] {
        for (command, expected) in [
            (
                "powershell -Command Write-Host -NoNewline hello",
                b"hello".as_slice(),
            ),
            (r"type C:\source", data.as_slice()),
            (r"type C:\source | bash -c cat", data.as_slice()),
            (r"type C:\source > C:\destination", b"".as_slice()),
        ] {
            let mut runbox = Runbox::new(AnalysisLimits {
                max_trace_events: 0,
                ..AnalysisLimits::default()
            });
            runbox
                .host_mut()
                .add_virtual_file(r"C:\source", data)
                .unwrap();
            let intent = ProcessIntent {
                program: "cmd.exe".into(),
                args: vec!["/c".into(), command.into()],
                command_line: "cmd stream test".into(),
                origin: "test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: r"C:\".into(),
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
            assert_eq!(result.exit_code, 0, "{command}");
            assert_eq!(result.stdout, expected, "{command}");
            if command.contains("destination") {
                assert_eq!(
                    runbox.host().virtual_file(r"C:\destination"),
                    Some(data.as_slice())
                );
            }
        }
    }
}

#[test]
fn cmd_preserves_binary_stderr_and_batch_pipe_bytes() {
    let data = b"a\xff\r\nb\nlast";
    for trace_limit in [0, 1] {
        for scheduled in [false, true] {
            for (program, args, expected_stdout, expected_stderr) in [
                (
                    "cmd.exe",
                    vec!["/c", r#"type C:\source | bash -c "cat 1>&2""#],
                    b"".as_slice(),
                    data.as_slice(),
                ),
                (
                    "cmd.exe",
                    vec!["/c", r#"type C:\source | bash -c "cat 1>&2" 2>&1"#],
                    data.as_slice(),
                    b"".as_slice(),
                ),
                (
                    "cmd.exe",
                    vec!["/c", r#"type C:\source | bash -c "cat 1>&2" 2>C:\error"#],
                    b"".as_slice(),
                    b"".as_slice(),
                ),
                (r"C:\test.bat", vec![], data.as_slice(), b"".as_slice()),
            ] {
                let mut runbox = Runbox::new(AnalysisLimits {
                    max_trace_events: trace_limit,
                    ..AnalysisLimits::default()
                });
                runbox
                    .host_mut()
                    .add_virtual_file(r"C:\source", data)
                    .unwrap();
                runbox
                    .host_mut()
                    .add_virtual_file(
                        r"C:\test.bat",
                        b"@echo off\r\ncall :sub | bash -c cat\r\ngoto :eof\r\n:sub\r\ntype C:\\source\r\nexit /b\r\n",
                    )
                    .unwrap();
                let redirected = args.last().is_some_and(|arg| arg.contains(r"2>C:\error"));
                let intent = ProcessIntent {
                    program: program.into(),
                    args: args.into_iter().map(str::to_owned).collect(),
                    command_line: "cmd byte stream test".into(),
                    origin: "test".into(),
                    depth: 0,
                    stdin: Vec::new(),
                    current_directory: r"C:\".into(),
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
                    result.stdout, expected_stdout,
                    "{program}, {scheduled}, {trace_limit}"
                );
                assert_eq!(
                    result.stderr, expected_stderr,
                    "{program}, {scheduled}, {trace_limit}"
                );
                assert_eq!(result.exit_code, 0);
                if redirected {
                    assert_eq!(
                        runbox.host().virtual_file(r"C:\error"),
                        Some(data.as_slice())
                    );
                }
            }
        }
    }
}

#[test]
fn cmd_file_read_budget_errors_propagate_through_dispatch() {
    for command in [
        r"type C:\source",
        r"copy C:\source C:\destination",
        r"for /f %i in (C:\source) do echo %i",
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(command.len()),
                max_trace_events: 0,
                ..AnalysisLimits::default()
            });
            runbox
                .host_mut()
                .add_virtual_file(r"C:\source", b"data")
                .unwrap();
            let intent = ProcessIntent {
                program: "cmd.exe".into(),
                args: vec!["/c".into(), command.into()],
                command_line: "cmd file read limit test".into(),
                origin: "test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: r"C:\".into(),
                causes: Vec::new(),
            };
            let limited = if scheduled {
                runbox.process_intent(intent).unwrap();
                matches!(
                    runbox.run_next_process_slice(),
                    Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
                )
            } else {
                matches!(
                    runbox.process_request(intent),
                    Err(emulator_core::HostError::MemoryLimit)
                )
            };
            assert!(limited, "{command}, {scheduled}");
            assert!(runbox.host().virtual_file(r"C:\destination").is_none());
            assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn cmd_if_exist_uses_metadata_through_dispatch() {
    let command = r"if exist C:\source echo found";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(command.len()),
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file(r"C:\source", b"data")
            .unwrap();
        let intent = ProcessIntent {
            program: "cmd.exe".into(),
            args: vec!["/c".into(), command.into()],
            command_line: "cmd metadata test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: r"C:\".into(),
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
        assert_eq!(result.stdout, b"found\r\n");
        assert_eq!(runbox.host().snapshot().limits_reached, 0);
    }
}

#[test]
fn cmd_pipeline_buffers_share_command_memory_budget() {
    let command = "echo abcde | rem";
    for scheduled in [false, true] {
        for extra in [6, 7] {
            let mut runbox = Runbox::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(command.len() + extra),
                max_trace_events: 0,
                ..AnalysisLimits::default()
            });
            let intent = ProcessIntent {
                program: "cmd.exe".into(),
                args: vec!["/c".into(), command.into()],
                command_line: "cmd pipeline limit test".into(),
                origin: "test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: r"C:\".into(),
                causes: Vec::new(),
            };
            let result = if scheduled {
                runbox.process_intent(intent).unwrap();
                runbox
                    .run_next_process_slice()
                    .map(|slice| slice.unwrap().result.unwrap())
                    .map_err(|error| {
                        matches!(
                            error,
                            RunboxError::Host(emulator_core::HostError::MemoryLimit)
                        )
                    })
            } else {
                runbox
                    .process_request(intent)
                    .map(|result| result.unwrap())
                    .map_err(|error| matches!(error, emulator_core::HostError::MemoryLimit))
            };
            if extra == 7 {
                assert_eq!(result.unwrap().exit_code, 0);
            } else {
                assert!(matches!(result, Err(true)));
            }
            assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn host_handle_resize_is_forwarded_through_runbox() {
    let mut runbox = Runbox::new(AnalysisLimits::default());
    runbox.host_mut().add_virtual_file(r"C:\a", b"abc").unwrap();
    let lease = Host::lease_virtual_file_write(
        &mut runbox,
        r"C:\a",
        false,
        false,
        false,
        Engine::Runbox,
        0,
    )
    .unwrap()
    .unwrap();
    assert!(Host::set_virtual_file_write_handle_len(
        &mut runbox,
        lease.handle(),
        5,
        Engine::Runbox,
        0
    )
    .unwrap());
    assert_eq!(
        runbox.host().virtual_file(r"C:\a"),
        Some(b"abc\0\0".as_slice())
    );
    assert!(Host::close_virtual_file_write_handle(
        &mut runbox,
        lease.handle()
    ));
}

#[test]
fn host_read_write_handle_is_forwarded_through_runbox() {
    let mut runbox = Runbox::new(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file(r"C:\a", b"abcd")
        .unwrap();
    let lease =
        Host::lease_virtual_file_read_write(&mut runbox, r"C:\a", false, false, Engine::Runbox, 0)
            .unwrap()
            .unwrap();
    assert_eq!(
        Host::virtual_write_handle_size(&runbox, lease.handle()),
        Some(4)
    );
    assert_eq!(
        Host::read_virtual_file_write_handle(&mut runbox, lease.handle(), 2).unwrap(),
        Some(b"ab".to_vec())
    );
    assert!(
        Host::write_virtual_file_handle(&mut runbox, lease.handle(), b"Z", Engine::Runbox, 0)
            .unwrap()
    );
    assert_eq!(
        runbox.host().virtual_file(r"C:\a"),
        Some(b"abZd".as_slice())
    );
}

#[test]
fn powershell_new_object_stream_preserves_bytes_through_dispatch() {
    let command = "$bytes = [byte[]](1, 2, 3); \
                   $stream = New-Object IO.MemoryStream -ArgumentList $bytes; \
                   $stream.WriteByte(9); [Convert]::ToBase64String($stream.ToArray())";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new(AnalysisLimits {
            max_trace_events: 0,
            ..AnalysisLimits::default()
        });
        let intent = ProcessIntent {
            program: "powershell.exe".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell stream test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: r"C:\".into(),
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
        assert_eq!(result.stdout, b"CQID\n");
        assert_eq!(result.exit_code, 0);
    }
}

#[test]
fn powershell_file_stream_tracks_moved_files_through_dispatch() {
    let command = r"$s = [IO.FileStream]::new('C:\source'); Move-Item 'C:\source' 'C:\destination'; $s.WriteByte(90); $s.Close()";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file(r"C:\source", b"ABC")
            .unwrap();
        let intent = ProcessIntent {
            program: "powershell.exe".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell file stream move test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: r"C:\".into(),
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
        assert_eq!(runbox.host().virtual_file(r"C:\source"), None);
        assert_eq!(
            runbox.host().virtual_file(r"C:\destination"),
            Some(&b"ZBC"[..])
        );
    }
}

#[test]
fn powershell_file_stream_read_limit_propagates_through_dispatch() {
    let command = r"$stream = [IO.FileStream]::new('C:\source')";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(command.len()),
            max_trace_events: 0,
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file(r"C:\source", b"data")
            .unwrap();
        let intent = ProcessIntent {
            program: "powershell.exe".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell file stream limit test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: r"C:\".into(),
            causes: Vec::new(),
        };
        let limited = if scheduled {
            runbox.process_intent(intent).unwrap();
            matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
            )
        } else {
            matches!(
                runbox.process_request(intent),
                Err(emulator_core::HostError::MemoryLimit)
            )
        };
        assert!(limited, "{scheduled}");
        assert_eq!(
            runbox.host().virtual_file(r"C:\source"),
            Some(b"data".as_slice())
        );
        assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn powershell_static_file_read_limit_propagates_through_dispatch() {
    for method in ["ReadAllText", "ReadAllBytes"] {
        let command = format!("[IO.File]::{method}('C:\\source')");
        for scheduled in [false, true] {
            for spare in [3, 4] {
                let mut runbox = Runbox::new(AnalysisLimits {
                    max_accounted_memory_bytes: Some(command.len() + spare),
                    ..AnalysisLimits::default()
                });
                runbox
                    .host_mut()
                    .add_virtual_file(r"C:\source", b"data")
                    .unwrap();
                let intent = ProcessIntent {
                    program: "powershell.exe".into(),
                    args: vec!["-Command".into(), command.clone()],
                    command_line: "powershell static file read test".into(),
                    origin: "test".into(),
                    depth: 0,
                    stdin: Vec::new(),
                    current_directory: r"C:\".into(),
                    causes: Vec::new(),
                };
                let result = if scheduled {
                    runbox.process_intent(intent).unwrap();
                    runbox
                        .run_next_process_slice()
                        .map(|slice| slice.unwrap().result.unwrap())
                        .map_err(|error| {
                            matches!(
                                error,
                                RunboxError::Host(emulator_core::HostError::MemoryLimit)
                            )
                        })
                } else {
                    runbox
                        .process_request(intent)
                        .map(|result| result.unwrap())
                        .map_err(|error| matches!(error, emulator_core::HostError::MemoryLimit))
                };
                if spare == 3 {
                    assert!(result.unwrap_err());
                } else {
                    assert_eq!(result.unwrap().stdout, b"data\n");
                }
                assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
            }
        }
    }
}

#[test]
fn powershell_child_stdout_preserves_no_newline() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_trace_events: 0,
        ..AnalysisLimits::default()
    });
    for (script, expected) in [
        ("Write-Host -NoNewline 'a'", b"a".as_slice()),
        (
            "Write-Host 'a' -NoNewline; Write-Host 'b'; Write-Output 'c'",
            b"ab\nc\n".as_slice(),
        ),
        (
            "Write-Host 'a' -NoNewline:$false; Write-Host 'b' -NoNewline:$true",
            b"a\nb".as_slice(),
        ),
        ("Write-Output 'a'; Write-Host 'b'", b"a\nb\n".as_slice()),
    ] {
        for scheduled in [false, true] {
            let intent = ProcessIntent {
                program: "powershell".into(),
                args: vec!["-Command".into(), script.into()],
                command_line: "powershell".into(),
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
            assert_eq!(result.stdout, expected, "{script}, scheduled {scheduled}");
        }
    }
}

#[test]
fn powershell_pipeline_input_is_distinct_from_inherited_stdin() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let intent = ProcessIntent {
        program: "pwsh".into(),
        args: vec![
            "-Command".into(),
            r#"Write-Output 'pipe' | pwsh -Command "Write-Output ('child:' + [Console]::ReadLine())"; Write-Output ([Console]::ReadLine())"#.into(),
        ],
        command_line: "powershell pipeline stdin test".into(),
        origin: "test".into(),
        depth: 0,
        stdin: b"outside\n".to_vec(),
        current_directory: "/".into(),
        causes: Vec::new(),
    };
    let result = runbox.process_request(intent).unwrap().unwrap();
    assert_eq!(result.stdout, b"child:pipe\noutside\n");
    assert_eq!(result.stdin_consumed, Some(8));
}

#[test]
fn powershell_native_children_share_inherited_stdin_cursor() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let intent = ProcessIntent {
        program: "pwsh".into(),
        args: vec![
            "-Command".into(),
            r#"pwsh -Command "Write-Output ([Console]::ReadLine())"; Write-Output ([Console]::ReadLine())"#.into(),
        ],
        command_line: "nested powershell stdin test".into(),
        origin: "test".into(),
        depth: 0,
        stdin: b"first\nsecond\nremaining".to_vec(),
        current_directory: "/".into(),
        causes: Vec::new(),
    };
    let result = runbox.process_request(intent).unwrap().unwrap();
    assert_eq!(result.stdout, b"first\nsecond\n");
    assert_eq!(result.stdin_consumed, Some(13));
}

#[test]
fn powershell_console_readline_consumes_inherited_stdin() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec![
                "-Command".into(),
                "Write-Output ([Console]::ReadLine()); Write-Output ([Console]::ReadLine())".into(),
            ],
            command_line: "pwsh console stdin test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"first\r\nsecond\nremaining".to_vec(),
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
        assert_eq!(result.stdout, b"first\nsecond\n", "scheduled {scheduled}");
        assert_eq!(result.stdin_consumed, Some(14), "scheduled {scheduled}");
    }

    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/reader.ps1", b"Write-Output ([Console]::ReadLine())")
        .unwrap();
    runbox
        .host_mut()
        .set_virtual_file_mode("/reader.ps1", 0o755)
        .unwrap();
    for (program, args) in [
        ("pwsh", vec!["-File", "/reader.ps1"]),
        ("/reader.ps1", vec![]),
    ] {
        let result = runbox
            .process_request(ProcessIntent {
                program: program.into(),
                args: args.iter().map(|arg| (*arg).into()).collect(),
                command_line: program.into(),
                origin: "test".into(),
                depth: 0,
                stdin: b"first\nremaining\n".to_vec(),
                current_directory: "/".into(),
                causes: Vec::new(),
            })
            .unwrap()
            .unwrap();
        assert_eq!(result.stdout, b"first\n", "{program}");
        assert_eq!(result.stdin_consumed, Some(6), "{program}");
    }

    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec![
                "-c".into(),
                "pwsh -c 'Write-Output ([Console]::ReadLine())'; cat".into(),
            ],
            command_line: "bash console stdin test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"first\nremaining\n".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout, b"first\nremaining\n");
}

#[test]
fn powershell_command_dash_executes_inherited_stdin() {
    for (input, expected, code) in [
        (
            b"Write-Output 'first'\nWrite-Output 'second'\n".as_slice(),
            b"first\nsecond\n".as_slice(),
            0,
        ),
        (b"".as_slice(), b"".as_slice(), 0),
        (b"exit 7\n".as_slice(), b"".as_slice(), 7),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_trace_events: 0,
                ..AnalysisLimits::default()
            });
            let intent = ProcessIntent {
                program: "pwsh".into(),
                args: vec!["-Command".into(), "-".into()],
                command_line: "pwsh -Command -".into(),
                origin: "test".into(),
                depth: 0,
                stdin: input.to_vec(),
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
            assert_eq!(result.stdout, expected, "scheduled {scheduled}");
            assert_eq!(result.exit_code, code, "scheduled {scheduled}");
            assert_eq!(
                result.stdin_consumed,
                Some(input.len()),
                "scheduled {scheduled}"
            );
        }

        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let result = runbox
            .process_request(ProcessIntent {
                program: "bash".into(),
                args: vec!["-c".into(), "pwsh -c -; cat".into()],
                command_line: "bash stdin test".into(),
                origin: "test".into(),
                depth: 0,
                stdin: b"Write-Output 'ok'\n".to_vec(),
                current_directory: "/".into(),
                causes: Vec::new(),
            })
            .unwrap()
            .unwrap();
        assert_eq!(result.stdout, b"ok\n");
        assert_eq!(result.stdin_consumed, Some(b"Write-Output 'ok'\n".len()));
    }
}

#[test]
fn powershell_file_dash_executes_inherited_stdin() {
    for (input, expected, code) in [
        (
            b"Write-Output 'first'\nWrite-Output 'second'\n".as_slice(),
            b"first\nsecond\n".as_slice(),
            0,
        ),
        (b"".as_slice(), b"".as_slice(), 0),
        (b"exit 7\n".as_slice(), b"".as_slice(), 7),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_trace_events: 0,
                ..AnalysisLimits::default()
            });
            let intent = ProcessIntent {
                program: "pwsh".into(),
                args: vec!["-File".into(), "-".into()],
                command_line: "pwsh -File -".into(),
                origin: "test".into(),
                depth: 0,
                stdin: input.to_vec(),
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
            assert_eq!(result.stdout, expected, "scheduled {scheduled}");
            assert_eq!(result.exit_code, code, "scheduled {scheduled}");
            assert_eq!(
                result.stdin_consumed,
                Some(input.len()),
                "scheduled {scheduled}"
            );
        }
    }
}

#[test]
fn powershell_script_from_stdin_respects_memory_budget() {
    let input = b"Write-Output 'ok'\n";
    for option in ["-Command", "-File"] {
        for scheduled in [false, true] {
            for limit in [input.len() - 1, input.len()] {
                let mut runbox = Runbox::new_linux(AnalysisLimits {
                    max_accounted_memory_bytes: Some(limit),
                    ..AnalysisLimits::default()
                });
                let intent = ProcessIntent {
                    program: "pwsh".into(),
                    args: vec![option.into(), "-".into()],
                    command_line: "pwsh stdin memory test".into(),
                    origin: "test".into(),
                    depth: 0,
                    stdin: input.to_vec(),
                    current_directory: "/".into(),
                    causes: Vec::new(),
                };
                let result = if scheduled {
                    runbox.process_intent(intent).unwrap();
                    runbox
                        .run_next_process_slice()
                        .map(|slice| slice.unwrap().result.unwrap())
                        .map_err(|error| {
                            matches!(
                                error,
                                RunboxError::Host(emulator_core::HostError::MemoryLimit)
                            )
                        })
                } else {
                    runbox
                        .process_request(intent)
                        .map(|result| result.unwrap())
                        .map_err(|error| matches!(error, emulator_core::HostError::MemoryLimit))
                };
                if limit < input.len() {
                    assert!(matches!(result, Err(true)));
                } else {
                    let result = result.unwrap();
                    assert_eq!(result.stdout, b"ok\n");
                    assert_eq!(result.stdin_consumed, Some(input.len()));
                }
                assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
            }
        }
        for (limit, succeeds) in [(4, false), (5, true)] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit),
                ..AnalysisLimits::default()
            });
            let intent = ProcessIntent {
                program: "pwsh".into(),
                args: vec!["-Command".into(), "-".into()],
                command_line: "pwsh stdin memory test".into(),
                origin: "test".into(),
                depth: 0,
                stdin: b"#\xff\n".to_vec(),
                current_directory: "/".into(),
                causes: Vec::new(),
            };
            let result = runbox.process_request(intent);
            if succeeds {
                assert_eq!(result.unwrap().unwrap().stdin_consumed, Some(3));
            } else {
                assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
            }
            assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn powershell_encoded_command_respects_shared_memory_budget() {
    let command = "Write-Output ok";
    let utf16 = command
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    let encoded = base64::engine::general_purpose::STANDARD.encode(&utf16);
    let required = base64::decoded_len_estimate(encoded.len()) + command.len();
    for scheduled in [false, true] {
        for enough in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(required - usize::from(!enough)),
                ..AnalysisLimits::default()
            });
            let intent = ProcessIntent {
                program: "pwsh".into(),
                args: vec!["-EncodedCommand".into(), encoded.clone()],
                command_line: "pwsh encoded memory test".into(),
                origin: "test".into(),
                depth: 0,
                stdin: b"input".to_vec(),
                current_directory: "/".into(),
                causes: Vec::new(),
            };
            let result = if scheduled {
                runbox.process_intent(intent).unwrap();
                runbox
                    .run_next_process_slice()
                    .map(|slice| slice.unwrap().result.unwrap())
                    .map_err(|error| {
                        matches!(
                            error,
                            RunboxError::Host(emulator_core::HostError::MemoryLimit)
                        )
                    })
            } else {
                runbox
                    .process_request(intent)
                    .map(|result| result.unwrap())
                    .map_err(|error| matches!(error, emulator_core::HostError::MemoryLimit))
            };
            if enough {
                assert_eq!(result.unwrap().stdout, b"ok\n");
            } else {
                assert!(matches!(result, Err(true)));
            }
            assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn powershell_encoded_command_preserves_lossy_text_decoding() {
    let mut utf16 = "Write-Output '".encode_utf16().collect::<Vec<_>>();
    utf16.push(0xd800);
    utf16.extend("'".encode_utf16());
    let utf16 = utf16
        .into_iter()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    for bytes in [utf16.as_slice(), b"Write-Output '\xff'".as_slice()] {
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let result = runbox
            .process_request(ProcessIntent {
                program: "pwsh".into(),
                args: vec!["-EncodedCommand".into(), encoded],
                command_line: "pwsh encoded text test".into(),
                origin: "test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: "/".into(),
                causes: Vec::new(),
            })
            .unwrap()
            .unwrap();
        assert_eq!(result.stdout, "\u{fffd}\n".as_bytes());
    }
}

mod child_io;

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

mod filesystem;
mod symbolic_links;

#[test]
fn synchronous_child_propagates_host_limits() {
    for max_steps in [0, 1] {
        let limits = AnalysisLimits {
            max_steps,
            ..AnalysisLimits::default()
        };
        let mut runbox = Runbox::new(limits);
        let result = runbox.process_request(ProcessIntent {
            program: "cmd.exe".into(),
            args: vec!["/c".into(), "echo hi".into()],
            command_line: "cmd.exe /c echo hi".into(),
            origin: "test".into(),
            depth: 1,
            stdin: Vec::new(),
            current_directory: String::new(),
            causes: Vec::new(),
        });

        assert!(
            matches!(result, Err(emulator_core::HostError::StepLimit)),
            "{result:?}"
        );
        assert!(runbox.process_frames.is_empty());
    }
}

#[test]
fn synchronous_child_keeps_disk_full_as_a_process_failure() {
    let result = child_result(
        AnalysisLimits {
            max_total_virtual_file_bytes: 1,
            ..AnalysisLimits::default()
        },
        "cmd.exe",
        &["/c", r"echo hello>C:\Temp\out.txt"],
    );
    assert_eq!(result.exit_code, 1);
    assert!(result
        .stderr_lines()
        .iter()
        .any(|line| line.contains("disk full")));
}

#[test]
fn bash_directory_access_checks_are_forwarded_through_runbox() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_directory("/tmp/locked")
        .unwrap();
    runbox
        .host_mut()
        .set_virtual_directory_mode("/tmp/locked", 0o400)
        .unwrap();
    runbox
        .emulate(RunboxInput::LinuxShellScript(
            "cd /tmp/locked || echo denied > /tmp/result".into(),
        ))
        .unwrap();
    assert_eq!(
        runbox.host().virtual_file("/tmp/result"),
        Some(&b"denied\n"[..])
    );
}

mod evidence;

/// Program, arguments, expected stdout, expected stderr, expected exit code.
type ChildCase<'a> = (&'a str, &'a [&'a str], &'a [&'a str], &'a [&'a str], i32);

#[test]
fn child_process_results_do_not_depend_on_tracing() {
    let cases: [ChildCase<'_>; 4] = [
        ("cmd.exe", &["/c", "echo hi| findstr hi"], &["hi"], &[], 0),
        ("cmd.exe", &["/c", "echo hi| findstr nope"], &[], &[], 1),
        (
            "cmd.exe",
            &["/c", "echo one& powershell -c Write-Output two"],
            &["one", "two"],
            &[],
            0,
        ),
        (
            "missing-tool.exe",
            &[],
            &[],
            &["unsupported executable: missing-tool.exe"],
            1,
        ),
    ];
    for max_trace_events in [0, 1, AnalysisLimits::default().max_trace_events] {
        for (program, args, stdout, stderr, exit_code) in cases {
            let limits = AnalysisLimits {
                max_trace_events,
                ..AnalysisLimits::default()
            };
            let result = child_result(limits, program, args);
            let context = format!("{program} {args:?} at trace cap {max_trace_events}");
            assert_eq!(result.stdout_lines(), stdout, "{context}");
            assert_eq!(result.stderr_lines(), stderr, "{context}");
            assert_eq!(result.exit_code, exit_code, "{context}");
        }
    }
}

#[test]
fn long_multilingual_command_previews_end_on_character_boundaries() {
    // "é" is two bytes, so a 2,048-byte preview would split a character.
    let text = format!("a{}語ok", "é".repeat(1_100));
    let command = format!(r"cmd.exe /c echo {text}>C:\Temp\multi.txt");
    let mut runbox = Runbox::default();
    let result = runbox
        .emulate(RunboxInput::RawCommand(command.clone()))
        .unwrap();

    assert!(result.snapshot.virtual_files.iter().any(|file| {
        file.path.ends_with(r"\temp\multi.txt")
            && file
                .text
                .as_deref()
                .is_some_and(|stored| stored.trim_end() == text)
    }));
    let preview = result
        .snapshot
        .trace
        .iter()
        .find(|event| event.kind == EventKind::Input)
        .and_then(|event| event.data.get("command"))
        .unwrap();
    let kept = preview.strip_suffix("...").unwrap();
    assert!(kept.len() <= 2_048);
    assert!(command.starts_with(kept));
}

#[test]
fn copy_utilities_respect_directory_boundaries_and_relative_paths() {
    let mut runbox = Runbox::default();
    for (path, content) in [
        (r"C:\Src\top.txt", "top"),
        (r"C:\Src\a\same.txt", "one"),
        (r"C:\Src\b\same.txt", "two"),
        (r"C:\Src-old\leak.txt", "leak"),
    ] {
        runbox
            .host_mut()
            .write_file(path, content.as_bytes(), false, Engine::Runbox, 0)
            .unwrap();
    }

    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r#"cmd.exe /c "xcopy C:\Src C:\Deep /S /I & robocopy C:\Src C:\Flat""#.into(),
        ))
        .unwrap();

    let files = result
        .snapshot
        .virtual_files
        .iter()
        .filter_map(|file| Some((file.path.as_str(), file.text.as_deref()?)))
        .filter(|(path, _)| path.starts_with(r"c:\deep") || path.starts_with(r"c:\flat"))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(
        files,
        BTreeMap::from([
            (r"c:\deep\a\same.txt", "one"),
            (r"c:\deep\b\same.txt", "two"),
            (r"c:\deep\top.txt", "top"),
            (r"c:\flat\top.txt", "top"),
        ])
    );
}

#[test]
fn relative_script_launches_resolve_from_the_callers_directory() {
    let mut runbox = Runbox::default();
    for (path, content) in [
        (r"C:\Work\stage.cmd", "@echo off\r\necho batch=%~f0\r\n"),
        (r"C:\Work\stage.ps1", "Write-Output 'powershell=ok'"),
        (r"C:\Work\stage.js", "WScript.Echo('jscript=ok');"),
        (r"C:\Work\stage.sh", "echo bash=$0"),
    ] {
        runbox
            .host_mut()
            .write_file(path, content.as_bytes(), false, Engine::Runbox, 0)
            .unwrap();
    }

    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r#"cmd.exe /c "cd C:\Work & stage.cmd & powershell -File stage.ps1 & cscript //nologo stage.js & bash stage.sh""#
                .into(),
        ))
        .unwrap();

    let outputs = result
        .snapshot
        .trace
        .iter()
        .filter(|event| event.kind == EventKind::Output)
        .map(|event| event.message.as_str())
        .collect::<Vec<_>>();
    for expected in [
        r"batch=C:\Work\stage.cmd",
        "powershell=ok",
        "jscript=ok",
        r"bash=C:\Work\stage.sh",
    ] {
        assert!(
            outputs.contains(&expected),
            "missing {expected} in {outputs:?}"
        );
    }
    assert!(!result
        .snapshot
        .trace
        .iter()
        .any(|event| event.message.contains("absent from the virtual filesystem")));
}
mod network;

mod processes;

fn scheduled_bash(script: &str) -> ProcessIntent {
    ProcessIntent {
        program: "bash".into(),
        args: vec!["-c".into(), script.into()],
        command_line: format!("bash -c {script}"),
        origin: "scheduler test".into(),
        depth: 0,
        stdin: Vec::new(),
        current_directory: "/tmp".into(),
        causes: Vec::new(),
    }
}

mod scheduling;

mod batch_calls;
mod posix_io;
mod posix_utilities;

#[test]
fn process_results_expose_primary_byte_streams() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec![
                "-c".into(),
                "printf AP8= | base64 -d; printf xyz 1>&2".into(),
            ],
            command_line: "bash -c binary-streams".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout, b"\0\xff");
    assert_eq!(result.stderr, b"xyz");
    assert_eq!(result.stderr_lines(), ["xyz"]);
}

struct TestCommand;

impl crate::CommandHandler for TestCommand {
    fn execute(
        &self,
        intent: &ProcessIntent,
        host: &mut dyn Host,
    ) -> Result<ProcessResult, emulator_core::HostError> {
        assert_eq!(intent.args, ["argument"]);
        assert_eq!(intent.current_directory, "/tmp");
        host.write_file(
            "/tmp/extension",
            &intent.stdin,
            false,
            Engine::Runbox,
            intent.depth,
        )?;
        Ok(ProcessResult {
            stdout: vec![0, 0xff],
            stderr: b"error".to_vec(),
            exit_code: 17,
            stdin_consumed: Some(1),
            causes: vec![emulator_core::CausalEntity::VirtualFile {
                path: "/tmp/extension".into(),
            }],
        })
    }
}

fn extension_intent() -> ProcessIntent {
    ProcessIntent {
        program: "/usr/bin/CUSTOM".into(),
        args: vec!["argument".into()],
        command_line: "CUSTOM argument".into(),
        origin: "test".into(),
        depth: 0,
        stdin: b"input".to_vec(),
        current_directory: "/tmp".into(),
        causes: vec![emulator_core::CausalEntity::VirtualFile {
            path: "/tmp/source".into(),
        }],
    }
}

#[test]
fn registered_command_preserves_context_bytes_and_causality() {
    for max_trace_events in [0, 100] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_trace_events,
            ..AnalysisLimits::default()
        });
        runbox.register_command("custom", TestCommand);
        let result = runbox.process_request(extension_intent()).unwrap().unwrap();
        assert_eq!(result.stdout, b"\0\xff");
        assert_eq!(result.stderr, b"error");
        assert_eq!(result.exit_code, 17);
        assert_eq!(result.stdin_consumed, Some(1));
        assert_eq!(result.causes.len(), 2);
        assert_eq!(
            runbox
                .host_mut()
                .read_file("/tmp/extension", Engine::Runbox, 0),
            Some(b"input".to_vec())
        );
    }
}

#[test]
fn registered_command_runs_in_scheduled_dispatch_and_can_be_removed() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox.register_command("/somewhere/custom", TestCommand);
    runbox.process_intent(extension_intent()).unwrap();
    let result = runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .unwrap();
    assert_eq!(result.stdout, b"\0\xff");
    assert_eq!(result.exit_code, 17);
    assert_eq!(result.causes.len(), 2);
    assert!(runbox.unregister_command("CUSTOM"));
    assert!(!runbox.unregister_command("custom"));
    assert_eq!(
        runbox
            .process_request(extension_intent())
            .unwrap()
            .unwrap()
            .exit_code,
        1
    );
}

struct TextCommand;

impl crate::CommandHandler for TextCommand {
    fn execute(
        &self,
        _intent: &ProcessIntent,
        _host: &mut dyn Host,
    ) -> Result<ProcessResult, emulator_core::HostError> {
        Ok(ProcessResult {
            stdout: b"custom output\n".to_vec(),
            stderr: b"custom error\n".to_vec(),
            ..ProcessResult::default()
        })
    }
}

#[test]
fn registered_command_overrides_builtin_and_exposes_output_in_snapshot() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox.register_command("whoami", TextCommand);
    let result = runbox
        .emulate(RunboxInput::RawCommand("whoami".into()))
        .unwrap();
    for (stream, message) in [("stdout", "custom output"), ("stderr", "custom error")] {
        assert!(result.snapshot.trace.iter().any(|event| {
            event.kind == EventKind::Output
                && event.message == message
                && event.data.get("stream").map(String::as_str) == Some(stream)
        }));
    }
    assert!(runbox.unregister_command("whoami"));
    let result = runbox
        .emulate(RunboxInput::RawCommand("whoami".into()))
        .unwrap();
    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| event.message == "analysis"));
}

struct LimitedCommand;

impl crate::CommandHandler for LimitedCommand {
    fn execute(
        &self,
        _intent: &ProcessIntent,
        _host: &mut dyn Host,
    ) -> Result<ProcessResult, emulator_core::HostError> {
        Err(emulator_core::HostError::StepLimit)
    }
}

#[test]
fn registered_command_propagates_resource_limits() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox.register_command("custom", LimitedCommand);
    assert!(matches!(
        runbox.process_request(extension_intent()),
        Err(emulator_core::HostError::StepLimit)
    ));
}

#[test]
fn readonly_deletion_force_passes_through_runbox_host() {
    let mut runbox = Runbox::new(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file(r"C:\file", b"data")
        .unwrap();
    runbox
        .host_mut()
        .set_virtual_file_attributes(
            r"C:\file",
            emulator_core::VirtualFileAttributes {
                read_only: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(!runbox.delete_file(r"C:\file", Engine::Runbox, 0));
    assert!(runbox.delete_file_force(r"C:\file", Engine::Runbox, 0));
    assert!(runbox.host().deleted_files()[0].attributes.read_only);
}
#[test]
fn host_file_timestamps_are_forwarded_through_runbox() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/clock", b"clock")
        .unwrap();
    let timestamps = emulator_core::VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    assert!(runbox
        .set_file_timestamps("/tmp/clock", timestamps, Engine::Runbox, 0)
        .unwrap());
    assert_eq!(runbox.file_timestamps("/tmp/clock"), Some(timestamps));
}

#[test]
fn host_directory_timestamps_are_forwarded_through_runbox() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_directory("/tmp/clock-dir")
        .unwrap();
    let timestamps = emulator_core::VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    assert!(runbox
        .set_directory_timestamps("/tmp/clock-dir", timestamps, Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        runbox.directory_timestamps("/tmp/clock-dir"),
        Some(timestamps)
    );
}

mod archives;
