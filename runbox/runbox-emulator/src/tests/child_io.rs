use super::*;
use emulator_core::CausalEntity;

#[test]
fn bash_output_preserves_split_utf8_and_binary_across_execution_modes() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/first", b"first \xf0\x9f")
            .unwrap();
        runbox
            .host_mut()
            .add_virtual_file("/tmp/second", b"\x98\x80\r\n\xff")
            .unwrap();
        let intent = scheduled_bash("cat /tmp/first; cat /tmp/second; printf 'tail\\n'");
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
        assert_eq!(result.stdout, b"first \xf0\x9f\x98\x80\r\n\xfftail\n");
        assert_eq!(result.stdout_lines(), ["first \u{1f600}", "\u{fffd}tail"]);
        assert!(result.stderr.is_empty());
    }
}

#[test]
fn powershell_create_new_existing_file_avoids_file_read_limits() {
    let script = r"try { [IO.FileStream]::new('C:\Temp\existing', 1); 'unexpected' } catch { 'already exists' }";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(1024),
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file(r"C:\Temp\existing", &[b'x'; 4096])
            .unwrap();
        let intent = ProcessIntent {
            program: "powershell".into(),
            args: vec!["-Command".into(), script.into()],
            command_line: format!("powershell -Command {script}"),
            origin: "test".into(),
            depth: 1,
            stdin: Vec::new(),
            current_directory: String::new(),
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
        assert_eq!(result.stdout_lines(), ["already exists"]);
        assert_eq!(runbox.host().snapshot().limits_reached, 0);
        assert_eq!(
            runbox.host().virtual_file_size(r"C:\Temp\existing"),
            Some(4096)
        );
    }
}

#[test]
fn powershell_string_edits_handle_unicode_in_both_execution_modes() {
    let script = "Write-Output ('a🦀b'.Remove(1, 2)); Write-Output ('a🦀b'.Substring(1, 2)); Write-Output ('a🦀b'.Length); Write-Output ('Alpha'.Contains('alpha'))";
    for scheduled in [false, true] {
        let mut runbox = Runbox::default();
        let intent = ProcessIntent {
            program: "powershell.exe".into(),
            args: vec!["-Command".into(), script.into()],
            command_line: "powershell unicode string test".into(),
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
        assert_eq!(result.stdout, "ab\n🦀\n4\nFalse\n".as_bytes());
    }
}

#[test]
fn bash_hard_links_share_content_through_direct_and_scheduled_dispatch() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/source", b"before")
            .unwrap();
        let intent =
            scheduled_bash("ln /tmp/source /tmp/alias; printf after > /tmp/alias; cat /tmp/source");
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
        assert_eq!(result.stdout, b"after");
        assert_eq!(
            runbox.host().virtual_file_id("/tmp/source"),
            runbox.host().virtual_file_id("/tmp/alias")
        );
    }
}

#[test]
fn cmd_hard_links_share_content_through_direct_and_scheduled_dispatch() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::default();
        runbox
            .host_mut()
            .add_virtual_file(r"C:\Temp\source", b"before")
            .unwrap();
        let script = r"mklink /H C:\Temp\alias C:\Temp\source & echo after>C:\Temp\alias";
        let intent = ProcessIntent {
            program: "cmd.exe".into(),
            args: vec!["/c".into(), script.into()],
            command_line: format!("cmd.exe /c {script}"),
            origin: "test".into(),
            depth: 0,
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
        assert_eq!(result.exit_code, 0);
        assert_eq!(
            runbox.host().virtual_file_id(r"C:\Temp\source"),
            runbox.host().virtual_file_id(r"C:\Temp\alias")
        );
        assert_eq!(
            runbox.host().virtual_file(r"C:\Temp\source"),
            Some(&b"after\r\n"[..])
        );
    }
}

#[test]
fn cmd_junctions_work_through_direct_and_scheduled_dispatch() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::default();
        runbox
            .host_mut()
            .add_virtual_directory(r"C:\Temp\real")
            .unwrap();
        runbox
            .host_mut()
            .add_virtual_file(r"C:\Temp\real\item", b"value")
            .unwrap();
        let script = r"mklink /J C:\Temp\alias C:\Temp\real & type C:\Temp\alias\item";
        let intent = ProcessIntent {
            program: "cmd.exe".into(),
            args: vec!["/c".into(), script.into()],
            command_line: format!("cmd.exe /c {script}"),
            origin: "test".into(),
            depth: 0,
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
        assert_eq!(result.exit_code, 0);
        assert!(result.stdout.ends_with(b"value"));
        assert!(Host::is_junction(&runbox, r"C:\Temp\alias"));
    }
}

#[test]
fn cmd_directory_symbolic_links_work_through_direct_and_scheduled_dispatch() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::default();
        runbox
            .host_mut()
            .add_virtual_directory(r"C:\Temp\real")
            .unwrap();
        runbox
            .host_mut()
            .add_virtual_file(r"C:\Temp\real\item", b"value")
            .unwrap();
        let script = r"mklink /D C:\Temp\alias real & type C:\Temp\alias\item";
        let intent = ProcessIntent {
            program: "cmd.exe".into(),
            args: vec!["/c".into(), script.into()],
            command_line: format!("cmd.exe /c {script}"),
            origin: "test".into(),
            depth: 0,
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
        assert_eq!(result.exit_code, 0);
        assert!(result.stdout.ends_with(b"value"));
        assert!(Host::is_directory_symbolic_link(&runbox, r"C:\Temp\alias"));
    }
}

#[test]
fn cmd_file_symbolic_links_work_through_direct_and_scheduled_dispatch() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::default();
        runbox
            .host_mut()
            .add_virtual_file(r"C:\Temp\real", b"value")
            .unwrap();
        let script = r"mklink C:\Temp\alias real & type C:\Temp\alias";
        let intent = ProcessIntent {
            program: "cmd.exe".into(),
            args: vec!["/c".into(), script.into()],
            command_line: format!("cmd.exe /c {script}"),
            origin: "test".into(),
            depth: 0,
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
        assert_eq!(result.exit_code, 0);
        assert!(result.stdout.ends_with(b"value"));
        assert!(Host::is_symbolic_link(&runbox, r"C:\Temp\alias"));
        assert!(!Host::is_directory_symbolic_link(&runbox, r"C:\Temp\alias"));
    }
}

#[test]
fn cmd_copy_and_move_use_host_directories_in_both_execution_modes() {
    for scheduled in [false, true] {
        for command in ["copy", "move"] {
            let mut runbox = Runbox::default();
            runbox
                .host_mut()
                .create_directory(r"C:\destination", Engine::Cmd, 0)
                .unwrap();
            runbox
                .host_mut()
                .add_virtual_file(r"C:\source.txt", b"data")
                .unwrap();
            let script = format!(r"{command} C:\source.txt C:\destination");
            let intent = ProcessIntent {
                program: "cmd.exe".into(),
                args: vec!["/c".into(), script],
                command_line: "cmd directory target test".into(),
                origin: "test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: r"C:\".into(),
                causes: Vec::new(),
            };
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
            assert_eq!(result.exit_code, 0, "{command}, scheduled={scheduled}");
            assert_eq!(
                runbox.host().virtual_file(r"C:\destination\source.txt"),
                Some(&b"data"[..])
            );
        }
    }
}

#[test]
fn windows_script_host_file_memory_errors_propagate() {
    for (program, path) in [
        ("wscript.exe", r"C:\test.js"),
        ("mshta.exe", r"C:\test.hta"),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(
                    3 + if program == "mshta.exe" {
                        path.len()
                    } else {
                        0
                    },
                ),
                ..AnalysisLimits::default()
            });
            runbox
                .host_mut()
                .add_virtual_file(path, b"WScript.Echo('ok');")
                .unwrap();
            let intent = ProcessIntent {
                program: program.into(),
                args: vec![path.into()],
                command_line: "script host memory test".into(),
                origin: "test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: r"C:\".into(),
                causes: Vec::new(),
            };
            if scheduled {
                runbox.process_intent(intent).unwrap();
                assert!(
                    matches!(
                        runbox.run_next_process_slice(),
                        Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
                    ),
                    "{program}"
                );
            } else {
                assert!(
                    matches!(
                        runbox.process_request(intent),
                        Err(emulator_core::HostError::MemoryLimit)
                    ),
                    "{program}"
                );
            }
        }
    }
}

#[test]
fn windows_script_host_text_shares_child_memory_budget() {
    let script = br#"var shell = new ActiveXObject("WScript.Shell"); shell.Run("cmd.exe /c echo ok", 0, true);"#;
    for (program, path) in [
        ("wscript.exe", r"C:\test.js"),
        ("mshta.exe", r"C:\test.hta"),
    ] {
        for scheduled in [false, true] {
            for enough in [false, true] {
                let mut runbox = Runbox::new(AnalysisLimits {
                    max_accounted_memory_bytes: Some(
                        script.len()
                            + "echo ok".len()
                            + if program == "mshta.exe" {
                                path.len()
                            } else {
                                0
                            }
                            - usize::from(!enough),
                    ),
                    ..AnalysisLimits::default()
                });
                runbox.host_mut().add_virtual_file(path, script).unwrap();
                let intent = ProcessIntent {
                    program: program.into(),
                    args: vec![path.into()],
                    command_line: "script host child memory test".into(),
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
                if enough {
                    assert_eq!(result.unwrap().exit_code, 0, "{program}");
                } else {
                    assert!(matches!(result, Err(true)), "{program}");
                }
                assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
            }
        }
    }
}

#[test]
fn associated_windows_script_text_shares_child_memory_budget() {
    let script = br#"var shell = new ActiveXObject("WScript.Shell"); shell.Run("cmd.exe /c echo ok", 0, true);"#;
    for scheduled in [false, true] {
        for enough in [false, true] {
            let mut runbox = Runbox::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(
                    script.len() + "echo ok".len() - usize::from(!enough),
                ),
                ..AnalysisLimits::default()
            });
            runbox
                .host_mut()
                .add_virtual_file(r"C:\test.js", script)
                .unwrap();
            let intent = ProcessIntent {
                program: r"C:\test.js".into(),
                args: Vec::new(),
                command_line: "associated Windows Script memory test".into(),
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
            if enough {
                assert_eq!(result.unwrap().exit_code, 0);
            } else {
                assert!(matches!(result, Err(true)));
            }
            assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn associated_script_collection_staging_shares_child_memory_budget() {
    for (path, script) in [
        (
            r"C:\test.js",
            b"for (var value in [1, 2]) {} WScript.Echo(\"done\");".as_slice(),
        ),
        (
            r"C:\test.vbs",
            b"For Each value In Array(1, 2)\nNext\nWScript.Echo \"done\"\n".as_slice(),
        ),
    ] {
        for (scheduled, enough) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut runbox = Runbox::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(script.len() + if enough { 1024 } else { 0 }),
                ..AnalysisLimits::default()
            });
            runbox.host_mut().add_virtual_file(path, script).unwrap();
            let intent = ProcessIntent {
                program: path.into(),
                args: Vec::new(),
                command_line: path.into(),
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
            if enough {
                assert_eq!(result.unwrap().stdout_lines(), ["done"]);
            } else {
                assert!(matches!(result, Err(true)), "{path}, scheduled={scheduled}");
            }
            assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn associated_vbscript_text_shares_child_memory_budget() {
    let script = b"Set shell = CreateObject(\"WScript.Shell\")\nresult = shell.Run(\"cmd.exe /c echo ok\", 0, True)\n";
    for (scheduled, enough) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut runbox = Runbox::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(script.len() + "echo ok".len() - usize::from(!enough)),
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file(r"C:\test.vbs", script)
            .unwrap();
        let intent = ProcessIntent {
            program: r"C:\test.vbs".into(),
            args: Vec::new(),
            command_line: "associated VBScript memory test".into(),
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
        if enough {
            assert_eq!(result.unwrap().exit_code, 0);
        } else {
            assert!(matches!(result, Err(true)));
        }
        assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn mshta_inline_text_shares_child_memory_budget() {
    let target =
        r#"javascript:new ActiveXObject("WScript.Shell").Run("cmd.exe /c echo ok", 0, true)"#;
    for (scheduled, enough) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut runbox = Runbox::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(target.len() + "echo ok".len() - usize::from(!enough)),
            ..AnalysisLimits::default()
        });
        let intent = ProcessIntent {
            program: "mshta.exe".into(),
            args: vec![target.into()],
            command_line: "mshta inline memory test".into(),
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
        if enough {
            assert_eq!(result.unwrap().exit_code, 0);
        } else {
            assert!(matches!(result, Err(true)));
        }
        assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn mshta_remote_text_shares_child_memory_budget() {
    let url = "https://example.invalid/stage.hta";
    let script = r#"var shell = new ActiveXObject("WScript.Shell"); shell.Run("cmd.exe /c echo ok", 0, true);"#;
    for (scheduled, enough) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut runbox = Runbox::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(
                url.len() + script.len() + "echo ok".len() - usize::from(!enough),
            ),
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .register_network_response("GET", url, NetworkResponse::text(script));
        let intent = ProcessIntent {
            program: "mshta.exe".into(),
            args: vec![url.into()],
            command_line: "mshta remote memory test".into(),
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
        if enough {
            assert_eq!(result.unwrap().exit_code, 0);
        } else {
            assert!(matches!(result, Err(true)));
        }
        assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn powershell_command_and_stdin_share_memory_budget() {
    let command = "Write-Output 'ok'";
    let input = b"input";
    for scheduled in [false, true] {
        for enough in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(
                    command.len() + input.len() - usize::from(!enough),
                ),
                ..AnalysisLimits::default()
            });
            let intent = ProcessIntent {
                program: "pwsh".into(),
                args: vec!["-Command".into(), "Write-Output".into(), "'ok'".into()],
                command_line: "pwsh command memory test".into(),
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
fn powershell_implicit_command_and_stdin_share_memory_budget() {
    let command = "Write-Output 'ok'";
    let input = b"input";
    for scheduled in [false, true] {
        for enough in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(
                    command.len() + input.len() - usize::from(!enough),
                ),
                ..AnalysisLimits::default()
            });
            let intent = ProcessIntent {
                program: "pwsh".into(),
                args: vec!["-NoProfile".into(), "Write-Output".into(), "'ok'".into()],
                command_line: "pwsh implicit command memory test".into(),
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
fn powershell_file_and_stdin_share_memory_budget() {
    let script = b"Write-Output ok\n";
    let input = b"input";
    for scheduled in [false, true] {
        for enough in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(script.len() + input.len() - usize::from(!enough)),
                ..AnalysisLimits::default()
            });
            runbox
                .host_mut()
                .add_virtual_file("/test.ps1", script)
                .unwrap();
            let intent = ProcessIntent {
                program: "pwsh".into(),
                args: vec!["-File".into(), "/test.ps1".into()],
                command_line: "pwsh file memory test".into(),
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
fn powershell_child_reports_unconsumed_stdin() {
    for (args, expected_code) in [
        (vec!["-Command", "Write-Output ok"], 0),
        (vec!["-File", "/tmp/missing.ps1"], 1),
        (vec!["-EncodedCommand", "invalid!"], 1),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_trace_events: 0,
                ..AnalysisLimits::default()
            });
            let intent = ProcessIntent {
                program: "pwsh".into(),
                args: args.iter().map(|arg| (*arg).into()).collect(),
                command_line: "pwsh stdin-test".into(),
                origin: "test".into(),
                depth: 0,
                stdin: b"first\nsecond\n".to_vec(),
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
            assert_eq!(result.exit_code, expected_code, "{args:?}, {scheduled}");
            assert_eq!(result.stdin_consumed, Some(0), "{args:?}, {scheduled}");
        }
    }
    let mut runbox = Runbox::new(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file(r"C:\Temp\script.ps1", b"Write-Output ok")
        .unwrap();
    let result = runbox
        .process_request(ProcessIntent {
            program: r"C:\Temp\script.ps1".into(),
            args: Vec::new(),
            command_line: r"C:\Temp\script.ps1".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"retained".to_vec(),
            current_directory: r"C:\Temp".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout, b"ok\n");
    assert_eq!(result.stdin_consumed, Some(0));

    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), "pwsh -Command 'Write-Output ok'; cat".into()],
            command_line: "bash -c powershell-stdin-test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"retained\n".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout, b"ok\nretained\n");
}

#[test]
fn cmd_child_reports_unconsumed_stdin() {
    for (command, scheduled) in [
        ("echo ok", false),
        ("echo ok", true),
        ("", false),
        ("", true),
    ] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_trace_events: 0,
            ..AnalysisLimits::default()
        });
        let intent = ProcessIntent {
            program: "cmd.exe".into(),
            args: vec!["/c".into(), command.into()],
            command_line: "cmd.exe stdin-test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"retained\n".to_vec(),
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
        assert_eq!(result.stdin_consumed, Some(0), "{command:?}, {scheduled}");
    }

    let mut runbox = Runbox::new(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file(r"C:\Temp\script.bat", b"@echo ok")
        .unwrap();
    for path in [r"C:\Temp\script.bat", r"C:\Temp\missing.cmd"] {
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
            args: vec!["-c".into(), "cmd.exe /c echo ok; cat".into()],
            command_line: "bash -c cmd-stdin-test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"retained\n".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout, b"ok\r\nretained\n");
}

#[test]
fn windows_text_utilities_report_stdin_consumption() {
    for (program, args, expected) in [
        ("find.exe", vec![], 0),
        ("find.exe", vec!["needle"], 12),
        ("findstr.exe", vec!["needle"], 12),
        ("more.com", vec![], 12),
        ("sort.exe", vec![], 12),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
            let intent = ProcessIntent {
                program: program.into(),
                args: args.iter().map(|arg| (*arg).into()).collect(),
                command_line: program.into(),
                origin: "test".into(),
                depth: 0,
                stdin: b"needle\nmore\n".to_vec(),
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
            assert_eq!(result.stdin_consumed, Some(expected), "{program}: {args:?}");
        }
    }

    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), "find.exe; cat".into()],
            command_line: "bash -c find-stdin-test".into(),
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
fn windows_text_utilities_with_file_operands_leave_stdin_unread() {
    for (program, args, expected) in [
        (
            "find.exe",
            vec!["needle", "data.txt"],
            b"needle file\n".as_slice(),
        ),
        (
            "findstr.exe",
            vec!["needle", "data.txt"],
            b"needle file\n".as_slice(),
        ),
        ("more.com", vec!["data.txt"], b"needle file\n".as_slice()),
        ("sort.exe", vec!["data.txt"], b"needle file\n".as_slice()),
        ("find.exe", vec!["needle", "missing.txt"], b"".as_slice()),
    ] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/data.txt", b"needle file\n")
            .unwrap();
        let result = runbox
            .process_request(ProcessIntent {
                program: program.into(),
                args: args.iter().map(|arg| (*arg).into()).collect(),
                command_line: program.into(),
                origin: "test".into(),
                depth: 0,
                stdin: b"needle stdin\n".to_vec(),
                current_directory: "/".into(),
                causes: Vec::new(),
            })
            .unwrap()
            .unwrap();
        assert_eq!(result.stdin_consumed, Some(0), "{program}: {args:?}");
        assert_eq!(result.stdout, expected, "{program}: {args:?}");
    }

    let mut runbox = Runbox::new(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file(r"C:\Temp\data.txt", b"needle file\r\n")
        .unwrap();
    let result = runbox
        .process_request(ProcessIntent {
            program: "findstr.exe".into(),
            args: vec!["needle".into(), "data.txt".into()],
            command_line: "findstr needle data.txt".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"ignored\n".to_vec(),
            current_directory: r"C:\Temp".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout, b"needle file\n");
    assert_eq!(result.stdin_consumed, Some(0));

    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/data.txt", b"needle file\n")
        .unwrap();
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), "find.exe needle data.txt; cat".into()],
            command_line: "bash -c find-file-test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"retained\n".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout, b"needle file\nretained\n");
}

#[test]
fn windows_text_utilities_report_missing_file_errors() {
    for (program, args, expected) in [
        (
            "find.exe",
            vec!["needle", "data.txt", "missing.txt"],
            b"needle\n".as_slice(),
        ),
        (
            "findstr.exe",
            vec!["needle", "data.txt", "missing.txt"],
            b"needle\n".as_slice(),
        ),
        (
            "more.com",
            vec!["data.txt", "missing.txt"],
            b"needle\n".as_slice(),
        ),
        (
            "sort.exe",
            vec!["data.txt", "missing.txt"],
            b"needle\n".as_slice(),
        ),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
            runbox
                .host_mut()
                .add_virtual_file("/data.txt", b"needle\n")
                .unwrap();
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
            assert_ne!(result.exit_code, 0, "{program}, scheduled {scheduled}");
            assert!(
                !result.stderr.is_empty(),
                "{program}, scheduled {scheduled}"
            );
            assert_eq!(result.stdout, expected, "{program}, scheduled {scheduled}");
            assert_eq!(
                result.stdin_consumed,
                Some(0),
                "{program}, scheduled {scheduled}"
            );
        }
    }
}

#[test]
fn child_stream_handle_memory_limit_propagates() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(256),
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file(
            r"C:\reader.js",
            br#"var f = new ActiveXObject("Scripting.FileSystemObject"); var input = f.OpenTextFile("C:\\data.txt", 1); WScript.Echo(input.ReadLine());"#,
        )
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\data.txt", &vec![b'x'; 1024])
        .unwrap();
    let result = runbox.process_request(ProcessIntent {
        program: "wscript.exe".into(),
        args: vec![r"C:\reader.js".into()],
        command_line: r"wscript.exe C:\reader.js".into(),
        origin: "test".into(),
        depth: 0,
        stdin: Vec::new(),
        current_directory: r"C:\".into(),
        causes: Vec::new(),
    });
    assert!(
        matches!(result, Err(emulator_core::HostError::MemoryLimit)),
        "{result:?}"
    );
}

#[test]
fn child_memory_limit_is_not_converted_to_process_failure() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(5),
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file("/data.ps1", b"Write-Output ok")
            .unwrap();
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-File".into(), "/data.ps1".into()],
            command_line: "pwsh -File /data.ps1".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        if scheduled {
            runbox.process_intent(intent).unwrap();
            assert!(matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
            ));
        } else {
            assert!(matches!(
                runbox.process_request(intent),
                Err(emulator_core::HostError::MemoryLimit)
            ));
        }
    }
}

#[test]
fn powershell_supplementary_char_arrays_round_trip_in_runbox() {
    let command = "$c = 'A🦀Z'.ToCharArray(); $c.Length; \
                   [int]($c[1]); [int]($c[2]); $c -join ''";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell UTF-16 test".into(),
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
        assert_eq!(result.stdout, "4\n55358\n56704\nA🦀Z\n".as_bytes());
    }
}

#[test]
fn powershell_surrogate_searches_work_in_both_execution_modes() {
    let command = "$h = '🦀'.Substring(0, 1); $l = '🦀'.Substring(1, 1); \
                   $h.Contains($l); '🦀'.StartsWith($h); '�'.Contains($h)";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell UTF-16 search test".into(),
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
        assert_eq!(result.stdout, b"False\nTrue\nFalse\n");
    }
}

#[test]
fn powershell_surrogate_case_conversion_works_in_both_execution_modes() {
    let command = "$h = '🦀'.Substring(0, 1); $l = '🦀'.Substring(1, 1); \
                   $v = 'a' + $h; $v = $v.ToUpper(); ($v + $l) -eq 'A🦀'";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell UTF-16 case test".into(),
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
        assert_eq!(result.stdout, b"True\n");
    }
}

#[test]
fn powershell_surrogate_replacement_works_in_both_execution_modes() {
    let command = "$h = '🦀'.Substring(0, 1); $l = '🦀'.Substring(1, 1); \
                   $v = $h.Replace($l, 'x'); ($v + $l) -eq '🦀'; \
                   $v = 'a'.Replace('a', $h); ($v + $l) -eq '🦀'";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell UTF-16 replacement test".into(),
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
        assert_eq!(result.stdout, b"True\nTrue\n");
    }
}

#[test]
fn powershell_surrogate_trimming_works_in_both_execution_modes() {
    let command = "$h = '🦀'.Substring(0, 1); $l = '🦀'.Substring(1, 1); \
                   $v = ' ' + $h + ' '; $v = $v.Trim(); ($v + $l) -eq '🦀'; \
                   $v = '🦀'.TrimStart([char]55358); [int]($v[0])";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell UTF-16 trimming test".into(),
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
        assert_eq!(result.stdout, b"True\n56704\n");
    }
}

#[test]
fn powershell_surrogate_padding_works_in_both_execution_modes() {
    let command = "$h = '🦀'.Substring(0, 1); \
                   $v = $h.PadRight(2, [char]56704); $v -eq '🦀'; \
                   $v = 'a'.PadLeft(2, [char]55358); [int]($v[0])";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell UTF-16 padding test".into(),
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
        assert_eq!(result.stdout, b"True\n55358\n");
    }
}

#[test]
fn powershell_surrogate_splitting_works_in_both_execution_modes() {
    let command = "$h = '🦀'.Substring(0, 1); $l = '🦀'.Substring(1, 1); \
                   $v = $h + ',' + $l; $parts = $v.Split(','); \
                   [int]($parts[0][0]); [int]($parts[1][0]); \
                   $parts = '🦀x'.Split($h); [int]($parts[1][0])";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell UTF-16 split test".into(),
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
        assert_eq!(result.stdout, b"55358\n56704\n56704\n");
    }
}

#[test]
fn powershell_surrogate_join_separator_works_in_both_execution_modes() {
    let command = "$h = '🦀'.Substring(0, 1); \
                   $a = @('a', 'b') -join $h; [int]($a[1]); \
                   $b = [string]::Join($h, @('a', 'b')); [int]($b[1])";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell UTF-16 join separator test".into(),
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
        assert_eq!(result.stdout, b"55358\n55358\n");
    }
}

#[test]
fn powershell_surrogate_reversal_works_in_both_execution_modes() {
    let command = "$h = '🦀'.Substring(0, 1); $l = '🦀'.Substring(1, 1); \
                   $v = $h + 'a'; $v = $v.Reverse(); ($v + $l) -eq 'a🦀'";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell UTF-16 reversal test".into(),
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
        assert_eq!(result.stdout, b"True\n");
    }
}

#[test]
fn powershell_memory_stream_binary_reads_share_runbox_memory_budget() {
    let command = "$s = [IO.MemoryStream]::new([byte[]](1, 2, 3)); \
                   $r = [IO.BinaryReader]::new($s); \
                   [Convert]::ToBase64String($r.ReadBytes(3))";
    for scheduled in [false, true] {
        for (extra, succeeds) in [(2, false), (3, true)] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(command.len() + extra),
                ..AnalysisLimits::default()
            });
            let intent = ProcessIntent {
                program: "pwsh".into(),
                args: vec!["-Command".into(), command.into()],
                command_line: "powershell binary read memory test".into(),
                origin: "test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: "/".into(),
                causes: Vec::new(),
            };
            if scheduled {
                runbox.process_intent(intent).unwrap();
                let result = runbox.run_next_process_slice();
                if succeeds {
                    assert_eq!(result.unwrap().unwrap().result.unwrap().stdout, b"AQID\n");
                } else {
                    assert!(matches!(
                        result,
                        Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
                    ));
                }
            } else {
                let result = runbox.process_request(intent);
                if succeeds {
                    assert_eq!(result.unwrap().unwrap().stdout, b"AQID\n");
                } else {
                    assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
                }
            }
            assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn powershell_select_expand_chars_shares_runbox_memory_budget() {
    let command = "'abc' | Select-Object -ExpandProperty Chars";
    let size = 3 * std::mem::size_of::<powershell_emulator::Value>() + 3;
    for scheduled in [false, true] {
        for (extra, succeeds) in [(size - 1, false), (size, true)] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(command.len() + extra),
                ..AnalysisLimits::default()
            });
            let intent = ProcessIntent {
                program: "pwsh".into(),
                args: vec!["-Command".into(), command.into()],
                command_line: "powershell select chars memory test".into(),
                origin: "test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: "/".into(),
                causes: Vec::new(),
            };
            if scheduled {
                runbox.process_intent(intent).unwrap();
                let result = runbox.run_next_process_slice();
                if succeeds {
                    assert_eq!(
                        result.unwrap().unwrap().result.unwrap().stdout,
                        b"a\nb\nc\n"
                    );
                } else {
                    assert!(matches!(
                        result,
                        Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
                    ));
                }
            } else {
                let result = runbox.process_request(intent);
                if succeeds {
                    assert_eq!(result.unwrap().unwrap().stdout, b"a\nb\nc\n");
                } else {
                    assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
                }
            }
            assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn powershell_chars_property_shares_runbox_memory_budget() {
    let command = "$s = 'ab'; $s.Chars.Length";
    let size = 2 * std::mem::size_of::<powershell_emulator::Value>() + 2;
    for scheduled in [false, true] {
        for (extra, succeeds) in [(size - 1, false), (size, true)] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(command.len() + extra),
                ..AnalysisLimits::default()
            });
            let intent = ProcessIntent {
                program: "pwsh".into(),
                args: vec!["-Command".into(), command.into()],
                command_line: "powershell chars memory test".into(),
                origin: "test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: "/".into(),
                causes: Vec::new(),
            };
            if scheduled {
                runbox.process_intent(intent).unwrap();
                let result = runbox.run_next_process_slice();
                if succeeds {
                    assert_eq!(result.unwrap().unwrap().result.unwrap().stdout, b"2\n");
                } else {
                    assert!(matches!(
                        result,
                        Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
                    ));
                }
            } else {
                let result = runbox.process_request(intent);
                if succeeds {
                    assert_eq!(result.unwrap().unwrap().stdout, b"2\n");
                } else {
                    assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
                }
            }
            assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn powershell_stream_byte_property_reads_share_runbox_memory_budget() {
    let command = "$s = [IO.MemoryStream]::new([byte[]](1, 2, 3)); $s.Data.Length";
    for scheduled in [false, true] {
        for (extra, succeeds) in [(2, false), (3, true)] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(command.len() + extra),
                ..AnalysisLimits::default()
            });
            let intent = ProcessIntent {
                program: "pwsh".into(),
                args: vec!["-Command".into(), command.into()],
                command_line: "powershell stream property memory test".into(),
                origin: "test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: "/".into(),
                causes: Vec::new(),
            };
            if scheduled {
                runbox.process_intent(intent).unwrap();
                let result = runbox.run_next_process_slice();
                if succeeds {
                    assert_eq!(result.unwrap().unwrap().result.unwrap().stdout, b"3\n");
                } else {
                    assert!(matches!(
                        result,
                        Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
                    ));
                }
            } else {
                let result = runbox.process_request(intent);
                if succeeds {
                    assert_eq!(result.unwrap().unwrap().stdout, b"3\n");
                } else {
                    assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
                }
            }
            assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn powershell_stream_snapshots_share_runbox_memory_budget() {
    let command = "$s = [IO.MemoryStream]::new([byte[]](1, 2, 3)); $s.Seek(0, 0)";
    for scheduled in [false, true] {
        for (extra, succeeds) in [(2, false), (3, true)] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(command.len() + extra),
                ..AnalysisLimits::default()
            });
            let intent = ProcessIntent {
                program: "pwsh".into(),
                args: vec!["-Command".into(), command.into()],
                command_line: "powershell stream memory test".into(),
                origin: "test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: "/".into(),
                causes: Vec::new(),
            };
            if scheduled {
                runbox.process_intent(intent).unwrap();
                let result = runbox.run_next_process_slice();
                if succeeds {
                    assert_eq!(result.unwrap().unwrap().result.unwrap().stdout, b"0\n");
                } else {
                    assert!(matches!(
                        result,
                        Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
                    ));
                }
            } else {
                let result = runbox.process_request(intent);
                if succeeds {
                    assert_eq!(result.unwrap().unwrap().stdout, b"0\n");
                } else {
                    assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
                }
            }
            assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn powershell_array_string_clones_share_runbox_memory_budget() {
    let command = "('abc', 'de') * 3";
    let bytes = 6 * std::mem::size_of::<powershell_emulator::Value>() + 15;
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(command.len() + bytes - 1),
            ..AnalysisLimits::default()
        });
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell array clone memory test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        if scheduled {
            runbox.process_intent(intent).unwrap();
            assert!(matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
            ));
        } else {
            assert!(matches!(
                runbox.process_request(intent),
                Err(emulator_core::HostError::MemoryLimit)
            ));
        }
    }
}

#[test]
fn powershell_array_repetition_memory_limit_propagates_through_runbox() {
    let command = "(1, 2) * 3";
    let bytes = 6 * std::mem::size_of::<powershell_emulator::Value>();
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(command.len() + bytes - 1),
            ..AnalysisLimits::default()
        });
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell array repetition memory test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        if scheduled {
            runbox.process_intent(intent).unwrap();
            assert!(matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
            ));
        } else {
            assert!(matches!(
                runbox.process_request(intent),
                Err(emulator_core::HostError::MemoryLimit)
            ));
        }
    }
}

#[test]
fn powershell_array_concatenation_memory_limit_propagates_through_runbox() {
    let command = "(1, 2) + (3, 4)";
    let bytes = 4 * std::mem::size_of::<powershell_emulator::Value>();
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(command.len() + bytes - 1),
            ..AnalysisLimits::default()
        });
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell array concatenation memory test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        if scheduled {
            runbox.process_intent(intent).unwrap();
            assert!(matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
            ));
        } else {
            assert!(matches!(
                runbox.process_request(intent),
                Err(emulator_core::HostError::MemoryLimit)
            ));
        }
    }
}

#[test]
fn powershell_byte_concatenation_memory_limit_propagates_through_runbox() {
    let command = "[byte[]](1, 2) + [byte[]](3, 4)";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(command.len() + 3),
            ..AnalysisLimits::default()
        });
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell byte concatenation memory test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        if scheduled {
            runbox.process_intent(intent).unwrap();
            assert!(matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
            ));
        } else {
            assert!(matches!(
                runbox.process_request(intent),
                Err(emulator_core::HostError::MemoryLimit)
            ));
        }
    }
}

#[test]
fn powershell_concatenation_memory_limit_propagates_through_runbox() {
    let command = "'abc' + 'def'";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(command.len() + 5),
            ..AnalysisLimits::default()
        });
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell concatenation memory test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        if scheduled {
            runbox.process_intent(intent).unwrap();
            assert!(matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
            ));
        } else {
            assert!(matches!(
                runbox.process_request(intent),
                Err(emulator_core::HostError::MemoryLimit)
            ));
        }
    }
}

#[test]
fn powershell_repetition_memory_limit_propagates_through_runbox() {
    let command = "'abc' * 3";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(command.len() + 8),
            ..AnalysisLimits::default()
        });
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell repetition memory test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        if scheduled {
            runbox.process_intent(intent).unwrap();
            assert!(matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
            ));
        } else {
            assert!(matches!(
                runbox.process_request(intent),
                Err(emulator_core::HostError::MemoryLimit)
            ));
        }
    }
}

#[test]
fn powershell_pipeline_memory_limit_propagates_through_runbox() {
    let command = "Write-Output 'abcde' | cmd.exe /c echo test";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(command.len() + 5),
            ..AnalysisLimits::default()
        });
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell pipeline memory test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        if scheduled {
            runbox.process_intent(intent).unwrap();
            assert!(matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
            ));
        } else {
            let result = runbox.process_request(intent);
            assert!(
                matches!(result, Err(emulator_core::HostError::MemoryLimit)),
                "{result:?}"
            );
        }
    }
}

#[test]
fn powershell_inherited_stdin_memory_limit_propagates_through_runbox() {
    let command = "cmd.exe /c echo test";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(command.len() + 11),
            ..AnalysisLimits::default()
        });
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell inherited stdin memory test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"abcdef".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        if scheduled {
            runbox.process_intent(intent).unwrap();
            assert!(matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
            ));
        } else {
            assert!(matches!(
                runbox.process_request(intent),
                Err(emulator_core::HostError::MemoryLimit)
            ));
        }
    }
}

#[test]
fn powershell_console_input_staging_respects_memory_budget() {
    let command = "Write-Output ([Console]::ReadLine())";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(command.len() + 5),
            ..AnalysisLimits::default()
        });
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell console input memory test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"abcdef".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        if scheduled {
            runbox.process_intent(intent).unwrap();
            assert!(matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
            ));
        } else {
            assert!(matches!(
                runbox.process_request(intent),
                Err(emulator_core::HostError::MemoryLimit)
            ));
        }
    }
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(command.len() + 6),
        ..AnalysisLimits::default()
    });
    let result = runbox
        .process_request(ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell console input boundary test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"abcdef".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout, b"abcdef\n");
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn cmd_command_and_stdin_share_memory_budget() {
    let command = "echo test";
    let input = b"input";
    for scheduled in [false, true] {
        for enough in [false, true] {
            let mut runbox = Runbox::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(
                    command.len() + input.len() - usize::from(!enough),
                ),
                ..AnalysisLimits::default()
            });
            let intent = ProcessIntent {
                program: "cmd.exe".into(),
                args: vec!["/c".into(), "echo".into(), "test".into()],
                command_line: "cmd command memory test".into(),
                origin: "test".into(),
                depth: 0,
                stdin: input.to_vec(),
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
            if enough {
                assert_eq!(result.unwrap().stdout, b"test\r\n");
            } else {
                assert!(matches!(result, Err(true)));
            }
            assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn cmd_console_input_staging_respects_memory_budget() {
    let command = "echo test";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(command.len() + 5),
            ..AnalysisLimits::default()
        });
        let intent = ProcessIntent {
            program: "cmd.exe".into(),
            args: vec!["/c".into(), command.into()],
            command_line: "cmd console input memory test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"abcdef".to_vec(),
            current_directory: r"C:\".into(),
            causes: Vec::new(),
        };
        if scheduled {
            runbox.process_intent(intent).unwrap();
            assert!(matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
            ));
        } else {
            assert!(matches!(
                runbox.process_request(intent),
                Err(emulator_core::HostError::MemoryLimit)
            ));
        }
    }
    let mut runbox = Runbox::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(command.len() + 6),
        ..AnalysisLimits::default()
    });
    let result = runbox
        .process_request(ProcessIntent {
            program: "cmd.exe".into(),
            args: vec!["/c".into(), command.into()],
            command_line: "cmd console input boundary test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"abcdef".to_vec(),
            current_directory: r"C:\".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout, b"test\r\n");
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn cmd_child_input_staging_shares_parent_memory_budget() {
    let command = "findstr abc";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(command.len() + 11),
            ..AnalysisLimits::default()
        });
        let intent = ProcessIntent {
            program: "cmd.exe".into(),
            args: vec!["/c".into(), command.into()],
            command_line: "cmd child input memory test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"abcdef".to_vec(),
            current_directory: r"C:\".into(),
            causes: Vec::new(),
        };
        if scheduled {
            runbox.process_intent(intent).unwrap();
            assert!(matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
            ));
        } else {
            assert!(matches!(
                runbox.process_request(intent),
                Err(emulator_core::HostError::MemoryLimit)
            ));
        }
        assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn associated_batch_input_staging_respects_memory_budget() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(18),
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file(r"C:\test.bat", b"echo test")
            .unwrap();
        let intent = ProcessIntent {
            program: r"C:\test.bat".into(),
            args: Vec::new(),
            command_line: "batch input memory test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"0123456789".to_vec(),
            current_directory: r"C:\".into(),
            causes: Vec::new(),
        };
        if scheduled {
            runbox.process_intent(intent).unwrap();
            assert!(matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
            ));
        } else {
            assert!(matches!(
                runbox.process_request(intent),
                Err(emulator_core::HostError::MemoryLimit)
            ));
        }
    }
    let mut runbox = Runbox::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(19),
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file(r"C:\test.bat", b"echo test")
        .unwrap();
    let result = runbox
        .process_request(ProcessIntent {
            program: r"C:\test.bat".into(),
            args: Vec::new(),
            command_line: "batch input boundary test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"0123456789".to_vec(),
            current_directory: r"C:\".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout, b"test\r\n");
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn bash_input_staging_respects_memory_budget() {
    let single = "echo first";
    let multiple = "echo first; echo second";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(multiple.len() + 5),
            ..AnalysisLimits::default()
        });
        let intent = ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), multiple.into()],
            command_line: "bash input memory test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"abcdef".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        if scheduled {
            runbox.process_intent(intent).unwrap();
            assert!(matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
            ));
        } else {
            assert!(matches!(
                runbox.process_request(intent),
                Err(emulator_core::HostError::MemoryLimit)
            ));
        }
    }

    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(single.len() + 6),
        ..AnalysisLimits::default()
    });
    let mut intent = scheduled_bash(single);
    intent.stdin = b"abcdef".to_vec();
    let result = runbox.process_request(intent).unwrap().unwrap();
    assert_eq!(result.stdout, b"first\n");
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);

    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(multiple.len() + 6),
        ..AnalysisLimits::default()
    });
    let mut intent = scheduled_bash(multiple);
    intent.stdin = b"abcdef".to_vec();
    runbox.process_intent(intent).unwrap();
    let slice = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(slice.result.is_none());
    assert_eq!(
        runbox.host().memory_budget().unwrap().used(),
        multiple.len() + 6
    );
    let mut second = scheduled_bash("echo other");
    second.stdin = b"abcdef".to_vec();
    runbox.process_intent(second).unwrap();
    assert!(matches!(
        runbox.run_next_process_slice(),
        Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
    ));
    assert_eq!(
        runbox.host().memory_budget().unwrap().used(),
        multiple.len() + 6
    );
    assert!(runbox.interrupt_suspended_process(slice.id).unwrap());
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);

    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(multiple.len() + 6),
        ..AnalysisLimits::default()
    });
    let mut intent = scheduled_bash(multiple);
    intent.stdin = b"abcdef".to_vec();
    runbox.process_intent(intent).unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox.host().memory_budget().unwrap().used(),
        multiple.len() + 6
    );
    let second = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(second.result.unwrap().stdout, b"first\nsecond\n");
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn bash_script_from_stdin_respects_memory_budget() {
    let input = b"echo first; echo second\n";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(input.len() - 1),
            ..AnalysisLimits::default()
        });
        let mut intent = scheduled_bash("");
        intent.args.clear();
        intent.stdin = input.to_vec();
        if scheduled {
            runbox.process_intent(intent).unwrap();
            assert!(matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
            ));
        } else {
            assert!(matches!(
                runbox.process_request(intent),
                Err(emulator_core::HostError::MemoryLimit)
            ));
        }
        assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
    }

    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(input.len()),
        ..AnalysisLimits::default()
    });
    let mut intent = scheduled_bash("");
    intent.args.clear();
    intent.stdin = input.to_vec();
    runbox.process_intent(intent).unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(runbox.host().memory_budget().unwrap().used(), input.len());
    let second = runbox.run_next_process_slice().unwrap().unwrap();
    let result = second.result.unwrap();
    assert_eq!(result.stdout, b"first\nsecond\n");
    assert_eq!(result.stdin_consumed, Some(input.len()));
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);

    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(4),
        ..AnalysisLimits::default()
    });
    let mut intent = scheduled_bash("");
    intent.args.clear();
    intent.stdin = b"#\xff\n".to_vec();
    assert!(matches!(
        runbox.process_request(intent),
        Err(emulator_core::HostError::MemoryLimit)
    ));

    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(5),
        ..AnalysisLimits::default()
    });
    let mut intent = scheduled_bash("");
    intent.args.clear();
    intent.stdin = b"#\xff\n".to_vec();
    let result = runbox.process_request(intent).unwrap().unwrap();
    assert_eq!(result.stdin_consumed, Some(3));
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);

    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(input.len()),
        ..AnalysisLimits::default()
    });
    let mut intent = scheduled_bash("");
    intent.args.clear();
    intent.stdin = input.to_vec();
    runbox.process_intent(intent).unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(runbox.host().memory_budget().unwrap().used(), input.len());
    assert!(runbox.interrupt_suspended_process(first.id).unwrap());
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn bash_gzip_memory_limit_stops_direct_and_scheduled_execution() {
    let data = vec![b'a'; 9_000];
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&data).unwrap();
    let compressed = encoder.finish().unwrap();
    let script = "gzip -dc; echo continued > /tmp/continued";
    for scheduled in [false, true] {
        for enough in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(
                    script.len() + compressed.len() * 2 + data.len() - usize::from(!enough),
                ),
                ..AnalysisLimits::default()
            });
            let mut intent = scheduled_bash(script);
            intent.stdin.clone_from(&compressed);
            let failed = if scheduled {
                runbox.process_intent(intent).unwrap();
                loop {
                    match runbox.run_next_process_slice() {
                        Ok(Some(slice)) if slice.result.is_none() => {}
                        Err(RunboxError::Host(emulator_core::HostError::MemoryLimit)) => {
                            break true
                        }
                        _ => break false,
                    }
                }
            } else {
                matches!(
                    runbox.process_request(intent),
                    Err(emulator_core::HostError::MemoryLimit)
                )
            };
            assert_eq!(failed, !enough, "scheduled={scheduled}");
            assert_eq!(
                runbox.host().virtual_file("/tmp/continued").is_some(),
                enough
            );
            assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn bash_pipeline_memory_limit_propagates_through_dispatch() {
    let script = "printf hello | wc -c";
    for scheduled in [false, true] {
        for spare in [4, 5] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(script.len() + spare),
                ..AnalysisLimits::default()
            });
            let intent = scheduled_bash(script);
            let result = if scheduled {
                runbox.process_intent(intent).unwrap();
                loop {
                    match runbox.run_next_process_slice() {
                        Ok(Some(slice)) => {
                            if let Some(result) = slice.result {
                                break Ok(result);
                            }
                        }
                        Ok(None) => panic!("pipeline stopped without a result"),
                        Err(error) => {
                            break Err(matches!(
                                error,
                                RunboxError::Host(emulator_core::HostError::MemoryLimit)
                            ));
                        }
                    }
                }
            } else {
                runbox
                    .process_request(intent)
                    .map(|result| result.unwrap())
                    .map_err(|error| matches!(error, emulator_core::HostError::MemoryLimit))
            };
            if spare == 4 {
                assert!(result.unwrap_err());
            } else {
                assert_eq!(result.unwrap().stdout, b"5\n");
            }
            assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn bash_process_substitution_read_limit_propagates_through_dispatch() {
    let script = "echo abc > >(cat > /tmp/output)";
    for scheduled in [false, true] {
        for spare in [3, 4] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(script.len() + spare),
                ..AnalysisLimits::default()
            });
            let intent = scheduled_bash(script);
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
                assert!(runbox.host().virtual_file("/tmp/output").is_none());
            } else {
                assert_eq!(result.unwrap().exit_code, 0);
                assert_eq!(
                    runbox.host().virtual_file("/tmp/output"),
                    Some(b"abc\n".as_slice())
                );
            }
            assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn bash_command_and_stdin_share_memory_budget() {
    let script = "echo first; echo second";
    let input = b"input";
    for scheduled in [false, true] {
        for enough in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(script.len() + input.len() - usize::from(!enough)),
                ..AnalysisLimits::default()
            });
            let mut intent = scheduled_bash(script);
            intent.stdin = input.to_vec();
            if scheduled {
                runbox.process_intent(intent).unwrap();
                let result = runbox.run_next_process_slice();
                if enough {
                    let first = result.unwrap().unwrap();
                    assert!(first.result.is_none());
                    assert_eq!(
                        runbox.host().memory_budget().unwrap().used(),
                        script.len() + input.len()
                    );
                    assert_eq!(
                        runbox
                            .run_next_process_slice()
                            .unwrap()
                            .unwrap()
                            .result
                            .unwrap()
                            .stdout,
                        b"first\nsecond\n"
                    );
                } else {
                    assert!(matches!(
                        result,
                        Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
                    ));
                }
            } else {
                let result = runbox.process_request(intent);
                if enough {
                    assert_eq!(result.unwrap().unwrap().stdout, b"first\nsecond\n");
                } else {
                    assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
                }
            }
            assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn bash_external_stdin_copy_shares_memory_budget() {
    let script = "missing-tool; echo after";
    let input = b"abc";
    for scheduled in [false, true] {
        for enough in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(
                    script.len() + 2 * input.len() - usize::from(!enough),
                ),
                ..AnalysisLimits::default()
            });
            let mut intent = scheduled_bash(script);
            intent.stdin = input.to_vec();
            if scheduled {
                runbox.process_intent(intent).unwrap();
                let result = runbox.run_next_process_slice();
                if enough {
                    assert!(result.unwrap().unwrap().result.is_none());
                    let result = runbox
                        .run_next_process_slice()
                        .unwrap()
                        .unwrap()
                        .result
                        .unwrap();
                    assert_eq!(result.stdout, b"after\n");
                } else {
                    assert!(matches!(
                        result,
                        Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
                    ));
                }
            } else {
                let result = runbox.process_request(intent);
                if enough {
                    assert_eq!(result.unwrap().unwrap().stdout, b"after\n");
                } else {
                    assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
                }
            }
            assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn unsupported_bash_gzip_preserves_stdin_in_direct_and_scheduled_execution() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let mut intent = scheduled_bash("gzip; read value; echo \"$value\"");
        intent.stdin = b"remaining\n".to_vec();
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
        assert_eq!(result.stdout, b"remaining\n");
        assert_eq!(result.stdin_consumed, Some(10));
        assert!(String::from_utf8_lossy(&result.stderr).contains("not modeled"));
    }
}

#[test]
fn bash_base64_uses_file_provenance_in_direct_and_scheduled_execution() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        for (path, bytes) in [
            ("/tmp/decoy", &b"decoy"[..]),
            ("/tmp/encoded", &b"aGVsbG8="[..]),
        ] {
            runbox
                .host_mut()
                .write_file(path, bytes, false, Engine::Bash, 0)
                .unwrap();
        }
        let intent = scheduled_bash("cat /tmp/decoy | base64 -d /tmp/encoded");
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
        assert_eq!(result.stdout, b"hello");
        let sources: Vec<_> = runbox
            .host()
            .snapshot()
            .causal_edges
            .into_iter()
            .filter(|edge| edge.relation == CausalRelation::Decoded)
            .map(|edge| edge.from)
            .collect();
        assert_eq!(
            sources,
            [CausalEntity::VirtualFile {
                path: "/tmp/encoded".into()
            }]
        );
    }
}

#[test]
fn bash_cat_reads_dash_operands_in_direct_and_scheduled_execution() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        for (path, bytes) in [("/tmp/a", &b"A"[..]), ("/tmp/b", &b"B"[..])] {
            runbox
                .host_mut()
                .write_file(path, bytes, false, Engine::Bash, 0)
                .unwrap();
        }
        let mut intent = scheduled_bash("cat /tmp/a - /tmp/b -");
        intent.stdin = vec![0xff, b'\n'];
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
        assert_eq!(result.stdout, [b'A', 0xff, b'\n', b'B']);
        assert_eq!(result.stdin_consumed, Some(2));
    }
}

#[test]
fn bash_env_forwards_stdin_to_builtin_and_external_commands() {
    for (script, expected) in [
        ("env cat", &b"abc"[..]),
        ("env /usr/bin/base64", &b"YWJj\n"[..]),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
            let mut intent = scheduled_bash(script);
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
            assert_eq!(result.stdout, expected);
            assert_eq!(result.stdin_consumed, Some(3));
        }
    }
}

#[test]
fn bash_env_assignments_are_scoped_in_both_execution_modes() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox.host_mut().set_environment("KEEP", "original");
        let intent = scheduled_bash("env KEEP=temporary NEW=value env; echo \"$KEEP\"");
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
        let output = String::from_utf8(result.stdout).unwrap();
        assert!(output.lines().any(|line| line == "KEEP=temporary"));
        assert!(output.lines().any(|line| line == "NEW=value"));
        assert_eq!(output.lines().last(), Some("original"));
        assert_eq!(runbox.host().environment("NEW"), None);
    }
}

#[test]
fn nested_bash_source_files_share_the_process_memory_budget() {
    let script = "source /tmp/outer; echo after";
    let outer = b"source /tmp/inner";
    let inner = b":";
    for scheduled in [false, true] {
        for enough in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(
                    script.len() + outer.len() + inner.len() - usize::from(!enough),
                ),
                ..AnalysisLimits::default()
            });
            runbox
                .host_mut()
                .add_virtual_file("/tmp/outer", outer)
                .unwrap();
            runbox
                .host_mut()
                .add_virtual_file("/tmp/inner", inner)
                .unwrap();
            let intent = scheduled_bash(script);
            if scheduled {
                runbox.process_intent(intent).unwrap();
                let result = runbox.run_next_process_slice();
                if enough {
                    assert!(result.unwrap().unwrap().result.is_none());
                    let result = runbox
                        .run_next_process_slice()
                        .unwrap()
                        .unwrap()
                        .result
                        .unwrap();
                    assert_eq!(result.stdout, b"after\n");
                } else {
                    assert!(matches!(
                        result,
                        Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
                    ));
                }
            } else {
                let result = runbox.process_request(intent);
                if enough {
                    assert_eq!(result.unwrap().unwrap().stdout, b"after\n");
                } else {
                    assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
                }
            }
            assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn bash_script_file_and_stdin_share_memory_budget() {
    let script = b"echo first; echo second\n";
    let input = b"input";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(script.len() + input.len() - 1),
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file("/test.sh", script)
            .unwrap();
        let mut intent = scheduled_bash("");
        intent.args = vec!["/test.sh".into()];
        intent.stdin = input.to_vec();
        if scheduled {
            runbox.process_intent(intent).unwrap();
            assert!(matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
            ));
        } else {
            assert!(matches!(
                runbox.process_request(intent),
                Err(emulator_core::HostError::MemoryLimit)
            ));
        }
        assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
    }

    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(script.len() + input.len()),
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file("/test.sh", script)
        .unwrap();
    let mut intent = scheduled_bash("");
    intent.args = vec!["/test.sh".into()];
    intent.stdin = input.to_vec();
    runbox.process_intent(intent).unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox.host().memory_budget().unwrap().used(),
        script.len() + input.len()
    );
    let second = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(second.result.unwrap().stdout, b"first\nsecond\n");
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn associated_script_text_shares_the_input_memory_budget() {
    for (path, script, expected) in [
        ("/test.sh", b"echo ok\n".as_slice(), b"ok\n".as_slice()),
        (
            "/test.ps1",
            b"Write-Output ok\n".as_slice(),
            b"ok\n".as_slice(),
        ),
        ("/test.bat", b"echo ok\n".as_slice(), b"ok\r\n".as_slice()),
    ] {
        let input = b"input";
        for scheduled in [false, true] {
            for enough in [false, true] {
                let mut runbox = Runbox::new_linux(AnalysisLimits {
                    max_accounted_memory_bytes: Some(
                        script.len() + input.len() - usize::from(!enough),
                    ),
                    ..AnalysisLimits::default()
                });
                runbox.host_mut().add_virtual_file(path, script).unwrap();
                runbox
                    .host_mut()
                    .set_virtual_file_mode(path, 0o755)
                    .unwrap();
                let intent = ProcessIntent {
                    program: path.into(),
                    args: Vec::new(),
                    command_line: "associated script memory test".into(),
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
                if enough {
                    assert_eq!(result.unwrap().stdout, expected, "{path}");
                } else {
                    assert!(matches!(result, Err(true)), "{path}");
                }
                assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
            }
        }
    }
}
#[test]
fn direct_bash_subshell_children_inherit_the_scoped_environment() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox.host_mut().set_environment("TEST", "outer");
    let result = runbox
        .process_request(scheduled_bash(
            "(export TEST=inner; bash -c 'echo child:$TEST'); bash -c 'echo parent:$TEST'",
        ))
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout, b"child:inner\nparent:outer\n");
    assert_eq!(runbox.host().environment("TEST"), Some("outer"));
}
