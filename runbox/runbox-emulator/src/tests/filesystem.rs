use super::*;

#[test]
fn runbox_host_forwards_reserved_file_handle_reads() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(5),
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file(r"C:\a", b"abcde")
        .unwrap();
    let handle = runbox
        .host_mut()
        .open_virtual_file_read(r"C:\a")
        .unwrap()
        .unwrap();
    let (bytes, reservation) = Host::read_virtual_file_handle_reserved(&mut runbox, handle, 3)
        .unwrap()
        .unwrap();
    assert_eq!(bytes, b"abc");
    assert_eq!(
        runbox.host().memory_budget().unwrap().used(),
        bytes.capacity()
    );
    drop(bytes);
    drop(reservation);
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);

    let lease =
        Host::lease_virtual_file_read_write(&mut runbox, r"C:\a", false, false, Engine::Runbox, 0)
            .unwrap()
            .unwrap();
    let (bytes, reservation) =
        Host::read_virtual_file_write_handle_reserved(&mut runbox, lease.handle(), 3)
            .unwrap()
            .unwrap();
    assert_eq!(bytes, b"abc");
    assert_eq!(
        runbox.host().memory_budget().unwrap().used(),
        bytes.capacity()
    );
    drop(bytes);
    drop(reservation);
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn runbox_host_forwards_reserved_path_reads() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(5),
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file(r"C:\a", b"abcde")
        .unwrap();
    let (bytes, reservation) = Host::try_read_file_reserved(&mut runbox, r"C:\a", Engine::Cmd, 0)
        .unwrap()
        .unwrap();
    assert_eq!(bytes, b"abcde");
    assert_eq!(
        runbox.host().memory_budget().unwrap().used(),
        bytes.capacity()
    );
    drop(bytes);
    drop(reservation);
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn powershell_file_stream_reader_runs_in_direct_and_scheduled_dispatch() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(256),
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file(r"C:\input", b"ABC")
            .unwrap();
        let command = r"$s = [IO.FileStream]::new('C:\input', 3, 1); $r = [IO.StreamReader]::new($s); $r.ReadToEnd()";
        let intent = ProcessIntent {
            program: "powershell".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell stream reader".into(),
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
        assert_eq!(result.stdout_lines(), ["ABC"]);
        assert_eq!(result.exit_code, 0);
        assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn powershell_file_paths_preserve_unc_share_identity() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_directory(r"\\Server\Share\Folder")
            .unwrap();
        let command = r"[IO.File]::WriteAllText('\\Server\Share\Folder\..\Note.txt', 'data')";
        let intent = ProcessIntent {
            program: "powershell".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell UNC path test".into(),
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
            runbox.host().virtual_file(r"\\server\share\note.txt"),
            Some(&b"data"[..])
        );
        assert_eq!(runbox.host().virtual_file(r"\server\share\note.txt"), None);
    }
}

#[test]
fn powershell_file_paths_resolve_windows_dot_components() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_directory(r"C:\Temp\Folder")
            .unwrap();
        let command = r"[IO.File]::WriteAllText('C:\Temp\Folder\..\Note.txt', 'data')";
        let intent = ProcessIntent {
            program: "powershell".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell Windows path test".into(),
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
            runbox.host().virtual_file(r"C:\Temp\Note.txt"),
            Some(&b"data"[..])
        );
        assert_eq!(
            runbox.host().virtual_file_display_path(r"C:\Temp\Note.txt"),
            Some(r"C:\Temp\Note.txt")
        );
    }
}

#[test]
fn powershell_recursive_copy_rejects_missing_parent_through_dispatch() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/tree/file", b"before")
            .unwrap();
        let command =
            "Copy-Item '/tmp/missing/../tree' '/tmp/copied' -Recurse; Write-Output 'continued'";
        let intent = ProcessIntent {
            program: "powershell".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell Copy-Item test".into(),
            origin: "test".into(),
            depth: 1,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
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
        assert!(String::from_utf8_lossy(&result.stderr).contains("not found"));
        assert!(String::from_utf8_lossy(&result.stdout).contains("continued"));
        assert_eq!(
            runbox.host().virtual_file("/tmp/tree/file"),
            Some(&b"before"[..])
        );
        assert!(runbox.host().virtual_file("/tmp/copied/file").is_none());
    }
}

#[test]
fn powershell_content_missing_parent_is_nonterminating_through_dispatch() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/data", b"before")
            .unwrap();
        let command = "Set-Content '/tmp/missing/../data' 'changed'; Write-Output 'continued'";
        let intent = ProcessIntent {
            program: "powershell".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell Set-Content test".into(),
            origin: "test".into(),
            depth: 1,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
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
        assert!(String::from_utf8_lossy(&result.stderr).contains("path not found"));
        assert!(String::from_utf8_lossy(&result.stdout).contains("continued"));
        assert_eq!(
            runbox.host().virtual_file("/tmp/data"),
            Some(&b"before"[..])
        );
    }
}

#[test]
fn powershell_clear_content_denied_write_is_nonterminating_through_dispatch() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/file", b"before")
            .unwrap();
        runbox
            .host_mut()
            .set_virtual_file_mode("/tmp/file", 0o400)
            .unwrap();
        let command = "Clear-Content '/tmp/file'; Write-Output 'continued'";
        let intent = ProcessIntent {
            program: "powershell".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell Clear-Content test".into(),
            origin: "test".into(),
            depth: 1,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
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
        assert!(String::from_utf8_lossy(&result.stderr).contains("access denied"));
        assert!(String::from_utf8_lossy(&result.stdout).contains("continued"));
        assert_eq!(
            runbox.host().virtual_file("/tmp/file"),
            Some(b"before".as_slice())
        );
    }
}

#[test]
fn powershell_clear_content_does_not_create_missing_files_through_dispatch() {
    for (macos, scheduled) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut runbox = if macos {
            Runbox::new_macos(AnalysisLimits::default())
        } else {
            Runbox::new_linux(AnalysisLimits::default())
        };
        let intent = ProcessIntent {
            program: "powershell".into(),
            args: vec!["-Command".into(), "Clear-Content '/tmp/missing'".into()],
            command_line: "powershell -Command Clear-Content '/tmp/missing'".into(),
            origin: "test".into(),
            depth: 1,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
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
        assert!(String::from_utf8_lossy(&result.stderr).contains("path not found"));
        assert_eq!(runbox.host().virtual_file("/tmp/missing"), None);
    }
}

#[test]
fn powershell_temporary_files_use_posix_tmpdir_through_dispatch() {
    for (macos, scheduled) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut runbox = if macos {
            Runbox::new_macos(AnalysisLimits::default())
        } else {
            Runbox::new_linux(AnalysisLimits::default())
        };
        runbox.host_mut().set_environment("TMPDIR", "/tmp/custom");
        runbox
            .host_mut()
            .add_virtual_file("/tmp/custom/emulator-0001.tmp", b"preserve")
            .unwrap();
        runbox
            .host_mut()
            .add_virtual_directory("/tmp/custom/emulator-0002.tmp")
            .unwrap();
        let intent = ProcessIntent {
            program: "powershell".into(),
            args: vec!["-Command".into(), "New-TemporaryFile".into()],
            command_line: "powershell -Command New-TemporaryFile".into(),
            origin: "test".into(),
            depth: 1,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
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
            runbox.host().virtual_file("/tmp/custom/emulator-0003.tmp"),
            Some(b"".as_slice())
        );
        assert_eq!(
            runbox.host().virtual_file("/tmp/custom/emulator-0001.tmp"),
            Some(b"preserve".as_slice())
        );
        assert!(runbox
            .host()
            .directory_exists("/tmp/custom/emulator-0002.tmp"));
    }
}

#[test]
fn legacy_move_retains_closed_destination_through_host_and_scheduler() {
    struct MoveTask {
        should_succeed: bool,
    }
    impl emulator_core::CooperativeTask for MoveTask {
        fn step(
            &mut self,
            host: &mut dyn Host,
        ) -> Result<Option<ProcessResult>, emulator_core::HostError> {
            assert_eq!(
                host.finish_file_move("/tmp/source", "/tmp/destination", Engine::Runbox, 0),
                self.should_succeed
            );
            Ok(Some(ProcessResult::default()))
        }
    }

    for scheduled in [false, true] {
        for exhausted in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_total_evidence_bytes: if exhausted { 3 } else { 4 },
                ..AnalysisLimits::default()
            });
            for path in ["/tmp/source", "/tmp/destination"] {
                runbox.host_mut().add_virtual_file(path, b"new").unwrap();
            }
            if scheduled {
                runbox
                    .schedule_task(
                        scheduled_bash("virtual move test"),
                        MoveTask {
                            should_succeed: !exhausted,
                        },
                    )
                    .unwrap();
                assert!(runbox
                    .run_next_process_slice()
                    .unwrap()
                    .unwrap()
                    .result
                    .is_some());
            } else {
                assert_eq!(
                    runbox.finish_file_move("/tmp/source", "/tmp/destination", Engine::Runbox, 0),
                    !exhausted
                );
            }
            assert_eq!(
                runbox.host().displaced_file_content(1).unwrap(),
                Some(b"new".to_vec())
            );
            assert_eq!(
                runbox.host().displaced_files()[0].move_completed,
                !exhausted
            );
            assert_eq!(
                runbox.host().virtual_file("/tmp/source"),
                exhausted.then_some(b"new".as_slice())
            );
        }
    }
}

#[test]
fn legacy_move_rejects_missing_parents_through_host_and_scheduler() {
    struct MoveTask;
    impl emulator_core::CooperativeTask for MoveTask {
        fn step(
            &mut self,
            host: &mut dyn Host,
        ) -> Result<Option<ProcessResult>, emulator_core::HostError> {
            assert!(!host.finish_file_move(
                "/tmp/missing/../source",
                "/tmp/destination",
                Engine::Runbox,
                0,
            ));
            Ok(Some(ProcessResult::default()))
        }
    }

    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/source", b"evidence")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file("/tmp/destination", b"evidence")
        .unwrap();
    assert!(!runbox.finish_file_move(
        "/tmp/source",
        "/tmp/missing/../destination",
        Engine::Runbox,
        0,
    ));
    runbox
        .schedule_task(scheduled_bash("virtual move test"), MoveTask)
        .unwrap();
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_some());
    assert_eq!(
        runbox.host().virtual_file("/tmp/source"),
        Some(&b"evidence"[..])
    );
    assert_eq!(
        runbox.host().virtual_file("/tmp/destination"),
        Some(&b"evidence"[..])
    );
}

#[test]
fn host_hard_links_obey_posix_parent_search_permission() {
    for mut runbox in [
        Runbox::new_linux(AnalysisLimits::default()),
        Runbox::new_macos(AnalysisLimits::default()),
    ] {
        runbox
            .host_mut()
            .add_virtual_file("/tmp/source", b"x")
            .unwrap();
        runbox
            .host_mut()
            .add_virtual_file("/tmp/private/existing", b"x")
            .unwrap();
        runbox
            .host_mut()
            .set_virtual_directory_mode("/tmp/private", 0o600)
            .unwrap();
        for (source, destination) in [
            ("/tmp/private/missing", "/tmp/link"),
            ("/tmp/source", "/tmp/private/existing"),
        ] {
            assert!(matches!(
                runbox.create_hard_link(source, destination, Engine::Runbox, 0),
                Err(emulator_core::HostError::AccessDenied)
            ));
        }
    }
}

#[test]
fn host_directory_attribute_updates_obey_posix_parent_search_permission() {
    for mut runbox in [
        Runbox::new_linux(AnalysisLimits::default()),
        Runbox::new_macos(AnalysisLimits::default()),
    ] {
        runbox
            .host_mut()
            .add_virtual_directory("/tmp/private/nested")
            .unwrap();
        runbox
            .host_mut()
            .set_virtual_directory_mode("/tmp/private", 0o600)
            .unwrap();
        assert!(matches!(
            runbox.set_directory_attributes(
                "/tmp/private/nested",
                emulator_core::VirtualDirectoryAttributes {
                    hidden: true,
                    ..Default::default()
                },
                Engine::Runbox,
                0,
            ),
            Err(emulator_core::HostError::AccessDenied)
        ));
    }
}

#[test]
fn host_file_attribute_updates_obey_posix_directory_search_permission() {
    for mut runbox in [
        Runbox::new_linux(AnalysisLimits::default()),
        Runbox::new_macos(AnalysisLimits::default()),
    ] {
        runbox
            .host_mut()
            .add_virtual_file("/tmp/private/file", b"data")
            .unwrap();
        runbox
            .host_mut()
            .set_virtual_directory_mode("/tmp/private", 0o600)
            .unwrap();
        assert!(matches!(
            runbox.set_file_attributes(
                "/tmp/private/file",
                emulator_core::VirtualFileAttributes {
                    hidden: true,
                    ..Default::default()
                },
                Engine::Runbox,
                0,
            ),
            Err(emulator_core::HostError::AccessDenied)
        ));
    }
}

#[test]
fn powershell_file_launch_reports_unreadable_script() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/no-read.ps1", b"Write-Output ran")
        .unwrap();
    runbox
        .host_mut()
        .set_virtual_file_mode("/tmp/no-read.ps1", 0)
        .unwrap();
    let result = runbox
        .process_request(ProcessIntent {
            program: "powershell".into(),
            args: vec!["-File".into(), "/tmp/no-read.ps1".into()],
            command_line: "powershell -File /tmp/no-read.ps1".into(),
            origin: "test".into(),
            depth: 1,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(result
        .stderr_lines()
        .iter()
        .any(|line| line.contains("cannot read file")));
    assert!(result.stdout.is_empty());
}

#[test]
fn bash_launch_errors_return_failure_in_direct_and_scheduled_processes() {
    use emulator_core::ProcessState;

    for (args, expected_code, diagnostic) in [
        (vec!["missing.sh"], 127, "No such file or directory"),
        (vec!["-c"], 2, "option requires an argument"),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
            let mut intent = scheduled_bash("");
            intent.args = args.iter().map(|arg| (*arg).into()).collect();
            let result = if scheduled {
                runbox.process_intent(intent).unwrap();
                let slice = runbox.run_next_process_slice().unwrap().unwrap();
                assert_eq!(
                    runbox.host().processes()[0].state,
                    ProcessState::Exited(expected_code)
                );
                slice.result.unwrap()
            } else {
                runbox.process_request(intent).unwrap().unwrap()
            };
            assert_eq!(result.exit_code, expected_code, "{args:?}, {scheduled}");
            assert!(
                result
                    .stderr_lines()
                    .iter()
                    .any(|line| line.contains(diagnostic)),
                "{args:?}, {scheduled}: {:?}",
                result.stderr_lines()
            );
        }
    }
}

#[test]
fn unreadable_shell_scripts_report_permission_failure() {
    for mut runbox in [
        Runbox::new_linux(AnalysisLimits::default()),
        Runbox::new_macos(AnalysisLimits::default()),
    ] {
        runbox
            .host_mut()
            .add_virtual_file("/tmp/no-read.sh", b"echo ran > /tmp/ran")
            .unwrap();
        runbox
            .host_mut()
            .set_virtual_file_mode("/tmp/no-read.sh", 0o100)
            .unwrap();
        for (program, args) in [
            ("/tmp/no-read.sh", vec![]),
            ("bash", vec!["/tmp/no-read.sh".into()]),
        ] {
            let result = runbox
                .process_request(ProcessIntent {
                    program: program.into(),
                    args,
                    command_line: program.into(),
                    origin: "test".into(),
                    depth: 1,
                    stdin: Vec::new(),
                    current_directory: "/tmp".into(),
                    causes: Vec::new(),
                })
                .unwrap()
                .unwrap();
            assert_ne!(result.exit_code, 0, "{program}");
            assert!(
                result
                    .stderr_lines()
                    .iter()
                    .any(|line| line.contains("Permission denied")),
                "{program}: {:?}",
                result.stderr_lines()
            );
            assert!(runbox.host().virtual_file("/tmp/ran").is_none());
        }
    }
}

#[test]
fn posix_relative_launches_check_search_before_parent_components() {
    for mut runbox in [
        Runbox::new_linux(AnalysisLimits::default()),
        Runbox::new_macos(AnalysisLimits::default()),
    ] {
        runbox
            .host_mut()
            .add_virtual_directory("/tmp/locked")
            .unwrap();
        runbox
            .host_mut()
            .add_virtual_file("/tmp/tool.sh", b"echo ran > /tmp/ran")
            .unwrap();
        runbox
            .host_mut()
            .set_virtual_file_mode("/tmp/tool.sh", 0o700)
            .unwrap();
        runbox
            .host_mut()
            .set_virtual_directory_mode("/tmp/locked", 0o400)
            .unwrap();
        for program in ["locked/../tool.sh", "locked/../bash", "bash"] {
            for scheduled in [false, true] {
                let mut intent = scheduled_bash("");
                intent.program = program.into();
                intent.args = match program {
                    "bash" => vec!["locked/../tool.sh".into()],
                    "locked/../bash" => vec!["-c".into(), "echo ran > /tmp/ran".into()],
                    _ => Vec::new(),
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
                assert_eq!(result.exit_code, 126, "{program}, {scheduled}");
                assert!(result
                    .stderr_lines()
                    .iter()
                    .any(|line| line.contains("Permission denied")));
                assert!(runbox.host().virtual_file("/tmp/ran").is_none());
            }
        }
        runbox
            .host_mut()
            .set_virtual_directory_mode("/tmp/locked", 0o700)
            .unwrap();
        let mut allowed = scheduled_bash("");
        allowed.args = vec!["locked/../tool.sh".into()];
        assert_eq!(
            runbox.process_request(allowed).unwrap().unwrap().exit_code,
            0
        );
        assert_eq!(runbox.host().virtual_file("/tmp/ran"), Some(&b"ran\n"[..]));
    }
}

#[test]
fn posix_explicit_launch_checks_search_permission_even_when_file_is_missing() {
    for mut runbox in [
        Runbox::new_linux(AnalysisLimits::default()),
        Runbox::new_macos(AnalysisLimits::default()),
    ] {
        runbox
            .host_mut()
            .add_virtual_directory("/tmp/locked")
            .unwrap();
        runbox
            .host_mut()
            .set_virtual_directory_mode("/tmp/locked", 0o400)
            .unwrap();
        for program in ["/tmp/locked/bash", "locked/bash"] {
            for scheduled in [false, true] {
                let mut intent = scheduled_bash("echo ran > /tmp/ran");
                intent.program = program.into();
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
                assert_eq!(result.exit_code, 126, "{program}, {scheduled}");
                assert!(
                    result
                        .stderr_lines()
                        .iter()
                        .any(|line| line.contains("Permission denied")),
                    "{program}, {scheduled}: {:?}",
                    result.stderr_lines()
                );
                assert!(runbox.host().virtual_file("/tmp/ran").is_none());
            }
        }
    }
}

#[test]
fn posix_direct_execution_requires_owner_execute_permission() {
    for mut runbox in [
        Runbox::new_linux(AnalysisLimits::default()),
        Runbox::new_macos(AnalysisLimits::default()),
    ] {
        runbox
            .host_mut()
            .add_virtual_file("/tmp/tool.sh", b"echo ran > /tmp/ran")
            .unwrap();
        runbox
            .host_mut()
            .set_virtual_file_mode("/tmp/tool.sh", 0o600)
            .unwrap();
        let intent = |program: &str, args: Vec<String>| ProcessIntent {
            program: program.into(),
            args,
            command_line: program.into(),
            origin: "test".into(),
            depth: 1,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        };
        let denied = runbox
            .process_request(intent("/tmp/tool.sh", vec![]))
            .unwrap()
            .unwrap();
        assert_eq!(denied.exit_code, 126);
        assert!(denied
            .stderr_lines()
            .iter()
            .any(|line| line.contains("Permission denied")));
        assert!(runbox.host().virtual_file("/tmp/ran").is_none());
        let interpreted = runbox
            .process_request(intent("bash", vec!["/tmp/tool.sh".into()]))
            .unwrap()
            .unwrap();
        assert_eq!(interpreted.exit_code, 0);
        assert_eq!(runbox.host().virtual_file("/tmp/ran"), Some(&b"ran\n"[..]));
        assert!(runbox.host_mut().remove_virtual_file("/tmp/ran"));
        runbox
            .host_mut()
            .set_virtual_file_mode("/tmp/tool.sh", 0o700)
            .unwrap();
        let allowed = runbox
            .process_request(intent("/tmp/tool.sh", vec![]))
            .unwrap()
            .unwrap();
        assert_eq!(allowed.exit_code, 0);
        assert_eq!(runbox.host().virtual_file("/tmp/ran"), Some(&b"ran\n"[..]));
    }
}

#[test]
fn posix_redirections_do_not_write_through_missing_parent_components() {
    for scheduled in [false, true] {
        for script in [
            "printf changed > /tmp/missing/../data",
            "{ printf changed; } | cat > /tmp/missing/../data",
        ] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
            runbox
                .host_mut()
                .add_virtual_file("/tmp/data", b"evidence")
                .unwrap();
            assert!(matches!(
                runbox
                    .host_mut()
                    .add_virtual_file("/tmp/missing/../data", b"changed"),
                Err(emulator_core::HostError::NotFound)
            ));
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
            assert_ne!(result.exit_code, 0, "{script}");
            assert!(
                String::from_utf8_lossy(&result.stderr).contains("No such file or directory"),
                "{script}: {:?}",
                result.stderr_lines()
            );
            assert_eq!(
                runbox.host().virtual_file("/tmp/data"),
                Some(&b"evidence"[..])
            );
        }
    }
}

#[test]
fn posix_listing_commands_do_not_skip_missing_parent_components() {
    for scheduled in [false, true] {
        for script in ["ls /tmp/missing/../tree", "find /tmp/missing/../tree"] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
            runbox
                .host_mut()
                .add_virtual_file("/tmp/tree/file", b"evidence")
                .unwrap();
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
            assert_ne!(result.exit_code, 0, "{script}");
            assert!(result.stdout.is_empty(), "{script}");
            assert!(String::from_utf8_lossy(&result.stderr).contains("No such file or directory"));
            assert_eq!(
                runbox.host().virtual_file("/tmp/tree/file"),
                Some(&b"evidence"[..])
            );
        }
    }
}

#[test]
fn posix_mkdir_respects_missing_parent_components() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let intent = scheduled_bash("mkdir /tmp/missing/../fresh");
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
        assert_ne!(result.exit_code, 0);
        assert!(String::from_utf8_lossy(&result.stderr).contains("No such file or directory"));
        assert!(!runbox.host().directory_exists("/tmp/fresh"));

        let result = runbox
            .process_request(scheduled_bash("mkdir -p /tmp/missing/../fresh"))
            .unwrap()
            .unwrap();
        assert_eq!(result.exit_code, 0);
        assert!(runbox.host().directory_exists("/tmp/missing"));
        assert!(runbox.host().directory_exists("/tmp/fresh"));
    }
}

#[test]
fn posix_rm_does_not_remove_directory_through_missing_parent_components() {
    for scheduled in [false, true] {
        for (flag, expected) in [("-r", 1), ("-rf", 0)] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
            runbox
                .host_mut()
                .add_virtual_file("/tmp/tree/file", b"evidence")
                .unwrap();
            let intent = scheduled_bash(&format!("rm {flag} /tmp/missing/../tree"));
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
            assert_eq!(result.exit_code, expected, "{flag}");
            assert_eq!(
                runbox.host().virtual_file("/tmp/tree/file"),
                Some(&b"evidence"[..])
            );
        }
    }
}

#[test]
fn posix_touch_checks_metadata_through_missing_parent_components() {
    for scheduled in [false, true] {
        for (script, expected) in [
            ("touch -c /tmp/missing/../data", 0),
            ("touch -r /tmp/missing/../data /tmp/other", 1),
        ] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
            runbox
                .host_mut()
                .add_virtual_file("/tmp/data", b"data")
                .unwrap();
            runbox
                .host_mut()
                .add_virtual_file("/tmp/other", b"other")
                .unwrap();
            let before = runbox.host().virtual_file_timestamps("/tmp/other");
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
            assert_eq!(result.exit_code, expected, "{script}");
            assert_eq!(runbox.host().virtual_file_timestamps("/tmp/other"), before);
        }
    }
}

#[test]
fn posix_touch_does_not_update_metadata_through_missing_parent_components() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/data", b"evidence")
            .unwrap();
        let before = runbox.host().virtual_file_timestamps("/tmp/data");
        let intent = scheduled_bash("touch -t 200001010000 /tmp/missing/../data");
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
        assert_ne!(result.exit_code, 0);
        assert!(String::from_utf8_lossy(&result.stderr).contains("No such file or directory"));
        assert_eq!(runbox.host().virtual_file_timestamps("/tmp/data"), before);
    }
}

#[test]
fn posix_external_utilities_check_search_before_parent_components() {
    for (mut runbox, programs) in [
        (
            Runbox::new_linux(AnalysisLimits::default()),
            vec!["base64", "chmod", "crontab", "ls", "find"],
        ),
        (
            Runbox::new_macos(AnalysisLimits::default()),
            vec!["base64", "chmod"],
        ),
    ] {
        runbox
            .host_mut()
            .add_virtual_directory("/tmp/locked")
            .unwrap();
        runbox
            .host_mut()
            .add_virtual_file("/tmp/data", b"evidence")
            .unwrap();
        runbox
            .host_mut()
            .set_virtual_directory_mode("/tmp/locked", 0o400)
            .unwrap();
        for program in programs {
            let mut args = vec!["locked/../data".into()];
            if program == "chmod" {
                args.insert(0, "600".into());
            }
            let result = runbox
                .process_request(ProcessIntent {
                    program: program.into(),
                    args,
                    command_line: program.into(),
                    origin: "test".into(),
                    depth: 0,
                    stdin: b"unread".to_vec(),
                    current_directory: "/tmp".into(),
                    causes: Vec::new(),
                })
                .unwrap()
                .unwrap();
            assert_ne!(result.exit_code, 0, "{program}");
            assert!(
                result
                    .stderr_lines()
                    .iter()
                    .any(|line| line.contains("Permission denied")),
                "{program}: {:?}",
                result.stderr_lines()
            );
            assert_eq!(result.stdin_consumed, Some(0), "{program}");
            assert_eq!(
                runbox.host().virtual_file("/tmp/data"),
                Some(&b"evidence"[..])
            );
            assert_eq!(runbox.host().virtual_file_mode("/tmp/data"), Some(0o644));
        }
        runbox
            .host_mut()
            .set_virtual_directory_mode("/tmp/locked", 0o700)
            .unwrap();
        let mut allowed = scheduled_bash("");
        allowed.program = "base64".into();
        allowed.args = vec!["locked/../data".into()];
        let result = runbox.process_request(allowed).unwrap().unwrap();
        assert_eq!(result.exit_code, 0);
        assert_eq!(result.stdout_lines(), ["ZXZpZGVuY2U="]);
    }
}

#[test]
fn posix_external_chmod_reports_denied_operands_and_continues() {
    for mut runbox in [
        Runbox::new_linux(AnalysisLimits::default()),
        Runbox::new_macos(AnalysisLimits::default()),
    ] {
        runbox
            .host_mut()
            .add_virtual_file("/tmp/private/file", b"private")
            .unwrap();
        runbox
            .host_mut()
            .add_virtual_file("/tmp/public", b"public")
            .unwrap();
        runbox
            .host_mut()
            .set_virtual_directory_mode("/tmp/private", 0o400)
            .unwrap();
        let result = runbox
            .process_request(ProcessIntent {
                program: "/usr/bin/chmod".into(),
                args: vec![
                    "600".into(),
                    "/tmp/private/file".into(),
                    "/tmp/public".into(),
                ],
                command_line: "chmod 600 /tmp/private/file /tmp/public".into(),
                origin: "test".into(),
                depth: 0,
                stdin: b"unread".to_vec(),
                current_directory: "/tmp".into(),
                causes: Vec::new(),
            })
            .unwrap()
            .unwrap();
        assert_eq!(result.exit_code, 1);
        assert_eq!(result.stdin_consumed, Some(0));
        assert_eq!(
            result.stderr_lines(),
            ["chmod: /tmp/private/file: Permission denied"]
        );
        assert_eq!(
            runbox.host().virtual_file_mode("/tmp/private/file"),
            Some(0o644)
        );
        assert_eq!(runbox.host().virtual_file_mode("/tmp/public"), Some(0o600));
    }
}

#[test]
fn posix_chmod_updates_modes_and_reports_errors_on_both_platforms() {
    for mut runbox in [
        Runbox::new_linux(AnalysisLimits::default()),
        Runbox::new_macos(AnalysisLimits::default()),
    ] {
        runbox
            .host_mut()
            .add_virtual_file("/tmp/tool", b"script")
            .unwrap();
        let request = |args: &[&str]| ProcessIntent {
            program: "chmod".into(),
            args: args.iter().map(|arg| (*arg).into()).collect(),
            command_line: format!("chmod {}", args.join(" ")),
            origin: "test".into(),
            depth: 1,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        };
        assert_eq!(
            runbox
                .process_request(request(&["750", "tool"]))
                .unwrap()
                .unwrap()
                .exit_code,
            0
        );
        assert_eq!(runbox.host().virtual_file_mode("/tmp/tool"), Some(0o750));
        assert_eq!(
            runbox
                .process_request(request(&["a-x", "tool"]))
                .unwrap()
                .unwrap()
                .exit_code,
            0
        );
        assert_eq!(runbox.host().virtual_file_mode("/tmp/tool"), Some(0o640));
        assert!(!runbox.host().is_executable("/tmp/tool"));
        for args in [&["+x", "missing"][..], &["u+z", "tool"][..]] {
            let result = runbox.process_request(request(args)).unwrap().unwrap();
            assert_ne!(result.exit_code, 0);
            assert!(!result.stderr.is_empty());
        }
        assert!(runbox.host().virtual_file("/tmp/missing").is_none());
        let result = runbox
            .process_request(ProcessIntent {
                program: "bash".into(),
                args: vec!["-c".into(), "chmod 711 /tmp/tool".into()],
                command_line: "bash -c 'chmod 711 /tmp/tool'".into(),
                origin: "test".into(),
                depth: 1,
                stdin: Vec::new(),
                current_directory: "/tmp".into(),
                causes: Vec::new(),
            })
            .unwrap()
            .unwrap();
        assert_eq!(result.exit_code, 0);
        assert_eq!(runbox.host().virtual_file_mode("/tmp/tool"), Some(0o711));
    }
}

#[test]
fn posix_chmod_conditional_execute_on_files_and_directories() {
    for (macos, scheduled) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut runbox = if macos {
            Runbox::new_macos(AnalysisLimits::default())
        } else {
            Runbox::new_linux(AnalysisLimits::default())
        };
        runbox
            .host_mut()
            .add_virtual_file("/tmp/file", b"x")
            .unwrap();
        runbox
            .host_mut()
            .set_virtual_file_mode("/tmp/file", 0o644)
            .unwrap();
        runbox.host_mut().add_virtual_directory("/tmp/dir").unwrap();
        runbox
            .host_mut()
            .set_virtual_directory_mode("/tmp/dir", 0o600)
            .unwrap();
        let intent = ProcessIntent {
            program: "chmod".into(),
            args: vec!["a+X".into(), "/tmp/file".into(), "/tmp/dir".into()],
            command_line: "chmod a+X /tmp/file /tmp/dir".into(),
            origin: "test".into(),
            depth: 1,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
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
        assert_eq!(runbox.host().virtual_file_mode("/tmp/file"), Some(0o644));
        assert_eq!(
            runbox.host().virtual_directory_mode("/tmp/dir"),
            Some(0o711)
        );
    }
}

#[test]
fn posix_chmod_copies_symbolic_permission_classes() {
    for (macos, scheduled) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut runbox = if macos {
            Runbox::new_macos(AnalysisLimits::default())
        } else {
            Runbox::new_linux(AnalysisLimits::default())
        };
        runbox
            .host_mut()
            .add_virtual_file("/tmp/file", b"x")
            .unwrap();
        runbox
            .host_mut()
            .set_virtual_file_mode("/tmp/file", 0o740)
            .unwrap();
        let intent = ProcessIntent {
            program: "chmod".into(),
            args: vec!["g=u-w,o=g".into(), "/tmp/file".into()],
            command_line: "chmod g=u-w,o=g /tmp/file".into(),
            origin: "test".into(),
            depth: 1,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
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
        assert_eq!(runbox.host().virtual_file_mode("/tmp/file"), Some(0o755));
    }
}

#[test]
fn posix_chmod_updates_directory_modes_on_both_platforms() {
    for mut runbox in [
        Runbox::new_linux(AnalysisLimits::default()),
        Runbox::new_macos(AnalysisLimits::default()),
    ] {
        runbox.host_mut().add_virtual_directory("/tmp/dir").unwrap();
        let intent = ProcessIntent {
            program: "chmod".into(),
            args: vec!["700".into(), "dir".into()],
            command_line: "chmod 700 dir".into(),
            origin: "test".into(),
            depth: 1,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        };
        assert_eq!(
            runbox.process_request(intent).unwrap().unwrap().exit_code,
            0
        );
        assert_eq!(
            runbox.host().virtual_directory_mode("/tmp/dir"),
            Some(0o700)
        );
        let intent = ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), "chmod g+rx /tmp/dir".into()],
            command_line: "bash -c 'chmod g+rx /tmp/dir'".into(),
            origin: "test".into(),
            depth: 1,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        };
        assert_eq!(
            runbox.process_request(intent).unwrap().unwrap().exit_code,
            0
        );
        assert_eq!(
            runbox.host().virtual_directory_mode("/tmp/dir"),
            Some(0o750)
        );
    }
}

#[test]
fn attrib_updates_and_displays_virtual_file_attributes() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\work\a.txt", b"data")
        .unwrap();
    let request = |args: &[&str]| ProcessIntent {
        program: "attrib.exe".into(),
        args: args.iter().map(|arg| (*arg).into()).collect(),
        command_line: format!("attrib {}", args.join(" ")),
        origin: "test".into(),
        depth: 1,
        stdin: Vec::new(),
        current_directory: r"C:\work".into(),
        causes: Vec::new(),
    };
    let result = runbox
        .process_request(request(&["+H", "+R", "a.txt"]))
        .unwrap()
        .unwrap();
    assert_eq!(result.exit_code, 0);
    let attributes = runbox
        .host()
        .virtual_file_attributes(r"C:\work\a.txt")
        .unwrap();
    assert!(attributes.hidden && attributes.read_only);
    let trace_start = runbox.host().snapshot().trace.len();
    let result = runbox
        .process_request(request(&["a.txt"]))
        .unwrap()
        .unwrap();
    assert!(runbox.host().snapshot().trace[trace_start..]
        .iter()
        .all(|event| !event.message.contains("metadata change")));
    assert!(result
        .stdout_lines()
        .iter()
        .any(|line| line.contains('H') && line.contains('R') && line.contains(r"C:\work\a.txt")));
    let result = runbox
        .process_request(request(&["-H", "a.txt"]))
        .unwrap()
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert!(
        !runbox
            .host()
            .virtual_file_attributes(r"C:\work\a.txt")
            .unwrap()
            .hidden
    );
    assert!(
        runbox
            .host()
            .virtual_file_attributes(r"C:\work\a.txt")
            .unwrap()
            .read_only
    );
    let result = runbox
        .process_request(request(&["+H", "/L", "a.txt"]))
        .unwrap()
        .unwrap();
    assert_eq!(result.exit_code, 1);
    assert!(
        !runbox
            .host()
            .virtual_file_attributes(r"C:\work\a.txt")
            .unwrap()
            .hidden
    );
    let result = runbox
        .process_request(request(&["+H", "missing.txt"]))
        .unwrap()
        .unwrap();
    assert_eq!(result.exit_code, 1);
    assert!(!result.stderr.is_empty());
}

#[test]
fn attrib_wildcards_and_recursion_respect_directory_boundaries() {
    let mut runbox = Runbox::default();
    for path in [
        r"C:\work\a.txt",
        r"C:\work\other.bin",
        r"C:\work\child\b.TXT",
        r"C:\work-new\wrong.txt",
    ] {
        runbox.host_mut().add_virtual_file(path, b"x").unwrap();
    }
    let request = |args: &[&str]| ProcessIntent {
        program: "attrib.exe".into(),
        args: args.iter().map(|arg| (*arg).into()).collect(),
        command_line: format!("attrib {}", args.join(" ")),
        origin: "test".into(),
        depth: 1,
        stdin: Vec::new(),
        current_directory: r"C:\work".into(),
        causes: Vec::new(),
    };
    let result = runbox
        .process_request(request(&["+H", "*.txt"]))
        .unwrap()
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert!(
        runbox
            .host()
            .virtual_file_attributes(r"C:\work\a.txt")
            .unwrap()
            .hidden
    );
    assert!(
        !runbox
            .host()
            .virtual_file_attributes(r"C:\work\child\b.txt")
            .unwrap()
            .hidden
    );
    let result = runbox
        .process_request(request(&["+R", "*.txt", "/S"]))
        .unwrap()
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert!(
        runbox
            .host()
            .virtual_file_attributes(r"C:\work\a.txt")
            .unwrap()
            .read_only
    );
    assert!(
        runbox
            .host()
            .virtual_file_attributes(r"C:\work\child\b.txt")
            .unwrap()
            .read_only
    );
    assert!(
        !runbox
            .host()
            .virtual_file_attributes(r"C:\work\other.bin")
            .unwrap()
            .read_only
    );
    assert!(
        !runbox
            .host()
            .virtual_file_attributes(r"C:\work-new\wrong.txt")
            .unwrap()
            .read_only
    );
    let listing = runbox.process_request(request(&[])).unwrap().unwrap();
    assert_eq!(listing.exit_code, 0);
    assert_eq!(listing.stdout_lines().len(), 2);
    runbox
        .host_mut()
        .add_virtual_file(r"C:\work\extensionless", b"x")
        .unwrap();
    let listing = runbox.process_request(request(&["*.*"])).unwrap().unwrap();
    assert_eq!(listing.stdout_lines().len(), 3);
    let listing = runbox
        .process_request(request(&["a.txt", "*.txt"]))
        .unwrap()
        .unwrap();
    assert_eq!(listing.stdout_lines().len(), 1);
}

#[test]
fn attrib_directory_option_changes_matching_directories_only_when_requested() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .add_virtual_directory(r"C:\work\folder\child")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_directory(r"C:\work-new\wrong")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\work\folder\note.txt", b"x")
        .unwrap();
    let request = |args: &[&str]| ProcessIntent {
        program: "attrib.exe".into(),
        args: args.iter().map(|arg| (*arg).into()).collect(),
        command_line: format!("attrib {}", args.join(" ")),
        origin: "test".into(),
        depth: 1,
        stdin: Vec::new(),
        current_directory: r"C:\work".into(),
        causes: Vec::new(),
    };
    let result = runbox
        .process_request(request(&["+A", "*", "/S"]))
        .unwrap()
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert!(
        !runbox
            .host()
            .virtual_directory_attributes(r"C:\work\folder")
            .unwrap()
            .archive
    );
    let result = runbox
        .process_request(request(&["+H", "*", "/S", "/D"]))
        .unwrap()
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert!(
        runbox
            .host()
            .virtual_directory_attributes(r"C:\work\folder")
            .unwrap()
            .hidden
    );
    assert!(
        runbox
            .host()
            .virtual_directory_attributes(r"C:\work\folder\child")
            .unwrap()
            .hidden
    );
    assert!(
        runbox
            .host()
            .virtual_file_attributes(r"C:\work\folder\note.txt")
            .unwrap()
            .hidden
    );
    assert!(
        !runbox
            .host()
            .virtual_directory_attributes(r"C:\work-new\wrong")
            .unwrap()
            .hidden
    );
    let result = runbox
        .process_request(request(&["-H", "folder", "/D"]))
        .unwrap()
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert!(
        !runbox
            .host()
            .virtual_directory_attributes(r"C:\work\folder")
            .unwrap()
            .hidden
    );
}

#[test]
fn powershell_copy_and_move_preserve_empty_virtual_directories_and_attributes() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .add_virtual_directory(r"C:\src\empty")
        .unwrap();
    let attributes = emulator_core::VirtualDirectoryAttributes {
        hidden: true,
        ..Default::default()
    };
    runbox
        .host_mut()
        .set_virtual_directory_attributes(r"C:\src\empty", attributes)
        .unwrap();
    runbox
        .emulate(RunboxInput::PowerShellScript(
            r"Copy-Item 'C:\src' 'C:\copy' -Recurse".into(),
        ))
        .unwrap();
    assert_eq!(
        runbox.host().virtual_directory_attributes(r"C:\copy\empty"),
        Some(attributes)
    );
    assert!(runbox.host().directory_exists(r"C:\src\empty"));
    runbox
        .emulate(RunboxInput::PowerShellScript(
            r"Move-Item 'C:\src' 'C:\dest' -Recurse".into(),
        ))
        .unwrap();
    assert!(runbox.host().directory_exists(r"C:\dest\empty"));
    assert_eq!(
        runbox.host().virtual_directory_attributes(r"C:\dest\empty"),
        Some(attributes)
    );
    assert!(!runbox.host().directory_exists(r"C:\src"));
    assert!(!runbox.host().directory_exists(r"C:\src\empty"));
}

#[test]
fn powershell_copy_preserves_alternate_streams_through_dispatch() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\src\a", b"data")
        .unwrap();
    runbox
        .host_mut()
        .set_alternate_stream(
            r"C:\src\a",
            "Zone.Identifier",
            b"stream",
            emulator_core::Engine::Runbox,
            0,
        )
        .unwrap();
    runbox
        .emulate(RunboxInput::PowerShellScript(
            r"Copy-Item 'C:\src' 'C:\dest' -Recurse".into(),
        ))
        .unwrap();
    assert_eq!(
        runbox
            .host_mut()
            .read_alternate_stream(r"C:\dest\a", "zone.identifier")
            .unwrap(),
        Some(b"stream".to_vec())
    );
}

#[test]
fn powershell_move_preserves_directory_streams_through_dispatch() {
    let mut runbox = Runbox::default();
    runbox.host_mut().add_virtual_directory(r"C:\src").unwrap();
    runbox
        .host_mut()
        .set_alternate_stream(
            r"C:\src",
            "name",
            b"stream",
            emulator_core::Engine::Runbox,
            0,
        )
        .unwrap();
    runbox
        .emulate(RunboxInput::PowerShellScript(
            r"Move-Item 'C:\src' 'C:\dest' -Recurse".into(),
        ))
        .unwrap();
    assert_eq!(
        runbox
            .host_mut()
            .read_alternate_stream(r"C:\dest", "name")
            .unwrap(),
        Some(b"stream".to_vec())
    );
    assert!(!runbox.host().directory_exists(r"C:\src"));
}

#[test]
fn powershell_renames_directories_through_dispatch() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\src\file", b"data")
        .unwrap();
    runbox
        .emulate(RunboxInput::PowerShellScript(
            r"Rename-Item 'C:\src' 'dest'".into(),
        ))
        .unwrap();
    assert_eq!(
        runbox.host().virtual_file(r"C:\dest\file"),
        Some(&b"data"[..])
    );
    assert!(!runbox.host().directory_exists(r"C:\src"));
}

#[test]
fn powershell_moves_streamed_directory_tree_at_full_capacity() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_virtual_volume_bytes: 10,
        max_total_virtual_file_bytes: 10,
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_directory(r"C:\source\nested")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\source\nested\file", b"data")
        .unwrap();
    runbox
        .host_mut()
        .set_alternate_stream(r"C:\source", "name", b"one", Engine::Runbox, 0)
        .unwrap();
    runbox
        .host_mut()
        .set_alternate_stream(r"C:\source\nested", "name", b"two", Engine::Runbox, 0)
        .unwrap();
    runbox
        .emulate(RunboxInput::PowerShellScript(
            r"Move-Item 'C:\source' 'C:\destination'".into(),
        ))
        .unwrap();
    assert!(!runbox.host().directory_exists(r"C:\source"));
    assert_eq!(
        runbox.host().virtual_file(r"C:\destination\nested\file"),
        Some(&b"data"[..])
    );
    assert_eq!(
        runbox
            .host_mut()
            .read_alternate_stream(r"C:\destination", "name")
            .unwrap(),
        Some(b"one".to_vec())
    );
    assert_eq!(
        runbox
            .host_mut()
            .read_alternate_stream(r"C:\destination\nested", "name")
            .unwrap(),
        Some(b"two".to_vec())
    );
}

#[test]
fn powershell_case_only_directory_rename_through_dispatch() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\Tree\Nested\File", b"data")
        .unwrap();
    runbox
        .emulate(RunboxInput::PowerShellScript(
            r"Rename-Item 'C:\Tree' 'TREE'".into(),
        ))
        .unwrap();
    assert_eq!(
        runbox
            .host()
            .virtual_file_display_path(r"C:\tree\nested\file"),
        Some(r"C:\TREE\Nested\File")
    );
}

#[test]
fn powershell_copy_preserves_virtual_file_attributes() {
    let mut runbox = Runbox::default();
    let attributes = emulator_core::VirtualFileAttributes {
        hidden: true,
        archive: true,
        ..Default::default()
    };
    runbox
        .host_mut()
        .add_virtual_file(r"C:\src\a", b"data")
        .unwrap();
    runbox
        .host_mut()
        .set_virtual_file_attributes(r"C:\src\a", attributes)
        .unwrap();
    runbox
        .emulate(RunboxInput::PowerShellScript(
            r"Copy-Item 'C:\src' 'C:\dest' -Recurse".into(),
        ))
        .unwrap();
    assert_eq!(
        runbox.host().virtual_file(r"C:\dest\a"),
        Some(b"data".as_slice())
    );
    assert_eq!(
        runbox.host().virtual_file_attributes(r"C:\dest\a"),
        Some(attributes)
    );
    runbox
        .emulate(RunboxInput::PowerShellScript(
            r"Copy-Item 'C:\src\a' 'C:\single'".into(),
        ))
        .unwrap();
    assert_eq!(
        runbox.host().virtual_file_attributes(r"C:\single"),
        Some(attributes)
    );
}

#[test]
fn powershell_copies_preserve_posix_file_and_directory_modes() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .add_virtual_directory(r"C:\src\empty")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\src\a", b"data")
        .unwrap();
    runbox
        .host_mut()
        .set_virtual_directory_mode(r"C:\src\empty", 0o750)
        .unwrap();
    runbox
        .host_mut()
        .set_virtual_file_mode(r"C:\src\a", 0o711)
        .unwrap();
    runbox
        .emulate(RunboxInput::PowerShellScript(
            r"Copy-Item 'C:\src' 'C:\copy' -Recurse; Copy-Item 'C:\src\a' 'C:\single'".into(),
        ))
        .unwrap();
    assert_eq!(
        runbox.host().virtual_directory_mode(r"C:\copy\empty"),
        Some(0o750)
    );
    assert_eq!(runbox.host().virtual_file_mode(r"C:\copy\a"), Some(0o711));
    assert_eq!(runbox.host().virtual_file_mode(r"C:\single"), Some(0o711));
    runbox
        .emulate(RunboxInput::PowerShellScript(
            r"Move-Item 'C:\src' 'C:\moved' -Recurse".into(),
        ))
        .unwrap();
    assert_eq!(
        runbox.host().virtual_directory_mode(r"C:\moved\empty"),
        Some(0o750)
    );
    assert_eq!(runbox.host().virtual_file_mode(r"C:\moved\a"), Some(0o711));
}

#[test]
fn child_cmd_directory_listing_uses_virtual_volume_capacity() {
    let result = child_result(
        AnalysisLimits {
            max_virtual_volume_bytes: 1_000,
            ..AnalysisLimits::default()
        },
        "cmd.exe",
        &["/c", "dir"],
    );
    assert!(
        result
            .stdout_lines()
            .iter()
            .any(|line| line.contains("1,000 bytes free")),
        "{:?}",
        result.stdout
    );
}
