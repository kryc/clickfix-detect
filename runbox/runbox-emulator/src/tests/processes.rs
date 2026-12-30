use super::*;

#[test]
fn msbuild_propagates_project_file_read_memory_limits() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(2048),
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file(r"C:\Temp\large.proj", &vec![b'x'; 4096])
        .unwrap();

    let result = runbox.process_request(ProcessIntent {
        program: "msbuild.exe".into(),
        args: vec![r"C:\Temp\large.proj".into()],
        command_line: r"msbuild.exe C:\Temp\large.proj".into(),
        origin: "test".into(),
        depth: 0,
        stdin: Vec::new(),
        current_directory: r"C:\Temp".into(),
        causes: Vec::new(),
    });

    assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
}

#[test]
fn cmstp_propagates_profile_file_read_memory_limits() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(2048),
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file(r"C:\Temp\large.inf", &vec![b'x'; 4096])
        .unwrap();

    let result = runbox.process_request(ProcessIntent {
        program: "cmstp.exe".into(),
        args: vec!["/s".into(), r"C:\Temp\large.inf".into()],
        command_line: r"cmstp.exe /s C:\Temp\large.inf".into(),
        origin: "test".into(),
        depth: 0,
        stdin: Vec::new(),
        current_directory: r"C:\Temp".into(),
        causes: Vec::new(),
    });

    assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
}

#[test]
fn msiexec_propagates_package_file_read_memory_limits() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(2048),
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file(r"C:\Temp\large.msi", &vec![b'x'; 4096])
        .unwrap();

    let result = runbox.process_request(ProcessIntent {
        program: "msiexec.exe".into(),
        args: vec!["/i".into(), r"C:\Temp\large.msi".into()],
        command_line: r"msiexec.exe /i C:\Temp\large.msi".into(),
        origin: "test".into(),
        depth: 0,
        stdin: Vec::new(),
        current_directory: r"C:\Temp".into(),
        causes: Vec::new(),
    });

    assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
}

#[test]
fn rundll32_propagates_pe_file_read_memory_limits() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(2048),
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file(r"C:\Temp\large.dll", &vec![b'x'; 4096])
        .unwrap();

    let result = runbox.process_request(ProcessIntent {
        program: "rundll32.exe".into(),
        args: vec![r"C:\Temp\large.dll,Entry".into()],
        command_line: r"rundll32.exe C:\Temp\large.dll,Entry".into(),
        origin: "test".into(),
        depth: 0,
        stdin: Vec::new(),
        current_directory: r"C:\Temp".into(),
        causes: Vec::new(),
    });

    assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
}

#[test]
fn certutil_propagates_decode_source_read_memory_limits() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(2048),
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file(r"C:\Temp\large.b64", &vec![b'x'; 4096])
        .unwrap();

    let result = runbox.process_request(ProcessIntent {
        program: "certutil.exe".into(),
        args: vec![
            "-decode".into(),
            r"C:\Temp\large.b64".into(),
            r"C:\Temp\decoded.bin".into(),
        ],
        command_line: r"certutil.exe -decode C:\Temp\large.b64 C:\Temp\decoded.bin".into(),
        origin: "test".into(),
        depth: 0,
        stdin: Vec::new(),
        current_directory: r"C:\Temp".into(),
        causes: Vec::new(),
    });

    assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
}

#[test]
fn regsvr32_propagates_local_scriptlet_read_memory_limits() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(2048),
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file(r"C:\Temp\large.sct", &vec![b'x'; 4096])
        .unwrap();

    let result = runbox.process_request(ProcessIntent {
        program: "regsvr32.exe".into(),
        args: vec![
            "/s".into(),
            "/n".into(),
            "/u".into(),
            r"C:\Temp\large.sct".into(),
            "scrobj.dll".into(),
        ],
        command_line: r"regsvr32.exe /s /n /u C:\Temp\large.sct scrobj.dll".into(),
        origin: "test".into(),
        depth: 0,
        stdin: Vec::new(),
        current_directory: r"C:\Temp".into(),
        causes: Vec::new(),
    });

    assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
}

#[test]
fn systemctl_propagates_unit_file_read_memory_limits() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(2048),
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file("/tmp/large.service", &vec![b'x'; 4096])
        .unwrap();

    let result = runbox.process_request(ProcessIntent {
        program: "systemctl".into(),
        args: vec!["enable".into(), "/tmp/large.service".into()],
        command_line: "systemctl enable /tmp/large.service".into(),
        origin: "test".into(),
        depth: 0,
        stdin: Vec::new(),
        current_directory: "/tmp".into(),
        causes: Vec::new(),
    });

    assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
}

#[test]
fn associated_vbscript_reclaims_cyclic_streams_between_loop_iterations() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_open_virtual_files: 1,
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file(r"C:\file.txt", b"data")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file(
            r"C:\test.vbs",
            b"Set f = CreateObject(\"Scripting.FileSystemObject\")\nFor i = 1 To 3\nSet a = Array(f.OpenTextFile(\"C:\\file.txt\", 1))\na.push a\nSet a = Nothing\nNext\nSet input = f.OpenTextFile(\"C:\\file.txt\", 1)\nWScript.Echo input.ReadAll()\ninput.Close\n",
        )
        .unwrap();
    let result = runbox
        .process_request(ProcessIntent {
            program: r"C:\test.vbs".into(),
            args: Vec::new(),
            command_line: r"C:\test.vbs".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: r"C:\".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(result.stdout_lines(), ["data"]);
}

#[test]
fn iterative_batch_for_trace_does_not_change_process_output() {
    for trace_cap in [0, 1, 100] {
        let mut runbox = Runbox::new(AnalysisLimits {
            max_cmd_native_call_depth: 0,
            max_trace_events: trace_cap,
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file(
                r"C:\test.bat",
                b"for %%A in (one two) do call :body %%A\ngoto :eof\n:body\necho %1\nexit /b\n",
            )
            .unwrap();
        let result = runbox
            .process_request(ProcessIntent {
                program: r"C:\test.bat".into(),
                args: Vec::new(),
                command_line: r"C:\test.bat".into(),
                origin: "test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: String::new(),
                causes: Vec::new(),
            })
            .unwrap()
            .unwrap();
        assert_eq!(result.stdout_lines(), ["one", "two"]);
        assert_eq!(result.exit_code, 0);
    }
}

#[test]
fn redirected_literal_batch_calls_complete_without_native_recursion() {
    for trace_cap in [0, 1, 100] {
        let mut runbox = Runbox::new(AnalysisLimits {
            max_cmd_native_call_depth: 0,
            max_trace_events: trace_cap,
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file(
                r"C:\test.bat",
                b"call :body > C:\\out.txt\necho after\ngoto :eof\n:body\necho inner\nexit /b\n",
            )
            .unwrap();
        let result = runbox
            .process_request(ProcessIntent {
                program: r"C:\test.bat".into(),
                args: Vec::new(),
                command_line: r"C:\test.bat".into(),
                origin: "test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: String::new(),
                causes: Vec::new(),
            })
            .unwrap()
            .unwrap();
        assert_eq!(result.stdout_lines(), ["after"]);
        assert_eq!(result.exit_code, 0);
        assert_eq!(
            runbox.host().virtual_file(r"C:\out.txt"),
            Some(&b"inner\r\n"[..])
        );
        assert_eq!(
            runbox.host().processes()[0].state,
            emulator_core::ProcessState::Exited(0)
        );
    }
}

#[test]
fn synchronous_batch_native_call_limit_interrupts_the_process() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_cmd_native_call_depth: 0,
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file(
            r"C:\test.bat",
            b"call :first\ngoto :eof\n:first\ncmd /c call :second\nexit /b\n:second\necho later\nexit /b\n",
        )
        .unwrap();
    let result = runbox.process_request(ProcessIntent {
        program: r"C:\test.bat".into(),
        args: Vec::new(),
        command_line: r"C:\test.bat".into(),
        origin: "test".into(),
        depth: 0,
        stdin: Vec::new(),
        current_directory: String::new(),
        causes: Vec::new(),
    });
    assert!(matches!(
        result,
        Err(emulator_core::HostError::CmdNativeCallLimit { limit: 0 })
    ));
    assert_eq!(
        runbox.host().processes()[0].state,
        emulator_core::ProcessState::Interrupted
    );
    assert!(runbox.host().snapshot().limits_reached > 0);
}

#[test]
fn draining_stops_on_resource_failure_without_discarding_queued_processes() {
    let mut runbox = Runbox::default();
    let request = |program: &str, depth| ProcessIntent {
        program: program.into(),
        args: Vec::new(),
        command_line: program.into(),
        origin: "test".into(),
        depth,
        stdin: Vec::new(),
        current_directory: String::new(),
        causes: Vec::new(),
    };
    let too_deep = runbox.host().limits().max_depth + 1;
    runbox
        .process_intent(request("first.exe", too_deep))
        .unwrap();
    runbox.process_intent(request("second.exe", 0)).unwrap();
    assert!(runbox.drain_pending_processes().is_err());
    assert_eq!(
        runbox.host().processes()[0].state,
        emulator_core::ProcessState::Interrupted
    );
    assert_eq!(
        runbox.host().processes()[1].state,
        emulator_core::ProcessState::Queued
    );
    let pending = runbox.host_mut().take_process_intents();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].program, "second.exe");
    assert_eq!(
        runbox.host().processes()[1].state,
        emulator_core::ProcessState::HandedOff
    );
}

#[test]
fn process_records_preserve_distinct_synchronous_child_identities() {
    let mut runbox = Runbox::default();
    let result = runbox
        .process_request(ProcessIntent {
            program: "cmd.exe".into(),
            args: vec!["/c".into(), "missing.exe & missing.exe".into()],
            command_line: "cmd.exe /c missing.exe & missing.exe".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: String::new(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_ne!(result.exit_code, 0);
    let records = runbox.host().processes();
    assert_eq!(records.len(), 3);
    assert_ne!(records[1].id, records[2].id);
    assert_eq!(records[1].parent, Some(records[0].id));
    assert_eq!(records[2].parent, Some(records[0].id));
    assert_eq!(records[1].state, emulator_core::ProcessState::Exited(1));
    assert_eq!(records[2].state, emulator_core::ProcessState::Exited(1));
}

#[test]
fn interrupted_synchronous_request_does_not_parent_later_requests() {
    let mut runbox = Runbox::default();
    let intent = |depth| ProcessIntent {
        program: "cmd.exe".into(),
        args: vec!["/c".into(), "echo ok".into()],
        command_line: "cmd.exe /c echo ok".into(),
        origin: "test".into(),
        depth,
        stdin: Vec::new(),
        current_directory: String::new(),
        causes: Vec::new(),
    };
    let too_deep = runbox.host().limits().max_depth + 1;
    assert!(runbox.process_request(intent(too_deep)).is_err());
    assert!(runbox.process_request(intent(0)).is_ok());
    let records = runbox.host().processes();
    assert_eq!(records[0].state, emulator_core::ProcessState::Interrupted);
    assert_eq!(records[1].parent, None);
    assert_eq!(records[1].state, emulator_core::ProcessState::Exited(0));
}
#[test]
fn process_records_track_queued_child_and_lifecycle() {
    let mut runbox = Runbox::default();
    let result = runbox
        .process_request(ProcessIntent {
            program: "cmd.exe".into(),
            args: vec!["/c".into(), "start \"title\" cmd.exe /c echo child".into()],
            command_line: "cmd.exe /c start \"title\" cmd.exe /c echo child".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: String::new(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.exit_code, 0);
    let records = runbox.host().processes();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].state, emulator_core::ProcessState::Exited(0));
    assert_eq!(records[1].parent, Some(records[0].id));
    assert_eq!(records[1].state, emulator_core::ProcessState::Queued);
    runbox.drain_pending_processes().unwrap();
    assert_eq!(
        runbox.host().processes()[1].state,
        emulator_core::ProcessState::Exited(0)
    );
}
#[test]
fn internal_command_dispatch_creates_child_process_records() {
    let mut runbox = Runbox::default();
    let result = runbox
        .process_request(ProcessIntent {
            program: "wmic.exe".into(),
            args: vec![
                "process".into(),
                "call".into(),
                "create".into(),
                "cmd.exe /c echo child".into(),
            ],
            command_line: "wmic.exe process call create cmd.exe /c echo child".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: String::new(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert!(result.stdout_lines().iter().any(|line| line == "child"));
    let records = runbox.host().processes();
    assert_eq!(records.len(), 2);
    assert_eq!(records[1].program, "cmd.exe");
    assert_eq!(records[1].parent, Some(records[0].id));
    assert_eq!(records[1].state, emulator_core::ProcessState::Exited(0));
}

#[test]
fn internal_command_dispatch_obeys_child_process_budget() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_child_processes: 1,
        ..AnalysisLimits::default()
    });
    let result = runbox.process_request(ProcessIntent {
        program: "wmic.exe".into(),
        args: vec![
            "process".into(),
            "call".into(),
            "create".into(),
            "cmd.exe /c echo child".into(),
        ],
        command_line: "wmic.exe process call create cmd.exe /c echo child".into(),
        origin: "test".into(),
        depth: 0,
        stdin: Vec::new(),
        current_directory: String::new(),
        causes: Vec::new(),
    });
    assert!(matches!(
        result,
        Err(emulator_core::HostError::ChildProcessLimit)
    ));
    assert_eq!(runbox.host().processes().len(), 1);
    assert_eq!(
        runbox.host().processes()[0].state,
        emulator_core::ProcessState::Interrupted
    );
}
#[test]
fn top_level_command_and_script_have_process_records() {
    let mut runbox = Runbox::default();
    let result = runbox
        .emulate(RunboxInput::RawCommand("cmd.exe /c missing.exe".into()))
        .unwrap();
    assert_eq!(
        result.snapshot.processes[0].state,
        emulator_core::ProcessState::Exited(1)
    );
    let records = runbox.host().processes();
    assert_eq!(records.len(), 2, "{records:?}");
    assert_eq!(records[0].program, "cmd.exe");
    assert_eq!(records[0].parent, None);
    assert_eq!(records[0].state, emulator_core::ProcessState::Exited(1));
    assert_eq!(records[1].parent, Some(records[0].id));
    assert_eq!(records[1].state, emulator_core::ProcessState::Exited(1));
    runbox
        .emulate(RunboxInput::PowerShellScript("Write-Output 'ok'".into()))
        .unwrap();
    let records = runbox.host().processes();
    assert_eq!(records[2].program, "powershell");
    assert_eq!(records[2].parent, None);
    assert_eq!(records[2].state, emulator_core::ProcessState::Exited(0));
}

#[test]
fn entry_processes_use_separate_bounded_record_budget() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_child_processes: 0,
        max_process_records: 1,
        ..AnalysisLimits::default()
    });
    runbox
        .emulate(RunboxInput::RawCommand("cmd.exe /c echo ok".into()))
        .unwrap();
    let result = runbox.emulate(RunboxInput::RawCommand("cmd.exe /c echo again".into()));
    assert!(matches!(
        result,
        Err(crate::RunboxError::Host(
            emulator_core::HostError::ProcessRecordLimit
        ))
    ));
    assert_eq!(runbox.host().processes().len(), 1);
}

#[test]
fn nested_process_record_limit_stops_execution() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_process_records: 1,
        ..AnalysisLimits::default()
    });
    let result = runbox.emulate(RunboxInput::RawCommand("cmd.exe /c missing.exe".into()));
    assert!(
        matches!(
            result,
            Err(crate::RunboxError::Cmd(cmd_emulator::CmdError::Host(
                emulator_core::HostError::ProcessRecordLimit
            )))
        ),
        "{result:?}"
    );
    assert_eq!(
        runbox.host().processes()[0].state,
        emulator_core::ProcessState::Interrupted
    );
}
#[test]
fn background_dispatch_failure_does_not_interrupt_completed_entry_process() {
    let mut runbox = Runbox::default();
    let too_deep = runbox.host().limits().max_depth + 1;
    runbox
        .process_intent(ProcessIntent {
            program: "first.exe".into(),
            args: Vec::new(),
            command_line: "first.exe".into(),
            origin: "test".into(),
            depth: too_deep,
            stdin: Vec::new(),
            current_directory: String::new(),
            causes: Vec::new(),
        })
        .unwrap();
    assert!(runbox
        .emulate(RunboxInput::RawCommand("cmd.exe /c echo ok".into()))
        .is_err());
    let records = runbox.host().processes();
    assert_eq!(records[0].state, emulator_core::ProcessState::Interrupted);
    assert_eq!(records[1].state, emulator_core::ProcessState::Exited(0));
}
#[test]
fn queued_processes_can_be_dispatched_one_at_a_time_in_fifo_order() {
    let mut runbox = Runbox::default();
    for program in ["first.exe", "second.exe"] {
        runbox
            .process_intent(ProcessIntent {
                program: program.into(),
                args: Vec::new(),
                command_line: program.into(),
                origin: "test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: "C:\\Temp".into(),
                causes: Vec::new(),
            })
            .unwrap();
    }
    assert!(runbox.run_next_process().unwrap());
    assert_eq!(runbox.host().processes()[0].origin, "test");
    assert_eq!(runbox.host().processes()[0].current_directory, "C:\\Temp");
    assert_eq!(
        runbox.host().processes()[0].state,
        emulator_core::ProcessState::Exited(1)
    );
    assert_eq!(
        runbox.host().processes()[1].state,
        emulator_core::ProcessState::Queued
    );
    assert!(runbox.run_next_process().unwrap());
    assert_eq!(
        runbox.host().processes()[1].state,
        emulator_core::ProcessState::Exited(1)
    );
    assert!(!runbox.run_next_process().unwrap());
}
