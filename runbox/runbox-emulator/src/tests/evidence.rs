use super::*;

#[test]
fn bash_move_retains_replaced_file_in_direct_and_scheduled_processes() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/source", b"new")
            .unwrap();
        runbox
            .host_mut()
            .add_virtual_file("/tmp/target", b"old")
            .unwrap();
        let intent = ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), "mv /tmp/source /tmp/target".into()],
            command_line: "bash -c 'mv /tmp/source /tmp/target'".into(),
            origin: "move-evidence-test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        };
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            loop {
                let slice = runbox.run_next_process_slice().unwrap().unwrap();
                if let Some(result) = slice.result {
                    break result;
                }
            }
        } else {
            runbox.process_request(intent).unwrap().unwrap()
        };
        assert_eq!(result.exit_code, 0, "scheduled: {scheduled}");
        assert_eq!(
            runbox.host().virtual_file("/tmp/target"),
            Some(b"new".as_slice())
        );
        assert_eq!(
            runbox.host().displaced_file_content(1).unwrap(),
            Some(b"old".to_vec())
        );
        assert!(runbox.host().displaced_files()[0].move_completed);
    }
}

#[test]
fn bash_move_stops_at_replacement_evidence_limit_in_direct_and_scheduled_processes() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_total_evidence_bytes: 3,
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file("/tmp/source", b"new")
            .unwrap();
        runbox
            .host_mut()
            .add_virtual_file("/tmp/target", b"old")
            .unwrap();
        let script = "mv /tmp/source /tmp/target; echo later > /tmp/later";
        let intent = ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), script.into()],
            command_line: format!("bash -c '{script}'"),
            origin: "move-evidence-limit-test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        };
        if scheduled {
            runbox.process_intent(intent).unwrap();
            loop {
                match runbox.run_next_process_slice() {
                    Err(_) => break,
                    Ok(Some(slice)) => assert!(slice.result.is_none()),
                    Ok(None) => panic!("scheduled process disappeared"),
                }
            }
        } else {
            assert!(runbox.process_request(intent).is_err());
        }
        assert_eq!(
            runbox.host().virtual_file("/tmp/source"),
            Some(b"new".as_slice())
        );
        assert_eq!(
            runbox.host().virtual_file("/tmp/target"),
            Some(b"old".as_slice())
        );
        assert!(runbox.host().virtual_file("/tmp/later").is_none());
        assert!(!runbox.host().displaced_files()[0].move_completed);
        assert_eq!(
            runbox.host().displaced_file_content(1).unwrap(),
            Some(b"old".to_vec())
        );
    }
}

#[test]
fn evidence_budget_stops_bash_before_writing_redirect_or_running_another_command() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_total_evidence_bytes: 5,
        ..AnalysisLimits::default()
    });
    let result = runbox.emulate(RunboxInput::LinuxShellScript(
        "printf aGVsbG8= | base64 -d > /tmp/decoded; echo later > /tmp/later".into(),
    ));

    assert!(matches!(
        result,
        Err(crate::RunboxError::Bash(bash_emulator::BashError::Host(
            emulator_core::HostError::EvidenceLimit
        )))
    ));
    assert_eq!(
        runbox.host().artifact_content(1).unwrap(),
        Some(b"hello".to_vec())
    );
    assert_eq!(runbox.host().virtual_file("/tmp/decoded"), Some(&b""[..]));
    assert!(runbox.host().virtual_file("/tmp/later").is_none());
}

#[test]
fn evidence_budget_stops_powershell_after_the_triggering_artifact() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_total_evidence_bytes: 5,
        ..AnalysisLimits::default()
    });
    let result = runbox.emulate(RunboxInput::PowerShellScript(
        "[Convert]::FromBase64String('aGVsbG8='); Set-Content C:\\later.txt later".into(),
    ));

    assert!(matches!(
        result,
        Err(crate::RunboxError::PowerShell(
            powershell_emulator::PowerShellError::Host(emulator_core::HostError::EvidenceLimit)
        ))
    ));
    assert_eq!(
        runbox.host().artifact_content(1).unwrap(),
        Some(b"hello".to_vec())
    );
    assert!(runbox.host().virtual_file(r"C:\later.txt").is_none());
}

#[test]
fn powershell_cannot_catch_evidence_exhaustion_and_continue() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_total_evidence_bytes: 5,
        ..AnalysisLimits::default()
    });
    let result = runbox.emulate(RunboxInput::PowerShellScript(
        "try { [Convert]::FromBase64String('aGVsbG8=') } catch { Set-Content C:\\catch.txt caught } finally { Set-Content C:\\finally.txt finished }".into(),
    ));

    assert!(matches!(
        result,
        Err(crate::RunboxError::PowerShell(
            powershell_emulator::PowerShellError::Host(emulator_core::HostError::EvidenceLimit)
        ))
    ));
    assert_eq!(
        runbox.host().artifact_content(1).unwrap(),
        Some(b"hello".to_vec())
    );
    assert!(runbox.host().virtual_file(r"C:\catch.txt").is_none());
    assert!(runbox.host().virtual_file(r"C:\finally.txt").is_none());
}

#[test]
fn synchronous_child_propagates_evidence_limit_and_keeps_causal_evidence() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_total_evidence_bytes: 5,
        ..AnalysisLimits::default()
    });
    let result = runbox.process_request(ProcessIntent {
        program: "powershell.exe".into(),
        args: vec![
            "-c".into(),
            "[Convert]::FromBase64String('aGVsbG8=')".into(),
        ],
        command_line: "powershell.exe -c [Convert]::FromBase64String('aGVsbG8=')".into(),
        origin: "test".into(),
        depth: 1,
        stdin: Vec::new(),
        current_directory: String::new(),
        causes: Vec::new(),
    });

    assert!(matches!(
        result,
        Err(emulator_core::HostError::EvidenceLimit)
    ));
    assert_eq!(
        runbox.host().artifact_content(1).unwrap(),
        Some(b"hello".to_vec())
    );
    assert!(runbox.host().snapshot().causal_edges.iter().any(|edge| {
        matches!(edge.to, emulator_core::CausalEntity::Artifact { id: 1 })
            && matches!(edge.from, emulator_core::CausalEntity::Process { .. })
    }));
    assert!(runbox.process_frames.is_empty());
}

#[test]
fn network_artifact_keeps_its_source_when_evidence_budget_fills() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_total_evidence_bytes: 5,
        ..AnalysisLimits::default()
    });
    runbox.host_mut().register_network_response(
        "GET",
        "https://example.invalid/stage.hta",
        NetworkResponse::text("hello"),
    );
    let result = runbox.emulate(RunboxInput::RawCommand(
        "mshta.exe https://example.invalid/stage.hta".into(),
    ));

    assert!(matches!(
        result,
        Err(crate::RunboxError::Host(
            emulator_core::HostError::EvidenceLimit
        ))
    ));
    assert_eq!(
        runbox.host().artifact_content(1).unwrap(),
        Some(b"hello".to_vec())
    );
    assert!(runbox.host().snapshot().causal_edges.iter().any(|edge| {
        matches!(
            edge.from,
            emulator_core::CausalEntity::NetworkActivity { id: 1 }
        ) && matches!(edge.to, emulator_core::CausalEntity::Artifact { id: 1 })
            && edge.relation == emulator_core::CausalRelation::Downloaded
    }));
}

#[test]
fn deleting_files_stops_bash_when_evidence_budget_fills() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_total_evidence_bytes: 2,
        ..AnalysisLimits::default()
    });
    runbox.host_mut().add_virtual_file("/tmp/a", b"aa").unwrap();
    runbox.host_mut().add_virtual_file("/tmp/b", b"bb").unwrap();
    let result = runbox.emulate(RunboxInput::LinuxShellScript(
        "rm /tmp/a /tmp/b; echo later > /tmp/later".into(),
    ));

    assert!(matches!(
        result,
        Err(crate::RunboxError::Bash(bash_emulator::BashError::Host(
            emulator_core::HostError::EvidenceLimit
        )))
    ));
    assert_eq!(
        runbox.host().deleted_file_content(1).unwrap(),
        Some(b"aa".to_vec())
    );
    assert!(runbox.host().virtual_file("/tmp/a").is_none());
    assert_eq!(runbox.host().virtual_file("/tmp/b"), Some(b"bb".as_slice()));
    assert!(runbox.host().virtual_file("/tmp/later").is_none());
}

#[test]
fn deleting_files_stops_cmd_when_evidence_budget_fills() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_total_evidence_bytes: 2,
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file(r"C:\evidence\a.txt", b"aa")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\evidence\b.txt", b"bb")
        .unwrap();
    let result = runbox.emulate(RunboxInput::RawCommand(
        r"cmd.exe /c del C:\evidence\*.txt & echo later>C:\later.txt".into(),
    ));

    assert!(matches!(
        result,
        Err(crate::RunboxError::Cmd(cmd_emulator::CmdError::Host(
            emulator_core::HostError::EvidenceLimit
        )))
    ));
    assert_eq!(
        runbox.host().deleted_file_content(1).unwrap(),
        Some(b"aa".to_vec())
    );
    assert!(runbox.host().virtual_file(r"C:\evidence\a.txt").is_none());
    assert_eq!(
        runbox.host().virtual_file(r"C:\evidence\b.txt"),
        Some(b"bb".as_slice())
    );
    assert!(runbox.host().virtual_file(r"C:\later.txt").is_none());
}

#[test]
fn recursive_delete_stops_powershell_when_evidence_budget_fills() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_total_evidence_bytes: 2,
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file(r"C:\evidence\a.txt", b"aa")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\evidence\b.txt", b"bb")
        .unwrap();
    let result = runbox.emulate(RunboxInput::PowerShellScript(
        r"Remove-Item C:\evidence -Recurse; Set-Content C:\later.txt later".into(),
    ));

    assert!(matches!(
        result,
        Err(crate::RunboxError::PowerShell(
            powershell_emulator::PowerShellError::Host(emulator_core::HostError::EvidenceLimit)
        ))
    ));
    assert_eq!(
        runbox.host().deleted_file_content(1).unwrap(),
        Some(b"aa".to_vec())
    );
    assert!(runbox.host().virtual_file(r"C:\evidence\a.txt").is_none());
    assert_eq!(
        runbox.host().virtual_file(r"C:\evidence\b.txt"),
        Some(b"bb".as_slice())
    );
    assert!(runbox.host().virtual_file(r"C:\later.txt").is_none());
}

#[test]
fn deleting_files_stops_windows_script_when_evidence_budget_fills() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_total_evidence_bytes: 2,
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file(r"C:\a.txt", b"aa")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\b.txt", b"bb")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file(
            r"C:\test.js",
            br#"var fso = new ActiveXObject("Scripting.FileSystemObject"); fso.DeleteFile("C:\\a.txt"); fso.DeleteFile("C:\\b.txt");"#,
        )
        .unwrap();
    let result = runbox.emulate(RunboxInput::RawCommand(r"wscript.exe C:\test.js".into()));

    assert!(matches!(
        result,
        Err(crate::RunboxError::WindowsScript(
            windows_script_emulator::ScriptError::Host(emulator_core::HostError::EvidenceLimit)
        ))
    ));
    assert_eq!(
        runbox.host().deleted_file_content(1).unwrap(),
        Some(b"aa".to_vec())
    );
    assert_eq!(
        runbox.host().virtual_file(r"C:\b.txt"),
        Some(b"bb".as_slice())
    );
}

#[test]
fn moving_a_file_does_not_consume_deleted_file_evidence_budget() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_total_evidence_bytes: 1,
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file("/tmp/a", b"abc")
        .unwrap();
    let result = runbox.emulate(RunboxInput::LinuxShellScript(
        "mv /tmp/a /tmp/b; echo done > /tmp/result".into(),
    ));

    assert!(result.is_ok(), "{result:?}");
    assert!(runbox.host().virtual_file("/tmp/a").is_none());
    assert_eq!(
        runbox.host().virtual_file("/tmp/b"),
        Some(b"abc".as_slice())
    );
    assert!(runbox.host().virtual_file("/tmp/result").is_some());
    assert!(runbox.host().deleted_files().is_empty());
}

#[test]
fn moving_a_file_does_not_require_spare_virtual_disk_capacity() {
    let limits = AnalysisLimits {
        max_virtual_files: 1,
        max_total_virtual_file_bytes: 3,
        ..AnalysisLimits::default()
    };
    let mut runbox = Runbox::new_linux(limits);
    runbox
        .host_mut()
        .add_virtual_file("/tmp/a", b"abc")
        .unwrap();
    let result = runbox.emulate(RunboxInput::LinuxShellScript("mv /tmp/a /tmp/b".into()));

    assert!(result.is_ok(), "{result:?}");
    assert_eq!(
        runbox.host().virtual_file("/tmp/b"),
        Some(b"abc".as_slice())
    );
    assert!(runbox.host().virtual_file("/tmp/a").is_none());
    assert!(runbox.host().deleted_files().is_empty());
}

#[test]
fn windows_moves_do_not_consume_deleted_file_evidence_budget() {
    let cases = [
        (r"cmd.exe /c move C:\a.txt C:\b.txt", r"C:\b.txt"),
        (
            r"cmd.exe /c mkdir C:\dest & move C:\a.txt C:\dest",
            r"C:\dest\a.txt",
        ),
        (r"cmd.exe /c ren C:\a.txt b.txt", r"C:\b.txt"),
    ];
    for (command, destination) in cases {
        let mut runbox = Runbox::new(AnalysisLimits {
            max_total_evidence_bytes: 1,
            max_virtual_files: 1,
            max_total_virtual_file_bytes: 3,
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file(r"C:\a.txt", b"abc")
            .unwrap();
        let result = runbox.emulate(RunboxInput::RawCommand(command.into()));
        assert!(result.is_ok(), "{command}: {result:?}");
        assert!(
            runbox.host().virtual_file(r"C:\a.txt").is_none(),
            "{command}: {result:?}"
        );
        assert_eq!(
            runbox.host().virtual_file(destination),
            Some(b"abc".as_slice()),
            "{command}"
        );
        assert!(runbox.host().deleted_files().is_empty(), "{command}");
    }

    for command in [
        r"Move-Item 'C:\a.txt' 'C:\b.txt'",
        r"Rename-Item 'C:\a.txt' 'b.txt'",
        r"[System.IO.File]::Move('C:\a.txt', 'C:\b.txt')",
    ] {
        let mut runbox = Runbox::new(AnalysisLimits {
            max_total_evidence_bytes: 1,
            max_virtual_files: 1,
            max_total_virtual_file_bytes: 3,
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file(r"C:\a.txt", b"abc")
            .unwrap();
        let result = runbox.emulate(RunboxInput::PowerShellScript(command.into()));
        assert!(result.is_ok(), "{command}: {result:?}");
        assert!(
            runbox.host().virtual_file(r"C:\a.txt").is_none(),
            "{command}: {result:?}"
        );
        assert_eq!(
            runbox.host().virtual_file(r"C:\b.txt"),
            Some(b"abc".as_slice()),
            "{command}"
        );
        assert!(runbox.host().deleted_files().is_empty(), "{command}");
    }
}

#[test]
fn moving_a_directory_does_not_consume_deleted_file_evidence_budget() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_total_evidence_bytes: 1,
        max_virtual_files: 1,
        max_total_virtual_file_bytes: 3,
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file(r"C:\source\sub\a.txt", b"abc")
        .unwrap();
    let result = runbox.emulate(RunboxInput::PowerShellScript(
        r"Move-Item 'C:\source' 'C:\dest' -Recurse".into(),
    ));
    assert!(result.is_ok(), "{result:?}");
    assert!(runbox.host().virtual_file(r"C:\source\sub\a.txt").is_none());
    assert_eq!(
        runbox.host().virtual_file(r"C:\dest\sub\a.txt"),
        Some(b"abc".as_slice())
    );
    assert!(runbox.host().deleted_files().is_empty());
}

#[test]
fn directory_traversal_limit_stops_before_moving_files() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_virtual_files: 2,
        max_loop_iterations: 1,
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file(r"C:\source\sub\a.txt", b"abc")
        .unwrap();
    let result = runbox
        .emulate(RunboxInput::PowerShellScript(
            r"Move-Item 'C:\source' 'C:\dest' -Recurse".into(),
        ))
        .unwrap();
    assert!(result.snapshot.limits_reached > 0);
    assert_eq!(
        runbox.host().virtual_file(r"C:\source\sub\a.txt"),
        Some(b"abc".as_slice())
    );
    assert!(runbox.host().virtual_file(r"C:\dest\sub\a.txt").is_none());
}

#[test]
fn limited_recursive_file_moves_report_partial_and_keep_source_directory() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_virtual_files: 3,
        max_loop_iterations: 1,
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file(r"C:\src\a", b"a")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\src\b", b"b")
        .unwrap();
    let result = runbox
        .emulate(RunboxInput::PowerShellScript(
            r"Move-Item 'C:\src' 'C:\dest' -Recurse".into(),
        ))
        .unwrap();
    assert!(result.snapshot.limits_reached > 0);
    assert!(runbox.host().directory_exists(r"C:\src"));
    assert_eq!(
        runbox.host().virtual_file(r"C:\src\b"),
        Some(b"b".as_slice())
    );
    assert!(runbox.host().deleted_files().is_empty());
}

#[test]
fn recursive_move_works_with_a_full_virtual_disk() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_virtual_files: 2,
        max_total_virtual_file_bytes: 6,
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file(r"C:\src\a", b"abc")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\src\sub\b", b"xyz")
        .unwrap();
    let result = runbox.emulate(RunboxInput::PowerShellScript(
        r"Move-Item 'C:\src' 'C:\dest' -Recurse".into(),
    ));
    assert!(result.is_ok(), "{result:?}");
    assert!(runbox.host().virtual_file(r"C:\src\a").is_none());
    assert!(runbox.host().virtual_file(r"C:\src\sub\b").is_none());
    assert_eq!(
        runbox.host().virtual_file(r"C:\dest\a"),
        Some(b"abc".as_slice())
    );
    assert_eq!(
        runbox.host().virtual_file(r"C:\dest\sub\b"),
        Some(b"xyz".as_slice())
    );
}

#[test]
fn recursive_move_into_its_own_subtree_preserves_existing_files() {
    let mut runbox = Runbox::new(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file(r"C:\src\a", b"first")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\src\sub\src\a", b"second")
        .unwrap();
    let result = runbox.emulate(RunboxInput::PowerShellScript(
        r"Move-Item 'C:\src' 'C:\src\sub' -Recurse".into(),
    ));
    assert!(result.is_err());
    assert_eq!(
        runbox.host().virtual_file(r"C:\src\a"),
        Some(b"first".as_slice())
    );
    assert_eq!(
        runbox.host().virtual_file(r"C:\src\sub\src\a"),
        Some(b"second".as_slice())
    );
    let result = runbox.emulate(RunboxInput::PowerShellScript(
        r"Move-Item 'C:\src' 'C:\src-other' -Recurse".into(),
    ));
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(
        runbox.host().virtual_file(r"C:\src-other\a"),
        Some(b"first".as_slice())
    );
}

#[test]
fn windows_script_move_does_not_consume_deleted_file_evidence_budget() {
    let script = br#"var fso = new ActiveXObject("Scripting.FileSystemObject"); fso.MoveFile("C:\\a.txt", "C:\\b.txt");"#;
    let mut runbox = Runbox::new(AnalysisLimits {
        max_total_evidence_bytes: 1,
        max_virtual_files: 2,
        max_total_virtual_file_bytes: script.len() + 3,
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file(r"C:\a.txt", b"abc")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\test.js", script)
        .unwrap();
    let result = runbox.emulate(RunboxInput::RawCommand(r"wscript.exe C:\test.js".into()));
    assert!(result.is_ok(), "{result:?}");
    assert!(runbox.host().virtual_file(r"C:\a.txt").is_none());
    assert_eq!(
        runbox.host().virtual_file(r"C:\b.txt"),
        Some(b"abc".as_slice())
    );
    assert!(runbox.host().deleted_files().is_empty());
}
