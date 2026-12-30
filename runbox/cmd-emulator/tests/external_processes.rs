use cmd_emulator::CmdEmulator;
use emulator_core::{AnalysisLimits, Host, HostError, VirtualHost};

#[test]
fn pipeline_stdout_is_attached_to_external_process_intents() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let mut emulator = CmdEmulator::new();

    let result = emulator
        .emulate("(echo Alpha & echo beta) | findstr /i alpha", &mut host, 0)
        .unwrap();
    let intents = host.take_process_intents();

    assert_eq!(result.stdout, [] as [std::string::String; 0]);
    assert_eq!(intents.len(), 1);
    assert_eq!(intents[0].program, "findstr");
    assert_eq!(intents[0].stdin, b"Alpha\r\nbeta\r\n");
    assert_eq!(intents[0].current_directory, r"C:\Users\analysis");
}

#[test]
fn pipeline_buffers_share_the_memory_budget_with_child_input() {
    for (command, limit, should_succeed) in [
        ("rem | rem", 0, true),
        ("echo abcde | rem", 6, false),
        ("echo abcde | rem", 7, true),
        ("echo abcde | tool.exe", 13, false),
        ("echo abcde | tool.exe", 14, true),
    ] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = CmdEmulator::new().emulate(command, &mut host, 0);
        if should_succeed {
            assert!(result.is_ok(), "{command}, {limit}");
        } else {
            assert!(
                matches!(
                    result,
                    Err(cmd_emulator::CmdError::Host(HostError::MemoryLimit))
                ),
                "{command}, {limit}"
            );
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn redirected_and_batch_pipe_buffers_remain_reserved() {
    let batch = "@echo off\r\necho abcde | call :consume\r\ngoto :eof\r\n:consume\r\ntool.exe\r\nexit /b\r\n";
    for (batch_mode, limit, should_succeed) in [
        (false, 11, false),
        (false, 12, true),
        (true, 13, false),
        (true, 14, true),
    ] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        host.add_virtual_file(r"C:\input", b"abcdef").unwrap();
        let mut emulator = CmdEmulator::new();
        let result = if batch_mode {
            emulator.emulate_batch(batch, &mut host, 0)
        } else {
            emulator.emulate(r"tool.exe < C:\input", &mut host, 0)
        };
        if should_succeed {
            assert!(result.is_ok(), "{batch_mode}, {limit}");
        } else {
            assert!(
                matches!(
                    result,
                    Err(cmd_emulator::CmdError::Host(HostError::MemoryLimit))
                ),
                "{batch_mode}, {limit}"
            );
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn failed_pipe_restores_inherited_input() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(13),
        ..AnalysisLimits::default()
    });
    let mut emulator = CmdEmulator::new();
    emulator.set_stdin(b"original".to_vec());
    assert!(matches!(
        emulator.emulate("echo abcde | tool.exe", &mut host, 0),
        Err(cmd_emulator::CmdError::Host(HostError::MemoryLimit))
    ));
    emulator.emulate("tool.exe", &mut host, 0).unwrap();
    assert_eq!(host.take_process_intents()[0].stdin, b"original");
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn external_stdin_staging_respects_memory_budget() {
    for (script, stdin, limit) in [
        ("tool.exe", b"abcdef".as_slice(), 5),
        ("echo abcde | tool.exe", b"".as_slice(), 13),
    ] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let mut emulator = CmdEmulator::new();
        emulator.set_stdin(stdin.to_vec());
        assert!(matches!(
            emulator.emulate(script, &mut host, 0),
            Err(cmd_emulator::CmdError::Host(HostError::MemoryLimit))
        ));
        assert!(host.take_process_intents().is_empty());
        assert_eq!(emulator.stdin_consumed(), Some(0));
        assert_eq!(host.memory_budget().unwrap().used(), 0);
        assert_eq!(host.snapshot().limits_reached, 1);
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit + 1),
            ..AnalysisLimits::default()
        });
        emulator.emulate(script, &mut host, 0).unwrap();
        let intent = &host.take_process_intents()[0];
        assert_eq!(
            intent.stdin,
            if stdin.is_empty() {
                b"abcde\r\n".as_slice()
            } else {
                stdin
            }
        );
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn deferred_external_processes_report_command_not_found() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let mut emulator = CmdEmulator::new();

    let result = emulator
        .emulate(
            "tool.exe safe && echo unexpected || echo fallback",
            &mut host,
            0,
        )
        .unwrap();

    assert_eq!(result.stdout, ["fallback"]);
    assert_eq!(result.exit_code, 0);
    assert!(result.stderr[0].contains("not recognized"));
    assert_eq!(host.take_process_intents().len(), 1);
}
