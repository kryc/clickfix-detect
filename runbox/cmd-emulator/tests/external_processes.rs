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
fn external_stdin_staging_respects_memory_budget() {
    for (script, stdin, limit) in [
        ("tool.exe", b"abcdef".as_slice(), 5),
        ("echo abcde | tool.exe", b"".as_slice(), 6),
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
