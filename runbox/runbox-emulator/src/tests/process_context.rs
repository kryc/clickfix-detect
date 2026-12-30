use super::*;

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
