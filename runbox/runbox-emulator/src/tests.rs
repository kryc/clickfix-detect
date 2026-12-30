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
mod process_context;
mod process_io;
mod process_stdin;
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

mod child_io;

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
