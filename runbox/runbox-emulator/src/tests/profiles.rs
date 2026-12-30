use super::*;

#[test]
fn host_pipe_limits_follow_deserialized_profiles() {
    let profile: RunboxProfile = serde_json::from_str(
        r#"{"limits":{"max_pipe_buffer_bytes":4,"max_accounted_memory_bytes":4}}"#,
    )
    .unwrap();
    let mut runbox = Runbox::from_profile(profile);
    let (reader, writer) = runbox.create_pipe(4, Engine::Bash, 0).unwrap();
    assert!(matches!(
        runbox.create_pipe(1, Engine::Bash, 0),
        Err(emulator_core::HostError::MemoryLimit)
    ));
    drop(reader);
    assert!(runbox.create_pipe(4, Engine::Bash, 0).is_ok());
    assert_eq!(
        writer.try_write(b"x"),
        emulator_core::pipe::PipeWrite::Broken
    );
    assert_eq!(runbox.host().snapshot().limits_reached, 1);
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
