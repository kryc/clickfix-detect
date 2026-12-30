use cmd_emulator::CmdEmulator;
use emulator_core::{
    AnalysisLimits, ArtifactKind, CausalEdge, Engine, EventKind, Host, HostError, HostPlatform,
    NetworkIntent, Observable, ProcessIntent, ScriptSignatureInspection, TraceEvent, VirtualHost,
};

fn host() -> VirtualHost {
    VirtualHost::new(AnalysisLimits::default())
}

struct HostWithoutFileSize(VirtualHost);

macro_rules! forward_mut {
    ($(fn $name:ident(&mut self, $($arg:ident: $arg_type:ty),*) $(-> $ret:ty)?;)*) => {
        $(fn $name(&mut self, $($arg: $arg_type),*) $(-> $ret)? {
            Host::$name(&mut self.0, $($arg),*)
        })*
    };
}

macro_rules! forward_ref {
    ($(fn $name:ident(&self, $($arg:ident: $arg_type:ty),*) $(-> $ret:ty)?;)*) => {
        $(fn $name(&self, $($arg: $arg_type),*) $(-> $ret)? {
            Host::$name(&self.0, $($arg),*)
        })*
    };
}

impl Host for HostWithoutFileSize {
    fn limits(&self) -> &AnalysisLimits {
        self.0.limits()
    }

    fn platform(&self) -> HostPlatform {
        self.0.platform()
    }

    forward_ref! {
        fn check_analysis_limit(&self,) -> Result<(), HostError>;
        fn memory_budget(&self,) -> Option<&emulator_core::memory::MemoryBudget>;
        fn directory_exists(&self, path: &str) -> bool;
        fn can_search_path(&self, path: &str) -> bool;
        fn is_executable(&self, path: &str) -> bool;
        fn environment(&self, name: &str) -> Option<&str>;
        fn environment_entries(&self,) -> Vec<(String, String)>;
    }

    forward_mut! {
        fn consume_step(&mut self, engine: Engine, depth: usize, operation: &str) -> Result<(), HostError>;
        fn emit(&mut self, event: TraceEvent);
        fn add_observable(&mut self, observable: Observable);
        fn write_file(&mut self, path: &str, bytes: &[u8], append: bool, engine: Engine, depth: usize) -> Result<(), HostError>;
        fn inspect_script_signature(&mut self, name: &str, bytes: &[u8], engine: Engine, depth: usize) -> Option<ScriptSignatureInspection>;
        fn delete_file(&mut self, path: &str, engine: Engine, depth: usize) -> bool;
        fn list_files(&mut self, prefix: &str, engine: Engine, depth: usize) -> Vec<String>;
        fn create_directory(&mut self, path: &str, engine: Engine, depth: usize) -> Result<(), HostError>;
        fn list_directories(&mut self, prefix: &str, engine: Engine, depth: usize) -> Vec<String>;
        fn delete_directory(&mut self, path: &str, recurse: bool, engine: Engine, depth: usize) -> bool;
        fn register_executable(&mut self, path: &str, engine: Engine, depth: usize) -> Result<(), HostError>;
        fn set_environment(&mut self, name: &str, value: &str);
        fn remove_environment(&mut self, name: &str) -> bool;
        fn write_registry(&mut self, path: &str, value: &str, engine: Engine, depth: usize);
        fn read_registry(&mut self, path: &str, engine: Engine, depth: usize) -> Option<String>;
        fn list_registry(&mut self, prefix: &str, engine: Engine, depth: usize) -> Vec<(String, String)>;
        fn delete_registry(&mut self, path: &str, recurse: bool, engine: Engine, depth: usize) -> usize;
        fn network_intent(&mut self, intent: NetworkIntent);
        fn add_causal_edge(&mut self, edge: CausalEdge);
        fn process_intent(&mut self, intent: ProcessIntent) -> Result<(), HostError>;
        fn unsupported(&mut self, engine: Engine, depth: usize, operation: &str);
        fn warning(&mut self, warning: String);
    }

    // The legacy API suppresses the resource error that the fallible API retains.
    fn read_file(&mut self, _path: &str, _engine: Engine, _depth: usize) -> Option<Vec<u8>> {
        None
    }

    fn try_read_file(
        &mut self,
        _path: &str,
        _engine: Engine,
        _depth: usize,
    ) -> Result<Option<Vec<u8>>, HostError> {
        Err(HostError::MemoryLimit)
    }

    fn add_artifact(
        &mut self,
        kind: ArtifactKind,
        name: &str,
        media_type: &str,
        bytes: &[u8],
        depth: usize,
    ) -> usize {
        self.0.add_artifact(kind, name, media_type, bytes, depth)
    }
}

#[test]
fn copy_preserves_named_file_streams() {
    let mut host = host();
    host.add_virtual_file(r"C:\source", b"base").unwrap();
    host.set_alternate_stream(r"C:\source", "named", b"stream", Engine::Runbox, 0)
        .unwrap();
    let result = CmdEmulator::new()
        .emulate(r"copy C:\source C:\dest", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(host.virtual_file(r"C:\dest"), Some(&b"base"[..]));
    assert_eq!(
        host.read_alternate_stream(r"C:\dest", "named").unwrap(),
        Some(b"stream".to_vec())
    );
}

#[test]
fn readonly_deletion_requires_force() {
    let mut host = host();
    host.add_virtual_file(r"C:\file.txt", b"data").unwrap();
    host.set_virtual_file_attributes(
        r"C:\file.txt",
        emulator_core::VirtualFileAttributes {
            read_only: true,
            ..Default::default()
        },
    )
    .unwrap();
    let mut emulator = CmdEmulator::new();
    assert_ne!(
        emulator
            .emulate(r"del C:\file.txt", &mut host, 0)
            .unwrap()
            .exit_code,
        0
    );
    assert_eq!(host.virtual_file(r"C:\file.txt"), Some(&b"data"[..]));
    assert_eq!(
        emulator
            .emulate(r"del /f C:\file.txt", &mut host, 0)
            .unwrap()
            .exit_code,
        0
    );
    assert!(host.virtual_file(r"C:\file.txt").is_none());
    assert!(host.deleted_files()[0].attributes.read_only);
}

#[test]
fn readonly_deletion_blocks_recursive_directory_removal_and_wildcards() {
    let mut host = host();
    host.add_virtual_file(r"C:\dir\sub\file.txt", b"data")
        .unwrap();
    host.set_virtual_file_attributes(
        r"C:\dir\sub\file.txt",
        emulator_core::VirtualFileAttributes {
            read_only: true,
            ..Default::default()
        },
    )
    .unwrap();
    let mut emulator = CmdEmulator::new();
    assert_ne!(
        emulator
            .emulate(r"del C:\dir\sub\*.txt", &mut host, 0)
            .unwrap()
            .exit_code,
        0
    );
    assert_ne!(
        emulator
            .emulate(r"rmdir /s C:\dir", &mut host, 0)
            .unwrap()
            .exit_code,
        0
    );
    assert!(host.directory_exists(r"C:\dir\sub"));
    assert_eq!(
        host.virtual_file(r"C:\dir\sub\file.txt"),
        Some(&b"data"[..])
    );
    assert_eq!(
        emulator
            .emulate(r"del /f C:\dir\sub\*.txt", &mut host, 0)
            .unwrap()
            .exit_code,
        0
    );
}

#[test]
fn unc_paths_reach_the_virtual_share_without_a_drive_prefix() {
    let mut host = host();
    host.add_virtual_directory(r"\\Server\Share\Folder")
        .unwrap();
    let mut emulator = CmdEmulator::new();
    let result = emulator
        .emulate(
            r"echo data>\\Server\Share\Folder\..\Note.txt & type \\Server\Share\Note.txt",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(result.stdout, ["data"]);
    assert_eq!(
        host.virtual_file(r"\\server\share\note.txt"),
        Some(&b"data\r\n"[..])
    );
    assert_eq!(host.virtual_file(r"C:\server\share\note.txt"), None);
}

#[test]
fn explicitly_set_starting_directory_is_used_for_paths_and_cd() {
    let mut host = host();
    host.add_virtual_file(r"D:\work\data", b"from work")
        .unwrap();
    let mut emulator = CmdEmulator::new();
    emulator.set_current_directory(r"D:\work");
    let result = emulator
        .emulate("echo %CD% & type data", &mut host, 0)
        .unwrap();
    assert_eq!(result.stdout, [r"D:\work", "from work"]);
}

#[test]
fn copy_and_move_target_directories_created_by_host() {
    for command in ["copy", "move"] {
        let mut host = host();
        host.create_directory(r"C:\destination", Engine::Cmd, 0)
            .unwrap();
        host.add_virtual_file(r"C:\source.txt", b"data").unwrap();
        let result = CmdEmulator::new()
            .emulate(
                &format!(r"{command} C:\source.txt C:\destination"),
                &mut host,
                0,
            )
            .unwrap();
        assert_eq!(result.exit_code, 0, "{command}");
        assert_eq!(
            host.virtual_file(r"C:\destination\source.txt"),
            Some(&b"data"[..])
        );
        assert_eq!(
            host.virtual_file(r"C:\source.txt").is_some(),
            command == "copy"
        );
    }
}

#[test]
fn failed_mkdir_does_not_create_a_phantom_directory() {
    let mut host = host();
    host.add_virtual_file(r"C:\blocked", b"data").unwrap();
    let mut emulator = CmdEmulator::new();
    assert!(matches!(
        emulator.emulate(r"mkdir C:\blocked", &mut host, 0),
        Err(cmd_emulator::CmdError::Host(HostError::AlreadyExists))
    ));
    let result = emulator.emulate(r"cd C:\blocked", &mut host, 0).unwrap();
    assert_ne!(result.exit_code, 0);
    assert_eq!(host.virtual_file(r"C:\blocked"), Some(&b"data"[..]));
}

#[test]
fn file_stream_chunks_are_joined_before_decoding_lines() {
    let mut host = host();
    host.add_virtual_file(r"C:\one", b"first").unwrap();
    host.add_virtual_file(r"C:\two", b"second\nlast").unwrap();
    let mut emulator = CmdEmulator::new();
    let result = emulator
        .emulate(r"type C:\one C:\two", &mut host, 0)
        .unwrap();
    assert_eq!(result.stdout_bytes, b"firstsecond\nlast");
    assert_eq!(result.stdout, ["firstsecond", "last"]);

    let result = emulator
        .emulate(
            r#"for /f "delims=" %i in ('type C:\one C:\two') do echo %i"#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout_bytes, b"firstsecond\r\nlast\r\n");
}

#[test]
fn file_read_resource_errors_are_not_reported_as_missing() {
    let mut failures = Vec::new();
    for command in [
        r"type C:\source",
        r"copy C:\source C:\destination",
        r"for /f %i in (C:\source) do echo %i",
    ] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(0),
            ..AnalysisLimits::default()
        });
        host.add_virtual_file(r"C:\source", b"data").unwrap();
        let result = CmdEmulator::new().emulate(command, &mut host, 0);
        failures.push(matches!(
            result,
            Err(cmd_emulator::CmdError::Host(HostError::MemoryLimit))
        ));
        assert!(host.virtual_file(r"C:\destination").is_none());
        assert_eq!(host.memory_budget().unwrap().used(), 0);

        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(100),
            ..AnalysisLimits::default()
        });
        host.add_virtual_file(r"C:\source", b"data").unwrap();
        let result = CmdEmulator::new().emulate(command, &mut host, 0).unwrap();
        assert_eq!(result.exit_code, 0, "{command}");
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
    assert_eq!(failures, [true, true, true]);

    let mut host = host();
    let result = CmdEmulator::new()
        .emulate(
            r"type C:\missing & copy C:\missing C:\destination",
            &mut host,
            0,
        )
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(host.virtual_file(r"C:\destination").is_none());
}

#[test]
fn if_exist_checks_file_metadata_without_reading_content() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(0),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\source", b"data").unwrap();
    host.add_virtual_file(r"C:\empty", b"").unwrap();
    let result = CmdEmulator::new()
        .emulate(
            r"if exist C:\source echo source & if exist C:\empty echo empty & if exist C:\missing echo missing",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["source", "empty"]);
    assert_eq!(host.snapshot().limits_reached, 0);
}

#[test]
fn environment_expansion_is_case_insensitive_and_deterministic() {
    let mut host = host();
    host.set_environment("Greeting", "hello");
    let mut emulator = CmdEmulator::new();
    let result = emulator
        .emulate("echo %greeting% %CD% %DATE% %TIME%", &mut host, 0)
        .unwrap();
    assert_eq!(
        result.stdout,
        [r"hello C:\Users\analysis Mon 01/01/2024 00:00:00.00"]
    );
}

#[test]
fn delayed_expansion_is_optional() {
    let mut host = host();
    host.set_environment("VALUE", "safe");
    let mut emulator = CmdEmulator::new().with_delayed_expansion(true);
    assert_eq!(
        emulator
            .emulate("echo !value!", &mut host, 0)
            .unwrap()
            .stdout,
        ["safe"]
    );
}

#[test]
fn chaining_observes_exit_codes_and_errorlevel() {
    let mut host = host();
    let mut emulator = CmdEmulator::new();
    let result = emulator
        .emulate(
            "type missing.txt && echo no || echo failed & echo %ERRORLEVEL%",
            &mut host,
            0,
        )
        .unwrap();
    assert!(result.stdout.contains(&"failed".into()));
    assert!(!result.stdout.contains(&"no".into()));
    assert_eq!(result.exit_code, 0);
}

#[test]
fn set_arithmetic_and_persistent_directories_work() {
    let mut host = host();
    let mut emulator = CmdEmulator::new();
    let result = emulator
        .emulate(
            "set /a count=6*7 & md demo & pushd demo & echo %CD% & popd",
            &mut host,
            0,
        )
        .unwrap();
    assert!(result.stdout.contains(&"42".into()));
    assert!(result
        .stdout
        .iter()
        .any(|line| line.eq_ignore_ascii_case(r"C:\Users\analysis\demo")));
    assert_eq!(emulator.current_directory(), r"C:\Users\analysis");
    assert_eq!(host.environment("COUNT"), Some("42"));
}

#[test]
fn output_and_error_redirection_use_virtual_files() {
    let mut host = host();
    let mut emulator = CmdEmulator::new();
    emulator
        .emulate(
            "echo first > out.txt & echo second >> out.txt & type absent 2> err.txt",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        host.read_file(r"C:\Users\analysis\out.txt", emulator_core::Engine::Cmd, 0)
            .unwrap(),
        b"first\r\nsecond\r\n"
    );
    assert!(String::from_utf8(
        host.read_file(r"C:\Users\analysis\err.txt", emulator_core::Engine::Cmd, 0)
            .unwrap()
    )
    .unwrap()
    .contains("cannot find"));
}

#[test]
fn descriptor_merges_and_group_redirection_share_virtual_sinks() {
    let mut host = host();
    let mut emulator = CmdEmulator::new();
    emulator
        .emulate(
            "(echo visible & type absent) > combined.txt 2>&1",
            &mut host,
            0,
        )
        .unwrap();
    let contents = String::from_utf8(
        host.read_file(
            r"C:\Users\analysis\combined.txt",
            emulator_core::Engine::Cmd,
            0,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(contents.contains("visible"));
    assert!(contents.contains("cannot find"));
}

#[test]
fn mklink_h_creates_a_shared_file_identity() {
    let mut host = host();
    host.add_virtual_file(r"C:\Temp\source", b"before").unwrap();
    let result = CmdEmulator::new()
        .emulate(
            r"mklink /H C:\Temp\alias C:\Temp\source & echo after>C:\Temp\alias & type C:\Temp\source",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        host.virtual_file_id(r"C:\Temp\source"),
        host.virtual_file_id(r"C:\Temp\alias")
    );
    assert_eq!(
        host.virtual_file(r"C:\Temp\source"),
        Some(&b"after\r\n"[..])
    );
}

#[test]
fn mklink_j_creates_a_junction_without_deleting_its_target() {
    let mut host = host();
    host.add_virtual_directory(r"C:\Temp\real").unwrap();
    host.add_virtual_file(r"C:\Temp\real\payload.txt", b"content")
        .unwrap();
    let mut emulator = CmdEmulator::new();
    let result = emulator
        .emulate(
            r"mklink /J C:\Temp\alias C:\Temp\real & type C:\Temp\alias\payload.txt",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert!(result.stdout.iter().any(|line| line == "content"));
    assert!(host.is_junction(r"C:\Temp\alias"));

    let result = emulator
        .emulate(r"rmdir C:\Temp\alias", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert!(!host.is_junction(r"C:\Temp\alias"));
    assert_eq!(
        host.virtual_file(r"C:\Temp\real\payload.txt"),
        Some(&b"content"[..])
    );
}

#[test]
fn mklink_j_rejects_missing_and_file_targets() {
    let mut host = host();
    host.add_virtual_file(r"C:\Temp\file", b"content").unwrap();
    for target in [r"C:\Temp\missing", r"C:\Temp\file"] {
        let result = CmdEmulator::new()
            .emulate(&format!(r"mklink /J C:\Temp\alias {target}"), &mut host, 0)
            .unwrap();
        assert_ne!(result.exit_code, 0, "{target}");
        assert!(!host.is_junction(r"C:\Temp\alias"));
    }
}

#[test]
fn mklink_j_resolves_relative_targets_from_current_directory() {
    let mut host = host();
    host.add_virtual_directory(r"C:\Temp").unwrap();
    host.add_virtual_directory(r"C:\Users\analysis\real")
        .unwrap();
    host.add_virtual_file(r"C:\Users\analysis\real\item", b"value")
        .unwrap();
    assert!(host.directory_exists(r"C:\Users\analysis\real"));
    let result = CmdEmulator::new()
        .emulate(
            r"mklink /j C:\Temp\alias real\ & type C:\Temp\alias\item",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.exit_code, 0, "{result:?}");
    assert!(result.stdout.iter().any(|line| line == "value"));
}

#[test]
fn mklink_j_propagates_virtual_file_limits() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_virtual_files: 0,
        ..AnalysisLimits::default()
    });
    let result = CmdEmulator::new().emulate(
        r"mklink /J C:\Users\analysis\alias C:\Users\analysis & echo continued",
        &mut host,
        0,
    );
    assert!(matches!(
        result,
        Err(cmd_emulator::CmdError::Host(HostError::FileLimit))
    ));
    assert!(!host.is_junction(r"C:\Users\analysis\alias"));
}

#[test]
fn mklink_d_creates_directory_links_without_deleting_targets() {
    let mut host = host();
    host.add_virtual_directory(r"C:\Temp\real").unwrap();
    host.add_virtual_file(r"C:\Temp\real\item", b"value")
        .unwrap();
    let mut emulator = CmdEmulator::new();
    let result = emulator
        .emulate(
            r"mklink /D C:\Temp\alias real & type C:\Temp\alias\item",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.exit_code, 0, "{result:?}");
    assert!(result.stdout.iter().any(|line| line == "value"));
    assert!(Host::is_symbolic_link(&host, r"C:\Temp\alias"));
    assert!(!host.is_junction(r"C:\Temp\alias"));
    assert_ne!(
        emulator
            .emulate(r"del C:\Temp\alias", &mut host, 0)
            .unwrap()
            .exit_code,
        0
    );
    assert_eq!(
        emulator
            .emulate(r"rmdir C:\Temp\alias", &mut host, 0)
            .unwrap()
            .exit_code,
        0
    );
    assert_eq!(host.virtual_file(r"C:\Temp\real\item"), Some(&b"value"[..]));
}

#[test]
fn mklink_d_allows_dangling_directory_links() {
    let mut host = host();
    let mut emulator = CmdEmulator::new();
    let result = emulator
        .emulate(r"mklink /D C:\Users\analysis\alias missing", &mut host, 0)
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert!(Host::is_directory_symbolic_link(
        &host,
        r"C:\Users\analysis\alias"
    ));
    assert_eq!(
        emulator
            .emulate(r"rmdir C:\Users\analysis\alias", &mut host, 0)
            .unwrap()
            .exit_code,
        0
    );
}

#[test]
fn mklink_creates_file_symbolic_links_without_deleting_targets() {
    let mut host = host();
    host.add_virtual_file(r"C:\Temp\source", b"data").unwrap();
    let mut emulator = CmdEmulator::new();
    let result = emulator
        .emulate(
            r"mklink C:\Temp\alias source & type C:\Temp\alias",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.exit_code, 0, "{result:?}");
    assert!(result.stdout.iter().any(|line| line == "data"));
    assert!(Host::is_symbolic_link(&host, r"C:\Temp\alias"));
    assert_eq!(
        emulator
            .emulate(r"del C:\Temp\alias", &mut host, 0)
            .unwrap()
            .exit_code,
        0
    );
    assert_eq!(host.virtual_file(r"C:\Temp\source"), Some(&b"data"[..]));
}

#[test]
fn mklink_reports_existing_and_invalid_paths_without_changing_files() {
    let mut host = host();
    host.add_virtual_file(r"C:\Temp\source", b"source").unwrap();
    host.add_virtual_file(r"C:\Temp\existing", b"existing")
        .unwrap();
    for command in [
        r"mklink /H C:\Temp\existing C:\Temp\source",
        r"mklink /H C:\Temp\absent\ C:\Temp\source",
        r"mklink /H C:\Temp\alias C:\Temp\source\",
    ] {
        let result = CmdEmulator::new().emulate(command, &mut host, 0).unwrap();
        assert_ne!(result.exit_code, 0, "{command}");
    }
    assert_eq!(
        host.virtual_file(r"C:\Temp\existing"),
        Some(&b"existing"[..])
    );
    assert!(host.virtual_file(r"C:\Temp\absent").is_none());
    assert!(host.virtual_file(r"C:\Temp\alias").is_none());
}

#[test]
fn mklink_propagates_hard_link_limits() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_virtual_hard_links: 0,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\Temp\source", b"data").unwrap();
    let result = CmdEmulator::new().emulate(
        r"mklink /H C:\Temp\alias C:\Temp\source & echo continued>C:\Temp\continued",
        &mut host,
        0,
    );
    assert!(matches!(
        result,
        Err(cmd_emulator::CmdError::Host(
            emulator_core::HostError::HardLinkLimit
        ))
    ));
    assert!(host.virtual_file(r"C:\Temp\alias").is_none());
    assert!(host.virtual_file(r"C:\Temp\continued").is_none());
}

#[test]
fn file_builtins_copy_move_rename_and_delete() {
    let mut host = host();
    let mut emulator = CmdEmulator::new();
    emulator
        .emulate("echo data>one.txt & copy one.txt two.txt & move two.txt three.txt & ren three.txt four.txt & del one.txt", &mut host, 0)
        .unwrap();
    assert_eq!(
        host.read_file(r"C:\Users\analysis\four.txt", emulator_core::Engine::Cmd, 0)
            .unwrap(),
        b"data\r\n"
    );
    assert!(host
        .read_file(r"C:\Users\analysis\one.txt", emulator_core::Engine::Cmd, 0)
        .is_none());
}

#[test]
fn type_reports_access_denied_for_unreadable_posix_files() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let path = r"C:\Users\analysis\private.txt";
    host.add_virtual_file(path, b"private").unwrap();
    host.set_virtual_file_mode(path, 0).unwrap();

    let result = CmdEmulator::new()
        .emulate(r"type C:\Users\analysis\private.txt", &mut host, 0)
        .unwrap();

    assert_eq!(result.exit_code, 1);
    assert_eq!(result.stderr, ["Access is denied."]);
    assert!(result.stdout.is_empty());
}

#[test]
fn external_commands_and_start_emit_process_intents() {
    let mut host = host();
    let mut emulator = CmdEmulator::new();
    emulator
        .emulate(
            "tool.exe --safe & start \"title\" app.exe arg",
            &mut host,
            0,
        )
        .unwrap();
    let snapshot = host.snapshot();
    assert_eq!(
        snapshot
            .trace
            .iter()
            .filter(|event| event.kind == EventKind::ProcessIntent)
            .count(),
        2
    );
    let intents = host.take_process_intents();
    assert_eq!(intents[1].program, "app.exe");
    assert_eq!(intents[1].args, ["arg"]);
}

#[test]
fn batch_goto_uses_preparsed_labels() {
    let mut host = host();
    let mut emulator = CmdEmulator::new();
    let result = emulator
        .emulate_batch(
            "goto target\r\necho skipped\r\n:target\r\nset X=ok\r\necho %X%\r\ngoto :eof\r\n",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["ok"]);
    assert_eq!(host.snapshot().unsupported_operations, 0);
}

#[test]
fn directory_listing_uses_metadata_without_reading_file_contents() {
    let mut host = host();
    let path = r"C:\Temp\listed.txt";
    host.add_virtual_file(path, b"seven!!").unwrap();
    let original = emulator_core::VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    host.set_virtual_file_timestamps(path, original).unwrap();
    for command in [r"dir /b C:\Temp", r"dir C:\Temp"] {
        let output = CmdEmulator::new().emulate(command, &mut host, 0).unwrap();
        assert!(output.stdout.iter().any(|line| line.contains("listed.txt")));
        if !command.contains("/b") {
            assert!(output
                .stdout
                .iter()
                .any(|line| line.contains('7') && line.contains("listed.txt")));
        }
        assert_eq!(host.virtual_file_timestamps(path), Some(original));
    }
}

#[test]
fn directory_listing_propagates_size_fallback_read_errors() {
    let mut inner = host();
    inner
        .add_virtual_file(r"C:\Temp\listed.txt", b"seven!!")
        .unwrap();
    let mut host = HostWithoutFileSize(inner);
    let error = CmdEmulator::new()
        .emulate(r"dir C:\Temp", &mut host, 0)
        .unwrap_err();
    assert!(matches!(
        error,
        cmd_emulator::CmdError::Host(HostError::MemoryLimit)
    ));
}

#[test]
fn dir_lists_virtual_files_and_directories() {
    let mut host = host();
    let mut emulator = CmdEmulator::new();

    emulator
        .emulate("md demo & echo hello>test.txt", &mut host, 0)
        .unwrap();
    let result = emulator.emulate("dir", &mut host, 0).unwrap();

    assert!(result
        .stdout
        .iter()
        .any(|line| line.contains("<DIR>") && line.ends_with("demo")));
    assert!(result
        .stdout
        .iter()
        .any(|line| line.contains('7') && line.ends_with("test.txt")));
    assert!(result.stdout.iter().any(|line| line.contains("1 File(s)")));

    let bare = emulator.emulate("dir /b", &mut host, 0).unwrap();
    assert!(bare.stdout.contains(&"demo".into()));
    assert!(bare.stdout.contains(&"test.txt".into()));
}

#[test]
fn dir_reports_available_virtual_volume_capacity() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_virtual_volume_bytes: 1_000,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\test.txt", b"abc").unwrap();
    let result = CmdEmulator::new()
        .emulate(r"dir C:\", &mut host, 0)
        .unwrap();
    assert!(
        result
            .stdout
            .iter()
            .any(|line| line.contains("997 bytes free")),
        "{:?}",
        result.stdout
    );
}

#[test]
fn unknown_commands_return_windows_error_9009() {
    let mut host = host();
    let mut emulator = CmdEmulator::new();

    let result = emulator.emulate("ls", &mut host, 0).unwrap();

    assert_eq!(result.exit_code, 9009);
    assert!(result.stderr[0].contains("'ls' is not recognized"));
}

#[test]
fn del_and_rmdir_select_only_matching_virtual_entries() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    for path in [
        r"C:\Temp\a.txt",
        r"C:\Temp\note.dat",
        r"C:\Temp\a.txt.bak",
        r"C:\Temp\sub\b.txt",
        r"C:\Temp\notes\x.txt",
        r"C:\Temp\notes-new\y.txt",
    ] {
        host.write_file(path, b"data", false, Engine::Cmd, 0)
            .unwrap();
    }
    let mut emulator = CmdEmulator::new();
    emulator
        .emulate(
            r"del C:\Temp\*.txt & rmdir /s /q C:\Temp\notes",
            &mut host,
            0,
        )
        .unwrap();

    let remaining = host
        .snapshot()
        .virtual_files
        .iter()
        .map(|file| file.path.clone())
        .collect::<Vec<_>>();
    for kept in [
        r"c:\temp\note.dat",
        r"c:\temp\a.txt.bak",
        r"c:\temp\sub\b.txt",
        r"c:\temp\notes-new\y.txt",
    ] {
        assert!(
            remaining.iter().any(|path| path == kept),
            "{kept} missing: {remaining:?}"
        );
    }
    for removed in [r"c:\temp\a.txt", r"c:\temp\notes\x.txt"] {
        assert!(
            !remaining.iter().any(|path| path == removed),
            "{removed} kept: {remaining:?}"
        );
    }
}

#[test]
fn redirect_targets_are_expanded() {
    let mut host = host();
    let mut emulator = CmdEmulator::new().with_delayed_expansion(true);
    let result = emulator
        .emulate_batch_with_args(
            "set F=note.txt\nset D=out\nmkdir out\necho hi>%F%\ntype note.txt\necho delayed>>!F!\necho %1>%D%\\%1.txt\ntype note.txt\ntype out\\param.txt",
            "demo.cmd",
            &["param"],
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["hi", "hi", "delayed", "param"]);
}

#[test]
fn adversarial_wildcard_finishes_without_exponential_backtracking() {
    let mut host = host();
    let name = format!(r"C:\Temp\{}.txt", "a".repeat(60));
    host.add_virtual_file(&name, b"x").unwrap();
    let pattern = format!(r"C:\Temp\{}b", "*a".repeat(30));
    let result = CmdEmulator::new()
        .emulate(&format!("dir /b {pattern}"), &mut host, 0)
        .unwrap();
    assert!(result.stdout.is_empty());
}
