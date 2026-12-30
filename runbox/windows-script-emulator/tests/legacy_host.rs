use emulator_core::{
    AnalysisLimits, ArtifactKind, CausalEdge, Engine, EventKind, Host, HostError, NetworkIntent,
    Observable, ProcessIntent, ScriptSignatureInspection, TraceEvent, VirtualHost,
};
use windows_script_emulator::{ScriptError, ScriptHost, ScriptLanguage, WindowsScriptEmulator};

struct LegacyHost(VirtualHost, bool);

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

impl Host for LegacyHost {
    fn limits(&self) -> &AnalysisLimits {
        self.0.limits()
    }

    forward_ref! {
        fn memory_budget(&self,) -> Option<&emulator_core::memory::MemoryBudget>;
        fn directory_exists(&self, path: &str) -> bool;
        fn is_executable(&self, path: &str) -> bool;
        fn environment(&self, name: &str) -> Option<&str>;
        fn environment_entries(&self,) -> Vec<(String, String)>;
    }

    fn virtual_file_size(&self, path: &str) -> Option<usize> {
        if self.1 {
            None
        } else {
            self.0.virtual_file_size(path)
        }
    }

    forward_mut! {
        fn consume_step(&mut self, engine: Engine, depth: usize, operation: &str) -> Result<(), HostError>;
        fn emit(&mut self, event: TraceEvent);
        fn add_observable(&mut self, observable: Observable);
        fn add_artifact(&mut self, kind: ArtifactKind, name: &str, media_type: &str, bytes: &[u8], depth: usize) -> usize;
        fn write_file(&mut self, path: &str, bytes: &[u8], append: bool, engine: Engine, depth: usize) -> Result<(), HostError>;
        fn read_file(&mut self, path: &str, engine: Engine, depth: usize) -> Option<Vec<u8>>;
        fn try_read_file(&mut self, path: &str, engine: Engine, depth: usize) -> Result<Option<Vec<u8>>, HostError>;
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
}

#[test]
fn legacy_text_reads_propagate_memory_exhaustion() {
    let mut host = LegacyHost(
        VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(2),
            ..AnalysisLimits::default()
        }),
        false,
    );
    host.0.add_virtual_file(r"C:\file.txt", b"ABC").unwrap();
    let mut emulator = WindowsScriptEmulator::new();
    emulator.emulate(
        r#"var f = new ActiveXObject("Scripting.FileSystemObject"); var input = f.OpenTextFile("C:\\file.txt", 1);"#,
        ScriptLanguage::JScript, ScriptHost::CScript, &[] as &[&str], &mut host, 0,
    ).unwrap();
    assert!(matches!(
        emulator.emulate(
            "input.ReadAll();",
            ScriptLanguage::JScript,
            ScriptHost::CScript,
            &[] as &[&str],
            &mut host,
            0
        ),
        Err(ScriptError::Host(HostError::MemoryLimit))
    ));
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn legacy_text_reads_account_for_decoding_and_preserve_position_on_failure() {
    for (limit, succeeds) in [(5, false), (6, true)] {
        let mut host = LegacyHost(
            VirtualHost::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit),
                ..AnalysisLimits::default()
            }),
            false,
        );
        host.0.add_virtual_file(r"C:\file.txt", b"ABC").unwrap();
        let mut emulator = WindowsScriptEmulator::new();
        emulator.emulate(
            r#"var f = new ActiveXObject("Scripting.FileSystemObject"); var input = f.OpenTextFile("C:\\file.txt", 1);"#,
            ScriptLanguage::JScript, ScriptHost::CScript, &[] as &[&str], &mut host, 0,
        ).unwrap();
        let result = emulator.emulate(
            "WScript.Echo(input.ReadAll());",
            ScriptLanguage::JScript,
            ScriptHost::CScript,
            &[] as &[&str],
            &mut host,
            0,
        );
        if succeeds {
            assert_eq!(result.unwrap().stdout, ["ABC"]);
        } else {
            assert!(matches!(
                result,
                Err(ScriptError::Host(HostError::MemoryLimit))
            ));
            let result = emulator
                .emulate(
                    "WScript.Echo(input.Read(1));",
                    ScriptLanguage::JScript,
                    ScriptHost::CScript,
                    &[] as &[&str],
                    &mut host,
                    0,
                )
                .unwrap();
            assert_eq!(result.stdout, ["A"]);
        }

        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn legacy_positioned_write_preserves_file_on_read_failure() {
    let mut host = LegacyHost(
        VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(6),
            ..AnalysisLimits::default()
        }),
        false,
    );
    let mut emulator = WindowsScriptEmulator::new();
    emulator.emulate(
        r#"var f = new ActiveXObject("Scripting.FileSystemObject"); var output = f.CreateTextFile("C:\\file.txt"); output.Write("abc");"#,
        ScriptLanguage::JScript, ScriptHost::CScript, &[] as &[&str], &mut host, 0,
    ).unwrap();
    host.0
        .write_file(r"C:\file.txt", b"ABCDEFG", false, Engine::Runbox, 0)
        .unwrap();
    assert!(matches!(
        emulator.emulate(
            "output.Write('Z');",
            ScriptLanguage::JScript,
            ScriptHost::CScript,
            &[] as &[&str],
            &mut host,
            0
        ),
        Err(ScriptError::Host(HostError::MemoryLimit))
    ));
    assert_eq!(host.0.virtual_file(r"C:\file.txt"), Some(&b"ABCDEFG"[..]));
    assert_eq!(host.memory_budget().unwrap().used(), 0);
    host.0
        .write_file(r"C:\file.txt", b"Q", false, Engine::Runbox, 0)
        .unwrap();
    emulator
        .emulate(
            "output.Write('Z');",
            ScriptLanguage::JScript,
            ScriptHost::CScript,
            &[] as &[&str],
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(host.0.virtual_file(r"C:\file.txt"), Some(&b"Q\0\0Z"[..]));
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn legacy_positioned_write_preserves_file_on_staging_limit() {
    let mut host = LegacyHost(
        VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(3),
            ..AnalysisLimits::default()
        }),
        false,
    );
    let mut emulator = WindowsScriptEmulator::new();
    emulator.emulate(
        r#"var f = new ActiveXObject("Scripting.FileSystemObject"); var output = f.CreateTextFile("C:\\file.txt"); output.Write("abc");"#,
        ScriptLanguage::JScript, ScriptHost::CScript, &[] as &[&str], &mut host, 0,
    ).unwrap();
    host.0
        .write_file(r"C:\file.txt", b"Q", false, Engine::Runbox, 0)
        .unwrap();
    assert!(matches!(
        emulator.emulate(
            "output.Write('Z');",
            ScriptLanguage::JScript,
            ScriptHost::CScript,
            &[] as &[&str],
            &mut host,
            0
        ),
        Err(ScriptError::Host(HostError::MemoryLimit))
    ));
    assert_eq!(host.0.virtual_file(r"C:\file.txt"), Some(&b"Q"[..]));
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn legacy_open_with_unknown_size_preserves_existing_file_on_read_error() {
    let mut host = LegacyHost(
        VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(2),
            ..AnalysisLimits::default()
        }),
        true,
    );
    host.0.add_virtual_file(r"C:\file.txt", b"ABC").unwrap();
    let mut emulator = WindowsScriptEmulator::new();
    assert!(matches!(
        emulator.emulate(
            r#"var f = new ActiveXObject("Scripting.FileSystemObject"); f.OpenTextFile("C:\\file.txt", 1, true);"#,
            ScriptLanguage::JScript,
            ScriptHost::CScript,
            &[] as &[&str],
            &mut host,
            0,
        ),
        Err(ScriptError::Host(HostError::MemoryLimit))
    ));
    assert_eq!(host.0.virtual_file(r"C:\file.txt"), Some(&b"ABC"[..]));
}

#[test]
fn legacy_open_with_unknown_size_distinguishes_existing_and_missing_files() {
    let mut host = LegacyHost(VirtualHost::new(AnalysisLimits::default()), true);
    host.0.add_virtual_file(r"C:\file.txt", b"ABC").unwrap();
    let mut emulator = WindowsScriptEmulator::new();
    let result = emulator.emulate(
        r#"var f = new ActiveXObject("Scripting.FileSystemObject"); var input = f.OpenTextFile("C:\\file.txt", 1, true); WScript.Echo(input.ReadAll()); f.OpenTextFile("C:\\new.txt", 1, true);"#,
        ScriptLanguage::JScript, ScriptHost::CScript, &[] as &[&str], &mut host, 0,
    ).unwrap();
    assert_eq!(result.stdout, ["ABC"]);
    assert_eq!(host.0.virtual_file(r"C:\file.txt"), Some(&b"ABC"[..]));
    assert_eq!(host.0.virtual_file(r"C:\new.txt"), Some(&b""[..]));
}

#[test]
fn legacy_copy_propagates_read_errors_without_overwriting_destination() {
    let mut host = LegacyHost(
        VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(2),
            ..AnalysisLimits::default()
        }),
        false,
    );
    host.0.add_virtual_file(r"C:\source.txt", b"ABC").unwrap();
    host.0.add_virtual_file(r"C:\dest.txt", b"old").unwrap();
    let mut emulator = WindowsScriptEmulator::new();
    assert!(matches!(
        emulator.emulate(
            r#"var f = new ActiveXObject("Scripting.FileSystemObject"); f.CopyFile("C:\\source.txt", "C:\\dest.txt");"#,
            ScriptLanguage::JScript,
            ScriptHost::CScript,
            &[] as &[&str],
            &mut host,
            0,
        ),
        Err(ScriptError::Host(HostError::MemoryLimit))
    ));
    assert_eq!(host.0.virtual_file(r"C:\dest.txt"), Some(&b"old"[..]));
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn legacy_copy_succeeds_at_source_buffer_limit() {
    let mut host = LegacyHost(
        VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(3),
            ..AnalysisLimits::default()
        }),
        false,
    );
    host.0.add_virtual_file(r"C:\source.txt", b"ABC").unwrap();
    let mut emulator = WindowsScriptEmulator::new();
    emulator.emulate(
        r#"var f = new ActiveXObject("Scripting.FileSystemObject"); f.CopyFile("C:\\source.txt", "C:\\dest.txt");"#,
        ScriptLanguage::JScript, ScriptHost::CScript, &[] as &[&str], &mut host, 0,
    ).unwrap();
    assert_eq!(host.0.virtual_file(r"C:\dest.txt"), Some(&b"ABC"[..]));
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn legacy_stream_load_failure_preserves_existing_content() {
    let mut host = LegacyHost(
        VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(2),
            ..AnalysisLimits::default()
        }),
        false,
    );
    host.0.add_virtual_file(r"C:\source.txt", b"ABC").unwrap();
    let mut emulator = WindowsScriptEmulator::new();
    emulator
        .emulate(
            r#"var s = new ActiveXObject("ADODB.Stream"); s.WriteText("old");"#,
            ScriptLanguage::JScript,
            ScriptHost::CScript,
            &[] as &[&str],
            &mut host,
            0,
        )
        .unwrap();
    assert!(matches!(
        emulator.emulate(
            r#"s.LoadFromFile("C:\\source.txt");"#,
            ScriptLanguage::JScript,
            ScriptHost::CScript,
            &[] as &[&str],
            &mut host,
            0,
        ),
        Err(ScriptError::Host(HostError::MemoryLimit))
    ));
    let output = emulator
        .emulate(
            "WScript.Echo(s.ReadText());",
            ScriptLanguage::JScript,
            ScriptHost::CScript,
            &[] as &[&str],
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(output.stdout, ["old"]);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn legacy_stream_load_replaces_content_on_success() {
    let mut host = LegacyHost(
        VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(3),
            ..AnalysisLimits::default()
        }),
        false,
    );
    host.0.add_virtual_file(r"C:\source.txt", b"ABC").unwrap();
    let mut emulator = WindowsScriptEmulator::new();
    let output = emulator.emulate(
        r#"var s = new ActiveXObject("ADODB.Stream"); s.WriteText("old"); s.LoadFromFile("C:\\source.txt"); WScript.Echo(s.ReadText());"#,
        ScriptLanguage::JScript, ScriptHost::CScript, &[] as &[&str], &mut host, 0,
    ).unwrap();
    assert_eq!(output.stdout, ["ABC"]);
}

#[test]
fn legacy_end_of_stream_propagates_read_error() {
    let mut host = LegacyHost(
        VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(2),
            ..AnalysisLimits::default()
        }),
        false,
    );
    host.0.add_virtual_file(r"C:\file.txt", b"ABC").unwrap();
    let mut emulator = WindowsScriptEmulator::new();
    emulator.emulate(
        r#"var f = new ActiveXObject("Scripting.FileSystemObject"); var input = f.OpenTextFile("C:\\file.txt", 1);"#,
        ScriptLanguage::JScript, ScriptHost::CScript, &[] as &[&str], &mut host, 0,
    ).unwrap();
    host.1 = true;
    assert!(matches!(
        emulator.emulate(
            "WScript.Echo(input.AtEndOfStream);",
            ScriptLanguage::JScript,
            ScriptHost::CScript,
            &[] as &[&str],
            &mut host,
            0,
        ),
        Err(ScriptError::Host(HostError::MemoryLimit))
    ));
    host.0
        .write_file(r"C:\file.txt", b"A", false, Engine::Runbox, 0)
        .unwrap();
    let output = emulator
        .emulate(
            "WScript.Echo(input.AtEndOfStream); input.Read(1); WScript.Echo(input.AtEndOfStream);",
            ScriptLanguage::JScript,
            ScriptHost::CScript,
            &[] as &[&str],
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(output.stdout, ["false", "true"]);
}

#[test]
fn legacy_file_exists_propagates_read_errors() {
    let mut host = LegacyHost(
        VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(2),
            ..AnalysisLimits::default()
        }),
        true,
    );
    host.0.add_virtual_file(r"C:\file.txt", b"ABC").unwrap();
    let mut emulator = WindowsScriptEmulator::new();
    assert!(matches!(
        emulator.emulate(
            r#"var f = new ActiveXObject("Scripting.FileSystemObject"); WScript.Echo(f.FileExists("C:\\file.txt"));"#,
            ScriptLanguage::JScript,
            ScriptHost::CScript,
            &[] as &[&str],
            &mut host,
            0,
        ),
        Err(ScriptError::Host(HostError::MemoryLimit))
    ));
    host.0
        .write_file(r"C:\file.txt", b"A", false, Engine::Runbox, 0)
        .unwrap();
    let output = emulator.emulate(
        r#"WScript.Echo(f.FileExists("C:\\file.txt")); WScript.Echo(f.FileExists("C:\\missing.txt"));"#,
        ScriptLanguage::JScript, ScriptHost::CScript, &[] as &[&str], &mut host, 0,
    ).unwrap();
    assert_eq!(output.stdout, ["true", "false"]);
}

#[test]
fn file_exists_uses_metadata_without_reading_file_contents() {
    let mut host = LegacyHost(
        VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(2),
            ..AnalysisLimits::default()
        }),
        false,
    );
    host.0.add_virtual_file(r"C:\file.txt", b"ABC").unwrap();
    let mut emulator = WindowsScriptEmulator::new();
    let output = emulator.emulate(
        r#"var f = new ActiveXObject("Scripting.FileSystemObject"); WScript.Echo(f.FileExists("C:\\file.txt"));"#,
        ScriptLanguage::JScript, ScriptHost::CScript, &[] as &[&str], &mut host, 0,
    ).unwrap();
    assert_eq!(output.stdout, ["true"]);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
    assert!(!host
        .0
        .snapshot()
        .trace
        .iter()
        .any(|event| event.kind == EventKind::FileRead));
}

#[test]
fn legacy_append_does_not_read_file_to_estimate_cursor() {
    let mut host = LegacyHost(
        VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(2),
            ..AnalysisLimits::default()
        }),
        false,
    );
    host.0.add_virtual_file(r"C:\file.txt", b"ABC").unwrap();
    let mut emulator = WindowsScriptEmulator::new();
    emulator.emulate(
        r#"var f = new ActiveXObject("Scripting.FileSystemObject"); var output = f.OpenTextFile("C:\\file.txt", 8);"#,
        ScriptLanguage::JScript, ScriptHost::CScript, &[] as &[&str], &mut host, 0,
    ).unwrap();
    host.1 = true;
    emulator
        .emulate(
            r#"output.Write("Z"); output.Write("Y");"#,
            ScriptLanguage::JScript,
            ScriptHost::CScript,
            &[] as &[&str],
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(host.0.virtual_file(r"C:\file.txt"), Some(&b"ABCZY"[..]));
    assert_eq!(host.0.snapshot().limits_reached, 0);
    assert!(!host
        .0
        .snapshot()
        .trace
        .iter()
        .any(|event| event.kind == EventKind::FileRead));
}
