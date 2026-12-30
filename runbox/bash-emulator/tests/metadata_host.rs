use bash_emulator::{BashEmulator, BashError};
use emulator_core::{
    AnalysisLimits, ArtifactKind, CausalEdge, CooperativeTask, Engine, Host, HostError,
    HostPlatform, NetworkIntent, Observable, ProcessIntent, ProcessResult,
    ScriptSignatureInspection, TraceEvent, VirtualHost,
};

struct HostWithoutMetadata(VirtualHost);

thread_local! {
    static ARTIFACT_MEMORY: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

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

impl Host for HostWithoutMetadata {
    fn limits(&self) -> &AnalysisLimits {
        self.0.limits()
    }

    fn platform(&self) -> HostPlatform {
        HostPlatform::Linux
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

    fn add_artifact(
        &mut self,
        kind: ArtifactKind,
        name: &str,
        media_type: &str,
        bytes: &[u8],
        depth: usize,
    ) -> usize {
        ARTIFACT_MEMORY.with(|used| used.set(self.0.memory_budget().unwrap().used()));
        self.0.add_artifact(kind, name, media_type, bytes, depth)
    }
}

#[test]
fn default_directory_move_honors_evidence_exhaustion() {
    let mut host = HostWithoutMetadata(VirtualHost::linux(AnalysisLimits {
        max_total_evidence_bytes: 1,
        ..AnalysisLimits::default()
    }));
    host.add_artifact(ArtifactKind::DecodedText, "item", "text/plain", b"x", 0);
    assert!(matches!(
        host.check_analysis_limit(),
        Err(HostError::EvidenceLimit)
    ));
    assert!(matches!(
        host.move_directory("/tmp/a", "/tmp/b", Engine::Bash, 0),
        Err(HostError::EvidenceLimit)
    ));
}

#[test]
fn hosts_without_named_stream_support_report_unsupported_operation() {
    let mut host = HostWithoutMetadata(VirtualHost::linux(AnalysisLimits::default()));
    assert!(matches!(
        host.list_alternate_streams("/tmp"),
        Err(HostError::UnsupportedOperation)
    ));
}

#[test]
fn gzip_output_stays_accounted_while_its_artifact_is_recorded() {
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write;

    let data = vec![b'a'; 128];
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&data).unwrap();
    let compressed = encoder.finish().unwrap();
    let mut host = HostWithoutMetadata(VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(data.len() + compressed.len()),
        ..AnalysisLimits::default()
    }));
    let mut emulator = BashEmulator::new();
    emulator.set_stdin(compressed.clone());
    let result = emulator.emulate("gzip -dc", &mut host, 0).unwrap();
    assert_eq!(result.stdout_bytes.as_deref(), Some(data.as_slice()));
    ARTIFACT_MEMORY.with(|used| assert!(used.get() >= data.len() + compressed.len()));
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn default_spawn_process_queues_without_fabricating_an_identifier() {
    let mut host = HostWithoutMetadata(VirtualHost::linux(AnalysisLimits::default()));
    let intent = ProcessIntent {
        program: "example".into(),
        args: Vec::new(),
        command_line: "example".into(),
        origin: "test".into(),
        depth: 0,
        stdin: Vec::new(),
        current_directory: "/tmp".into(),
        causes: Vec::new(),
    };
    assert!(host.spawn_process(intent).unwrap().is_none());
    assert_eq!(host.0.pop_process_intent().unwrap().program, "example");
}

struct UnsupportedTask;

impl CooperativeTask for UnsupportedTask {
    fn step(&mut self, _host: &mut dyn Host) -> Result<Option<ProcessResult>, HostError> {
        unreachable!("unsupported task must not be scheduled")
    }
}

#[test]
fn default_spawn_task_reports_unsupported_without_queueing_a_process() {
    let mut host = HostWithoutMetadata(VirtualHost::linux(AnalysisLimits::default()));
    let intent = ProcessIntent {
        program: "example".into(),
        args: Vec::new(),
        command_line: "example".into(),
        origin: "test".into(),
        depth: 0,
        stdin: Vec::new(),
        current_directory: "/tmp".into(),
        causes: Vec::new(),
    };
    assert!(host
        .spawn_task(intent, Box::new(UnsupportedTask))
        .unwrap()
        .is_none());
    assert!(host.0.pop_process_intent().is_none());
}

#[test]
fn default_environment_snapshots_preserve_cooperative_isolation() {
    let mut host = HostWithoutMetadata(VirtualHost::linux(AnalysisLimits::default()));
    host.set_environment("TEST", "outer");
    let mut execution = BashEmulator::new()
        .start_execution(
            "(export TEST=inner; echo \"$TEST\"); echo \"$TEST\"",
            "bash",
            &[] as &[&str],
            &mut host,
            0,
        )
        .unwrap();
    execution.enable_cooperative_background();
    assert!(execution.step(&mut host).unwrap().is_none());
    host.set_environment("TEST", "changed");
    let result = loop {
        if let Some(result) = execution.step(&mut host).unwrap() {
            break result;
        }
    };
    assert_eq!(result.stdout, ["inner", "changed"]);
    assert_eq!(host.environment("TEST"), Some("changed"));
}

#[test]
fn fallback_file_redirection_keeps_its_memory_reservation() {
    let mut host = HostWithoutMetadata(VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(5),
        ..AnalysisLimits::default()
    }));
    host.0.add_virtual_file("/tmp/input", b"data\n").unwrap();
    host.0.begin_execution();
    let mut execution = BashEmulator::new()
        .start_execution(
            "{ read -r value; echo \"$value\"; } < /tmp/input",
            "bash",
            &[] as &[&str],
            &mut host,
            0,
        )
        .unwrap();
    execution.enable_cooperative_background();
    assert!(execution.step(&mut host).unwrap().is_none());
    assert_eq!(host.memory_budget().unwrap().used(), 5);
    assert_eq!(execution.step(&mut host).unwrap().unwrap().stdout, ["data"]);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
    host.0.end_execution();
}

#[test]
fn metadata_fallback_propagates_resource_errors() {
    for script in [
        "test -e /tmp/input",
        "test ! -f /tmp/input",
        "[[ -e /tmp/input ]]",
        "ls /tmp/input",
        "ls /tmp",
    ] {
        let mut host = HostWithoutMetadata(VirtualHost::linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(0),
            ..AnalysisLimits::default()
        }));
        host.0.add_virtual_file("/tmp/input", b"data").unwrap();
        let result = BashEmulator::new().emulate(script, &mut host, 0);
        assert!(
            matches!(result, Err(BashError::Host(HostError::MemoryLimit))),
            "{script}: {result:?}"
        );
    }
}

#[test]
fn metadata_fallback_preserves_available_and_inaccessible_file_behavior() {
    let mut host = HostWithoutMetadata(VirtualHost::linux(AnalysisLimits::default()));
    host.0.add_virtual_file("/tmp/input", b"data").unwrap();
    host.0.add_virtual_file("/tmp/unreadable", b"data").unwrap();
    host.0
        .set_virtual_file_mode("/tmp/unreadable", 0o200)
        .unwrap();
    let result = BashEmulator::new()
        .emulate(
            "test -s /tmp/input; echo $?; test -e /tmp/missing; echo $?; \
             test -e /tmp/unreadable; echo $?; ls -l /tmp/input",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(&result.stdout[..3], ["0", "1", "1"]);
    assert!(result.stdout[3].contains("/tmp/input"));
    assert_eq!(result.exit_code, 0);
}
