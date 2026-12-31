use emulator_core::{
    AnalysisLimits, ArtifactKind, CausalEdge, Engine, Host, HostError, HostPlatform, NetworkIntent,
    Observable, ProcessIntent, ScriptSignatureInspection, TraceEvent, VirtualHost,
};

pub struct HostWithoutFileSize {
    pub inner: VirtualHost,
    read_error_path: Option<String>,
}

impl HostWithoutFileSize {
    pub fn new(inner: VirtualHost) -> Self {
        Self {
            inner,
            read_error_path: None,
        }
    }

    pub fn with_read_error(inner: VirtualHost, path: &str) -> Self {
        Self {
            inner,
            read_error_path: Some(path.into()),
        }
    }

    fn read_fails_for(&self, path: &str) -> bool {
        self.read_error_path
            .as_deref()
            .is_none_or(|error_path| error_path == path)
    }
}

macro_rules! forward_mut {
    ($(fn $name:ident(&mut self, $($arg:ident: $arg_type:ty),*) $(-> $ret:ty)?;)*) => {
        $(fn $name(&mut self, $($arg: $arg_type),*) $(-> $ret)? {
            Host::$name(&mut self.inner, $($arg),*)
        })*
    };
}

macro_rules! forward_ref {
    ($(fn $name:ident(&self, $($arg:ident: $arg_type:ty),*) $(-> $ret:ty)?;)*) => {
        $(fn $name(&self, $($arg: $arg_type),*) $(-> $ret)? {
            Host::$name(&self.inner, $($arg),*)
        })*
    };
}

impl Host for HostWithoutFileSize {
    fn limits(&self) -> &AnalysisLimits {
        self.inner.limits()
    }

    fn platform(&self) -> HostPlatform {
        self.inner.platform()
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
    fn read_file(&mut self, path: &str, engine: Engine, depth: usize) -> Option<Vec<u8>> {
        if self.read_fails_for(path) {
            None
        } else {
            self.inner.read_file(path, engine, depth)
        }
    }

    fn try_read_file(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Result<Option<Vec<u8>>, HostError> {
        if self.read_fails_for(path) {
            Err(HostError::MemoryLimit)
        } else {
            self.inner.try_read_file(path, engine, depth)
        }
    }

    fn add_artifact(
        &mut self,
        kind: ArtifactKind,
        name: &str,
        media_type: &str,
        bytes: &[u8],
        depth: usize,
    ) -> usize {
        self.inner
            .add_artifact(kind, name, media_type, bytes, depth)
    }
}
