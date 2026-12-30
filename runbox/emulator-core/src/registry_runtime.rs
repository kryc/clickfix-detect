use crate::{Engine, EventKind, Host, Observable, ObservableKind, TraceEvent, VirtualHost};

impl VirtualHost {
    pub(super) fn write_registry_internal(
        &mut self,
        path: &str,
        value: &str,
        engine: Engine,
        depth: usize,
    ) {
        let normalized = path.to_ascii_lowercase();
        self.registry.insert(normalized.clone(), value.into());
        self.add_observable(Observable {
            kind: ObservableKind::RegistryPath,
            value: path.into(),
            source: format!("{engine:?} registry write"),
            depth,
        });
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::RegistryWrite,
                format!("wrote virtual registry value {path}"),
            )
            .with_data("value", value),
        );
    }

    pub(super) fn read_registry_internal(
        &mut self,
        path: &str,
        engine: Engine,
        depth: usize,
    ) -> Option<String> {
        let value = self.registry.get(&path.to_ascii_lowercase()).cloned();
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::RegistryRead,
                format!("read virtual registry value {path}"),
            )
            .with_data("found", value.is_some().to_string()),
        );
        value
    }

    pub(super) fn list_registry_internal(
        &mut self,
        prefix: &str,
        engine: Engine,
        depth: usize,
    ) -> Vec<(String, String)> {
        let normalized = prefix.trim_end_matches('\\').to_ascii_lowercase();
        let child_prefix = format!("{normalized}\\");
        let values = self
            .registry
            .iter()
            .filter(|(path, _)| path.as_str() == normalized || path.starts_with(&child_prefix))
            .map(|(path, value)| (path.clone(), value.clone()))
            .collect::<Vec<_>>();
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::RegistryRead,
                format!("listed virtual registry values under {prefix}"),
            )
            .with_data("count", values.len().to_string()),
        );
        values
    }

    pub(super) fn delete_registry_internal(
        &mut self,
        path: &str,
        recurse: bool,
        engine: Engine,
        depth: usize,
    ) -> usize {
        let normalized = path.to_ascii_lowercase();
        let prefix = format!("{}\\", normalized.trim_end_matches('\\'));
        let keys = self
            .registry
            .keys()
            .filter(|candidate| {
                candidate.as_str() == normalized
                    || (recurse && candidate.starts_with(prefix.as_str()))
            })
            .cloned()
            .collect::<Vec<_>>();
        for key in &keys {
            self.registry.remove(key);
        }
        self.emit(
            TraceEvent::new(
                depth,
                engine,
                EventKind::RegistryWrite,
                format!("deleted virtual registry item {path}"),
            )
            .with_data("removed", keys.len().to_string())
            .with_data("recurse", recurse.to_string()),
        );
        keys.len()
    }
}
