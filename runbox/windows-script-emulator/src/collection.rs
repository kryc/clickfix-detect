use crate::value::Value;
use crate::ScriptError;
use emulator_core::{memory::MemoryReservation, Engine, Host, HostError};

pub(crate) fn stage(
    collection: &Value,
    object_keys: bool,
    host: &mut dyn Host,
    engine: Engine,
    depth: usize,
) -> Result<(Vec<Value>, Option<MemoryReservation>), ScriptError> {
    match collection {
        Value::Array(values) => {
            let values = values.lock().unwrap();
            stage_values(values.iter(), values.len(), host, engine, depth)
        }
        Value::Object(values) if object_keys => {
            let values = values.lock().unwrap();
            let bytes = values
                .len()
                .checked_mul(std::mem::size_of::<Value>())
                .and_then(|bytes| {
                    values
                        .keys()
                        .try_fold(bytes, |bytes, key| bytes.checked_add(key.len()))
                });
            let reservation = reserve(host, bytes, engine, depth)?;
            let mut output = Vec::new();
            output
                .try_reserve_exact(values.len())
                .map_err(|_| memory_error(host, engine, depth))?;
            for key in values.keys() {
                output.push(Value::String(copy_string(key, host, engine, depth)?));
            }
            Ok((output, reservation))
        }
        Value::Object(values) => {
            let values = values.lock().unwrap();
            stage_values(values.values(), values.len(), host, engine, depth)
        }
        _ => Ok((Vec::new(), None)),
    }
}

fn stage_values<'a>(
    values: impl Iterator<Item = &'a Value> + Clone,
    count: usize,
    host: &mut dyn Host,
    engine: Engine,
    depth: usize,
) -> Result<(Vec<Value>, Option<MemoryReservation>), ScriptError> {
    let bytes = count
        .checked_mul(std::mem::size_of::<Value>())
        .and_then(|bytes| {
            values.clone().try_fold(bytes, |bytes, value| {
                let string_bytes = match value {
                    Value::String(value) => value.len(),
                    _ => 0,
                };
                bytes.checked_add(string_bytes)
            })
        });
    let reservation = reserve(host, bytes, engine, depth)?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(count)
        .map_err(|_| memory_error(host, engine, depth))?;
    for value in values {
        output.push(match value {
            Value::String(value) => Value::String(copy_string(value, host, engine, depth)?),
            value => value.clone(),
        });
    }
    Ok((output, reservation))
}

fn reserve(
    host: &mut dyn Host,
    bytes: Option<usize>,
    engine: Engine,
    depth: usize,
) -> Result<Option<MemoryReservation>, ScriptError> {
    let bytes = bytes.ok_or_else(|| memory_error(host, engine, depth))?;
    host.memory_budget()
        .map(|budget| budget.reserve(bytes))
        .transpose()
        .map_err(|_| memory_error(host, engine, depth))
}

fn copy_string(
    value: &str,
    host: &mut dyn Host,
    engine: Engine,
    depth: usize,
) -> Result<String, ScriptError> {
    let mut copy = String::new();
    copy.try_reserve_exact(value.len())
        .map_err(|_| memory_error(host, engine, depth))?;
    copy.push_str(value);
    Ok(copy)
}

fn memory_error(host: &mut dyn Host, engine: Engine, depth: usize) -> ScriptError {
    host.record_resource_limit(
        engine,
        depth,
        "script collection staging memory limit reached",
    );
    HostError::MemoryLimit.into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::Heap;
    use emulator_core::{AnalysisLimits, VirtualHost};
    use std::collections::BTreeMap;

    #[test]
    fn stages_arrays_and_object_entries_at_exact_budget() {
        let heap = Heap::default();
        let array = heap.array(vec![Value::String("abc".into()), Value::Number(1.0)]);
        let object = heap.object(BTreeMap::from([(
            "key".into(),
            Value::String("value".into()),
        )]));
        for (collection, keys, bytes) in [
            (&array, false, 2 * std::mem::size_of::<Value>() + 3),
            (&object, true, std::mem::size_of::<Value>() + 3),
            (&object, false, std::mem::size_of::<Value>() + 5),
        ] {
            for enough in [false, true] {
                let mut host = VirtualHost::new(AnalysisLimits {
                    max_accounted_memory_bytes: Some(bytes - usize::from(!enough)),
                    ..AnalysisLimits::default()
                });
                let result = stage(collection, keys, &mut host, Engine::Wscript, 0);
                if enough {
                    let (_, reservation) = result.unwrap();
                    assert_eq!(host.memory_budget().unwrap().used(), bytes);
                    drop(reservation);
                } else {
                    assert!(matches!(
                        result,
                        Err(ScriptError::Host(HostError::MemoryLimit))
                    ));
                    assert!(host.snapshot().limits_reached > 0);
                }
                assert_eq!(host.memory_budget().unwrap().used(), 0);
            }
        }
    }
}
