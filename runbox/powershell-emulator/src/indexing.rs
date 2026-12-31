use crate::{PowerShellEmulator, Value};

pub(crate) fn index_value(base: Value, index: Value) -> Value {
    let indexes = match index {
        Value::Array(values) | Value::TypedArray { values, .. } => values,
        other => vec![other],
    };
    if let Value::Map(values) = &base {
        let selected = indexes
            .iter()
            .filter_map(|index| {
                let key = index.as_string();
                values
                    .iter()
                    .find(|(candidate, _)| candidate.eq_ignore_ascii_case(&key))
                    .map(|(_, value)| value.clone())
            })
            .collect::<Vec<_>>();
        return if selected.len() == 1 {
            selected.into_iter().next().unwrap_or(Value::Null)
        } else {
            Value::Array(selected)
        };
    }
    if let Value::String(text) = &base {
        return index_string(text, &indexes);
    }
    if let Value::Utf16String(units) = &base {
        let selected = indexes
            .iter()
            .filter_map(|index| index.as_string().parse::<isize>().ok())
            .filter_map(|index| {
                let index = if index < 0 {
                    isize::try_from(units.len()).ok()?.checked_add(index)?
                } else {
                    index
                };
                usize::try_from(index)
                    .ok()
                    .and_then(|index| units.get(index))
            })
            .map(|&unit| PowerShellEmulator::apply_ast_cast("char", Value::Number(i64::from(unit))))
            .collect::<Vec<_>>();
        return if selected.len() == 1 {
            selected.into_iter().next().unwrap_or(Value::Null)
        } else {
            Value::Array(selected)
        };
    }
    let values = match base {
        Value::Bytes(bytes) => bytes
            .into_iter()
            .map(|byte| Value::Number(i64::from(byte)))
            .collect(),
        Value::Array(values) | Value::TypedArray { values, .. } => values,
        other => vec![other],
    };
    let selected = indexes
        .iter()
        .filter_map(|index| index.as_string().parse::<isize>().ok())
        .filter_map(|index| {
            let actual = if index < 0 {
                isize::try_from(values.len()).ok()?.checked_add(index)?
            } else {
                index
            };
            usize::try_from(actual)
                .ok()
                .and_then(|actual| values.get(actual).cloned())
        })
        .collect::<Vec<_>>();
    if selected.len() == 1 {
        selected.into_iter().next().unwrap_or(Value::Null)
    } else {
        Value::Array(selected)
    }
}

fn index_string(text: &str, indexes: &[Value]) -> Value {
    if let [index] = indexes {
        let unit = index
            .as_string()
            .parse::<isize>()
            .ok()
            .and_then(|index| {
                if index < 0 {
                    isize::try_from(text.encode_utf16().count())
                        .ok()?
                        .checked_add(index)
                } else {
                    Some(index)
                }
            })
            .and_then(|index| usize::try_from(index).ok())
            .and_then(|index| text.encode_utf16().nth(index));
        return unit.map_or_else(
            || Value::Array(Vec::new()),
            |unit| PowerShellEmulator::apply_ast_cast("char", Value::Number(i64::from(unit))),
        );
    }
    let length = text.encode_utf16().count();
    let mut requested = indexes
        .iter()
        .enumerate()
        .filter_map(|(order, index)| {
            let index = index.as_string().parse::<isize>().ok()?;
            let actual = if index < 0 {
                isize::try_from(length).ok()?.checked_add(index)?
            } else {
                index
            };
            let actual = usize::try_from(actual).ok()?;
            (actual < length).then_some((actual, order))
        })
        .collect::<Vec<_>>();
    requested.sort_unstable_by_key(|&(index, _)| index);
    let mut units = text.encode_utf16();
    let mut next = 0;
    let mut previous = None;
    let mut selected = Vec::with_capacity(requested.len());
    for (index, order) in requested {
        let unit = if previous.is_some_and(|(position, _)| position == index) {
            previous.map(|(_, unit)| unit)
        } else {
            let unit = units.nth(index - next);
            next = index + 1;
            previous = unit.map(|unit| (index, unit));
            unit
        };
        if let Some(unit) = unit {
            selected.push((order, unit));
        }
    }
    selected.sort_unstable_by_key(|&(order, _)| order);
    let mut values = selected
        .into_iter()
        .map(|(_, unit)| PowerShellEmulator::apply_ast_cast("char", Value::Number(i64::from(unit))))
        .collect::<Vec<_>>();
    if values.len() == 1 {
        values.pop().unwrap_or(Value::Null)
    } else {
        Value::Array(values)
    }
}

pub(crate) fn assign_index(target: &mut Value, index: &Value, value: &Value) {
    let indexes = match index {
        Value::Array(values) | Value::TypedArray { values, .. } => values,
        value => std::slice::from_ref(value),
    };
    let converted = match target {
        Value::TypedArray { type_name, .. } => {
            PowerShellEmulator::apply_ast_cast(type_name.trim_end_matches("[]"), value.clone())
        }
        _ => value.clone(),
    };
    if matches!(converted, Value::Null) && !matches!(value, Value::Null) {
        return;
    }
    match target {
        Value::Array(values) | Value::TypedArray { values, .. } => {
            for index in indexes {
                let Some(index) = index.as_i64() else {
                    continue;
                };
                let actual = if index < 0 {
                    i64::try_from(values.len())
                        .ok()
                        .and_then(|length| length.checked_add(index))
                } else {
                    Some(index)
                };
                if let Some(actual) = actual.and_then(|value| usize::try_from(value).ok()) {
                    if let Some(slot) = values.get_mut(actual) {
                        *slot = converted.clone();
                    }
                }
            }
        }
        Value::Bytes(values) => {
            let Some(byte) = value.as_i64().and_then(|value| u8::try_from(value).ok()) else {
                return;
            };
            for index in indexes {
                if let Some(index) = index.as_i64().and_then(|value| usize::try_from(value).ok()) {
                    if let Some(slot) = values.get_mut(index) {
                        *slot = byte;
                    }
                }
            }
        }
        Value::Map(values) => {
            for index in indexes {
                values.insert(index.as_string(), value.clone());
            }
        }
        _ => {}
    }
}
