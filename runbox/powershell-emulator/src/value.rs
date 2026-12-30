use emulator_core::memory::{MemoryBudget, MemoryReservation};
use emulator_core::{VirtualReadLease, VirtualWriteLease};
use serde::{Deserialize, Serialize, Serializer};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

type AccountedBytes = (Vec<u8>, Option<MemoryReservation>);

#[derive(Debug)]
struct SharedStreamState {
    properties: BTreeMap<String, Value>,
    file_lease: Option<VirtualWriteLease>,
    read_lease: Option<VirtualReadLease>,
    file_closed: bool,
    append_start: Option<usize>,
    readable: bool,
    writable: bool,
}

/// Shared identity for an emulated stream.
///
/// Clones refer to the same mutable stream. Serialization through [`Value`]
/// captures a map snapshot; deserialization does not restore shared identity.
#[derive(Debug, Clone)]
pub struct SharedStream(Arc<Mutex<SharedStreamState>>);

impl SharedStream {
    pub(crate) fn new(properties: BTreeMap<String, Value>) -> Self {
        Self(Arc::new(Mutex::new(SharedStreamState {
            properties,
            file_lease: None,
            read_lease: None,
            file_closed: false,
            append_start: None,
            readable: true,
            writable: true,
        })))
    }

    pub(crate) fn snapshot(&self) -> BTreeMap<String, Value> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .properties
            .clone()
    }

    pub(crate) fn snapshot_accounted(
        &self,
        budget: Option<&MemoryBudget>,
    ) -> Result<(BTreeMap<String, Value>, Option<MemoryReservation>), ()> {
        let state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let bytes = state.properties.values().try_fold(0usize, |total, value| {
            total.checked_add(match value {
                Value::Bytes(bytes) => bytes.len(),
                _ => 0,
            })
        });
        let reservation = budget
            .map(|budget| budget.reserve(bytes.ok_or(())?).map_err(|_| ()))
            .transpose()?;
        let mut properties = BTreeMap::new();
        for (name, value) in &state.properties {
            let value = if let Value::Bytes(bytes) = value {
                let mut copy = Vec::new();
                copy.try_reserve_exact(bytes.len()).map_err(|_| ())?;
                copy.extend_from_slice(bytes);
                Value::Bytes(copy)
            } else {
                value.clone()
            };
            properties.insert(name.clone(), value);
        }
        Ok((properties, reservation))
    }

    pub(crate) fn property(&self, name: &str) -> Option<Value> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .properties
            .get(name)
            .cloned()
    }

    fn property_count(&self) -> usize {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .properties
            .len()
    }

    pub(crate) fn member(&self, name: &str) -> Option<Value> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .properties
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.clone())
    }

    pub(crate) fn member_accounted(
        &self,
        name: &str,
        budget: Option<&MemoryBudget>,
        reservation: &mut Option<MemoryReservation>,
    ) -> Result<Option<Value>, ()> {
        let state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some((_, value)) = state
            .properties
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
        else {
            return Ok(None);
        };
        if let Value::Bytes(bytes) = value {
            if let Some(budget) = budget {
                if let Some(reservation) = reservation {
                    reservation.grow(bytes.len()).map_err(|_| ())?;
                } else {
                    *reservation = Some(budget.reserve(bytes.len()).map_err(|_| ())?);
                }
            }
            let mut copy = Vec::new();
            copy.try_reserve_exact(bytes.len()).map_err(|_| ())?;
            copy.extend_from_slice(bytes);
            Ok(Some(Value::Bytes(copy)))
        } else {
            Ok(Some(value.clone()))
        }
    }

    pub(crate) fn byte_data_len(&self) -> Option<usize> {
        let state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match state.properties.get("Data") {
            Some(Value::Bytes(bytes)) => Some(bytes.len()),
            _ => None,
        }
    }

    pub(crate) fn read_byte_data(
        &self,
        position: usize,
        count: usize,
        budget: Option<&MemoryBudget>,
    ) -> Option<Result<AccountedBytes, ()>> {
        let state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(Value::Bytes(data)) = state.properties.get("Data") else {
            return None;
        };
        let start = position.min(data.len());
        let end = start.saturating_add(count).min(data.len());
        let Ok(reservation) = budget.map(|budget| budget.reserve(end - start)).transpose() else {
            return Some(Err(()));
        };
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(end - start).is_err() {
            return Some(Err(()));
        }
        bytes.extend_from_slice(&data[start..end]);
        Some(Ok((bytes, reservation)))
    }

    pub(crate) fn update(&self, updates: impl IntoIterator<Item = (String, Value)>) {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let properties = &mut state.properties;
        for (name, value) in updates {
            let existing = properties
                .keys()
                .find(|key| key.eq_ignore_ascii_case(&name))
                .cloned()
                .unwrap_or(name);
            properties.insert(existing, value);
        }
    }

    pub(crate) fn set_file_lease(&self, lease: VirtualWriteLease) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .file_lease = Some(lease);
    }

    pub(crate) fn file_lease(&self) -> Option<VirtualWriteLease> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .file_lease
            .clone()
    }

    pub(crate) fn set_read_lease(&self, lease: VirtualReadLease) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .read_lease = Some(lease);
    }

    pub(crate) fn read_lease(&self) -> Option<VirtualReadLease> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .read_lease
            .clone()
    }

    pub(crate) fn close_file(&self) -> (Option<VirtualWriteLease>, Option<VirtualReadLease>) {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.file_closed = true;
        (state.file_lease.take(), state.read_lease.take())
    }

    pub(crate) fn file_is_closed(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .file_closed
    }

    pub(crate) fn set_append_start(&self, position: usize) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .append_start = Some(position);
    }

    pub(crate) fn append_start(&self) -> Option<usize> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .append_start
    }

    pub(crate) fn set_access(&self, readable: bool, writable: bool) {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.readable = readable;
        state.writable = writable;
    }

    pub(crate) fn access(&self) -> (bool, bool) {
        let state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (state.readable, state.writable)
    }
}

impl PartialEq for SharedStream {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum Value {
    Null,
    Bool(bool),
    Number(i64),
    Int64(i64),
    Float(f64),
    String(String),
    /// A string containing UTF-16 code units that cannot be represented in UTF-8.
    Utf16String(Vec<u16>),
    /// A UTF-16 code unit; isolated surrogates become replacement characters in UTF-8 output.
    Char(u16),
    Bytes(Vec<u8>),
    Array(Vec<Value>),
    TypedArray {
        type_name: String,
        values: Vec<Value>,
    },
    Map(BTreeMap<String, Value>),
    #[serde(skip)]
    Stream(SharedStream),
    Object(String),
}

#[derive(Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
enum SerializableValue<'a> {
    Null,
    Bool(bool),
    Number(i64),
    Int64(i64),
    Float(f64),
    String(&'a str),
    Utf16String(&'a [u16]),
    Char(u16),
    Bytes(&'a [u8]),
    Array(&'a [Value]),
    TypedArray {
        type_name: &'a str,
        values: &'a [Value],
    },
    Map(&'a BTreeMap<String, Value>),
    Object(&'a str),
}

impl Serialize for Value {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => SerializableValue::Null.serialize(serializer),
            Self::Bool(value) => SerializableValue::Bool(*value).serialize(serializer),
            Self::Number(value) => SerializableValue::Number(*value).serialize(serializer),
            Self::Int64(value) => SerializableValue::Int64(*value).serialize(serializer),
            Self::Float(value) => SerializableValue::Float(*value).serialize(serializer),
            Self::String(value) => SerializableValue::String(value).serialize(serializer),
            Self::Utf16String(value) => SerializableValue::Utf16String(value).serialize(serializer),
            Self::Char(value) => SerializableValue::Char(*value).serialize(serializer),
            Self::Bytes(value) => SerializableValue::Bytes(value).serialize(serializer),
            Self::Array(value) => SerializableValue::Array(value).serialize(serializer),
            Self::TypedArray { type_name, values } => {
                SerializableValue::TypedArray { type_name, values }.serialize(serializer)
            }
            Self::Map(value) => SerializableValue::Map(value).serialize(serializer),
            Self::Stream(value) => SerializableValue::Map(&value.snapshot()).serialize(serializer),
            Self::Object(value) => SerializableValue::Object(value).serialize(serializer),
        }
    }
}

impl Value {
    pub(crate) fn into_shared_stream(self) -> Self {
        match self {
            Self::Map(properties) => Self::Stream(SharedStream::new(properties)),
            other => other,
        }
    }

    #[must_use]
    pub fn as_string(&self) -> String {
        match self {
            Self::Null => String::new(),
            Self::Bool(value) => {
                if *value {
                    "True".into()
                } else {
                    "False".into()
                }
            }
            Self::Number(value) | Self::Int64(value) => value.to_string(),
            Self::Float(value) => value.to_string(),
            Self::String(value) | Self::Object(value) => value.clone(),
            Self::Utf16String(value) => String::from_utf16_lossy(value),
            Self::Char(value) => char::from_u32(u32::from(*value))
                .unwrap_or(char::REPLACEMENT_CHARACTER)
                .to_string(),
            Self::Bytes(value) => String::from_utf8_lossy(value).into_owned(),
            Self::Array(values) | Self::TypedArray { values, .. } => values
                .iter()
                .map(Self::as_string)
                .collect::<Vec<_>>()
                .join(" "),
            Self::Map(values) => values
                .iter()
                .map(|(key, value)| format!("{key}={}", value.as_string()))
                .collect::<Vec<_>>()
                .join("; "),
            Self::Stream(stream) => Self::Map(stream.snapshot()).as_string(),
        }
    }

    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub fn as_bytes(&self) -> Vec<u8> {
        match self {
            Self::Bytes(value) => value.clone(),
            Self::Array(values) | Self::TypedArray { values, .. } => values
                .iter()
                .filter_map(|value| match value {
                    Self::Number(number) | Self::Int64(number) => u8::try_from(*number).ok(),
                    Self::Float(number) => {
                        let integer = *number as i64;
                        u8::try_from(integer).ok()
                    }
                    _ => None,
                })
                .collect(),
            _ => self.as_string().into_bytes(),
        }
    }

    #[must_use]
    pub fn truthy(&self) -> bool {
        match self {
            Self::Null => false,
            Self::Bool(value) => *value,
            Self::Number(value) | Self::Int64(value) => *value != 0,
            Self::Float(value) => *value != 0.0,
            Self::String(value) | Self::Object(value) => !value.is_empty(),
            Self::Utf16String(value) => !value.is_empty(),
            Self::Bytes(value) => !value.is_empty(),
            Self::Array(value) | Self::TypedArray { values: value, .. } => !value.is_empty(),
            Self::Map(value) => !value.is_empty(),
            Self::Char(_) | Self::Stream(_) => true,
        }
    }

    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Number(value) | Self::Int64(value) => Some(*value),
            Self::Float(value) if value.is_finite() => Some(*value as i64),
            Self::Bool(value) => Some(i64::from(*value)),
            Self::Char(value) => Some(i64::from(*value)),
            Self::String(value) => parse_integer(value),
            _ => None,
        }
    }

    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Number(value) | Self::Int64(value) => Some(*value as f64),
            Self::Float(value) => Some(*value),
            Self::Bool(value) => Some(if *value { 1.0 } else { 0.0 }),
            Self::Char(value) => Some(f64::from(*value)),
            Self::String(value) => value.parse().ok(),
            _ => None,
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::Null => 0,
            Self::String(value) => value.encode_utf16().count(),
            Self::Utf16String(value) => value.len(),
            Self::Object(value) => value.chars().count(),
            Self::Bytes(value) => value.len(),
            Self::Array(value) | Self::TypedArray { values: value, .. } => value.len(),
            Self::Map(value) => value.len(),
            Self::Stream(value) => value.property_count(),
            Self::Char(_) | Self::Bool(_) | Self::Number(_) | Self::Int64(_) | Self::Float(_) => 1,
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[must_use]
    pub fn type_name(&self) -> &str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "bool",
            Self::Number(value) if i32::try_from(*value).is_ok() => "int32",
            Self::Number(_) | Self::Int64(_) => "int64",
            Self::Float(_) => "double",
            Self::String(_) | Self::Utf16String(_) => "string",
            Self::Char(_) => "char",
            Self::Bytes(_) => "byte[]",
            Self::Array(_) => "object[]",
            Self::TypedArray { type_name, .. } => type_name,
            Self::Map(_) | Self::Stream(_) => "hashtable",
            Self::Object(_) => "object",
        }
    }
}

/// Canonical lowercase form of a type reference such as `[System.Int32]`,
/// `Type:string` (a type literal value) or `string[]`.
pub(crate) fn normalize_type_name(name: &str) -> String {
    let name = name.trim();
    let name = name.strip_prefix("Type:").unwrap_or(name).trim();
    let name = name
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(name)
        .trim()
        .to_ascii_lowercase();
    if let Some(element) = name.strip_suffix("[]") {
        return format!("{}[]", normalize_type_name(element));
    }
    let name = name.strip_prefix("system.").unwrap_or(&name);
    match name {
        "int" | "int32" => "int32",
        "int64" | "long" => "int64",
        "double" | "float" | "single" | "decimal" => "double",
        "bool" | "boolean" => "bool",
        "hashtable" | "collections.hashtable" => "hashtable",
        other => other,
    }
    .into()
}

/// Whether `value` is an instance of the normalized type `type_name`.
/// Generic arrays represent `object[]` regardless of their elements.
pub(crate) fn value_is_type(value: &Value, type_name: &str) -> bool {
    match (type_name, value) {
        (_, Value::Null) => false,
        ("object", _)
        | ("array" | "object[]", Value::Array(_))
        | ("array", Value::Bytes(_) | Value::TypedArray { .. }) => true,
        ("object[]", Value::TypedArray { type_name, .. }) if type_name == "string[]" => true,
        ("type" | "runtimetype", Value::Object(name)) => name.starts_with("Type:"),
        (_, Value::Map(values)) if type_name != "hashtable" => values
            .get("__type")
            .is_some_and(|name| normalize_type_name(&name.as_string()) == type_name),
        (_, Value::Stream(stream)) if type_name != "hashtable" => stream
            .property("__type")
            .is_some_and(|name| normalize_type_name(&name.as_string()) == type_name),
        _ => match type_name.strip_suffix("[]") {
            Some(element) => match value {
                Value::Bytes(_) => element == "byte",
                Value::TypedArray {
                    type_name: actual, ..
                } => actual == type_name,
                _ => false,
            },
            None => value.type_name() == type_name,
        },
    }
}

fn parse_integer(value: &str) -> Option<i64> {
    let value = value.trim().replace('_', "");
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        i64::from_str_radix(hex, 16).ok()
    } else if let Some(binary) = value
        .strip_prefix("0b")
        .or_else(|| value.strip_prefix("0B"))
    {
        i64::from_str_radix(binary, 2).ok()
    } else {
        value.parse().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::{value_is_type, SharedStream, Value};
    use std::collections::BTreeMap;

    #[test]
    fn isolated_surrogate_string_round_trips_through_serde() {
        let value = Value::Utf16String(vec![0xd83e]);
        let serialized = serde_json::to_string(&value).unwrap();
        let restored: Value = serde_json::from_str(&serialized).unwrap();
        assert_eq!(restored, value);
        assert!(value_is_type(&restored, "string"));
        assert_eq!(restored.as_string(), "\u{fffd}");
    }

    #[test]
    fn stream_metadata_uses_current_shared_properties() {
        let stream = SharedStream::new(BTreeMap::from([
            ("Data".into(), Value::Bytes(vec![1, 2, 3])),
            (
                "__type".into(),
                Value::String("System.IO.MemoryStream".into()),
            ),
        ]));
        let value = Value::Stream(stream.clone());
        assert_eq!(value.len(), 2);
        assert!(value_is_type(&value, "io.memorystream"));
        assert!(!value_is_type(&value, "io.filestream"));

        stream.update([("Extra".into(), Value::Bool(true))]);
        assert_eq!(value.len(), 3);
        assert!(value_is_type(&value, "hashtable"));
        assert!(!value_is_type(
            &Value::Stream(SharedStream::new(BTreeMap::new())),
            "io.memorystream"
        ));
    }
}
