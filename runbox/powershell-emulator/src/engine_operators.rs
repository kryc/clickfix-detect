use super::{
    bitwise_binary, bitwise_shift, compare_values, numeric_binary, values_equal, wildcard_match,
    Engine, EventKind, Host, HostError, PowerShellEmulator, PowerShellError, TraceEvent, Value,
};
use crate::value::{normalize_type_name, value_is_type};

fn repeated_element_bytes(value: &Value) -> Option<usize> {
    match value {
        Value::String(value) | Value::Object(value) => Some(value.len()),
        Value::Utf16String(value) => value.len().checked_mul(std::mem::size_of::<u16>()),
        Value::Bytes(value) => Some(value.len()),
        Value::Array(values) => repeated_array_bytes(values),
        Value::TypedArray { type_name, values } => {
            repeated_array_bytes(values)?.checked_add(type_name.len())
        }
        Value::Map(values) => {
            let entries = values
                .len()
                .checked_mul(std::mem::size_of::<(String, Value)>())?;
            values.iter().try_fold(entries, |total, (key, value)| {
                total
                    .checked_add(key.len())?
                    .checked_add(repeated_element_bytes(value)?)
            })
        }
        _ => Some(0),
    }
}

fn repeated_array_bytes(values: &[Value]) -> Option<usize> {
    let bytes = values.len().checked_mul(std::mem::size_of::<Value>())?;
    values.iter().try_fold(bytes, |total, value| {
        total.checked_add(repeated_element_bytes(value)?)
    })
}

fn clone_repeated_array(values: &[Value]) -> Result<Vec<Value>, std::collections::TryReserveError> {
    let mut output = Vec::new();
    output.try_reserve_exact(values.len())?;
    for value in values {
        output.push(clone_repeated_element(value)?);
    }
    Ok(output)
}

fn clone_repeated_element(value: &Value) -> Result<Value, std::collections::TryReserveError> {
    match value {
        Value::String(text) | Value::Object(text) => {
            let mut output = String::new();
            output.try_reserve_exact(text.len())?;
            output.push_str(text);
            Ok(if matches!(value, Value::String(_)) {
                Value::String(output)
            } else {
                Value::Object(output)
            })
        }
        Value::Bytes(bytes) => {
            let mut output = Vec::new();
            output.try_reserve_exact(bytes.len())?;
            output.extend_from_slice(bytes);
            Ok(Value::Bytes(output))
        }
        Value::Utf16String(units) => {
            let mut output = Vec::new();
            output.try_reserve_exact(units.len())?;
            output.extend_from_slice(units);
            Ok(Value::Utf16String(output))
        }
        Value::Array(values) => Ok(Value::Array(clone_repeated_array(values)?)),
        Value::TypedArray { type_name, values } => {
            let mut cloned_name = String::new();
            cloned_name.try_reserve_exact(type_name.len())?;
            cloned_name.push_str(type_name);
            Ok(Value::TypedArray {
                type_name: cloned_name,
                values: clone_repeated_array(values)?,
            })
        }
        Value::Map(values) => {
            let mut output = std::collections::BTreeMap::new();
            for (key, value) in values {
                let mut cloned_key = String::new();
                cloned_key.try_reserve_exact(key.len())?;
                cloned_key.push_str(key);
                output.insert(cloned_key, clone_repeated_element(value)?);
            }
            Ok(Value::Map(output))
        }
        _ => Ok(value.clone()),
    }
}

fn reserve_array_concatenation(
    values: &mut Vec<Value>,
    additional: usize,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Option<emulator_core::memory::MemoryReservation>, HostError> {
    let bytes = values
        .len()
        .checked_add(additional)
        .and_then(|count| count.checked_mul(std::mem::size_of::<Value>()));
    let Some(bytes) = bytes else {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "array concatenation exceeds the accounted memory limit",
        );
        return Err(HostError::MemoryLimit);
    };
    let reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(bytes))
        .transpose();
    let Ok(reservation) = reservation else {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "array concatenation exceeds the accounted memory limit",
        );
        return Err(HostError::MemoryLimit);
    };
    if values.try_reserve_exact(additional).is_err() {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "array concatenation could not allocate its result",
        );
        return Err(HostError::MemoryLimit);
    }
    Ok(reservation)
}

#[allow(clippy::cast_precision_loss)]
fn add_integers(left: i64, right: i64, long: bool) -> Value {
    left.checked_add(right).map_or_else(
        || Value::Float((i128::from(left) + i128::from(right)) as f64),
        |sum| {
            if long {
                Value::Int64(sum)
            } else if i32::try_from(sum).is_err() {
                Value::Float(sum as f64)
            } else {
                Value::Number(sum)
            }
        },
    )
}

#[allow(clippy::cast_precision_loss)]
fn integer_arithmetic(
    left: &Value,
    right: &Value,
    operation: fn(i128, i128) -> i128,
) -> Option<Value> {
    let (Value::Number(left_number) | Value::Int64(left_number)) = left else {
        return None;
    };
    let (Value::Number(right_number) | Value::Int64(right_number)) = right else {
        return None;
    };
    let long = left.type_name() == "int64" || right.type_name() == "int64";
    let result = operation(i128::from(*left_number), i128::from(*right_number));
    Some(match i64::try_from(result) {
        Ok(result) if long => Value::Int64(result),
        Ok(result) if i32::try_from(result).is_ok() => Value::Number(result),
        _ => Value::Float(result as f64),
    })
}

#[allow(clippy::cast_precision_loss)]
fn integer_division(left: &Value, right: &Value) -> Option<Value> {
    let (Value::Number(numerator) | Value::Int64(numerator)) = left else {
        return None;
    };
    let (Value::Number(denominator) | Value::Int64(denominator)) = right else {
        return None;
    };
    if *denominator == 0 {
        return None;
    }
    let numerator = i128::from(*numerator);
    let denominator = i128::from(*denominator);
    if numerator % denominator != 0 {
        return Some(Value::Float(numerator as f64 / denominator as f64));
    }
    let quotient = numerator / denominator;
    let long = left.type_name() == "int64" || right.type_name() == "int64";
    Some(match i64::try_from(quotient) {
        Ok(value) if long => Value::Int64(value),
        Ok(value) if i32::try_from(value).is_ok() => Value::Number(value),
        _ => Value::Float(quotient as f64),
    })
}

fn repeat_string(
    value: &str,
    count: i64,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, HostError> {
    let requested = usize::try_from(count).unwrap_or(usize::MAX);
    let by_bytes = if value.is_empty() {
        host.limits().max_loop_iterations
    } else {
        host.limits().max_artifact_bytes / value.len()
    };
    let accepted = requested
        .min(host.limits().max_loop_iterations)
        .min(by_bytes);
    if accepted < requested {
        host.emit(TraceEvent::new(
            depth,
            Engine::PowerShell,
            EventKind::LimitReached,
            "string repetition was truncated",
        ));
    }
    let size = value.len().saturating_mul(accepted);
    let reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(size))
        .transpose();
    let Ok(_reservation) = reservation else {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "string repetition exceeds the accounted memory limit",
        );
        return Err(HostError::MemoryLimit);
    };
    let mut output = String::new();
    if output.try_reserve_exact(size).is_err() {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "string repetition could not allocate its result",
        );
        return Err(HostError::MemoryLimit);
    }
    for _ in 0..accepted {
        output.push_str(value);
    }
    Ok(Value::String(output))
}

fn repeat_utf16_string(
    units: &[u16],
    count: i64,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, PowerShellError> {
    let requested = usize::try_from(count).unwrap_or(usize::MAX);
    let text_bytes = std::char::decode_utf16(units.iter().copied())
        .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER).len_utf8())
        .sum::<usize>();
    let by_bytes = if text_bytes == 0 {
        host.limits().max_loop_iterations
    } else {
        host.limits().max_artifact_bytes / text_bytes
    };
    let accepted = requested
        .min(host.limits().max_loop_iterations)
        .min(by_bytes);
    if accepted < requested {
        host.emit(TraceEvent::new(
            depth,
            Engine::PowerShell,
            EventKind::LimitReached,
            "string repetition was truncated",
        ));
    }
    crate::dotnet::string_from_utf16_units(
        units.iter().copied().cycle().take(units.len() * accepted),
        host,
        depth,
    )
}

fn repeat_array(
    values: &[Value],
    count: i64,
    host: &mut dyn Host,
    depth: usize,
) -> Result<Value, HostError> {
    let requested = usize::try_from(count).unwrap_or(usize::MAX);
    let by_items = if values.is_empty() {
        host.limits().max_loop_iterations
    } else {
        host.limits().max_loop_iterations / values.len()
    };
    let accepted = requested.min(by_items);
    if accepted < requested {
        host.emit(TraceEvent::new(
            depth,
            Engine::PowerShell,
            EventKind::LimitReached,
            "array repetition was truncated",
        ));
    }
    let size = values.len().checked_mul(accepted).and_then(|count| {
        let element_bytes = count.checked_mul(std::mem::size_of::<Value>())?;
        let nested_bytes = if accepted == 0 {
            0
        } else {
            values.iter().try_fold(0_usize, |total, value| {
                total.checked_add(repeated_element_bytes(value)?)
            })?
        };
        let bytes = nested_bytes
            .checked_mul(accepted)?
            .checked_add(element_bytes)?;
        Some((count, bytes))
    });
    let Some((count, bytes)) = size else {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "array repetition exceeds the accounted memory limit",
        );
        return Err(HostError::MemoryLimit);
    };
    let reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(bytes))
        .transpose();
    let Ok(_reservation) = reservation else {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "array repetition exceeds the accounted memory limit",
        );
        return Err(HostError::MemoryLimit);
    };
    let mut output = Vec::new();
    if output.try_reserve_exact(count).is_err() {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "array repetition could not allocate its result",
        );
        return Err(HostError::MemoryLimit);
    }
    for _ in 0..accepted {
        for value in values {
            if let Ok(value) = clone_repeated_element(value) {
                output.push(value);
            } else {
                host.record_resource_limit(
                    Engine::PowerShell,
                    depth,
                    "array repetition could not clone its elements",
                );
                return Err(HostError::MemoryLimit);
            }
        }
    }
    Ok(Value::Array(output))
}

impl PowerShellEmulator {
    pub(crate) fn apply_unary(operator: &str, value: Value) -> Value {
        match operator.to_ascii_lowercase().as_str() {
            "-not" | "!" => Value::Bool(!value.truthy()),
            "-bnot" => value.as_i64().map_or(Value::Null, |number| {
                if value.type_name() == "int64" {
                    Value::Int64(!number)
                } else {
                    Value::Number(!number)
                }
            }),
            "-" => integer_arithmetic(&Value::Number(0), &value, |left, right| left - right)
                .unwrap_or_else(|| match value {
                    Value::Float(value) => Value::Float(-value),
                    other => other
                        .as_f64()
                        .map_or(Value::Null, |value| Value::Float(-value)),
                }),
            "+" => value,
            _ => Value::Null,
        }
    }

    pub(crate) fn read_member_accounted(
        receiver: Value,
        member: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Value, PowerShellError> {
        let result = Self::read_member_reserved(receiver, member, host.memory_budget(), &mut None);
        result.map_err(|()| Self::member_memory_error(host, depth))
    }

    pub(crate) fn read_members_accounted(
        values: Vec<Value>,
        member: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Vec<Value>, PowerShellError> {
        let mut reservation = None;
        let result = values
            .into_iter()
            .map(|value| {
                Self::read_member_reserved(value, member, host.memory_budget(), &mut reservation)
            })
            .collect::<Result<Vec<_>, ()>>();
        result.map_err(|()| Self::member_memory_error(host, depth))
    }

    fn member_memory_error(host: &mut dyn Host, depth: usize) -> PowerShellError {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "member property staging memory limit reached",
        );
        HostError::MemoryLimit.into()
    }

    fn read_member_reserved(
        receiver: Value,
        member: &str,
        budget: Option<&emulator_core::memory::MemoryBudget>,
        reservation: &mut Option<emulator_core::memory::MemoryReservation>,
    ) -> Result<Value, ()> {
        if member.eq_ignore_ascii_case("result") {
            return Ok(receiver);
        }
        match receiver {
            Value::Stream(stream) => Ok(stream
                .member_accounted(member, budget, reservation)?
                .unwrap_or(Value::Null)),
            Value::Utf16String(units) if member.eq_ignore_ascii_case("chars") => {
                let size = units
                    .len()
                    .checked_mul(std::mem::size_of::<Value>())
                    .ok_or(())?;
                if let Some(budget) = budget {
                    if let Some(reservation) = reservation {
                        reservation.grow(size).map_err(|_| ())?;
                    } else {
                        *reservation = Some(budget.reserve(size).map_err(|_| ())?);
                    }
                }
                let mut values = Vec::new();
                values.try_reserve_exact(units.len()).map_err(|_| ())?;
                values.extend(units.into_iter().map(Value::Char));
                Ok(Value::Array(values))
            }
            Value::String(text) if member.eq_ignore_ascii_case("chars") => {
                let count = text.encode_utf16().count();
                let string_bytes = text
                    .chars()
                    .filter(|character| character.len_utf16() == 1)
                    .map(char::len_utf8)
                    .try_fold(0usize, usize::checked_add)
                    .ok_or(())?;
                let size = count
                    .checked_mul(std::mem::size_of::<Value>())
                    .and_then(|size| size.checked_add(string_bytes))
                    .ok_or(())?;
                if let Some(budget) = budget {
                    if let Some(reservation) = reservation {
                        reservation.grow(size).map_err(|_| ())?;
                    } else {
                        *reservation = Some(budget.reserve(size).map_err(|_| ())?);
                    }
                }
                let mut values = Vec::new();
                values.try_reserve_exact(count).map_err(|_| ())?;
                for character in text.chars() {
                    if character.len_utf16() == 1 {
                        let mut value = String::new();
                        value
                            .try_reserve_exact(character.len_utf8())
                            .map_err(|_| ())?;
                        value.push(character);
                        values.push(Value::String(value));
                    } else {
                        values.extend(
                            character
                                .encode_utf16(&mut [0; 2])
                                .iter()
                                .copied()
                                .map(Value::Char),
                        );
                    }
                }
                Ok(Value::Array(values))
            }
            Value::Array(values) | Value::TypedArray { values, .. }
                if !member.eq_ignore_ascii_case("length")
                    && !member.eq_ignore_ascii_case("count") =>
            {
                let mut result = Vec::new();
                for value in values {
                    let value = Self::read_member_reserved(value, member, budget, reservation)?;
                    if !matches!(value, Value::Null) {
                        result.push(value);
                    }
                }
                Ok(Value::Array(result))
            }
            other => Ok(PowerShellEmulator::read_member(other, member)),
        }
    }

    pub(crate) fn read_member(receiver: Value, member: &str) -> Value {
        let normalized = member.to_ascii_lowercase();
        if normalized == "result" {
            return receiver;
        }
        match receiver {
            Value::Stream(stream) => stream.member(member).unwrap_or(Value::Null),
            Value::Map(values) => values
                .into_iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(member))
                .map_or(Value::Null, |(_, value)| value),
            Value::String(value) if matches!(normalized.as_str(), "length" | "count") => {
                Value::Number(i64::try_from(value.encode_utf16().count()).unwrap_or(i64::MAX))
            }
            Value::Utf16String(value) if matches!(normalized.as_str(), "length" | "count") => {
                Value::Number(i64::try_from(value.len()).unwrap_or(i64::MAX))
            }
            Value::Utf16String(value) if normalized == "chars" => Value::Array(
                value
                    .into_iter()
                    .map(|unit| Self::apply_ast_cast("char", Value::Number(i64::from(unit))))
                    .collect(),
            ),
            Value::String(value) if normalized == "chars" => Value::Array(
                value
                    .encode_utf16()
                    .map(|unit| Self::apply_ast_cast("char", Value::Number(i64::from(unit))))
                    .collect(),
            ),
            Value::Bytes(value) if matches!(normalized.as_str(), "length" | "count") => {
                Value::Number(i64::try_from(value.len()).unwrap_or(i64::MAX))
            }
            Value::Array(value) | Value::TypedArray { values: value, .. }
                if matches!(normalized.as_str(), "length" | "count") =>
            {
                Value::Number(i64::try_from(value.len()).unwrap_or(i64::MAX))
            }
            Value::Array(values) | Value::TypedArray { values, .. } => Value::Array(
                values
                    .into_iter()
                    .map(|value| Self::read_member(value, member))
                    .filter(|value| !matches!(value, Value::Null))
                    .collect(),
            ),
            Value::Object(value)
                if value.eq_ignore_ascii_case("Type:Ref") && normalized == "assembly" =>
            {
                Value::Object("Assembly:System.Management.Automation".into())
            }
            Value::Object(value)
                if value.to_ascii_lowercase().starts_with("reflectionmember:")
                    && normalized == "methodhandle" =>
            {
                Value::Object("RuntimeMethodHandle".into())
            }
            Value::Object(value) if normalized == "typename" => Value::String(value),
            _ => Value::Null,
        }
    }

    #[allow(clippy::cast_precision_loss, clippy::too_many_lines)]
    pub(crate) fn apply_binary(
        &mut self,
        left: Value,
        operator: &str,
        right: Value,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Value, PowerShellError> {
        let normalized = operator.to_ascii_lowercase();
        Ok(match normalized.as_str() {
            "+" => match (left, right) {
                (Value::Number(left), Value::Number(right))
                    if i32::try_from(left).is_err() || i32::try_from(right).is_err() =>
                {
                    add_integers(left, right, true)
                }
                (Value::Number(left), Value::Number(right)) => add_integers(left, right, false),
                (Value::Int64(left), Value::Number(right) | Value::Int64(right))
                | (Value::Number(left), Value::Int64(right)) => add_integers(left, right, true),
                (Value::Float(left), Value::Float(right)) => Value::Float(left + right),
                (Value::Number(left) | Value::Int64(left), Value::Float(right)) => {
                    Value::Float(left as f64 + right)
                }
                (Value::Float(left), Value::Number(right) | Value::Int64(right)) => {
                    Value::Float(left + right as f64)
                }
                (Value::String(left), Value::String(right)) => {
                    let size = left.len().saturating_add(right.len());
                    let reservation = host
                        .memory_budget()
                        .map(|budget| budget.reserve(size))
                        .transpose();
                    let Ok(_reservation) = reservation else {
                        host.record_resource_limit(
                            Engine::PowerShell,
                            depth,
                            "string concatenation exceeds the accounted memory limit",
                        );
                        return Err(HostError::MemoryLimit.into());
                    };
                    let mut output = String::new();
                    if output.try_reserve_exact(size).is_err() {
                        host.record_resource_limit(
                            Engine::PowerShell,
                            depth,
                            "string concatenation could not allocate its result",
                        );
                        return Err(HostError::MemoryLimit.into());
                    }
                    output.push_str(&left);
                    output.push_str(&right);
                    Value::String(output)
                }
                (Value::Utf16String(left), Value::Utf16String(right)) => {
                    crate::dotnet::string_from_utf16_units(
                        left.iter().chain(&right).copied(),
                        host,
                        depth,
                    )?
                }
                (Value::Utf16String(left), Value::Char(right)) => {
                    crate::dotnet::string_from_utf16_units(
                        left.iter().copied().chain(std::iter::once(right)),
                        host,
                        depth,
                    )?
                }
                (Value::String(left), Value::Char(right)) if (0xd800..=0xdfff).contains(&right) => {
                    crate::dotnet::string_from_utf16_units(
                        left.encode_utf16().chain(std::iter::once(right)),
                        host,
                        depth,
                    )?
                }
                (Value::Bytes(mut left), Value::Bytes(right)) => {
                    let size = left.len().saturating_add(right.len());
                    let reservation = host
                        .memory_budget()
                        .map(|budget| budget.reserve(size))
                        .transpose();
                    let Ok(_reservation) = reservation else {
                        host.record_resource_limit(
                            Engine::PowerShell,
                            depth,
                            "byte concatenation exceeds the accounted memory limit",
                        );
                        return Err(HostError::MemoryLimit.into());
                    };
                    if left.try_reserve_exact(right.len()).is_err() {
                        host.record_resource_limit(
                            Engine::PowerShell,
                            depth,
                            "byte concatenation could not allocate its result",
                        );
                        return Err(HostError::MemoryLimit.into());
                    }
                    left.extend(right);
                    Value::Bytes(left)
                }
                (
                    Value::Array(mut left)
                    | Value::TypedArray {
                        values: mut left, ..
                    },
                    Value::Array(right) | Value::TypedArray { values: right, .. },
                ) => {
                    let _reservation =
                        reserve_array_concatenation(&mut left, right.len(), host, depth)?;
                    left.extend(right);
                    Value::Array(left)
                }
                (
                    Value::Array(mut left)
                    | Value::TypedArray {
                        values: mut left, ..
                    },
                    right,
                ) => {
                    let _reservation = reserve_array_concatenation(&mut left, 1, host, depth)?;
                    left.push(right);
                    Value::Array(left)
                }
                (
                    left,
                    Value::Array(mut right)
                    | Value::TypedArray {
                        values: mut right, ..
                    },
                ) => {
                    let _reservation = reserve_array_concatenation(&mut right, 1, host, depth)?;
                    right.insert(0, left);
                    Value::Array(right)
                }
                (Value::Utf16String(left), right) => {
                    let right = right.as_string();
                    crate::dotnet::string_from_utf16_units(
                        left.iter().copied().chain(right.encode_utf16()),
                        host,
                        depth,
                    )?
                }
                (Value::Char(left), Value::Utf16String(right)) => {
                    crate::dotnet::string_from_utf16_units(
                        std::iter::once(left).chain(right.iter().copied()),
                        host,
                        depth,
                    )?
                }
                (left, Value::Utf16String(right)) => {
                    let left = left.as_string();
                    crate::dotnet::string_from_utf16_units(
                        left.encode_utf16().chain(right.iter().copied()),
                        host,
                        depth,
                    )?
                }
                (left, right) => {
                    Value::String(format!("{}{}", left.as_string(), right.as_string()))
                }
            },
            "-" => integer_arithmetic(&left, &right, |left, right| left - right)
                .unwrap_or_else(|| numeric_binary(&left, &right, |left, right| left - right)),
            "*" => match (&left, &right) {
                (Value::String(value), Value::Number(count) | Value::Int64(count))
                    if *count >= 0 =>
                {
                    repeat_string(value, *count, host, depth)?
                }
                (Value::Utf16String(value), Value::Number(count) | Value::Int64(count))
                    if *count >= 0 =>
                {
                    repeat_utf16_string(value, *count, host, depth)?
                }
                (
                    Value::Array(values) | Value::TypedArray { values, .. },
                    Value::Number(count) | Value::Int64(count),
                ) if *count >= 0 => repeat_array(values, *count, host, depth)?,
                _ => integer_arithmetic(&left, &right, |left, right| left * right)
                    .unwrap_or_else(|| numeric_binary(&left, &right, |left, right| left * right)),
            },
            "/" => {
                if right.as_f64() == Some(0.0) {
                    host.unsupported(Engine::PowerShell, depth, "division by zero");
                    Value::Null
                } else {
                    integer_division(&left, &right).unwrap_or_else(|| {
                        numeric_binary(&left, &right, |left, right| left / right)
                    })
                }
            }
            "%" => {
                let long_result = left.type_name() == "int64" || right.type_name() == "int64";
                let Some(left) = left.as_i64() else {
                    return Ok(Value::Null);
                };
                let Some(right) = right.as_i64() else {
                    return Ok(Value::Null);
                };
                if right == 0 {
                    host.unsupported(Engine::PowerShell, depth, "remainder by zero");
                    Value::Null
                } else if long_result {
                    Value::Int64(left.checked_rem(right).unwrap_or(0))
                } else {
                    Value::Number(left.checked_rem(right).unwrap_or(0))
                }
            }
            "-and" => Value::Bool(left.truthy() && right.truthy()),
            "-or" => Value::Bool(left.truthy() || right.truthy()),
            "-xor" => Value::Bool(left.truthy() ^ right.truthy()),
            "-band" => bitwise_binary(&left, &right, |left, right| left & right),
            "-bor" => bitwise_binary(&left, &right, |left, right| left | right),
            "-bxor" => bitwise_binary(&left, &right, |left, right| left ^ right),
            "-shl" => bitwise_shift(&left, &right, true),
            "-shr" => bitwise_shift(&left, &right, false),
            "-join" => {
                let separator = right.as_string();
                let values = match left {
                    Value::Array(values) | Value::TypedArray { values, .. } => values,
                    other => vec![other],
                };
                crate::dotnet::join_text_values(&values, &separator, host, depth)?
            }
            "-replace" | "-ireplace" | "-creplace" => {
                let replacement_parts = match right {
                    Value::Array(parts) | Value::TypedArray { values: parts, .. } => parts,
                    other => vec![other],
                };
                let pattern = replacement_parts
                    .first()
                    .map_or_else(String::new, Value::as_string);
                let replacement = replacement_parts
                    .get(1)
                    .map_or_else(String::new, Value::as_string);
                let mut builder = regex::RegexBuilder::new(&pattern);
                builder.case_insensitive(normalized != "-creplace");
                match builder.build() {
                    Ok(regex) => Value::String(
                        regex
                            .replace_all(&left.as_string(), replacement.as_str())
                            .into_owned(),
                    ),
                    Err(_) => Value::String(left.as_string().replace(&pattern, &replacement)),
                }
            }
            "-split" | "-isplit" | "-csplit" => {
                let pattern = right.as_string();
                let mut builder = regex::RegexBuilder::new(&pattern);
                builder.case_insensitive(normalized != "-csplit");
                match builder.build() {
                    Ok(regex) => Value::Array(
                        regex
                            .split(&left.as_string())
                            .map(|part| Value::String(part.into()))
                            .collect(),
                    ),
                    Err(_) => Value::Array(
                        left.as_string()
                            .split(&pattern)
                            .map(|part| Value::String(part.into()))
                            .collect(),
                    ),
                }
            }
            "-f" => {
                let arguments = match right {
                    Value::Array(values) | Value::TypedArray { values, .. } => values,
                    other => vec![other],
                };
                let mut output = left.as_string();
                for (index, value) in arguments.iter().enumerate() {
                    output = output.replace(&format!("{{{index}}}"), &value.as_string());
                }
                Value::String(output)
            }
            ".." => {
                let start = left.as_i64().unwrap_or_default();
                let end = right.as_i64().unwrap_or_default();
                let requested = start.abs_diff(end).saturating_add(1);
                let maximum = host.limits().max_loop_iterations;
                if requested > u64::try_from(maximum).unwrap_or(u64::MAX) {
                    host.emit(TraceEvent::new(
                        depth,
                        Engine::PowerShell,
                        EventKind::LimitReached,
                        "numeric range was truncated",
                    ));
                }
                let values = if start <= end {
                    (start..=end).take(maximum).map(Value::Number).collect()
                } else {
                    (end..=start)
                        .rev()
                        .take(maximum)
                        .map(Value::Number)
                        .collect()
                };
                Value::Array(values)
            }
            "-eq" | "-ieq" => Value::Bool(values_equal(&left, &right, false)),
            "-ceq" => Value::Bool(values_equal(&left, &right, true)),
            "-ne" | "-ine" => Value::Bool(!values_equal(&left, &right, false)),
            "-cne" => Value::Bool(!values_equal(&left, &right, true)),
            "-lt" | "-ilt" | "-clt" => compare_values(&left, &right, std::cmp::Ordering::is_lt),
            "-le" | "-ile" | "-cle" => compare_values(&left, &right, std::cmp::Ordering::is_le),
            "-gt" | "-igt" | "-cgt" => compare_values(&left, &right, std::cmp::Ordering::is_gt),
            "-ge" | "-ige" | "-cge" => compare_values(&left, &right, std::cmp::Ordering::is_ge),
            "-like" | "-ilike" | "-clike" | "-notlike" | "-inotlike" | "-cnotlike" => {
                let case_sensitive = normalized.starts_with("-c");
                let matched = wildcard_match(&left.as_string(), &right.as_string(), case_sensitive);
                Value::Bool(if normalized.contains("not") {
                    !matched
                } else {
                    matched
                })
            }
            "-match" | "-imatch" | "-cmatch" | "-notmatch" | "-inotmatch" | "-cnotmatch" => {
                let mut builder = regex::RegexBuilder::new(&right.as_string());
                builder.case_insensitive(!normalized.starts_with("-c"));
                let matched = builder.build().ok().and_then(|regex| {
                    regex.captures(&left.as_string()).map(|captures| {
                        let values = captures
                            .iter()
                            .enumerate()
                            .filter_map(|(index, capture)| {
                                capture.map(|capture| {
                                    (index.to_string(), Value::String(capture.as_str().into()))
                                })
                            })
                            .collect();
                        self.variables.insert("matches".into(), Value::Map(values));
                    })
                });
                let matched = matched.is_some();
                Value::Bool(if normalized.contains("notmatch") {
                    !matched
                } else {
                    matched
                })
            }
            "-contains" | "-icontains" | "-ccontains" | "-notcontains" | "-inotcontains"
            | "-cnotcontains" => {
                let case_sensitive = normalized.starts_with("-c");
                let values = match left {
                    Value::Array(values) | Value::TypedArray { values, .. } => values,
                    other => vec![other],
                };
                let contains = values
                    .iter()
                    .any(|value| values_equal(value, &right, case_sensitive));
                Value::Bool(if normalized.contains("notcontains") {
                    !contains
                } else {
                    contains
                })
            }
            "-in" | "-notin" => {
                let values = match right {
                    Value::Array(values) | Value::TypedArray { values, .. } => values,
                    other => vec![other],
                };
                let contains = values.iter().any(|value| values_equal(&left, value, false));
                Value::Bool(if normalized == "-notin" {
                    !contains
                } else {
                    contains
                })
            }
            "-is" | "-isnot" => {
                let matches = value_is_type(&left, &normalize_type_name(&right.as_string()));
                Value::Bool(if normalized == "-isnot" {
                    !matches
                } else {
                    matches
                })
            }
            _ => {
                host.unsupported(
                    Engine::PowerShell,
                    depth,
                    &format!("unsupported binary operator {operator}"),
                );
                Value::Null
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use emulator_core::{AnalysisLimits, VirtualHost};

    #[test]
    fn unary_negation_promotes_signed_integer_minima() {
        assert_eq!(
            PowerShellEmulator::apply_unary("-", Value::Int64(i64::MIN)),
            Value::Float(9_223_372_036_854_775_808.0)
        );
        assert_eq!(
            PowerShellEmulator::apply_unary("-", Value::Number(i64::from(i32::MIN))),
            Value::Float(2_147_483_648.0)
        );
    }

    #[test]
    fn integer_division_preserves_precision_and_promotes_overflow() {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let mut emulator = PowerShellEmulator::new();
        for (left, right, expected) in [
            (
                Value::Int64(i64::MAX),
                Value::Number(1),
                Value::Int64(i64::MAX),
            ),
            (
                Value::Int64(9_007_199_254_740_993),
                Value::Number(3),
                Value::Int64(3_002_399_751_580_331),
            ),
            (
                Value::Number(i64::from(i32::MIN)),
                Value::Number(-1),
                Value::Float(2_147_483_648.0),
            ),
            (
                Value::Int64(i64::MIN),
                Value::Number(-1),
                Value::Float(9_223_372_036_854_775_808.0),
            ),
            (Value::Number(7), Value::Number(2), Value::Float(3.5)),
        ] {
            assert_eq!(
                emulator
                    .apply_binary(left, "/", right, &mut host, 0)
                    .unwrap(),
                expected
            );
        }
    }

    #[test]
    fn integer_overflow_promotes_after_exact_arithmetic() {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let mut emulator = PowerShellEmulator::new();
        for (left, operator, right, expected) in [
            (
                8_589_668_964_311_048_266,
                "+",
                6_508_257_986_479_908_048,
                1.509_792_695_079_095_7e19,
            ),
            (
                7_199_588_397_242_152_123,
                "-",
                -5_617_457_207_545_143_422,
                1.281_704_560_478_729_6e19,
            ),
            (
                6_995_176_226_199_581_250,
                "*",
                156_798,
                1.096_829_641_915_641_9e24,
            ),
        ] {
            assert_eq!(
                emulator
                    .apply_binary(
                        Value::Int64(left),
                        operator,
                        Value::Int64(right),
                        &mut host,
                        0
                    )
                    .unwrap(),
                Value::Float(expected)
            );
        }
    }

    #[test]
    fn integer_remainder_handles_minimum_value_divided_by_negative_one() {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let result = PowerShellEmulator::new()
            .apply_binary(Value::Int64(i64::MIN), "%", Value::Number(-1), &mut host, 0)
            .unwrap();
        assert_eq!(result, Value::Int64(0));
    }

    #[test]
    fn integer_subtraction_and_multiplication_preserve_precision_and_promote_overflow() {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let mut emulator = PowerShellEmulator::new();
        for (left, operator, right, expected) in [
            (
                Value::Int64(i64::MAX),
                "-",
                Value::Number(1),
                Value::Int64(i64::MAX - 1),
            ),
            (
                Value::Number(i64::from(i32::MIN)),
                "-",
                Value::Number(1),
                Value::Float(-2_147_483_649.0),
            ),
            (
                Value::Int64(9_007_199_254_740_993),
                "*",
                Value::Number(1),
                Value::Int64(9_007_199_254_740_993),
            ),
            (
                Value::Number(i64::from(i32::MAX)),
                "*",
                Value::Number(2),
                Value::Float(4_294_967_294.0),
            ),
            (
                Value::Int64(i64::MAX),
                "*",
                Value::Number(2),
                Value::Float(18_446_744_073_709_551_616.0),
            ),
        ] {
            assert_eq!(
                emulator
                    .apply_binary(left, operator, right, &mut host, 0)
                    .unwrap(),
                expected
            );
        }
    }

    #[test]
    fn integer_addition_promotes_on_i32_overflow() {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let mut emulator = PowerShellEmulator::new();
        for (left, right, expected) in [
            (i64::from(i32::MAX), 1, 2_147_483_648.0),
            (i64::from(i32::MIN), -1, -2_147_483_649.0),
        ] {
            assert_eq!(
                emulator
                    .apply_binary(Value::Number(left), "+", Value::Number(right), &mut host, 0)
                    .unwrap(),
                Value::Float(expected)
            );
        }
    }

    #[test]
    fn integer_addition_promotes_on_i64_overflow() {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let mut emulator = PowerShellEmulator::new();
        for (left, right, expected) in [
            (i64::MAX, 1, 9_223_372_036_854_775_808.0),
            (i64::MIN, -1, -9_223_372_036_854_775_808.0),
        ] {
            assert_eq!(
                emulator
                    .apply_binary(Value::Int64(left), "+", Value::Number(right), &mut host, 0)
                    .unwrap(),
                Value::Float(expected)
            );
        }
    }

    #[test]
    fn array_concatenation_respects_the_accounted_memory_limit() {
        let size = 3 * std::mem::size_of::<Value>();
        for (limit, succeeds) in [(size - 1, false), (size, true)] {
            for (left, right) in [
                (
                    Value::Array(vec![Value::Number(1), Value::Number(2)]),
                    Value::Array(vec![Value::Number(3)]),
                ),
                (
                    Value::Array(vec![Value::Number(1), Value::Number(2)]),
                    Value::Number(3),
                ),
                (
                    Value::Number(1),
                    Value::Array(vec![Value::Number(2), Value::Number(3)]),
                ),
            ] {
                let mut host = VirtualHost::new(AnalysisLimits {
                    max_accounted_memory_bytes: Some(limit),
                    ..AnalysisLimits::default()
                });
                let result = PowerShellEmulator::new().apply_binary(left, "+", right, &mut host, 0);
                if succeeds {
                    assert_eq!(
                        result.unwrap(),
                        Value::Array(vec![Value::Number(1), Value::Number(2), Value::Number(3)])
                    );
                } else {
                    assert!(matches!(
                        result,
                        Err(PowerShellError::Host(HostError::MemoryLimit))
                    ));
                }
            }
        }
    }

    #[test]
    fn array_repetition_accounts_byte_and_object_clones() {
        let size = 4 * std::mem::size_of::<Value>() + 10;
        for (limit, succeeds) in [(size - 1, false), (size, true)] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit),
                ..AnalysisLimits::default()
            });
            let value = Value::Array(vec![Value::Bytes(vec![1, 2]), Value::Object("abc".into())]);
            let result =
                PowerShellEmulator::new().apply_binary(value, "*", Value::Number(2), &mut host, 0);
            if succeeds {
                assert!(matches!(result, Ok(Value::Array(values)) if values.len() == 4));
            } else {
                assert!(matches!(
                    result,
                    Err(PowerShellError::Host(HostError::MemoryLimit))
                ));
            }
        }
    }

    #[test]
    fn array_repetition_accounts_nested_array_allocations() {
        let size = 6 * std::mem::size_of::<Value>() + 18;
        for (limit, succeeds) in [(size - 1, false), (size, true)] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit),
                ..AnalysisLimits::default()
            });
            let value = Value::Array(vec![Value::Array(vec![Value::TypedArray {
                type_name: "char[]".into(),
                values: vec![Value::String("abc".into())],
            }])]);
            let Value::Array(elements) = &value else {
                unreachable!()
            };
            let expected = vec![elements[0].clone(), elements[0].clone()];
            let result =
                PowerShellEmulator::new().apply_binary(value, "*", Value::Number(2), &mut host, 0);
            if succeeds {
                assert!(matches!(result, Ok(Value::Array(values)) if values == expected));
            } else {
                assert!(matches!(
                    result,
                    Err(PowerShellError::Host(HostError::MemoryLimit))
                ));
            }
        }
    }

    #[test]
    fn array_repetition_accounts_nested_map_contents() {
        let size =
            2 * (2 * std::mem::size_of::<Value>() + std::mem::size_of::<(String, Value)>() + 6);
        for (limit, succeeds) in [(size - 1, false), (size, true)] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit),
                ..AnalysisLimits::default()
            });
            let map = std::collections::BTreeMap::from([(
                "key".into(),
                Value::Array(vec![Value::String("abc".into())]),
            )]);
            let value = Value::Array(vec![Value::Map(map)]);
            let Value::Array(elements) = &value else {
                unreachable!()
            };
            let expected = vec![elements[0].clone(), elements[0].clone()];
            let result =
                PowerShellEmulator::new().apply_binary(value, "*", Value::Number(2), &mut host, 0);
            if succeeds {
                assert!(matches!(result, Ok(Value::Array(values)) if values == expected));
            } else {
                assert!(matches!(
                    result,
                    Err(PowerShellError::Host(HostError::MemoryLimit))
                ));
            }
        }
    }
}
