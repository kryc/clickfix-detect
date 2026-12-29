use super::{argument, com, ComRef, EventKind, Host, Runtime, ScriptError, TraceEvent, Value};
use crate::value::ArrayRef;

impl Runtime {
    pub(super) fn call_member(
        &mut self,
        receiver: Value,
        member: &str,
        arguments: &[Value],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Value, ScriptError> {
        let lower = member.to_ascii_lowercase();
        if let Value::Com(id) = receiver {
            return com::call(self, id.id, &lower, arguments, host, depth);
        }
        if let Value::Object(object) = &receiver {
            let object = object.lock().unwrap().clone();
            let kind = object.get("__kind").map(Value::string).unwrap_or_default();
            match (kind.as_str(), lower.as_str()) {
                ("wscript", "echo") => {
                    let output = arguments
                        .iter()
                        .map(Value::string)
                        .collect::<Vec<_>>()
                        .join(" ");
                    self.stdout.push(output.clone());
                    host.emit(TraceEvent::new(
                        depth,
                        self.engine(),
                        EventKind::Output,
                        output,
                    ));
                    return Ok(Value::Undefined);
                }
                ("wscript", "sleep") => return Ok(Value::Undefined),
                ("wscript", "quit") => {
                    self.exit_code = argument(arguments, 0).number() as i32;
                    self.exited = true;
                    return Ok(Value::Undefined);
                }
                ("wscript", "createobject") | ("wscript", "getobject") => {
                    return Ok(Value::Com(ComRef::new(com::create(
                        self,
                        &argument(arguments, 0).string(),
                    ))));
                }
                ("wscript", "arguments") => {
                    let values = object
                        .get("arguments")
                        .and_then(Value::array_items)
                        .unwrap_or_default();
                    return Ok(values
                        .get(argument(arguments, 0).number().max(0.0) as usize)
                        .cloned()
                        .unwrap_or(Value::Undefined));
                }
                ("string_constructor", "fromcharcode") => {
                    return Ok(Value::String(
                        arguments
                            .iter()
                            .map(|value| {
                                char::from_u32(value.number() as u32).unwrap_or('\u{fffd}')
                            })
                            .collect(),
                    ));
                }
                ("document", "write" | "writeln") => {
                    let output = argument(arguments, 0).string();
                    self.stdout.push(output.clone());
                    host.emit(TraceEvent::new(
                        depth,
                        self.engine(),
                        EventKind::Output,
                        output,
                    ));
                    return Ok(Value::Undefined);
                }
                ("window", "close") => {
                    self.exited = true;
                    return Ok(Value::Undefined);
                }
                _ => {}
            }
        }
        match (&receiver, lower.as_str()) {
            (Value::String(text), "charcodeat") => Ok(Value::Number(
                text.chars()
                    .nth(argument(arguments, 0).number().max(0.0) as usize)
                    .map_or(f64::NAN, |value| u32::from(value) as f64),
            )),
            (Value::String(text), "substring" | "substr" | "slice") => {
                Ok(Value::String(string_slice(text, &lower, arguments)))
            }
            (Value::String(text), "split") => Ok(self.heap.array(
                text.split(&argument(arguments, 0).string())
                    .map(|part| Value::String(part.into()))
                    .collect(),
            )),
            (Value::String(text), "replace") => Ok(Value::String(text.replacen(
                &argument(arguments, 0).string(),
                &argument(arguments, 1).string(),
                1,
            ))),
            (Value::String(text), "tolowercase") => Ok(Value::String(text.to_lowercase())),
            (Value::String(text), "touppercase") => Ok(Value::String(text.to_uppercase())),
            (Value::Array(values), "join") => Ok(Value::String(Value::join(
                values,
                &argument(arguments, 0).string(),
            ))),
            (Value::Array(values), "reverse") => {
                values.lock().unwrap().reverse();
                Ok(receiver.clone())
            }
            (Value::Array(values), "item") => {
                let index = argument(arguments, 0).number().max(0.0) as usize;
                Ok(values
                    .lock()
                    .unwrap()
                    .get(index)
                    .cloned()
                    .unwrap_or(Value::Undefined))
            }
            (Value::Array(values), "push") => {
                let mut values = values.lock().unwrap();
                values.extend(arguments.iter().cloned());
                Ok(Value::Number(values.len() as f64))
            }
            _ => {
                host.unsupported(
                    self.engine(),
                    depth,
                    &format!("unsupported script member call {member}"),
                );
                Ok(Value::Undefined)
            }
        }
    }

    pub fn get_member(
        &self,
        receiver: &Value,
        member: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Value, ScriptError> {
        let lower = member.to_ascii_lowercase();
        Ok(match receiver {
            Value::String(text) if lower == "length" => Value::Number(text.chars().count() as f64),
            Value::Array(values) if lower == "length" || lower == "count" => {
                Value::Number(values.lock().unwrap().len() as f64)
            }
            Value::Array(values) => member
                .parse::<usize>()
                .ok()
                .and_then(|index| values.lock().unwrap().get(index).cloned())
                .unwrap_or(Value::Undefined),
            Value::Object(values) => {
                let values = values.lock().unwrap();
                values
                    .get(member)
                    .or_else(|| {
                        values
                            .iter()
                            .find(|(key, _)| key.eq_ignore_ascii_case(member))
                            .map(|(_, value)| value)
                    })
                    .cloned()
                    .unwrap_or(Value::Undefined)
            }
            Value::Com(id) => com::get(self, id.id, &lower, host, depth)?,
            _ => Value::Undefined,
        })
    }

    pub(super) fn set_member(
        &mut self,
        receiver: Value,
        member: &str,
        value: Value,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<(), ScriptError> {
        if let Value::Com(id) = receiver {
            return com::set(
                self,
                id.id,
                &member.to_ascii_lowercase(),
                value,
                host,
                depth,
            );
        }
        if member.eq_ignore_ascii_case("location") {
            self.variables.insert("location".into(), value.clone());
        }
        match receiver {
            Value::Array(values) => self.set_array_member(&values, member, value, host, depth),
            Value::Object(entries) => {
                entries.lock().unwrap().insert(member.to_owned(), value);
            }
            _ => {}
        }
        Ok(())
    }

    fn set_array_member(
        &self,
        values: &ArrayRef,
        member: &str,
        value: Value,
        host: &mut dyn Host,
        depth: usize,
    ) {
        let requested = member
            .eq_ignore_ascii_case("length")
            .then(|| value.number());
        let mut values = values.lock().unwrap();
        let length = values.len();
        if let Some(requested) = requested {
            if requested >= 0.0 && requested <= length as f64 {
                values.truncate(requested as usize);
                return;
            }
        } else if let Ok(index) = member.parse::<usize>() {
            if index < length {
                values[index] = value;
                return;
            }
            if index == length {
                values.push(value);
                return;
            }
        } else {
            return;
        }
        host.unsupported(
            self.engine(),
            depth,
            &format!("unsupported sparse array assignment {member}"),
        );
    }
}

fn string_slice(text: &str, method: &str, arguments: &[Value]) -> String {
    let chars = text.chars().collect::<Vec<_>>();
    let length = chars.len() as isize;
    let mut start = argument(arguments, 0).number() as isize;
    if start < 0 && method == "slice" {
        start += length;
    }
    start = start.clamp(0, length);
    let end = if method == "substr" {
        start + argument(arguments, 1).number().max(0.0) as isize
    } else {
        let mut value = if arguments.len() > 1 {
            argument(arguments, 1).number() as isize
        } else {
            length
        };
        if value < 0 && method == "slice" {
            value += length;
        }
        value
    }
    .clamp(start, length);
    chars[start as usize..end as usize].iter().collect()
}
