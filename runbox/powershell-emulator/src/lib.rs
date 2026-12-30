mod archives;
mod ast;
mod bits;
mod builtins;
mod com;
mod content;
mod dotnet;
mod engine_commands;
mod engine_control;
mod engine_expression;
mod engine_operators;
mod engine_support;
mod expression_parser;
mod parser;
mod pipeline;
mod provider_paths;
mod providers;
mod recon;
mod redirection;
mod runtime;
mod security_cmdlets;
mod statement_parser;
mod syntax;
mod transforms;
mod value;

pub mod tokenizer;

use emulator_core::{
    sha256_hex, ArtifactKind, CausalEntity, CausalRelation, Engine, EventKind, Host, HostError,
    NetworkIntent, NetworkRequest, ProcessIntent, ProcessResult, TraceEvent,
};
use parser::ParsedSource;
use regex::Regex;
use runtime::{FlowControl, FunctionDefinition};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::LazyLock;
use syntax::{
    extract_delimited, find_switch, is_quoted, is_variable, looks_like_script, named_or_positional,
    normalize_variable, parse_member_access, parse_number, parse_redirections,
    parse_static_member_access, quote_argument, split_index_expression, split_powershell_words,
    split_top_level, split_windows_command_line, trim_url_punctuation, NumberLiteral,
};
#[cfg(test)]
use syntax::{split_statements, strip_comments};
use thiserror::Error;
use tokenizer::{StringKind, TokenKind};
use transforms::{
    bytes_to_value, decode_ascii, decode_base64, decode_candidate, decode_utf16_be,
    decode_utf16_le, decode_utf8, encode_utf16_le, hex_decode, percent_decode, unescape_powershell,
};

pub use value::{SharedStream, Value};

static URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\bhttps?://[^\s"'<>`]+"#).expect("valid URL regex"));
static VARIABLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\$(?:\{([^}]+)\}|((?:[$?^]|(?:[\p{L}\p{Nd}_?]+:)?[\p{L}\p{Nd}_?]+)))")
        .expect("valid variable regex")
});
static XML_ELEMENT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)<([A-Za-z_][A-Za-z0-9_.:-]*)[^>]*>(.*?)</[A-Za-z_][A-Za-z0-9_.:-]*>")
        .expect("valid XML element regex")
});

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PowerShellResult {
    pub stdout: Vec<String>,
    pub last_value: Option<Value>,
    #[serde(default)]
    pub exit_code: i32,
}

#[derive(Debug, Clone)]
struct StdoutEntry {
    text: String,
    newline: bool,
}

#[derive(Debug, Clone)]
struct StderrEntry {
    text: String,
    bytes: Vec<u8>,
}

impl StderrEntry {
    fn line(text: String) -> Self {
        let mut bytes = text.as_bytes().to_vec();
        bytes.push(b'\n');
        Self { text, bytes }
    }

    fn native(bytes: &[u8]) -> Self {
        let text = if let Some(line) = bytes.strip_suffix(b"\n") {
            line.strip_suffix(b"\r").unwrap_or(line)
        } else {
            bytes
        };
        Self {
            text: String::from_utf8_lossy(text).into_owned(),
            bytes: bytes.to_vec(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PowerShellParseSummary {
    pub bytes: usize,
    pub tokens: usize,
    pub statements: usize,
    pub diagnostics: Vec<String>,
}

#[derive(Debug, Error)]
pub enum PowerShellError {
    #[error(transparent)]
    Host(#[from] HostError),
    #[error("PowerShell parsing failed: {0}")]
    Parser(String),
    #[error("PowerShell expression could not be evaluated: {0}")]
    Evaluation(String),
}

#[derive(Debug, Clone, Default)]
pub struct PowerShellEmulator {
    variables: HashMap<String, Value>,
    functions: HashMap<String, FunctionDefinition>,
    aliases: HashMap<String, String>,
    directories: BTreeMap<String, String>,
    bits_jobs: BTreeMap<String, bits::BitsJob>,
    bits_job_counter: usize,
    current_location: String,
    host_platform: Option<emulator_core::HostPlatform>,
    location_stack: Vec<String>,
    temporary_file_counter: usize,
    web_sessions: HashMap<String, BTreeMap<String, Value>>,
    stdout: Vec<StdoutEntry>,
    error_output: Vec<StderrEntry>,
    stdin: Vec<u8>,
    stdin_position: usize,
    stdin_consumption_unknown: bool,
    pipeline_input_active: bool,
    pipeline_output_suppressed: bool,
    emitted_values: Vec<Value>,
    output_capture_depth: usize,
    flow: FlowControl,
    random_state: u64,
}

impl PowerShellEmulator {
    fn next_random(&mut self, host: &dyn Host) -> Result<(u64, bool), HostError> {
        if let Some(random) = host.host_random_u64()? {
            return Ok((random, true));
        }
        self.random_state ^= self.random_state << 13;
        self.random_state ^= self.random_state >> 7;
        self.random_state ^= self.random_state << 17;
        Ok((self.random_state, false))
    }

    /// Tokenize and parse a `PowerShell` source document without evaluating it.
    ///
    /// # Errors
    ///
    /// Returns an error when lexical validation fails.
    pub fn parse(script: &str) -> Result<PowerShellParseSummary, PowerShellError> {
        let parsed = ParsedSource::parse(script)
            .map_err(|diagnostic| PowerShellError::Parser(diagnostic.to_string()))?;
        Ok(PowerShellParseSummary {
            bytes: script.len(),
            tokens: parsed.token_count(),
            statements: parsed.program().statements.len(),
            diagnostics: parsed
                .diagnostics()
                .iter()
                .map(ToString::to_string)
                .collect(),
        })
    }

    #[must_use]
    pub fn new() -> Self {
        let mut emulator = Self::default();
        emulator.variables.insert(
            "psversiontable".into(),
            Value::Map(
                [
                    ("PSVersion".into(), Value::String("5.1".into())),
                    ("PSEdition".into(), Value::String("Desktop".into())),
                ]
                .into_iter()
                .collect(),
            ),
        );
        emulator
            .variables
            .insert("pid".into(), Value::Number(4_242));
        emulator.variables.insert(
            "pshome".into(),
            Value::String(r"C:\Windows\System32\WindowsPowerShell\v1.0".into()),
        );
        emulator
            .variables
            .insert("pwd".into(), Value::String(r"C:\Users\analysis".into()));
        emulator.variables.insert(
            "profile".into(),
            Value::String(
                r"C:\Users\analysis\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1"
                    .into(),
            ),
        );
        emulator.aliases.extend(
            [
                ("echo", "write-output"),
                ("iex", "invoke-expression"),
                ("iwr", "invoke-webrequest"),
                ("irm", "invoke-restmethod"),
                ("curl", "invoke-webrequest"),
                ("wget", "invoke-webrequest"),
                ("gc", "get-content"),
                ("cat", "get-content"),
                ("type", "get-content"),
                ("%", "foreach-object"),
                ("?", "where-object"),
                ("saps", "start-process"),
                ("gi", "get-item"),
                ("si", "set-item"),
                ("ri", "remove-item"),
                ("gci", "get-childitem"),
                ("gp", "get-itemproperty"),
                ("sp", "set-itemproperty"),
                ("rp", "remove-itemproperty"),
                ("ni", "new-item"),
                ("md", "mkdir"),
                ("mkdir", "mkdir"),
                ("ii", "invoke-item"),
                ("clc", "clear-content"),
                ("gl", "get-location"),
                ("sl", "set-location"),
            ]
            .into_iter()
            .map(|(alias, command)| (alias.into(), command.into())),
        );
        emulator.current_location = r"C:\Users\analysis".into();
        for directory in [
            r"C:\",
            r"C:\Users",
            r"C:\Users\analysis",
            r"C:\Users\analysis\AppData",
            r"C:\Users\analysis\AppData\Local",
            r"C:\Users\analysis\AppData\Local\Temp",
        ] {
            emulator.directories.insert(
                emulator_core::normalize_windows_path(directory),
                directory.into(),
            );
        }
        emulator.random_state = 0x434c_4943_4b46_4958;
        emulator
    }

    pub fn drain_stdout(&mut self) -> Vec<String> {
        std::mem::take(&mut self.stdout)
            .into_iter()
            .map(|entry| entry.text)
            .collect()
    }

    /// Set inherited input and reset its byte cursor.
    pub fn set_stdin(&mut self, stdin: Vec<u8>) {
        self.stdin = stdin;
        self.stdin_position = 0;
        self.stdin_consumption_unknown = false;
    }

    /// Return inherited bytes read, or `None` if a child did not report them.
    #[must_use]
    pub fn stdin_consumed(&self) -> Option<usize> {
        (!self.stdin_consumption_unknown).then_some(self.stdin_position)
    }

    fn read_console_line(&mut self) -> Value {
        let remaining = &self.stdin[self.stdin_position..];
        if remaining.is_empty() {
            return Value::Null;
        }
        let end = remaining
            .iter()
            .position(|byte| matches!(byte, b'\r' | b'\n'))
            .unwrap_or(remaining.len());
        let value = String::from_utf8_lossy(&remaining[..end]).into_owned();
        let terminator = match remaining.get(end) {
            Some(b'\r') if remaining.get(end + 1) == Some(&b'\n') => 2,
            Some(_) => 1,
            None => 0,
        };
        self.stdin_position += end + terminator;
        Value::String(value)
    }

    /// Return the modeled stdout bytes without draining the output items.
    #[must_use]
    pub fn stdout_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for entry in &self.stdout {
            bytes.extend_from_slice(entry.text.as_bytes());
            if entry.newline {
                bytes.push(b'\n');
            }
        }
        bytes
    }

    fn push_stdout(&mut self, text: String, newline: bool) {
        if self.pipeline_output_suppressed || self.output_capture_depth > 0 {
            return;
        }
        self.push_host_stdout(text, newline);
    }

    fn push_host_stdout(&mut self, text: String, newline: bool) {
        self.stdout.push(StdoutEntry { text, newline });
    }

    #[must_use]
    pub fn drain_stderr(&mut self) -> Vec<String> {
        std::mem::take(&mut self.error_output)
            .into_iter()
            .map(|entry| entry.text)
            .collect()
    }

    /// Return the modeled stderr bytes without draining the output items.
    #[must_use]
    pub fn stderr_bytes(&self) -> Vec<u8> {
        self.error_output
            .iter()
            .flat_map(|entry| entry.bytes.iter().copied())
            .collect()
    }

    /// Parse and emulate a `PowerShell` script against the supplied virtual host.
    ///
    /// # Errors
    ///
    /// Returns an error when lexical validation fails, an expression cannot be
    /// evaluated, or the virtual host rejects an operation because a resource
    /// limit was reached.
    pub fn emulate(
        &mut self,
        script: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<PowerShellResult, PowerShellError> {
        emulator_core::with_execution(host, |host| self.emulate_inner(script, host, depth))
    }

    fn emulate_inner(
        &mut self,
        script: &str,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<PowerShellResult, PowerShellError> {
        host.check_input_size(script.len(), Engine::PowerShell, depth)?;
        let platform = host.platform();
        if self.host_platform.is_none()
            && platform != emulator_core::HostPlatform::Windows
            && self.current_location == r"C:\Users\analysis"
        {
            self.current_location = host.environment("PWD").unwrap_or("/").to_owned();
            self.sync_pwd();
        }
        self.host_platform = Some(platform);
        self.flow = FlowControl::None;
        self.emitted_values.clear();
        host.consume_step(Engine::PowerShell, depth, "parsing PowerShell input")?;
        let parsed = ParsedSource::parse(script)
            .map_err(|diagnostic| PowerShellError::Parser(diagnostic.to_string()))?;
        host.emit(
            TraceEvent::new(
                depth,
                Engine::PowerShell,
                EventKind::Parse,
                "parsed PowerShell input with span tokenizer",
            )
            .with_data("bytes", script.len().to_string())
            .with_data("tokens", parsed.token_count().to_string()),
        );
        for diagnostic in parsed.diagnostics() {
            host.unsupported(
                Engine::PowerShell,
                depth,
                &format!("PowerShell structural diagnostic: {diagnostic}"),
            );
        }
        let last_value = self.execute_script(&parsed, parsed.source(), host, depth)?;
        let exit_code = match &self.flow {
            FlowControl::Exit(Some(value)) => value
                .as_i64()
                .and_then(|code| i32::try_from(code).ok())
                .unwrap_or_default(),
            _ => 0,
        };
        Ok(PowerShellResult {
            stdout: self.stdout.iter().map(|entry| entry.text.clone()).collect(),
            last_value,
            exit_code,
        })
    }
}

#[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
fn numeric_binary(left: &Value, right: &Value, operation: impl Fn(f64, f64) -> f64) -> Value {
    let integer_inputs = matches!(left, Value::Number(_) | Value::Int64(_))
        && matches!(right, Value::Number(_) | Value::Int64(_));
    let long_result = left.type_name() == "int64" || right.type_name() == "int64";
    let Some(left) = left.as_f64() else {
        return Value::Null;
    };
    let Some(right) = right.as_f64() else {
        return Value::Null;
    };
    let result = operation(left, right);
    if integer_inputs
        && result.is_finite()
        && result.fract() == 0.0
        && result <= i64::MAX as f64
        && result >= i64::MIN as f64
    {
        if long_result {
            Value::Int64(result as i64)
        } else {
            Value::Number(result as i64)
        }
    } else {
        Value::Float(result)
    }
}

fn bitwise_binary(left: &Value, right: &Value, operation: impl Fn(i64, i64) -> i64) -> Value {
    let long_result = left.type_name() == "int64" || right.type_name() == "int64";
    match (left.as_i64(), right.as_i64()) {
        (Some(left), Some(right)) if long_result => Value::Int64(operation(left, right)),
        (Some(left), Some(right)) => Value::Number(operation(left, right)),
        _ => Value::Null,
    }
}

fn bitwise_shift(left: &Value, right: &Value, left_shift: bool) -> Value {
    let long_result = left.type_name() == "int64";
    let (Some(left), Some(right)) = (left.as_i64(), right.as_i64()) else {
        return Value::Null;
    };
    let shift = u32::try_from(right.clamp(0, 63)).unwrap_or_default();
    let result = if left_shift {
        left.wrapping_shl(shift)
    } else {
        left.wrapping_shr(shift)
    };
    if long_result {
        Value::Int64(result)
    } else {
        Value::Number(result)
    }
}

fn values_equal(left: &Value, right: &Value, case_sensitive: bool) -> bool {
    if let Some(ordering) = integer_ordering(left, right) {
        return ordering == std::cmp::Ordering::Equal;
    }
    if let (Some(left), Some(right)) = (left.as_f64(), right.as_f64()) {
        return (left - right).abs() < f64::EPSILON;
    }
    if let Value::Char(unit) = left {
        return utf16_units_equal_value(std::slice::from_ref(unit), right, case_sensitive);
    }
    if let Value::Char(unit) = right {
        return utf16_units_equal_value(std::slice::from_ref(unit), left, case_sensitive);
    }
    if let Value::Utf16String(units) = left {
        return utf16_units_equal_value(units, right, case_sensitive);
    }
    if let Value::Utf16String(units) = right {
        return utf16_units_equal_value(units, left, case_sensitive);
    }
    let left = left.as_string();
    let right = right.as_string();
    if case_sensitive {
        left == right
    } else {
        left.eq_ignore_ascii_case(&right)
    }
}

fn utf16_units_equal_value(units: &[u16], other: &Value, case_sensitive: bool) -> bool {
    let equal = |left: u16, right: u16| {
        if case_sensitive {
            left == right
        } else {
            ascii_lowercase_unit(left) == ascii_lowercase_unit(right)
        }
    };
    match other {
        Value::Utf16String(other) => {
            units.len() == other.len() && units.iter().zip(other).all(|(&a, &b)| equal(a, b))
        }
        Value::Char(other) => units.len() == 1 && equal(units[0], *other),
        other => {
            let text = other.as_string();
            let mut other = text.encode_utf16();
            units
                .iter()
                .all(|&unit| other.next().is_some_and(|next| equal(unit, next)))
                && other.next().is_none()
        }
    }
}

fn ascii_lowercase_unit(unit: u16) -> u16 {
    if (u16::from(b'A')..=u16::from(b'Z')).contains(&unit) {
        unit + u16::from(b'a' - b'A')
    } else {
        unit
    }
}

fn integer_ordering(left: &Value, right: &Value) -> Option<std::cmp::Ordering> {
    match (left, right) {
        (Value::Number(left) | Value::Int64(left), Value::Number(right) | Value::Int64(right)) => {
            Some(left.cmp(right))
        }
        _ => None,
    }
}

fn compare_values(
    left: &Value,
    right: &Value,
    predicate: impl Fn(std::cmp::Ordering) -> bool,
) -> Value {
    let ordering = if let Some(ordering) = integer_ordering(left, right) {
        Some(ordering)
    } else if let (Some(left), Some(right)) = (left.as_f64(), right.as_f64()) {
        left.partial_cmp(&right)
    } else {
        Some(
            left.as_string()
                .to_ascii_lowercase()
                .cmp(&right.as_string().to_ascii_lowercase()),
        )
    };
    Value::Bool(ordering.is_some_and(predicate))
}

fn wildcard_match(input: &str, pattern: &str, case_sensitive: bool) -> bool {
    wildcard_regex(pattern, case_sensitive).is_some_and(|regex| regex.is_match(input))
}

fn wildcard_regex(pattern: &str, case_sensitive: bool) -> Option<Regex> {
    let mut regex = String::from("^");
    for character in pattern.chars() {
        match character {
            '*' => regex.push_str(".*"),
            '?' => regex.push('.'),
            other => regex.push_str(&regex::escape(&other.to_string())),
        }
    }
    regex.push('$');
    let mut builder = regex::RegexBuilder::new(&regex);
    builder.case_insensitive(!case_sensitive);
    builder.build().ok()
}

fn object_map(type_name: &str, data: Value) -> Value {
    Value::Map(
        [
            ("__type".into(), Value::String(type_name.into())),
            ("data".into(), data),
        ]
        .into_iter()
        .collect(),
    )
}

fn merge_branch_variables(
    baseline: &HashMap<String, Value>,
    then_branch: &HashMap<String, Value>,
    else_branch: &HashMap<String, Value>,
) -> HashMap<String, Value> {
    let mut merged = baseline.clone();
    let keys = then_branch
        .keys()
        .chain(else_branch.keys())
        .cloned()
        .collect::<HashSet<_>>();
    for key in keys {
        let then_value = then_branch.get(&key);
        let else_value = else_branch.get(&key);
        match (then_value, else_value) {
            (Some(then_value), Some(else_value)) if then_value == else_value => {
                merged.insert(key, then_value.clone());
            }
            (None, None) => {}
            _ => {
                merged.insert(key, Value::Object("UnknownBranchValue".into()));
            }
        }
    }
    merged
}

fn parse_simple_xml(input: &str) -> Value {
    let values = XML_ELEMENT_RE
        .captures_iter(input)
        .filter_map(|captures| {
            let name = captures.get(1)?.as_str().to_string();
            let body = captures.get(2)?.as_str();
            let value = if XML_ELEMENT_RE.is_match(body) {
                parse_simple_xml(body)
            } else {
                Value::String(body.into())
            };
            Some((name, value))
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    if values.is_empty() {
        Value::String(input.into())
    } else {
        Value::Map(values)
    }
}

fn index_value(base: Value, index: Value) -> Value {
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

fn assign_index(target: &mut Value, index: &Value, value: &Value) {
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

fn limited(input: &str, max: usize) -> String {
    if input.len() <= max {
        input.into()
    } else {
        format!("{}...", &input[..max])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use emulator_core::{AnalysisLimits, EventKind, VirtualHost};

    #[test]
    fn string_indexing_preserves_utf16_order_duplicates_and_bounds() {
        let value = Value::String("A🦀Z".into());
        let indexes = Value::Array(vec![
            Value::Number(2),
            Value::Number(-1),
            Value::Number(1),
            Value::Number(2),
            Value::Number(100),
            Value::String("invalid".into()),
        ]);
        let result = index_value(value, indexes);
        let Value::Array(values) = result else {
            panic!("expected multiple values");
        };
        assert_eq!(values.len(), 4);
        assert!(matches!(values[0], Value::Char(0xdd80)));
        assert!(matches!(&values[1], Value::String(value) if value == "Z"));
        assert!(matches!(values[2], Value::Char(0xd83e)));
        assert!(matches!(values[3], Value::Char(0xdd80)));
        assert!(matches!(
            index_value(Value::String("A🦀Z".into()), Value::Number(-2)),
            Value::Char(0xdd80)
        ));
        assert!(matches!(
            index_value(Value::String("A🦀Z".into()), Value::Number(-5)),
            Value::Array(values) if values.is_empty()
        ));
        assert!(matches!(
            index_value(Value::String(String::new()), Value::Number(0)),
            Value::Array(values) if values.is_empty()
        ));
    }

    #[test]
    fn chars_property_respects_shared_staging_memory_budget() {
        let size = 2 * std::mem::size_of::<Value>() + 2;
        for (limit, succeeds) in [(size - 1, false), (size, true)] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit),
                ..AnalysisLimits::default()
            });
            let values = Value::Array(vec![Value::String("a".into()), Value::String("b".into())]);
            let result = PowerShellEmulator::read_member_accounted(values, "Chars", &mut host, 0);
            assert_eq!(result.is_ok(), succeeds, "limit: {limit}");
        }

        let size = 4 * std::mem::size_of::<Value>() + 2;
        for (limit, succeeds) in [(size - 1, false), (size, true)] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit),
                ..AnalysisLimits::default()
            });
            let result = PowerShellEmulator::read_member_accounted(
                Value::String("A🦀Z".into()),
                "Chars",
                &mut host,
                0,
            );
            assert_eq!(result.is_ok(), succeeds, "limit: {limit}");
            if let Ok(Value::Array(values)) = result {
                assert!(matches!(values[1], Value::Char(0xd83e)));
                assert!(matches!(values[2], Value::Char(0xdd80)));
            } else {
                assert!(!succeeds);
            }
        }
    }

    #[test]
    fn select_expand_chars_respects_memory_budget() {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(1),
            ..AnalysisLimits::default()
        });
        let result = PowerShellEmulator::new().emulate(
            "'abc' | Select-Object -ExpandProperty Chars",
            &mut host,
            0,
        );
        assert!(matches!(
            result,
            Err(PowerShellError::Host(emulator_core::HostError::MemoryLimit))
        ));
        let size = 2 * std::mem::size_of::<Value>() + 2;
        for (limit, succeeds) in [(size - 1, false), (size, true)] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit),
                ..AnalysisLimits::default()
            });
            let result = PowerShellEmulator::read_members_accounted(
                vec![
                    Value::String("a".into()),
                    Value::Null,
                    Value::String("b".into()),
                ],
                "Chars",
                &mut host,
                0,
            );
            assert_eq!(result.is_ok(), succeeds, "limit: {limit}");
            if let Ok(values) = result {
                assert_eq!(values.len(), 3);
                assert!(matches!(values[1], Value::Null));
            }
        }
    }

    #[test]
    #[ignore = "manual indexing benchmark"]
    fn benchmark_large_string_scalar_index() {
        use std::{hint::black_box, time::Instant};
        let value = Value::String("a".repeat(100_000));
        let start = Instant::now();
        for _ in 0..50 {
            black_box(index_value(black_box(value.clone()), Value::Number(50_000)));
        }
        eprintln!("50 scalar indexes of 100,000 units: {:?}", start.elapsed());
    }

    #[test]
    fn decodes_and_recursively_emulates_invoke_expression() {
        let payload = base64::engine::general_purpose::STANDARD
            .encode("Invoke-WebRequest 'https://example.invalid/a'");
        let script = format!(
            "$x = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{payload}')); iex $x"
        );
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let mut emulator = PowerShellEmulator::new();

        emulator.emulate(&script, &mut host, 0).unwrap();
        let snapshot = host.snapshot();

        assert!(snapshot
            .trace
            .iter()
            .any(|event| event.kind == EventKind::NetworkIntent));
        assert!(snapshot.artifacts.iter().any(|artifact| {
            artifact
                .text
                .as_deref()
                .is_some_and(|text| text.contains("Invoke-WebRequest"))
        }));
    }

    #[test]
    fn writes_only_to_the_virtual_filesystem() {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let mut emulator = PowerShellEmulator::new();

        emulator
            .emulate(
                r#"Set-Content -Path "C:\Temp\proof.txt" -Value "safe""#,
                &mut host,
                0,
            )
            .unwrap();

        let snapshot = host.snapshot();
        assert_eq!(snapshot.virtual_files.len(), 1);
        assert_eq!(snapshot.virtual_files[0].text.as_deref(), Some("safe\r\n"));
    }

    #[test]
    fn tracks_blocked_process_launches() {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let mut emulator = PowerShellEmulator::new();

        emulator
            .emulate(
                r#"Start-Process "cmd.exe" -ArgumentList "/c echo safe""#,
                &mut host,
                0,
            )
            .unwrap();

        assert_eq!(host.take_process_intents().len(), 1);
    }

    #[test]
    fn preserves_native_arguments_after_stop_parsing_token() {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let mut emulator = PowerShellEmulator::new();

        emulator
            .emulate("cmd.exe --% /c echo %PATH% & literal", &mut host, 0)
            .unwrap();

        let intents = host.take_process_intents();
        assert_eq!(intents.len(), 1);
        assert_eq!(intents[0].args, ["/c echo %PATH% & literal"]);
    }

    #[test]
    fn stdout_bytes_preserve_host_newlines_and_drain_with_output_items() {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let mut emulator = PowerShellEmulator::new();

        let result = emulator
            .emulate(
                "Write-Host -NoNewline 'café'; Write-Host '!'; Write-Output 'done'",
                &mut host,
                0,
            )
            .unwrap();
        assert_eq!(result.stdout, ["café", "!", "done"]);
        assert_eq!(emulator.stdout_bytes(), "café!\ndone\n".as_bytes());
        assert_eq!(emulator.drain_stdout(), ["café", "!", "done"]);
        assert!(emulator.stdout_bytes().is_empty());

        emulator
            .emulate("Write-Host -NoNewline 'next'", &mut host, 0)
            .unwrap();
        assert_eq!(emulator.stdout_bytes(), b"next");
    }

    #[test]
    fn write_host_respects_explicit_no_newline_switch_values() {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let mut emulator = PowerShellEmulator::new();
        emulator
            .emulate(
                "$flag = $false; Write-Host 'a' -NoNewline:$flag; Write-Host 'b' -NoNewline:$true",
                &mut host,
                0,
            )
            .unwrap();
        assert_eq!(emulator.stdout_bytes(), b"a\nb");
    }

    #[test]
    fn removes_end_of_parameters_marker_and_preserves_dash_arguments() {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let mut emulator = PowerShellEmulator::new();

        emulator
            .emulate("Write-Output -- -InputObject", &mut host, 0)
            .unwrap();

        assert_eq!(emulator.drain_stdout(), ["-InputObject"]);
    }

    #[test]
    fn tokenizer_based_statement_splitting_keeps_here_strings_atomic() {
        let script =
            "$x = @\"\nline one; still data\nline two\n\"@\nWrite-Output $x\nWrite-Output 'a;b'";
        let parser = ParsedSource::parse(script).expect("valid source");
        let statements = split_statements(&parser, parser.source())
            .into_iter()
            .filter(|statement| !statement.trim().is_empty())
            .collect::<Vec<_>>();

        assert_eq!(statements.len(), 3);
        assert!(statements[0].contains("line one; still data"));
        assert_eq!(statements[2].trim(), "Write-Output 'a;b'");
    }

    #[test]
    fn tokenizer_based_comment_removal_preserves_hashes_in_strings() {
        let statement = r##"Write-Output "#safe" # trailing comment"##;
        let parser = ParsedSource::parse(statement).expect("valid source");

        assert_eq!(
            strip_comments(&parser, parser.source()).trim(),
            r##"Write-Output "#safe""##
        );
    }

    #[test]
    fn emulation_tokenizes_source_once() {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let mut emulator = PowerShellEmulator::new();
        tokenizer::reset_tokenize_calls();

        emulator
            .emulate("$x = 1 + 2; Write-Output $x", &mut host, 0)
            .unwrap();

        assert_eq!(tokenizer::tokenize_calls(), 1);
        assert_eq!(emulator.drain_stdout(), ["3"]);
    }

    #[test]
    fn lexical_errors_stop_before_behavioral_emulation() {
        for (script, expected) in [
            (
                "Invoke-WebRequest https://example.invalid/payload '",
                "unterminated string literal",
            ),
            ("Invoke-Expression <# payload", "unterminated block comment"),
            ("$payload = @\"\ncommand", "unterminated here-string"),
            ("${payload", "unterminated braced variable"),
        ] {
            let mut host = VirtualHost::new(AnalysisLimits::default());
            let mut emulator = PowerShellEmulator::new();

            let error = emulator.emulate(script, &mut host, 0).unwrap_err();

            assert!(error.to_string().contains(expected));
            let snapshot = host.snapshot();
            assert!(snapshot.trace.is_empty());
            assert!(snapshot.virtual_files.is_empty());
            assert!(host.take_process_intents().is_empty());
        }
    }

    #[test]
    fn evaluates_unicode_variable_names_case_insensitively() {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let mut emulator = PowerShellEmulator::new();

        emulator
            .emulate(
                "$végösszeg = 'safe'; Write-Output \"$VÉGÖSSZEG\"",
                &mut host,
                0,
            )
            .unwrap();

        assert_eq!(emulator.drain_stdout(), ["safe"]);
    }

    #[test]
    fn evaluates_smart_quotes_and_unicode_dash_operators() {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let mut emulator = PowerShellEmulator::new();

        emulator
            .emulate(
                "Write-Output –NoEnumerate “safe”\nWrite-Output (3 – 2)",
                &mut host,
                0,
            )
            .unwrap();

        assert_eq!(emulator.drain_stdout(), ["safe", "1"]);
    }

    #[test]
    fn evaluates_statements_inside_expandable_string_subexpressions() {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let mut emulator = PowerShellEmulator::new();
        let source = "Write-Output \"result: $(if ($true) { 'yes' } else { 'no' })\"";
        let parser = ParsedSource::parse(source).expect("valid source");
        let nested = &parser.source()[parser.source().find("$(").unwrap() + 1..];
        let (inner, _) = extract_delimited(&parser, nested, '(', ')').expect("subexpression");
        assert!(syntax::starts_word(inner, "if"));
        assert_eq!(parser.statements(inner).expect("statements").len(), 1);

        emulator.emulate(source, &mut host, 0).unwrap();

        assert_eq!(emulator.drain_stdout(), ["result: yes"]);
    }

    #[test]
    fn evaluates_here_strings_with_trailing_pipeline_syntax() {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let mut emulator = PowerShellEmulator::new();
        let source = "Write-Output (@' \nsafe\n'@)";

        emulator.emulate(source, &mut host, 0).unwrap();

        assert_eq!(emulator.drain_stdout(), ["safe"]);
    }

    #[test]
    fn malformed_expression_ranges_do_not_panic() {
        let source = "Write-Output x\n-gt 0) { Write-Output(($value -join ',') }";

        assert!(PowerShellEmulator::parse(source).is_ok());
    }
}
