//! Shared native command-line helpers.

use std::io::{self, Read};
use std::path::Path;
use std::str::FromStr;

#[cfg(not(target_arch = "wasm32"))]
mod multiline;
#[cfg(not(target_arch = "wasm32"))]
mod single_line;
#[cfg(not(target_arch = "wasm32"))]
pub use multiline::{run_multiline_session, MultilineAction, MultilineSession};
#[cfg(not(target_arch = "wasm32"))]
pub use single_line::{run_line_session, run_terminal_line_session, LineSession};

/// Reads UTF-8 source from a file, command, positional argument, or input.
///
/// The returned label is the file path, `<stdin>`, or `None` for inline input.
///
/// # Errors
///
/// Returns file and input reading or UTF-8 decoding errors.
pub fn read_source(
    file: Option<&Path>,
    command: Option<&str>,
    positional: Option<&str>,
    mut input: impl Read,
) -> io::Result<(String, Option<String>)> {
    if let Some(path) = file {
        return std::fs::read_to_string(path)
            .map(|source| (source, Some(path.to_string_lossy().into_owned())));
    }
    if let Some(source) = command.or(positional) {
        return Ok((source.into(), None));
    }
    let mut source = String::new();
    input.read_to_string(&mut source)?;
    Ok((source, Some("<stdin>".into())))
}

/// A virtual environment override supplied as `NAME=VALUE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentOverride {
    pub name: String,
    pub value: String,
}

impl EnvironmentOverride {
    /// Parses an override without trimming the name.
    ///
    /// # Errors
    ///
    /// Returns an error if `=` is missing or the name is empty.
    pub fn parse_verbatim(input: &str) -> Result<Self, String> {
        Self::parse(input, false)
    }

    fn parse(input: &str, trim_name: bool) -> Result<Self, String> {
        let (name, value) = input
            .split_once('=')
            .ok_or("environment overrides must use NAME=VALUE")?;
        let name = if trim_name { name.trim() } else { name };
        if name.is_empty() {
            return Err("environment variable name must not be empty".into());
        }
        Ok(Self {
            name: name.into(),
            value: value.into(),
        })
    }
}

impl FromStr for EnvironmentOverride {
    type Err = String;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::parse(input, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_source_in_precedence_order_and_preserves_labels() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let (source, label) = read_source(
            Some(&file),
            Some("command"),
            Some("positional"),
            &b"stdin"[..],
        )
        .unwrap();
        assert!(source.starts_with("[package]"));
        assert_eq!(label.as_deref(), file.to_str());
        assert_eq!(
            read_source(None, Some("command"), Some("positional"), &b"stdin"[..]).unwrap(),
            ("command".into(), None)
        );
        assert_eq!(
            read_source(None, None, Some("positional"), &b"stdin"[..]).unwrap(),
            ("positional".into(), None)
        );
        assert_eq!(
            read_source(None, None, None, &b"stdin"[..]).unwrap(),
            ("stdin".into(), Some("<stdin>".into()))
        );
        assert!(read_source(None, None, None, &[0xff][..]).is_err());
    }

    #[test]
    fn preserves_values_and_shell_specific_name_handling() {
        let trimmed: EnvironmentOverride = " NAME =value=more".parse().unwrap();
        let verbatim = EnvironmentOverride::parse_verbatim(" NAME =value=more").unwrap();
        assert_eq!(
            (trimmed.name.as_str(), trimmed.value.as_str()),
            ("NAME", "value=more")
        );
        assert_eq!(
            (verbatim.name.as_str(), verbatim.value.as_str()),
            (" NAME ", "value=more")
        );
        assert!(" =x".parse::<EnvironmentOverride>().is_err());
        assert!(EnvironmentOverride::parse_verbatim(" =x").is_ok());
        assert!(EnvironmentOverride::parse_verbatim("=x").is_err());
        assert!("missing".parse::<EnvironmentOverride>().is_err());
    }
}
