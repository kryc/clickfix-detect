//! Shared native command-line helpers.

use std::str::FromStr;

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
