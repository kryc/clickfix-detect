use crate::{HostError, ProcessIntent};

/// A Windows data stream specified after a file or directory path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsStreamName<'a> {
    Default,
    Named(&'a str),
}

/// The owner path and data stream parsed from Windows stream syntax.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowsStreamPath<'a> {
    pub owner: &'a str,
    pub stream: WindowsStreamName<'a>,
}

/// Split a Windows path ending in `:name` or `:name:$DATA`.
///
/// The unnamed `::$DATA` form identifies the default stream. Drive-letter
/// colons are not stream separators. A path without a stream suffix returns
/// `None`; callers should apply this parser only to Windows paths.
///
/// # Errors
///
/// Returns [`HostError::InvalidAlternateStreamName`] for unsupported stream
/// types, malformed suffixes, or stream syntax before the final component.
pub fn split_windows_stream_path(path: &str) -> Result<Option<WindowsStreamPath<'_>>, HostError> {
    let drive_colon = path.as_bytes().get(1) == Some(&b':')
        && path.as_bytes().first().is_some_and(u8::is_ascii_alphabetic);
    let Some(separator) = path
        .bytes()
        .enumerate()
        .find_map(|(index, byte)| (byte == b':' && !(drive_colon && index == 1)).then_some(index))
    else {
        return Ok(None);
    };
    if path[separator + 1..].contains(['/', '\\', '\0']) {
        return Err(HostError::InvalidAlternateStreamName);
    }
    let owner = &path[..separator];
    if owner.is_empty() || owner.ends_with(':') {
        return Err(HostError::InvalidAlternateStreamName);
    }
    let suffix = &path[separator + 1..];
    let (name, stream_type) = suffix
        .split_once(':')
        .map_or((suffix, None), |(name, kind)| (name, Some(kind)));
    if stream_type.is_some_and(|kind| !kind.eq_ignore_ascii_case("$DATA")) {
        return Err(HostError::InvalidAlternateStreamName);
    }
    let stream = if name.is_empty() && stream_type.is_some() {
        WindowsStreamName::Default
    } else if name.is_empty() {
        return Err(HostError::InvalidAlternateStreamName);
    } else {
        WindowsStreamName::Named(name)
    };
    Ok(Some(WindowsStreamPath { owner, stream }))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComClass {
    WScriptShell,
    ShellApplication,
    FileSystemObject,
    XmlHttp,
    WinHttpRequest,
    AdoDbStream,
    Unknown(String),
}

impl ComClass {
    #[must_use]
    pub fn canonical_progid(&self) -> &str {
        match self {
            Self::WScriptShell => "WScript.Shell",
            Self::ShellApplication => "Shell.Application",
            Self::FileSystemObject => "Scripting.FileSystemObject",
            Self::XmlHttp => "MSXML2.XMLHTTP",
            Self::WinHttpRequest => "WinHttp.WinHttpRequest.5.1",
            Self::AdoDbStream => "ADODB.Stream",
            Self::Unknown(program_id) => program_id,
        }
    }
}

#[must_use]
pub fn classify_com_progid(program_id: &str) -> ComClass {
    match program_id.trim().to_ascii_lowercase().as_str() {
        "wscript.shell" => ComClass::WScriptShell,
        "shell.application" => ComClass::ShellApplication,
        "scripting.filesystemobject" => ComClass::FileSystemObject,
        "msxml2.xmlhttp" | "msxml2.xmlhttp.3.0" | "msxml2.xmlhttp.6.0" | "microsoft.xmlhttp" => {
            ComClass::XmlHttp
        }
        "winhttp.winhttprequest" | "winhttp.winhttprequest.5.1" => ComClass::WinHttpRequest,
        "adodb.stream" => ComClass::AdoDbStream,
        _ => ComClass::Unknown(program_id.into()),
    }
}

#[must_use]
pub fn split_windows_command_line(input: &str) -> Vec<String> {
    let mut arguments = Vec::new();
    let mut current = String::new();
    // An argument exists once any character or quote is seen, so `""` is kept
    // as an empty argument.
    let mut present = false;
    let mut quoted = false;
    let mut backslashes = 0_usize;
    for character in input.chars() {
        match character {
            '\\' => {
                backslashes += 1;
                present = true;
            }
            '"' => {
                present = true;
                current.extend(std::iter::repeat_n('\\', backslashes / 2));
                if backslashes % 2 == 0 {
                    quoted = !quoted;
                } else {
                    current.push('"');
                }
                backslashes = 0;
            }
            character if character.is_whitespace() && !quoted => {
                current.extend(std::iter::repeat_n('\\', backslashes));
                backslashes = 0;
                if present {
                    arguments.push(std::mem::take(&mut current));
                    present = false;
                }
            }
            character => {
                current.extend(std::iter::repeat_n('\\', backslashes));
                backslashes = 0;
                current.push(character);
                present = true;
            }
        }
    }
    current.extend(std::iter::repeat_n('\\', backslashes));
    if present {
        arguments.push(current);
    }
    arguments
}

#[must_use]
pub fn process_intent_from_command_line(
    command_line: &str,
    origin: &str,
    depth: usize,
    current_directory: &str,
) -> ProcessIntent {
    let parts = split_windows_command_line(command_line);
    ProcessIntent {
        program: parts.first().cloned().unwrap_or_default(),
        args: parts.into_iter().skip(1).collect(),
        command_line: command_line.into(),
        origin: origin.into(),
        depth,
        stdin: Vec::new(),
        current_directory: current_directory.into(),
        causes: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_path_parser_distinguishes_drives_named_and_default_streams() {
        for path in [r"C:\file", r"C:relative", r"\\server\share\file", "file"] {
            assert_eq!(split_windows_stream_path(path).unwrap(), None);
        }
        for (path, owner, stream) in [
            (
                r"C:\file:Meta",
                r"C:\file",
                WindowsStreamName::Named("Meta"),
            ),
            (
                r"C:relative:meta:$data",
                r"C:relative",
                WindowsStreamName::Named("meta"),
            ),
            (
                r"\\server\share\file:meta",
                r"\\server\share\file",
                WindowsStreamName::Named("meta"),
            ),
            (r"C:\file::$DATA", r"C:\file", WindowsStreamName::Default),
            ("résumé:元", "résumé", WindowsStreamName::Named("元")),
        ] {
            assert_eq!(
                split_windows_stream_path(path).unwrap(),
                Some(WindowsStreamPath { owner, stream })
            );
        }
    }

    #[test]
    fn stream_path_parser_rejects_malformed_and_non_data_streams() {
        for path in [
            ":name",
            r"C:\file:",
            r"C:\file:stream\child",
            r"C:\file:stream:$INDEX_ALLOCATION",
            r"C:\file:stream:$DATA:more",
            r"C:\file:stream\0",
        ] {
            let path = path.replace(r"\0", "\0");
            assert!(
                matches!(
                    split_windows_stream_path(&path),
                    Err(HostError::InvalidAlternateStreamName)
                ),
                "{path:?}"
            );
        }
    }

    #[test]
    fn splitter_keeps_empty_quoted_arguments_and_escapes() {
        assert_eq!(
            split_windows_command_line(r#"tool one "" two """#),
            ["tool", "one", "", "two", ""]
        );
        assert_eq!(
            split_windows_command_line(r#"a "b c" d\"e C:\dir\ "x y\\""#),
            ["a", "b c", r#"d"e"#, r"C:\dir\", r"x y\"]
        );
        assert_eq!(
            split_windows_command_line("   "),
            [] as [std::string::String; 0]
        );
    }

    #[test]
    fn classifies_common_com_aliases() {
        assert_eq!(classify_com_progid("Microsoft.XMLHTTP"), ComClass::XmlHttp);
        assert_eq!(
            classify_com_progid("WinHttp.WinHttpRequest.5.1"),
            ComClass::WinHttpRequest
        );
    }

    #[test]
    fn command_line_splitter_preserves_quoted_arguments() {
        assert_eq!(
            split_windows_command_line(r#"cmd.exe /c "echo safe value""#),
            ["cmd.exe", "/c", "echo safe value"]
        );
    }
}
