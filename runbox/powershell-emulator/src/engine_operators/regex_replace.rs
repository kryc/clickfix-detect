use super::{Engine, Host, HostError, PowerShellError};
use emulator_core::memory::MemoryReservation;
use regex::Regex;

pub(super) fn replace_literal(
    regex: &Regex,
    text: &str,
    replacement: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<String, PowerShellError> {
    let size = regex.find_iter(text).try_fold(text.len(), |size, matched| {
        size.checked_sub(matched.len())?
            .checked_add(replacement.len())
    });
    let (mut output, _reservation) = allocate_result(size, text.len(), host, depth)?;
    let mut previous = 0;
    for matched in regex.find_iter(text) {
        output.push_str(&text[previous..matched.start()]);
        output.push_str(replacement);
        previous = matched.end();
    }
    output.push_str(&text[previous..]);
    Ok(output)
}

pub(super) fn replace_captures(
    regex: &Regex,
    text: &str,
    replacement: &str,
    host: &mut dyn Host,
    depth: usize,
) -> Result<String, PowerShellError> {
    let size = regex
        .captures_iter(text)
        .try_fold(text.len(), |size, captures| {
            let matched = captures.get(0).expect("regex match exists");
            size.checked_sub(matched.len())?
                .checked_add(expansion_len(&captures, replacement)?)
        });
    let (mut output, _reservation) = allocate_result(size, text.len(), host, depth)?;
    let mut previous = 0;
    for captures in regex.captures_iter(text) {
        let matched = captures.get(0).expect("regex match exists");
        output.push_str(&text[previous..matched.start()]);
        captures.expand(replacement, &mut output);
        previous = matched.end();
    }
    output.push_str(&text[previous..]);
    Ok(output)
}

// Match Captures::expand's interpolation grammar before allocating its output.
fn expansion_len(captures: &regex::Captures<'_>, mut replacement: &str) -> Option<usize> {
    let mut length = 0usize;
    while let Some(index) = replacement.find('$') {
        length = length.checked_add(index)?;
        replacement = &replacement[index + 1..];
        if let Some(rest) = replacement.strip_prefix('$') {
            length = length.checked_add(1)?;
            replacement = rest;
            continue;
        }
        let reference = if let Some(braced) = replacement.strip_prefix('{') {
            braced
                .find('}')
                .map(|end| (&braced[..end], &braced[end + 1..]))
        } else {
            let end = replacement
                .bytes()
                .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
                .count();
            (end > 0).then(|| (&replacement[..end], &replacement[end..]))
        };
        let Some((name, rest)) = reference else {
            length = length.checked_add(1)?;
            continue;
        };
        replacement = rest;
        let group = name
            .parse::<usize>()
            .map_or_else(|_| captures.name(name), |index| captures.get(index));
        if let Some(group) = group {
            length = length.checked_add(group.len())?;
        }
    }
    length.checked_add(replacement.len())
}

fn allocate_result(
    size: Option<usize>,
    input_len: usize,
    host: &mut dyn Host,
    depth: usize,
) -> Result<(String, Option<MemoryReservation>), PowerShellError> {
    let Some(size) =
        size.filter(|size| *size <= input_len || *size <= host.limits().max_artifact_bytes)
    else {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "string replacement limit reached",
        );
        return Err(PowerShellError::Evaluation(
            "string replacement limit reached".into(),
        ));
    };
    let reservation = host
        .memory_budget()
        .map(|budget| budget.reserve(size))
        .transpose();
    let Ok(reservation) = reservation else {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "string replacement exceeds the accounted memory limit",
        );
        return Err(HostError::MemoryLimit.into());
    };
    let mut output = String::new();
    if output.try_reserve_exact(size).is_err() {
        host.record_resource_limit(
            Engine::PowerShell,
            depth,
            "string replacement allocation failed",
        );
        return Err(HostError::MemoryLimit.into());
    }
    Ok((output, reservation))
}

#[cfg(test)]
mod tests {
    use super::{expansion_len, replace_captures};
    use emulator_core::{AnalysisLimits, VirtualHost};
    use regex::Regex;

    #[test]
    fn capture_expansion_size_matches_regex_interpolation() {
        let regex = Regex::new(r"(?P<foo>a)?(é)?").unwrap();
        let atoms = [
            "",
            "$",
            "$$",
            "$1",
            "${1}",
            "$foo",
            "${foo}",
            "${foo",
            "$99",
            "$1a",
            "${1}a",
            "é",
            "${}",
            "$-",
            "${é}",
            "$99999999999999999999999999",
            "${+1}",
        ];
        for captures in regex.captures_iter("aé") {
            for first in atoms {
                for second in atoms {
                    let replacement = format!("{first}{second}");
                    let mut expected = String::new();
                    captures.expand(&replacement, &mut expected);
                    assert_eq!(
                        expansion_len(&captures, &replacement),
                        Some(expected.len()),
                        "{replacement:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn capture_replacement_matches_regex_output() {
        let regex = Regex::new(r"(?P<foo>a)?(é)?").unwrap();
        for replacement in ["$1$2", "${foo}X", "$$", "${missing}", "$1a", "${1}a"] {
            let mut host = VirtualHost::new(AnalysisLimits::default());
            assert_eq!(
                replace_captures(&regex, "aé", replacement, &mut host, 0).unwrap(),
                regex.replace_all("aé", replacement)
            );
        }
    }
}
