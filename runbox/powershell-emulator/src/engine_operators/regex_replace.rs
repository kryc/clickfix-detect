use super::{Engine, Host, HostError, PowerShellError};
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
    let Some(size) =
        size.filter(|size| *size <= text.len() || *size <= host.limits().max_artifact_bytes)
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
    let Ok(_reservation) = reservation else {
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
    let mut previous = 0;
    for matched in regex.find_iter(text) {
        output.push_str(&text[previous..matched.start()]);
        output.push_str(replacement);
        previous = matched.end();
    }
    output.push_str(&text[previous..]);
    Ok(output)
}
