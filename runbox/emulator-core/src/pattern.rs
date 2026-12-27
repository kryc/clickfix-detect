//! Byte-oriented wildcard matching for the common shell pattern subset.

/// Matches the complete value using `*` and `?`. Both wildcards can match
/// path separators; `?` matches one byte. Case folding, when enabled, is ASCII.
#[must_use]
pub fn wildcard_match(value: &str, pattern: &str, case_insensitive: bool) -> bool {
    let value = value.as_bytes();
    let pattern = pattern.as_bytes();
    let (mut value_index, mut pattern_index) = (0, 0);
    let mut star = None;

    while value_index < value.len() {
        match pattern.get(pattern_index) {
            Some(b'*') => {
                star = Some((pattern_index, value_index));
                pattern_index += 1;
            }
            Some(&byte)
                if byte == b'?'
                    || if case_insensitive {
                        byte.eq_ignore_ascii_case(&value[value_index])
                    } else {
                        byte == value[value_index]
                    } =>
            {
                value_index += 1;
                pattern_index += 1;
            }
            _ => {
                let Some((star_index, matched)) = star else {
                    return false;
                };
                value_index = matched + 1;
                pattern_index = star_index + 1;
                star = Some((star_index, value_index));
            }
        }
    }

    pattern[pattern_index..].iter().all(|byte| *byte == b'*')
}

#[cfg(test)]
mod tests {
    use super::wildcard_match;

    #[test]
    fn preserves_shell_byte_and_case_semantics() {
        for (value, pattern, insensitive, expected) in [
            ("Report.TXT", "*.txt", true, true),
            ("Report.TXT", "*.txt", false, false),
            ("a/b", "a?b", false, true),
            ("é", "?", false, false),
            ("é", "??", false, true),
            ("Ä", "ä", true, false),
            ("", "**", false, true),
            ("abc", "a*d", false, false),
            ("abc", "a**?", false, true),
        ] {
            assert_eq!(wildcard_match(value, pattern, insensitive), expected);
        }
    }

    #[test]
    fn agrees_with_recursive_matcher_on_short_patterns() {
        fn reference(value: &[u8], pattern: &[u8]) -> bool {
            match pattern {
                [] => value.is_empty(),
                [b'*', rest @ ..] => {
                    reference(value, rest) || (!value.is_empty() && reference(&value[1..], pattern))
                }
                [b'?', rest @ ..] => !value.is_empty() && reference(&value[1..], rest),
                [first, rest @ ..] => value.first() == Some(first) && reference(&value[1..], rest),
            }
        }

        fn strings(alphabet: &[u8], length: usize) -> Vec<String> {
            let mut result = vec![String::new()];
            for _ in 0..length {
                let previous = result.clone();
                for prefix in previous {
                    for byte in alphabet {
                        result.push(format!("{prefix}{}", char::from(*byte)));
                    }
                }
            }
            result
        }

        for value in strings(b"ab", 4) {
            for pattern in strings(b"ab*?", 4) {
                assert_eq!(
                    wildcard_match(&value, &pattern, false),
                    reference(value.as_bytes(), pattern.as_bytes()),
                    "{value:?}, {pattern:?}"
                );
            }
        }
    }
}
