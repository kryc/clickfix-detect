use super::*;
use crate::dotnet::strings::{compare_string, join_text_values_with_separator};
use emulator_core::{AnalysisLimits, VirtualHost};

#[test]
fn utf16_separator_join_accounts_result_and_mixed_value_staging() {
    let separator = Value::Char(0xd83e);
    for (limit, succeeds) in [(5, false), (6, true)] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let values = [Value::String("a".into()), Value::String("b".into())];
        let result = join_text_values_with_separator(&values, &separator, &mut host, 0);
        if succeeds {
            assert!(matches!(result, Ok(Value::Utf16String(units)) if units == [97, 0xd83e, 98]));
        } else {
            assert!(matches!(
                result,
                Err(PowerShellError::Host(HostError::MemoryLimit))
            ));
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(0),
        ..AnalysisLimits::default()
    });
    let values = [Value::Number(1), Value::Number(2)];
    assert!(matches!(
        join_text_values_with_separator(&values, &separator, &mut host, 0),
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn utf16_search_handles_overlap_and_accounts_the_search_table() {
    let haystack = [0xd800, 97, 0xd800, 97, 0xd800, 98];
    let needle = Value::Utf16String(vec![0xd800, 97, 0xd800, 98]);
    let required = 4 * std::mem::size_of::<usize>();
    for (limit, succeeds) in [(required - 1, false), (required, true)] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = compare_utf16_search(&haystack, "contains", &needle, &mut host, 0);
        if succeeds {
            assert!(matches!(result, Ok(Value::Bool(true))));
        } else {
            assert!(matches!(
                result,
                Err(PowerShellError::Host(HostError::MemoryLimit))
            ));
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn utf16_search_accounts_string_conversion() {
    let value = Value::String("🦀".into());
    let args = [Value::Char(0xd83e)];
    for (limit, succeeds) in [(3, false), (4, true)] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = compare_string(&value, "contains", &args, &mut host, 0);
        if succeeds {
            assert!(matches!(result, Ok(Value::Bool(true))));
        } else {
            assert!(matches!(
                result,
                Err(PowerShellError::Host(HostError::MemoryLimit))
            ));
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn utf16_case_conversion_respects_memory_and_growth_limits() {
    let input = [u16::from(b'a'), 0xd83e];
    for (limit, succeeds) in [(3, false), (4, true)] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = transform_utf16_case(&input, "toupper", &mut host, 0);
        if succeeds {
            assert!(matches!(result, Ok(Value::Utf16String(units)) if units == [65, 0xd83e]));
        } else {
            assert!(matches!(
                result,
                Err(PowerShellError::Host(HostError::MemoryLimit))
            ));
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
    for (limit, succeeds) in [(5, false), (6, true)] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_artifact_bytes: limit,
            ..AnalysisLimits::default()
        });
        let result = transform_utf16_case(&[0x023f, 0xd800], "toupper", &mut host, 0);
        assert_eq!(result.is_ok(), succeeds);
    }
}

#[test]
fn utf16_replacement_handles_nonoverlapping_matches_and_memory_limits() {
    let input = [0xd800, 97, 97, 97, 97, 97];
    let args = [Value::Utf16String(vec![97, 97]), Value::Char(98)];
    let required = 2 * std::mem::size_of::<usize>() + 4 * std::mem::size_of::<u16>();
    for (limit, succeeds) in [(required - 1, false), (required, true)] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = replace_utf16(&input, &args, &mut host, 0);
        if succeeds {
            assert!(
                matches!(result, Ok(Value::Utf16String(units)) if units == [0xd800, 98, 98, 97])
            );
        } else {
            assert!(matches!(
                result,
                Err(PowerShellError::Host(HostError::MemoryLimit))
            ));
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn utf16_replacement_allows_byte_shrinks_below_an_existing_oversized_input() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_artifact_bytes: 2,
        ..AnalysisLimits::default()
    });
    let args = [
        Value::Utf16String(vec![0xd83e, 0xdd80]),
        Value::String("abc".into()),
    ];
    assert!(matches!(
        replace_utf16(&[0xd83e, 0xdd80], &args, &mut host, 0),
        Ok(Value::String(value)) if value == "abc"
    ));
}

#[test]
fn utf16_match_iterator_agrees_with_nonoverlapping_reference() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    for seed in 0..512_u32 {
        let haystack = (0..12)
            .map(|index| u16::try_from((seed.rotate_left(index) >> 3) & 3).unwrap())
            .collect::<Vec<_>>();
        for start in 0..haystack.len() {
            for length in 1..=4.min(haystack.len() - start) {
                let needle = &haystack[start..start + length];
                let (prefix, _reservation) = utf16_prefix(needle, &mut host, 0).unwrap();
                let actual = Utf16Matches::new(&haystack, needle, &prefix).collect::<Vec<_>>();
                let mut expected = Vec::new();
                let mut offset = 0;
                while offset + length <= haystack.len() {
                    if &haystack[offset..offset + length] == needle {
                        expected.push(offset);
                        offset += length;
                    } else {
                        offset += 1;
                    }
                }
                assert_eq!(actual, expected);
            }
        }
    }
}

#[test]
fn utf16_trimming_accounts_character_sets_and_results() {
    let input = [0xd800, 97, 0xd800];
    let args = [Value::TypedArray {
        type_name: "char[]".into(),
        values: vec![Value::Char(0xd800), Value::Char(98)],
    }];
    for (limit, succeeds) in [(4, false), (5, true)] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = trim_utf16(&input, &args, "trim", &mut host, 0);
        if succeeds {
            assert!(matches!(result, Ok(Value::String(value)) if value == "a"));
        } else {
            assert!(matches!(
                result,
                Err(PowerShellError::Host(HostError::MemoryLimit))
            ));
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn utf16_padding_respects_memory_and_artifact_limits() {
    let args = [Value::Number(3), Value::Char(u16::from(b'x'))];
    for (limit, succeeds) in [(5, false), (6, true)] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = pad_utf16(&[0xd800], &args, "padright", &mut host, 0);
        if succeeds {
            assert!(matches!(result, Ok(Value::Utf16String(units)) if units == [0xd800, 120, 120]));
        } else {
            assert!(matches!(
                result,
                Err(PowerShellError::Host(HostError::MemoryLimit))
            ));
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
    for (limit, succeeds) in [(4, false), (5, true)] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_artifact_bytes: limit,
            ..AnalysisLimits::default()
        });
        assert_eq!(
            pad_utf16(&[0xd800], &args, "padright", &mut host, 0).is_ok(),
            succeeds
        );
    }
}

#[test]
fn utf16_reversal_keeps_output_within_memory_budget() {
    let input = [0xd83e, 97];
    for (limit, succeeds) in [(3, false), (4, true)] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = string_from_utf16_units(
            ReverseUtf16 {
                units: &input,
                pending: None,
            },
            &mut host,
            0,
        );
        if succeeds {
            assert!(matches!(result, Ok(Value::Utf16String(units)) if units == [97, 0xd83e]));
        } else {
            assert!(matches!(
                result,
                Err(PowerShellError::Host(HostError::MemoryLimit))
            ));
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}
