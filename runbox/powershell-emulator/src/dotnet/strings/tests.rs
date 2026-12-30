use super::{join_text_values, Cow, Host, HostError, PowerShellError, Value};
use emulator_core::{AnalysisLimits, VirtualHost};

#[test]
fn ordinary_join_respects_result_memory_budget() {
    let values = [Value::String("a".into()), Value::String("b".into())];
    for (limit, succeeds) in [(2, false), (3, true)] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = join_text_values(&values, ":", &mut host, 0);
        if succeeds {
            assert!(matches!(result, Ok(Value::String(text)) if text == "a:b"));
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
fn ordinary_join_accounts_staging_for_mixed_values() {
    let values = [Value::Number(1), Value::Number(2)];
    let staging = 2 * std::mem::size_of::<Cow<'_, str>>()
        + 1_i64.to_string().capacity()
        + 2_i64.to_string().capacity();
    for (limit, succeeds) in [(0, false), (staging + 2, false), (staging + 3, true)] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = join_text_values(&values, ":", &mut host, 0);
        if succeeds {
            assert!(matches!(result, Ok(Value::String(text)) if text == "1:2"));
        } else {
            assert!(matches!(
                result,
                Err(PowerShellError::Host(HostError::MemoryLimit))
            ));
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}
