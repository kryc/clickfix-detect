use base64::Engine as _;
use emulator_core::{
    AnalysisLimits, Engine, EventKind, Host, HostError, NetworkResponse, VirtualHost,
};
use powershell_emulator::{PowerShellEmulator, PowerShellError};
use std::collections::BTreeMap;
use std::io::{Cursor, Write};

fn emulate(script: &str) -> (Vec<String>, VirtualHost) {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = emulator.emulate(script, &mut host, 0).unwrap();
    (result.stdout, host)
}

#[test]
fn dotnet_string_insert_and_remove_handle_unicode_indices() {
    let (stdout, _) = emulate(
        "Write-Output ('café'.Insert(4, '!')); \
         Write-Output ('éa'.Remove(0, 1)); \
         Write-Output ('a🦀b'.Insert(3, 'X')); \
         Write-Output ('a🦀b'.Remove(1, 2)); \
         Write-Output ('🦀'.Remove(0, 1))",
    );
    assert_eq!(stdout, ["café!", "a", "a🦀Xb", "ab", "\u{fffd}"]);
}

#[test]
fn dotnet_substring_uses_utf16_indices() {
    let (stdout, _) = emulate(
        "Write-Output ('a🦀b'.Substring(1, 2)); \
         Write-Output ('a🦀b'.Substring(3))",
    );
    assert_eq!(stdout, ["🦀", "b"]);
}

#[test]
fn dotnet_string_length_and_padding_use_utf16_units() {
    let (stdout, _) = emulate(
        "Write-Output ('a🦀b'.Length); \
         Write-Output ('a🦀b'.PadLeft(5, '.')); \
         Write-Output ('a🦀b'.PadRight(5, '.'))",
    );
    assert_eq!(stdout, ["4", ".a🦀b", "a🦀b."]);
}

#[test]
fn dotnet_string_search_methods_are_case_sensitive_by_default() {
    let (stdout, _) = emulate(
        "Write-Output ('AlphaBeta'.Contains('phaB')); \
         Write-Output ('AlphaBeta'.Contains('PHAB')); \
         Write-Output ('AlphaBeta'.StartsWith('Alpha')); \
         Write-Output ('AlphaBeta'.StartsWith('alpha')); \
         Write-Output ('AlphaBeta'.EndsWith('Beta')); \
         Write-Output ('AlphaBeta'.EndsWith('beta'))",
    );
    assert_eq!(stdout, ["True", "False", "True", "False", "True", "False"]);
}

#[test]
fn integer_addition_promotes_past_int64_maximum() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate("9223372036854775807 + 1", &mut host, 0)
        .unwrap();
    assert_eq!(
        result.last_value,
        Some(powershell_emulator::Value::Float(
            9_223_372_036_854_775_808.0
        ))
    );
}

#[test]
fn integer_addition_promotes_past_int32_maximum() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate("2147483647 + 1", &mut host, 0)
        .unwrap();
    assert_eq!(
        result.last_value,
        Some(powershell_emulator::Value::Float(2_147_483_648.0))
    );
}

#[test]
fn integer_arithmetic_preserves_large_values() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    for (script, expected) in [
        (
            "9223372036854775807 - 1",
            powershell_emulator::Value::Int64(i64::MAX - 1),
        ),
        (
            "9007199254740993 * 1",
            powershell_emulator::Value::Int64(9_007_199_254_740_993),
        ),
        (
            "9007199254740993 / 3",
            powershell_emulator::Value::Int64(3_002_399_751_580_331),
        ),
        (
            "2147483647 * 2",
            powershell_emulator::Value::Float(4_294_967_294.0),
        ),
    ] {
        let result = PowerShellEmulator::new()
            .emulate(script, &mut host, 0)
            .unwrap();
        assert_eq!(result.last_value, Some(expected), "{script}");
    }
}

#[test]
fn integer_comparisons_preserve_int64_precision() {
    let (stdout, _) = emulate(
        "Write-Output (9007199254740992 -eq 9007199254740993); \
         Write-Output (9007199254740992 -lt 9007199254740993); \
         Write-Output (9007199254740993 -gt 9007199254740992); \
         Write-Output (9007199254740993 -eq 9007199254740993)",
    );
    assert_eq!(stdout, ["False", "True", "True", "True"]);
}

#[test]
fn integer_remainder_of_minimum_int64_and_negative_one_is_zero() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate("(-9223372036854775807 - 1) % -1", &mut host, 0)
        .unwrap();
    assert_eq!(
        result.last_value,
        Some(powershell_emulator::Value::Int64(0))
    );
}

#[test]
fn unary_negation_promotes_signed_integer_minima() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    for (script, expected) in [
        ("-(-2147483647 - 1)", 2_147_483_648.0),
        ("-(-9223372036854775807 - 1)", 9_223_372_036_854_775_808.0),
    ] {
        let result = PowerShellEmulator::new()
            .emulate(script, &mut host, 0)
            .unwrap();
        assert_eq!(
            result.last_value,
            Some(powershell_emulator::Value::Float(expected))
        );
    }
}

#[test]
fn create_new_existing_file_does_not_read_contents() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(0),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\Temp\existing", b"existing data")
        .unwrap();
    let mut emulator = PowerShellEmulator::new();
    let result = emulator
        .emulate(
            r"try { [IO.FileStream]::new('C:\Temp\existing', 1); 'unexpected' } catch { 'already exists' }",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["already exists"]);
    assert_eq!(
        host.virtual_file(r"C:\Temp\existing"),
        Some(b"existing data".as_slice())
    );
    assert_eq!(host.snapshot().limits_reached, 0);
}

#[test]
fn native_command_stdin_tracks_deferred_and_pipeline_inputs() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    emulator.set_stdin(b"original\n".to_vec());
    emulator
        .emulate("cmd.exe /c echo test", &mut host, 0)
        .unwrap();
    let intents = host.take_process_intents();
    assert_eq!(intents.len(), 1);
    assert_eq!(intents[0].stdin, b"original\n");
    assert_eq!(emulator.stdin_consumed(), None);

    emulator.set_stdin(b"original\n".to_vec());
    emulator
        .emulate(
            "Write-Output 'generated' | cmd.exe /c echo test; Write-Output ([Console]::ReadLine())",
            &mut host,
            0,
        )
        .unwrap();
    let intents = host.take_process_intents();
    assert_eq!(intents.len(), 1);
    assert_eq!(intents[0].stdin, b"generated\n");
    assert_eq!(emulator.stdin_consumed(), Some(9));
}

#[test]
fn host_output_is_not_sent_to_native_pipeline_stdin() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = emulator
        .emulate("Write-Host 'display' | cmd.exe /c echo test", &mut host, 0)
        .unwrap();
    let intents = host.take_process_intents();
    assert_eq!(result.stdout.first().map(String::as_str), Some("display"));
    assert_eq!(intents.len(), 1);
    assert!(intents[0].stdin.is_empty());
}

#[test]
fn native_pipeline_receives_each_output_value_as_a_line() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    emulator
        .emulate(
            "Write-Output 'one' 'two' | cmd.exe /c echo test",
            &mut host,
            0,
        )
        .unwrap();
    let intents = host.take_process_intents();
    assert_eq!(intents.len(), 1);
    assert_eq!(intents[0].stdin, b"one\ntwo\n");
}

#[test]
fn native_pipeline_staging_respects_memory_budget() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(5),
        ..AnalysisLimits::default()
    });
    let result = emulator.emulate("Write-Output 'abcde' | cmd.exe /c echo test", &mut host, 0);
    assert!(matches!(
        result,
        Err(powershell_emulator::PowerShellError::Host(
            emulator_core::HostError::MemoryLimit
        ))
    ));
    assert!(host.take_process_intents().is_empty());
    assert_eq!(host.memory_budget().unwrap().used(), 0);
    assert_eq!(host.snapshot().limits_reached, 1);

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(6),
        ..AnalysisLimits::default()
    });
    emulator
        .emulate("Write-Output 'abcde' | cmd.exe /c echo test", &mut host, 0)
        .unwrap();
    assert_eq!(host.take_process_intents()[0].stdin, b"abcde\n");
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn inherited_native_stdin_staging_respects_memory_budget() {
    let mut emulator = PowerShellEmulator::new();
    emulator.set_stdin(b"abcdef".to_vec());
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(5),
        ..AnalysisLimits::default()
    });
    let result = emulator.emulate("cmd.exe /c echo test", &mut host, 0);
    assert!(matches!(
        result,
        Err(powershell_emulator::PowerShellError::Host(
            emulator_core::HostError::MemoryLimit
        ))
    ));
    assert!(host.take_process_intents().is_empty());
    assert_eq!(emulator.stdin_consumed(), Some(0));
    assert_eq!(host.memory_budget().unwrap().used(), 0);
    assert_eq!(host.snapshot().limits_reached, 1);
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(6),
        ..AnalysisLimits::default()
    });
    emulator
        .emulate("cmd.exe /c echo test", &mut host, 0)
        .unwrap();
    assert_eq!(host.take_process_intents()[0].stdin, b"abcdef");
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn argumentless_native_pipeline_stage_receives_input() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    emulator
        .emulate("Write-Output 'abcde' | more.com", &mut host, 0)
        .unwrap();
    let intents = host.take_process_intents();
    assert_eq!(intents.len(), 1);
    assert_eq!(intents[0].program, "more.com");
    assert_eq!(intents[0].stdin, b"abcde\n");
}

#[test]
fn write_output_enumerates_multiple_pipeline_values() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = emulator
        .emulate("Write-Output 'one' 'two' | Write-Output", &mut host, 0)
        .unwrap();
    assert_eq!(result.stdout, ["one", "two"]);
}

#[test]
fn empty_pipeline_does_not_create_blank_output() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = emulator
        .emulate("Write-Host 'display' | Write-Output", &mut host, 0)
        .unwrap();
    assert_eq!(result.stdout, ["display"]);
}

#[test]
fn nested_pipeline_preserves_host_output_and_forwards_objects() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = emulator
        .emulate(
            "function produce { Write-Host 'display'; Write-Output 'one' 'two' }; produce | cmd.exe /c echo test",
            &mut host,
            0,
        )
        .unwrap();
    let intents = host.take_process_intents();
    assert_eq!(
        result.stdout.first().map(String::as_str),
        Some("display"),
        "{intents:?}"
    );
    assert_eq!(intents.len(), 1);
    assert_eq!(intents[0].stdin, b"one\ntwo\n");
}

#[test]
fn console_readline_tracks_bytes_across_submissions_and_eof() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    emulator.set_stdin(b"A\r\n\rB\nlast\xff".to_vec());
    for (expected, consumed) in [("A", 3), ("", 4), ("B", 6), ("last\u{fffd}", 11)] {
        let result = emulator
            .emulate("Write-Output ([Console]::ReadLine())", &mut host, 0)
            .unwrap();
        assert_eq!(result.stdout, [expected]);
        assert_eq!(emulator.stdin_consumed(), Some(consumed));
        emulator.drain_stdout();
    }
    let result = emulator
        .emulate("$line = [Console]::ReadLine()", &mut host, 0)
        .unwrap();
    assert_eq!(result.last_value, Some(powershell_emulator::Value::Null));
    assert_eq!(emulator.stdin_consumed(), Some(11));
}

#[test]
fn powershell_automatic_decode_candidates_respect_memory_budget() {
    for (limit, expected) in [(0, "limited"), (64, "done")] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = PowerShellEmulator::new()
            .emulate(
                "try { $data = 'aGVsbG8gd29ybGQh'; Write-Output 'done' } catch { Write-Output 'limited' }",
                &mut host,
                0,
            )
            .unwrap();
        assert_eq!(result.stdout, [expected]);
        assert_eq!(host.snapshot().limits_reached > 0, limit == 0);
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn nontext_base64_candidate_respects_staging_memory_budget() {
    for (limit, expected) in [(0, "limited"), (64, "done")] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = PowerShellEmulator::new()
            .emulate(
                "try { $data = '/////wAAAAAA'; Write-Output 'done' } catch { Write-Output 'limited' }",
                &mut host,
                0,
            )
            .unwrap();
        assert_eq!(result.stdout, [expected]);
        assert_eq!(host.snapshot().limits_reached > 0, limit == 0);
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn nontext_hex_candidate_respects_staging_memory_budget() {
    for (limit, expected) in [(0, "limited"), (64, "done")] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = PowerShellEmulator::new()
            .emulate(
                "try { $data = 'ffffffffffffffff00'; Write-Output 'done' } catch { Write-Output 'limited' }",
                &mut host,
                0,
            )
            .unwrap();
        assert_eq!(result.stdout, [expected]);
        assert_eq!(host.snapshot().limits_reached > 0, limit == 0);
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn url_candidate_lossy_conversion_respects_shared_memory_budget() {
    for (limit, expected) in [(23, "limited"), (128, "done")] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = PowerShellEmulator::new()
            .emulate(
                "try { $data = 'aaaaaaaaaa%FF'; Write-Output 'done' } catch { Write-Output 'limited' }",
                &mut host,
                0,
            )
            .unwrap();
        assert_eq!(result.stdout, [expected]);
        assert_eq!(host.snapshot().limits_reached > 0, limit == 23);
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn powershell_decompression_uses_shared_memory_budget() {
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(&[b'a'; 128]).unwrap();
    let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    zlib.write_all(&[b'a'; 128]).unwrap();
    for (bytes, type_name) in [
        (gzip.finish().unwrap(), "GzipStream"),
        (zlib.finish().unwrap(), "ZlibStream"),
    ] {
        let payload = base64::engine::general_purpose::STANDARD.encode(bytes);
        for script in [
            format!("$data = [Convert]::FromBase64String('{payload}'); try {{ [IO.Compression.{type_name}]::Decompress($data); Write-Output 'unexpected' }} catch {{ Write-Output 'limited' }}"),
            format!("$data = [Convert]::FromBase64String('{payload}'); try {{ $stream = New-Object -TypeName IO.Compression.{type_name} -ArgumentList $data; Write-Output 'unexpected' }} catch {{ Write-Output 'limited' }}"),
            format!("try {{ $data = '{payload}'; Write-Output 'unexpected' }} catch {{ Write-Output 'limited' }}"),
        ] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(128),
                ..AnalysisLimits::default()
            });
            let reservation = host.memory_budget().unwrap().reserve(1).unwrap();
            let result = PowerShellEmulator::new()
                .emulate(&script, &mut host, 0)
                .unwrap();
            assert_eq!(result.stdout, ["limited"], "{type_name}: {script}");
            assert!(host.snapshot().limits_reached > 0);
            assert_eq!(host.memory_budget().unwrap().used(), 1);
            drop(reservation);
        }
    }
}

#[test]
fn powershell_decompression_accounts_for_live_compressed_input() {
    let data = vec![b'a'; 128];
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(&data).unwrap();
    let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    zlib.write_all(&data).unwrap();
    for (bytes, type_name) in [
        (gzip.finish().unwrap(), "GzipStream"),
        (zlib.finish().unwrap(), "ZlibStream"),
    ] {
        let payload = base64::engine::general_purpose::STANDARD.encode(&bytes);
        for operation in [
            format!("$data = [Convert]::FromBase64String('{payload}'); $result = [IO.Compression.{type_name}]::Decompress($data)"),
            format!("$data = [Convert]::FromBase64String('{payload}'); $result = New-Object -TypeName IO.Compression.{type_name} -ArgumentList $data"),
            format!("$result = '{payload}'"),
        ] {
            for (limit, expected) in [(bytes.len() + data.len() - 1, "limited"), (bytes.len() + data.len(), "ok")] {
                let mut host = VirtualHost::new(AnalysisLimits {
                    max_accounted_memory_bytes: Some(limit),
                    ..AnalysisLimits::default()
                });
                let script = format!("try {{ {operation}; Write-Output 'ok' }} catch {{ Write-Output 'limited' }}");
                let result = PowerShellEmulator::new()
                    .emulate(&script, &mut host, 0)
                    .unwrap();
                assert_eq!(result.stdout, [expected], "{type_name}: {operation}");
                assert_eq!(host.memory_budget().unwrap().used(), 0);
            }
        }
    }
}

#[test]
fn powershell_decompression_respects_artifact_byte_limit() {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&[b'a'; 6_000]).unwrap();
    let compressed = encoder.finish().unwrap();
    assert!(compressed.len() < 64);
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&[b'a'; 6_000]).unwrap();
    let zlib = encoder.finish().unwrap();
    assert!(zlib.len() < 64);
    for (bytes, type_name) in [(compressed, "GzipStream"), (zlib, "ZlibStream")] {
        let payload = base64::engine::general_purpose::STANDARD.encode(bytes);
        for script in [
            format!("$data = [Convert]::FromBase64String('{payload}'); try {{ [IO.Compression.{type_name}]::Decompress($data); Write-Output 'unexpected' }} catch {{ Write-Output 'limited' }}"),
            format!("$data = [Convert]::FromBase64String('{payload}'); try {{ $stream = New-Object -TypeName IO.Compression.{type_name} -ArgumentList $data; Write-Output 'unexpected' }} catch {{ Write-Output 'limited' }}"),
            format!("try {{ $data = '{payload}'; Write-Output 'unexpected' }} catch {{ Write-Output 'limited' }}"),
        ] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_artifact_bytes: 64,
                ..AnalysisLimits::default()
            });
            let result = PowerShellEmulator::new()
                .emulate(&script, &mut host, 0)
                .unwrap();
            assert_eq!(result.stdout, ["limited"], "{type_name}");
            assert!(host.snapshot().limits_reached > 0, "{type_name}");
        }
    }
}

#[test]
fn negative_file_stream_length_does_not_erase_the_file() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\file", b"AB").unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $stream = [IO.FileStream]::new('C:\Temp\file')
            try { $stream.SetLength(-1); Write-Output 'unexpected' }
            catch { Write-Output 'invalid' }
            try { $stream.SetLength('bad'); Write-Output 'unexpected' }
            catch { Write-Output 'invalid' }
            [Convert]::ToBase64String($stream.Data)
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["invalid", "invalid", "QUI="]);
    assert_eq!(host.virtual_file(r"C:\Temp\file"), Some(&b"AB"[..]));
}

#[test]
fn file_stream_aliases_and_binary_writer_share_position() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\file", b"ABC").unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $stream = [IO.FileStream]::new('C:\Temp\file')
            $alias = $stream
            $writer = [IO.BinaryWriter]::new($stream)
            $alias.Position = 1
            $writer.WriteByte(90)
            $stream.Position
            [Convert]::ToBase64String($alias.Data)
            $stream.Position = 0
            $reader = [IO.BinaryReader]::new($alias)
            [Convert]::ToBase64String($reader.ReadBytes(2))
            $stream.Position
            $alias.SetLength(2)
            [Convert]::ToBase64String($stream.Data)
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["2", "QVpD", "QVo=", "2", "QVo="]);
    assert_eq!(host.virtual_file(r"C:\Temp\file"), Some(&b"AZ"[..]));
}

#[test]
fn file_stream_follows_file_identity_after_move() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\source", b"ABC").unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $stream = [IO.FileStream]::new('C:\Temp\source')
            Move-Item 'C:\Temp\source' 'C:\Temp\destination'
            $stream.WriteByte(90)
            [Convert]::ToBase64String($stream.Data)
            $stream.Position = 0
            $reader = [IO.BinaryReader]::new($stream)
            [Convert]::ToBase64String($reader.ReadBytes(2))
            $stream.SetLength(2)
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["WkJD", "WkI="]);
    assert_eq!(host.virtual_file(r"C:\Temp\source"), None);
    assert_eq!(host.virtual_file(r"C:\Temp\destination"), Some(&b"ZB"[..]));
}

#[test]
fn new_object_file_stream_follows_file_identity_after_move() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\source", b"ABC").unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $stream = New-Object IO.FileStream -ArgumentList 'C:\Temp\source'
            Move-Item 'C:\Temp\source' 'C:\Temp\destination'
            $stream.WriteByte(90)
            $stream.Position = 0
            $stream.ReadByte()
            $stream.Close()
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["90"]);
    assert_eq!(host.virtual_file(r"C:\Temp\source"), None);
    assert_eq!(host.virtual_file(r"C:\Temp\destination"), Some(&b"ZBC"[..]));
}

#[test]
fn new_object_file_stream_accepts_path_and_mode_argument_list() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\source", b"ABC").unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $values = ('first', [IO.FileMode]::Create)
            $values.Count
            $values[0]
            $stream = New-Object IO.FileStream -ArgumentList ('C:\Temp\source', [IO.FileMode]::Create)
            $stream.WriteByte(90)
            $stream.Close()
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["2", "first"]);
    assert_eq!(host.virtual_file(r"C:\Temp\source"), Some(&b"Z"[..]));
}

#[test]
fn new_object_file_stream_propagates_read_resource_errors() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(0),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\source", b"data").unwrap();
    let result = PowerShellEmulator::new().emulate(
        r"$stream = New-Object IO.FileStream -ArgumentList 'C:\source'",
        &mut host,
        0,
    );
    assert!(matches!(
        result,
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert_eq!(host.virtual_file(r"C:\source"), Some(&b"data"[..]));
}

#[test]
fn file_stream_create_truncates_and_open_requires_existing_file() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\source", b"ABC").unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $stream = [IO.FileStream]::new('C:\Temp\source', [IO.FileMode]::Create)
            $stream.WriteByte(90)
            $stream.Close()
            $stream = [IO.FileStream]::new('C:\Temp\source', 3)
            $stream.ReadByte()
            $stream.Close()
            $new = [IO.FileStream]::new('C:\Temp\new', 2)
            $new.WriteByte(65)
            $new.Close()
            try { [IO.FileStream]::new('C:\Temp\missing', [IO.FileMode]::Open); 'unexpected' }
            catch { 'missing' }
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["90", "missing"]);
    assert_eq!(host.virtual_file(r"C:\Temp\source"), Some(&b"Z"[..]));
    assert_eq!(host.virtual_file(r"C:\Temp\new"), Some(&b"A"[..]));
    assert_eq!(host.virtual_file(r"C:\Temp\missing"), None);
}

#[test]
fn file_stream_create_does_not_truncate_when_handle_limit_is_reached() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_open_virtual_files: 0,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\Temp\source", b"ABC").unwrap();
    let error = PowerShellEmulator::new()
        .emulate(
            r"[IO.FileStream]::new('C:\Temp\source', [IO.FileMode]::Create)",
            &mut host,
            0,
        )
        .unwrap_err();
    assert!(matches!(
        error,
        PowerShellError::Host(HostError::FileHandleLimit)
    ));
    assert_eq!(host.virtual_file(r"C:\Temp\source"), Some(&b"ABC"[..]));
}

#[test]
fn file_stream_create_new_open_or_create_and_truncate_modes() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\existing", b"ABC").unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            try { [IO.FileStream]::new('C:\Temp\existing', [IO.FileMode]::CreateNew); 'unexpected' }
            catch { 'exists' }
            try { [IO.FileStream]::new('C:\Temp\missing', 5); 'unexpected' }
            catch { 'missing' }
            $new = [IO.FileStream]::new('C:\Temp\new', 1)
            $new.WriteByte(65)
            $new.Close()
            $keep = [IO.FileStream]::new('C:\Temp\existing', [IO.FileMode]::OpenOrCreate)
            $keep.ReadByte()
            $keep.Close()
            $create = [IO.FileStream]::new('C:\Temp\created', 4)
            $create.Close()
            $truncate = [IO.FileStream]::new('C:\Temp\existing', [IO.FileMode]::Truncate)
            $truncate.Close()
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["exists", "missing", "65"]);
    assert_eq!(host.virtual_file(r"C:\Temp\new"), Some(&b"A"[..]));
    assert_eq!(host.virtual_file(r"C:\Temp\created"), Some(&b""[..]));
    assert_eq!(host.virtual_file(r"C:\Temp\existing"), Some(&b""[..]));
    assert_eq!(host.virtual_file(r"C:\Temp\missing"), None);
}

#[test]
fn file_stream_modes_preserve_files_when_handle_limit_is_reached() {
    for (mode, path, before) in [
        (1, r"C:\Temp\new", None),
        (4, r"C:\Temp\new", None),
        (6, r"C:\Temp\new", None),
        (5, r"C:\Temp\existing", Some(&b"ABC"[..])),
    ] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_open_virtual_files: 0,
            ..AnalysisLimits::default()
        });
        host.add_virtual_file(r"C:\Temp\existing", b"ABC").unwrap();
        let script = format!("$s = [IO.FileStream]::new('{path}', {mode})");
        let error = PowerShellEmulator::new()
            .emulate(&script, &mut host, 0)
            .unwrap_err();
        assert!(matches!(
            error,
            PowerShellError::Host(HostError::FileHandleLimit)
        ));
        assert_eq!(host.virtual_file(path), before);
    }
}

#[test]
fn file_stream_append_starts_at_end_and_rejects_earlier_seeks_and_reads() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\source", b"ABC").unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $stream = [IO.FileStream]::new('C:\Temp\source', [IO.FileMode]::Append)
            $stream.Position
            $stream.WriteByte(90)
            try { $stream.Seek(0, 0); 'unexpected' } catch { 'seek denied' }
            try { $stream.Position = 1; 'unexpected' } catch { 'position denied' }
            try { $stream.SetLength(1); 'unexpected' } catch { 'truncate denied' }
            try { $stream.ReadByte(); 'unexpected' } catch { 'read denied' }
            $reader = [IO.BinaryReader]::new($stream)
            try { $reader.ReadBytes(1); 'unexpected' } catch { 'reader denied' }
            $stream.Position
            $stream.Close()
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        [
            "3",
            "seek denied",
            "position denied",
            "truncate denied",
            "read denied",
            "reader denied",
            "4"
        ]
    );
    assert_eq!(host.virtual_file(r"C:\Temp\source"), Some(&b"ABCZ"[..]));
}

#[test]
fn file_stream_append_follows_moves_and_creates_missing_files() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\source", b"ABC").unwrap();
    PowerShellEmulator::new()
        .emulate(
            r"
            $stream = [IO.FileStream]::new('C:\Temp\source', 6)
            Move-Item 'C:\Temp\source' 'C:\Temp\destination'
            $stream.WriteByte(90)
            $stream.Close()
            $new = [IO.FileStream]::new('C:\Temp\new', 6)
            $new.WriteByte(65)
            $new.Close()
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(host.virtual_file(r"C:\Temp\source"), None);
    assert_eq!(
        host.virtual_file(r"C:\Temp\destination"),
        Some(&b"ABCZ"[..])
    );
    assert_eq!(host.virtual_file(r"C:\Temp\new"), Some(&b"A"[..]));
}

#[test]
fn file_stream_append_accepts_write_only_virtual_files() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/source", b"ABC").unwrap();
    host.set_virtual_file_mode("/tmp/source", 0o200).unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $stream = [IO.FileStream]::new('/tmp/source', [IO.FileMode]::Append)
            $stream.Position
            $stream.WriteByte(90)
            $stream.Close()
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["3"]);
    assert_eq!(host.virtual_file("/tmp/source"), Some(&b"ABCZ"[..]));
}

#[test]
fn file_stream_honors_explicit_read_and_write_access() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\source", b"ABC").unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $read = [IO.FileStream]::new('C:\Temp\source', [IO.FileMode]::Open, [IO.FileAccess]::Read)
            $read.ReadByte()
            try { $read.WriteByte(90); 'unexpected' } catch { 'write denied' }
            $writer = [IO.BinaryWriter]::new($read)
            try { $writer.WriteByte(90); 'unexpected' } catch { 'writer denied' }
            try { $read.SetLength(1); 'unexpected' } catch { 'resize denied' }
            $read.Close()
            $write = [IO.FileStream]::new('C:\Temp\source', [IO.FileMode]::Open, [IO.FileAccess]::Write)
            try { $write.ReadByte(); 'unexpected' } catch { 'read denied' }
            $write.WriteByte(90)
            $write.Close()
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        [
            "65",
            "write denied",
            "writer denied",
            "resize denied",
            "read denied"
        ]
    );
    assert_eq!(host.virtual_file(r"C:\Temp\source"), Some(&b"ZBC"[..]));
}

#[test]
fn opening_write_only_file_stream_does_not_read_file() {
    for (mode, position) in [(3, "0"), (4, "0"), (6, "3")] {
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        host.add_virtual_file("/tmp/source", b"ABC").unwrap();
        let timestamps = emulator_core::VirtualTimestamps {
            created_millis: 100,
            accessed_millis: 200,
            modified_millis: 300,
        };
        host.set_virtual_file_timestamps("/tmp/source", timestamps)
            .unwrap();
        let result = PowerShellEmulator::new()
            .emulate(
                &format!(
                    "$s = [IO.FileStream]::new('/tmp/source', {mode}, 2); $s.Position; $s.Close()"
                ),
                &mut host,
                0,
            )
            .unwrap();
        assert_eq!(result.stdout, [position]);
        assert_eq!(
            host.virtual_file_timestamps("/tmp/source"),
            Some(timestamps)
        );
        assert_eq!(host.virtual_file("/tmp/source"), Some(&b"ABC"[..]));
    }
}

#[test]
fn opening_write_only_file_stream_needs_no_content_read_budget() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(0),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\source", b"data").unwrap();
    PowerShellEmulator::new()
        .emulate(
            r"$s = [IO.FileStream]::new('C:\source', 3, 2); $s.Close()",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(host.virtual_file(r"C:\source"), Some(&b"data"[..]));
}

#[test]
fn file_stream_access_respects_virtual_file_permissions() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/read", b"ABC").unwrap();
    host.add_virtual_file("/tmp/write", b"XYZ").unwrap();
    host.set_virtual_file_mode("/tmp/read", 0o400).unwrap();
    host.set_virtual_file_mode("/tmp/write", 0o200).unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $read = [IO.FileStream]::new('/tmp/read', 3, 1)
            $read.ReadByte()
            $read.Close()
            $write = [IO.FileStream]::new('/tmp/write', 3, 2)
            $write.WriteByte(65)
            $write.Close()
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["65"]);
    assert_eq!(host.virtual_file("/tmp/read"), Some(&b"ABC"[..]));
    assert_eq!(host.virtual_file("/tmp/write"), Some(&b"AYZ"[..]));
}

#[test]
fn read_only_file_stream_tracks_moves_and_isolated_hosts() {
    let mut first = VirtualHost::new(AnalysisLimits::default());
    let mut second = VirtualHost::new(AnalysisLimits::default());
    first.add_virtual_file(r"C:\Temp\source", b"ABC").unwrap();
    second.add_virtual_file(r"C:\Temp\source", b"XYZ").unwrap();
    let mut emulator = PowerShellEmulator::new();
    emulator
        .emulate(
            r"$s = [IO.FileStream]::new('C:\Temp\source', 3, 1); Move-Item 'C:\Temp\source' 'C:\Temp\destination'",
            &mut first,
            0,
        )
        .unwrap();
    let denied = emulator
        .emulate(
            r"try { $s.ReadByte(); 'unexpected' } catch { 'read denied' }; try { $s.Close(); 'unexpected' } catch { 'close denied' }",
            &mut second,
            0,
        )
        .unwrap();
    assert_eq!(denied.stdout, ["read denied", "close denied"]);
    assert_eq!(first.open_virtual_file_count(), Some(1));
    let result = emulator
        .emulate(r"$s.ReadByte(); $s.Close()", &mut first, 0)
        .unwrap();
    assert_eq!(result.stdout.last().map(String::as_str), Some("65"));
    assert_eq!(first.open_virtual_file_count(), Some(0));
}

#[test]
fn file_stream_rejects_incompatible_mode_and_access_without_mutation() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\source", b"ABC").unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            try { [IO.FileStream]::new('C:\Temp\source', 2, 1); 'unexpected' } catch { 'create denied' }
            try { [IO.FileStream]::new('C:\Temp\source', 6, 3); 'unexpected' } catch { 'append denied' }
            try { [IO.FileStream]::new('C:\Temp\source', 3, 7); 'unexpected' } catch { 'access denied' }
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        ["create denied", "append denied", "access denied"]
    );
    assert_eq!(host.virtual_file(r"C:\Temp\source"), Some(&b"ABC"[..]));
    assert_eq!(host.open_virtual_file_count(), Some(0));
}

#[test]
fn file_stream_rejects_invalid_file_modes_without_creating_files() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            try { [IO.FileStream]::new('C:\Temp\missing', 0); 'unexpected' } catch { 'zero denied' }
            try { [IO.FileStream]::new('C:\Temp\missing', 7); 'unexpected' } catch { 'unknown denied' }
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["zero denied", "unknown denied"]);
    assert_eq!(host.virtual_file(r"C:\Temp\missing"), None);
}

#[test]
fn byte_array_cast_preserves_single_numeric_element() {
    let (stdout, _) = emulate(
        r"
        $bytes = [byte[]](3)
        [Convert]::ToBase64String($bytes)
        $stream = [IO.MemoryStream]::new($bytes)
        $stream.ReadByte()
        [Convert]::ToBase64String([byte[]](0))
        [Convert]::ToBase64String([byte[]](255))
        [Convert]::ToBase64String([byte[]]'a')
        ",
    );
    assert_eq!(stdout, ["Aw==", "3", "AA==", "/w==", "YQ=="]);
}

#[test]
fn file_and_memory_stream_readbyte_share_position_and_report_eof() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\source", b"AB").unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $file = [IO.FileStream]::new('C:\Temp\source')
            Move-Item 'C:\Temp\source' 'C:\Temp\destination'
            $alias = $file
            $file.ReadByte()
            $alias.ReadByte()
            $file.ReadByte()
            $file.Position
            $file.Close()
            try { $alias.ReadByte(); 'unexpected' } catch { 'closed' }
            $memory = [IO.MemoryStream]::new([byte[]](3, 4))
            $memory.ReadByte()
            $memory.ReadByte()
            $memory.ReadByte()
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        ["65", "66", "-1", "2", "closed", "3", "4", "-1"]
    );
}

#[test]
fn file_stream_handles_unlinked_writes_and_close_aliases() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\source", b"ABC").unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $stream = [IO.FileStream]::new('C:\Temp\source')
            $alias = $stream
            Remove-Item 'C:\Temp\source'
            $alias.WriteByte(90)
            $stream.Close()
            try { $alias.WriteByte(1); 'unexpected' } catch { 'closed' }
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["True", "closed"]);
    assert_eq!(host.virtual_file(r"C:\Temp\source"), None);
    assert_eq!(host.unlinked_file_writes().len(), 1);
    assert_eq!(host.unlinked_file_writes()[0].size, 3);
    assert_eq!(host.open_virtual_file_count(), Some(0));
}

#[test]
fn file_stream_write_reflects_external_changes_to_the_open_file() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\source", b"ABC").unwrap();
    let mut emulator = PowerShellEmulator::new();
    emulator
        .emulate(
            r"$stream = [IO.FileStream]::new('C:\Temp\source')",
            &mut host,
            0,
        )
        .unwrap();
    host.write_file(r"C:\Temp\source", b"XYZ", false, Engine::PowerShell, 0)
        .unwrap();
    let result = emulator
        .emulate(
            r"$stream.WriteByte(65); [Convert]::ToBase64String($stream.Data)",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout.last().map(String::as_str), Some("QVla"));
    assert_eq!(host.virtual_file(r"C:\Temp\source"), Some(&b"AYZ"[..]));
}

#[test]
fn file_stream_handle_limits_and_lifetimes() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_open_virtual_files: 1,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\Temp\source", b"ABC").unwrap();
    let mut emulator = PowerShellEmulator::new();
    let error = emulator
        .emulate(
            r"$stream = [IO.FileStream]::new('C:\Temp\source'); $other = [IO.FileStream]::new('C:\Temp\source')",
            &mut host,
            0,
        )
        .unwrap_err();
    assert!(matches!(
        error,
        PowerShellError::Host(HostError::FileHandleLimit)
    ));
    assert_eq!(host.open_virtual_file_count(), Some(1));
    emulator
        .emulate(
            r"$stream.Close(); $other = [IO.FileStream]::new('C:\Temp\source'); $other.Close()",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(host.open_virtual_file_count(), Some(0));
}

#[test]
fn file_stream_falls_back_when_no_handle_is_available_for_missing_file() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    PowerShellEmulator::new()
        .emulate(
            r"$stream = [IO.FileStream]::new('C:\Temp\new'); $stream.WriteByte(65)",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(host.virtual_file(r"C:\Temp\new"), Some(&b"A"[..]));
}

#[test]
fn dropped_file_stream_releases_its_handle_for_reuse() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_open_virtual_files: 1,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\Temp\source", b"ABC").unwrap();
    {
        let mut emulator = PowerShellEmulator::new();
        emulator
            .emulate(
                r"$stream = [IO.FileStream]::new('C:\Temp\source')",
                &mut host,
                0,
            )
            .unwrap();
        assert_eq!(host.open_virtual_file_count(), Some(1));
    }
    let lease = host
        .lease_virtual_file_read_write(r"C:\Temp\source", false, false, Engine::PowerShell, 0)
        .unwrap()
        .unwrap();
    assert_eq!(host.open_virtual_file_count(), Some(1));
    assert!(host.close_virtual_file_write_handle(lease.handle()));
}

#[test]
fn file_stream_handle_cannot_be_used_or_closed_on_another_host() {
    let mut first = VirtualHost::new(AnalysisLimits::default());
    let mut second = VirtualHost::new(AnalysisLimits::default());
    first.add_virtual_file(r"C:\Temp\source", b"ABC").unwrap();
    second.add_virtual_file(r"C:\Temp\source", b"XYZ").unwrap();
    let mut emulator = PowerShellEmulator::new();
    emulator
        .emulate(
            r"$stream = [IO.FileStream]::new('C:\Temp\source')",
            &mut first,
            0,
        )
        .unwrap();
    let result = emulator
        .emulate(
            r"
            try { $stream.Seek(0, 0); 'unexpected' } catch { 'seek denied' }
            try { $stream.WriteByte(65); 'unexpected' } catch { 'write denied' }
            try { $stream.Close(); 'unexpected' } catch { 'close denied' }
            ",
            &mut second,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        ["seek denied", "write denied", "close denied"]
    );
    assert_eq!(first.open_virtual_file_count(), Some(1));
    emulator.emulate(r"$stream.Close()", &mut first, 0).unwrap();
    assert_eq!(first.open_virtual_file_count(), Some(0));
    assert_eq!(second.virtual_file(r"C:\Temp\source"), Some(&b"XYZ"[..]));
}

#[test]
fn file_stream_setlength_updates_file_and_preserves_state_on_failure() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\file", b"ABCD").unwrap();
    host.set_virtual_file_attributes(
        r"C:\Temp\file",
        emulator_core::VirtualFileAttributes {
            read_only: true,
            ..Default::default()
        },
    )
    .unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $stream = [IO.FileStream]::new('C:\Temp\file')
            $position = $stream.Seek(3, 0)
            try { $stream.SetLength(2); Write-Output 'unexpected' }
            catch { Write-Output 'denied' }
            [Convert]::ToBase64String($stream.Data)
            Write-Output $stream.Position
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["denied", "QUJDRA==", "3"]);
    assert_eq!(host.virtual_file(r"C:\Temp\file"), Some(&b"ABCD"[..]));
    host.set_virtual_file_attributes(
        r"C:\Temp\file",
        emulator_core::VirtualFileAttributes::default(),
    )
    .unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"$stream = [IO.FileStream]::new('C:\Temp\file'); $stream.SetLength(2); [Convert]::ToBase64String($stream.Data)",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["QUI="]);
    assert_eq!(host.virtual_file(r"C:\Temp\file"), Some(&b"AB"[..]));
    let result = PowerShellEmulator::new()
        .emulate(
            r"$stream = [IO.FileStream]::new('C:\Temp\file'); $stream.SetLength(4); [Convert]::ToBase64String($stream.Data)",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["QUIAAA=="]);
    assert_eq!(host.virtual_file(r"C:\Temp\file"), Some(&b"AB\0\0"[..]));
}

#[test]
fn file_stream_constructor_propagates_resource_errors() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(0),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\source", b"data").unwrap();
    let result = PowerShellEmulator::new().emulate(
        r"$stream = [IO.FileStream]::new('C:\source')",
        &mut host,
        0,
    );
    assert!(matches!(
        result,
        Err(powershell_emulator::PowerShellError::Host(
            emulator_core::HostError::MemoryLimit
        ))
    ));
    assert_eq!(host.virtual_file(r"C:\source"), Some(b"data".as_slice()));
    assert_eq!(host.memory_budget().unwrap().used(), 0);

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(4),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\source", b"data").unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"$stream = [IO.FileStream]::new('C:\source'); [Convert]::ToBase64String($stream.Data)",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["ZGF0YQ=="]);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn new_object_memory_stream_preserves_initial_bytes() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $bytes = [byte[]](1, 2, 3)
            $stream = New-Object IO.MemoryStream -ArgumentList $bytes
            [Convert]::ToBase64String($stream.ToArray())
            $stream.WriteByte(9)
            [Convert]::ToBase64String($stream.ToArray())
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["AQID", "CQID"]);
}

#[test]
fn new_object_compression_reads_static_memory_stream_contents() {
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(b"hello").unwrap();
    let payload = base64::engine::general_purpose::STANDARD.encode(gzip.finish().unwrap());
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate(
            &format!(
                "$bytes = [Convert]::FromBase64String('{payload}'); \
                 $stream = [IO.MemoryStream]::new($bytes); \
                 $gzip = New-Object IO.Compression.GzipStream -ArgumentList $stream; \
                 [Convert]::ToBase64String($gzip.data)"
            ),
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["aGVsbG8="]);
}

#[test]
fn memory_stream_rejects_invalid_write_ranges_without_mutation() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $stream = [IO.MemoryStream]::new([byte[]](1, 2, 3))
            try { $stream.Write([byte[]](9, 8), -1, 1); Write-Output 'unexpected' }
            catch { Write-Output 'invalid' }
            try { $stream.Write([byte[]](9, 8), 1, 2); Write-Output 'unexpected' }
            catch { Write-Output 'invalid' }
            try { $stream.Write([byte[]](9, 8), 0, -1); Write-Output 'unexpected' }
            catch { Write-Output 'invalid' }
            try { $stream.WriteByte(256); Write-Output 'unexpected' }
            catch { Write-Output 'invalid' }
            $stream.Write([byte[]](9, 8), 2, 0)
            [Convert]::ToBase64String($stream.Data)
            $stream.Position
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        ["invalid", "invalid", "invalid", "invalid", "AQID", "0"]
    );
}

#[test]
fn memory_stream_and_binary_reader_share_identity() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $stream = [IO.MemoryStream]::new([byte[]](1, 2, 3))
            $alias = $stream
            $other = [IO.MemoryStream]::new([byte[]](1, 2, 3))
            $reader = [IO.BinaryReader]::new($stream)
            [Convert]::ToBase64String($reader.ReadBytes(1))
            $stream.Position
            $alias.WriteByte(9)
            [Convert]::ToBase64String($stream.ToArray())
            [Convert]::ToBase64String($reader.ReadBytes(1))
            $other.Position
            [Convert]::ToBase64String($other.ToArray())
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["AQ==", "1", "AQkD", "Aw==", "0", "AQID"]);
}

#[test]
fn memory_stream_binary_writer_and_position_share_identity() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $stream = [IO.MemoryStream]::new([byte[]](1, 2, 3))
            $alias = $stream
            $writer = [IO.BinaryWriter]::new($stream)
            $alias.Position = 1
            $writer.WriteByte(9)
            $stream.Position
            [Convert]::ToBase64String($alias.ToArray())
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["2", "AQkD"]);
}

#[test]
fn memory_stream_property_updates_are_shared_without_reference_cycles() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $stream = [IO.MemoryStream]::new([byte[]](1, 2))
            $alias = $stream
            $alias.Data = [byte[]](9, 8)
            [Convert]::ToBase64String($stream.ToArray())
            $alias.Data = $stream
            [Convert]::ToBase64String($stream.ToArray())
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["CQg=", "CQg="]);
}

#[test]
fn stream_position_rejects_invalid_values_without_mutating_aliases() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $stream = [IO.MemoryStream]::new([byte[]](1, 2))
            $alias = $stream
            $stream.Position = 1
            try { $alias.Position = -1; 'unexpected' } catch { 'negative' }
            try { $alias.Position = 'bad'; 'unexpected' } catch { 'invalid' }
            $stream.WriteByte(9)
            [Convert]::ToBase64String($alias.ToArray())
            $alias.Position
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["negative", "invalid", "AQk=", "2"]);
}

#[test]
fn new_object_memory_stream_identity_survives_function_scope() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $bytes = [byte[]](1, 2, 3)
            $stream = New-Object IO.MemoryStream -ArgumentList $bytes
            $stream.Position
            $stream -is [MemoryStream]
            function Change($item) { $item.WriteByte(9) }
            Change $stream
            $stream.Position
            [Convert]::ToBase64String($stream.ToArray())
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["0", "True", "1", "CQID"]);
}

#[test]
fn stream_reader_observes_memory_stream_updates() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $stream = New-Object IO.MemoryStream -ArgumentList ([byte[]](65, 66))
            $reader = [IO.StreamReader]::new($stream)
            $stream.WriteByte(67)
            $reader.ReadToEnd()
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["B"]);
}

#[test]
fn stream_reader_consumes_current_position_after_file_move() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\source", b"ABC").unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $stream = [IO.FileStream]::new('C:\Temp\source', 3, 1)
            $stream.Position = 1
            $reader = [IO.StreamReader]::new($stream)
            Move-Item 'C:\Temp\source' 'C:\Temp\destination'
            $reader.ReadToEnd()
            $stream.Position
            $stream.ReadByte()
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["BC", "3", "-1"]);
}

#[test]
fn stream_reader_rejects_closed_and_write_only_streams() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\source", b"ABC").unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $stream = [IO.FileStream]::new('C:\Temp\source', 3, 2)
            $reader = [IO.StreamReader]::new($stream)
            try { $reader.ReadToEnd(); 'unexpected' } catch { 'write only' }
            $stream.Close()
            try { $reader.ReadToEnd(); 'unexpected' } catch { 'closed' }
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["write only", "closed"]);
}

#[test]
fn to_char_array_splits_supplementary_characters_into_utf16_units() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate(
            "$chars = 'A🦀Z'.ToCharArray(); $chars.Length; \
             [int]($chars[1]); [int]($chars[2]); \
             ($chars -join '') -eq 'A🦀Z'; \
             $cast = [char[]]'🦀'; $cast.Length; \
             [int]('🦀'[0]); [int]('🦀'[1]); \
             [string]::Join('', $chars); [string]::Concat($chars); \
             [int]([char]55358); [string]::Concat([char[]]'ab'); \
             @($chars[1], $chars[2], 42) -join ''",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        [
            "4", "55358", "56704", "True", "2", "55358", "56704", "A🦀Z", "A🦀Z", "55358", "ab",
            "🦀42"
        ]
    );
}

#[test]
fn substring_preserves_individual_utf16_surrogate_units() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate(
            "$high = '🦀'.Substring(0, 1); $low = '🦀'.Substring(1, 1); \
             $high.Length; $parts = $high.ToCharArray(); [int]($parts[0]); \
             $parts = $low.ToCharArray(); [int]($parts[0]); ($high + $low) -eq '🦀'; \
             $high -eq $low; $high -eq $high; \
             ($high.Insert(1, $low)) -eq '🦀'; \
             (@($high, $low) -join '') -eq '🦀'; \
             [int]([char]$high); [int]([char]$low); \
             (''.Insert(0, $high) + $low) -eq '🦀'; \
             ([string]$high + [string]([char]56704)) -eq '🦀'; \
             ($high.ToString() + $low) -eq '🦀'",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        [
            "1", "55358", "56704", "True", "False", "True", "True", "True", "55358", "56704",
            "True", "True", "True"
        ]
    );
}

#[test]
fn isolated_surrogate_characters_do_not_equal_replacement_text() {
    let (stdout, _) = emulate(
        "$h = [char]55358; $l = [char]56704; \
         $h -eq '�'; '�' -eq $h; \
         $l -eq '�'; '�' -eq $l; \
         $h -eq $h; $h -eq $l; [char]65 -eq 'a'; [char]65 -ceq 'a'",
    );
    assert_eq!(
        stdout,
        ["False", "False", "False", "False", "True", "False", "True", "False"]
    );
}

#[test]
fn isolated_surrogate_character_tostring_preserves_code_unit() {
    let (stdout, _) = emulate(
        "$h = [char]55358; $l = [char]56704; $a = [char]65; \
         $s = $h.ToString(); \
         ($h.ToString() + $l.ToString()) -eq '🦀'; \
         $s -eq '�'; [int]([char]$s); $a.ToString() -eq 'A'",
    );
    assert_eq!(stdout, ["True", "False", "55358", "True"]);
}

#[test]
fn ordinary_join_preserves_empty_unicode_and_mixed_values() {
    let (stdout, _) = emulate(
        "(@('a', '🦀', '') -join ':') -eq 'a:🦀:'; \
         (@(1, $null, 2) -join ':') -eq '1::2'; \
         [string]::Join(':', @('a', 'b')); [string]::Concat('a', 'b')",
    );
    assert_eq!(stdout, ["True", "True", "a:b", "ab"]);
}

#[test]
fn joining_preserves_utf16_separator_units() {
    let (stdout, _) = emulate(
        "$h = '🦀'.Substring(0, 1); $l = '🦀'.Substring(1, 1); \
         $joined = @('a', 'b') -join $h; [int]($joined[1]); \
         $joined = [string]::Join($l, @('a', 'b')); [int]($joined[1]); \
         $joined = @($h, $l) -join $h; [int]($joined[1]); [int]($joined[2]); \
         $joined = @(1, 2) -join $h; [int]($joined[1]); \
         (@('a', 'b') -join ':') -eq 'a:b'",
    );
    assert_eq!(
        stdout,
        ["55358", "56704", "55358", "56704", "55358", "True"]
    );
}

#[test]
fn mixed_string_concatenation_respects_accounted_memory() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(0),
        ..AnalysisLimits::default()
    });
    let result = PowerShellEmulator::new().emulate("1 + 'a'", &mut host, 0);
    assert!(matches!(
        result,
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert_eq!(host.memory_budget().unwrap().used(), 0);
    let (stdout, _) = emulate("1 + 'a'; 'a' + 1; $null + 'b'");
    assert_eq!(stdout, ["1a", "a1", "b"]);
}

#[test]
fn mixed_surrogate_concatenation_accounts_conversion_staging() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(512),
        ..AnalysisLimits::default()
    });
    let mut emulator = PowerShellEmulator::new();
    emulator
        .emulate("$h = '🦀'.Substring(0, 1)", &mut host, 0)
        .unwrap();
    let held = host.memory_budget().unwrap().reserve(508).unwrap();
    for expression in ["$h + 1", "1 + $h"] {
        assert!(matches!(
            emulator.emulate(expression, &mut host, 0),
            Err(PowerShellError::Host(HostError::MemoryLimit))
        ));
    }
    assert_eq!(host.memory_budget().unwrap().used(), 508);
    drop(held);
    assert_eq!(
        emulator.emulate("$h + 1", &mut host, 0).unwrap().last_value,
        Some(powershell_emulator::Value::Utf16String(vec![55358, 49]))
    );
}

#[test]
fn string_search_distinguishes_isolated_surrogate_code_units() {
    let (stdout, _) = emulate(
        "$high = '🦀'.Substring(0, 1); $low = '🦀'.Substring(1, 1); \
         $high.Contains($low); $high.Contains($high); \
         $high.StartsWith($low); $high.EndsWith($high); \
         '🦀'.Contains($high); '🦀'.StartsWith($high); '🦀'.EndsWith($low); \
         '�'.Contains($high); $high.Contains('�'); \
         $high.Contains(''); $high.StartsWith(''); $high.EndsWith('')",
    );
    assert_eq!(
        stdout,
        [
            "False", "True", "False", "True", "True", "True", "True", "False", "False", "True",
            "True", "True"
        ]
    );
}

#[test]
fn case_conversion_preserves_isolated_surrogates() {
    let (stdout, _) = emulate(
        "$h = '🦀'.Substring(0, 1); $l = '🦀'.Substring(1, 1); \
         $u = 'a' + $h; $v = $l + 'Z'; \
         $upper = $u.ToUpper(); $lower = $v.ToLowerInvariant(); \
         [int]($upper[1]); [int]($lower[0]); \
         ($upper + $l) -eq 'A🦀'; ($h + $lower) -eq '🦀z'",
    );
    assert_eq!(stdout, ["55358", "56704", "True", "True"]);
}

#[test]
fn replacement_preserves_and_matches_utf16_code_units() {
    let (stdout, _) = emulate(
        "$h = '🦀'.Substring(0, 1); $l = '🦀'.Substring(1, 1); \
         $same = $h.Replace($l, 'x'); ($same + $l) -eq '🦀'; \
         $created = 'A'.Replace('A', $h); ($created + $l) -eq '🦀'; \
         $partial = '🦀'.Replace($h, 'x'); [int]($partial[1]); \
         $partial.Replace($l, 'y'); \
         $repeat = $h + $h + 'a'; $match = $h + 'a'; $repeat.Replace($match, 'z').Length",
    );
    assert_eq!(stdout, ["True", "True", "56704", "xy", "2"]);
}

#[test]
fn trimming_preserves_and_matches_utf16_code_units() {
    let (stdout, _) = emulate(
        "$h = '🦀'.Substring(0, 1); $l = '🦀'.Substring(1, 1); \
         $spaced = ' ' + $h + ' '; $trimmed = $spaced.Trim(); ($trimmed + $l) -eq '🦀'; \
         $same = $h.Trim($l); ($same + $l) -eq '🦀'; \
         $empty = $h.Trim($h); $empty.Length; \
         $tail = '🦀'.TrimStart([char]55358); [int]($tail[0]); \
         $head = '🦀'.TrimEnd([char]56704); [int]($head[0])",
    );
    assert_eq!(stdout, ["True", "True", "0", "56704", "55358"]);
}

#[test]
fn padding_preserves_utf16_code_units() {
    let (stdout, _) = emulate(
        "$h = '🦀'.Substring(0, 1); $l = '🦀'.Substring(1, 1); \
         $right = $h.PadRight(2, [char]56704); $right -eq '🦀'; \
         $left = $l.PadLeft(2, [char]55358); $left -eq '🦀'; \
         $v = 'a'.PadLeft(2, [char]55358); [int]($v[0]); \
         $v = $h.PadRight(2, 'x'); [int]($v[0]); $v.Length",
    );
    assert_eq!(stdout, ["True", "True", "55358", "55358", "2"]);
}

#[test]
fn splitting_preserves_and_matches_utf16_code_units() {
    let (stdout, _) = emulate(
        "$h = '🦀'.Substring(0, 1); $l = '🦀'.Substring(1, 1); \
         $source = $h + ',' + $l; $parts = $source.Split(','); \
         [int]($parts[0][0]); [int]($parts[1][0]); \
         $parts = '🦀x'.Split($h); $parts.Length; [int]($parts[1][0]); \
         $parts = $source.Split([char[]]@([char]55358, [char]56704)); \
         $parts.Length; $parts[1]",
    );
    assert_eq!(stdout, ["55358", "56704", "2", "56704", "3", ","]);
}

#[test]
fn reversing_preserves_isolated_surrogates_and_valid_pairs() {
    let (stdout, _) = emulate(
        "$h = '🦀'.Substring(0, 1); $l = '🦀'.Substring(1, 1); \
         $v = $h + 'a'; $v = $v.Reverse(); ($v + $l) -eq 'a🦀'; \
         $v = '🦀' + $h; $v = $v.Reverse(); \
         [int]($v[0]); [int]($v[1]); [int]($v[2])",
    );
    assert_eq!(stdout, ["True", "55358", "55358", "56704"]);
}

#[test]
fn ordinary_string_reversal_respects_accounted_memory() {
    for (script, limit, expected) in [
        ("'a🦀b'.Reverse()", 5, None),
        ("'a🦀b'.Reverse()", 6, Some("b🦀a")),
        ("''.Reverse()", 0, Some("")),
    ] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = PowerShellEmulator::new().emulate(script, &mut host, 0);
        if let Some(expected) = expected {
            assert_eq!(
                result.unwrap().last_value,
                Some(powershell_emulator::Value::String(expected.into()))
            );
        } else {
            assert!(matches!(
                result,
                Err(PowerShellError::Host(HostError::MemoryLimit))
            ));
            assert!(host.snapshot().limits_reached > 0);
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn transform_reversal_preserves_isolated_surrogate_units() {
    let (stdout, _) = emulate(
        "$h = '🦀'.Substring(0, 1); $l = '🦀'.Substring(1, 1); \
         $r = [Emulator.Transforms]::Reverse($h); \
         ($r + $l) -eq '🦀'; $r -eq '�'; \
         ([Emulator.Transforms]::Reverse([char]55358) + $l) -eq '🦀'; \
         [Emulator.Transforms]::Reverse('ab🦀') -eq '🦀ba'",
    );
    assert_eq!(stdout, ["True", "False", "True", "True"]);
}

#[test]
fn transform_string_reversal_respects_accounted_memory() {
    for (limit, succeeds) in [(5, false), (6, true)] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = PowerShellEmulator::new().emulate(
            "[Emulator.Transforms]::Reverse('a🦀b')",
            &mut host,
            0,
        );
        if succeeds {
            assert_eq!(
                result.unwrap().last_value,
                Some(powershell_emulator::Value::String("b🦀a".into()))
            );
        } else {
            assert!(matches!(
                result,
                Err(PowerShellError::Host(HostError::MemoryLimit))
            ));
            assert!(host.snapshot().limits_reached > 0);
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn transform_scalar_reversal_respects_accounted_memory() {
    for (script, limit, expected) in [
        ("[Emulator.Transforms]::Reverse(1234)", 3, None),
        ("[Emulator.Transforms]::Reverse(1234)", 4, Some("4321")),
        ("[Emulator.Transforms]::Reverse($true)", 3, None),
        ("[Emulator.Transforms]::Reverse($true)", 4, Some("eurT")),
        ("[Emulator.Transforms]::Reverse([char]97)", 0, None),
        ("[Emulator.Transforms]::Reverse([char]97)", 1, Some("a")),
        ("[Emulator.Transforms]::Reverse([type]'int')", 7, None),
        (
            "[Emulator.Transforms]::Reverse([type]'int')",
            8,
            Some("tni:epyT"),
        ),
    ] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = PowerShellEmulator::new().emulate(script, &mut host, 0);
        if let Some(expected) = expected {
            assert_eq!(
                result.unwrap().last_value,
                Some(powershell_emulator::Value::String(expected.into()))
            );
        } else {
            assert!(matches!(
                result,
                Err(PowerShellError::Host(HostError::MemoryLimit))
            ));
            assert!(host.snapshot().limits_reached > 0);
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn transform_byte_reversal_respects_accounted_memory() {
    for (script, limit, succeeds) in [
        (
            "[Emulator.Transforms]::Reverse([byte[]]@(1, 2, 3))",
            2,
            false,
        ),
        (
            "[Emulator.Transforms]::Reverse([byte[]]@(1, 2, 3))",
            3,
            true,
        ),
        ("$b = [byte[]]@(1, 2, 3); $b.Reverse()", 2, false),
        ("$b = [byte[]]@(1, 2, 3); $b.Reverse()", 3, true),
    ] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = PowerShellEmulator::new().emulate(script, &mut host, 0);
        if succeeds {
            assert_eq!(
                result.unwrap().last_value,
                Some(powershell_emulator::Value::Bytes(vec![3, 2, 1]))
            );
        } else {
            assert!(matches!(
                result,
                Err(PowerShellError::Host(HostError::MemoryLimit))
            ));
            assert!(host.snapshot().limits_reached > 0);
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn isolated_surrogate_strings_keep_existing_string_operations() {
    let (stdout, host) = emulate(
        "$h = '🦀'.Substring(0, 1); \
         $h.ToUpper(); $h.Trim(); $h.Replace('a', 'b'); \
         $h.Split('x'); $h.Contains('x'); $h.StartsWith('x'); $h.PadLeft(3); $h.Reverse(); \
         ($h * 3).Length; [int](($h * 3)[1]); ($h + @(1, 2)).Count; \
         ($null + $h + '🦀'.Substring(1, 1)) -eq '🦀'; \
         ([char]55358 + '🦀'.Substring(1, 1)) -eq '🦀'",
    );
    assert_eq!(
        stdout,
        [
            "�", "�", "�", "�", "False", "False", "  �", "�", "3", "55358", "3", "True", "True"
        ]
    );
    assert_eq!(host.snapshot().unsupported_operations, 0);
}

#[test]
fn supplementary_char_array_respects_accounted_memory() {
    let required = 2 * std::mem::size_of::<powershell_emulator::Value>() + "char[]".len();
    for (expression, limit, succeeds) in [
        ("'🦀'.ToCharArray()", required - 1, false),
        ("'🦀'.ToCharArray()", required, true),
        ("[char[]]'🦀'", required - 1, false),
        ("[char[]]'🦀'", required, true),
    ] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = PowerShellEmulator::new().emulate(expression, &mut host, 0);
        if succeeds {
            assert_eq!(
                result.unwrap().last_value,
                Some(powershell_emulator::Value::TypedArray {
                    type_name: "char[]".into(),
                    values: vec![
                        powershell_emulator::Value::Char(0xd83e),
                        powershell_emulator::Value::Char(0xdd80),
                    ],
                })
            );
        } else {
            assert!(matches!(
                result,
                Err(PowerShellError::Host(HostError::MemoryLimit))
            ));
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }

    let value = powershell_emulator::Value::Char(0xd83e);
    let encoded = serde_json::to_vec(&value).unwrap();
    assert_eq!(
        serde_json::from_slice::<powershell_emulator::Value>(&encoded).unwrap(),
        value
    );
}

#[test]
fn joining_supplementary_characters_respects_accounted_memory() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(256),
        ..AnalysisLimits::default()
    });
    let mut emulator = PowerShellEmulator::new();
    emulator
        .emulate("$chars = 'A🦀Z'.ToCharArray()", &mut host, 0)
        .unwrap();
    let held = host.memory_budget().unwrap().reserve(251).unwrap();
    assert!(matches!(
        emulator.emulate("$chars -join ''", &mut host, 0),
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert_eq!(host.memory_budget().unwrap().used(), 251);
    drop(held);
    assert_eq!(
        emulator
            .emulate("$chars -join ''", &mut host, 0)
            .unwrap()
            .last_value,
        Some(powershell_emulator::Value::String("A🦀Z".into()))
    );
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn stream_property_reads_preserve_case_insensitive_lookup_and_data() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $s = [IO.MemoryStream]::new([byte[]](65, 66, 67))
            $alias = $s
            $alias.Position = 1
            $s.pOsItIoN
            [Convert]::ToBase64String($alias.dAtA)
            $null -eq $s.Missing
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["1", "QUJD", "True"]);
}

#[test]
fn memory_stream_binary_reads_respect_shared_memory_budget() {
    for (operation, reserved) in [("$s.ReadByte()", 3), ("$r.ReadBytes(3)", 1)] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(3),
            ..AnalysisLimits::default()
        });
        let mut emulator = PowerShellEmulator::new();
        emulator
            .emulate(
                "$s = [IO.MemoryStream]::new([byte[]](1, 2, 3)); $r = [IO.BinaryReader]::new($s)",
                &mut host,
                0,
            )
            .unwrap();
        let held = host.memory_budget().unwrap().reserve(reserved).unwrap();
        assert!(
            matches!(
                emulator.emulate(operation, &mut host, 0),
                Err(PowerShellError::Host(HostError::MemoryLimit))
            ),
            "{operation}"
        );
        assert_eq!(host.snapshot().limits_reached, 1, "{operation}");
        assert_eq!(
            host.memory_budget().unwrap().used(),
            reserved,
            "{operation}"
        );
        drop(held);
        assert_eq!(
            emulator
                .emulate("$s.Position", &mut host, 0)
                .unwrap()
                .stdout
                .last()
                .map(String::as_str),
            Some("0"),
            "{operation}"
        );
        assert!(
            emulator.emulate(operation, &mut host, 0).is_ok(),
            "{operation}"
        );
        assert_eq!(host.memory_budget().unwrap().used(), 0, "{operation}");
    }

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(3),
        ..AnalysisLimits::default()
    });
    let mut emulator = PowerShellEmulator::new();
    let result = emulator
        .emulate(
            "$s = [IO.MemoryStream]::new([byte[]](65, 66, 67)); \
             $r = [IO.BinaryReader]::new($s); \
             [Convert]::ToBase64String($r.ReadBytes(100)); \
             $s.Position = 0; \
             $reader = [IO.StreamReader]::new($s); $reader.ReadToEnd()",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["QUJD", "ABC"]);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn stream_byte_property_reads_respect_shared_memory_budget() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(3),
        ..AnalysisLimits::default()
    });
    let mut emulator = PowerShellEmulator::new();
    emulator
        .emulate(
            "$s = [IO.MemoryStream]::new([byte[]](1, 2, 3))",
            &mut host,
            0,
        )
        .unwrap();
    let held = host.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        emulator.emulate("$s.Data", &mut host, 0),
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert_eq!(host.snapshot().limits_reached, 1);
    assert_eq!(host.memory_budget().unwrap().used(), 1);
    drop(held);
    assert_eq!(
        emulator
            .emulate("[Convert]::ToBase64String($s.dAtA)", &mut host, 0)
            .unwrap()
            .stdout
            .last()
            .map(String::as_str),
        Some("AQID")
    );
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn stream_byte_property_enumeration_accounts_all_staged_values() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(5),
        ..AnalysisLimits::default()
    });
    let mut emulator = PowerShellEmulator::new();
    emulator
        .emulate(
            "$s = [IO.MemoryStream]::new([byte[]](1, 2, 3)); $a = @($s, $s)",
            &mut host,
            0,
        )
        .unwrap();
    assert!(matches!(
        emulator.emulate("$a.Data", &mut host, 0),
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert_eq!(host.snapshot().limits_reached, 1);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
    let held = host.memory_budget().unwrap().reserve(5).unwrap();
    assert_eq!(
        emulator
            .emulate("$s.Position", &mut host, 0)
            .unwrap()
            .stdout
            .last()
            .map(String::as_str),
        Some("0")
    );
    drop(held);
}

#[test]
fn shared_stream_method_snapshots_respect_memory_budget() {
    for operation in [
        "$s.Seek(0, 0)",
        "$s.SetLength(4)",
        "$s.WriteByte(9)",
        "$w = [IO.BinaryWriter]::new($s); $w.WriteByte(9)",
    ] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(3),
            ..AnalysisLimits::default()
        });
        let mut emulator = PowerShellEmulator::new();
        emulator
            .emulate(
                "$s = [IO.MemoryStream]::new([byte[]](1, 2, 3))",
                &mut host,
                0,
            )
            .unwrap();
        let held = host.memory_budget().unwrap().reserve(1).unwrap();
        assert!(matches!(
            emulator.emulate(operation, &mut host, 0),
            Err(PowerShellError::Host(HostError::MemoryLimit))
        ));
        assert_eq!(host.snapshot().limits_reached, 1, "{operation}");
        assert_eq!(host.memory_budget().unwrap().used(), 1, "{operation}");
        drop(held);
        assert_eq!(
            emulator
                .emulate("[Convert]::ToBase64String($s.Data)", &mut host, 0)
                .unwrap()
                .stdout,
            ["AQID"],
            "{operation}"
        );
        emulator.emulate(operation, &mut host, 0).unwrap();
        assert_eq!(host.memory_budget().unwrap().used(), 0, "{operation}");
    }

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(3),
        ..AnalysisLimits::default()
    });
    assert!(matches!(
        PowerShellEmulator::new().emulate(
            "$s = [IO.MemoryStream]::new([byte[]](1, 2)); \
             $s.Other = [byte[]](3, 4); $s.Seek(0, 0)",
            &mut host,
            0,
        ),
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn stream_reader_staging_respects_memory_budget() {
    for (bytes, limit, expected) in [
        ("65, 66, 67", 2, None),
        ("65, 66, 67", 3, Some("ABC")),
        ("255, 65", 5, None),
        ("255, 65", 6, Some("\u{fffd}A")),
        ("226, 130", 5, Some("\u{fffd}")),
        ("255, 255", 8, Some("\u{fffd}\u{fffd}")),
    ] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let script = format!(
            "$s = [IO.MemoryStream]::new([byte[]]({bytes})); \
             $r = [IO.StreamReader]::new($s); $r.ReadToEnd()"
        );
        let result = PowerShellEmulator::new().emulate(&script, &mut host, 0);
        if let Some(expected) = expected {
            assert_eq!(result.unwrap().stdout, [expected]);
        } else {
            assert!(matches!(
                result,
                Err(PowerShellError::Host(HostError::MemoryLimit))
            ));
            assert_eq!(host.snapshot().limits_reached, 1);
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }

    for access in [1, 3] {
        for (bytes, limit, expected) in [
            (&b"ABC"[..], 2, None),
            (&b"ABC"[..], 3, Some("ABC")),
            (&b"\xffA"[..], 5, None),
            (&b"\xffA"[..], 6, Some("\u{fffd}A")),
        ] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit),
                ..AnalysisLimits::default()
            });
            host.add_virtual_file(r"C:\Temp\reader", bytes).unwrap();
            let result = PowerShellEmulator::new().emulate(
                &format!(
                    r"$s = [IO.FileStream]::new('C:\Temp\reader', 3, {access});
              $r = [IO.StreamReader]::new($s); $r.ReadToEnd()",
                ),
                &mut host,
                0,
            );
            if let Some(expected) = expected {
                assert_eq!(result.unwrap().stdout, [expected]);
            } else {
                assert!(matches!(
                    result,
                    Err(PowerShellError::Host(HostError::MemoryLimit))
                ));
            }
            assert_eq!(host.memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn failed_stream_reader_decode_preserves_stream_position() {
    for constructor in [
        r"[IO.MemoryStream]::new([byte[]](65, 255, 65))",
        r"[IO.FileStream]::new('C:\Temp\reader', 3, 1)",
        r"[IO.FileStream]::new('C:\Temp\reader', 3, 3)",
    ] {
        for position in [0, 1] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(if position == 0 { 7 } else { 5 }),
                ..AnalysisLimits::default()
            });
            host.add_virtual_file(r"C:\Temp\reader", &[65, 255, 65])
                .unwrap();
            let mut emulator = PowerShellEmulator::new();
            let setup = format!(
                "$s = {constructor}; $s.Position = {position}; $r = [IO.StreamReader]::new($s); $s"
            );
            let stream = emulator
                .emulate(&setup, &mut host, 0)
                .unwrap()
                .last_value
                .unwrap();
            let result = emulator.emulate("$r.ReadToEnd()", &mut host, 0);
            assert!(matches!(
                result,
                Err(PowerShellError::Host(HostError::MemoryLimit))
            ));
            let serialized = serde_json::to_value(stream).unwrap();
            assert_eq!(
                serialized["value"]["Position"]["value"], position,
                "{constructor}"
            );
            assert_eq!(host.memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn shared_stream_reads_preserve_nonbyte_data_fallbacks() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $s = [IO.MemoryStream]::new()
            $s.Data = 'ABC'
            $s.Position = 1
            $r = [IO.StreamReader]::new($s)
            $r.ReadToEnd()
            $s.Data = @(65, 66)
            $s.Position = 0
            $r.ReadToEnd()
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["BC", "AB"]);
}

#[test]
fn memory_stream_serializes_as_a_map_snapshot() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate(
            r"$stream = [IO.MemoryStream]::new([byte[]](1, 2)); $stream",
            &mut host,
            0,
        )
        .unwrap();
    let encoded = serde_json::to_value(result.last_value.unwrap()).unwrap();
    assert_eq!(encoded["kind"], "map");
    assert_eq!(encoded["value"]["Data"]["value"], serde_json::json!([1, 2]));
    let restored: powershell_emulator::Value = serde_json::from_value(encoded).unwrap();
    assert!(matches!(restored, powershell_emulator::Value::Map(_)));
}

#[test]
fn binary_reader_rejects_negative_counts_without_advancing() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $stream = [IO.MemoryStream]::new([byte[]](1, 2, 3))
            $reader = [IO.BinaryReader]::new($stream)
            try { $reader.ReadBytes(-1); Write-Output 'unexpected' }
            catch { Write-Output 'invalid' }
            try { $reader.ReadBytes('bad'); Write-Output 'unexpected' }
            catch { Write-Output 'invalid' }
            [Convert]::ToBase64String($reader.ReadBytes(0))
            [Convert]::ToBase64String($reader.ReadBytes(1))
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["invalid", "invalid", "", "AQ=="]);
}

#[test]
fn binary_reader_reads_sequential_bytes_from_stream_position() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $stream = [IO.MemoryStream]::new([byte[]](1, 2, 3, 4))
            $position = $stream.Seek(1, 0)
            $reader = [IO.BinaryReader]::new($stream)
            [Convert]::ToBase64String($reader.ReadBytes(2))
            [Convert]::ToBase64String($reader.ReadBytes(2))
            [Convert]::ToBase64String($reader.ReadBytes(2))
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["AgM=", "BA==", ""]);
}

#[test]
fn shortening_stream_moves_position_to_new_end() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $stream = [IO.MemoryStream]::new([byte[]](1, 2, 3, 4))
            $position = $stream.Seek(3, 0)
            $stream.SetLength(2)
            Write-Output $stream.Position
            $stream.WriteByte(9)
            [Convert]::ToBase64String($stream.ToArray())
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["2", "AQIJ"]);
}

#[test]
fn memory_stream_seek_honors_origin_and_rejects_negative_positions() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $stream = [IO.MemoryStream]::new([byte[]](1, 2, 3, 4))
            $position = $stream.Seek(-1, 2)
            Write-Output $position
            $stream.WriteByte(9)
            $position = $stream.Seek(-2, 1)
            Write-Output $position
            $stream.WriteByte(8)
            [Convert]::ToBase64String($stream.ToArray())
            try { $stream.Seek(-10, 0); Write-Output 'unexpected' }
            catch { Write-Output 'invalid' }
            Write-Output $stream.Position
            $position = $stream.Seek(0, 'End')
            Write-Output $position
            try { $stream.Seek(0, 3); Write-Output 'unexpected' }
            catch { Write-Output 'invalid origin' }
            Write-Output $stream.Position
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        [
            "3",
            "2",
            "AQIICQ==",
            "invalid",
            "3",
            "4",
            "invalid origin",
            "4"
        ]
    );
}

#[test]
fn memory_stream_writes_at_the_current_position() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $stream = [IO.MemoryStream]::new([byte[]](1, 2, 3))
            $stream.WriteByte(9)
            [Convert]::ToBase64String($stream.ToArray())
            Write-Output $stream.Position
            $position = $stream.Seek(5, 0)
            $stream.WriteByte(8)
            [Convert]::ToBase64String($stream.ToArray())
            Write-Output $stream.Position
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["CQID", "1", "CQIDAAAI", "6"]);
}

#[test]
fn file_stream_write_accounts_for_staged_data_until_host_write_finishes() {
    for (operation, expected, limit) in [
        ("$s.WriteByte(90)", &b"ZBC"[..], 9),
        ("$s.Position = 5; $s.WriteByte(90)", &b"ABC\0\0Z"[..], 15),
        ("$s.SetLength(2)", &b"AB"[..], 8),
    ] {
        for succeeds in [false, true] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit - usize::from(!succeeds)),
                ..AnalysisLimits::default()
            });
            host.add_virtual_file(r"C:\Temp\writer", b"ABC").unwrap();
            let result = PowerShellEmulator::new().emulate(
                &format!(r"$s = [IO.FileStream]::new('C:\Temp\writer', 3, 3); {operation}"),
                &mut host,
                0,
            );
            if succeeds {
                result.unwrap();
                assert_eq!(host.virtual_file(r"C:\Temp\writer"), Some(expected));
            } else {
                assert!(matches!(
                    result,
                    Err(PowerShellError::Host(HostError::MemoryLimit))
                ));
                assert_eq!(host.virtual_file(r"C:\Temp\writer"), Some(&b"ABC"[..]));
            }
            assert_eq!(host.memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn failed_file_stream_write_leaves_stream_and_file_unchanged() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\readonly", b"AB").unwrap();
    host.set_virtual_file_attributes(
        r"C:\Temp\readonly",
        emulator_core::VirtualFileAttributes {
            read_only: true,
            ..Default::default()
        },
    )
    .unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $stream = [IO.FileStream]::new('C:\Temp\readonly')
            $position = $stream.Seek(2, 0)
            try { $stream.WriteByte(67); Write-Output 'unexpected' }
            catch { Write-Output 'denied' }
            [Convert]::ToBase64String($stream.Data)
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["denied", "QUI="]);
    assert_eq!(host.virtual_file(r"C:\Temp\readonly"), Some(&b"AB"[..]));
    host.set_virtual_file_attributes(
        r"C:\Temp\readonly",
        emulator_core::VirtualFileAttributes::default(),
    )
    .unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"$stream = [IO.FileStream]::new('C:\Temp\readonly'); $position = $stream.Seek(2, 0); $stream.WriteByte(67); [Convert]::ToBase64String($stream.Data)",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["QUJD"]);
    assert_eq!(host.virtual_file(r"C:\Temp\readonly"), Some(&b"ABC"[..]));
}

#[test]
fn memory_stream_rejects_oversized_writes_without_changing_content() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_artifact_bytes: 4,
        ..AnalysisLimits::default()
    });
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $stream = [IO.MemoryStream]::new([byte[]](1, 2))
            $position = $stream.Seek(2, 0)
            try { $stream.Write([byte[]](3, 4, 5), 0, 3); Write-Output 'unexpected' }
            catch { Write-Output 'limited' }
            [Convert]::ToBase64String($stream.ToArray())
            Write-Output $stream.Position
            $stream.Write([byte[]](3, 4), 0, 2)
            [Convert]::ToBase64String($stream.ToArray())
            try { $stream.WriteByte(5); Write-Output 'unexpected' }
            catch { Write-Output 'limited' }
            [Convert]::ToBase64String($stream.ToArray())
            Write-Output $stream.Position
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        ["limited", "AQI=", "2", "AQIDBA==", "limited", "AQIDBA==", "4"]
    );
    assert_eq!(host.snapshot().limits_reached, 2);
}

#[test]
fn memory_stream_rejects_oversized_setlength_without_truncating_the_request() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_artifact_bytes: 4,
        ..AnalysisLimits::default()
    });
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $stream = [IO.MemoryStream]::new([byte[]](1, 2))
            try { $stream.SetLength(6); Write-Output 'unexpected' }
            catch { Write-Output 'limited' }
            [Convert]::ToBase64String($stream.ToArray())
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["limited", "AQI="]);
    assert!(host.snapshot().limits_reached > 0);
}

#[test]
fn memory_stream_setlength_allows_boundary_growth_and_large_shrinks() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_artifact_bytes: 4,
        ..AnalysisLimits::default()
    });
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $small = [IO.MemoryStream]::new([byte[]](1, 2))
            $small.SetLength(4)
            [Convert]::ToBase64String($small.ToArray())
            $large = [IO.MemoryStream]::new([byte[]](1, 2, 3, 4, 5, 6))
            $large.SetLength(5)
            [Convert]::ToBase64String($large.ToArray())
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["AQIAAA==", "AQIDBAU="]);
    assert_eq!(host.snapshot().limits_reached, 0);
}

#[test]
fn zip_staging_shares_accounted_memory_and_releases_it_on_failure() {
    let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
    archive
        .start_file(
            "file.txt",
            zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Deflated),
        )
        .unwrap();
    archive.write_all(&vec![b'a'; 2000]).unwrap();
    let bytes = archive.finish().unwrap().into_inner();
    assert!(bytes.len() * 2 < 4096 - 2100);
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(4096),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\Temp\archive.zip", &bytes)
        .unwrap();
    let reservation = host.memory_budget().unwrap().reserve(2100).unwrap();
    let script = r"Expand-Archive -Path 'C:\Temp\archive.zip' -DestinationPath 'C:\out'";
    PowerShellEmulator::new()
        .emulate(script, &mut host, 0)
        .unwrap();
    assert!(host.virtual_file(r"C:\out\file.txt").is_none());
    assert_eq!(host.memory_budget().unwrap().used(), 2100);
    assert!(host.snapshot().limits_reached > 0);
    drop(reservation);
    PowerShellEmulator::new()
        .emulate(script, &mut host, 0)
        .unwrap();
    assert_eq!(
        host.virtual_file(r"C:\out\file.txt"),
        Some(vec![b'a'; 2000].as_slice())
    );
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn zip_creation_preserves_posix_backslashes_in_file_names() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file(r"/tmp/file\name.txt", b"archive data")
        .unwrap();
    PowerShellEmulator::new()
        .emulate(
            r"
            Compress-Archive -Path '/tmp/file\name.txt' -DestinationPath '/tmp/archive.zip'
            Expand-Archive -Path '/tmp/archive.zip' -DestinationPath '/tmp/out'
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        host.virtual_file(r"/tmp/out/file\name.txt"),
        Some(b"archive data".as_slice())
    );
}

#[test]
fn zip_expansion_preserves_posix_paths() {
    let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
    archive
        .start_file(r"nested/file\name.txt", zip::write::FileOptions::default())
        .unwrap();
    archive.write_all(b"archive data").unwrap();
    let bytes = archive.finish().unwrap().into_inner();
    for script in [
        "Expand-Archive -Path '/tmp/archive.zip' -DestinationPath '/tmp/out'",
        "[IO.Compression.ZipFile]::ExtractToDirectory('/tmp/archive.zip', '/tmp/out')",
        "$shell = New-Object -ComObject Shell.Application; $dir = $shell.Namespace('/tmp/out'); $dir.CopyHere('/tmp/archive.zip')",
    ] {
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        host.add_virtual_file("/tmp/archive.zip", &bytes).unwrap();
        PowerShellEmulator::new()
            .emulate(script, &mut host, 0)
            .unwrap();
        assert_eq!(
            host.virtual_file(r"/tmp/out/nested/file\name.txt"),
            Some(b"archive data".as_slice()),
            "{script}"
        );
    }
}

#[test]
fn zip_creation_accounts_source_and_output_before_writing() {
    let script = "Compress-Archive -Path '/tmp/file' -DestinationPath '/tmp/archive.zip'";
    let mut baseline = VirtualHost::linux(AnalysisLimits::default());
    baseline.add_virtual_file("/tmp/file", b"data").unwrap();
    PowerShellEmulator::new()
        .emulate(script, &mut baseline, 0)
        .unwrap();
    let archive = baseline.virtual_file("/tmp/archive.zip").unwrap().to_vec();
    let total = archive.len() + 4;

    for (limit, enough, existing) in [
        (4, false, true),
        (total - 1, false, false),
        (total, true, false),
    ] {
        let mut host = VirtualHost::linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        host.add_virtual_file("/tmp/file", b"data").unwrap();
        if existing {
            host.add_virtual_file("/tmp/archive.zip", b"old").unwrap();
        }
        let result = PowerShellEmulator::new().emulate(script, &mut host, 0);
        if enough {
            result.unwrap();
            assert_eq!(
                host.virtual_file("/tmp/archive.zip"),
                Some(archive.as_slice())
            );
        } else {
            assert!(result.is_err());
            assert!(host.snapshot().limits_reached > 0);
            assert_eq!(
                host.virtual_file("/tmp/archive.zip"),
                existing.then_some(b"old".as_slice())
            );
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn archive_file_reads_propagate_memory_exhaustion() {
    for script in [
        "Compress-Archive -Path '/tmp/input' -DestinationPath '/tmp/result.zip'",
        "Expand-Archive -Path '/tmp/input' -DestinationPath '/tmp/out'",
        "[IO.Compression.ZipFile]::ExtractToDirectory('/tmp/input', '/tmp/out')",
        "$shell = New-Object -ComObject Shell.Application; $dir = $shell.Namespace('/tmp/out'); $dir.CopyHere('/tmp/input')",
    ] {
        let mut host = VirtualHost::linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(3),
            ..AnalysisLimits::default()
        });
        host.add_virtual_file("/tmp/input", b"data").unwrap();
        let result = PowerShellEmulator::new().emulate(script, &mut host, 0);
        assert!(
            matches!(result, Err(PowerShellError::Host(HostError::MemoryLimit))),
            "{script}: {result:?}"
        );
        assert!(host.snapshot().limits_reached > 0);
        assert_eq!(host.memory_budget().unwrap().used(), 0);

        for inaccessible in [false, true] {
            let mut host = VirtualHost::linux(AnalysisLimits::default());
            if inaccessible {
                host.add_virtual_file("/tmp/input", b"data").unwrap();
                host.set_file_mode("/tmp/input", 0, Engine::PowerShell, 0)
                    .unwrap();
            }
            assert!(PowerShellEmulator::new()
                .emulate(script, &mut host, 0)
                .is_ok());
        }
    }
}

#[test]
fn static_file_reads_propagate_memory_exhaustion() {
    for method in ["ReadAllText", "ReadAllBytes"] {
        let script = format!("[IO.File]::{method}('/tmp/input')");
        let mut host = VirtualHost::linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(3),
            ..AnalysisLimits::default()
        });
        host.add_virtual_file("/tmp/input", b"data").unwrap();
        let result = PowerShellEmulator::new().emulate(&script, &mut host, 0);
        assert!(matches!(
            result,
            Err(PowerShellError::Host(HostError::MemoryLimit))
        ));
        assert_eq!(host.snapshot().limits_reached, 1);
        assert_eq!(host.memory_budget().unwrap().used(), 0);

        let mut host = VirtualHost::linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(4),
            ..AnalysisLimits::default()
        });
        host.add_virtual_file("/tmp/input", b"data").unwrap();
        let result = PowerShellEmulator::new()
            .emulate(&script, &mut host, 0)
            .unwrap();
        assert_eq!(result.stdout, ["data"]);
        if method == "ReadAllBytes" {
            assert!(
                matches!(result.last_value, Some(powershell_emulator::Value::Bytes(bytes)) if bytes == b"data")
            );
        }

        for inaccessible in [false, true] {
            let mut host = VirtualHost::linux(AnalysisLimits::default());
            if inaccessible {
                host.add_virtual_file("/tmp/input", b"data").unwrap();
                host.set_file_mode("/tmp/input", 0, Engine::PowerShell, 0)
                    .unwrap();
            }
            assert!(PowerShellEmulator::new()
                .emulate(&script, &mut host, 0)
                .is_ok());
        }
    }
}

#[test]
fn com_file_reads_respect_resource_limits_and_metadata() {
    let read = "$s = New-Object -ComObject ADODB.Stream; $s.WriteText('before'); \
                $s.LoadFromFile('/tmp/input'); $s.ReadText()";
    for (limit, expected) in [(3, None), (4, Some("data"))] {
        let mut host = VirtualHost::linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        host.add_virtual_file("/tmp/input", b"data").unwrap();
        let mut emulator = PowerShellEmulator::new();
        let result = emulator.emulate(read, &mut host, 0);
        if let Some(expected) = expected {
            assert_eq!(result.unwrap().stdout, [expected]);
        } else {
            assert!(matches!(
                result,
                Err(PowerShellError::Host(HostError::MemoryLimit))
            ));
            assert_eq!(host.snapshot().limits_reached, 1);
            assert_eq!(
                emulator
                    .emulate("$s.ReadText()", &mut host, 0)
                    .unwrap()
                    .stdout,
                ["before"]
            );
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }

    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(0),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file("/tmp/input", b"data").unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            "$f = New-Object -ComObject Scripting.FileSystemObject; $f.FileExists('/tmp/input')",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["True"]);
    assert_eq!(host.snapshot().limits_reached, 0);

    host.set_file_mode("/tmp/input", 0, Engine::PowerShell, 0)
        .unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            "$f = New-Object -ComObject Scripting.FileSystemObject; \
             $f.FileExists('/tmp/input'); $f.FileExists('/tmp/missing')",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["True", "False"]);
    assert_eq!(host.snapshot().limits_reached, 0);
}

#[test]
fn script_invocation_and_switch_file_propagate_read_limits() {
    for (script, data, expected) in [
        (
            "switch -File ('/tmp/input') { 'hit' { 'matched' } }",
            b"hit".as_slice(),
            "matched",
        ),
        ("& '/tmp/input'", b"Write-Host hit".as_slice(), "hit"),
    ] {
        let mut host = VirtualHost::linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(data.len() - 1),
            ..AnalysisLimits::default()
        });
        host.add_virtual_file("/tmp/input", data).unwrap();
        let result = PowerShellEmulator::new().emulate(script, &mut host, 0);
        assert!(
            matches!(result, Err(PowerShellError::Host(HostError::MemoryLimit))),
            "{script}: {result:?}"
        );
        assert!(host.snapshot().limits_reached > 0);

        let mut host = VirtualHost::linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(data.len()),
            ..AnalysisLimits::default()
        });
        host.add_virtual_file("/tmp/input", data).unwrap();
        let result = PowerShellEmulator::new()
            .emulate(script, &mut host, 0)
            .unwrap();
        assert_eq!(result.stdout, [expected]);
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn invoked_virtual_scripts_do_not_duplicate_output() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/input", b"Write-Output one; Write-Output two")
        .unwrap();
    let result = PowerShellEmulator::new()
        .emulate("& '/tmp/input'", &mut host, 0)
        .unwrap();
    assert_eq!(result.stdout, ["one", "two"]);

    host.add_virtual_file(
        "/tmp/outer",
        b"& '/tmp/input'; Write-Host marker; Write-Output three",
    )
    .unwrap();
    let result = PowerShellEmulator::new()
        .emulate("& '/tmp/outer'", &mut host, 0)
        .unwrap();
    assert_eq!(result.stdout, ["one", "two", "marker", "three"]);

    let result = PowerShellEmulator::new()
        .emulate("& 'Write-Output' 'direct'", &mut host, 0)
        .unwrap();
    assert_eq!(result.stdout, ["direct"]);

    let result = PowerShellEmulator::new()
        .emulate("& '/tmp/input' | ForEach-Object { $_ }", &mut host, 0)
        .unwrap();
    assert_eq!(result.stdout, ["one", "two"]);
}

#[test]
fn invocation_keeps_result_when_argument_writes_to_host() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\file", b"x").unwrap();
    for script in [
        r"& 'Get-Item' $(Write-Host marker; 'C:\Temp\file')",
        r"& $(Write-Host marker; 'Get-Item') 'C:\Temp\file'",
    ] {
        let result = PowerShellEmulator::new()
            .emulate(script, &mut host, 0)
            .unwrap();
        assert_eq!(result.stdout.len(), 2, "{script}");
        assert_eq!(result.stdout[0], "marker");
        assert!(result.stdout[1].contains("FullName=c:\\temp\\file"));
    }
}

#[test]
fn invoke_expression_does_not_duplicate_output() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    for script in [
        "Invoke-Expression 'Write-Output one; Write-Output two'",
        "iex 'Write-Output one; Write-Output two' | ForEach-Object { $_ }",
        "iex 'Write-Output one; Write-Host marker; Write-Output two'",
    ] {
        let result = PowerShellEmulator::new()
            .emulate(script, &mut host, 0)
            .unwrap();
        let expected = if script.contains("marker") {
            vec!["one", "marker", "two"]
        } else {
            vec!["one", "two"]
        };
        assert_eq!(result.stdout, expected, "{script}");
    }
}

#[test]
fn invoked_scripts_do_not_emit_assignment_results() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/assignment", b"$value = 1")
        .unwrap();
    host.add_virtual_file("/tmp/output-and-assignment", b"'one'; $value = 1")
        .unwrap();
    for script in [
        "Invoke-Expression '$value = 1'; 'after'",
        "iex '$value = 1' | ForEach-Object { 'unexpected' }; 'after'",
        "& '/tmp/assignment'; 'after'",
        "& '/tmp/assignment' | ForEach-Object { 'unexpected' }; 'after'",
    ] {
        let result = PowerShellEmulator::new()
            .emulate(script, &mut host, 0)
            .unwrap();
        assert_eq!(result.stdout, ["after"], "{script}");
    }
    for script in [
        r#"iex "'one'; $value = 1""#,
        "& '/tmp/output-and-assignment'",
        "& '/tmp/output-and-assignment' | ForEach-Object { $_ }",
    ] {
        let result = PowerShellEmulator::new()
            .emulate(script, &mut host, 0)
            .unwrap();
        assert_eq!(result.stdout, ["one"], "{script}");
    }
}

#[test]
fn zip_expansion_respects_virtual_file_count_before_writing() {
    let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::FileOptions::default();
    for name in ["one.txt", "two.txt", "three.txt"] {
        archive.start_file(name, options).unwrap();
    }
    let bytes = archive.finish().unwrap().into_inner();
    let mut host = VirtualHost::new(AnalysisLimits {
        max_virtual_files: 2,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\Temp\archive.zip", &bytes)
        .unwrap();
    let _ = PowerShellEmulator::new().emulate(
        r"Expand-Archive -Path 'C:\Temp\archive.zip' -DestinationPath 'C:\out'",
        &mut host,
        0,
    );
    assert!(host.virtual_file(r"C:\out\one.txt").is_none());
    assert!(host.virtual_file(r"C:\out\two.txt").is_none());
    assert!(host.virtual_file(r"C:\out\three.txt").is_none());
    assert!(host.snapshot().limits_reached > 0);
}

#[test]
fn zip_expansion_respects_virtual_file_byte_budget_before_writing() {
    let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options =
        zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    archive.start_file("small.txt", options).unwrap();
    archive.write_all(&[b'a'; 80]).unwrap();
    archive.start_file("large.txt", options).unwrap();
    archive.write_all(&[b'b'; 6_000]).unwrap();
    let bytes = archive.finish().unwrap().into_inner();
    assert!(bytes.len() < 2_048);

    for script in [
        r"Expand-Archive -Path 'C:\Temp\archive.zip' -DestinationPath 'C:\out'",
        r"[IO.Compression.ZipFile]::ExtractToDirectory('C:\Temp\archive.zip', 'C:\out')",
        r"$shell = New-Object -ComObject Shell.Application; $dir = $shell.Namespace('C:\out'); $dir.CopyHere('C:\Temp\archive.zip')",
    ] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_total_virtual_file_bytes: 2_048,
            ..AnalysisLimits::default()
        });
        host.add_virtual_file(r"C:\Temp\archive.zip", &bytes)
            .unwrap();
        PowerShellEmulator::new()
            .emulate(script, &mut host, 0)
            .unwrap();
        assert!(host.virtual_file(r"C:\out\small.txt").is_none(), "{script}");
        assert!(host.virtual_file(r"C:\out\large.txt").is_none(), "{script}");
        assert!(
            host.virtual_file(r"C:\out\archive.zip").is_none(),
            "{script}"
        );
        assert!(host.snapshot().limits_reached > 0, "{script}");
    }
}

#[test]
fn webclient_unavailable_responses_raise_catchable_errors() {
    let script = r"
        $client = CONSTRUCTOR
        try { $client.DownloadString('https://example.invalid/string'); Write-Output 'unexpected' }
        catch { Write-Output 'string failed' }
        try { $client.DownloadData('https://example.invalid/data'); Write-Output 'unexpected' }
        catch { Write-Output 'data failed' }
        try { $client.DownloadFile('https://example.invalid/file', 'C:\Temp\file'); Write-Output 'unexpected' }
        catch { Write-Output 'file failed' }
        ";
    for constructor in ["[Net.WebClient]::new()", "New-Object Net.WebClient"] {
        let (stdout, host) = emulate(&script.replace("CONSTRUCTOR", constructor));
        assert_eq!(stdout, ["string failed", "data failed", "file failed"]);
        assert!(host.virtual_file(r"C:\Temp\file").is_none());
        assert_eq!(host.snapshot().network_activity.len(), 3);
    }
}

#[test]
fn webclient_http_error_statuses_raise_catchable_errors() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.set_network_responder(|_: &emulator_core::NetworkRequest| {
        Ok(Some(NetworkResponse {
            status: 404,
            headers: BTreeMap::new(),
            body: b"not found".to_vec(),
        }))
    });
    for constructor in ["[Net.WebClient]::new()", "New-Object Net.WebClient"] {
        let script = format!(
            r"
            $client = {constructor}
            try {{ $client.DownloadString('https://example.invalid/a') }} catch {{ Write-Output 'string failed' }}
            try {{ $client.DownloadData('https://example.invalid/b') }} catch {{ Write-Output 'data failed' }}
            try {{ $client.DownloadFile('https://example.invalid/c', 'C:\Temp\missing') }} catch {{ Write-Output 'file failed' }}
            try {{ $client.UploadString('https://example.invalid/d', 'body') }} catch {{ Write-Output 'upload failed' }}
            "
        );
        let result = PowerShellEmulator::new()
            .emulate(&script, &mut host, 0)
            .unwrap();
        assert_eq!(
            result.stdout,
            [
                "string failed",
                "data failed",
                "file failed",
                "upload failed"
            ]
        );
    }
    assert!(host.virtual_file(r"C:\Temp\missing").is_none());
}

#[test]
fn webrequest_unavailable_response_raises_catchable_error() {
    let (stdout, host) = emulate(
        r"
        $request = [Net.WebRequest]::Create('https://example.invalid/request')
        try { $request.GetResponse(); Write-Output 'unexpected' }
        catch { Write-Output 'request failed' }
        ",
    );
    assert_eq!(stdout, ["request failed"]);
    assert_eq!(host.snapshot().network_activity.len(), 1);
}

#[test]
fn webrequest_http_error_status_raises_catchable_error() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.register_network_response(
        "GET",
        "https://example.invalid/missing",
        NetworkResponse {
            status: 404,
            headers: BTreeMap::new(),
            body: b"not found".to_vec(),
        },
    );
    let result = PowerShellEmulator::new()
        .emulate(
            "try { $r = [Net.WebRequest]::Create('https://example.invalid/missing'); $r.GetResponse(); Write-Output 'unexpected' } catch { Write-Output 'caught' }",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["caught"]);
}

#[test]
fn httpclient_unavailable_responses_raise_catchable_errors() {
    let (stdout, host) = emulate(
        r"
        $client = [Net.Http.HttpClient]::new()
        try { $client.GetStringAsync('https://example.invalid/string'); Write-Output 'unexpected' }
        catch { Write-Output 'get failed' }
        try { $client.PostAsync('https://example.invalid/post', 'data'); Write-Output 'unexpected' }
        catch { Write-Output 'post failed' }
        ",
    );
    assert_eq!(stdout, ["get failed", "post failed"]);
    assert_eq!(host.snapshot().network_activity.len(), 2);
}

#[test]
fn httpclient_get_content_methods_reject_http_errors_but_getasync_returns_response() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.set_network_responder(|_: &emulator_core::NetworkRequest| {
        Ok(Some(NetworkResponse {
            status: 404,
            headers: BTreeMap::new(),
            body: b"not found".to_vec(),
        }))
    });
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $client = [Net.Http.HttpClient]::new()
            try { $client.GetStringAsync('https://example.invalid/a') } catch { Write-Output 'string failed' }
            try { $client.GetByteArrayAsync('https://example.invalid/b') } catch { Write-Output 'bytes failed' }
            $response = $client.GetAsync('https://example.invalid/c')
            Write-Output $response.StatusCode
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["string failed", "bytes failed", "404"]);
}

#[test]
fn webclient_upload_unavailable_response_raises_catchable_error() {
    let (stdout, host) = emulate(
        r"
        $client = [Net.WebClient]::new()
        try { $client.UploadString('https://example.invalid/upload', 'data'); Write-Output 'unexpected' }
        catch { Write-Output 'upload failed' }
        ",
    );
    assert_eq!(stdout, ["upload failed"]);
    assert_eq!(host.snapshot().network_activity.len(), 1);

    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.set_network_responder(|request: &emulator_core::NetworkRequest| {
        assert_eq!(request.method, "PUT");
        assert_eq!(request.body, b"sent");
        Ok(Some(NetworkResponse::text("reply")))
    });
    let result = PowerShellEmulator::new()
        .emulate(
            "$client = [Net.WebClient]::new(); $client.UploadString('https://example.invalid/upload', 'PUT', 'sent')",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["reply"]);

    host.set_network_responder(|request: &emulator_core::NetworkRequest| {
        assert_eq!(request.method, "POST");
        assert_eq!(request.body, [0, 1, 2]);
        Ok(Some(NetworkResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: vec![3, 4],
        }))
    });
    let result = PowerShellEmulator::new()
        .emulate(
            "$client = [Net.WebClient]::new(); $client.UploadData('https://example.invalid/upload', [Convert]::FromBase64String('AAEC'))",
            &mut host,
            0,
        )
        .unwrap();
    assert!(
        matches!(result.last_value, Some(powershell_emulator::Value::Bytes(bytes)) if bytes == [3, 4])
    );
}

#[test]
fn http_com_send_reports_unavailable_response() {
    let (stdout, host) = emulate(
        r"
        $client = New-Object -ComObject MSXML2.XMLHTTP
        $client.Open('POST', 'https://example.invalid/upload', $false)
        try { $client.Send('body'); Write-Output 'unexpected' }
        catch { Write-Output 'send failed' }
        ",
    );
    assert_eq!(stdout, ["send failed"]);
    assert_eq!(host.snapshot().network_activity.len(), 1);

    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.set_network_responder(|request: &emulator_core::NetworkRequest| {
        if request.url.ends_with("/blocked") {
            assert!(request.headers.is_empty());
            return Ok(None);
        }
        assert_eq!(request.method, "POST");
        assert_eq!(request.headers["X-Test"], "value");
        assert_eq!(request.body, b"body");
        Ok(Some(NetworkResponse::text("reply")))
    });
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            $client = New-Object -ComObject MSXML2.XMLHTTP
            $client.Open('POST', 'https://example.invalid/upload', $false)
            $client.SetRequestHeader('X-Test', 'value')
            $client.Send('body')
            Write-Output $client.ResponseText
            $client.Open('GET', 'https://example.invalid/blocked', $false)
            try { $client.Send() } catch { Write-Output $client.Status }
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["reply", "0"]);
}

#[test]
fn web_cmdlets_report_unavailable_responses_as_errors() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let mut emulator = PowerShellEmulator::new();
    let result = emulator
        .emulate(
            "Invoke-WebRequest 'https://example.invalid/a'; Write-Output 'after'",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["after"]);
    assert_eq!(
        emulator.drain_stderr(),
        ["Invoke-WebRequest: network response unavailable"]
    );
    emulator.drain_stdout();
    let result = emulator.emulate(
        "try { Invoke-RestMethod 'https://example.invalid/b' -ErrorAction Stop; Write-Output 'unexpected' } catch { Write-Output 'caught' }",
        &mut host, 0,
    ).unwrap();
    assert_eq!(result.stdout, ["caught"]);
    emulator.drain_stdout();
    let result = emulator
    .emulate(
        "Invoke-WebRequest 'https://example.invalid/c' -ErrorAction SilentlyContinue; Write-Output 'continued'",
        &mut host,
        0,
    )
    .unwrap();
    assert_eq!(result.stdout, ["continued"]);
    assert!(emulator.drain_stderr().is_empty());
}

#[test]
fn web_cmdlets_report_http_error_statuses() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.set_network_responder(|_: &emulator_core::NetworkRequest| {
        Ok(Some(NetworkResponse {
            status: 404,
            headers: BTreeMap::new(),
            body: b"not found".to_vec(),
        }))
    });
    let mut emulator = PowerShellEmulator::new();
    let result = emulator
        .emulate(
            r"Invoke-WebRequest 'https://example.invalid/a' -OutFile 'C:\Temp\missing'; Write-Output 'after'",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["after"]);
    assert_eq!(
        emulator.drain_stderr(),
        ["Invoke-WebRequest: HTTP status 404"]
    );
    assert!(host.virtual_file(r"C:\Temp\missing").is_none());
    emulator.drain_stdout();
    let result = emulator
        .emulate(
            "try { Invoke-RestMethod 'https://example.invalid/b' -ErrorAction Stop } catch { Write-Output 'caught' }",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["caught"]);
}

#[test]
fn bits_unavailable_response_reports_sync_error_and_preserves_async_job() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let mut emulator = PowerShellEmulator::new();
    let result = emulator.emulate(
        "Start-BitsTransfer -Source 'https://example.invalid/a' -Destination 'C:\\Temp\\a'; Write-Output 'after'",
        &mut host, 0,
    ).unwrap();
    assert_eq!(result.stdout, ["after"]);
    assert_eq!(
        emulator.drain_stderr(),
        ["Start-BitsTransfer: network response unavailable"]
    );
    emulator.drain_stdout();
    let result = emulator.emulate(
        "try { Start-BitsTransfer -Source 'https://example.invalid/b' -ErrorAction Stop; Write-Output 'unexpected' } catch { Write-Output 'caught' }",
        &mut host, 0,
    ).unwrap();
    assert_eq!(result.stdout, ["caught"]);
    emulator.drain_stdout();
    let result = emulator.emulate(
        "$job = Start-BitsTransfer -Source 'https://example.invalid/c' -Asynchronous; Write-Output $job.JobState",
        &mut host, 0,
    ).unwrap();
    assert_eq!(result.stdout, ["TransientError"]);
    assert!(emulator.drain_stderr().is_empty());
}

#[test]
fn evaluates_arithmetic_strings_characters_and_ranges() {
    let (stdout, _) = emulate(
        r#"
        $name = "Sample"
        $number = 2 + 3 * 4
        $reversed = $name[-1..-8] -join ''
        $character = [char][Convert]::ToInt32("1100110", 2)
        Write-Output "$($name):$($number):$($reversed):$($character)"
        "#,
    );

    assert_eq!(stdout, ["Sample:14:elpmaS:f"]);
}

#[test]
fn supports_functions_loops_pipelines_and_switch() {
    let (stdout, _) = emulate(
        r#"
        function Double($Value) { return $Value * 2 }
        $values = 1..5 |
            ForEach-Object { Double $_ } |
            Where-Object { $_ -gt 5 }
        $sum = 0
        for ($i = 1; $i -le 5; $i++) { $sum += $i }
        switch ($sum) {
            15 { Write-Output "$($values -join ','):$sum" }
            default { Write-Output "unexpected" }
        }
        "#,
    );

    assert_eq!(stdout, ["6,8,10:15"]);
}

#[test]
fn supports_base64_json_regex_and_error_flow() {
    let (stdout, _) = emulate(
        r#"
        $bytes = [Text.Encoding]::UTF8.GetBytes("Hello")
        $encoded = [Convert]::ToBase64String($bytes)
        $decoded = [Text.Encoding]::UTF8.GetString(
            [Convert]::FromBase64String($encoded)
        )
        $json = "{`"name`":`"Sample`",`"count`":3}"
        $object = $(ConvertFrom-Json $json)
        $clean = [regex]::Replace("build-123", "[0-9]+", "safe")
        try { throw "expected" }
        catch {
            Write-Output "$($encoded):$($decoded):$($object.name):$($clean):caught"
        }
        finally { Write-Output "finally" }
        "#,
    );

    assert_eq!(
        stdout,
        ["SGVsbG8=:Hello:Sample:build-safe:caught", "finally"]
    );
}

#[test]
fn creates_archives_and_hashes_only_virtual_files() {
    let (stdout, host) = emulate(
        r#"
        Set-Content -Path "C:\Temp\safe.txt" -Value "archive demo" -NoNewline
        Compress-Archive -Path "C:\Temp\safe.txt" -DestinationPath "C:\Temp\safe.zip"
        Expand-Archive -Path "C:\Temp\safe.zip" -DestinationPath "C:\Restored"
        $hash = $(Get-FileHash -Path "C:\Restored\safe.txt" -Algorithm SHA256)
        Write-Output "$(Get-Content -Raw 'C:\Restored\safe.txt'):$($hash.Algorithm)"
        "#,
    );

    assert_eq!(stdout, ["archive demo:SHA256"]);
    let snapshot = host.snapshot();
    assert_eq!(snapshot.virtual_files.len(), 3);
}

#[test]
fn fixture_network_responses_allow_safe_multistage_analysis() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.register_network_response(
        "GET",
        "https://example.invalid/data",
        NetworkResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: br#"{"message":"fixture response"}"#.to_vec(),
        },
    );

    let result = emulator
        .emulate(
            r#"
            $response = $(Invoke-RestMethod -Uri "https://example.invalid/data")
            Write-Output $response.message
            "#,
            &mut host,
            0,
        )
        .unwrap();

    assert_eq!(result.stdout, ["fixture response"]);
    assert!(host
        .snapshot()
        .trace
        .iter()
        .any(|event| event.kind == EventKind::NetworkIntent));
}

#[test]
fn dangerous_apis_are_recorded_but_never_executed() {
    let (_, mut host) = emulate(
        r#"
        Add-Type '[DllImport("kernel32.dll")] public static extern IntPtr VirtualAlloc();'
        [Reflection.Assembly]::Load([Convert]::FromBase64String("TVqQAAMAAAAEAAAA"))
        [System.Runtime.InteropServices.Marshal]::Copy(@(1,2,3), 0, 0, 3)
        Register-ScheduledTask -TaskName "BenignFixture" -Action "echo safe"
        "#,
    );

    assert!(host.take_process_intents().is_empty());
    let snapshot = host.snapshot();
    assert!(snapshot.unsupported_operations >= 3);
    assert!(snapshot
        .artifacts
        .iter()
        .any(|artifact| artifact.name == "add-type-source.cs"));
    assert!(snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::RegistryWrite));
}

#[test]
fn assembly_load_from_does_not_record_missing_or_unreadable_files() {
    for (path, unreadable) in [("/tmp/missing.dll", false), ("/tmp/private.dll", true)] {
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        if unreadable {
            host.add_virtual_file(path, b"private assembly").unwrap();
            host.set_virtual_file_mode(path, 0).unwrap();
        }

        let result = PowerShellEmulator::new().emulate(
            &format!("[Reflection.Assembly]::LoadFrom('{path}')"),
            &mut host,
            0,
        );

        assert!(
            matches!(
                result,
                Err(PowerShellError::Host(
                    HostError::NotFound | HostError::AccessDenied
                ))
            ),
            "{result:?}"
        );
        assert!(host.snapshot().artifacts.is_empty());
    }
}

#[test]
fn models_aes_hashes_and_switch_modes() {
    let (stdout, _) = emulate(
        r#"
        $data = [Text.Encoding]::UTF8.GetBytes("safe crypto")
        $key = [Text.Encoding]::UTF8.GetBytes("0123456789ABCDEF")
        $iv = [Text.Encoding]::UTF8.GetBytes("FEDCBA9876543210")
        $aes = [Security.Cryptography.Aes]::Create()
        $aes.Key = $key
        $aes.IV = $iv
        $encryptor = $aes.CreateEncryptor()
        $cipher = $encryptor.TransformFinalBlock($data, 0, $data.Length)
        $decryptor = $aes.CreateDecryptor()
        $plain = $decryptor.TransformFinalBlock($cipher, 0, $cipher.Length)
        switch -Regex ("build-123") {
            "^build-[0-9]+$" {
                Write-Output ([Text.Encoding]::UTF8.GetString($plain))
            }
        }
        "#,
    );

    assert_eq!(stdout, ["safe crypto"]);
}

#[test]
fn dotnet_trim_methods_accept_character_sets() {
    let mut failures = Vec::new();
    for (expression, expected) in [
        ("'xyHelloyx'.Trim('x', 'y')", "Hello"),
        ("'xyHelloyx'.Trim('xy')", "Hello"),
        ("'xyHelloyx'.Trim([char[]]'xy')", "Hello"),
        ("'xyHelloyx'.TrimStart('x', 'y')", "Helloyx"),
        ("'xyHelloyx'.TrimStart('xy')", "Helloyx"),
        ("'xyHelloyx'.TrimEnd([char[]]'xy')", "xyHello"),
        ("' Hello '.Trim([char[]]@())", "Hello"),
    ] {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let result = PowerShellEmulator::new()
            .emulate(expression, &mut host, 0)
            .unwrap();
        if result.last_value != Some(powershell_emulator::Value::String(expected.into())) {
            failures.push(expression);
        }
    }
    assert!(failures.is_empty(), "incorrect trim results: {failures:?}");

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(4),
        ..AnalysisLimits::default()
    });
    assert!(matches!(
        PowerShellEmulator::new().emulate("'xyHelloyx'.Trim('x', 'y')", &mut host, 0),
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn dotnet_trim_honors_character_argument() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    for (expression, expected) in [
        ("'xxaéxx'.Trim('x')", "aé"),
        ("' x ax '.Trim('x')", " x ax "),
        ("' aé '.Trim()", "aé"),
    ] {
        let result = PowerShellEmulator::new()
            .emulate(expression, &mut host, 0)
            .unwrap();
        assert_eq!(
            result.last_value,
            Some(powershell_emulator::Value::String(expected.into()))
        );
    }

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some("aé".len() - 1),
        ..AnalysisLimits::default()
    });
    assert!(matches!(
        PowerShellEmulator::new().emulate("'xxaéxx'.Trim('x')", &mut host, 0),
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn dotnet_trim_start_and_end_handle_whitespace() {
    let mut failures = Vec::new();
    for (expression, expected) in [
        ("'  aé  '.TrimStart()", "aé  "),
        ("'  aé  '.TrimEnd()", "  aé"),
        ("'xxaé'.TrimStart('x')", "aé"),
        ("'aéxx'.TrimEnd('x')", "aé"),
    ] {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let result = PowerShellEmulator::new()
            .emulate(expression, &mut host, 0)
            .unwrap();
        if result.last_value != Some(powershell_emulator::Value::String(expected.into())) {
            failures.push(expression);
        }
    }
    assert!(failures.is_empty(), "incorrect trim results: {failures:?}");
}

#[test]
fn dotnet_trim_start_and_end_respect_memory_limits() {
    for (expression, expected) in [
        ("'xxaé'.TrimStart('x')", "aé"),
        ("'aéxx'.TrimEnd('x')", "aé"),
    ] {
        for (limit, succeeds) in [(expected.len() - 1, false), (expected.len(), true)] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit),
                ..AnalysisLimits::default()
            });
            let result = PowerShellEmulator::new().emulate(expression, &mut host, 0);
            if succeeds {
                assert_eq!(
                    result.unwrap().last_value,
                    Some(powershell_emulator::Value::String(expected.into()))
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
}

#[test]
fn dotnet_case_conversion_handles_unicode_letters() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let mut failures = Vec::new();
    for (expression, expected) in [
        ("'É'.ToLower()", "é"),
        ("'É'.ToLowerInvariant()", "é"),
        ("'é'.ToUpper()", "É"),
        ("'é'.ToUpperInvariant()", "É"),
        ("'Ⱥ'.ToLowerInvariant()", "ⱥ"),
    ] {
        let result = emulator.emulate(expression, &mut host, 0).unwrap();
        if result.last_value != Some(powershell_emulator::Value::String(expected.into())) {
            failures.push(expression);
        }
    }
    assert!(
        failures.is_empty(),
        "incorrect case conversions: {failures:?}"
    );

    for (limit, succeeds) in [(2, false), (3, true)] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = PowerShellEmulator::new().emulate("'Ⱥ'.ToLowerInvariant()", &mut host, 0);
        if succeeds {
            assert_eq!(
                result.unwrap().last_value,
                Some(powershell_emulator::Value::String("ⱥ".into()))
            );
        } else {
            assert!(matches!(
                result,
                Err(PowerShellError::Host(HostError::MemoryLimit))
            ));
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }

    let mut host = VirtualHost::new(AnalysisLimits {
        max_artifact_bytes: 2,
        ..AnalysisLimits::default()
    });
    assert!(matches!(
        PowerShellEmulator::new().emulate("'Ⱥ'.ToLowerInvariant()", &mut host, 0),
        Err(PowerShellError::Evaluation(_))
    ));
    assert!(host.snapshot().limits_reached > 0);
}

#[test]
fn string_case_and_trim_respect_accounted_memory() {
    let mut failures = Vec::new();
    for (expression, expected) in [
        ("' ABC '.ToLower()", " abc "),
        ("' ABC '.ToLowerInvariant()", " abc "),
        ("' abc '.ToUpper()", " ABC "),
        ("' abc '.ToUpperInvariant()", " ABC "),
        ("' aé '.Trim()", "aé"),
    ] {
        for (limit, succeeds) in [(expected.len() - 1, false), (expected.len(), true)] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit),
                ..AnalysisLimits::default()
            });
            let result = PowerShellEmulator::new().emulate(expression, &mut host, 0);
            if succeeds {
                assert_eq!(
                    result.unwrap().last_value,
                    Some(powershell_emulator::Value::String(expected.into()))
                );
            } else if !matches!(result, Err(PowerShellError::Host(HostError::MemoryLimit)))
                || host.snapshot().limits_reached == 0
            {
                failures.push(expression);
            }
            assert_eq!(host.memory_budget().unwrap().used(), 0);
        }
    }
    assert!(failures.is_empty(), "unaccounted operations: {failures:?}");

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(3),
        ..AnalysisLimits::default()
    });
    let held = host.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        PowerShellEmulator::new().emulate("'ABC'.ToLower()", &mut host, 0),
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert_eq!(host.memory_budget().unwrap().used(), 1);
    drop(held);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn dotnet_string_methods_report_unmodeled_overloads() {
    for expression in [
        "'abc'.Contains('A', [StringComparison]::OrdinalIgnoreCase)",
        "'abc'.StartsWith('A', [StringComparison]::OrdinalIgnoreCase)",
        "'abc'.EndsWith('C', [StringComparison]::OrdinalIgnoreCase)",
        "'ABC'.ToLower('tr-TR')",
        "'abc'.ToCharArray(0, 1)",
    ] {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        assert!(
            matches!(
                PowerShellEmulator::new().emulate(expression, &mut host, 0),
                Err(PowerShellError::Evaluation(_))
            ),
            "{expression}"
        );
        assert!(host.snapshot().unsupported_operations > 0, "{expression}");
    }

    let mut host = VirtualHost::new(AnalysisLimits::default());
    assert!(matches!(
        PowerShellEmulator::new().emulate("'abc'.Contains()", &mut host, 0),
        Err(PowerShellError::Evaluation(_))
    ));
}

#[test]
fn dotnet_replace_rejects_missing_or_unmodeled_overloads() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    assert!(matches!(
        PowerShellEmulator::new().emulate("'abc'.Replace('a')", &mut host, 0),
        Err(PowerShellError::Evaluation(_))
    ));

    let mut host = VirtualHost::new(AnalysisLimits::default());
    assert!(matches!(
        PowerShellEmulator::new().emulate(
            "'abc'.Replace('A', 'x', [StringComparison]::OrdinalIgnoreCase)",
            &mut host,
            0
        ),
        Err(PowerShellError::Evaluation(_))
    ));
    assert!(host.snapshot().unsupported_operations > 0);
}

#[test]
fn dotnet_padding_validates_width_and_character_arguments() {
    for expression in [
        "'a'.PadLeft(-1)",
        "'a'.PadRight(-1)",
        "'a'.PadLeft()",
        "'a'.PadRight(2, 'xy')",
        "'a'.PadLeft(2, '🦀')",
        "'a'.PadRight(2, 'x', 'y')",
    ] {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        assert!(
            matches!(
                PowerShellEmulator::new().emulate(expression, &mut host, 0),
                Err(PowerShellError::Evaluation(_))
            ),
            "{expression}"
        );
    }

    for (expression, expected) in [
        ("'a'.PadLeft(2.5, 'x')", "xa"),
        ("'a'.PadRight(3, 65)", "aAA"),
        ("'🦀'.PadLeft(3, 'x')", "x🦀"),
    ] {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let result = PowerShellEmulator::new()
            .emulate(expression, &mut host, 0)
            .unwrap();
        assert_eq!(
            result.last_value,
            Some(powershell_emulator::Value::String(expected.into())),
            "{expression}"
        );
    }
}

#[test]
fn dotnet_string_indices_round_floats_to_nearest_even() {
    for (expression, expected) in [
        ("'abcd'.Substring(1.6, 1)", "c"),
        ("'abcd'.Substring(2.5, 1)", "c"),
        ("'abcd'.Insert(1.5, 'x')", "abxcd"),
        ("'abcd'.Remove(1.5, 1)", "abd"),
        ("'abcd'.Remove(-0.5, 1)", "bcd"),
    ] {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let result = PowerShellEmulator::new()
            .emulate(expression, &mut host, 0)
            .unwrap();
        assert_eq!(
            result.last_value,
            Some(powershell_emulator::Value::String(expected.into())),
            "{expression}"
        );
    }

    let mut host = VirtualHost::new(AnalysisLimits::default());
    assert!(matches!(
        PowerShellEmulator::new().emulate("'abc'.Substring(-0.6)", &mut host, 0),
        Err(PowerShellError::Evaluation(_))
    ));
}

#[test]
fn dotnet_remove_rejects_out_of_range_arguments() {
    for expression in [
        "'abc'.Remove(-1)",
        "'abc'.Remove(4)",
        "'abc'.Remove(1, -1)",
        "'abc'.Remove(1, 3)",
        "'abc'.Remove()",
        "'abc'.Remove(0, 1, 2)",
    ] {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        assert!(
            matches!(
                PowerShellEmulator::new().emulate(expression, &mut host, 0),
                Err(PowerShellError::Evaluation(_))
            ),
            "{expression}"
        );
    }

    for (expression, expected) in [
        ("'abc'.Remove(3)", "abc"),
        ("'abc'.Remove(3, 0)", "abc"),
        ("'abc'.Remove($null)", ""),
        ("'a🦀b'.Remove(1, 2)", "ab"),
    ] {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let result = PowerShellEmulator::new()
            .emulate(expression, &mut host, 0)
            .unwrap();
        assert_eq!(
            result.last_value,
            Some(powershell_emulator::Value::String(expected.into())),
            "{expression}"
        );
    }
}

#[test]
fn dotnet_insert_rejects_invalid_indices_and_arguments() {
    for expression in [
        "'abc'.Insert(-1, 'x')",
        "'abc'.Insert(4, 'x')",
        "'abc'.Insert(1)",
        "'abc'.Insert(1, 'x', 'y')",
    ] {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        assert!(
            matches!(
                PowerShellEmulator::new().emulate(expression, &mut host, 0),
                Err(PowerShellError::Evaluation(_))
            ),
            "{expression}"
        );
    }

    for (expression, expected) in [
        ("'abc'.Insert(3, 'x')", "abcx"),
        ("'abc'.Insert($null, 'x')", "xabc"),
        ("'abc'.Insert(1, $null)", "abc"),
        ("'a🦀b'.Insert(3, 'x')", "a🦀xb"),
    ] {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let result = PowerShellEmulator::new()
            .emulate(expression, &mut host, 0)
            .unwrap();
        assert_eq!(
            result.last_value,
            Some(powershell_emulator::Value::String(expected.into())),
            "{expression}"
        );
    }
}

#[test]
fn dotnet_substring_rejects_out_of_range_arguments() {
    for expression in [
        "'abc'.Substring(-1)",
        "'abc'.Substring(4)",
        "'abc'.Substring(1, -1)",
        "'abc'.Substring(1, 3)",
        "'abc'.Substring()",
        "'abc'.Substring(0, 1, 2)",
    ] {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        assert!(
            matches!(
                PowerShellEmulator::new().emulate(expression, &mut host, 0),
                Err(PowerShellError::Evaluation(_))
            ),
            "{expression}"
        );
    }

    for (expression, expected) in [
        ("'abc'.Substring(3)", ""),
        ("'abc'.Substring(3, 0)", ""),
        ("'abc'.Substring($null)", "abc"),
        ("'a🦀b'.Substring(1, 2)", "🦀"),
    ] {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let result = PowerShellEmulator::new()
            .emulate(expression, &mut host, 0)
            .unwrap();
        assert_eq!(
            result.last_value,
            Some(powershell_emulator::Value::String(expected.into())),
            "{expression}"
        );
    }

    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate(
            "try { 'abc'.Substring(4) } catch { 'caught' }",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.last_value,
        Some(powershell_emulator::Value::String("caught".into()))
    );
}

#[test]
fn dotnet_split_converts_floating_point_counts() {
    for (expression, expected) in [
        ("'a,b,c'.Split(',', 1.6) -join '|'", "a|b,c"),
        ("'a,b,c'.Split(',', 2.5) -join '|'", "a|b,c"),
    ] {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let result = PowerShellEmulator::new()
            .emulate(expression, &mut host, 0)
            .unwrap();
        assert_eq!(
            result.last_value,
            Some(powershell_emulator::Value::String(expected.into())),
            "{expression}"
        );
    }

    for expression in ["'a,b'.Split(',', -0.6)", "'a,b'.Split(',', 2147483648)"] {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        assert!(
            matches!(
                PowerShellEmulator::new().emulate(expression, &mut host, 0),
                Err(PowerShellError::Evaluation(_))
            ),
            "{expression}"
        );
    }
}

#[test]
fn dotnet_split_supports_options_with_count() {
    let mut failures = Vec::new();
    for (expression, expected) in [
        (
            "'a,,b,c'.Split(',', 2, [StringSplitOptions]::RemoveEmptyEntries) -join '|'",
            "a|b,c",
        ),
        (
            "'  a  , , b  '.Split(',', [StringSplitOptions]::TrimEntries) -join '|'",
            "a||b",
        ),
        ("' a, , b,c'.Split(',', 3, 3) -join '|'", "a|b|c"),
        (
            "'a,,b'.Split([char[]]',', [StringSplitOptions]::RemoveEmptyEntries) -join '|'",
            "a|b",
        ),
        ("'  , ,  '.Split(',', 1, 3) -join '|'", ", ,"),
        ("' a b '.Split('') -join '|'", " a b "),
    ] {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        match PowerShellEmulator::new().emulate(expression, &mut host, 0) {
            Ok(result)
                if result.last_value
                    == Some(powershell_emulator::Value::String(expected.into())) => {}
            _ => failures.push(expression),
        }
    }
    assert!(failures.is_empty(), "incorrect split results: {failures:?}");

    let required =
        2 * std::mem::size_of::<powershell_emulator::Value>() + "ab,c".len() + "string[]".len();
    for (limit, succeeds) in [(required - 1, false), (required, true)] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = PowerShellEmulator::new().emulate("'a,,b,c'.Split(',', 2, 1)", &mut host, 0);
        assert_eq!(result.is_ok(), succeeds);
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn dotnet_split_rejects_unmodeled_array_overloads() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    assert!(matches!(
        PowerShellEmulator::new().emulate("'a,b;c'.Split([char[]]',', ';')", &mut host, 0),
        Err(PowerShellError::Evaluation(_))
    ));
    assert!(host.snapshot().unsupported_operations > 0);
}

#[test]
fn dotnet_split_supports_character_sets_and_count() {
    let mut failures = Vec::new();
    for (expression, expected) in [
        ("'a,b,c'.Split(',', 2) -join '|'", "a|b,c"),
        ("'a,b;c'.Split([char[]]',;') -join '|'", "a|b|c"),
        ("'a,b;c'.Split(',', ';') -join '|'", "a|b|c"),
        ("' a b '.Split([char[]]@()) -join '|'", "|a|b|"),
        ("'a,b;c'.Split([char[]]',;', 2) -join '|'", "a|b;c"),
    ] {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let result = PowerShellEmulator::new()
            .emulate(expression, &mut host, 0)
            .unwrap();
        if result.last_value != Some(powershell_emulator::Value::String(expected.into())) {
            failures.push(expression);
        }
    }
    assert!(failures.is_empty(), "incorrect split results: {failures:?}");

    for (count, expected) in [(0, Vec::new()), (1, vec!["a,b"])] {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let result = PowerShellEmulator::new()
            .emulate(&format!("'a,b'.Split(',', {count})"), &mut host, 0)
            .unwrap();
        assert_eq!(
            result.last_value,
            Some(powershell_emulator::Value::TypedArray {
                type_name: "string[]".into(),
                values: expected
                    .into_iter()
                    .map(|part| powershell_emulator::Value::String(part.into()))
                    .collect(),
            })
        );
    }

    let mut host = VirtualHost::new(AnalysisLimits::default());
    assert!(matches!(
        PowerShellEmulator::new().emulate("'a,b'.Split(',', -1)", &mut host, 0),
        Err(PowerShellError::Evaluation(_))
    ));

    let mut host = VirtualHost::new(AnalysisLimits::default());
    assert!(matches!(
        PowerShellEmulator::new().emulate("'a,b'.Split(',', 2, 4)", &mut host, 0),
        Err(PowerShellError::Evaluation(_))
    ));

    let required =
        2 * std::mem::size_of::<powershell_emulator::Value>() + "ab,c".len() + "string[]".len();
    for (limit, succeeds) in [(required - 1, false), (required, true)] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = PowerShellEmulator::new().emulate("'a,b,c'.Split(',', 2)", &mut host, 0);
        assert_eq!(result.is_ok(), succeeds);
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn dotnet_split_preserves_string_array_type() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    for expression in [
        "'a b'.Split() -is [string[]]",
        "'a,b'.Split(',') -is [string[]]",
        "'a,b'.Split(',') -is [object[]]",
    ] {
        let result = PowerShellEmulator::new()
            .emulate(expression, &mut host, 0)
            .unwrap();
        assert_eq!(
            result.last_value,
            Some(powershell_emulator::Value::Bool(true)),
            "{expression}"
        );
    }
}

#[test]
fn dotnet_split_without_arguments_uses_whitespace() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate("' a  b '.Split()", &mut host, 0)
        .unwrap();
    assert_eq!(
        result.last_value,
        Some(powershell_emulator::Value::TypedArray {
            type_name: "string[]".into(),
            values: ["", "a", "", "b", ""]
                .into_iter()
                .map(|part| powershell_emulator::Value::String(part.into()))
                .collect(),
        })
    );
    let result = PowerShellEmulator::new()
        .emulate("'a\tb'.Split()", &mut host, 0)
        .unwrap();
    assert_eq!(
        result.last_value,
        Some(powershell_emulator::Value::TypedArray {
            type_name: "string[]".into(),
            values: ["a", "b"]
                .into_iter()
                .map(|part| powershell_emulator::Value::String(part.into()))
                .collect(),
        })
    );
    let required = 5 * std::mem::size_of::<powershell_emulator::Value>() + 2 + "string[]".len();
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(required - 1),
        ..AnalysisLimits::default()
    });
    assert!(matches!(
        PowerShellEmulator::new().emulate("' a  b '.Split()", &mut host, 0),
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn string_split_respects_accounted_memory() {
    let required =
        3 * std::mem::size_of::<powershell_emulator::Value>() + "aé".len() + "string[]".len();
    for (limit, succeeds) in [(required - 1, false), (required, true)] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = PowerShellEmulator::new().emulate("'a,,é'.Split(',')", &mut host, 0);
        if succeeds {
            assert_eq!(
                result.unwrap().last_value,
                Some(powershell_emulator::Value::TypedArray {
                    type_name: "string[]".into(),
                    values: vec![
                        powershell_emulator::Value::String("a".into()),
                        powershell_emulator::Value::String(String::new()),
                        powershell_emulator::Value::String("é".into()),
                    ],
                })
            );
        } else {
            assert!(matches!(
                result,
                Err(PowerShellError::Host(HostError::MemoryLimit))
            ));
            assert!(host.snapshot().limits_reached > 0);
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(required),
        ..AnalysisLimits::default()
    });
    let held = host.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        PowerShellEmulator::new().emulate("'a,,é'.Split(',')", &mut host, 0),
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert_eq!(host.memory_budget().unwrap().used(), 1);
    drop(held);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn dotnet_replace_rejects_empty_search_text() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    assert!(matches!(
        PowerShellEmulator::new().emulate("'abc'.Replace('', 'x')", &mut host, 0),
        Err(PowerShellError::Evaluation(_))
    ));
}

#[test]
fn isolated_surrogate_character_concatenation_preserves_units() {
    let (stdout, _) = emulate(
        "$h = [char]55358; $l = [char]56704; \
         $x = $h + 'a'; [int]($x[0]); \
         ($h + $l) -eq '🦀'; \
         $x = 1 + $h; [int]($x[1]); \
         $x = $h + 1; [int]($x[0]); \
         $x = $h + [char]65; [int]($x[0]); \
         $x = [char]65 + $h; [int]($x[1])",
    );
    assert_eq!(
        stdout,
        ["55358", "True", "55358", "55358", "55358", "55358"]
    );

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(512),
        ..AnalysisLimits::default()
    });
    let mut emulator = PowerShellEmulator::new();
    emulator.emulate("$h = [char]55358", &mut host, 0).unwrap();
    let held = host.memory_budget().unwrap().reserve(512).unwrap();
    for expression in ["$h + 'a'", "$h + 1", "1 + $h"] {
        assert!(matches!(
            emulator.emulate(expression, &mut host, 0),
            Err(PowerShellError::Host(HostError::MemoryLimit))
        ));
        assert_eq!(host.memory_budget().unwrap().used(), 512);
    }
    drop(held);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn split_operator_preserves_utf16_units_with_literal_separator() {
    let (stdout, _) = emulate(
        "$h = '🦀'.Substring(0, 1); $l = '🦀'.Substring(1, 1); $s = $h + ',' + $l; \
         $parts = $s -split ','; [int]($parts[0][0]); [int]($parts[1][0]); \
         ($parts[0] + $parts[1]) -eq '🦀'; \
         $same = $s -split ';'; [int]($same[0][0]); \
         $part = ([char]55358) -split ','; [int]($part[0][0])",
    );
    assert_eq!(stdout, ["55358", "56704", "True", "55358", "55358"]);

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(1024),
        ..AnalysisLimits::default()
    });
    let mut emulator = PowerShellEmulator::new();
    emulator
        .emulate("$s = '🦀'.Substring(0, 1)", &mut host, 0)
        .unwrap();
    let held = host.memory_budget().unwrap().reserve(1024).unwrap();
    assert!(matches!(
        emulator.emulate("$s -split ','", &mut host, 0),
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert!(host.snapshot().limits_reached > 0);
    assert_eq!(host.memory_budget().unwrap().used(), 1024);
    drop(held);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn split_operator_preserves_utf16_units_with_multichar_literal_separator() {
    let (stdout, _) = emulate(
        "$h = '🦀'.Substring(0, 1); $l = '🦀'.Substring(1, 1); \
         $s = $h + '--' + $l + '--'; \
         $parts = $s -split '--'; [int]($parts[0][0]); [int]($parts[1][0]); \
         ($parts[0] + $parts[1]) -eq '🦀'; $parts.Length; $parts[2] -eq ''; \
         $parts = ($h + '111' + $l) -split '11'; [int]($parts[0][0]); \
         $parts[1].Substring(0, 1) -eq '1'; [int]($parts[1][1])",
    );
    assert_eq!(
        stdout,
        ["55358", "56704", "True", "3", "True", "55358", "True", "56704"]
    );

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(1024),
        ..AnalysisLimits::default()
    });
    let mut emulator = PowerShellEmulator::new();
    emulator
        .emulate("$s = '🦀'.Substring(0, 1)", &mut host, 0)
        .unwrap();
    let held = host.memory_budget().unwrap().reserve(1024).unwrap();
    assert!(matches!(
        emulator.emulate("$s -split '--'", &mut host, 0),
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert!(host.snapshot().limits_reached > 0);
    drop(held);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn case_sensitive_literal_split_preserves_utf16_units() {
    let (stdout, _) = emulate(
        "$h = '🦀'.Substring(0, 1); $l = '🦀'.Substring(1, 1); \
         $s = $h + 'ab' + $l; \
         $parts = $s -csplit 'ab'; ($parts[0] + $parts[1]) -eq '🦀'; \
         $same = $s -csplit 'AB'; [int]($same[0][0]); \
         $parts = ($h + 'x' + $l) -csplit 'x'; ($parts[0] + $parts[1]) -eq '🦀'",
    );
    assert_eq!(stdout, ["True", "55358", "True"]);
}

#[test]
fn case_insensitive_literal_split_preserves_utf16_units_and_unicode_folding() {
    let (stdout, _) = emulate(
        "$h = [char]55358; $l = [char]56704; \
         $s = $h + '\u{212a}' + $l; \
         $parts = $s -split 'k'; ($parts[0] + $parts[1]) -eq '🦀'; \
         $parts = ($h + 'ſ' + $l) -isplit 'S'; ($parts[0] + $parts[1]) -eq '🦀'; \
         $parts = ($h + 'É' + $l) -split 'é'; ($parts[0] + $parts[1]) -eq '🦀'; \
         $parts = ($h + 'K' + $l + 'k') -split 'k'; $parts.Length; $parts[2] -eq ''; \
         $parts = ($h + 'K' + $l) -split '�'; $parts.Length; [int]($parts[0][0])",
    );
    assert_eq!(stdout, ["True", "True", "True", "3", "True", "1", "55358"]);
}

#[test]
fn case_sensitive_unicode_literal_split_preserves_utf16_units() {
    let (stdout, _) = emulate(
        "$h = '🦀'.Substring(0, 1); $l = '🦀'.Substring(1, 1); \
         $s = $h + '💥é' + $l; \
         $parts = $s -csplit '💥é'; ($parts[0] + $parts[1]) -eq '🦀'; \
         $same = $s -csplit '💥É'; [int]($same[0][0]); \
         $parts = ($h + 'é' + $l) -csplit 'é'; ($parts[0] + $parts[1]) -eq '🦀'",
    );
    assert_eq!(stdout, ["True", "55358", "True"]);
}

#[test]
fn case_sensitive_literal_replace_preserves_utf16_units() {
    let (stdout, _) = emulate(
        "$h = '🦀'.Substring(0, 1); $l = '🦀'.Substring(1, 1); \
         $s = $h + '💥é' + $l; \
         $r = $s -creplace '💥é', ''; $r -eq '🦀'; \
         $r = $s -creplace '💥É', ''; [int]($r[0]); \
         $r = ($h + '-' + $l) -creplace '-', ''; $r -eq '🦀'; \
         $r = ('left' + '-' + $l) -creplace '-', $h; \
         $r -eq 'left🦀'",
    );
    assert_eq!(stdout, ["True", "55358", "True", "True"]);

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(1024),
        ..AnalysisLimits::default()
    });
    let mut emulator = PowerShellEmulator::new();
    emulator
        .emulate("$s = '🦀'.Substring(0, 1)", &mut host, 0)
        .unwrap();
    let held = host.memory_budget().unwrap().reserve(1024).unwrap();
    assert!(matches!(
        emulator.emulate("$s -creplace 'x', ''", &mut host, 0),
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert!(host.snapshot().limits_reached > 0);
    drop(held);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn case_sensitive_literal_replace_preserves_surrogate_characters() {
    let (stdout, _) = emulate(
        "$h = [char]55358; $l = [char]56704; \
         $r = $h -creplace 'x', ''; ($r + $l) -eq '🦀'; \
         $r = 'a-b' -creplace '-', $h; ($r[1] + $l) -eq '🦀'",
    );
    assert_eq!(stdout, ["True", "True"]);
}

#[test]
fn case_insensitive_nonletter_literal_replace_preserves_utf16_units() {
    let (stdout, _) = emulate(
        "$h = [char]55358; $l = [char]56704; \
         $r = ($h + '--' + $l) -replace '--', ''; $r -eq '🦀'; \
         $r = 'a-b' -ireplace '-', $h; ($r[1] + $l) -eq '🦀'; \
         $r = ($h + '1' + $l) -replace '1', ''; $r -eq '🦀'",
    );
    assert_eq!(stdout, ["True", "True", "True"]);
}

#[test]
fn case_insensitive_literal_replace_preserves_utf16_units_and_unicode_folding() {
    let (stdout, _) = emulate(
        "$h = [char]55358; $l = [char]56704; \
         $r = ($h + '\u{212a}' + $l) -replace 'k', ''; $r -eq '🦀'; \
         $r = ($h + 'ſ' + $l) -ireplace 'S', ''; $r -eq '🦀'; \
         $r = ($h + 'É' + $l) -replace 'é', ''; $r -eq '🦀'; \
         $r = 'aKb' -replace 'k', $h; ($r[1] + $l) -eq '🦀'; \
         $r = ($h + 'K' + $l + 'k') -replace 'k', ''; $r -eq '🦀'; \
         $r = ($h + 'A' + $l) -replace 'k', ''; [int]($r[0]); \
         $r = ($h + 'K' + $l) -replace '�', ''; [int]($r[0])",
    );
    assert_eq!(
        stdout,
        ["True", "True", "True", "True", "True", "55358", "55358"]
    );

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(1024),
        ..AnalysisLimits::default()
    });
    let mut emulator = PowerShellEmulator::new();
    emulator
        .emulate("$s = '🦀'.Substring(0, 1)", &mut host, 0)
        .unwrap();
    let held = host.memory_budget().unwrap().reserve(1024).unwrap();
    assert!(matches!(
        emulator.emulate("$s -replace 'k', ''", &mut host, 0),
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert!(host.snapshot().limits_reached > 0);
    drop(held);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn case_insensitive_replacement_character_literals_do_not_match_surrogates() {
    let (stdout, _) = emulate(
        "$h = [char]55358; $l = [char]56704; \
         $s = $h + '�' + $l; \
         $parts = $s -split '�'; $parts.Length; ($parts[0] + $parts[1]) -eq '🦀'; \
         $r = $s -replace '�', ''; $r -eq '🦀'; \
         $s = $h + '\u{e000}�' + $l; \
         $parts = $s -split '\u{e000}�'; ($parts[0] + $parts[1]) -eq '🦀'; \
         $r = $s -replace '\u{e000}�', ''; $r -eq '🦀'; \
         $p = '\u{e000}\u{e001}\u{e002}�'; $s = $h + $p + $l; \
         $parts = $s -split $p; $parts.Length; ($parts[0] + $parts[1]) -eq '🦀'; \
         $r = $s -replace $p, ''; $r -eq '🦀'",
    );
    assert_eq!(
        stdout,
        ["2", "True", "True", "True", "True", "2", "True", "True"]
    );
}

#[test]
fn split_operator_matches_surrogate_character_separators() {
    let (stdout, _) = emulate(
        "$h = [char]55358; $l = [char]56704; \
         $s = $h + 'x' + $l; \
         $parts = $s -split $h; $parts.Length; $parts[0] -eq ''; \
         $parts[1] -eq ('x' + $l); \
         $parts = '🦀' -csplit $h; $parts.Length; ($h + $parts[1]) -eq '🦀'; \
         $parts = $s -isplit $l; $parts.Length; $parts[0] -eq ($h + 'x')",
    );
    assert_eq!(stdout, ["2", "True", "True", "2", "True", "2", "True"]);

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(0),
        ..AnalysisLimits::default()
    });
    assert!(matches!(
        PowerShellEmulator::new().emulate("'🦀' -split [char]55358", &mut host, 0),
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert!(host.snapshot().limits_reached > 0);
}

#[test]
fn replace_operator_matches_surrogate_character_patterns() {
    let (stdout, _) = emulate(
        "$h = [char]55358; $l = [char]56704; \
         $s = $h + 'x' + $l; \
         $r = $s -replace $h, ''; $r -eq ('x' + $l); \
         $r = '🦀' -creplace $h, ''; ($h + $r) -eq '🦀'; \
         $r = $s -ireplace $l, ''; $r -eq ($h + 'x'); \
         $r = $s -replace $h, $l; [int]($r[0])",
    );
    assert_eq!(stdout, ["True", "True", "True", "56704"]);

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(0),
        ..AnalysisLimits::default()
    });
    assert!(matches!(
        PowerShellEmulator::new().emulate("'🦀' -replace [char]55358, ''", &mut host, 0),
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert!(host.snapshot().limits_reached > 0);
}

#[test]
fn operators_match_literal_patterns_with_isolated_surrogates() {
    let (stdout, _) = emulate(
        "$h = [char]55358; $l = [char]56704; \
         $p = $h + '1'; $s = 'before' + $p + $l; \
         $parts = $s -split $p; $parts.Length; \
         ($parts[0] + $h + $parts[1]) -eq 'before🦀'; \
         $parts = $s -csplit $p; $parts.Length; \
         ($parts[0] + $h + $parts[1]) -eq 'before🦀'; \
         $r = $s -replace $p, ''; ($r + $h) -eq ('before' + $l + $h); \
         $r = $s -creplace $p, $h; $r -eq 'before🦀'; \
         $p = $h + 'É'; $s = $p + $l; \
         $parts = $s -csplit $p; ($h + $parts[1]) -eq '🦀'; \
         $r = $s -creplace $p, $h; $r -eq '🦀'",
    );
    assert_eq!(
        stdout,
        ["2", "True", "2", "True", "True", "True", "True", "True"]
    );
}

#[test]
fn format_operator_preserves_isolated_utf16_units() {
    let (stdout, _) = emulate(
        "$h = [char]55358; $l = [char]56704; \
         $x = '{0}{1}' -f $h, $l; $x -eq '🦀'; \
         $x = 'a{0}b' -f $h; [int]($x[1]); \
         $x = ($h.ToString() + '{0}') -f $l; $x -eq '🦀'; \
         $x = $h.ToString() -f 'ignored'; [int]($x[0]); \
         '{0}-{1}' -f 42, 'ok'",
    );
    assert_eq!(stdout, ["True", "55358", "True", "55358", "42-ok"]);

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(0),
        ..AnalysisLimits::default()
    });
    assert!(matches!(
        PowerShellEmulator::new().emulate("'{0}' -f [char]55358", &mut host, 0),
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert!(host.snapshot().limits_reached > 0);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn replace_operator_capture_replacements_respect_accounted_memory() {
    for (limit, succeeds) in [(3, false), (4, true)] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = PowerShellEmulator::new().emulate("'ab' -replace '(.)','$1$1'", &mut host, 0);
        if succeeds {
            assert_eq!(
                result.unwrap().last_value,
                Some(powershell_emulator::Value::String("aabb".into()))
            );
        } else {
            assert!(matches!(
                result,
                Err(PowerShellError::Host(HostError::MemoryLimit))
            ));
            assert!(host.snapshot().limits_reached > 0);
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(4),
        ..AnalysisLimits::default()
    });
    let held = host.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        PowerShellEmulator::new().emulate("'ab' -replace '(.)','$1$1'", &mut host, 0),
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert_eq!(host.memory_budget().unwrap().used(), 1);
    drop(held);
    assert_eq!(host.memory_budget().unwrap().used(), 0);

    let mut host = VirtualHost::new(AnalysisLimits {
        max_artifact_bytes: 3,
        ..AnalysisLimits::default()
    });
    assert!(matches!(
        PowerShellEmulator::new().emulate("'ab' -replace '(.)','$1$1'", &mut host, 0),
        Err(PowerShellError::Evaluation(_))
    ));
    assert!(host.snapshot().limits_reached > 0);
}

#[test]
fn replace_operator_literal_replacements_respect_accounted_memory() {
    let cases = [
        ("'aba' -replace 'a','xy'", "xybxy"),
        ("'aBé' -replace 'b','🦀'", "a🦀é"),
        ("'ab' -replace '','-'", "-a-b-"),
        ("'a[b' -replace '[','x'", "axb"),
        ("'a[b' -replace '[','$1'", "a$1b"),
        ("'abc' -replace 'z','X'", "abc"),
    ];
    for (expression, expected) in cases {
        for (limit, succeeds) in [(expected.len() - 1, false), (expected.len(), true)] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit),
                ..AnalysisLimits::default()
            });
            let result = PowerShellEmulator::new().emulate(expression, &mut host, 0);
            if succeeds {
                assert_eq!(
                    result.unwrap().last_value,
                    Some(powershell_emulator::Value::String(expected.into())),
                    "{expression}"
                );
            } else {
                assert!(
                    matches!(result, Err(PowerShellError::Host(HostError::MemoryLimit))),
                    "{expression}"
                );
                assert!(host.snapshot().limits_reached > 0);
            }
            assert_eq!(host.memory_budget().unwrap().used(), 0);
        }
    }
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(5),
        ..AnalysisLimits::default()
    });
    let held = host.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        PowerShellEmulator::new().emulate("'aba' -replace 'a','xy'", &mut host, 0),
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert_eq!(host.memory_budget().unwrap().used(), 1);
    drop(held);
    assert_eq!(host.memory_budget().unwrap().used(), 0);

    let mut host = VirtualHost::new(AnalysisLimits {
        max_artifact_bytes: 4,
        ..AnalysisLimits::default()
    });
    assert!(matches!(
        PowerShellEmulator::new().emulate("'aba' -replace 'a','xy'", &mut host, 0),
        Err(PowerShellError::Evaluation(_))
    ));
    assert!(host.snapshot().limits_reached > 0);

    let mut host = VirtualHost::new(AnalysisLimits::default());
    assert_eq!(
        PowerShellEmulator::new()
            .emulate("'ab' -replace '(.)','$1$1'", &mut host, 0)
            .unwrap()
            .last_value,
        Some(powershell_emulator::Value::String("aabb".into()))
    );
}

#[test]
fn split_operator_respects_accounted_memory() {
    let cases = [
        ("'a,,é' -split ','", vec!["a", "", "é"]),
        (r"'a1b22c' -split '\d+'", vec!["a", "b", "c"]),
        ("'a[b' -split '['", vec!["a", "b"]),
        ("'ab' -split ''", vec!["", "a", "b", ""]),
    ];
    for (expression, expected) in cases {
        let required = expected.len() * std::mem::size_of::<powershell_emulator::Value>()
            + expected.iter().map(|part| part.len()).sum::<usize>();
        for (limit, succeeds) in [(required - 1, false), (required, true)] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit),
                ..AnalysisLimits::default()
            });
            let result = PowerShellEmulator::new().emulate(expression, &mut host, 0);
            if succeeds {
                assert_eq!(
                    result.unwrap().last_value,
                    Some(powershell_emulator::Value::Array(
                        expected
                            .iter()
                            .map(|part| powershell_emulator::Value::String((*part).into()))
                            .collect()
                    )),
                    "{expression}"
                );
            } else {
                assert!(
                    matches!(result, Err(PowerShellError::Host(HostError::MemoryLimit))),
                    "{expression}"
                );
                assert!(host.snapshot().limits_reached > 0);
            }
            assert_eq!(host.memory_budget().unwrap().used(), 0);
        }
    }
    let required = 3 * std::mem::size_of::<powershell_emulator::Value>() + 3;
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(required),
        ..AnalysisLimits::default()
    });
    let held = host.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        PowerShellEmulator::new().emulate("'a,,é' -split ','", &mut host, 0),
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert_eq!(host.memory_budget().unwrap().used(), 1);
    drop(held);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn format_operator_respects_accounted_memory() {
    for (limit, succeeds) in [(3, false), (4, true)] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = PowerShellEmulator::new().emulate("'{0}{0}' -f 'é'", &mut host, 0);
        if succeeds {
            assert_eq!(
                result.unwrap().last_value,
                Some(powershell_emulator::Value::String("éé".into()))
            );
        } else {
            assert!(matches!(
                result,
                Err(PowerShellError::Host(HostError::MemoryLimit))
            ));
            assert!(host.snapshot().limits_reached > 0);
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(4),
        ..AnalysisLimits::default()
    });
    let held = host.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        PowerShellEmulator::new().emulate("'{0}{0}' -f 'é'", &mut host, 0),
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert_eq!(host.memory_budget().unwrap().used(), 1);
    drop(held);
    assert_eq!(host.memory_budget().unwrap().used(), 0);

    for (limit, succeeds) in [(5, false), (6, true)] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = PowerShellEmulator::new().emulate("'{0}-{1}' -f 'xy','z'", &mut host, 0);
        if succeeds {
            assert_eq!(
                result.unwrap().last_value,
                Some(powershell_emulator::Value::String("xy-z".into()))
            );
        } else {
            assert!(matches!(
                result,
                Err(PowerShellError::Host(HostError::MemoryLimit))
            ));
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }

    let mut host = VirtualHost::new(AnalysisLimits {
        max_artifact_bytes: 4,
        ..AnalysisLimits::default()
    });
    assert!(matches!(
        PowerShellEmulator::new().emulate("'{0}' -f 'longer'", &mut host, 0),
        Err(PowerShellError::Evaluation(_))
    ));
    assert!(host.snapshot().limits_reached > 0);
}

#[test]
fn string_replace_respects_accounted_memory() {
    for (expression, expected) in [
        ("'aba'.Replace('a', 'xy')", "xybxy"),
        ("'aba'.Replace('a', '🦀')", "🦀b🦀"),
    ] {
        for (limit, succeeds) in [(expected.len() - 1, false), (expected.len(), true)] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit),
                ..AnalysisLimits::default()
            });
            let result = PowerShellEmulator::new().emulate(expression, &mut host, 0);
            if succeeds {
                assert_eq!(
                    result.unwrap().last_value,
                    Some(powershell_emulator::Value::String(expected.into()))
                );
            } else {
                assert!(matches!(
                    result,
                    Err(PowerShellError::Host(HostError::MemoryLimit))
                ));
                assert!(host.snapshot().limits_reached > 0);
            }
            assert_eq!(host.memory_budget().unwrap().used(), 0);
        }
    }
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(5),
        ..AnalysisLimits::default()
    });
    let held = host.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        PowerShellEmulator::new().emulate("'aba'.Replace('a', 'xy')", &mut host, 0),
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert_eq!(host.memory_budget().unwrap().used(), 1);
    drop(held);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn string_replace_respects_output_limit() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_artifact_bytes: 4,
        ..AnalysisLimits::default()
    });
    assert!(matches!(
        PowerShellEmulator::new().emulate("'aba'.Replace('a', 'xy')", &mut host, 0),
        Err(PowerShellError::Evaluation(_))
    ));
    assert!(host.snapshot().limits_reached > 0);

    let mut host = VirtualHost::new(AnalysisLimits {
        max_artifact_bytes: 4,
        ..AnalysisLimits::default()
    });
    let result = PowerShellEmulator::new()
        .emulate("'ababa'.Replace('a', 'x')", &mut host, 0)
        .unwrap();
    assert_eq!(
        result.last_value,
        Some(powershell_emulator::Value::String("xbxbx".into()))
    );

    let mut host = VirtualHost::new(AnalysisLimits {
        max_artifact_bytes: 5,
        ..AnalysisLimits::default()
    });
    let result = PowerShellEmulator::new()
        .emulate("'aba'.Replace('a', 'xy')", &mut host, 0)
        .unwrap();
    assert_eq!(
        result.last_value,
        Some(powershell_emulator::Value::String("xybxy".into()))
    );
}

#[test]
fn dotnet_to_char_array_preserves_array_type() {
    for expression in [
        "'abc'.ToCharArray() -is [char[]]",
        "''.ToCharArray() -is [char[]]",
        "('abc'.ToCharArray() -join '') -eq 'abc'",
    ] {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        let result = PowerShellEmulator::new()
            .emulate(expression, &mut host, 0)
            .unwrap();
        assert_eq!(
            result.last_value,
            Some(powershell_emulator::Value::Bool(true)),
            "{expression}"
        );
    }
}

#[test]
fn to_char_array_respects_accounted_memory() {
    let required =
        2 * std::mem::size_of::<powershell_emulator::Value>() + "aé".len() + "char[]".len();
    for (limit, succeeds) in [(required - 1, false), (required, true)] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = PowerShellEmulator::new().emulate("'aé'.ToCharArray()", &mut host, 0);
        if succeeds {
            assert_eq!(
                result.unwrap().last_value,
                Some(powershell_emulator::Value::TypedArray {
                    type_name: "char[]".into(),
                    values: vec![
                        powershell_emulator::Value::String("a".into()),
                        powershell_emulator::Value::String("é".into()),
                    ],
                })
            );
        } else {
            assert!(matches!(
                result,
                Err(PowerShellError::Host(HostError::MemoryLimit))
            ));
            assert!(host.snapshot().limits_reached > 0);
        }
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(required),
        ..AnalysisLimits::default()
    });
    let held = host.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        PowerShellEmulator::new().emulate("'aé'.ToCharArray()", &mut host, 0),
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert_eq!(host.memory_budget().unwrap().used(), 1);
    drop(held);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn utf16_string_operations_respect_accounted_memory() {
    let mut failures = Vec::new();
    for (expression, expected) in [
        ("'A🦀B'.Substring(1, 1)", vec![0xd83e]),
        (
            "'A🦀B'.Insert(2, 'x')",
            vec![0x41, 0xd83e, 0x78, 0xdd80, 0x42],
        ),
        ("'A🦀B'.Remove(1, 1)", vec![0x41, 0xdd80, 0x42]),
    ] {
        let required = expected.len() * std::mem::size_of::<u16>();
        for (limit, succeeds) in [(required - 1, false), (required, true)] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(limit),
                ..AnalysisLimits::default()
            });
            let result = PowerShellEmulator::new().emulate(expression, &mut host, 0);
            if succeeds {
                assert_eq!(
                    result.unwrap().last_value,
                    Some(powershell_emulator::Value::Utf16String(expected.clone())),
                    "{expression}"
                );
            } else if !matches!(
                result,
                Err(powershell_emulator::PowerShellError::Host(
                    emulator_core::HostError::MemoryLimit
                ))
            ) || host.snapshot().limits_reached == 0
            {
                failures.push(expression);
            }
            assert_eq!(host.memory_budget().unwrap().used(), 0);
        }
    }
    assert!(failures.is_empty(), "unaccounted operations: {failures:?}");

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(3),
        ..AnalysisLimits::default()
    });
    let held = host.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        PowerShellEmulator::new().emulate("'abc'.Substring(0)", &mut host, 0),
        Err(PowerShellError::Host(HostError::MemoryLimit))
    ));
    assert_eq!(host.memory_budget().unwrap().used(), 1);
    drop(held);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn array_repetition_accounts_cloned_string_elements() {
    let elements = 6 * std::mem::size_of::<powershell_emulator::Value>();
    let cloned_bytes = 15;
    for (limit, succeeds) in [
        (elements + cloned_bytes - 1, false),
        (elements + cloned_bytes, true),
    ] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = PowerShellEmulator::new().emulate("('abc', 'de') * 3", &mut host, 0);
        if succeeds {
            assert!(matches!(
                result.unwrap().last_value,
                Some(powershell_emulator::Value::Array(values)) if values.len() == 6
            ));
        } else {
            assert!(matches!(
                result,
                Err(powershell_emulator::PowerShellError::Host(
                    emulator_core::HostError::MemoryLimit
                ))
            ));
            assert!(host.snapshot().limits_reached > 0);
        }
    }
}

#[test]
fn array_repetition_respects_accounted_element_storage_limit() {
    let bytes = 6 * std::mem::size_of::<powershell_emulator::Value>();
    for (limit, succeeds) in [(bytes - 1, false), (bytes, true)] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = PowerShellEmulator::new().emulate("(1, 2) * 3", &mut host, 0);
        if succeeds {
            assert!(matches!(
                result.unwrap().last_value,
                Some(powershell_emulator::Value::Array(values)) if values.len() == 6
            ));
        } else {
            assert!(matches!(
                result,
                Err(powershell_emulator::PowerShellError::Host(
                    emulator_core::HostError::MemoryLimit
                ))
            ));
            assert!(host.snapshot().limits_reached > 0);
        }
    }
}

#[test]
fn byte_concatenation_respects_accounted_memory_limit() {
    for (limit, succeeds) in [(3, false), (4, true)] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result =
            PowerShellEmulator::new().emulate("[byte[]](1, 2) + [byte[]](3, 4)", &mut host, 0);
        if succeeds {
            assert!(matches!(
                result.unwrap().last_value,
                Some(powershell_emulator::Value::Bytes(value)) if value == [1, 2, 3, 4]
            ));
        } else {
            assert!(matches!(
                result,
                Err(powershell_emulator::PowerShellError::Host(
                    emulator_core::HostError::MemoryLimit
                ))
            ));
            assert!(host.snapshot().limits_reached > 0);
        }
    }
}

#[test]
fn string_padding_respects_accounted_memory_limit() {
    for (script, limit, expected) in [
        ("'abc'.PadLeft(5, '.')", 4, None),
        ("'abc'.PadLeft(5, '.')", 5, Some("..abc")),
        ("'abc'.PadRight(5, '.')", 4, None),
        ("'abc'.PadRight(5, '.')", 5, Some("abc..")),
        ("'a'.PadLeft(3, 'é')", 4, None),
        ("'a'.PadLeft(3, 'é')", 5, Some("ééa")),
        ("'abc'.PadRight(2, '.')", 3, Some("abc")),
    ] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = PowerShellEmulator::new().emulate(script, &mut host, 0);
        if let Some(expected) = expected {
            assert!(matches!(
                result.unwrap().last_value,
                Some(powershell_emulator::Value::String(value)) if value == expected
            ));
        } else {
            assert!(matches!(
                result,
                Err(powershell_emulator::PowerShellError::Host(
                    emulator_core::HostError::MemoryLimit
                ))
            ));
            assert!(host.snapshot().limits_reached > 0);
        }

        for (width, succeeds) in [(5, true), (6, false), (i64::MAX, false)] {
            let mut host = VirtualHost::new(AnalysisLimits {
                max_artifact_bytes: 5,
                ..AnalysisLimits::default()
            });
            let result = PowerShellEmulator::new().emulate(
                &format!("'abc'.PadLeft({width}, '.')"),
                &mut host,
                0,
            );
            if succeeds {
                assert!(matches!(
                    result.unwrap().last_value,
                    Some(powershell_emulator::Value::String(value)) if value == "..abc"
                ));
            } else {
                assert!(result.is_err());
                assert_eq!(host.snapshot().limits_reached > 0, width != i64::MAX);
            }
        }
    }
}

#[test]
fn string_concatenation_respects_accounted_memory_limit() {
    for (script, limit, succeeds) in [
        ("'abc' + 'def'", 5, false),
        ("'abc' + 'def'", 6, true),
        ("$a = 'abc'; $a += 'def'; $a", 5, false),
        ("$a = 'abc'; $a += 'def'; $a", 6, true),
    ] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = PowerShellEmulator::new().emulate(script, &mut host, 0);
        if succeeds {
            assert!(matches!(
                result.unwrap().last_value,
                Some(powershell_emulator::Value::String(value)) if value == "abcdef"
            ));
        } else {
            assert!(matches!(
                result,
                Err(powershell_emulator::PowerShellError::Host(
                    emulator_core::HostError::MemoryLimit
                ))
            ));
            assert!(host.snapshot().limits_reached > 0);
        }
    }
}

#[test]
fn string_repetition_respects_accounted_memory_limit() {
    for (script, limit, succeeds) in [
        ("'abc' * 3", 8, false),
        ("'abc' * 3", 9, true),
        ("$a = 'abc'; $a *= 3; $a", 8, false),
        ("$a = 'abc'; $a *= 3; $a", 9, true),
        ("'é' * 2", 4, true),
        ("'' * 3", 0, true),
    ] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            ..AnalysisLimits::default()
        });
        let result = PowerShellEmulator::new().emulate(script, &mut host, 0);
        if succeeds {
            let expected = if script == "'é' * 2" {
                "éé"
            } else if script == "'' * 3" {
                ""
            } else {
                "abcabcabc"
            };
            assert!(matches!(
                result.unwrap().last_value,
                Some(powershell_emulator::Value::String(value)) if value == expected
            ));
        } else {
            assert!(matches!(
                result,
                Err(powershell_emulator::PowerShellError::Host(
                    emulator_core::HostError::MemoryLimit
                ))
            ));
            assert!(host.snapshot().limits_reached > 0);
        }
    }
}

#[test]
fn caps_adversarial_ranges_and_repetition() {
    let limits = AnalysisLimits {
        max_loop_iterations: 16,
        max_artifact_bytes: 64,
        ..AnalysisLimits::default()
    };
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(limits);

    let result = emulator
        .emulate("1pb..-; 'abcdef' * 1pb", &mut host, 0)
        .unwrap();

    assert!(matches!(
        result.last_value,
        Some(powershell_emulator::Value::String(value)) if value.len() <= 64
    ));
    assert!(host
        .snapshot()
        .trace
        .iter()
        .any(|event| event.kind == EventKind::LimitReached));
}

#[test]
fn get_random_count_respects_iteration_limit_even_without_trace() {
    let mut at_limit = VirtualHost::new(AnalysisLimits {
        max_loop_iterations: 3,
        max_trace_events: 0,
        ..AnalysisLimits::default()
    });
    let result = PowerShellEmulator::new()
        .emulate("Get-Random -Count 3", &mut at_limit, 0)
        .unwrap();
    assert!(matches!(
        result.last_value,
        Some(powershell_emulator::Value::Array(values)) if values.len() == 3
    ));
    let trace_limits = at_limit.snapshot().limits_reached;

    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits {
        max_loop_iterations: 3,
        max_trace_events: 0,
        ..AnalysisLimits::default()
    });
    let result = emulator
        .emulate("Get-Random -Count 4", &mut host, 0)
        .unwrap();
    assert!(matches!(
        result.last_value,
        Some(powershell_emulator::Value::Array(values)) if values.len() == 3
    ));
    assert_eq!(host.snapshot().limits_reached, trace_limits + 1);

    let mut zero_limit = VirtualHost::new(AnalysisLimits {
        max_loop_iterations: 0,
        ..AnalysisLimits::default()
    });
    let result = PowerShellEmulator::new()
        .emulate("Get-Random -Count 4", &mut zero_limit, 0)
        .unwrap();
    assert!(matches!(
        result.last_value,
        Some(powershell_emulator::Value::Array(values)) if values.is_empty()
    ));
    assert_eq!(zero_limit.snapshot().limits_reached, 1);

    let mut allocation_host = VirtualHost::new(AnalysisLimits {
        max_loop_iterations: usize::MAX,
        ..AnalysisLimits::default()
    });
    let result = PowerShellEmulator::new().emulate(
        &format!("Get-Random -Count {}", usize::MAX),
        &mut allocation_host,
        0,
    );
    assert!(result.is_err());
    assert_eq!(allocation_host.snapshot().limits_reached, 1);
}

#[test]
fn compares_values_with_type_literals() {
    let (stdout, _) = emulate(
        r"
        $bytes = [byte[]](1, 2)
        $checks = @(
            ('hello' -is [string]),
            (3 -is [int]),
            (3 -is [System.Int32]),
            (3 -isnot [string]),
            ('hello' -isnot [string]),
            (1.5 -is [double]),
            ($true -is [bool]),
            (@{} -is [hashtable]),
            (@(1, 2) -is [array]),
            (@(1, 2) -is [object[]]),
            (@('a', 'b') -is [string[]]),
            (@() -is [string[]]),
            (@() -is [int[]]),
            (@(1, 'b') -is [string[]]),
            ($bytes -is [byte[]]),
            ($bytes -is [string]),
            ('hello' -is 'System.String'),
            ('hello' -is [object])
        )
        Write-Output ($checks -join ',')
        ",
    );

    assert_eq!(
        stdout,
        ["True,True,True,True,False,True,True,True,True,True,False,False,False,False,True,False,True,True"]
    );
}

#[test]
fn integer_type_checks_distinguish_int32_from_int64() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    for (expression, expected) in [
        ("3 -is [int32]", true),
        ("3 -is [int64]", false),
        ("2147483648 -is [long]", true),
        ("[long]3 -is [System.Int64]", true),
        ("[long]3 -is [int]", false),
        ("[System.Int32]3 -is [int]", true),
        ("[System.Int64]3 -is [long]", true),
        ("([long]3 + 2) -is [long]", true),
        ("([long]3 - 2) -is [long]", true),
        ("([long]3 % 2) -is [long]", true),
        ("([long]3 -band 2) -is [long]", true),
        ("([long]3 -shl 2) -is [long]", true),
        ("(-bnot [long]3) -is [long]", true),
        ("[long]3 + 2 -eq 5", true),
    ] {
        let result = emulator.emulate(expression, &mut host, 0).unwrap();
        assert_eq!(
            result.last_value,
            Some(powershell_emulator::Value::Bool(expected)),
            "{expression}"
        );
    }

    let (stdout, _) = emulate(
        r"
        Write-Output ((@([long]10, [long]2) | Sort-Object) -join ',')
        Write-Output (ConvertTo-Json ([long]3))
        ",
    );
    assert_eq!(stdout, ["2,10", "3"]);
}

#[test]
fn typed_array_casts_preserve_element_type_and_array_behavior() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    for (expression, expected) in [
        ("[int[]](1, 2) -is [int[]]", true),
        ("[int[]]@() -is [int[]]", true),
        ("[int[]]@() -is [string[]]", false),
        ("[int[]]('invalid') -is [int[]]", false),
        ("[long[]](1, 2) -is [int[]]", false),
        ("[System.Int32[]](1, 2) -is [int[]]", true),
        ("[char[]]'abc' -is [char[]]", true),
        ("([char[]]('a', 'b') -join '') -eq 'ab'", true),
        ("([char[]]65 -join '') -eq 'A'", true),
        ("[string[]]('a', 'b') -is [string[]]", true),
        ("[string[]]('a', 'b') -is [object[]]", true),
        ("[int[]](1, 2) -is [object[]]", false),
        ("[int[]](1, 2) -is [array]", true),
        ("([int[]](1, 2))[1] -eq 2", true),
        ("([int[]](1, 2)).Count -eq 2", true),
        ("([int[]](1, 2) -join ',') -eq '1,2'", true),
    ] {
        let result = emulator.emulate(expression, &mut host, 0).unwrap();
        assert_eq!(
            result.last_value,
            Some(powershell_emulator::Value::Bool(expected)),
            "{expression}"
        );
    }

    let (stdout, _) = emulate(
        r"
        $values = [int[]](3, 1, 2)
        Write-Output (($values | Sort-Object) -join ',')
        foreach ($value in $values) { Write-Output $value }
        $values[0] = '4'
        Write-Output ($values -join ',')
        Write-Output ($values[0] -is [int])
        ",
    );
    assert_eq!(stdout, ["1,2,3", "3", "1", "2", "4,1,2", "True"]);
}

#[test]
fn cast_expressions_bind_before_binary_operators() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    for (expression, expected) in [
        ("[byte[]](1,2) -is [byte[]]", true),
        ("[byte[]](1,2) -isnot [byte[]]", false),
        ("[int]2 -eq 3", false),
        ("[string]'a' -eq 'a'", true),
    ] {
        let result = emulator.emulate(expression, &mut host, 0).unwrap();
        assert_eq!(
            result.last_value,
            Some(powershell_emulator::Value::Bool(expected)),
            "{expression}"
        );
    }
}

#[test]
fn parenthesized_pipelines_return_their_output() {
    let (stdout, _) = emulate(
        r"
        $values = (3, 1, 2 | Sort-Object)
        Write-Output ($values -join ',')
        Write-Output ((Write-Output 'b' 'a' | Sort-Object) -join ',')
        ",
    );
    assert_eq!(stdout, ["1,2,3", "a,b"]);
}

#[test]
fn failed_parenthesized_pipelines_do_not_leak_captured_output() {
    let (stdout, _) = emulate(
        r"
        try { $value = (Write-Output 'leak' | ForEach-Object { throw 'failure' }) }
        catch { Write-Output 'caught' }
        Write-Output 'after'
        ",
    );
    assert_eq!(stdout, ["caught", "after"]);
}

#[test]
fn short_circuits_logical_operators() {
    let (stdout, _) = emulate(
        r"
        $global:calls = 0
        function Touch { $global:calls += 1; $true }
        Write-Output ($false -and $(throw 'unexpected'))
        Write-Output ($true -or $(throw 'unexpected'))
        Write-Output ($false -AND (Touch))
        Write-Output ($true -Or (Touch))
        Write-Output $global:calls
        Write-Output ($true -and (Touch))
        Write-Output ($false -or (Touch))
        Write-Output $global:calls
        ",
    );

    assert_eq!(
        stdout,
        ["False", "True", "False", "True", "0", "True", "True", "2"]
    );
}

#[test]
fn restores_caller_scope_when_function_throws() {
    let (stdout, _) = emulate(
        r"
        $value = 'outer'
        function Fail { $value = 'inner'; $global:kept = 'global'; throw 'boom' }
        try { Fail } catch { Write-Output $value }
        Write-Output $value
        Write-Output $global:kept
        function Shadow($value = 'inner', $other = $(throw 'default')) { 'unreachable' }
        try { Shadow } catch { Write-Output $value }
        Write-Output $value
        ",
    );

    assert_eq!(stdout, ["outer", "outer", "global", "outer", "outer"]);
}
