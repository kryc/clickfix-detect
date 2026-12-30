use super::*;

#[test]
fn powershell_supplementary_char_arrays_round_trip_in_runbox() {
    let command = "$c = 'A🦀Z'.ToCharArray(); $c.Length; \
                   [int]($c[1]); [int]($c[2]); $c -join ''";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell UTF-16 test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            runbox
                .run_next_process_slice()
                .unwrap()
                .unwrap()
                .result
                .unwrap()
        } else {
            runbox.process_request(intent).unwrap().unwrap()
        };
        assert_eq!(result.stdout, "4\n55358\n56704\nA🦀Z\n".as_bytes());
    }
}

#[test]
fn powershell_surrogate_searches_work_in_both_execution_modes() {
    let command = "$h = '🦀'.Substring(0, 1); $l = '🦀'.Substring(1, 1); \
                   $h.Contains($l); '🦀'.StartsWith($h); '�'.Contains($h)";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell UTF-16 search test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            runbox
                .run_next_process_slice()
                .unwrap()
                .unwrap()
                .result
                .unwrap()
        } else {
            runbox.process_request(intent).unwrap().unwrap()
        };
        assert_eq!(result.stdout, b"False\nTrue\nFalse\n");
    }
}

#[test]
fn powershell_surrogate_case_conversion_works_in_both_execution_modes() {
    let command = "$h = '🦀'.Substring(0, 1); $l = '🦀'.Substring(1, 1); \
                   $v = 'a' + $h; $v = $v.ToUpper(); ($v + $l) -eq 'A🦀'";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell UTF-16 case test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            runbox
                .run_next_process_slice()
                .unwrap()
                .unwrap()
                .result
                .unwrap()
        } else {
            runbox.process_request(intent).unwrap().unwrap()
        };
        assert_eq!(result.stdout, b"True\n");
    }
}

#[test]
fn powershell_surrogate_replacement_works_in_both_execution_modes() {
    let command = "$h = '🦀'.Substring(0, 1); $l = '🦀'.Substring(1, 1); \
                   $v = $h.Replace($l, 'x'); ($v + $l) -eq '🦀'; \
                   $v = 'a'.Replace('a', $h); ($v + $l) -eq '🦀'";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell UTF-16 replacement test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            runbox
                .run_next_process_slice()
                .unwrap()
                .unwrap()
                .result
                .unwrap()
        } else {
            runbox.process_request(intent).unwrap().unwrap()
        };
        assert_eq!(result.stdout, b"True\nTrue\n");
    }
}

#[test]
fn powershell_surrogate_trimming_works_in_both_execution_modes() {
    let command = "$h = '🦀'.Substring(0, 1); $l = '🦀'.Substring(1, 1); \
                   $v = ' ' + $h + ' '; $v = $v.Trim(); ($v + $l) -eq '🦀'; \
                   $v = '🦀'.TrimStart([char]55358); [int]($v[0])";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell UTF-16 trimming test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            runbox
                .run_next_process_slice()
                .unwrap()
                .unwrap()
                .result
                .unwrap()
        } else {
            runbox.process_request(intent).unwrap().unwrap()
        };
        assert_eq!(result.stdout, b"True\n56704\n");
    }
}

#[test]
fn powershell_surrogate_padding_works_in_both_execution_modes() {
    let command = "$h = '🦀'.Substring(0, 1); \
                   $v = $h.PadRight(2, [char]56704); $v -eq '🦀'; \
                   $v = 'a'.PadLeft(2, [char]55358); [int]($v[0])";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell UTF-16 padding test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            runbox
                .run_next_process_slice()
                .unwrap()
                .unwrap()
                .result
                .unwrap()
        } else {
            runbox.process_request(intent).unwrap().unwrap()
        };
        assert_eq!(result.stdout, b"True\n55358\n");
    }
}

#[test]
fn powershell_surrogate_splitting_works_in_both_execution_modes() {
    let command = "$h = '🦀'.Substring(0, 1); $l = '🦀'.Substring(1, 1); \
                   $v = $h + ',' + $l; $parts = $v.Split(','); \
                   [int]($parts[0][0]); [int]($parts[1][0]); \
                   $parts = '🦀x'.Split($h); [int]($parts[1][0])";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell UTF-16 split test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            runbox
                .run_next_process_slice()
                .unwrap()
                .unwrap()
                .result
                .unwrap()
        } else {
            runbox.process_request(intent).unwrap().unwrap()
        };
        assert_eq!(result.stdout, b"55358\n56704\n56704\n");
    }
}

#[test]
fn powershell_surrogate_join_separator_works_in_both_execution_modes() {
    let command = "$h = '🦀'.Substring(0, 1); \
                   $a = @('a', 'b') -join $h; [int]($a[1]); \
                   $b = [string]::Join($h, @('a', 'b')); [int]($b[1])";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell UTF-16 join separator test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            runbox
                .run_next_process_slice()
                .unwrap()
                .unwrap()
                .result
                .unwrap()
        } else {
            runbox.process_request(intent).unwrap().unwrap()
        };
        assert_eq!(result.stdout, b"55358\n55358\n");
    }
}

#[test]
fn powershell_surrogate_reversal_works_in_both_execution_modes() {
    let command = "$h = '🦀'.Substring(0, 1); $l = '🦀'.Substring(1, 1); \
                   $v = $h + 'a'; $v = $v.Reverse(); ($v + $l) -eq 'a🦀'";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell UTF-16 reversal test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            runbox
                .run_next_process_slice()
                .unwrap()
                .unwrap()
                .result
                .unwrap()
        } else {
            runbox.process_request(intent).unwrap().unwrap()
        };
        assert_eq!(result.stdout, b"True\n");
    }
}

#[test]
fn powershell_memory_stream_binary_reads_share_runbox_memory_budget() {
    let command = "$s = [IO.MemoryStream]::new([byte[]](1, 2, 3)); \
                   $r = [IO.BinaryReader]::new($s); \
                   [Convert]::ToBase64String($r.ReadBytes(3))";
    for scheduled in [false, true] {
        for (extra, succeeds) in [(2, false), (3, true)] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(command.len() + extra),
                ..AnalysisLimits::default()
            });
            let intent = ProcessIntent {
                program: "pwsh".into(),
                args: vec!["-Command".into(), command.into()],
                command_line: "powershell binary read memory test".into(),
                origin: "test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: "/".into(),
                causes: Vec::new(),
            };
            if scheduled {
                runbox.process_intent(intent).unwrap();
                let result = runbox.run_next_process_slice();
                if succeeds {
                    assert_eq!(result.unwrap().unwrap().result.unwrap().stdout, b"AQID\n");
                } else {
                    assert!(matches!(
                        result,
                        Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
                    ));
                }
            } else {
                let result = runbox.process_request(intent);
                if succeeds {
                    assert_eq!(result.unwrap().unwrap().stdout, b"AQID\n");
                } else {
                    assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
                }
            }
            assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn powershell_select_expand_chars_shares_runbox_memory_budget() {
    let command = "'abc' | Select-Object -ExpandProperty Chars";
    let size = 3 * std::mem::size_of::<powershell_emulator::Value>() + 3;
    for scheduled in [false, true] {
        for (extra, succeeds) in [(size - 1, false), (size, true)] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(command.len() + extra),
                ..AnalysisLimits::default()
            });
            let intent = ProcessIntent {
                program: "pwsh".into(),
                args: vec!["-Command".into(), command.into()],
                command_line: "powershell select chars memory test".into(),
                origin: "test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: "/".into(),
                causes: Vec::new(),
            };
            if scheduled {
                runbox.process_intent(intent).unwrap();
                let result = runbox.run_next_process_slice();
                if succeeds {
                    assert_eq!(
                        result.unwrap().unwrap().result.unwrap().stdout,
                        b"a\nb\nc\n"
                    );
                } else {
                    assert!(matches!(
                        result,
                        Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
                    ));
                }
            } else {
                let result = runbox.process_request(intent);
                if succeeds {
                    assert_eq!(result.unwrap().unwrap().stdout, b"a\nb\nc\n");
                } else {
                    assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
                }
            }
            assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn powershell_chars_property_shares_runbox_memory_budget() {
    let command = "$s = 'ab'; $s.Chars.Length";
    let size = 2 * std::mem::size_of::<powershell_emulator::Value>() + 2;
    for scheduled in [false, true] {
        for (extra, succeeds) in [(size - 1, false), (size, true)] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(command.len() + extra),
                ..AnalysisLimits::default()
            });
            let intent = ProcessIntent {
                program: "pwsh".into(),
                args: vec!["-Command".into(), command.into()],
                command_line: "powershell chars memory test".into(),
                origin: "test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: "/".into(),
                causes: Vec::new(),
            };
            if scheduled {
                runbox.process_intent(intent).unwrap();
                let result = runbox.run_next_process_slice();
                if succeeds {
                    assert_eq!(result.unwrap().unwrap().result.unwrap().stdout, b"2\n");
                } else {
                    assert!(matches!(
                        result,
                        Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
                    ));
                }
            } else {
                let result = runbox.process_request(intent);
                if succeeds {
                    assert_eq!(result.unwrap().unwrap().stdout, b"2\n");
                } else {
                    assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
                }
            }
            assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn powershell_stream_byte_property_reads_share_runbox_memory_budget() {
    let command = "$s = [IO.MemoryStream]::new([byte[]](1, 2, 3)); $s.Data.Length";
    for scheduled in [false, true] {
        for (extra, succeeds) in [(2, false), (3, true)] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(command.len() + extra),
                ..AnalysisLimits::default()
            });
            let intent = ProcessIntent {
                program: "pwsh".into(),
                args: vec!["-Command".into(), command.into()],
                command_line: "powershell stream property memory test".into(),
                origin: "test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: "/".into(),
                causes: Vec::new(),
            };
            if scheduled {
                runbox.process_intent(intent).unwrap();
                let result = runbox.run_next_process_slice();
                if succeeds {
                    assert_eq!(result.unwrap().unwrap().result.unwrap().stdout, b"3\n");
                } else {
                    assert!(matches!(
                        result,
                        Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
                    ));
                }
            } else {
                let result = runbox.process_request(intent);
                if succeeds {
                    assert_eq!(result.unwrap().unwrap().stdout, b"3\n");
                } else {
                    assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
                }
            }
            assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn powershell_stream_snapshots_share_runbox_memory_budget() {
    let command = "$s = [IO.MemoryStream]::new([byte[]](1, 2, 3)); $s.Seek(0, 0)";
    for scheduled in [false, true] {
        for (extra, succeeds) in [(2, false), (3, true)] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_accounted_memory_bytes: Some(command.len() + extra),
                ..AnalysisLimits::default()
            });
            let intent = ProcessIntent {
                program: "pwsh".into(),
                args: vec!["-Command".into(), command.into()],
                command_line: "powershell stream memory test".into(),
                origin: "test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: "/".into(),
                causes: Vec::new(),
            };
            if scheduled {
                runbox.process_intent(intent).unwrap();
                let result = runbox.run_next_process_slice();
                if succeeds {
                    assert_eq!(result.unwrap().unwrap().result.unwrap().stdout, b"0\n");
                } else {
                    assert!(matches!(
                        result,
                        Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
                    ));
                }
            } else {
                let result = runbox.process_request(intent);
                if succeeds {
                    assert_eq!(result.unwrap().unwrap().stdout, b"0\n");
                } else {
                    assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
                }
            }
            assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
        }
    }
}

#[test]
fn powershell_array_string_clones_share_runbox_memory_budget() {
    let command = "('abc', 'de') * 3";
    let bytes = 6 * std::mem::size_of::<powershell_emulator::Value>() + 15;
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(command.len() + bytes - 1),
            ..AnalysisLimits::default()
        });
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell array clone memory test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        if scheduled {
            runbox.process_intent(intent).unwrap();
            assert!(matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
            ));
        } else {
            assert!(matches!(
                runbox.process_request(intent),
                Err(emulator_core::HostError::MemoryLimit)
            ));
        }
    }
}

#[test]
fn powershell_array_repetition_memory_limit_propagates_through_runbox() {
    let command = "(1, 2) * 3";
    let bytes = 6 * std::mem::size_of::<powershell_emulator::Value>();
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(command.len() + bytes - 1),
            ..AnalysisLimits::default()
        });
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell array repetition memory test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        if scheduled {
            runbox.process_intent(intent).unwrap();
            assert!(matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
            ));
        } else {
            assert!(matches!(
                runbox.process_request(intent),
                Err(emulator_core::HostError::MemoryLimit)
            ));
        }
    }
}

#[test]
fn powershell_array_concatenation_memory_limit_propagates_through_runbox() {
    let command = "(1, 2) + (3, 4)";
    let bytes = 4 * std::mem::size_of::<powershell_emulator::Value>();
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(command.len() + bytes - 1),
            ..AnalysisLimits::default()
        });
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell array concatenation memory test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        if scheduled {
            runbox.process_intent(intent).unwrap();
            assert!(matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
            ));
        } else {
            assert!(matches!(
                runbox.process_request(intent),
                Err(emulator_core::HostError::MemoryLimit)
            ));
        }
    }
}

#[test]
fn powershell_byte_concatenation_memory_limit_propagates_through_runbox() {
    let command = "[byte[]](1, 2) + [byte[]](3, 4)";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(command.len() + 3),
            ..AnalysisLimits::default()
        });
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell byte concatenation memory test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        if scheduled {
            runbox.process_intent(intent).unwrap();
            assert!(matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
            ));
        } else {
            assert!(matches!(
                runbox.process_request(intent),
                Err(emulator_core::HostError::MemoryLimit)
            ));
        }
    }
}

#[test]
fn powershell_concatenation_memory_limit_propagates_through_runbox() {
    let command = "'abc' + 'def'";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(command.len() + 5),
            ..AnalysisLimits::default()
        });
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell concatenation memory test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        if scheduled {
            runbox.process_intent(intent).unwrap();
            assert!(matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
            ));
        } else {
            assert!(matches!(
                runbox.process_request(intent),
                Err(emulator_core::HostError::MemoryLimit)
            ));
        }
    }
}

#[test]
fn powershell_repetition_memory_limit_propagates_through_runbox() {
    let command = "'abc' * 3";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(command.len() + 8),
            ..AnalysisLimits::default()
        });
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell repetition memory test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        if scheduled {
            runbox.process_intent(intent).unwrap();
            assert!(matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
            ));
        } else {
            assert!(matches!(
                runbox.process_request(intent),
                Err(emulator_core::HostError::MemoryLimit)
            ));
        }
    }
}

#[test]
fn powershell_pipeline_memory_limit_propagates_through_runbox() {
    let command = "Write-Output 'abcde' | cmd.exe /c echo test";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(command.len() + 5),
            ..AnalysisLimits::default()
        });
        let intent = ProcessIntent {
            program: "pwsh".into(),
            args: vec!["-Command".into(), command.into()],
            command_line: "powershell pipeline memory test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        if scheduled {
            runbox.process_intent(intent).unwrap();
            assert!(matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
            ));
        } else {
            let result = runbox.process_request(intent);
            assert!(
                matches!(result, Err(emulator_core::HostError::MemoryLimit)),
                "{result:?}"
            );
        }
    }
}
