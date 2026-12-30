use super::*;

#[test]
fn for_literal_calls_with_static_redirects_preserve_runbox_output_at_trace_caps() {
    for trace_limit in [0, 1, 1000] {
        let mut runbox = Runbox::new(AnalysisLimits {
            max_cmd_native_call_depth: 0,
            max_trace_events: trace_limit,
            ..AnalysisLimits::default()
        });
        let output = cmd_emulator::CmdEmulator::new()
            .emulate_batch(
                "for %%A in (one two) do call :body >> C:\\out.txt\n\
                 goto :eof\n\
                 :body\n\
                 echo message\n\
                 echo failure 1>&2\n\
                 exit /b\n",
                &mut runbox,
                0,
            )
            .unwrap();
        assert!(output.stdout.is_empty());
        assert_eq!(output.stderr, ["failure", "failure"]);
        assert_eq!(
            runbox.host.virtual_file(r"C:\out.txt"),
            Some(&b"message\r\nmessage\r\n"[..])
        );
    }
}

#[test]
fn for_literal_calls_with_dynamic_redirects_preserve_runbox_output_at_trace_caps() {
    for trace_limit in [0, 1, 1000] {
        let mut runbox = Runbox::new(AnalysisLimits {
            max_cmd_native_call_depth: 0,
            max_trace_events: trace_limit,
            ..AnalysisLimits::default()
        });
        let output = cmd_emulator::CmdEmulator::new()
            .emulate_batch(
                "for %%A in (one two) do call :body > C:\\%%A.txt\n\
                 goto :eof\n:body\necho message\necho failure 1>&2\nexit /b\n",
                &mut runbox,
                0,
            )
            .unwrap();
        assert!(output.stdout.is_empty());
        assert_eq!(output.stderr, ["failure", "failure"]);
        for path in [r"C:\one.txt", r"C:\two.txt"] {
            assert_eq!(runbox.host.virtual_file(path), Some(&b"message\r\n"[..]));
        }
    }
}

#[test]
fn piped_batch_label_calls_preserve_streams_and_status() {
    for prefix in ["", "echo before & "] {
        for (needle, suffix, expected) in [
            ("needle", "&& echo matched", vec!["needle", "matched"]),
            ("absent", "|| echo missed", vec!["missed"]),
        ] {
            let mut results = Vec::new();
            for label in [":body", ":%TARGET%"] {
                let script = format!(
                    "set TARGET=body\n{prefix}call {label} | findstr {needle} {suffix}\ngoto :eof\n:body\necho needle\necho other\nexit /b\n"
                );
                let mut runbox = Runbox::new(AnalysisLimits::default());
                results.push(
                    cmd_emulator::CmdEmulator::new()
                        .emulate_batch(&script, &mut runbox, 0)
                        .unwrap(),
                );
            }
            assert_eq!(results[0], results[1]);
            let mut expected = expected;
            if !prefix.is_empty() {
                expected.insert(0, "before");
            }
            assert_eq!(results[0].stdout, expected);
        }
    }
}

#[test]
fn positional_piped_batch_calls_preserve_native_child_output() {
    for trace_limit in [0, 1000] {
        for prefix in ["", "echo before & "] {
            let script = format!("call :outer needle\ngoto :eof\n:outer\n{prefix}call :body %1 | findstr needle && echo matched\nexit /b\n:body\necho %1\nexit /b\n");
            let fallback = script.replace("call :body %1 |", "call :body %1%UNSET% |");
            let mut results = Vec::new();
            for source in [script.as_str(), fallback.as_str()] {
                let mut runbox = Runbox::new(AnalysisLimits {
                    max_trace_events: trace_limit,
                    ..AnalysisLimits::default()
                });
                results.push(
                    cmd_emulator::CmdEmulator::new()
                        .emulate_batch(source, &mut runbox, 0)
                        .unwrap(),
                );
            }
            assert_eq!(results[0], results[1]);
            let expected = if prefix.is_empty() {
                vec!["needle", "matched"]
            } else {
                vec!["before", "needle", "matched"]
            };
            assert_eq!(results[0].stdout, expected);
            assert_eq!(results[0].exit_code, 0);
        }
    }
}

#[test]
fn expanded_batch_calls_before_pipelines_preserve_native_child_output() {
    let script = "set TARGET=body\ncall :outer needle\ngoto :eof\n:outer\ncall :%TARGET% %1 & echo needle | findstr needle && echo matched\nexit /b\n:body\necho %1\nexit /b\n";
    let fallback = script.replace(":%TARGET% %1 &", ":%TARGET%%UNSET% %1 &");
    for trace_limit in [0, 1000] {
        let mut results = Vec::new();
        for source in [script, fallback.as_str()] {
            let mut runbox = Runbox::new(AnalysisLimits {
                max_trace_events: trace_limit,
                ..AnalysisLimits::default()
            });
            results.push(
                cmd_emulator::CmdEmulator::new()
                    .emulate_batch(source, &mut runbox, 0)
                    .unwrap(),
            );
        }
        assert_eq!(results[0], results[1]);
        assert_eq!(results[0].stdout, ["needle", "needle", "matched"]);
    }
}

#[test]
fn expanded_grouped_calls_before_pipelines_preserve_native_child_output() {
    for (group, expected) in [
        ("((call :%TARGET% %1))", vec!["needle", "needle", "matched"]),
        (
            "(echo before & call :%TARGET% %1 & echo inside)",
            vec!["before", "needle", "inside", "needle", "matched"],
        ),
        (
            "(echo %SNAPSHOT% & call :%TARGET% %1 & echo %SNAPSHOT%)",
            vec!["old", "needle", "old", "needle", "matched"],
        ),
    ] {
        let script = format!("set TARGET=body\nset SNAPSHOT=old\ncall :outer needle\ngoto :eof\n:outer\n{group} & echo needle | findstr needle && echo matched\nexit /b\n:body\nset SNAPSHOT=new\necho %1\nexit /b\n");
        let fallback = script.replace(":%TARGET% %1", ":%TARGET% %1%UNSET%");
        for trace_limit in [0, 1000] {
            let mut results = Vec::new();
            for source in [script.as_str(), fallback.as_str()] {
                let mut runbox = Runbox::new(AnalysisLimits {
                    max_trace_events: trace_limit,
                    ..AnalysisLimits::default()
                });
                results.push(
                    cmd_emulator::CmdEmulator::new()
                        .emulate_batch(source, &mut runbox, 0)
                        .unwrap(),
                );
            }
            assert_eq!(results[0], results[1]);
            assert_eq!(results[0].stdout, expected);
        }
    }
}

#[test]
fn empty_expanded_grouped_call_before_pipeline_preserves_native_child_output() {
    let script = "call :outer\ngoto :eof\n:outer\n(echo %MISSING% & call :body %1 & echo inside) & echo needle | findstr needle\nexit /b\n:body\necho body-%1\nexit /b\n";
    let fallback = script.replace("call :body %1", "call :body %1%UNSET%");
    for trace_limit in [0, 1000] {
        let mut results = Vec::new();
        for source in [script, fallback.as_str()] {
            let mut runbox = Runbox::new(AnalysisLimits {
                max_trace_events: trace_limit,
                ..AnalysisLimits::default()
            });
            results.push(
                cmd_emulator::CmdEmulator::new()
                    .emulate_batch(source, &mut runbox, 0)
                    .unwrap(),
            );
        }
        assert_eq!(results[0], results[1]);
        assert_eq!(results[0].stdout.last().map(String::as_str), Some("needle"));
        assert!(results[0].stdout.iter().any(|line| line == "body-"));
    }
}

#[test]
fn environment_expanded_pipeline_calls_preserve_native_child_output() {
    let script = "set TARGET=body\ncall :outer needle\ngoto :eof\n:outer\ncall :%TARGET% %1 | findstr needle && echo matched\nexit /b\n:body\necho %1\nexit /b\n";
    let fallback = script.replace(":%TARGET% %1 |", ":%TARGET%%UNSET% %1 |");
    let mut results = Vec::new();
    for source in [script, fallback.as_str()] {
        let mut runbox = Runbox::new(AnalysisLimits::default());
        results.push(
            cmd_emulator::CmdEmulator::new()
                .emulate_batch(source, &mut runbox, 0)
                .unwrap(),
        );
    }
    assert_eq!(results[0], results[1]);
    assert_eq!(results[0].stdout, ["needle", "matched"]);
}

#[test]
fn positional_batch_calls_later_in_pipeline_preserve_input() {
    let script = "call :outer needle\ngoto :eof\n:outer\necho needle | call :body %1 && echo matched\nexit /b\n:body\nfindstr %1\nexit /b\n";
    let fallback = script.replace("call :body %1 &&", "call :body %1%UNSET% &&");
    let mut results = Vec::new();
    for source in [script, fallback.as_str()] {
        let mut runbox = Runbox::new(AnalysisLimits::default());
        results.push(
            cmd_emulator::CmdEmulator::new()
                .emulate_batch(source, &mut runbox, 0)
                .unwrap(),
        );
    }
    assert_eq!(results[0], results[1]);
    assert_eq!(results[0].stdout, ["needle", "matched"]);
}

#[test]
fn batch_label_calls_receive_pipeline_input() {
    for next in ["", " | findstr needle"] {
        let mut results = Vec::new();
        for label in [":body", ":%TARGET%"] {
            let script = format!(
                "set TARGET=body\necho needle | call {label}{next} && echo matched\ngoto :eof\n:body\nfindstr needle\nexit /b\n"
            );
            let mut runbox = Runbox::new(AnalysisLimits::default());
            results.push(
                cmd_emulator::CmdEmulator::new()
                    .emulate_batch(&script, &mut runbox, 0)
                    .unwrap(),
            );
        }
        assert_eq!(results[0], results[1]);
        assert_eq!(results[0].stdout, ["needle", "matched"]);
    }
}

#[test]
fn batch_call_continuations_enter_pipelines() {
    for (setup_status, chain, body, expected) in [
        (
            0,
            "& call :body | findstr needle && echo matched",
            "echo needle",
            vec!["setup", "needle", "matched"],
        ),
        (
            0,
            "& echo needle | call :body && echo matched",
            "findstr needle",
            vec!["setup", "needle", "matched"],
        ),
        (
            1,
            "&& call :body | findstr needle & echo skipped",
            "echo needle",
            vec!["setup", "skipped"],
        ),
        (
            1,
            "|| call :body | findstr needle && echo matched",
            "echo needle",
            vec!["setup", "needle", "matched"],
        ),
        (
            0,
            "|| echo needle | call :body & echo skipped",
            "findstr needle",
            vec!["setup", "skipped"],
        ),
        (
            1,
            "&& call :body | findstr needle & call :after",
            "echo needle",
            vec!["setup", "after"],
        ),
    ] {
        let mut results = Vec::new();
        for setup in [":setup", ":%SETUP%"] {
            let script = format!(
                "set SETUP=setup\ncall {setup} {chain}\ngoto :eof\n:setup\necho setup\nexit /b {setup_status}\n:body\n{body}\nexit /b\n:after\necho after\nexit /b\n"
            );
            let mut runbox = Runbox::new(AnalysisLimits::default());
            results.push(
                cmd_emulator::CmdEmulator::new()
                    .emulate_batch(&script, &mut runbox, 0)
                    .unwrap(),
            );
        }
        assert_eq!(results[0], results[1]);
        assert_eq!(results[0].stdout, expected);
    }
}

#[test]
fn multiple_piped_batch_calls_preserve_streams_and_restore_input() {
    for (prefix, body, suffix, expected) in [
        (
            "",
            "echo needle\necho other",
            "&& echo matched",
            vec!["needle", "matched"],
        ),
        (
            "echo needle | ",
            "findstr needle",
            "&& echo matched & findstr needle",
            vec!["needle", "matched"],
        ),
        ("", "echo other", "|| echo missed", vec!["missed"]),
    ] {
        let mut results = Vec::new();
        for (first, second) in [(":first", ":second"), (":%FIRST%", ":%SECOND%")] {
            let script = format!(
                "set FIRST=first\nset SECOND=second\n{prefix}call {first} | call {second} {suffix}\ngoto :eof\n:first\n{body}\nexit /b\n:second\nfindstr needle\nif errorlevel 1 exit /b 1\nexit /b 0\n"
            );
            let mut runbox = Runbox::new(AnalysisLimits::default());
            results.push(
                cmd_emulator::CmdEmulator::new()
                    .emulate_batch(&script, &mut runbox, 0)
                    .unwrap(),
            );
        }
        assert_eq!(results[0], results[1]);
        assert_eq!(results[0].stdout, expected);
    }
}

#[test]
fn batch_exit_without_code_preserves_errorlevel() {
    for (argument, expected) in [("", "missed"), (" 0", "matched")] {
        let mut runbox = Runbox::new(AnalysisLimits::default());
        let script = format!("call :body && echo matched || echo missed\ngoto :eof\n:body\necho other | findstr needle\nexit /b{argument}\n");
        let result = cmd_emulator::CmdEmulator::new()
            .emulate_batch(&script, &mut runbox, 0)
            .unwrap();
        assert_eq!(result.stdout, [expected]);
    }
    let mut runbox = Runbox::new(AnalysisLimits::default());
    let result = cmd_emulator::CmdEmulator::new()
        .emulate("echo other | findstr needle & exit", &mut runbox, 0)
        .unwrap();
    assert_eq!(result.exit_code, 1);
}

#[test]
fn failed_piped_batch_call_restores_inherited_input() {
    let mut emulator = cmd_emulator::CmdEmulator::new();
    let mut limited = Runbox::new(AnalysisLimits {
        max_steps: 20,
        ..AnalysisLimits::default()
    });
    let script = format!(
        "echo needle | call :body\ngoto :eof\n:body\n{}exit /b\n",
        "echo work\n".repeat(50)
    );
    assert!(emulator.emulate_batch(&script, &mut limited, 0).is_err());
    let mut runbox = Runbox::new(AnalysisLimits::default());
    let result = emulator.emulate("findstr needle", &mut runbox, 0).unwrap();
    assert!(result.stdout.is_empty());
}
