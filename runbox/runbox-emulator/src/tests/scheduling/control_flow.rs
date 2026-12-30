use super::*;

#[test]
fn cooperative_bash_if_conditions_yield_between_pipelines() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "if printf A >> /tmp/if-order; printf B >> /tmp/if-order; true; \
             then echo yes; fi; echo done",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox
            .host_mut()
            .read_file("/tmp/if-order", Engine::Runbox, 0),
        Some(b"A".to_vec())
    );
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"yes\ndone\n");
    assert_eq!(
        runbox.host().virtual_file("/tmp/if-order"),
        Some(&b"AB"[..])
    );
}

#[test]
fn cooperative_bash_if_preserves_branch_flow_and_status() {
    for (script, expected, status) in [
        ("if false; then echo wrong; elif echo condition; true; then echo selected; else echo wrong; fi", "condition\nselected\n", 0),
        ("if false; then echo wrong; else echo fallback; fi", "fallback\n", 0),
        ("if false; then echo wrong; fi; echo $?", "0\n", 0),
        ("if true; then false; fi; echo $?", "1\n", 0),
        ("! if false; then echo wrong; fi; echo $?", "1\n", 0),
        ("if exit 7; then echo wrong; fi; echo wrong", "", 7),
        ("for x in a b; do if true; then echo \"$x\"; break; fi; done; echo after", "a\nafter\n", 0),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
            let intent = scheduled_bash(script);
            let result = if scheduled {
                runbox.process_intent(intent).unwrap();
                loop {
                    if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
                        break result;
                    }
                }
            } else {
                runbox.process_request(intent).unwrap().unwrap()
            };
            assert_eq!(result.stdout, expected.as_bytes(), "{script}, scheduled={scheduled}");
            assert_eq!(result.exit_code, status, "{script}, scheduled={scheduled}");
        }
    }
}

#[test]
fn cooperative_if_condition_waits_for_background_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "if true & wait \"$!\"; then echo selected; fi",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    for _ in 0..32 {
        let Some(slice) = runbox.run_next_process_slice().unwrap() else {
            break;
        };
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"selected\n");
    assert!(runbox
        .host()
        .processes()
        .iter()
        .any(|process| process.parent == Some(parent)));
}

#[test]
fn cooperative_bash_case_body_yields_between_pipelines() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "case x in x) printf A >> /tmp/case-order; printf B >> /tmp/case-order;; esac; echo done",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox
            .host_mut()
            .read_file("/tmp/case-order", Engine::Runbox, 0),
        Some(b"A".to_vec())
    );
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"done\n");
    assert_eq!(
        runbox.host().virtual_file("/tmp/case-order"),
        Some(&b"AB"[..])
    );
}

#[test]
fn cooperative_bash_case_preserves_matching_flow_and_status() {
    for (script, expected) in [
        (
            "case ab in a*) echo matched;; *) echo wrong;; esac",
            "matched\n",
        ),
        ("case x in y) echo wrong;; esac; echo $?", "0\n"),
        ("! case x in y) echo wrong;; esac; echo $?", "1\n"),
        (
            "value=before; case x in x) value=after;; esac; echo \"$value\"",
            "after\n",
        ),
        (
            "for x in a b; do case \"$x\" in a) echo first; break;; esac; done; echo after",
            "first\nafter\n",
        ),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
            let intent = scheduled_bash(script);
            let result = if scheduled {
                runbox.process_intent(intent).unwrap();
                loop {
                    if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
                        break result;
                    }
                }
            } else {
                runbox.process_request(intent).unwrap().unwrap()
            };
            assert_eq!(
                result.stdout,
                expected.as_bytes(),
                "{script}, scheduled={scheduled}"
            );
            assert_eq!(result.exit_code, 0, "{script}, scheduled={scheduled}");
        }
    }
}

#[test]
fn cooperative_case_waits_for_background_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "case x in x) true & wait \"$!\"; echo \"$?\";; esac",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    for _ in 0..32 {
        let Some(slice) = runbox.run_next_process_slice().unwrap() else {
            break;
        };
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"0\n");
    assert!(runbox
        .host()
        .processes()
        .iter()
        .any(|process| process.parent == Some(parent)));
}

#[test]
fn cooperative_arithmetic_for_loop_yields_between_iterations() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "for ((i=0; i<2; i++)); do printf \"$i\" >> /tmp/arithmetic-order; done; echo \"$i\"",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox
            .host_mut()
            .read_file("/tmp/arithmetic-order", Engine::Runbox, 0),
        Some(b"0".to_vec())
    );
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"2\n");
    assert_eq!(
        runbox.host().virtual_file("/tmp/arithmetic-order"),
        Some(&b"01"[..])
    );
}

#[test]
fn cooperative_arithmetic_for_loops_preserve_flow_and_limits() {
    for (script, limit, expected, status) in [
        (
            "for ((i=0; i<2; i++)); do echo \"$i\"; continue; done; echo \"$i\"",
            8,
            "0\n1\n2\n",
            0,
        ),
        (
            "for ((i=0; i<2; i++)); do break; done; echo \"$i\"",
            8,
            "0\n",
            0,
        ),
        (
            "for ((i=0; ; i++)); do break; done; echo \"$i\"",
            8,
            "0\n",
            0,
        ),
        (
            "for ((i=9; i<0; i++)); do echo wrong; done; echo \"$i\"",
            8,
            "9\n",
            0,
        ),
        (
            "! for ((i=0; i<0; i++)); do echo wrong; done; echo $?",
            8,
            "1\n",
            0,
        ),
        (
            "for ((i=0; i<2; i++)); do exit 7; done; echo wrong",
            8,
            "",
            7,
        ),
        (
            "for ((i=3; i<5; i++)); do echo wrong; done; echo \"$i\"",
            0,
            "3\n",
            0,
        ),
        ("for ((i=0; i<1; i++)); do true; done; echo wrong", 1, "", 1),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_loop_iterations: limit,
                ..AnalysisLimits::default()
            });
            let intent = scheduled_bash(script);
            let result = if scheduled {
                runbox.process_intent(intent).unwrap();
                loop {
                    if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
                        break result;
                    }
                }
            } else {
                runbox.process_request(intent).unwrap().unwrap()
            };
            assert_eq!(
                result.stdout,
                expected.as_bytes(),
                "{script}, scheduled={scheduled}"
            );
            assert_eq!(result.exit_code, status, "{script}, scheduled={scheduled}");
        }
    }
}

#[test]
fn cooperative_arithmetic_for_waits_for_background_jobs() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "for ((i=0; i<2; i++)); do true & wait \"$!\"; echo \"$i:$?\"; done",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    for _ in 0..64 {
        let Some(slice) = runbox.run_next_process_slice().unwrap() else {
            break;
        };
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"0:0\n1:0\n");
    assert_eq!(
        runbox
            .host()
            .processes()
            .iter()
            .filter(|process| process.parent == Some(parent))
            .count(),
        2
    );
}

#[test]
fn cooperative_bash_while_conditions_yield_between_pipelines() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "while printf A >> /tmp/while-order; printf B >> /tmp/while-order; false; \
             do echo wrong; done; echo done",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox
            .host_mut()
            .read_file("/tmp/while-order", Engine::Runbox, 0),
        Some(b"A".to_vec())
    );
    let result = loop {
        if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
            break result;
        }
    };
    assert_eq!(result.stdout, b"done\n");
    assert_eq!(
        runbox.host().virtual_file("/tmp/while-order"),
        Some(&b"AB"[..])
    );
}

#[test]
fn cooperative_bash_while_and_until_preserve_flow_and_results() {
    for (script, expected, status) in [
        (
            "x=0; while [ \"$x\" -lt 2 ]; do echo \"$x\"; x=$((x + 1)); done",
            "0\n1\n",
            0,
        ),
        (
            "x=0; until [ \"$x\" -ge 2 ]; do x=$((x + 1)); echo \"$x\"; done",
            "1\n2\n",
            0,
        ),
        (
            "x=0; while echo \"c$x\"; [ \"$x\" -lt 2 ]; do echo \"b$x\"; x=$((x + 1)); done",
            "c0\nb0\nc1\nb1\nc2\n",
            0,
        ),
        (
            "x=0; while [ \"$x\" -lt 2 ]; do x=$((x + 1)); continue; echo wrong; done; echo \"$x\"",
            "2\n",
            0,
        ),
        (
            "while true; do echo first; break; done; echo after",
            "first\nafter\n",
            0,
        ),
        ("while true; do exit 7; done; echo wrong", "", 7),
        ("while exit 7; do echo wrong; done; echo wrong", "", 7),
        ("while false; do echo wrong; done; echo $?", "0\n", 0),
        ("! until true; do echo wrong; done; echo $?", "1\n", 0),
        (
            "for x in a b; do while true; do echo \"$x\"; break; done; done",
            "a\nb\n",
            0,
        ),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
            let intent = scheduled_bash(script);
            let result = if scheduled {
                runbox.process_intent(intent).unwrap();
                loop {
                    if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
                        break result;
                    }
                }
            } else {
                runbox.process_request(intent).unwrap().unwrap()
            };
            assert_eq!(
                result.stdout,
                expected.as_bytes(),
                "{script}, scheduled={scheduled}"
            );
            assert_eq!(result.exit_code, status, "{script}, scheduled={scheduled}");
        }
    }
}

#[test]
fn cooperative_while_condition_waits_for_background_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "while true & wait \"$!\"; do echo once; break; done",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    for _ in 0..32 {
        let Some(slice) = runbox.run_next_process_slice().unwrap() else {
            break;
        };
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"once\n");
    assert!(runbox
        .host()
        .processes()
        .iter()
        .any(|process| process.parent == Some(parent)));
}

#[test]
fn cooperative_while_preserves_loop_limits() {
    for (limit, script, expected, status) in [
        (
            0,
            "while true; do echo wrong; done; echo after",
            "after\n",
            0,
        ),
        (
            1,
            "while false; do echo wrong; done; echo after",
            "after\n",
            0,
        ),
        (1, "while true; do break; done; echo after", "after\n", 0),
        (1, "while true; do true; done; echo wrong", "", 1),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_loop_iterations: limit,
                ..AnalysisLimits::default()
            });
            let intent = scheduled_bash(script);
            let result = if scheduled {
                runbox.process_intent(intent).unwrap();
                loop {
                    if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
                        break result;
                    }
                }
            } else {
                runbox.process_request(intent).unwrap().unwrap()
            };
            assert_eq!(
                result.stdout,
                expected.as_bytes(),
                "{script}, scheduled={scheduled}"
            );
            assert_eq!(result.exit_code, status, "{script}, scheduled={scheduled}");
        }
    }
}

#[test]
fn cooperative_bash_for_loop_yields_between_iterations() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "for value in A C; do printf \"$value\" >> /tmp/for-order; done; echo done",
        ))
        .unwrap();
    runbox
        .process_intent(scheduled_bash(
            "printf B >> /tmp/for-order; printf D >> /tmp/for-order",
        ))
        .unwrap();
    let first = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(first.result.is_none());
    assert_eq!(
        runbox
            .host_mut()
            .read_file("/tmp/for-order", Engine::Runbox, 0),
        Some(b"A".to_vec())
    );
    let second = runbox.run_next_process_slice().unwrap().unwrap();
    assert!(second.result.is_none());
    assert_ne!(first.id, second.id);
    assert_eq!(
        runbox.run_next_process_slice().unwrap().unwrap().id,
        first.id
    );
    assert_eq!(
        runbox.run_next_process_slice().unwrap().unwrap().id,
        second.id
    );
    assert_eq!(
        runbox.host().virtual_file("/tmp/for-order"),
        Some(&b"ABCD"[..])
    );
    let completed = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(completed.id, first.id);
    assert_eq!(completed.result.unwrap().stdout, b"done\n");
}

#[test]
fn cooperative_bash_for_loops_preserve_flow_and_results() {
    for (script, expected, status) in [
        (
            "for x in a b; do echo \"$x\"; done; echo \"$x\"",
            "a\nb\nb\n",
            0,
        ),
        (
            "for x in a b; do echo \"$x\"; continue; echo wrong; done",
            "a\nb\n",
            0,
        ),
        (
            "for x in a b; do for y in 1 2; do echo \"$x$y\"; done; done",
            "a1\na2\nb1\nb2\n",
            0,
        ),
        ("set --; for x; do echo wrong; done; echo $?", "0\n", 0),
        ("set --; ! for x; do echo wrong; done; echo $?", "1\n", 0),
        (
            "for x in a b; do echo \"$x\"; break; done; echo after",
            "a\nafter\n",
            0,
        ),
        ("for x in a b; do exit 7; done; echo wrong", "", 7),
        ("! for x in a b; do false; done; echo $?", "0\n", 0),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits::default());
            let intent = scheduled_bash(script);
            let result = if scheduled {
                runbox.process_intent(intent).unwrap();
                loop {
                    if let Some(result) = runbox.run_next_process_slice().unwrap().unwrap().result {
                        break result;
                    }
                }
            } else {
                runbox.process_request(intent).unwrap().unwrap()
            };
            assert_eq!(
                result.stdout,
                expected.as_bytes(),
                "{script}, scheduled={scheduled}"
            );
            assert_eq!(result.exit_code, status, "{script}, scheduled={scheduled}");
        }
    }
}

#[test]
fn cooperative_bash_for_loop_preserves_iteration_limits() {
    for (limit, success) in [(1, false), (2, true)] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_loop_iterations: limit,
            ..AnalysisLimits::default()
        });
        runbox
            .process_intent(scheduled_bash(
                "for x in a b; do printf \"$x\" >> /tmp/loop-limit; done",
            ))
            .unwrap();
        let result = loop {
            match runbox.run_next_process_slice().unwrap() {
                Some(slice) if slice.result.is_some() => break slice.result.unwrap(),
                Some(_) => {}
                None => panic!("loop did not complete"),
            }
        };
        assert_eq!(result.exit_code == 0, success, "limit={limit}");
        assert_eq!(
            runbox.host().virtual_file("/tmp/loop-limit"),
            Some(if success { b"ab".as_slice() } else { b"a" })
        );
    }
}

#[test]
fn cooperative_for_loops_wait_for_background_jobs() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "for x in a b; do true & wait \"$!\"; echo \"$x:$?\"; done",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    for _ in 0..64 {
        let Some(slice) = runbox.run_next_process_slice().unwrap() else {
            break;
        };
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    assert_eq!(result.unwrap().stdout, b"a:0\nb:0\n");
    assert_eq!(
        runbox
            .host()
            .processes()
            .iter()
            .filter(|process| process.parent == Some(parent))
            .count(),
        2
    );
}

#[test]
fn cooperative_for_loop_retains_jobs_between_iterations() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .process_intent(scheduled_bash(
            "for x in a b; do printf \"$x\" >> /tmp/for-jobs & done; wait; cat /tmp/for-jobs",
        ))
        .unwrap();
    let parent = runbox.run_next_process_slice().unwrap().unwrap().id;
    let mut result = None;
    for _ in 0..64 {
        let Some(slice) = runbox.run_next_process_slice().unwrap() else {
            break;
        };
        if slice.id == parent && slice.result.is_some() {
            result = slice.result;
        }
    }
    let mut output = result.unwrap().stdout;
    output.sort_unstable();
    assert_eq!(output, b"ab");
    assert_eq!(
        runbox
            .host()
            .processes()
            .iter()
            .filter(|process| process.parent == Some(parent))
            .count(),
        2
    );
}
