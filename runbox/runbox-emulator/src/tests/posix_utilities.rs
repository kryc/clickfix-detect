use super::*;

fn xattr_name_memory(name: &str) -> usize {
    let mut host = emulator_core::VirtualHost::macos(AnalysisLimits::default());
    host.add_virtual_file("/tmp/file", b"").unwrap();
    host.set_extended_attribute("/tmp/file", name, b"", Engine::Runbox, 0)
        .unwrap();
    host.memory_budget().unwrap().used()
}

#[test]
fn macos_xattr_reports_unmodeled_operations_in_both_execution_modes() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_macos(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/file", b"data")
            .unwrap();
        let intent = ProcessIntent {
            program: "xattr".into(),
            args: vec!["-s".into(), "/tmp/file".into()],
            command_line: "xattr -s /tmp/file".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"unread".to_vec(),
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
        assert_ne!(result.exit_code, 0);
        assert_eq!(result.stdin_consumed, Some(0));
        assert!(result
            .stderr_lines()
            .iter()
            .any(|line| line.contains("not modeled")));
        assert!(runbox.host().snapshot().unsupported_operations > 0);
        assert_eq!(
            runbox.host().virtual_file("/tmp/file"),
            Some(b"data".as_slice())
        );
    }
}

#[test]
fn macos_xattr_follows_symbolic_links_in_both_execution_modes() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_macos(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/file", b"")
            .unwrap();
        runbox
            .host_mut()
            .create_symbolic_link("file", "/tmp/link")
            .unwrap();
        for (args, expected) in [
            (vec!["-w", "user.test", "value", "/tmp/link"], ""),
            (vec!["-p", "user.test", "/tmp/link"], "value\n"),
            (vec!["-d", "user.test", "/tmp/link"], ""),
        ] {
            let intent = ProcessIntent {
                program: "xattr".into(),
                command_line: format!("xattr {}", args.join(" ")),
                args: args.into_iter().map(str::to_owned).collect(),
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
            assert_eq!(result.exit_code, 0);
            assert_eq!(result.stdout, expected.as_bytes());
            assert!(result.stderr.is_empty());
        }
        assert_eq!(
            runbox
                .host_mut()
                .read_extended_attribute("/tmp/file", "user.test")
                .unwrap(),
            None
        );
    }
}

#[test]
fn macos_recursive_xattr_applies_to_links_without_descending_through_them() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_macos(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_directory("/tmp/tree")
            .unwrap();
        runbox
            .host_mut()
            .add_virtual_file("/tmp/outside/file", b"data")
            .unwrap();
        runbox
            .host_mut()
            .create_symbolic_link("../outside", "/tmp/tree/link")
            .unwrap();
        let args = ["-wr", "user.test", "value", "/tmp/tree"];
        let intent = ProcessIntent {
            program: "xattr".into(),
            args: args.iter().map(|arg| (*arg).into()).collect(),
            command_line: format!("xattr {}", args.join(" ")),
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
        assert_eq!(result.exit_code, 0, "{:?}", result.stderr_lines());
        for path in ["/tmp/tree", "/tmp/outside"] {
            assert_eq!(
                runbox
                    .host_mut()
                    .read_extended_attribute(path, "user.test")
                    .unwrap(),
                Some(b"value".to_vec()),
                "{path}"
            );
        }
        assert_eq!(
            runbox
                .host_mut()
                .read_extended_attribute("/tmp/outside/file", "user.test")
                .unwrap(),
            None
        );
    }
}

#[test]
fn macos_recursive_xattr_follows_directory_link_roots_only_with_trailing_slash() {
    for (path, reaches_file) in [("/tmp/link", false), ("/tmp/link/", true)] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_macos(AnalysisLimits::default());
            runbox
                .host_mut()
                .add_virtual_file("/tmp/tree/file", b"data")
                .unwrap();
            runbox
                .host_mut()
                .create_symbolic_link("tree", "/tmp/link")
                .unwrap();
            let args = ["-wr", "user.test", "value", path];
            let intent = ProcessIntent {
                program: "xattr".into(),
                args: args.iter().map(|arg| (*arg).into()).collect(),
                command_line: format!("xattr {}", args.join(" ")),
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
            assert_eq!(result.exit_code, 0, "{path}: {:?}", result.stderr_lines());
            assert_eq!(
                runbox
                    .host_mut()
                    .read_extended_attribute("/tmp/tree", "user.test")
                    .unwrap(),
                Some(b"value".to_vec())
            );
            assert_eq!(
                runbox
                    .host_mut()
                    .read_extended_attribute("/tmp/tree/file", "user.test")
                    .unwrap()
                    .is_some(),
                reaches_file,
                "{path}"
            );
        }
    }
}

#[test]
fn macos_recursive_xattr_resolves_intermediate_links_and_preserves_display_paths() {
    let mut runbox = Runbox::new_macos(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/tree/sub/file", b"data")
        .unwrap();
    runbox
        .host_mut()
        .create_symbolic_link("tree", "/tmp/link")
        .unwrap();
    for path in ["/tmp/tree/sub", "/tmp/tree/sub/file"] {
        runbox
            .host_mut()
            .set_extended_attribute(path, "user.test", b"value", Engine::Runbox, 0)
            .unwrap();
    }
    let args = ["-pr", "user.test", "/tmp/link/sub"];
    let result = runbox
        .process_request(ProcessIntent {
            program: "xattr".into(),
            args: args.iter().map(|arg| (*arg).into()).collect(),
            command_line: format!("xattr {}", args.join(" ")),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.exit_code, 0, "{:?}", result.stderr_lines());
    assert_eq!(
        result.stdout_lines(),
        ["/tmp/link/sub/file: value", "/tmp/link/sub: value"]
    );
}

#[test]
fn macos_recursive_xattr_does_not_skip_missing_parent_components() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_macos(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/tree/file", b"")
            .unwrap();
        let intent = ProcessIntent {
            program: "xattr".into(),
            args: vec![
                "-wr".into(),
                "user.test".into(),
                "value".into(),
                "/tmp/missing/../tree".into(),
            ],
            command_line: "xattr -wr user.test value /tmp/missing/../tree".into(),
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
        assert_ne!(result.exit_code, 0);
        for path in ["/tmp/tree", "/tmp/tree/file"] {
            assert!(runbox
                .host_mut()
                .read_extended_attribute(path, "user.test")
                .unwrap()
                .is_none());
        }
    }
}

#[test]
fn macos_xattr_recursive_writes_stay_inside_the_requested_tree() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_macos(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/tree/file", b"")
            .unwrap();
        runbox
            .host_mut()
            .add_virtual_file("/tmp/tree/child/file", b"")
            .unwrap();
        runbox
            .host_mut()
            .add_virtual_file("/tmp/tree-other/file", b"")
            .unwrap();
        let intent = ProcessIntent {
            program: "xattr".into(),
            args: vec![
                "-wr".into(),
                "user.test".into(),
                "value".into(),
                "tree".into(),
            ],
            command_line: "xattr -wr user.test value tree".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"unread".to_vec(),
            current_directory: "/tmp".into(),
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
        assert_eq!(result.exit_code, 0);
        assert_eq!(result.stdin_consumed, Some(0));
        for path in [
            "/tmp/tree",
            "/tmp/tree/file",
            "/tmp/tree/child",
            "/tmp/tree/child/file",
        ] {
            assert_eq!(
                runbox
                    .host_mut()
                    .read_extended_attribute(path, "user.test")
                    .unwrap(),
                Some(b"value".to_vec()),
                "{path}"
            );
        }
        assert_eq!(
            runbox
                .host_mut()
                .read_extended_attribute("/tmp/tree-other/file", "user.test")
                .unwrap(),
            None
        );
    }
}

#[test]
fn macos_xattr_recursive_enumeration_counts_only_immediate_children() {
    let mut runbox = Runbox::new_macos(AnalysisLimits::default());
    for path in ["/tmp/tree/a", "/tmp/tree/child/b", "/tmp/tree-sibling/c"] {
        runbox.host_mut().add_virtual_file(path, b"").unwrap();
    }
    let result = runbox
        .process_request(ProcessIntent {
            program: "xattr".into(),
            args: vec!["-r".into(), "/tmp/tree".into()],
            command_line: "xattr -r /tmp/tree".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.exit_code, 0);
    let snapshot = runbox.host().snapshot();
    let files = snapshot
        .trace
        .iter()
        .find(|event| event.message == "listed virtual files under /tmp/tree")
        .unwrap();
    assert_eq!(files.data.get("count").map(String::as_str), Some("1"));
    let directories = snapshot
        .trace
        .iter()
        .find(|event| event.message == "listed virtual directories under /tmp/tree")
        .unwrap();
    assert_eq!(directories.data.get("count").map(String::as_str), Some("1"));
}

#[test]
fn macos_xattr_recursive_write_respects_directory_access() {
    let mut runbox = Runbox::new_macos(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/tree/hidden/file", b"")
        .unwrap();
    runbox
        .host_mut()
        .set_virtual_directory_mode("/tmp/tree/hidden", 0o300)
        .unwrap();
    let result = runbox
        .process_request(ProcessIntent {
            program: "xattr".into(),
            args: vec![
                "-wr".into(),
                "user.test".into(),
                "value".into(),
                "/tmp/tree".into(),
            ],
            command_line: "xattr -wr user.test value /tmp/tree".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.exit_code, 1);
    assert!(result
        .stderr_lines()
        .iter()
        .any(|line| line.contains("access denied")));
    runbox
        .host_mut()
        .set_virtual_directory_mode("/tmp/tree/hidden", 0o700)
        .unwrap();
    assert_eq!(
        runbox
            .host_mut()
            .read_extended_attribute("/tmp/tree/hidden", "user.test")
            .unwrap(),
        Some(b"value".to_vec())
    );
    assert_eq!(
        runbox
            .host_mut()
            .read_extended_attribute("/tmp/tree/hidden/file", "user.test")
            .unwrap(),
        None
    );
}

#[test]
fn macos_xattr_recursive_write_respects_shared_memory_budget() {
    let mut runbox = Runbox::new_macos(AnalysisLimits {
        max_accounted_memory_bytes: Some(0),
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file("/tmp/tree/file", b"")
        .unwrap();
    let result = runbox.process_request(ProcessIntent {
        program: "xattr".into(),
        args: vec![
            "-wr".into(),
            "user.test".into(),
            "value".into(),
            "/tmp/tree".into(),
        ],
        command_line: "xattr -wr user.test value /tmp/tree".into(),
        origin: "test".into(),
        depth: 0,
        stdin: Vec::new(),
        current_directory: "/".into(),
        causes: Vec::new(),
    });
    assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
    assert!(runbox.host().snapshot().limits_reached > 0);
    assert!(runbox
        .host()
        .list_extended_attributes("/tmp/tree")
        .unwrap()
        .unwrap()
        .is_empty());
}

#[test]
fn macos_xattr_recursive_hex_write_preserves_binary_bytes() {
    let mut runbox = Runbox::new_macos(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/tree/file", b"")
        .unwrap();
    let result = runbox
        .process_request(ProcessIntent {
            program: "xattr".into(),
            args: vec![
                "-wrx".into(),
                "binary".into(),
                "00ff".into(),
                "/tmp/tree".into(),
            ],
            command_line: "xattr -wrx binary 00ff /tmp/tree".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.exit_code, 0);
    for path in ["/tmp/tree", "/tmp/tree/file"] {
        assert_eq!(
            runbox
                .host_mut()
                .read_extended_attribute(path, "binary")
                .unwrap(),
            Some(b"\0\xff".to_vec())
        );
    }
}

#[test]
fn macos_xattr_recursive_delete_and_clear_preserve_other_trees() {
    for (option, clear, scheduled) in [
        ("-rd", false, false),
        ("-rd", false, true),
        ("-rc", true, false),
        ("-rc", true, true),
    ] {
        let mut runbox = Runbox::new_macos(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/tree/file", b"")
            .unwrap();
        runbox
            .host_mut()
            .add_virtual_file("/tmp/tree-other/file", b"")
            .unwrap();
        for path in ["/tmp/tree", "/tmp/tree/file", "/tmp/tree-other/file"] {
            runbox
                .host_mut()
                .set_extended_attribute(path, "a", b"one", Engine::Runbox, 0)
                .unwrap();
            runbox
                .host_mut()
                .set_extended_attribute(path, "b", b"two", Engine::Runbox, 0)
                .unwrap();
        }
        let args = if clear {
            vec![option.into(), "/tmp/tree".into()]
        } else {
            vec![option.into(), "a".into(), "/tmp/tree".into()]
        };
        let intent = ProcessIntent {
            program: "xattr".into(),
            args,
            command_line: format!("xattr {option} /tmp/tree"),
            origin: "test".into(),
            depth: 0,
            stdin: b"unread".to_vec(),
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
        assert_eq!(result.exit_code, 0, "{option}");
        assert_eq!(result.stdin_consumed, Some(0));
        for path in ["/tmp/tree", "/tmp/tree/file"] {
            assert_eq!(
                runbox
                    .host_mut()
                    .read_extended_attribute(path, "a")
                    .unwrap(),
                None
            );
            assert_eq!(
                runbox
                    .host_mut()
                    .read_extended_attribute(path, "b")
                    .unwrap(),
                if clear { None } else { Some(b"two".to_vec()) }
            );
        }
        assert_eq!(
            runbox
                .host_mut()
                .read_extended_attribute("/tmp/tree-other/file", "a")
                .unwrap(),
            Some(b"one".to_vec())
        );
    }
}

#[test]
fn macos_xattr_recursive_list_and_print_include_each_path() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_macos(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/tree/file", b"")
            .unwrap();
        runbox
            .host_mut()
            .set_extended_attribute("/tmp/tree", "user.x", b"A", Engine::Runbox, 0)
            .unwrap();
        runbox
            .host_mut()
            .set_extended_attribute("/tmp/tree/file", "user.x", b"\0\xff", Engine::Runbox, 0)
            .unwrap();
        for (args, stdout) in [
            (vec!["-r", "tree"], "tree/file: user.x\ntree: user.x\n"),
            (
                vec!["-prx", "user.x", "tree"],
                "tree/file: \n00 FF \ntree: \n41 \n",
            ),
        ] {
            let intent = ProcessIntent {
                program: "xattr".into(),
                args: args.iter().map(|arg| (*arg).into()).collect(),
                command_line: format!("xattr {}", args.join(" ")),
                origin: "test".into(),
                depth: 0,
                stdin: b"unread".to_vec(),
                current_directory: "/tmp".into(),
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
            assert_eq!(result.exit_code, 0, "{args:?}");
            assert_eq!(result.stdout, stdout.as_bytes(), "{args:?}");
            assert_eq!(result.stdin_consumed, Some(0));
        }
    }
}

#[test]
fn macos_xattr_recursive_print_reports_missing_values_without_losing_output() {
    let mut runbox = Runbox::new_macos(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/tree/file", b"")
        .unwrap();
    runbox
        .host_mut()
        .set_extended_attribute("/tmp/tree/file", "x", b"\0\xff", Engine::Runbox, 0)
        .unwrap();
    let result = runbox
        .process_request(ProcessIntent {
            program: "xattr".into(),
            args: vec!["-pr".into(), "x".into(), "tree".into()],
            command_line: "xattr -pr x tree".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.exit_code, 1);
    assert_eq!(result.stdout, b"tree/file: \0\xff\n");
    assert!(result
        .stderr_lines()
        .iter()
        .any(|line| line.contains("/tmp/tree")));
}

#[test]
fn macos_xattr_recursive_output_obeys_byte_limit() {
    let expected = b"tree/file: x\ntree: x\n";
    for (limit, succeeds, scheduled) in [
        (expected.len() - 1, false, false),
        (expected.len(), true, false),
        (expected.len() - 1, false, true),
        (expected.len(), true, true),
    ] {
        let mut runbox = Runbox::new_macos(AnalysisLimits {
            max_total_artifact_bytes: limit,
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file("/tmp/tree/file", b"")
            .unwrap();
        for path in ["/tmp/tree", "/tmp/tree/file"] {
            runbox
                .host_mut()
                .set_extended_attribute(path, "x", b"v", Engine::Runbox, 0)
                .unwrap();
        }
        let intent = ProcessIntent {
            program: "xattr".into(),
            args: vec!["-r".into(), "tree".into()],
            command_line: "xattr -r tree".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        };
        if scheduled {
            runbox.process_intent(intent).unwrap();
            let result = runbox.run_next_process_slice();
            if succeeds {
                assert_eq!(result.unwrap().unwrap().result.unwrap().stdout, expected);
            } else {
                assert!(matches!(
                    result,
                    Err(RunboxError::Host(emulator_core::HostError::OutputLimit))
                ));
            }
        } else {
            let result = runbox.process_request(intent);
            if succeeds {
                assert_eq!(result.unwrap().unwrap().stdout, expected);
            } else {
                assert!(matches!(result, Err(emulator_core::HostError::OutputLimit)));
            }
        }
        if !succeeds {
            assert!(runbox.host().snapshot().limits_reached > 0);
        }
    }
}

#[test]
fn macos_xattr_single_path_output_obeys_byte_limit() {
    for (args, expected) in [
        (vec!["file"], &b"longname\n"[..]),
        (vec!["-px", "longname", "file"], &b"00 01 02 03 \n"[..]),
    ] {
        for limit in [expected.len() - 1, expected.len()] {
            for scheduled in [false, true] {
                let mut runbox = Runbox::new_macos(AnalysisLimits {
                    max_total_artifact_bytes: limit,
                    ..AnalysisLimits::default()
                });
                runbox
                    .host_mut()
                    .add_virtual_file("/tmp/file", b"")
                    .unwrap();
                runbox
                    .host_mut()
                    .set_extended_attribute(
                        "/tmp/file",
                        "longname",
                        b"\0\x01\x02\x03",
                        Engine::Runbox,
                        0,
                    )
                    .unwrap();
                let intent = ProcessIntent {
                    program: "xattr".into(),
                    args: args.iter().map(|arg| (*arg).into()).collect(),
                    command_line: format!("xattr {}", args.join(" ")),
                    origin: "test".into(),
                    depth: 0,
                    stdin: Vec::new(),
                    current_directory: "/tmp".into(),
                    causes: Vec::new(),
                };
                if scheduled {
                    runbox.process_intent(intent).unwrap();
                    let result = runbox.run_next_process_slice();
                    if limit == expected.len() {
                        assert_eq!(result.unwrap().unwrap().result.unwrap().stdout, expected);
                    } else {
                        assert!(matches!(
                            result,
                            Err(RunboxError::Host(emulator_core::HostError::OutputLimit))
                        ));
                    }
                } else {
                    let result = runbox.process_request(intent);
                    if limit == expected.len() {
                        assert_eq!(result.unwrap().unwrap().stdout, expected);
                    } else {
                        assert!(matches!(result, Err(emulator_core::HostError::OutputLimit)));
                    }
                }
            }
        }
    }
}

#[test]
fn macos_xattr_single_path_read_propagates_memory_limit() {
    for args in [vec!["/tmp/file"], vec!["-p", "x", "/tmp/file"]] {
        let mut runbox = Runbox::new_macos(AnalysisLimits {
            max_accounted_memory_bytes: Some(xattr_name_memory("x") + 3),
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file("/tmp/file", b"")
            .unwrap();
        runbox
            .host_mut()
            .set_extended_attribute("/tmp/file", "x", b"abcd", Engine::Runbox, 0)
            .unwrap();
        let result = runbox.process_request(ProcessIntent {
            program: "xattr".into(),
            args: args.iter().map(|arg| (*arg).into()).collect(),
            command_line: format!("xattr {}", args.join(" ")),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        });
        assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
    }
}

#[test]
fn macos_xattr_errors_obey_output_and_memory_limits() {
    let error = b"xattr: missing: file or attribute not found\n";
    for (limit, memory, succeeds) in [
        (error.len() - 1, None, false),
        (error.len(), None, true),
        (error.len(), Some(0), false),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new_macos(AnalysisLimits {
                max_total_artifact_bytes: limit,
                max_accounted_memory_bytes: memory,
                ..AnalysisLimits::default()
            });
            let intent = ProcessIntent {
                program: "xattr".into(),
                args: vec!["missing".into()],
                command_line: "xattr missing".into(),
                origin: "test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: "/tmp".into(),
                causes: Vec::new(),
            };
            if scheduled {
                runbox.process_intent(intent).unwrap();
                let result = runbox.run_next_process_slice();
                if succeeds {
                    assert_eq!(result.unwrap().unwrap().result.unwrap().stderr, error);
                } else if memory.is_some() {
                    assert!(matches!(
                        result,
                        Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
                    ));
                } else {
                    assert!(matches!(
                        result,
                        Err(RunboxError::Host(emulator_core::HostError::OutputLimit))
                    ));
                }
            } else {
                let result = runbox.process_request(intent);
                if succeeds {
                    assert_eq!(result.unwrap().unwrap().stderr, error);
                } else if memory.is_some() {
                    assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
                } else {
                    assert!(matches!(result, Err(emulator_core::HostError::OutputLimit)));
                }
            }
        }
    }
}

#[test]
fn macos_xattr_clear_accounts_attribute_name_staging() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_macos(AnalysisLimits {
            max_accounted_memory_bytes: Some(xattr_name_memory("long-attribute-name")),
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file("/tmp/file", b"")
            .unwrap();
        runbox
            .host_mut()
            .set_extended_attribute("/tmp/file", "long-attribute-name", b"", Engine::Runbox, 0)
            .unwrap();
        let intent = ProcessIntent {
            program: "xattr".into(),
            args: vec!["-c".into(), "/tmp/file".into()],
            command_line: "xattr -c /tmp/file".into(),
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
        assert_eq!(
            runbox
                .host()
                .list_extended_attributes("/tmp/file")
                .unwrap()
                .unwrap(),
            ["long-attribute-name"]
        );
    }
}

#[test]
fn macos_xattr_multiple_errors_obey_output_limit() {
    let expected =
        b"xattr: /tmp/a: file or attribute not found\nxattr: /tmp/b: file or attribute not found\n";
    for (limit, succeeds) in [(expected.len() - 1, false), (expected.len(), true)] {
        let mut runbox = Runbox::new_macos(AnalysisLimits {
            max_total_artifact_bytes: limit,
            ..AnalysisLimits::default()
        });
        let result = runbox.process_request(ProcessIntent {
            program: "xattr".into(),
            args: vec!["a".into(), "b".into()],
            command_line: "xattr a b".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        });
        if succeeds {
            let result = result.unwrap().unwrap();
            assert_eq!(result.stderr, expected);
            assert_eq!(result.exit_code, 1);
        } else {
            assert!(matches!(result, Err(emulator_core::HostError::OutputLimit)));
        }
    }
}

#[test]
fn macos_xattr_write_respects_retained_name_memory_in_both_execution_modes() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_macos(AnalysisLimits {
            max_accounted_memory_bytes: Some(0),
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file("/tmp/file", b"")
            .unwrap();
        let intent = ProcessIntent {
            program: "xattr".into(),
            args: vec![
                "-w".into(),
                "name".into(),
                String::new(),
                "/tmp/file".into(),
            ],
            command_line: "xattr -w name '' /tmp/file".into(),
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
        assert!(runbox
            .host()
            .list_extended_attributes("/tmp/file")
            .unwrap()
            .unwrap()
            .is_empty());
    }
}

#[test]
fn macos_xattr_long_output_matches_native_formats() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_macos(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/file", b"")
            .unwrap();
        runbox
            .host_mut()
            .set_extended_attribute("/tmp/file", "user.x", b"A\0\xff", Engine::Runbox, 0)
            .unwrap();
        let hex = format!(
            "user.x:\n00000000  41 00 FF {} |A..|\n00000003\n",
            " ".repeat(39)
        );
        for (args, expected) in [
            (vec!["-l", "file"], "user.x: A\n".to_owned()),
            (vec!["-pl", "user.x", "file"], "user.x: A\n".to_owned()),
            (
                vec!["-plv", "user.x", "file"],
                "file: user.x: A\n".to_owned(),
            ),
            (vec!["-plx", "user.x", "file"], hex.clone()),
            (vec!["-lx", "file"], hex),
        ] {
            let intent = ProcessIntent {
                program: "xattr".into(),
                args: args.iter().map(|arg| (*arg).into()).collect(),
                command_line: format!("xattr {}", args.join(" ")),
                origin: "test".into(),
                depth: 0,
                stdin: b"unread".to_vec(),
                current_directory: "/tmp".into(),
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
            assert_eq!(result.exit_code, 0, "{args:?}");
            assert_eq!(result.stdout, expected.as_bytes(), "{args:?}");
            assert_eq!(result.stdin_consumed, Some(0));
        }

        for (value, expected) in [
            (&b""[..], "x:\n00000000\n".to_owned()),
            (
                &b"AAAAAAAAAAAAAAAAA"[..],
                format!(
                    "x:\n00000000  {} |AAAAAAAAAAAAAAAA|\n00000010  41 {} |A|\n00000011\n",
                    "41 ".repeat(16),
                    " ".repeat(45)
                ),
            ),
        ] {
            runbox
                .host_mut()
                .set_extended_attribute("/tmp/file", "x", value, Engine::Runbox, 0)
                .unwrap();
            let intent = ProcessIntent {
                program: "xattr".into(),
                args: vec!["-plx".into(), "x".into(), "file".into()],
                command_line: "xattr -plx x file".into(),
                origin: "test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: "/tmp".into(),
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
            assert_eq!(result.stdout, expected.as_bytes());
        }
    }
}

#[test]
fn macos_xattr_long_output_handles_multiple_paths_and_limits() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_macos(AnalysisLimits::default());
        for path in ["/tmp/tree/a", "/tmp/tree/b"] {
            runbox.host_mut().add_virtual_file(path, b"").unwrap();
            runbox
                .host_mut()
                .set_extended_attribute(path, "x", b"v", Engine::Runbox, 0)
                .unwrap();
        }
        let intent = ProcessIntent {
            program: "xattr".into(),
            args: vec!["-lr".into(), "tree".into()],
            command_line: "xattr -lr tree".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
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
        assert_eq!(result.stdout, b"tree/a: x: v\ntree/b: x: v\n");
        assert_eq!(result.exit_code, 0);
    }

    for limit in [4, 5] {
        let mut runbox = Runbox::new_macos(AnalysisLimits {
            max_total_artifact_bytes: limit,
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file("/tmp/file", b"")
            .unwrap();
        runbox
            .host_mut()
            .set_extended_attribute("/tmp/file", "x", b"v", Engine::Runbox, 0)
            .unwrap();
        let intent = ProcessIntent {
            program: "xattr".into(),
            args: vec!["-pl".into(), "x".into(), "/tmp/file".into()],
            command_line: "xattr -pl x /tmp/file".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        };
        let result = runbox.process_request(intent);
        if limit == 4 {
            assert!(matches!(result, Err(emulator_core::HostError::OutputLimit)));
        } else {
            assert_eq!(result.unwrap().unwrap().stdout, b"x: v\n");
        }
    }

    for limit in [10, 11] {
        let retained = xattr_name_memory("x");
        let mut runbox = Runbox::new_macos(AnalysisLimits {
            max_accounted_memory_bytes: Some(retained + limit),
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file("/tmp/file", b"")
            .unwrap();
        runbox
            .host_mut()
            .set_extended_attribute("/tmp/file", "x", b"v", Engine::Runbox, 0)
            .unwrap();
        let intent = ProcessIntent {
            program: "xattr".into(),
            args: vec!["-pl".into(), "x".into(), "/tmp/file".into()],
            command_line: "xattr -pl x /tmp/file".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        };
        let result = runbox.process_request(intent);
        if limit == 10 {
            assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
        } else {
            assert_eq!(result.unwrap().unwrap().stdout, b"x: v\n");
        }
        assert_eq!(runbox.host().memory_budget().unwrap().used(), retained);
    }
}

#[test]
fn macos_xattr_verbose_prefixes_single_path_output() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_macos(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/file", b"")
            .unwrap();
        runbox
            .host_mut()
            .set_extended_attribute("/tmp/file", "user.x", b"A", Engine::Runbox, 0)
            .unwrap();
        for (args, expected) in [
            (vec!["-v", "file"], "file: user.x\n"),
            (vec!["-pv", "user.x", "file"], "file: A\n"),
            (vec!["-vpx", "user.x", "file"], "file: \n41 \n"),
        ] {
            let intent = ProcessIntent {
                program: "xattr".into(),
                args: args.iter().map(|arg| (*arg).into()).collect(),
                command_line: format!("xattr {}", args.join(" ")),
                origin: "test".into(),
                depth: 0,
                stdin: b"unread".to_vec(),
                current_directory: "/tmp".into(),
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
            assert_eq!(result.exit_code, 0);
            assert_eq!(result.stdout, expected.as_bytes());
            assert_eq!(result.stdin_consumed, Some(0));
        }
    }
}

#[test]
fn macos_xattr_verbose_print_needs_no_traversal_stack() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_macos(AnalysisLimits {
            max_accounted_memory_bytes: Some(xattr_name_memory("x") + 17),
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file("/tmp/file", b"")
            .unwrap();
        runbox
            .host_mut()
            .set_extended_attribute("/tmp/file", "x", b"A", Engine::Runbox, 0)
            .unwrap();
        let intent = ProcessIntent {
            program: "xattr".into(),
            args: vec!["-pv".into(), "x".into(), "file".into()],
            command_line: "xattr -pv x file".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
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
        assert_eq!(result.stdout, b"file: A\n");
    }
}

#[test]
fn macos_xattr_verbose_write_does_not_require_traversal_memory() {
    let mut runbox = Runbox::new_macos(AnalysisLimits {
        max_accounted_memory_bytes: Some(xattr_name_memory("user.x")),
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file("/tmp/file", b"")
        .unwrap();
    let result = runbox
        .process_request(ProcessIntent {
            program: "xattr".into(),
            args: vec![
                "-wv".into(),
                "user.x".into(),
                String::new(),
                "/tmp/file".into(),
            ],
            command_line: "xattr -wv user.x '' /tmp/file".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        runbox
            .host()
            .list_extended_attributes("/tmp/file")
            .unwrap()
            .unwrap(),
        ["user.x"]
    );
}

#[test]
fn macos_xattr_multiple_paths_preserve_output_and_continue_after_errors() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_macos(AnalysisLimits::default());
        runbox.host_mut().add_virtual_file("/tmp/a", b"").unwrap();
        runbox.host_mut().add_virtual_file("/tmp/b", b"").unwrap();
        for (args, stdout, code) in [
            (vec!["-w", "user.x", "value", "a", "missing", "b"], "", 1),
            (vec!["-p", "user.x", "a", "b"], "a: value\nb: value\n", 0),
            (vec!["a", "b"], "a: user.x\nb: user.x\n", 0),
            (vec!["-d", "user.x", "a", "b"], "", 0),
        ] {
            let intent = ProcessIntent {
                program: "xattr".into(),
                args: args.iter().map(|arg| (*arg).into()).collect(),
                command_line: format!("xattr {}", args.join(" ")),
                origin: "test".into(),
                depth: 0,
                stdin: b"unread".to_vec(),
                current_directory: "/tmp".into(),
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
            assert_eq!(result.exit_code, code, "{args:?}");
            assert_eq!(result.stdout, stdout.as_bytes(), "{args:?}");
            assert_eq!(result.stdin_consumed, Some(0));
        }
    }
}

#[test]
fn macos_xattr_round_trips_attributes_on_files_and_directories() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_macos(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/file", b"data")
            .unwrap();
        runbox
            .host_mut()
            .create_hard_link("/tmp/file", "/tmp/alias")
            .unwrap();
        for (args, expected, code) in [
            (vec!["-w", "user.example", "hello", "/tmp/file"], "", 0),
            (vec!["-p", "user.example", "/tmp/alias"], "hello\n", 0),
            (vec!["/tmp/file"], "user.example\n", 0),
            (vec!["-d", "user.example", "/tmp/alias"], "", 0),
            (vec!["-p", "user.example", "/tmp/file"], "", 1),
            (vec!["-w", "user.example", "directory", "/tmp"], "", 0),
            (vec!["-p", "user.example", "/tmp"], "directory\n", 0),
            (vec!["-c", "/tmp"], "", 0),
            (vec!["/tmp"], "", 0),
        ] {
            let intent = ProcessIntent {
                program: "xattr".into(),
                args: args.iter().map(|arg| (*arg).into()).collect(),
                command_line: format!("xattr {}", args.join(" ")),
                origin: "test".into(),
                depth: 0,
                stdin: b"unread".to_vec(),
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
            assert_eq!(result.exit_code, code, "{args:?}");
            assert_eq!(result.stdout, expected.as_bytes(), "{args:?}");
            assert_eq!(result.stdin_consumed, Some(0), "{args:?}");
        }
    }
}

#[test]
fn macos_xattr_print_preserves_binary_attribute_bytes() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_macos(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/file", b"")
            .unwrap();
        runbox
            .host_mut()
            .set_extended_attribute("/tmp/file", "binary", b"\0\xff\n", Engine::Runbox, 0)
            .unwrap();
        let intent = ProcessIntent {
            program: "xattr".into(),
            args: vec!["-p".into(), "binary".into(), "file".into()],
            command_line: "xattr -p binary file".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"unread".to_vec(),
            current_directory: "/tmp".into(),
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
        assert_eq!(result.exit_code, 0);
        assert_eq!(result.stdout, b"\0\xff\n\n");
        assert_eq!(result.stdin_consumed, Some(0));
    }
}

#[test]
fn macos_xattr_hex_round_trips_binary_values() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_macos(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/file", b"")
            .unwrap();
        for (args, stdout, exit_code) in [
            (vec!["-wx", "binary", "00 ff 41 0a", "file"], "", 0),
            (vec!["-px", "binary", "file"], "00 FF 41 0A \n", 0),
            (vec!["-x", "-w", "binary", "41GG", "file"], "", 1),
            (vec!["-x", "-p", "binary", "file"], "00 FF 41 0A \n", 0),
            (
                vec![
                    "-wx",
                    "binary",
                    "000102030405060708090a0b0c0d0e0f10111213",
                    "file",
                ],
                "",
                0,
            ),
            (
                vec!["-px", "binary", "file"],
                "00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F \n10 11 12 13 \n",
                0,
            ),
            (vec!["-wx", "binary", "", "file"], "", 0),
            (vec!["-px", "binary", "file"], "", 0),
        ] {
            let intent = ProcessIntent {
                program: "xattr".into(),
                args: args.iter().map(|arg| (*arg).into()).collect(),
                command_line: format!("xattr {}", args.join(" ")),
                origin: "test".into(),
                depth: 0,
                stdin: b"unread".to_vec(),
                current_directory: "/tmp".into(),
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
            assert_eq!(result.exit_code, exit_code, "{args:?}");
            assert_eq!(result.stdout, stdout.as_bytes(), "{args:?}");
            assert_eq!(result.stdin_consumed, Some(0), "{args:?}");
        }
    }
}

#[test]
fn macos_xattr_hex_conversion_respects_shared_memory_budget() {
    let mut runbox = Runbox::new_macos(AnalysisLimits {
        max_accounted_memory_bytes: Some(3),
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file("/tmp/file", b"")
        .unwrap();
    let intent = ProcessIntent {
        program: "xattr".into(),
        args: vec![
            "-wx".into(),
            "binary".into(),
            "00010203".into(),
            "/tmp/file".into(),
        ],
        command_line: "xattr -wx binary 00010203 /tmp/file".into(),
        origin: "test".into(),
        depth: 0,
        stdin: Vec::new(),
        current_directory: "/".into(),
        causes: Vec::new(),
    };
    assert!(matches!(
        runbox.process_request(intent),
        Err(emulator_core::HostError::MemoryLimit)
    ));
    assert!(runbox.host().snapshot().limits_reached > 0);
    assert!(runbox
        .host()
        .list_extended_attributes("/tmp/file")
        .unwrap()
        .unwrap()
        .is_empty());
}

#[test]
fn macos_xattr_hex_output_respects_shared_memory_budget() {
    for (limit, succeeds) in [(29, false), (30, true)] {
        let mut runbox = Runbox::new_macos(AnalysisLimits {
            max_accounted_memory_bytes: Some(xattr_name_memory("binary") + limit),
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file("/tmp/file", b"")
            .unwrap();
        runbox
            .host_mut()
            .set_extended_attribute("/tmp/file", "binary", b"\0\x01\x02\x03", Engine::Runbox, 0)
            .unwrap();
        let intent = ProcessIntent {
            program: "xattr".into(),
            args: vec!["-px".into(), "binary".into(), "/tmp/file".into()],
            command_line: "xattr -px binary /tmp/file".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        };
        let result = runbox.process_request(intent);
        if succeeds {
            assert_eq!(result.unwrap().unwrap().stdout, b"00 01 02 03 \n");
        } else {
            assert!(matches!(result, Err(emulator_core::HostError::MemoryLimit)));
            assert!(runbox.host().snapshot().limits_reached > 0);
        }
    }
}

#[test]
fn posix_utilities_distinguish_unreadable_file_operands() {
    for (mut runbox, program) in [
        (Runbox::new_linux(AnalysisLimits::default()), "base64"),
        (Runbox::new_macos(AnalysisLimits::default()), "base64"),
        (Runbox::new_linux(AnalysisLimits::default()), "crontab"),
    ] {
        runbox
            .host_mut()
            .add_virtual_file("/tmp/secret", b"private")
            .unwrap();
        runbox
            .host_mut()
            .set_virtual_file_mode("/tmp/secret", 0o000)
            .unwrap();
        let result = runbox
            .process_request(ProcessIntent {
                program: program.into(),
                args: vec!["secret".into()],
                command_line: format!("{program} secret"),
                origin: "test".into(),
                depth: 0,
                stdin: b"unread".to_vec(),
                current_directory: "/tmp".into(),
                causes: Vec::new(),
            })
            .unwrap()
            .unwrap();
        assert_eq!(result.exit_code, 1, "{program}");
        assert_eq!(result.stdin_consumed, Some(0), "{program}");
        assert!(result.stdout.is_empty(), "{program}");
        assert!(
            result
                .stderr_lines()
                .iter()
                .any(|line| line.contains("Permission denied")),
            "{program}: {:?}",
            result.stderr_lines()
        );
        assert!(runbox.host().snapshot().artifacts.is_empty());
    }
}

#[test]
fn posix_base64_missing_file_fails_without_reading_stdin() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec![
                "-c".into(),
                "/usr/bin/base64 /tmp/nope || echo failed; /usr/bin/base64".into(),
            ],
            command_line: "bash -c missing-base64-file".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"xyz".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout_lines(), ["failed", "eHl6"]);
    assert!(result
        .stderr_lines()
        .iter()
        .any(|line| line.contains("/tmp/nope")));
}

#[test]
fn linux_external_directory_reads_update_access_timestamps() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/walk/open/file", b"open")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_directory("/tmp/walk/locked")
        .unwrap();
    runbox
        .host_mut()
        .set_virtual_directory_mode("/tmp/walk/locked", 0o100)
        .unwrap();
    let original = emulator_core::VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    for path in ["/tmp/walk", "/tmp/walk/open", "/tmp/walk/locked"] {
        runbox
            .host_mut()
            .set_virtual_directory_timestamps(path, original)
            .unwrap();
    }
    let intent = |program: &str| ProcessIntent {
        program: format!("/usr/bin/{program}"),
        args: vec!["/tmp/walk".into()],
        command_line: format!("{program} /tmp/walk"),
        origin: "test".into(),
        depth: 0,
        stdin: Vec::new(),
        current_directory: "/tmp".into(),
        causes: Vec::new(),
    };
    runbox.process_request(intent("ls")).unwrap().unwrap();
    let updated = emulator_core::VirtualTimestamps {
        accessed_millis: runbox.virtual_time().unix_millis,
        ..original
    };
    assert_eq!(
        runbox.host().virtual_directory_timestamps("/tmp/walk"),
        Some(updated)
    );
    assert_eq!(
        runbox.host().virtual_directory_timestamps("/tmp/walk/open"),
        Some(original)
    );
    runbox
        .host_mut()
        .set_virtual_directory_timestamps("/tmp/walk", original)
        .unwrap();
    runbox.process_request(intent("find")).unwrap().unwrap();
    for path in ["/tmp/walk", "/tmp/walk/open"] {
        assert_eq!(
            runbox.host().virtual_directory_timestamps(path),
            Some(updated)
        );
    }
    assert_eq!(
        runbox
            .host()
            .virtual_directory_timestamps("/tmp/walk/locked"),
        Some(original)
    );
}

#[test]
fn posix_external_chmod_reports_file_parent_and_continues() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/parent", b"")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file("/tmp/target", b"")
        .unwrap();
    let result = runbox
        .process_request(ProcessIntent {
            program: "/usr/bin/chmod".into(),
            args: vec![
                "700".into(),
                "/tmp/parent/../target".into(),
                "/tmp/target".into(),
            ],
            command_line: "chmod 700 /tmp/parent/../target /tmp/target".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.exit_code, 1);
    assert!(result
        .stderr_lines()
        .iter()
        .any(|line| line.contains("Not a directory")));
    assert_eq!(runbox.host().virtual_file_mode("/tmp/target"), Some(0o700));
}

#[test]
fn linux_external_ls_and_find_report_file_parent_components() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/parent", b"")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file("/tmp/other", b"")
        .unwrap();
    for (program, code) in [("ls", 2), ("find", 1)] {
        let intent = ProcessIntent {
            program: format!("/usr/bin/{program}"),
            args: vec!["/tmp/parent/../other".into()],
            command_line: format!("{program} /tmp/parent/../other"),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        };
        let result = runbox.process_request(intent).unwrap().unwrap();
        assert_eq!(result.exit_code, code, "{program}");
        assert!(result.stdout.is_empty(), "{program}");
        assert!(
            result
                .stderr_lines()
                .iter()
                .any(|line| line.contains("Not a directory")),
            "{program}: {:?}",
            result.stderr_lines()
        );
    }
}

#[test]
fn linux_find_lists_symbolic_links_without_traversing_them() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/tree/local", b"local")
            .unwrap();
        runbox
            .host_mut()
            .add_virtual_file("/tmp/outside/secret", b"secret")
            .unwrap();
        runbox
            .host_mut()
            .create_symbolic_link("../outside", "/tmp/tree/link")
            .unwrap();
        runbox
            .host_mut()
            .create_symbolic_link("missing", "/tmp/tree/dangling")
            .unwrap();
        for (root, expected) in [
            (
                "/tmp/tree",
                vec![
                    "/tmp/tree",
                    "/tmp/tree/dangling",
                    "/tmp/tree/link",
                    "/tmp/tree/local",
                ],
            ),
            ("/tmp/tree/link", vec!["/tmp/tree/link"]),
            (
                "/tmp/tree/link/",
                vec!["/tmp/tree/link", "/tmp/tree/link/secret"],
            ),
            ("/tmp/tree/dangling", vec!["/tmp/tree/dangling"]),
            (
                "/tmp/tree/link/../tree/local",
                vec!["/tmp/tree/link/../tree/local"],
            ),
        ] {
            let intent = ProcessIntent {
                program: "/usr/bin/find".into(),
                args: vec![root.into()],
                command_line: format!("find {root}"),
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
            assert_eq!(result.exit_code, 0, "{root}: {:?}", result.stderr_lines());
            assert_eq!(result.stdout_lines(), expected, "{root}");
        }
    }
}

#[test]
fn linux_find_rejects_trailing_slash_on_non_directories() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/file", b"x")
            .unwrap();
        runbox
            .host_mut()
            .create_symbolic_link("file", "/tmp/file-link")
            .unwrap();
        runbox
            .host_mut()
            .create_symbolic_link("missing", "/tmp/dangling")
            .unwrap();
        for (root, diagnostic) in [
            ("/tmp/file/", "Not a directory"),
            ("/tmp/file-link/", "Not a directory"),
            ("/tmp/dangling/", "No such file or directory"),
        ] {
            let intent = ProcessIntent {
                program: "/usr/bin/find".into(),
                args: vec![root.into()],
                command_line: format!("find {root}"),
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
            assert_ne!(result.exit_code, 0, "{root}");
            assert!(result.stdout.is_empty(), "{root}");
            assert!(
                result
                    .stderr_lines()
                    .iter()
                    .any(|line| line.contains(diagnostic)),
                "{root}: {:?}",
                result.stderr_lines()
            );
        }
    }
}

#[test]
fn linux_external_find_does_not_traverse_denied_directories() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/walk/open/file", b"open")
        .unwrap();
    runbox
        .host_mut()
        .add_virtual_file("/tmp/walk/locked/secret", b"secret")
        .unwrap();
    runbox
        .host_mut()
        .set_virtual_directory_mode("/tmp/walk/locked", 0o100)
        .unwrap();
    let intent = |path: &str| ProcessIntent {
        program: "/usr/bin/find".into(),
        args: vec![path.into()],
        command_line: format!("find {path}"),
        origin: "test".into(),
        depth: 0,
        stdin: b"unread".to_vec(),
        current_directory: "/tmp".into(),
        causes: Vec::new(),
    };
    let result = runbox.process_request(intent("walk")).unwrap().unwrap();
    assert_eq!(result.exit_code, 1);
    assert_eq!(result.stdin_consumed, Some(0));
    assert_eq!(
        result.stdout_lines(),
        [
            "/tmp/walk",
            "/tmp/walk/locked",
            "/tmp/walk/open",
            "/tmp/walk/open/file"
        ]
    );
    assert!(result
        .stderr_lines()
        .iter()
        .any(|line| line.contains("Permission denied")));

    let mut matching = intent("walk");
    matching.args.extend(["-name".into(), "file".into()]);
    let matching = runbox.process_request(matching).unwrap().unwrap();
    assert_eq!(matching.exit_code, 1);
    assert_eq!(matching.stdout_lines(), ["/tmp/walk/open/file"]);

    let file = runbox
        .process_request(intent("walk/open/file"))
        .unwrap()
        .unwrap();
    assert_eq!(file.exit_code, 0);
    assert_eq!(file.stdout_lines(), ["/tmp/walk/open/file"]);
    let missing = runbox.process_request(intent("missing")).unwrap().unwrap();
    assert_eq!(missing.exit_code, 1);
    assert!(missing
        .stderr_lines()
        .iter()
        .any(|line| line.contains("No such file")));
}

#[test]
fn linux_external_ls_lists_symlinks_and_follows_directory_roots() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/tree/file", b"data")
            .unwrap();
        runbox
            .host_mut()
            .create_symbolic_link("tree", "/tmp/dir-link")
            .unwrap();
        runbox
            .host_mut()
            .create_symbolic_link("missing", "/tmp/tree/dangling")
            .unwrap();
        for (root, expected) in [
            ("/tmp/tree", vec!["dangling", "file"]),
            ("/tmp/dir-link", vec!["dangling", "file"]),
            ("/tmp/dir-link/", vec!["dangling", "file"]),
            ("/tmp/tree/dangling", vec!["/tmp/tree/dangling"]),
        ] {
            let intent = ProcessIntent {
                program: "/usr/bin/ls".into(),
                args: vec![root.into()],
                command_line: format!("ls {root}"),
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
            assert_eq!(result.exit_code, 0, "{root}: {:?}", result.stderr_lines());
            assert_eq!(result.stdout_lines(), expected, "{root}");
        }
        for root in ["/tmp/tree/file/", "/tmp/tree/dangling/"] {
            let intent = ProcessIntent {
                program: "/usr/bin/ls".into(),
                args: vec![root.into()],
                command_line: format!("ls {root}"),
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
            assert_ne!(result.exit_code, 0, "{root}");
        }
    }
}

#[test]
fn linux_external_ls_honors_directory_and_file_access() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/locked/secret", b"secret")
        .unwrap();
    runbox
        .host_mut()
        .set_virtual_directory_mode("/tmp/locked", 0o100)
        .unwrap();
    let intent = |path: &str| ProcessIntent {
        program: "/usr/bin/ls".into(),
        args: vec![path.into()],
        command_line: format!("ls {path}"),
        origin: "test".into(),
        depth: 0,
        stdin: b"unread".to_vec(),
        current_directory: "/tmp".into(),
        causes: Vec::new(),
    };
    let denied = runbox.process_request(intent("locked")).unwrap().unwrap();
    assert_eq!(denied.exit_code, 2);
    assert!(denied.stdout.is_empty());
    assert_eq!(denied.stdin_consumed, Some(0));
    assert!(denied
        .stderr_lines()
        .iter()
        .any(|line| line.contains("Permission denied")));

    let file = runbox
        .process_request(intent("locked/secret"))
        .unwrap()
        .unwrap();
    assert_eq!(file.exit_code, 0);
    assert_eq!(file.stdout_lines(), ["locked/secret"]);

    runbox
        .host_mut()
        .set_virtual_directory_mode("/tmp/locked", 0o400)
        .unwrap();
    let listing = runbox.process_request(intent("locked")).unwrap().unwrap();
    assert_eq!(listing.exit_code, 0);
    assert_eq!(listing.stdout_lines(), ["secret"]);
    let denied = runbox
        .process_request(intent("locked/secret"))
        .unwrap()
        .unwrap();
    assert_eq!(denied.exit_code, 2);
    assert!(denied
        .stderr_lines()
        .iter()
        .any(|line| line.contains("Permission denied")));

    let missing = runbox.process_request(intent("missing")).unwrap().unwrap();
    assert_eq!(missing.exit_code, 2);
    assert!(missing
        .stderr_lines()
        .iter()
        .any(|line| line.contains("No such file")));
}

#[test]
fn linux_external_ls_root_excludes_root_itself() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "/usr/bin/ls".into(),
            args: vec!["/".into()],
            command_line: "ls /".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert!(!result.stdout_lines().iter().any(String::is_empty));
}

#[test]
fn linux_file_utilities_do_not_consume_stdin() {
    for command in [
        "/usr/bin/find /tmp -name nonexistent",
        "/usr/bin/chmod 600 /tmp/known",
        "/usr/bin/ls /tmp/known",
    ] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .host_mut()
            .write_file("/tmp/known", b"data", false, Engine::Bash, 0)
            .unwrap();
        let result = runbox
            .process_request(ProcessIntent {
                program: "bash".into(),
                args: vec!["-c".into(), format!("{command}; /usr/bin/base64")],
                command_line: "bash -c file-utility-input".into(),
                origin: "test".into(),
                depth: 0,
                stdin: b"xyz".to_vec(),
                current_directory: "/".into(),
                causes: Vec::new(),
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            result.stdout_lines().last().map(String::as_str),
            Some("eHl6"),
            "{command}"
        );
    }
}

#[test]
fn crontab_file_operand_does_not_consume_stdin() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .write_file("/tmp/cron", b"* * * * * echo hi\n", false, Engine::Bash, 0)
        .unwrap();
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec![
                "-c".into(),
                "/usr/bin/crontab /tmp/cron; /usr/bin/base64".into(),
            ],
            command_line: "bash -c crontab-file".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"xyz".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout_lines(), ["eHl6"]);
}

#[test]
fn crontab_missing_file_fails_without_reading_stdin() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let result = runbox
        .process_request(ProcessIntent {
            program: "bash".into(),
            args: vec![
                "-c".into(),
                "/usr/bin/crontab /tmp/nope || echo failed; /usr/bin/base64".into(),
            ],
            command_line: "bash -c missing-crontab-file".into(),
            origin: "test".into(),
            depth: 0,
            stdin: b"xyz".to_vec(),
            current_directory: "/".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout_lines(), ["failed", "eHl6"]);
    assert!(result
        .stderr_lines()
        .iter()
        .any(|line| line.contains("/tmp/nope")));
    assert!(runbox.host().snapshot().artifacts.is_empty());
}
