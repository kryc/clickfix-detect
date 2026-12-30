use super::*;

#[test]
fn symbolic_link_moves_work_in_direct_and_scheduled_bash_processes() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let script = "mkdir /tmp/to; ln -s ../missing /tmp/link; mv /tmp/link /tmp/to/new; readlink /tmp/to/new";
        let intent = ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), script.into()],
            command_line: format!("bash -c {script}"),
            origin: "move-symbolic-link-test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        };
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            loop {
                let slice = runbox.run_next_process_slice().unwrap().unwrap();
                if let Some(result) = slice.result {
                    break result;
                }
            }
        } else {
            runbox.process_request(intent).unwrap().unwrap()
        };
        assert_eq!(result.exit_code, 0, "scheduled: {scheduled}");
        assert_eq!(result.stdout, b"../missing\n", "scheduled: {scheduled}");
        assert!(runbox.host().symbolic_link_target("/tmp/link").is_none());
        assert_eq!(
            runbox.host().symbolic_link_target("/tmp/to/new"),
            Some("../missing")
        );
    }
}

#[test]
fn forced_symbolic_links_retain_evidence_in_direct_and_scheduled_bash() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/link", b"old")
            .unwrap();
        let script = "ln -sf new /tmp/link; readlink /tmp/link";
        let intent = ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), script.into()],
            command_line: format!("bash -c {script}"),
            origin: "forced-symbolic-link-test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        };
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            loop {
                let slice = runbox.run_next_process_slice().unwrap().unwrap();
                if let Some(result) = slice.result {
                    break result;
                }
            }
        } else {
            runbox.process_request(intent).unwrap().unwrap()
        };
        assert_eq!(result.exit_code, 0, "scheduled: {scheduled}");
        assert_eq!(result.stdout, b"new\n", "scheduled: {scheduled}");
        assert_eq!(
            runbox.host().deleted_file_content(1).unwrap(),
            Some(b"old".to_vec())
        );
    }
}

#[test]
fn forced_hard_links_retain_evidence_in_direct_and_scheduled_bash() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/source", b"new")
            .unwrap();
        runbox
            .host_mut()
            .add_virtual_file("/tmp/destination", b"old")
            .unwrap();
        let script = "ln -f /tmp/source /tmp/destination";
        let intent = ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), script.into()],
            command_line: format!("bash -c {script}"),
            origin: "forced-hard-link-test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        };
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            loop {
                let slice = runbox.run_next_process_slice().unwrap().unwrap();
                if let Some(result) = slice.result {
                    break result;
                }
            }
        } else {
            runbox.process_request(intent).unwrap().unwrap()
        };
        assert_eq!(result.exit_code, 0, "scheduled: {scheduled}");
        assert_eq!(
            runbox.host().virtual_file_id("/tmp/source"),
            runbox.host().virtual_file_id("/tmp/destination")
        );
        assert_eq!(
            runbox.host().deleted_file_content(1).unwrap(),
            Some(b"old".to_vec())
        );
    }
}

#[test]
fn symbolic_link_replacement_retains_evidence_in_direct_and_scheduled_bash() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/file", b"old")
            .unwrap();
        let script = "ln -s missing /tmp/link; mv /tmp/link /tmp/file; readlink /tmp/file";
        let intent = ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), script.into()],
            command_line: format!("bash -c {script}"),
            origin: "move-symbolic-link-replacement-test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        };
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            loop {
                let slice = runbox.run_next_process_slice().unwrap().unwrap();
                if let Some(result) = slice.result {
                    break result;
                }
            }
        } else {
            runbox.process_request(intent).unwrap().unwrap()
        };
        assert_eq!(result.exit_code, 0, "scheduled: {scheduled}");
        assert_eq!(result.stdout, b"missing\n", "scheduled: {scheduled}");
        assert_eq!(
            runbox.host().displaced_file_content(1).unwrap(),
            Some(b"old".to_vec())
        );
    }
}

#[test]
fn symbolic_link_over_link_preserves_evidence_in_direct_and_scheduled_bash() {
    for scheduled in [false, true] {
        for exhausted in [false, true] {
            let mut runbox = Runbox::new_linux(AnalysisLimits {
                max_total_evidence_bytes: if exhausted { 3 } else { 4 },
                ..AnalysisLimits::default()
            });
            runbox
                .host_mut()
                .create_symbolic_link("new", "/tmp/source")
                .unwrap();
            runbox
                .host_mut()
                .create_symbolic_link("old", "/tmp/destination")
                .unwrap();
            let script = "mv /tmp/source /tmp/destination";
            let intent = ProcessIntent {
                program: "bash".into(),
                args: vec!["-c".into(), script.into()],
                command_line: format!("bash -c {script}"),
                origin: "move-link-replacement-test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: "/tmp".into(),
                causes: Vec::new(),
            };
            let succeeded = if scheduled {
                runbox.process_intent(intent).unwrap();
                loop {
                    match runbox.run_next_process_slice() {
                        Ok(Some(slice)) if slice.result.is_some() => break true,
                        Ok(Some(_)) => {}
                        Ok(None) => panic!("scheduled process disappeared"),
                        Err(_) => break false,
                    }
                }
            } else {
                runbox.process_request(intent).is_ok()
            };
            assert_eq!(succeeded, !exhausted, "scheduled: {scheduled}");
            assert_eq!(
                runbox.host().displaced_symbolic_link_content(1).unwrap(),
                Some(b"old".to_vec())
            );
            assert_eq!(
                runbox.host().displaced_symbolic_links()[0].move_completed,
                !exhausted
            );
        }
    }
}

#[test]
fn file_moves_do_not_double_count_links_in_direct_and_scheduled_bash() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_virtual_files: 3,
            ..AnalysisLimits::default()
        });
        let script =
            "ln -s missing /tmp/link; printf one > /tmp/a; mv /tmp/a /tmp/b; printf two > /tmp/c";
        let intent = ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), script.into()],
            command_line: format!("bash -c {script}"),
            origin: "move-link-count-test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        };
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            loop {
                let slice = runbox.run_next_process_slice().unwrap().unwrap();
                if let Some(result) = slice.result {
                    break result;
                }
            }
        } else {
            runbox.process_request(intent).unwrap().unwrap()
        };
        assert_eq!(result.exit_code, 0, "scheduled: {scheduled}");
        assert_eq!(runbox.host().virtual_file("/tmp/b"), Some(&b"one"[..]));
        assert_eq!(runbox.host().virtual_file("/tmp/c"), Some(&b"two"[..]));
    }
}

#[test]
fn file_over_link_moves_retain_target_in_direct_and_scheduled_bash() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/source", b"new")
            .unwrap();
        runbox
            .host_mut()
            .create_symbolic_link("old", "/tmp/destination")
            .unwrap();
        let script = "mv /tmp/source /tmp/destination";
        let intent = ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), script.into()],
            command_line: format!("bash -c {script}"),
            origin: "move-file-over-link-test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        };
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            loop {
                let slice = runbox.run_next_process_slice().unwrap().unwrap();
                if let Some(result) = slice.result {
                    break result;
                }
            }
        } else {
            runbox.process_request(intent).unwrap().unwrap()
        };
        assert_eq!(result.exit_code, 0, "scheduled: {scheduled}");
        assert_eq!(
            runbox.host().virtual_file("/tmp/destination"),
            Some(&b"new"[..])
        );
        assert_eq!(
            runbox.host().displaced_symbolic_link_content(1).unwrap(),
            Some(b"old".to_vec())
        );
    }
}

#[test]
fn ls_shows_links_in_direct_and_scheduled_bash_processes() {
    let script = "mkdir /tmp/real; ln -s real /tmp/view; ln -s gone /tmp/real/dead; \
                  ls /tmp/view; ls -l /tmp/view/; ls -d /tmp/view";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let intent = ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), script.into()],
            command_line: format!("bash -c {script}"),
            origin: "ls-link-test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        };
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            loop {
                let slice = runbox.run_next_process_slice().unwrap().unwrap();
                if let Some(result) = slice.result {
                    break result;
                }
            }
        } else {
            runbox.process_request(intent).unwrap().unwrap()
        };
        assert_eq!(result.exit_code, 0, "scheduled: {scheduled}");
        assert_eq!(
            String::from_utf8_lossy(&result.stdout),
            "dead\nlrwxrwxrwx 1 analysis analysis        4 Jan  1 00:00 dead -> gone\n/tmp/view\n",
            "scheduled: {scheduled}"
        );
    }
}

#[test]
fn ls_classifies_entries_in_direct_and_scheduled_bash_processes() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let script = "mkdir /tmp/classify; touch /tmp/classify/file; chmod +x /tmp/classify/file; \
                      ln -s missing /tmp/classify/link; ls -F /tmp/classify";
        let intent = ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), script.into()],
            command_line: format!("bash -c {script}"),
            origin: "ls-classify-test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        };
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            loop {
                let slice = runbox.run_next_process_slice().unwrap().unwrap();
                if let Some(result) = slice.result {
                    break result;
                }
            }
        } else {
            runbox.process_request(intent).unwrap().unwrap()
        };
        assert_eq!(result.exit_code, 0, "scheduled: {scheduled}");
        assert_eq!(result.stdout, b"file*\nlink@\n", "scheduled: {scheduled}");
    }
}

#[test]
fn bash_symbolic_links_work_through_runbox_in_direct_and_scheduled_modes() {
    let script = "ln -s target alias; printf 'after\\n' > alias; cat target; rm alias; cat target";
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        runbox
            .host_mut()
            .add_virtual_file("/tmp/target", b"before\n")
            .unwrap();
        let intent = ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), script.into()],
            command_line: format!("bash -c {script}"),
            origin: "symbolic-link-test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        };
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            loop {
                let Some(slice) = runbox.run_next_process_slice().unwrap() else {
                    panic!("scheduled Bash process disappeared before completing");
                };
                if let Some(result) = slice.result {
                    break result;
                }
            }
        } else {
            runbox.process_request(intent).unwrap().unwrap()
        };

        assert_eq!(result.exit_code, 0, "scheduled: {scheduled}");
        assert_eq!(result.stdout, b"after\nafter\n", "scheduled: {scheduled}");
        assert_eq!(
            runbox.host().virtual_file("/tmp/target"),
            Some(b"after\n".as_slice())
        );
        assert!(runbox.host().symbolic_link_target("/tmp/alias").is_none());
    }
}

#[test]
fn readlink_works_in_direct_and_scheduled_bash_processes() {
    for scheduled in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits::default());
        let script = "ln -s ../missing /tmp/link; readlink /tmp/link";
        let intent = ProcessIntent {
            program: "bash".into(),
            args: vec!["-c".into(), script.into()],
            command_line: format!("bash -c {script}"),
            origin: "readlink-test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        };
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            loop {
                let Some(slice) = runbox.run_next_process_slice().unwrap() else {
                    panic!("scheduled Bash process disappeared before completing");
                };
                if let Some(result) = slice.result {
                    break result;
                }
            }
        } else {
            runbox.process_request(intent).unwrap().unwrap()
        };
        assert_eq!(result.exit_code, 0, "scheduled: {scheduled}");
        assert_eq!(result.stdout, b"../missing\n", "scheduled: {scheduled}");
    }
}
