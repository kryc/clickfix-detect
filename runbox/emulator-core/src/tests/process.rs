use super::*;

#[test]
fn default_process_requests_remain_deferred() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let intent = ProcessIntent {
        program: "tool.exe".into(),
        args: vec!["safe".into()],
        command_line: "tool.exe safe".into(),
        origin: "unit test".into(),
        depth: 1,
        stdin: Vec::new(),
        current_directory: r"C:\Users\analysis".into(),
        causes: Vec::new(),
    };

    assert_eq!(host.process_request(intent.clone()).unwrap(), None);
    assert_eq!(host.take_process_intents().len(), 1);
    assert_eq!(host.snapshot().trace[0].kind, EventKind::ProcessIntent);
}

#[test]
fn starting_a_queued_process_removes_only_that_process_from_the_queue() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let intent = |program: &str| ProcessIntent {
        program: program.into(),
        args: Vec::new(),
        command_line: program.into(),
        origin: "test".into(),
        depth: 0,
        stdin: Vec::new(),
        current_directory: String::new(),
        causes: Vec::new(),
    };
    host.process_intent(intent("first")).unwrap();
    host.process_intent(intent("second")).unwrap();
    let second = host.processes()[1].id;
    assert!(host.begin_process(second));
    assert!(host.finish_process(second, Some(0)));
    assert_eq!(host.pop_process_handoff().unwrap().intent.program, "first");
    assert!(host.pop_process_handoff().is_none());
    assert!(host.pop_process_intent().is_none());
}

#[test]
fn environment_snapshots_isolate_writes_and_normalize_cross_platform_swaps() {
    let mut windows = VirtualHost::new(AnalysisLimits::default());
    windows.set_environment("Example", "original");
    let mut snapshot = windows.snapshot_environment();
    windows.set_environment("EXAMPLE", "changed");
    windows.swap_environment(&mut snapshot);
    assert_eq!(windows.environment("example"), Some("original"));
    windows.swap_environment(&mut snapshot);
    assert_eq!(windows.environment("example"), Some("changed"));

    let mut linux = VirtualHost::linux(AnalysisLimits::default());
    linux.set_environment("MixedCase", "linux");
    let mut foreign = linux.snapshot_environment();
    windows.swap_environment(&mut foreign);
    assert_eq!(windows.environment("mixedcase"), Some("linux"));
    windows.swap_environment(&mut foreign);
    assert_eq!(windows.environment("example"), Some("changed"));
    assert_eq!(windows.environment("mixedcase"), None);

    let mut supplied = EnvironmentSnapshot::from_entries(vec![("Custom".into(), "value".into())]);
    windows.swap_environment(&mut supplied);
    assert_eq!(windows.environment("CUSTOM"), Some("value"));
}

#[test]
fn rejected_cooperative_tasks_cancel_on_default_host() {
    struct Task(VirtualReadLease);
    impl CooperativeTask for Task {
        fn step(&mut self, _: &mut dyn Host) -> Result<Option<ProcessResult>, HostError> {
            panic!("rejected task must not run");
        }
        fn cancel(&mut self, host: &mut dyn Host) {
            assert!(host.close_virtual_file_handle(self.0.handle()));
        }
    }

    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\test", b"data").unwrap();
    let lease = host
        .lease_virtual_file_read(r"C:\test", false, Engine::Runbox, 0)
        .unwrap()
        .unwrap();
    let intent = ProcessIntent {
        program: "test".into(),
        args: Vec::new(),
        command_line: "test".into(),
        origin: "test".into(),
        depth: 0,
        stdin: Vec::new(),
        current_directory: String::new(),
        causes: Vec::new(),
    };
    let dynamic: &mut dyn Host = &mut host;
    assert!(dynamic
        .spawn_task(intent, Box::new(Task(lease)))
        .unwrap()
        .is_none());
    assert_eq!(host.open_virtual_file_count(), Some(0));
}

#[test]
fn process_handoffs_preserve_queued_launch_environments() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.set_environment("TEST", "host");
    let parent = host.register_entry_process("parent", "parent").unwrap();
    assert!(host.begin_process(parent));
    let intent = ProcessIntent {
        program: "child".into(),
        args: Vec::new(),
        command_line: "child".into(),
        origin: "test".into(),
        depth: 1,
        stdin: Vec::new(),
        current_directory: String::new(),
        causes: Vec::new(),
    };
    host.set_environment("TEST", "first");
    assert!(host.set_creation_umask(0o077));
    host.process_intent(intent.clone()).unwrap();
    host.set_environment("TEST", "second");
    assert!(host.set_creation_umask(0o027));
    host.process_intent(intent).unwrap();
    assert!(host.finish_process(parent, Some(0)));

    let first = host.pop_process_handoff().unwrap();
    let remaining = host.take_process_handoffs();
    assert_eq!(remaining.len(), 1);
    for (handoff, expected, mask) in [
        (first, "first", 0o077),
        (remaining.into_iter().next().unwrap(), "second", 0o027),
    ] {
        assert_eq!(handoff.intent.program, "child");
        assert_eq!(handoff.creation_umask, Some(mask));
        assert!(handoff
            .environment
            .iter()
            .any(|(name, value)| name == "TEST" && value == expected));
        assert_eq!(
            host.processes()
                .iter()
                .find(|process| process.id == handoff.id)
                .unwrap()
                .state,
            ProcessState::HandedOff
        );
    }
    assert!(host.pop_process_handoff().is_none());
    assert!(host.process_environments.is_empty());
    assert!(host.process_umasks.is_empty());
    assert_eq!(host.environment("TEST"), Some("host"));
}

#[test]
fn process_creation_umasks_are_inherited_and_isolated() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    assert_eq!(host.creation_umask(), Some(0o022));
    assert!(host.set_creation_umask(0o027));
    assert!(!host.set_creation_umask(0o1000));
    let first = host.register_entry_process("first", "first").unwrap();
    let second = host.register_entry_process("second", "second").unwrap();
    assert!(host.begin_process(first));
    assert!(host.set_creation_umask(0o077));
    let child = host.register_entry_process("child", "child").unwrap();
    assert!(host.set_creation_umask(0o002));
    assert!(host.begin_process(child));
    assert_eq!(host.creation_umask(), Some(0o077));
    host.add_virtual_file("/tmp/child-mask", b"").unwrap();
    assert_eq!(host.virtual_file_mode("/tmp/child-mask"), Some(0o600));
    assert!(host.set_creation_umask(0o000));
    assert!(host.finish_process(child, Some(0)));
    assert_eq!(host.creation_umask(), Some(0o002));
    assert!(host.suspend_process(first));
    assert!(host.begin_process(second));
    assert_eq!(host.creation_umask(), Some(0o027));
    host.add_virtual_file("/tmp/second-mask", b"").unwrap();
    assert_eq!(host.virtual_file_mode("/tmp/second-mask"), Some(0o640));
    assert!(host.finish_process(second, Some(0)));
    assert!(host.resume_process(first));
    assert_eq!(host.creation_umask(), Some(0o002));
    assert!(host.finish_process(first, Some(0)));
    assert_eq!(host.creation_umask(), Some(0o027));
    assert!(host.process_umasks.is_empty());

    let mut windows = VirtualHost::new(AnalysisLimits::default());
    assert_eq!(windows.creation_umask(), None);
    assert!(!windows.set_creation_umask(0o077));
}

#[test]
fn process_environments_are_inherited_at_launch_and_isolated_across_slices() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.set_environment("TEST", "host");
    let first = host.register_entry_process("first", "first").unwrap();
    let second = host.register_entry_process("second", "second").unwrap();
    assert!(host.begin_process(first));
    host.set_environment("TEST", "first");
    let child = host.register_entry_process("child", "child").unwrap();
    host.set_environment("TEST", "first-later");
    assert!(host.begin_process(child));
    assert_eq!(host.environment("TEST"), Some("first"));
    host.set_environment("TEST", "child");
    assert!(host.finish_process(child, Some(0)));
    assert_eq!(host.environment("TEST"), Some("first-later"));
    assert!(host.suspend_process(first));
    assert!(host.begin_process(second));
    assert_eq!(host.environment("TEST"), Some("host"));
    host.remove_environment("TEST");
    assert!(host.suspend_process(second));
    assert!(host.resume_process(first));
    assert_eq!(host.environment("TEST"), Some("first-later"));
    assert!(host.finish_process(first, Some(0)));
    assert!(host.resume_process(second));
    assert_eq!(host.environment("TEST"), None);
    assert!(host.finish_process(second, Some(0)));
    assert_eq!(host.environment("TEST"), Some("host"));
    assert!(host.process_environments.is_empty());
}

#[test]
fn windows_process_environment_keeps_case_insensitive_lookup() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.set_environment("Example", "original");
    let process = host.register_entry_process("test", "test").unwrap();
    assert!(host.begin_process(process));
    host.set_environment("EXAMPLE", "changed");
    assert_eq!(host.environment("example"), Some("changed"));
    assert!(host.remove_environment("eXaMpLe"));
    assert_eq!(host.environment("EXAMPLE"), None);
    assert!(host.finish_process(process, None));
    assert_eq!(host.environment("example"), Some("original"));
}

#[test]
fn suspended_processes_resume_with_correct_child_parentage() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let first = host.register_entry_process("first", "first").unwrap();
    let second = host.register_entry_process("second", "second").unwrap();
    assert!(host.begin_process(first));
    assert!(host.suspend_process(first));
    assert!(!host.finish_process(first, Some(0)));
    assert!(host.begin_process(second));
    assert!(host.suspend_process(second));
    assert!(host.resume_process(first));
    assert!(!host.resume_process(first));
    let child = host
        .register_process_request(&ProcessIntent {
            program: "child".into(),
            args: Vec::new(),
            command_line: "child".into(),
            origin: "test".into(),
            depth: 1,
            stdin: Vec::new(),
            current_directory: String::new(),
            causes: Vec::new(),
        })
        .unwrap();
    assert_eq!(
        host.processes()
            .iter()
            .find(|record| record.id == child)
            .unwrap()
            .parent,
        Some(first)
    );
    assert!(host.finish_process(first, Some(0)));
    assert!(!host.resume_process(first));
    assert!(host.resume_process(second));
    assert!(host.finish_process(second, None));
    assert_eq!(
        host.processes()
            .iter()
            .find(|record| record.id == first)
            .unwrap()
            .state,
        ProcessState::Exited(0)
    );
    assert_eq!(
        host.processes()
            .iter()
            .find(|record| record.id == second)
            .unwrap()
            .state,
        ProcessState::Interrupted
    );
}

#[test]
fn suspended_execution_scopes_keep_budgets_and_host_identity() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_execution_steps: Some(2),
        ..AnalysisLimits::default()
    });
    host.begin_execution();
    host.consume_step(Engine::Runbox, 0, "first slice").unwrap();
    let process = host.register_entry_process("test", "test").unwrap();
    assert!(host.begin_process(process));
    assert!(host.suspend_execution_scope().is_none());
    assert!(host.suspend_process(process));
    host.begin_execution();
    assert!(host.suspend_execution_scope().is_none());
    host.end_execution();
    let suspended = host.suspend_execution_scope().unwrap();

    let mut other = host.clone();
    let suspended = other.resume_execution_scope(suspended).unwrap_err();
    host.begin_execution();
    host.consume_step(Engine::Runbox, 0, "independent execution")
        .unwrap();
    let suspended = host.resume_execution_scope(suspended).unwrap_err();
    host.end_execution();

    assert!(host.resume_process(process));
    let suspended = host.resume_execution_scope(suspended).unwrap_err();
    assert!(host.suspend_process(process));
    host.resume_execution_scope(suspended).unwrap();
    host.consume_step(Engine::Runbox, 0, "second slice")
        .unwrap();
    assert!(matches!(
        host.consume_step(Engine::Runbox, 0, "over budget"),
        Err(HostError::ExecutionStepLimit)
    ));
    host.end_execution();
}

#[test]
fn forked_execution_scopes_share_the_parent_budget() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_execution_steps: Some(3),
        ..AnalysisLimits::default()
    });
    assert!(host.fork_execution_scope().is_none());
    host.begin_execution();
    host.consume_step(Engine::Runbox, 0, "parent one").unwrap();
    let child = host.fork_execution_scope().unwrap();
    let mut cloned_host = host.clone();
    cloned_host
        .consume_step(Engine::Runbox, 0, "clone is independent")
        .unwrap();
    host.begin_execution();
    assert!(host.fork_execution_scope().is_none());
    let nested = host.capture_execution_scope().unwrap();
    host.end_execution();
    host.consume_step(Engine::Runbox, 0, "parent two").unwrap();
    let parent = host.suspend_execution_scope().unwrap();
    host.resume_execution_scope(child).unwrap();
    host.consume_step(Engine::Runbox, 0, "child").unwrap();
    let child = host.suspend_execution_scope().unwrap();
    host.resume_execution_scope(parent).unwrap();
    assert!(matches!(
        host.consume_step(Engine::Runbox, 0, "parent over budget"),
        Err(HostError::ExecutionStepLimit)
    ));
    host.end_execution();
    host.resume_execution_scope(nested).unwrap();
    assert!(matches!(
        host.consume_step(Engine::Runbox, 0, "nested child over budget"),
        Err(HostError::ExecutionStepLimit)
    ));
    host.end_execution();
    host.begin_execution();
    host.consume_step(Engine::Runbox, 0, "independent").unwrap();
    host.end_execution();
    host.resume_execution_scope(child).unwrap();
    assert!(matches!(
        host.consume_step(Engine::Runbox, 0, "child over budget"),
        Err(HostError::ExecutionStepLimit)
    ));
    host.end_execution();
}
