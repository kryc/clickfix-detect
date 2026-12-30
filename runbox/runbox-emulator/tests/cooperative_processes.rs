use emulator_core::pipe::{PipeRead, PipeReader, PipeWrite, PipeWriter};
use emulator_core::{
    AnalysisLimits, Engine, Host, HostError, ProcessId, ProcessIntent, ProcessResult, ProcessState,
    VirtualWriteLease,
};
use runbox_emulator::{CommandHandler, CooperativeTask, Runbox};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};

struct Producer {
    pipe: PipeWriter,
    data: Vec<u8>,
    position: usize,
}

impl CooperativeTask for Producer {
    fn step(&mut self, _host: &mut dyn Host) -> Result<Option<ProcessResult>, HostError> {
        match self.pipe.try_write(&self.data[self.position..]) {
            PipeWrite::Written(count) => self.position += count,
            PipeWrite::Pending => {}
            PipeWrite::Broken => {
                return Ok(Some(ProcessResult {
                    exit_code: 1,
                    ..ProcessResult::default()
                }));
            }
        }
        Ok((self.position == self.data.len()).then(ProcessResult::default))
    }
}

struct Consumer {
    pipe: PipeReader,
    output: Vec<u8>,
}

impl CooperativeTask for Consumer {
    fn step(&mut self, _host: &mut dyn Host) -> Result<Option<ProcessResult>, HostError> {
        let mut bytes = [0; 2];
        match self.pipe.try_read(&mut bytes) {
            PipeRead::Data(count) => self.output.extend_from_slice(&bytes[..count]),
            PipeRead::Pending => {}
            PipeRead::Eof => {
                return Ok(Some(ProcessResult {
                    stdout: std::mem::take(&mut self.output),
                    ..ProcessResult::default()
                }));
            }
        }
        Ok(None)
    }
}

fn intent(program: &str) -> ProcessIntent {
    ProcessIntent {
        program: program.into(),
        args: Vec::new(),
        command_line: program.into(),
        origin: "cooperative test".into(),
        depth: 0,
        stdin: Vec::new(),
        current_directory: "/tmp".into(),
        causes: Vec::new(),
    }
}

#[test]
fn scheduled_tasks_stream_larger_than_pipe_capacity_in_round_robin() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 2,
        max_accounted_memory_bytes: Some(2),
        ..AnalysisLimits::default()
    });
    let (reader, writer) = runbox.create_pipe(2, Engine::Runbox, 0).unwrap();
    let producer = runbox
        .schedule_task(
            intent("producer"),
            Producer {
                pipe: writer,
                data: b"a\0bcdef".to_vec(),
                position: 0,
            },
        )
        .unwrap();
    let consumer = runbox
        .schedule_task(
            intent("consumer"),
            Consumer {
                pipe: reader,
                output: Vec::new(),
            },
        )
        .unwrap();
    let mut order = Vec::new();
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        order.push(slice.id);
        if slice.id == consumer {
            result = slice.result.or(result);
        }
    }
    assert_eq!(result.unwrap().stdout, b"a\0bcdef");
    assert_eq!(&order[..4], &[producer, consumer, producer, consumer]);
    assert!(order.len() > 4);
    assert_eq!(
        runbox.host().processes()[0].state,
        emulator_core::ProcessState::Exited(0)
    );
    assert_eq!(
        runbox.host().processes()[1].state,
        emulator_core::ProcessState::Exited(0)
    );
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

struct Waiting {
    pipe: PipeWriter,
    cancelled: Arc<AtomicUsize>,
}

impl CooperativeTask for Waiting {
    fn step(&mut self, _host: &mut dyn Host) -> Result<Option<ProcessResult>, HostError> {
        assert_eq!(self.pipe.try_write(b""), PipeWrite::Written(0));
        Ok(None)
    }

    fn cancel(&mut self, _host: &mut dyn Host) {
        self.cancelled.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn interruption_cancels_the_task_and_closes_its_pipe() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let (reader, writer) = runbox.create_pipe(2, Engine::Runbox, 0).unwrap();
    let cancelled = Arc::new(AtomicUsize::new(0));
    let id = runbox
        .schedule_task(
            intent("waiting"),
            Waiting {
                pipe: writer,
                cancelled: Arc::clone(&cancelled),
            },
        )
        .unwrap();
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    assert!(runbox.interrupt_suspended_process(id).unwrap());
    assert_eq!(cancelled.load(Ordering::SeqCst), 1);
    assert_eq!(reader.try_read(&mut [0; 1]), PipeRead::Eof);
    assert_eq!(
        runbox.host().processes()[0].state,
        emulator_core::ProcessState::Interrupted
    );
    assert!(runbox.run_next_process_slice().unwrap().is_none());
}

#[test]
fn pending_tasks_are_bounded_by_execution_steps_and_cleaned_up() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_execution_steps: Some(2),
        ..AnalysisLimits::default()
    });
    let (reader, writer) = runbox.create_pipe(2, Engine::Runbox, 0).unwrap();
    let cancelled = Arc::new(AtomicUsize::new(0));
    runbox
        .schedule_task(
            intent("waiting"),
            Waiting {
                pipe: writer,
                cancelled: Arc::clone(&cancelled),
            },
        )
        .unwrap();
    for _ in 0..2 {
        assert!(runbox
            .run_next_process_slice()
            .unwrap()
            .unwrap()
            .result
            .is_none());
    }
    assert!(matches!(
        runbox.run_next_process_slice(),
        Err(runbox_emulator::RunboxError::Host(
            HostError::ExecutionStepLimit
        ))
    ));
    assert_eq!(cancelled.load(Ordering::SeqCst), 1);
    assert_eq!(reader.try_read(&mut [0; 1]), PipeRead::Eof);
    assert_eq!(
        runbox.host().processes()[0].state,
        emulator_core::ProcessState::Interrupted
    );
}

struct EnvironmentTask {
    value: &'static str,
    started: bool,
}

impl CooperativeTask for EnvironmentTask {
    fn step(&mut self, host: &mut dyn Host) -> Result<Option<ProcessResult>, HostError> {
        if !self.started {
            host.set_environment("TASK_VALUE", self.value);
            self.started = true;
            return Ok(None);
        }
        Ok(Some(ProcessResult {
            stdout: host
                .environment("TASK_VALUE")
                .unwrap_or_default()
                .as_bytes()
                .to_vec(),
            ..ProcessResult::default()
        }))
    }
}

#[test]
fn scheduled_tasks_isolate_environments_between_slices() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox.host_mut().set_environment("TASK_VALUE", "host");
    for value in ["first", "second"] {
        runbox
            .schedule_task(
                intent(value),
                EnvironmentTask {
                    value,
                    started: false,
                },
            )
            .unwrap();
    }
    let mut outputs = Vec::new();
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if let Some(result) = slice.result {
            outputs.push(result.stdout);
        }
    }
    assert_eq!(outputs, [b"first".to_vec(), b"second".to_vec()]);
    assert_eq!(runbox.host().environment("TASK_VALUE"), Some("host"));
}

#[test]
fn failed_task_registration_releases_resources_and_execution_scope() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_child_processes: 0,
        ..AnalysisLimits::default()
    });
    let (reader, writer) = runbox.create_pipe(2, Engine::Runbox, 0).unwrap();
    let cancelled = Arc::new(AtomicUsize::new(0));
    assert!(matches!(
        runbox.schedule_task(
            intent("rejected"),
            Waiting {
                pipe: writer,
                cancelled: Arc::clone(&cancelled),
            }
        ),
        Err(runbox_emulator::RunboxError::Host(
            HostError::ChildProcessLimit
        ))
    ));
    assert_eq!(reader.try_read(&mut [0; 1]), PipeRead::Eof);
    assert!(runbox.run_next_process_slice().unwrap().is_none());
    assert_eq!(cancelled.load(Ordering::SeqCst), 1);
}

struct TaskWithHandle {
    lease: VirtualWriteLease,
    cancellations: Arc<AtomicUsize>,
}

impl CooperativeTask for TaskWithHandle {
    fn step(&mut self, _host: &mut dyn Host) -> Result<Option<ProcessResult>, HostError> {
        unreachable!("rejected task must not run")
    }

    fn cancel(&mut self, host: &mut dyn Host) {
        assert!(host.close_virtual_file_write_handle(self.lease.handle()));
        self.cancellations.fetch_add(1, Ordering::SeqCst);
    }
}

fn task_with_handle(host: &mut dyn Host, cancellations: &Arc<AtomicUsize>) -> TaskWithHandle {
    TaskWithHandle {
        lease: host
            .lease_virtual_file_write("/tmp/task-resource", false, false, true, Engine::Runbox, 0)
            .unwrap()
            .unwrap(),
        cancellations: Arc::clone(cancellations),
    }
}

#[test]
fn rejected_task_closes_its_virtual_handle() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_child_processes: 0,
        ..AnalysisLimits::default()
    });
    let cancellations = Arc::new(AtomicUsize::new(0));
    let task = task_with_handle(&mut runbox, &cancellations);
    assert!(matches!(
        runbox.schedule_task(intent("rejected"), task),
        Err(runbox_emulator::RunboxError::Host(
            HostError::ChildProcessLimit
        ))
    ));
    assert_eq!(cancellations.load(Ordering::SeqCst), 1);
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
}

#[test]
fn unsupported_and_busy_task_launches_close_virtual_handles() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let cancellations = Arc::new(AtomicUsize::new(0));
    let task = task_with_handle(&mut runbox, &cancellations);
    assert!(runbox
        .spawn_task(intent("unsupported"), Box::new(task))
        .unwrap()
        .is_none());
    assert_eq!(cancellations.load(Ordering::SeqCst), 1);
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));

    let task = task_with_handle(&mut runbox, &cancellations);
    runbox.host_mut().begin_execution();
    assert!(matches!(
        runbox.schedule_task(intent("busy"), task),
        Err(runbox_emulator::RunboxError::SchedulerBusy)
    ));
    runbox.host_mut().end_execution();
    assert_eq!(cancellations.load(Ordering::SeqCst), 2);
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
}

struct ParentWithRejectedChild(Arc<AtomicUsize>);

impl CooperativeTask for ParentWithRejectedChild {
    fn step(&mut self, host: &mut dyn Host) -> Result<Option<ProcessResult>, HostError> {
        let task = task_with_handle(host, &self.0);
        host.spawn_task(intent("rejected-child"), Box::new(task))?;
        unreachable!("child registration should exceed the process limit")
    }
}

#[test]
fn rejected_child_task_closes_its_virtual_handle() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_child_processes: 1,
        ..AnalysisLimits::default()
    });
    let cancellations = Arc::new(AtomicUsize::new(0));
    runbox
        .schedule_task(
            intent("parent"),
            ParentWithRejectedChild(Arc::clone(&cancellations)),
        )
        .unwrap();
    assert!(matches!(
        runbox.run_next_process_slice(),
        Err(runbox_emulator::RunboxError::Host(
            HostError::ChildProcessLimit
        ))
    ));
    assert_eq!(cancellations.load(Ordering::SeqCst), 1);
    assert_eq!(runbox.host().open_virtual_file_count(), Some(0));
}

struct CancelEnvironment(Arc<Mutex<String>>);

impl CooperativeTask for CancelEnvironment {
    fn step(&mut self, host: &mut dyn Host) -> Result<Option<ProcessResult>, HostError> {
        host.set_environment("TASK_VALUE", "task");
        Ok(None)
    }

    fn cancel(&mut self, host: &mut dyn Host) {
        *self.0.lock().unwrap() = host.environment("TASK_VALUE").unwrap_or_default().into();
    }
}

#[test]
fn task_cleanup_runs_in_the_interrupted_process_environment() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox.host_mut().set_environment("TASK_VALUE", "host");
    let seen = Arc::new(Mutex::new(String::new()));
    let id = runbox
        .schedule_task(intent("waiting"), CancelEnvironment(Arc::clone(&seen)))
        .unwrap();
    runbox.run_next_process_slice().unwrap();
    runbox.interrupt_suspended_process(id).unwrap();
    assert_eq!(*seen.lock().unwrap(), "task");
    assert_eq!(runbox.host().environment("TASK_VALUE"), Some("host"));
}

#[test]
fn tasks_alternate_with_queued_shell_processes() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let (reader, writer) = runbox.create_pipe(2, Engine::Runbox, 0).unwrap();
    let id = runbox
        .schedule_task(
            intent("waiting"),
            Waiting {
                pipe: writer,
                cancelled: Arc::new(AtomicUsize::new(0)),
            },
        )
        .unwrap();
    let mut shell = intent("bash");
    shell.args = vec!["-c".into(), "echo shell".into()];
    runbox.process_intent(shell).unwrap();
    assert_eq!(runbox.run_next_process_slice().unwrap().unwrap().id, id);
    let shell_slice = runbox.run_next_process_slice().unwrap().unwrap();
    assert_ne!(shell_slice.id, id);
    assert_eq!(shell_slice.result.unwrap().stdout, b"shell\n");
    assert!(runbox.interrupt_suspended_process(id).unwrap());
    assert_eq!(reader.try_read(&mut [0; 1]), PipeRead::Eof);
}

struct OverLimitPipe;

impl CommandHandler for OverLimitPipe {
    fn execute(
        &self,
        _intent: &ProcessIntent,
        host: &mut dyn Host,
    ) -> Result<ProcessResult, HostError> {
        host.create_pipe(0, Engine::Runbox, 0)?;
        Ok(ProcessResult::default())
    }
}

#[test]
fn synchronous_command_propagates_pipe_capacity_limits() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox.register_command("over-limit", OverLimitPipe);
    assert!(matches!(
        runbox.process_request(intent("over-limit")),
        Err(HostError::PipeLimit)
    ));
    runbox.process_intent(intent("over-limit")).unwrap();
    assert!(matches!(
        runbox.run_next_process_slice(),
        Err(runbox_emulator::RunboxError::Host(HostError::PipeLimit))
    ));
}

struct ParentTask {
    child: Option<ProcessId>,
}

impl CooperativeTask for ParentTask {
    fn step(&mut self, host: &mut dyn Host) -> Result<Option<ProcessResult>, HostError> {
        let Some(child) = self.child else {
            host.set_environment("TASK_CHILD_VALUE", "inherited");
            let mut child = intent("bash");
            child.args = vec![
                "-c".into(),
                "echo \"$TASK_CHILD_VALUE\" > /tmp/task-child".into(),
            ];
            self.child = host.spawn_process(child)?;
            assert!(self.child.is_some());
            return Ok(None);
        };
        match host.process_state(child) {
            Some(ProcessState::Exited(code)) => Ok(Some(ProcessResult {
                stdout: host
                    .try_read_file("/tmp/task-child", Engine::Runbox, 0)?
                    .unwrap_or_default(),
                exit_code: code,
                ..ProcessResult::default()
            })),
            _ => Ok(None),
        }
    }
}

#[test]
fn cooperative_task_can_spawn_and_wait_for_child_process() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .set_environment("TASK_CHILD_VALUE", "host");
    let parent = runbox
        .schedule_task(intent("parent"), ParentTask { child: None })
        .unwrap();
    let mut parent_result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent {
            parent_result = slice.result.or(parent_result);
        }
    }
    assert_eq!(parent_result.unwrap().stdout, b"inherited\n");
    assert_eq!(runbox.host().processes()[1].parent, Some(parent));
    assert_eq!(runbox.host().environment("TASK_CHILD_VALUE"), Some("host"));
}

#[test]
fn cooperative_child_spawn_obeys_process_budget() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_child_processes: 1,
        ..AnalysisLimits::default()
    });
    runbox
        .schedule_task(intent("parent"), ParentTask { child: None })
        .unwrap();
    assert!(matches!(
        runbox.run_next_process_slice(),
        Err(runbox_emulator::RunboxError::Host(
            HostError::ChildProcessLimit
        ))
    ));
    assert_eq!(runbox.host().processes().len(), 1);
    assert_eq!(
        runbox.host().processes()[0].state,
        ProcessState::Interrupted
    );
    assert!(runbox.run_next_process_slice().unwrap().is_none());
}

#[test]
fn queued_child_shares_cooperative_parent_execution_budget() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_execution_steps: Some(2),
        ..AnalysisLimits::default()
    });
    runbox
        .schedule_task(intent("parent"), ParentTask { child: None })
        .unwrap();
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_none());
    assert!(matches!(
        runbox.run_next_process_slice(),
        Err(runbox_emulator::RunboxError::Host(
            HostError::ExecutionStepLimit
        ))
    ));
    assert_eq!(
        runbox.host().processes()[1].state,
        ProcessState::Interrupted
    );
    assert!(matches!(
        runbox.run_next_process_slice(),
        Err(runbox_emulator::RunboxError::Host(
            HostError::ExecutionStepLimit
        ))
    ));
}

struct LaunchAndFinish {
    nested: bool,
}

impl CooperativeTask for LaunchAndFinish {
    fn step(&mut self, host: &mut dyn Host) -> Result<Option<ProcessResult>, HostError> {
        if self.nested {
            host.process_request(intent("spawn-bash"))?;
        } else {
            let mut child = intent("bash");
            child.args = vec!["-c".into(), "echo child".into()];
            host.process_intent(child)?;
        }
        Ok(Some(ProcessResult::default()))
    }
}

struct SpawnBash;

impl CommandHandler for SpawnBash {
    fn execute(
        &self,
        _intent: &ProcessIntent,
        host: &mut dyn Host,
    ) -> Result<ProcessResult, HostError> {
        let mut child = intent("bash");
        child.args = vec!["-c".into(), "echo child".into()];
        host.spawn_process(child)?;
        Ok(ProcessResult::default())
    }
}

#[test]
fn queued_children_retain_parent_budget_after_parent_exits() {
    for nested in [false, true] {
        let mut runbox = Runbox::new_linux(AnalysisLimits {
            max_execution_steps: Some(2),
            ..AnalysisLimits::default()
        });
        runbox.register_command("spawn-bash", SpawnBash);
        runbox
            .schedule_task(intent("parent"), LaunchAndFinish { nested })
            .unwrap();
        assert!(runbox
            .run_next_process_slice()
            .unwrap()
            .unwrap()
            .result
            .is_some());
        assert!(matches!(
            runbox.run_next_process(),
            Err(runbox_emulator::RunboxError::Host(
                HostError::ExecutionStepLimit
            ))
        ));
        assert_eq!(
            runbox.host().processes().last().unwrap().state,
            ProcessState::Interrupted
        );
    }
}

#[test]
fn handing_off_queued_child_does_not_leave_scheduler_busy() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .schedule_task(intent("parent"), LaunchAndFinish { nested: false })
        .unwrap();
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_some());
    assert_eq!(runbox.host_mut().take_process_intents().len(), 1);
    assert!(runbox
        .emulate(runbox_emulator::RunboxInput::LinuxShellScript(
            "echo independent".into()
        ))
        .is_ok());
}

#[test]
fn independently_queued_process_keeps_its_own_execution_budget() {
    struct Complete;
    impl CooperativeTask for Complete {
        fn step(&mut self, _host: &mut dyn Host) -> Result<Option<ProcessResult>, HostError> {
            Ok(Some(ProcessResult::default()))
        }
    }

    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_execution_steps: Some(3),
        ..AnalysisLimits::default()
    });
    runbox.schedule_task(intent("parent"), Complete).unwrap();
    let mut child = intent("bash");
    child.args = vec!["-c".into(), "echo independent".into()];
    runbox.process_intent(child).unwrap();
    assert!(runbox
        .run_next_process_slice()
        .unwrap()
        .unwrap()
        .result
        .is_some());
    let child = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(child.result.unwrap().stdout, b"independent\n");
    assert_eq!(runbox.host().processes()[1].state, ProcessState::Exited(0));
}

struct FileConsumer {
    pipe: PipeReader,
    output: Vec<u8>,
}

impl CooperativeTask for FileConsumer {
    fn step(&mut self, host: &mut dyn Host) -> Result<Option<ProcessResult>, HostError> {
        let mut bytes = [0; 2];
        match self.pipe.try_read(&mut bytes) {
            PipeRead::Data(count) => self.output.extend_from_slice(&bytes[..count]),
            PipeRead::Pending => {}
            PipeRead::Eof => {
                host.write_file("/tmp/task-pipe", &self.output, false, Engine::Runbox, 0)?;
                return Ok(Some(ProcessResult::default()));
            }
        }
        Ok(None)
    }
}

struct PipelineParent {
    children: Vec<ProcessId>,
}

impl CooperativeTask for PipelineParent {
    fn step(&mut self, host: &mut dyn Host) -> Result<Option<ProcessResult>, HostError> {
        if self.children.is_empty() {
            let (reader, writer) = host.create_pipe(2, Engine::Runbox, 0)?;
            let producer = Producer {
                pipe: writer,
                data: b"a\0bcdef".to_vec(),
                position: 0,
            };
            let consumer = FileConsumer {
                pipe: reader,
                output: Vec::new(),
            };
            self.children.push(
                host.spawn_task(intent("producer"), Box::new(producer))?
                    .unwrap(),
            );
            self.children.push(
                host.spawn_task(intent("consumer"), Box::new(consumer))?
                    .unwrap(),
            );
            return Ok(None);
        }
        if self
            .children
            .iter()
            .all(|id| host.process_state(*id) == Some(ProcessState::Exited(0)))
        {
            return Ok(Some(ProcessResult {
                stdout: host
                    .try_read_file("/tmp/task-pipe", Engine::Runbox, 0)?
                    .unwrap_or_default(),
                ..ProcessResult::default()
            }));
        }
        Ok(None)
    }
}

#[test]
fn parent_spawns_cooperative_pipeline_with_bounded_streaming() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_pipe_buffer_bytes: 2,
        max_accounted_memory_bytes: Some(64),
        ..AnalysisLimits::default()
    });
    let parent = runbox
        .schedule_task(
            intent("parent"),
            PipelineParent {
                children: Vec::new(),
            },
        )
        .unwrap();
    let mut result = None;
    while let Some(slice) = runbox.run_next_process_slice().unwrap() {
        if slice.id == parent {
            result = slice.result.or(result);
        }
    }
    assert_eq!(result.unwrap().stdout, b"a\0bcdef");
    assert_eq!(runbox.host().processes().len(), 3);
    for child in &runbox.host().processes()[1..] {
        assert_eq!(child.parent, Some(parent));
        assert_eq!(child.state, ProcessState::Exited(0));
    }
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn rejected_second_pipeline_child_releases_pipe_and_preserves_first_child() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_child_processes: 2,
        max_accounted_memory_bytes: Some(64),
        ..AnalysisLimits::default()
    });
    runbox
        .schedule_task(
            intent("parent"),
            PipelineParent {
                children: Vec::new(),
            },
        )
        .unwrap();
    assert!(matches!(
        runbox.run_next_process_slice(),
        Err(runbox_emulator::RunboxError::Host(
            HostError::ChildProcessLimit
        ))
    ));
    let child = runbox.run_next_process_slice().unwrap().unwrap();
    assert_eq!(child.result.unwrap().exit_code, 1);
    assert_eq!(
        runbox.host().processes()[0].state,
        ProcessState::Interrupted
    );
    assert_eq!(runbox.host().processes()[1].state, ProcessState::Exited(1));
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
    assert!(runbox.run_next_process_slice().unwrap().is_none());
}

struct BudgetParent {
    child: Option<ProcessId>,
    cancelled: Arc<AtomicUsize>,
}

impl CooperativeTask for BudgetParent {
    fn step(&mut self, host: &mut dyn Host) -> Result<Option<ProcessResult>, HostError> {
        if self.child.is_none() {
            let (_reader, writer) = host.create_pipe(1, Engine::Runbox, 0)?;
            self.child = host.spawn_task(
                intent("waiting-child"),
                Box::new(Waiting {
                    pipe: writer,
                    cancelled: Arc::clone(&self.cancelled),
                }),
            )?;
        }
        Ok(None)
    }
}

#[test]
fn cooperative_children_share_the_parent_execution_budget() {
    let mut runbox = Runbox::new_linux(AnalysisLimits {
        max_execution_steps: Some(3),
        ..AnalysisLimits::default()
    });
    let cancelled = Arc::new(AtomicUsize::new(0));
    runbox
        .schedule_task(
            intent("parent"),
            BudgetParent {
                child: None,
                cancelled: Arc::clone(&cancelled),
            },
        )
        .unwrap();
    for _ in 0..3 {
        assert!(runbox
            .run_next_process_slice()
            .unwrap()
            .unwrap()
            .result
            .is_none());
    }
    for _ in 0..2 {
        assert!(matches!(
            runbox.run_next_process_slice(),
            Err(runbox_emulator::RunboxError::Host(
                HostError::ExecutionStepLimit
            ))
        ));
    }
    assert_eq!(cancelled.load(Ordering::SeqCst), 1);
    assert!(runbox
        .host()
        .processes()
        .iter()
        .all(|record| record.state == ProcessState::Interrupted));
}

#[test]
fn spawning_a_task_without_an_active_context_is_not_scheduled() {
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    let (reader, writer) = runbox.create_pipe(1, Engine::Runbox, 0).unwrap();
    assert!(runbox
        .spawn_task(
            intent("unsupported-context"),
            Box::new(Waiting {
                pipe: writer,
                cancelled: Arc::new(AtomicUsize::new(0)),
            }),
        )
        .unwrap()
        .is_none());
    assert!(runbox.host().processes().is_empty());
    assert_eq!(reader.try_read(&mut [0; 1]), PipeRead::Eof);
    assert!(runbox.run_next_process_slice().unwrap().is_none());
}
