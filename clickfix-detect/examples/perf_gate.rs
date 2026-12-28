use clickfix_detect::{Detector, DetectorInput};
use emulator_core::{AnalysisLimits, Engine, Host, ProcessIntent, VirtualHost};
use runbox_emulator::Runbox;
use std::time::{Duration, Instant};

const HOT_ITERATIONS: usize = 20_000;
const THOROUGH_ITERATIONS: usize = 200;
const HOT_LIMIT: Duration = Duration::from_secs(5);
const THOROUGH_LIMIT: Duration = Duration::from_secs(15);
// Child dispatch must not scale with unrelated retained virtual file content.
const CHILD_ITERATIONS: usize = 1_000;
const CHILD_FILE_BYTES: usize = 1024 * 1024;
const CHILD_LIMIT: Duration = Duration::from_secs(2);
const APPEND_ITERATIONS: usize = 1_024;
const APPEND_CHUNK_BYTES: usize = 256;
const APPEND_LIMIT: Duration = Duration::from_secs(1);

fn main() {
    let detector = Detector::default();
    let hot_started = Instant::now();
    for _ in 0..HOT_ITERATIONS {
        let report = detector
            .analyze(DetectorInput::raw_command("Quarterly roadmap review notes"))
            .expect("hot-path analysis succeeds");
        assert!(report.input.sha256.is_none());
    }
    let hot_elapsed = hot_started.elapsed();

    let thorough_started = Instant::now();
    for _ in 0..THOROUGH_ITERATIONS {
        detector
            .analyze_full(DetectorInput::powershell_script("Write-Output safe"))
            .expect("thorough analysis succeeds");
    }
    let thorough_elapsed = thorough_started.elapsed();
    let child_elapsed = child_dispatch_elapsed();
    let append_elapsed = file_append_elapsed();

    println!(
        "{{\"hot_iterations\":{HOT_ITERATIONS},\"hot_ms\":{},\"thorough_iterations\":{THOROUGH_ITERATIONS},\"thorough_ms\":{},\"child_iterations\":{CHILD_ITERATIONS},\"child_ms\":{},\"append_iterations\":{APPEND_ITERATIONS},\"append_ms\":{}}}",
        hot_elapsed.as_millis(),
        thorough_elapsed.as_millis(),
        child_elapsed.as_millis(),
        append_elapsed.as_millis()
    );
    assert!(
        hot_elapsed <= HOT_LIMIT,
        "hot-path regression: {hot_elapsed:?} exceeds {HOT_LIMIT:?}"
    );
    assert!(
        thorough_elapsed <= THOROUGH_LIMIT,
        "thorough regression: {thorough_elapsed:?} exceeds {THOROUGH_LIMIT:?}"
    );
    assert!(
        child_elapsed <= CHILD_LIMIT,
        "child dispatch regression: {child_elapsed:?} exceeds {CHILD_LIMIT:?}"
    );
    assert!(
        append_elapsed <= APPEND_LIMIT,
        "file append regression: {append_elapsed:?} exceeds {APPEND_LIMIT:?}"
    );
}

fn file_append_elapsed() -> Duration {
    let size = APPEND_ITERATIONS * APPEND_CHUNK_BYTES;
    let mut host = VirtualHost::new(AnalysisLimits {
        max_artifact_bytes: size,
        max_total_virtual_file_bytes: size,
        max_trace_events: 0,
        ..AnalysisLimits::default()
    });
    let chunk = [b'a'; APPEND_CHUNK_BYTES];
    let started = Instant::now();
    for _ in 0..APPEND_ITERATIONS {
        host.write_file(r"C:\Temp\append.txt", &chunk, true, Engine::Cmd, 0)
            .expect("append fits the configured budget");
    }
    let elapsed = started.elapsed();
    assert_eq!(
        host.virtual_file(r"C:\Temp\append.txt"),
        Some(vec![b'a'; size].as_slice())
    );
    elapsed
}

fn child_dispatch_elapsed() -> Duration {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_artifact_bytes: CHILD_FILE_BYTES,
        max_total_virtual_file_bytes: CHILD_FILE_BYTES,
        max_child_processes: CHILD_ITERATIONS,
        max_steps: CHILD_ITERATIONS * 100,
        ..AnalysisLimits::default()
    });
    runbox
        .write_file(
            r"C:\Temp\unrelated.txt",
            &vec![b'a'; CHILD_FILE_BYTES],
            false,
            Engine::Cmd,
            0,
        )
        .expect("virtual file fits the configured budget");
    let started = Instant::now();
    for _ in 0..CHILD_ITERATIONS {
        let result = runbox
            .process_request(ProcessIntent {
                program: "cmd.exe".into(),
                args: vec!["/c".into(), "echo hi".into()],
                command_line: "cmd.exe /c echo hi".into(),
                origin: "perf gate".into(),
                depth: 1,
                stdin: Vec::new(),
                current_directory: String::new(),
                causes: Vec::new(),
            })
            .expect("child dispatch succeeds")
            .expect("child produces a result");
        assert_eq!(result.stdout_lines(), ["hi"]);
    }
    started.elapsed()
}
