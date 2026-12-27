use bash_emulator::BashEmulator;
use clap::{Parser, ValueEnum};
use cli_support::EnvironmentOverride;
use emulator_core::{AnalysisLimits, Host, HostPlatform, HostSnapshot, VirtualHost};
use std::io::{self, IsTerminal};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "bash-emulator",
    about = "Hermetically emulate Bash scripts on a virtual macOS host"
)]
struct Arguments {
    /// Script supplied directly as a positional argument.
    #[arg(value_name = "SCRIPT", conflicts_with_all = ["command", "file"])]
    positional: Option<String>,

    /// Script supplied as a command string.
    #[arg(short = 'c', long, value_name = "SCRIPT", conflicts_with_all = ["positional", "file"])]
    command: Option<String>,

    /// Read script input from a file. File access occurs before emulation.
    #[arg(short = 'f', long, value_name = "PATH", conflicts_with_all = ["positional", "command"])]
    file: Option<PathBuf>,

    /// Positional script argument. May be repeated.
    #[arg(long = "arg", value_name = "VALUE")]
    file_args: Vec<String>,

    /// Force interactive mode, including when standard input is piped.
    #[arg(
        short = 'i',
        long,
        conflicts_with_all = ["positional", "command", "file"]
    )]
    interactive: bool,

    /// Print the emulation trace to standard error.
    #[arg(long)]
    trace: bool,

    /// Select the deterministic POSIX host environment.
    #[arg(long, value_enum, default_value = "macos")]
    platform: ShellPlatform,

    /// Override a virtual environment variable. May be repeated.
    #[arg(long = "env", value_name = "NAME=VALUE", value_parser = EnvironmentOverride::parse_verbatim)]
    environment: Vec<EnvironmentOverride>,

    /// Maximum emulation steps.
    #[arg(long, default_value_t = 20_000)]
    max_steps: usize,

    /// Maximum recursive execution depth.
    #[arg(long, default_value_t = 12)]
    max_depth: usize,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ShellPlatform {
    Macos,
    Linux,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("bash-emulator: {error}");
        std::process::exit(2);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let arguments = Arguments::parse();
    if arguments.interactive
        || (arguments.positional.is_none()
            && arguments.command.is_none()
            && arguments.file.is_none()
            && io::stdin().is_terminal())
    {
        return run_interactive(&arguments);
    }
    let (source, script_name) = read_input(&arguments)?;
    let mut host = create_host(&arguments);
    let mut emulator = BashEmulator::new();
    let result =
        emulator.emulate_with_args(&source, &script_name, &arguments.file_args, &mut host, 0)?;
    print_result(&result);
    if arguments.trace {
        print_trace(&host.snapshot(), 0);
    }
    Ok(())
}

fn run_interactive(arguments: &Arguments) -> Result<(), Box<dyn std::error::Error>> {
    cli_support::run_line_session(&mut BashSession {
        emulator: BashEmulator::new(),
        host: create_host(arguments),
        trace: arguments.trace,
        trace_index: 0,
    })
}

struct BashSession {
    emulator: BashEmulator,
    host: VirtualHost,
    trace: bool,
    trace_index: usize,
}

impl cli_support::LineSession for BashSession {
    fn prompt(&self) -> String {
        let host_name = match self.host.platform() {
            HostPlatform::MacOs => "mac",
            HostPlatform::Linux => "linux",
            HostPlatform::Windows => "windows",
        };
        format!(
            "analysis@{host_name}:{}$ ",
            self.emulator.current_directory()
        )
    }

    fn is_exit(&self, line: &str) -> bool {
        matches!(line, "exit" | "quit" | ":exit" | ":quit")
    }

    fn evaluate(&mut self, line: &str) {
        evaluate(
            line,
            &mut self.emulator,
            &mut self.host,
            self.trace,
            &mut self.trace_index,
        );
    }
}

fn evaluate(
    source: &str,
    emulator: &mut BashEmulator,
    host: &mut VirtualHost,
    trace: bool,
    trace_index: &mut usize,
) {
    match emulator.emulate(source, host, 0) {
        Ok(result) => print_result(&result),
        Err(error) => eprintln!("bash-emulator: {error}"),
    }
    let snapshot = host.snapshot();
    if trace {
        print_trace(&snapshot, *trace_index);
    }
    *trace_index = snapshot.trace.len();
}

fn create_host(arguments: &Arguments) -> VirtualHost {
    let limits = AnalysisLimits {
        max_steps: arguments.max_steps,
        max_depth: arguments.max_depth,
        ..AnalysisLimits::default()
    };
    let mut host = match arguments.platform {
        ShellPlatform::Macos => VirtualHost::macos(limits),
        ShellPlatform::Linux => VirtualHost::linux(limits),
    };
    for variable in &arguments.environment {
        host.set_environment(&variable.name, &variable.value);
    }
    host
}

fn read_input(arguments: &Arguments) -> Result<(String, String), io::Error> {
    cli_support::read_source(
        arguments.file.as_deref(),
        arguments.command.as_deref(),
        arguments.positional.as_deref(),
        io::stdin(),
    )
    .map(|(source, label)| (source, label.unwrap_or_else(|| "bash".into())))
}

fn print_result(result: &bash_emulator::BashResult) {
    for line in &result.stdout {
        println!("{line}");
    }
    for line in &result.stderr {
        eprintln!("{line}");
    }
}

fn print_trace(snapshot: &HostSnapshot, start: usize) {
    for event in snapshot.trace.iter().skip(start) {
        eprintln!(
            "[{:04}] {:?}/{:?}: {}",
            event.sequence, event.engine, event.kind, event.message
        );
    }
}
