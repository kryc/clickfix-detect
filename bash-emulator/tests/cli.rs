use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn cli_emulates_bash_source() {
    let output = Command::new(env!("CARGO_BIN_EXE_bash-emulator"))
        .args(["-c", "name=world; echo \"hello $name\""])
        .output()
        .unwrap();

    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        "hello world"
    );
    assert_eq!(output.stderr, [] as [u8; 0]);
}

#[test]
fn cli_selects_linux_host() {
    let output = Command::new(env!("CARGO_BIN_EXE_bash-emulator"))
        .args(["--platform", "linux", "-c", "pwd; echo \"$HOME\""])
        .output()
        .unwrap();

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.lines().all(|line| line == "/home/analysis"));
    assert!(stdout.contains("/home/analysis"));
    assert_eq!(output.stderr, [] as [u8; 0]);
}

#[test]
fn cli_environment_override_keeps_verbatim_name() {
    let output = Command::new(env!("CARGO_BIN_EXE_bash-emulator"))
        .args(["--env", " =x", "-c", "echo ok"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stdout).unwrap(), "ok\n");
    let invalid = Command::new(env!("CARGO_BIN_EXE_bash-emulator"))
        .args(["--env", "=x", "-c", "echo no"])
        .output()
        .unwrap();
    assert!(!invalid.status.success());
}

#[test]
fn piped_interactive_session_keeps_state_and_stops_at_exit() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_bash-emulator"))
        .arg("--interactive")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"name=world\n\necho \"$name\"\n:quit\necho ignored\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stdout).unwrap(), "world\n");
}
