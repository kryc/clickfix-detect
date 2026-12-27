# Runbox workspace

Runbox provides a virtual host, interpreters, and inspectors for bounded
emulation without running native payloads. Its crates and samples are
independent of the ClickFix workspace.

From this directory, run `cargo test --locked --workspace --all-targets` to
test Runbox, or `cargo run -p runbox-emulator` to start its interactive shell.
The parent ClickFix workspace uses these crates through local path dependencies.
