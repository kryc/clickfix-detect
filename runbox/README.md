# Runbox workspace

Runbox provides a virtual host, interpreters, and inspectors for bounded
emulation without running native payloads. Its crates and samples are
independent of the ClickFix workspace.

From this directory, run `cargo test --locked --workspace --all-targets` to
test Runbox, or `cargo run -p runbox-emulator` to start its interactive shell.
The parent ClickFix workspace uses these crates through local path dependencies.

`VirtualHost::create_hard_link` creates a second path for the same virtual
file without copying data or charging file/byte quotas twice. Linked paths
share file identity and metadata on Windows, Linux, and macOS. Linking a
baseline file promotes its shared identity once under the normal retained-file
quotas so its paths are reportable; unlinking one path preserves the remaining
links and open-handle semantics.
