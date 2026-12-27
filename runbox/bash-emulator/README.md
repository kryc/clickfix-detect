# bash-emulator

Hermetic, bounded Bash-compatible shell emulation for macOS and Linux ClickFix
payload analysis.

The emulator tokenizes source into a span-preserving document, parses typed
pipelines and compound commands, expands shell variables without invoking the
host shell, and routes external commands through `emulator-core::ProcessIntent`.
Files and directories use a deterministic virtual macOS or Linux host; no
native command is executed.

Supported language surfaces include:

- single and double quotes, escapes, variables, parameter defaults, positional
  parameters, command substitution, backticks, arithmetic substitution, and
  tilde expansion;
- command lists, `&&`, `||`, pipelines, groups, subshells, functions, `if`,
  `for`, C-style arithmetic `for`, `while`, and `until`;
- assignments, exported variables, shell functions, positional arguments,
  indexed arrays, IFS field splitting, virtual wildcard expansion,
  return/exit/break/continue flow, and bounded loops. Assignment values keep
  their spaces; field splitting applies to unquoted expansions, not literals;
- stdin/stdout/stderr pipelines, expandable and quoted heredocs, `<<-` tab
  stripping, input and output process substitution, and file redirection,
  including byte-preserving pipes, binary-safe Base64 and GZip decode
  pipelines, and advancing input cursors for `read`;
- common builtins and virtual filesystem operations, including deterministic
  `ls`, `ls -a`/`-A`, `ls -l`, and file operands for `head`, `tail`, `grep`,
  `sort`, `uniq`, and `wc`.

Run commands from the `runbox/` workspace root.

```console
cargo run -p bash-emulator -- -c 'name=world; echo "hello $name"'
cargo run -p bash-emulator -- --platform linux -c 'pwd; echo "$HOME"'
cargo run -p bash-emulator -- --file sample.sh --arg one --arg two
cat sample.sh | cargo run -p bash-emulator
```

Use `--platform macos|linux`, `--trace` to print typed effects, and
`--env NAME=VALUE` to override the deterministic environment.

For transient compatibility corpora, run the parser-only checker:

```console
cargo run -p bash-emulator --example corpus_check -- path/to/corpus
```

It recursively tokenizes and constructs ASTs for shell scripts, aggregates
diagnostics, isolates parser panics per file, and never executes corpus input.
