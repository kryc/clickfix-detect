# ClickFix payload detector

This workspace statically interprets ClickFix-style command chains without
executing host processes, loading assemblies, or writing to the host filesystem
or registry. Network access is disabled by default and available only through
an explicit bounded public-HTTP(S) opt-in.

## Workspace

Runbox lives in the separate [`kryc/runbox`](https://github.com/kryc/runbox)
repository and is linked here as the `runbox/` Git submodule. ClickFix uses
Runbox through local path dependencies. Clone with `--recurse-submodules`, or
run `git submodule update --init --recursive` after cloning. Each workspace
has its own lockfile.

| Package | Purpose |
| --- | --- |
| `script-signature-inspector` | Bounded Authenticode signature-block inspection for PowerShell and other signable scripts |
| `cli-support` | Private shared native CLI helpers for input, environment overrides, and interactive sessions |
| `binary-inspector` | Bounded structural inspection for untrusted PE, ELF, thin Mach-O, and universal Mach-O bytes |
| `emulator-core` | Shared trace events, evidence, artifacts, limits, host traits, and the in-memory virtual host |
| `cmd-emulator` | Standalone, tokenized and AST-driven `cmd.exe`/batch emulation with virtual files and typed process intents |
| `bash-emulator` | Standalone, tokenized and AST-driven Bash emulation on deterministic virtual macOS and Linux hosts |
| `powershell-emulator` | Span-preserving PowerShell parsing and bounded hermetic interpretation |
| `windows-script-emulator` | Bounded JScript/VBScript interpreter for WScript, CScript, HTA, scriptlet, and COM behavior |
| `runbox-emulator` | Windows command dispatch, virtual process recursion, launcher modeling, and a cross-emulator interactive shell |
| `clickfix-detect` | Weighted detection rules, Rust API, human/JSON reports, and the CLI |
| `clickfix-wasm` | Browser-safe wasm-bindgen wrapper around `clickfix-detect` |

The Windows Script emulator parses JScript hexadecimal literals and reports
unexpected trailing expression tokens as syntax errors.
Virtual filesystem access rejects file-valued parent components, including
components traversed before `..`; Bash reports these as ordinary path errors.
Creating a virtual file updates its parent directory's modification time;
deleting one does too, while rewriting an existing file does not.
Registering a new virtual executable follows the same creation rule.
Executable registrations rejected by resource limits leave parent directories
and their timestamps unchanged.
Executable registration checks parent search access and, when creating a
file, parent write access.
Moving a virtual file updates both source and destination parent modification
times, except for same-path moves.
Creating virtual directories also updates their parent modification times,
including parents created implicitly; removing a directory updates its parent.
Bash `ls` updates access time for successfully read directories without
changing timestamps for denied reads or file-only operands.
Bash file tests and listings use available file metadata without reading file
contents or changing file access times.
Modeled external POSIX `ls` and `find` also record successful directory reads.
Bash glob expansion likewise records successfully read directories.
Bash `touch -a` and `touch -m` update only the selected timestamp.
Bash `touch -c` avoids creating missing files, and `--` ends option parsing.
Bash `touch -r` copies selected access and modification times from a virtual
reference file or directory; an empty reference is rejected.
Bash `touch` updates existing file timestamps without modifying file contents.
Bash `touch -r` distinguishes invalid parent components from denied traversal.
Bash `touch` reports invalid target parents even with `-c`.
Bash `ls` also distinguishes invalid parents from denied traversal.
The modeled external POSIX `ls` and `find` report the same distinction.
Virtual timestamp setters report invalid parent components without changing
the normalized target; virtual mode setters do the same.
Virtual attribute setters also reject file-valued parent components.
Bash and external POSIX `chmod` report invalid parent components and continue
processing other targets.
Runbox process and network data types remain available from the `emulator-core`
crate root.
Runbox's built-in platform defaults remain available through `VirtualHost`.
Its snapshot and retained-evidence accessors remain on `VirtualHost`.
Binary and script inspection methods also remain on `VirtualHost`.
Process registration and lifecycle methods remain on `VirtualHost`.
Virtual-file handle methods also remain on `VirtualHost`.
Network request recording remains part of `VirtualHost`.
PowerShell conversion builtins retain their existing behavior.
PowerShell provider filesystem copy and move handling is isolated in its own
module.
PowerShell byte-array casts preserve individual numeric byte values.
PowerShell memory-stream aliases and binary readers and writers share stream
contents and position. The Rust `Value::Stream` variant has shared identity;
serialization produces a map snapshot and deserialization does not restore
that identity. Assignments containing shared streams are rejected to prevent
reference cycles. PowerShell FileStream aliases also share contents and position.
For accessible existing files, FileStream uses stable virtual handles for
BinaryReader and `ReadByte` reads, writes and resizing, including after moves
or deletion. Static and `New-Object` FileStream constructors share this behavior.
StreamReader `ReadToEnd` reads from and advances a shared underlying stream.
MemoryStream also supports `ReadByte`, returning -1 at end of stream.
Stream position assignments reject negative and nonnumeric values without
changing the shared position.
The static and `New-Object` FileStream constructors model `CreateNew`, `Create`,
`Open`, `OpenOrCreate`, `Truncate` and `Append` file modes. Append streams are
write-only and cannot seek or truncate before their original end. FileStream
also enforces `Read`, `Write` and `ReadWrite` access modes and rejects invalid
explicit file modes.
Hosts without handle support and inaccessible or missing files retain path-based fallback.
The modeled `Data` property is a snapshot. Readable handle-backed streams
refresh it on writes and resizing; write-only streams update the cached snapshot
without rereading the file, and unreadable files expose no content snapshot.
Nested single-command cmd groups containing batch calls resume without growing
the native call stack. Groups with simple command preludes followed by a
batch call also use bounded-stack continuations, including conditional calls and
commands following the call within the group.
Pipeline-specific cmd batch continuation handling is isolated from other
batch continuation logic.
Runbox cooperative scheduler and child I/O integration tests live in dedicated
test modules.
Literal batch calls in supported pipelines also use bounded-stack continuations,
including calls that receive input from earlier stages or follow simple commands.
Supported pipelines can also resume after a preceding literal batch call and
respect conditional chain operators, including calls after a skipped pipeline.
Ungrouped preceding batch calls with safe positional or environment expansions
also use bounded-stack continuations; complex expansions retain the fallback.
Supported pipelines can contain multiple literal batch calls.
Single-command grouped batch calls before supported pipelines also resume
without growing the native call stack, as do groups with echo preludes and
supported commands after the call. Groups consisting of a call and optional
`echo` commands also support safe positional and environment expansions in the
call and `echo` arguments. These are expanded before the group executes; other
expanded group shapes fall back. Empty positional and unset environment values
are supported by these safe continuation paths, as are values containing
ASCII letters, digits, underscores, hyphens, and periods.
Cmd `exit` and `exit /b` preserve the current status when no code is supplied.
Cooperative Bash `wait -n` selects the first completed unwaited child when
completion order is available.
Top-level cooperative `wait` supports file and stream output redirections.
Redirected input remains open while `wait` is suspended, without being read.
On the built-in virtual host, opening that input does not emit a file-read event.
Cooperative wait handling is organized in the Bash emulator's
`execution_wait` module.
Bash stream and file redirection handling is organized in its `redirections` module.
Bash simple-command execution is organized in its `simple` module.
Function invocation retains its positional and flow-state restoration behavior.
Bash compound-command dispatch delegates loop forms, case and redirection to
focused handlers in the `compound` module.
Windows Script member operations are organized separately from runtime control
flow.
Bash `touch -t` accepts POSIX numeric timestamps in UTC.
Bash `touch` treats an empty target as a missing path, not the current directory.
Linux and macOS virtual paths preserve spaces, quotes and literal backslashes.
Modeled POSIX `tar` resolves archive paths against the process working
directory and preserves literal backslashes during creation and extraction.
Windows archive extraction rejects `..` path components without rejecting
ordinary names ending in dots.
Bash `ls` rejects an explicitly empty operand instead of listing the current directory.
Bash `rm` never interprets an empty operand as the current directory.
Bash `rm` recognizes force and recursive flags only in the option portion.
Bash `rm` refuses directories without the recursive option, including with `-f`.
Bash `rm` reports operand errors while continuing with later operands.
Fallible virtual-file and directory deletion report file-valued parent components.
Directory-access checks also distinguish file-valued parents from denied access.
Direct virtual-file handle opens likewise report file-valued parent components.
Bash `mkdir` and `rmdir` reject empty directory operands.
Bash `chmod` rejects empty operands without changing the current directory.
Bash `cp` and `mv` accept virtual directories as destinations for files and
reject empty path operands.
Runbox file and directory snapshots include modeled attributes and POSIX mode
bits; ClickFix's existing report schema remains unchanged.
PowerShell direct file access resolves POSIX paths against the virtual host's
working directory without rewriting case or literal backslashes.
PowerShell directory enumeration preserves POSIX names and respects virtual
directory access permissions.
Recursive PowerShell copies and moves preserve POSIX subtree boundaries and
virtual directory modes.
Recursive PowerShell removal also distinguishes POSIX backslashes in filenames
from directory separators.
PowerShell direct POSIX access checks traversal permissions before resolving
parent components.
Recursive PowerShell transfers check destination traversal before normalization.
Recursive PowerShell removal also checks the original path before deleting descendants.
PowerShell renames preserve POSIX parent paths and literal backslashes in names.
PowerShell path joining and splitting use the virtual host's separators.
Modeled `.NET Path.Combine` and `GetFileName` also follow the virtual platform,
including rooted path replacement and POSIX literal backslashes.
Modeled `.NET Path.GetTempPath` uses the virtual environment and platform.
PowerShell `.NET Directory.Exists` checks virtual directory metadata, including empty directories.
PowerShell `.NET File.Exists` uses virtual metadata when the host provides it,
without reading file content.
PowerShell `.NET File.Move` delegates directly to the virtual host and reports
missing sources. Modeled `.NET File.Copy` and `File.Move` reject existing
destinations unless their overwrite argument is true.
Modeled `.NET File.Delete` produces no output and reports deletion failures.
PowerShell `.NET Directory.CreateDirectory` creates virtual directories and reports errors.
PowerShell `.NET Directory.GetFiles` supports filename `*`/`?` patterns and
top-directory or recursive searches, with directory access checks. Patterns
containing path separators are not modeled.
PowerShell ZIP extraction preserves POSIX directory and filename separators.
PowerShell ZIP creation also preserves literal backslashes in POSIX filenames.
Path normalization helpers remain available from the `emulator-core` crate root.
Changed timestamps on baseline directories are included in Runbox snapshots.
PowerShell casts bind before binary comparisons, including `-is` and `-isnot`.
PowerShell distinguishes `int`/`int32` from explicitly cast `long`/`int64`
values during type checks and modeled integer operations.
PowerShell append operations use file-size metadata when read access is denied,
avoiding a byte-order mark in the middle of a write-only file.
`Get-Content`, `Import-Csv`, `Format-Hex`, and file-based `Select-String`
distinguish missing files from access denial and support `-ErrorAction` for
those failures and file-valued parent components.
`Set-Content`, `Add-Content`, and `Out-File` also report file-valued parent
components as command errors and respect `-ErrorAction`.
PowerShell `Test-Path` checks file and directory metadata without requiring
file-read permission, while respecting parent-directory search permissions.
`Get-Item` and `Get-ChildItem` use file-size metadata rather than reading
virtual file contents when the host provides it.
`Get-ChildItem` checks read access to its requested directory and honors
`-ErrorAction` on denial; recursive listings skip inaccessible subtrees.
PowerShell `Move-Item` and `Rename-Item` can move unreadable files when directory
permissions allow.
Direct `Move-Item` operations report file-valued destination parents and
respect `-ErrorAction`.
PowerShell `Copy-Item` reports unreadable sources and unwritable destinations,
including during recursive copies, and respects `-ErrorAction`. It also reports
file-valued parent components in direct source and destination paths.
Recursive `Copy-Item` and `Move-Item` also report file-valued destination
parents before moving or copying directory contents.
Recursive copies and moves skip unreadable source directories and retain
source trees when a subtree could not be traversed.
Recursive copies apply preserved directory permissions after copying contents,
so nonwritable source directory modes do not block the copy itself.
Failed `New-Item` directory creation does not leave a phantom provider entry.
`New-Item` reports file-valued parent components and respects `-ErrorAction`.
Missing `Copy-Item` and `Move-Item` sources also report an error.
`Get-Random -Count` is bounded by the configured iteration limit and records
limit exhaustion even when tracing is disabled.
PowerShell pipeline collection builtins are organized separately from the
remaining extended commands. Session, alias and variable commands also have a
separate dispatcher, as do archive commands.
Standalone batch `CALL :label` lines use iterative continuations, including
ordinary expansion and supported double-expanded labels. Label calls in
non-pipeline command chains can also use continuations, including successive
label calls after skipped or unsuccessful calls. A single unexpanded label call
in a group can also use a continuation. More complex groups, pipelines, and
other repeated-expansion forms still use recursive execution. Batch `FOR /L`
generates values as needed and stops at integer overflow.
Skipped conditional call pipelines are processed without growing the native stack.
Parenthesized pipelines return their captured output without leaking
intermediate pipeline output.
Cmd `FOR` loop body redirections are evaluated on each iteration.
Cmd `dir` uses file-size metadata rather than reading contents when available;
`dir /b` never needs file contents. Its enumeration and rendering are isolated
from the other file builtins.
Golden reports for inert benign and suspicious fixtures guard detector output.
ClickFix input, download/execution, behavior, and PowerShell signature rules
live in focused modules and share a separate causal-evidence module.
Windows Script text-file streams keep per-stream read/write positions and
retain file identity across moves and deletion when the host supports handles.
Writes through an unlinked stream remain available as evidence.
Host write handles also support resizing after moves or deletion, retaining
unlinked changes as evidence without changing the handle position.
Read-write leases use one handle and a shared position for reads and writes,
and require both read and write access when opened.
Oversized positioned writes are rejected and recorded as resource limits.
The `AtEndOfStream` property reflects the current virtual file size.
Like stream reads and closes, it rejects a handle used with an unrelated host.
Unreferenced text streams are reclaimed when opening another stream at the
handle limit, including during nested JScript and VBScript execution. Cyclic
references are collected between submissions and, when capacity is exhausted,
between top-level JScript statements.
Text streams also support character-counted `Read` and `SkipLine`.
Handle-backed reads fetch only the requested range or line, rather than the
entire virtual file.
`OpenTextFile` requires the create flag for a missing file.

Dependencies flow from `clickfix-detect` to `runbox-emulator`, which dispatches
to `powershell-emulator`, `cmd-emulator`, `bash-emulator`, and
`windows-script-emulator`.
Virtual-host regression tests live in `runbox/emulator-core/src/tests.rs`.
Runbox profile and limit definitions are grouped in
`runbox/emulator-core/src/profile.rs` and re-exported by `emulator-core`.
The shared `Host` contract is in `runbox/emulator-core/src/host.rs`.
Shared trace and observable models are in `runbox/emulator-core/src/events.rs`.
Bash file utility implementations are grouped in
`runbox/bash-emulator/src/builtins/files.rs`.
Bash text utility implementations are in `runbox/bash-emulator/src/builtins/text.rs`.
Cmd batch continuations are in `runbox/cmd-emulator/src/continuations.rs`.
The `VirtualHost` host-trait implementation lives in
`runbox/emulator-core/src/virtual_host.rs`.
Virtual-file and directory metadata operations are in
`runbox/emulator-core/src/file_metadata.rs`.
Virtual-file moves avoid decompressing source contents unless the destination
requires inspection; displaced open files still retain their contents.
PowerShell output-command dispatch lives in
`runbox/powershell-emulator/src/builtins/output.rs`.
PowerShell control-flow handlers live in
`runbox/powershell-emulator/src/engine_control/flow.rs`.
PowerShell path-command dispatch lives in
`runbox/powershell-emulator/src/builtins/paths.rs`.
PowerShell .NET text and encoding dispatch lives in
`runbox/powershell-emulator/src/dotnet/text.rs`.
PowerShell .NET filesystem dispatch lives in
`runbox/powershell-emulator/src/dotnet/filesystem.rs`.
PowerShell .NET environment dispatch lives in
`runbox/powershell-emulator/src/dotnet/environment.rs`.
PowerShell .NET stream dispatch lives in
`runbox/powershell-emulator/src/dotnet/streams.rs`.
PowerShell .NET compression dispatch lives in
`runbox/powershell-emulator/src/dotnet/compression.rs`.
PowerShell ZIP extraction bounds staged expanded bytes and entries by the
configured virtual-file limits and rejects over-limit archives without partial writes.
PowerShell stream writes and length increases beyond the artifact-byte limit
fail without changing content; shrinking existing streams remains supported.
Failed virtual-file writes also leave the associated PowerShell stream unchanged.
PowerShell file-stream length changes update the underlying virtual file.
PowerShell stream writes honor the current position and zero-fill gaps.
File-stream construction propagates source-read resource-limit errors.
PowerShell stream operations preserve initial bytes across `New-Object` and
static constructor forms.
Invalid stream write ranges fail without changing content or position.
PowerShell stream seeks support beginning, current and end origins.
Shortening a PowerShell stream moves a past-end position to the new end.
Invalid PowerShell stream lengths fail without changing virtual-file content.
PowerShell `BinaryReader.ReadBytes` advances its modeled stream cursor; the
reader's stream object does not yet share identity with the original variable.
Invalid read counts fail without advancing the modeled cursor.
PowerShell gzip and zlib decompression also respects the artifact-byte limit,
including automatic decoding and modeled compression streams.
Signature verification is isolated from script decoding and block parsing in
`runbox/script-signature-inspector/src/verification.rs`, with RFC 3161
timestamp verification separated from the main CMS processing routine.
Cross-emulator Windows primitives live under `emulator_core::windows`. Every
package uses the contracts in `emulator-core`; external commands return typed
synchronous results when runbox has a model and remain deferred intents
otherwise.
Embedders can register a `CommandHandler` with `Runbox::register_command` to
model commands or interpreters using the virtual `Host`. Matching uses an
ASCII-insensitive executable basename on every platform; registered handlers
override built-in models but do not bypass virtual native-binary checks.
`unregister_command` restores normal dispatch. Handlers receive the launch
context and return byte streams, exit status, stdin consumption, and causes;
their output is also represented as lossy text in trace events. Handler code
is trusted embedder code, not sandboxed by Runbox.
`ProcessIntent::stdin` carries exact bytes, including binary data and final
newlines; text-oriented models can use `stdin_lines()` for a lossy line view.
Bash forwards inherited and redirected stdin to external processes.
Associated shell scripts also inherit their caller's stdin bytes.
Missing Bash script files and missing `-c` arguments produce diagnostics and
nonzero exit statuses for both synchronous and scheduled launches.
PowerShell launch errors likewise return diagnostics and nonzero status,
including missing or unreadable files and invalid or missing command arguments.
PowerShell `exit` values propagate to Runbox child process results.
Exit values are not written to the PowerShell success stream.
PowerShell `Write-Host -NoNewline` preserves the missing newline in child
stdout; `PowerShellEmulator::stdout_bytes` exposes the modeled bytes while
`drain_stdout` retains its output-item interface. Explicit Boolean switch
values are respected.
On POSIX platforms, explicit process paths also require searchable parent
directories, even when the target file does not exist.
`BashEmulator::start_execution` supports resumable submissions that yield
between top-level pipelines. Callers must preserve one host execution scope
across all steps. With cooperative background enabled, standalone brace and
subshell groups, loops and `if`/`case` statements without output redirection,
and literal function calls without output redirection also yield between their
pipelines, including when negated. Multi-stage pipelines yield between stages
and within supported compound stages; stages run sequentially with buffered
output and do not yet have separate process records. Functions named like
declaration builtins retain declaration-style assignment argument expansion,
and calls can include assignment prefixes and input redirection.
Output-redirected groups containing only literal, unshadowed `:`, `true`,
`false`, `cat`, `cd`, `echo`, `export`, `printf`, `pwd`, and `read` commands
write incrementally in direct and cooperative execution, emitting file-write events for their individual
writes. They also yield between commands when cooperative execution is enabled.
Subshell groups do not yet receive separate process records. Simple commands
and other output-redirected compound commands remain synchronous.
The virtual host can suspend and resume process records while preserving the
active process context for child launches.
Its outer execution scopes can also be suspended and resumed without resetting
their step budgets; tokens are specific to their originating host.
An active outer scope can create child scope tokens that share its execution
step budget, even when parent and child are resumed in different orders.
Nested Bash processes report how many stdin bytes they read, so later commands
can consume the remainder, including through POSIX process wrappers. Other
process models may still consume all input; modeled Linux identity, date,
process-control and file utilities leave it unread, as does POSIX Base64 when
it reads a file operand or reports a missing file.
Modeled crontab likewise leaves stdin unread when it reads a file or reports a
missing file.
POSIX Base64 and crontab distinguish unreadable files from missing files.
Linux external `ls` checks directory access and reports explicit file operands.
Listing the root directory does not include an empty entry for the root itself.
Linux external `find` reports inaccessible directories without traversing them.
Direct virtual-host path access checks search permission on directories
encountered before `..`, even when normalization removes those components.
Bash file utilities, predicates, `cd`, `source`, and redirections preserve those
components for access checks.
Bash glob expansion likewise checks search access before normalizing `..`.
Unreadable directories do not produce Bash glob matches.
Runbox preserves parent components when checking relative POSIX launches.
POSIX utility file access also checks parent components before normalization.
Bash `touch` reports denied operands and continues with subsequent operands.
Bash `cp` reports denied destinations as command failures.
Bash `tee` reports denied destinations while preserving stdout and other writes.
External POSIX `chmod` reports denied operands without consuming stdin.
Bash `uniq` reports a denied output file as a command failure.
`ProcessResult::stdout` and `stderr` are byte streams, with lossy
`stdout_lines()` and `stderr_lines()` helpers for text consumers.
`BashResult` exposes `stdout_bytes` and `stderr_bytes` when available.
`CmdResult` exposes byte streams alongside its lossy line views. Cmd built-in
output uses CRLF, while child and `type` output retain their original bytes
through pipelines and redirections. The standalone cmd CLI writes these bytes
unchanged. Cmd, like Bash, does not preserve interleaving between independently
collected stdout and stderr.
Cmd `type`, `copy`, and `FOR /F` file reads propagate resource-limit errors
instead of reporting their sources as missing.
Cmd `IF EXIST` uses available file metadata rather than reading file contents,
while checking parent-directory search access.
Many text-oriented process models reconstruct their output bytes from lines;
Bash and POSIX Base64 preserve exact modeled binary output. PowerShell's
modeled text output uses UTF-8 and LF for output items with a newline.
The Bash and POSIX Base64 models produce no output for empty input. Within
Bash, stderr redirections retain binary bytes and final-newline fidelity.
Output descriptor duplication follows redirection order; the model does not
preserve interleaving between independently collected stdout and stderr.
Synchronous child dispatch propagates exhausted analysis budgets to the
caller, including accounted-memory exhaustion, instead of treating them as an
ordinary child exit failure.
Bash, cmd, and PowerShell child commands and scripts start in the caller's
virtual directory; standalone embedders can set it with their
`set_current_directory` methods.
PowerShell propagates its current location through command, process, and
modeled COM launch paths.
PowerShell `-Command -` and `-File -` read command text from inherited stdin;
`[Console]::ReadLine()` consumes inherited input line by line. Direct modeled
native child commands also share that inherited cursor; pipeline objects are
rendered as UTF-8 lines for native children without consuming inherited stdin.
PowerShell console, pipeline and inherited native stdin staging participate in
the optional soft memory budget.
PowerShell StreamReader `ReadToEnd` accounts its read buffer and any additional
lossy UTF-8 conversion buffer during staging; a failed conversion allocation
restores the stream position. File-backed reads may also
reserve host read buffers concurrently. Byte-backed shared-stream reads avoid
full snapshots, but other stream snapshots remain unaccounted.
PowerShell static `File.ReadAllText` and `File.ReadAllBytes` propagate resource
errors from virtual-file reads.
PowerShell ADODB streams also propagate read resource errors, while COM
`FileExists` uses available file metadata without reading contents.
Bash file tests and listings propagate read resource errors when a custom host
does not provide file-size metadata.
PowerShell script invocation and `switch -File` also propagate virtual-file
read resource errors.
Invoked virtual scripts and `Invoke-Expression` emit their output once,
including when nested. Output produced while evaluating an invocation target
or argument does not suppress the invoked command's own result; assignments
inside invoked scripts do not create pipeline output.
PowerShell scripts read from stdin also count their decoded text against it.
PowerShell `-File` script text shares the budget with inherited stdin.
PowerShell `-Command` text is also accounted alongside inherited stdin.
The same applies when command arguments omit `-Command`.
PowerShell encoded-command decoding accounts both its byte buffer and decoded text.
Runbox also accounts cmd console, associated batch and native child input staging.
Cmd command text shares that budget with inherited stdin.
Cmd pipeline and redirected-input buffers remain accounted while in use,
including alongside staged child input.
Inherited Bash input staged for a cooperative process remains accounted while
the process is suspended. Bash scripts decoded from stdin are also accounted,
including replacement characters for invalid UTF-8.
Bash file-redirection input buffers retain their shared memory reservation
while in use, including across suspension; concurrent chunk staging is counted.
Bash here-string and here-document result buffers are also accounted while in
use. Here-document body staging is fallibly allocated and accounted alongside
the expanded result; expansion and parsing allocations are not comprehensively
accounted.
Bash pipeline input buffers share the budget with live redirected input and
other accounted allocations; producer output construction is not fully covered.
Bash pipeline execution and command-output aggregation are organized in
separate modules. Synchronous pipelines restore inherited causal context even
when execution fails.
Nested Bash `command` and `builtin` wrappers dispatch without growing the
native stack.
Bash `read` and its field-splitting helpers are organized separately from
other builtins.
Runbox file, directory and artifact report models are organized separately
while retaining their crate-root exports.
Output process substitution propagates virtual-file read resource errors.
Modeled `xcopy` and `robocopy` also propagate source read resource errors.
Virtual-file Bash script text shares that budget with inherited stdin.
Bash `-c` command text is also accounted for the lifetime of the process.
Associated Bash, PowerShell, batch, JScript and VBScript text is also accounted.
WScript and MSHTA propagate virtual-file resource errors instead of treating
them as missing files.
Decoded WScript and MSHTA virtual-file text shares the budget with child processes.
MSHTA launch target text is also accounted while it runs.
Decoded remote MSHTA documents are likewise accounted during execution.
With default field splitting, Bash `read` preserves carriage returns and
non-ASCII whitespace in input values.
Bash `read` uses the configured `IFS` and preserves the final variable's remainder.
Without variable names, `read` stores the unsplit line in `REPLY`.
At EOF, `read` clears its destination variables and returns a failure status.
By default, `read` interprets backslash escapes and line continuations; `-r`
preserves backslashes.
Batch label calls with simple positional or environment expansions in pipelines
use bounded-stack continuations when preceding commands are literal `echo` stages.
Modeled native text utilities can also be used as pipeline stages, including
argumentless invocations.
PowerShell output commands enumerate incoming pipeline values without inventing
output for an empty pipeline.
Other PowerShell stdin uses are not yet modeled. Cmd and batch scripts pass inherited stdin
to external children and track reported consumption, but cmd's internal pipe
model remains line-oriented. Cmd pipeline readers share a cursor, and input
redirection reads virtual files without consuming inherited stdin.
Failed associated-script launches and modeled Windows Script associations also
leave inherited stdin unread, as do modeled WScript, CScript and MSHTA launches;
those models do not yet support inherited stdin.
Modeled Windows `find`, `findstr`, `more` and `sort` report the stdin they
consume; file operands and a `find` invocation without a pattern leave it unread.
On POSIX virtual hosts these utilities also accept absolute virtual-file operands.
Unreadable or missing file operands produce a nonzero result and diagnostic.
Unredirected native-child stderr retains its bytes and newline boundaries
through PowerShell process results; PowerShell redirection remains line-oriented.
`RunboxProfile::windows()`, `macos()`, and `linux()` provide platform presets;
`Runbox::from_profile` accepts a profile with runtime limit overrides. Profiles
are serializable and accept partial `limits` overrides when deserialized.
Profiles also accept an `environment` map of string values or `null` to remove
a preset variable. Windows environment names match case-insensitively;
Linux and macOS names are case-sensitive. Overrides are applied in sorted
key order.
`limits.max_input_bytes` bounds Runbox and interpreter input in bytes, defaults
to 1 MiB, and can be raised or lowered per instance. Oversized child input
records a resource limit and stops analysis.
Optional `limits.max_accounted_memory_bytes` limits explicitly reserved logical
bytes across a Runbox host. PowerShell ZIP staging, modeled archive-utility
ZIP/TAR/CAB staging, PowerShell gzip/zlib expansion, Bash gzip expansion,
positioned virtual-file write staging, inspectable append staging, move
comparison and inspection, displaced- and deleted-file staging, virtual-file
inspection, read buffers and decompressed chunks use this budget, including
unlinked files and live-file range reads. Fallible recursive deletion reports a
memory limit when staging a child fails; earlier deletions remain in evidence.
Bash gzip and PowerShell gzip/zlib account for compressed input alongside
decompressed output during expansion. Bash gzip propagates memory exhaustion
and stops subsequent commands; exceeding its artifact-byte limit remains a
command failure.
PowerShell ZIP extraction also accounts for its source archive while extracted
files are staged and written.
PowerShell ZIP creation uses a fallible, budgeted writer and accounts for its
source alongside the resulting archive.
Runbox ZIP, TAR and synthetic CAB extraction do the same.
Runbox cabinet creation reserves its source and encoded output together and
uses fallible staging before writing the destination.
Runbox TAR creation also uses fallible, budgeted staging for the archive and
each source file.
PowerShell archive commands propagate resource errors from source-file reads.
This includes `Shell.Application` archive extraction.
Runbox archive extraction and cabinet creation likewise propagate source-read
resource errors instead of reporting those files as missing. TAR creation
also stops on such errors without writing a partial archive.
Host-trait handle reads report a host memory-limit error. The read-only range
accessor returns a memory-limit error without recording an event. With a
configured memory limit, unlinked-file handle reads and positioned writes bypass
the evidence decompression cache. Archive staging is also bounded by
virtual-file byte and count limits before extraction.
Gzip/zlib and virtual-file read reservations end when the operation returns, so
returned values and other allocations are not covered; this is not a total
memory or WASM memory limit. Custom hosts must provide a shared
`Host::memory_budget` to participate.

`limits.max_steps` is a cumulative session budget; optional
`limits.max_execution_steps` limits each top-level submission separately,
including nested interpreters and child processes. It defaults to `None`, and
the execution budget resets even when a submission ends with an error.
`Detector::new` uses the same configurable input limit before prefiltering;
byte-oriented callers can use `DetectorInput::from_bytes_with_limit` when
using a non-default limit. The CLI and current WASM exports use the 1 MiB default.
The common byte-oriented `*`/`?` shell matcher lives in
`emulator_core::pattern`; Windows callers use ASCII-insensitive matching and
POSIX callers use case-sensitive matching.
PowerShell retains its separate regex-based wildcard rules and reuses compiled
patterns within provider and property filters.
`emulator_core::content` provides chunk-addressed compressed storage with
bounded decompression caching and incremental content building.
Live-file range reads decompress only the unfinished blocks intersecting the
requested range rather than materializing the entire unfinished chunk.
`VirtualHost` stores captured artefacts in this compressed store and exposes
their complete bytes through `artifact_content` and `artifact_content_range`.
Executable path lookup uses file metadata, and binary inspection probes the
stored prefix before decompressing a virtual file.
Virtual file and directory prefix listings seek directly to the matching range.
Deleted virtual files also remain available through `deleted_files`,
`deleted_file_content`, and `deleted_file_content_range`, while freeing their
virtual-disk capacity. Artefacts and deleted files share the runtime-configurable
`max_total_evidence_bytes` logical-byte budget. The item that fills or exceeds
it is retained in full, then emulation stops and ClickFix reports a partial
analysis; a recursive deletion can consequently stop partway through.
Moving or renaming a file does not create deleted-file evidence. Custom
`Host` implementations must override `move_file` to support moves between
distinct paths; its default refuses them to avoid modifying aliases. The
virtual host moves files without needing spare file slots or disk capacity;
both regular and legacy moves preserve the source executable status. Same-path
moves do not rewrite or promote the file. Recursive directory moves can stop
partway through if a later move fails.
PowerShell rejects moving a directory into itself or one of its descendants.
The host currently models one volume for all virtual paths. Its logical
capacity is set by `AnalysisLimits::max_virtual_volume_bytes`, independently
of the retained-file analysis budget. `VirtualHost::virtual_volume` reports
capacity and usage, including baseline files; deleted-file evidence does not
consume volume space. Capacity is a `u64` even on WASM; the default is
`u64::MAX`.
The modeled cmd `dir` command reports the virtual volume's available space.
An artefact's `truncated` field refers to its report preview, not its stored
bytes. `Detector::analyze_with_mode_retaining_runbox` returns the report and
the Runbox, allowing callers to query these bytes after analysis (including
partial analysis). A prefilter-only result has no Runbox. Serialized ClickFix
reports contain previews, not the content store. Live virtual files use
compressed, content-addressed 64 KiB chunks and logical-byte disk quotas;
their incomplete chunk uses compressed staging blocks and a small raw tail.
`virtual_file` preserves its borrowed API by retaining a decompressed copy
until that file changes or the host is dropped. Use
`virtual_file_content_range` for bounded reads without retaining that copy.

On Linux and macOS virtual hosts, relative file paths remain relative and
unresolved leading `..` components are preserved during normalization.
`VirtualHost::virtual_file_display_path` and
`virtual_directory_display_path` expose preserved path spelling; lookup and
existing report paths retain their platform-specific normalization.
`VirtualHost::virtual_file_id` exposes a host-local identity that survives
moves and changes when a file is removed and recreated. Use
`VirtualHost::create_hard_link` or `Host::create_hard_link` to add another
path for the same file on Windows, Linux, and macOS. Hard links share content,
metadata, and identity; linked paths to an already-retained file do not consume
additional file or byte quota. Linking a baseline file promotes its shared
identity once under the normal retained-file quotas so its paths appear in
snapshots. `AnalysisLimits::max_virtual_hard_links` bounds the total number of
additional link paths beyond each file's first path (default 4,096), independent
of content and volume accounting. Unlinking or replacing a link frees a slot.
Unlinking one path leaves the other links and open handles attached to the same
file, while removing its final path preserves open-handle behavior.
Bash `ln` supports hard-link operands, including multiple sources targeting a
directory and `--`; options such as `-s` and `-f` are not modeled.
Cmd `mklink /H` creates hard links; symbolic-link and junction modes are not
modeled.
`VirtualHost` can query and set Windows-style read-only, hidden, system, and
archive attributes on files and directories; file attributes follow identity
across moves and are retained in deleted and displaced file metadata.
Runbox records file creation, modification, and access times in milliseconds,
using the configured virtual clock. They follow file identity across moves and
are retained in Runbox file snapshots and deleted/displaced metadata. ClickFix's
existing report format does not yet include these timestamps.
Runbox also stores directory timestamps and initializes them on creation;
directory reads and entry changes do not yet update them automatically.
File writes, executable registration, and moves reject directory destinations;
directory creation rejects an existing file at the same path.
PowerShell recursive directory copies and moves retain directory attributes and
empty directories; PowerShell file copies retain file attributes. Directory
traversal is bounded by the loop-iteration limit and stops before copying if
that bound is exceeded. When a recursive file move hits its traversal limit, the
report is partial and source directories remain available. On Windows,
read-only files reject new writes, write handles, and replacement by a move;
handles opened before the attribute was set retain write access.
Deletion requires an explicit force option, including `del /f`,
`Remove-Item -Force`, and `FileSystemObject.DeleteFile`'s force argument.
Other attribute restrictions and automatic attribute updates are not yet modeled.
Attribute-change trace events include the resulting flag values.
`VirtualHost::event_log()` exposes a bounded ring of immutable event
observations: read pages with an `EventCursor`, inspect `missed` for overwritten
events, and resume with the returned cursor. It uses `max_trace_events` as its
capacity and retains the most recent observations, independently of the report
trace, which retains the earliest events. Observations reflect emission-time
data; later network response details remain available in the report trace and
network activity records. `event_log_mut().subscribe(capacity)` creates an
optional nonblocking live subscription; a full queue drops observations and
the subscription reports their count. Subscriber count and queue size are
bounded by `max_event_subscribers` and `max_event_subscriber_queue`; dropping
the subscription releases its slot. Cloned hosts do not inherit subscriptions.
Virtual files also carry POSIX mode bits (default `0644`, or `0755` for
predefined executables); execute bits control the modeled executable status.
Other permission bits are not yet enforced. Modes follow file moves and are
retained in deleted and displaced file evidence.
Directories carry independent POSIX mode metadata, defaulting to `0755`; it is
not yet enforced. For files on POSIX profiles, new reads and writes require the
corresponding owner bit; existing handles remain valid after a mode change.
The model currently treats the virtual user as the owner. The legacy `read_file`
API reports denied reads as absent; `try_read_file` and handle opens return
access denied. Bash `cat` reports permission errors separately from missing
files. PowerShell copies preserve file modes and recursive directory copies and
moves preserve directory modes.
Bash `touch` creates missing files without replacing the contents of existing
files, even when their contents are not readable. It updates file access and
modification times using the virtual clock, and updates existing directories
without creating files at their paths.
Missing or unreadable Bash input redirections fail without executing the command.
Bash opens output redirects before running the command, and preserves opened
virtual write handles across permission changes.
Input and output redirects are opened in their specified order.
Redirect errors follow any earlier stderr redirections.
Bash releases replaced output handles unless another descriptor still shares them.
Bash text tools report unreadable file operands while continuing with readable ones.
Sourcing an unreadable Bash script reports permission denial without executing it.
Bash `base64`, `gzip`, and `cp` report unreadable operands as permission errors.
On Linux and macOS, virtual file path access requires search permission on each
existing parent directory; previously opened handles remain usable.
Creating a virtual file also requires owner-write permission on its nearest
existing parent directory.
Moving a virtual file does not require permission to read its contents.
On POSIX platforms, moving a file requires owner-write permission on both
parent directories.
Removing a POSIX virtual file requires owner-write and search permission on its
parent; forcing removal does not bypass directory permissions.
Creating a POSIX virtual directory requires write and search access on the
nearest existing parent.
POSIX directory removal checks parent permissions; recursive removal also checks
the directories it must traverse before deleting any entries.
Bash `ls` requires directory read permission, while `cd` requires search
permission.
Bash `popd` preserves its stack when search permission is denied.
Bash `cd` and `popd` also report file targets without changing directory state.
Bash file tests and explicit `ls` targets require searchable parent directories.
Long Bash directory listings display the virtual POSIX permission and special bits.
Changing virtual modes requires search permission on ancestor directories.
Bash `-x` tests the virtual owner's execute or directory-search bit.
Direct POSIX execution of a virtual file requires owner execute permission;
passing a readable script to an interpreter does not.
Unreadable virtual shell scripts fail with a permission diagnostic.
Bash and direct Linux/macOS `chmod` support octal modes and comma-separated
symbolic `rwxst` clauses on files and directories; omitted classes apply to
all (umask is not modeled). Conditional `X`, mode-copy clauses, and options are
not supported. Missing paths and unsupported operations return errors; custom
`Host` implementations must implement the optional mode methods to support
`chmod`, which otherwise reports the operation as unsupported.
Runbox models `attrib` queries and `+`/`-` changes, including filename wildcards,
`/S` recursion, and `/D` directory selection. Wildcard directory components
are not yet supported. Attribute queries are recorded as
invocations, not metadata changes.
Runbox retains named extended attributes on virtual files and directories;
hard links share them. Their snapshots identify artifacts containing complete
current values; replaced or removed values remain in the artifact list. Basic macOS
`xattr` list, print, write, delete and clear operations support multiple paths
and `-x` hexadecimal values; `-v` adds filename prefixes and `-r` supports
recursive operation. Each output stream is bounded by
`max_total_artifact_bytes` and fails rather than truncating. Symlink-specific
options are not modeled. Hex input must contain complete byte pairs.
The `-v` flag does not change single-path write, delete or clear behavior.
Single-path verbose reads do not allocate a recursive traversal stack.
Attribute-name staging for modeled listing and clearing counts against the
shared memory budget. Recursive traversal avoids staging descendant lists and
accounts for pending paths.
`VirtualHost` also offers bounded read and write handles with independent
positions that survive moves and deletion. Append handles write at the current
end; sparse writes fill gaps with zero bytes. Open files replaced by a move are
retained under the evidence budget and exposed through `displaced_files` and
its content accessors, separately from deleted-file evidence. If retention
fills the budget before replacement, the target remains live and the evidence
record has `move_completed = false`. Complete versions
written through an unlinked handle are retained under the same evidence budget
and exposed through `unlinked_file_writes` and its content accessors. The
open-handle limit is configured by `AnalysisLimits::max_open_virtual_files`
and shared by read and write handles. Handles cannot be used with an unrelated
host. Cloning a host copies its existing handles and their positions; handles
opened independently after cloning are not shared.
Custom `Host` implementations can allocate read and write leases with
`VirtualReadLease::allocate` and `VirtualWriteLease::allocate`, enforce their
own limits, and use `downgrade` to reclaim state after the last lease is dropped.

## Safety model

The emulator is hermetic by construction:

- Network APIs emit blocked `NetworkIntent` events and observables by default.
  ClickFix maps observables to its report's IOC types.
  Explicit opt-in can permit bounded public HTTP(S) retrieval, but never native
  payload execution.
- Process APIs emit `ProcessIntent` events for recursive runbox dispatch.
- Files and registry values exist only in an in-memory virtual host.
- PowerShell reflection uses explicitly modeled .NET methods.
- COM handling recognizes an allowlist of common WSH objects.
- `rundll32` and `regsvr32` inspect virtual PE bytes and known command patterns;
  native code is never executed.
- Recognized PE, ELF, and Mach-O bytes are structurally inspected on artifact
  capture, virtual-file writes, executable registration, loader use, and
  attempted execution. Inspections are cached by SHA-256; native code is never
  mapped or run.
- Step, depth, loop, process, file, artifact, decoding, aggregate retained-byte,
  binary-inspection, trace, observable, and warning limits are configurable. Reaching
  a limit produces a partial report or a visible limit warning.

Risk and analysis confidence are separate. Unsupported syntax lowers
confidence but does not make suspicious evidence disappear or reduce its risk
score.

Before hashing or emulation, the detector runs an allocation-light candidate
prefilter over interpreter names, Windows launchers, PowerShell syntax, network
tools, shell operators, executable/script extensions, and encoding markers.
Clipboard text with no known signals returns a lightweight prefilter-only
Benign report with no SHA-256 or trace. Candidate inputs alone are hashed and
passed into runbox. Input-kind inference and candidate prefiltering are kept
separate from analysis orchestration; full reports are assembled from Runbox
snapshots. Focused unit and integration tests exercise the detector API, CLI,
and report behavior. Use thorough analysis when a caller requires emulation
regardless of the hot-path decision. Default CLI inputs larger than 1 MiB are
rejected before hashing.

## Current compatibility tier

- PowerShell: a dedicated span-preserving tokenizer for strings, here-strings,
  comments, variables, parameters, numbers, operators, redirections, and line
  continuations; precedence-aware arithmetic, comparison, logical, bitwise,
  range, format, regex, split, join, and replacement operators; variables,
  scopes, interpolation, arrays, maps, JSON, simple XML, functions, pipelines,
  `if`, `for`, `foreach`, `while`, `do`, `switch`, and error flow.
- PowerShell process argument strings use the shared Windows splitter, which
  preserves empty quoted arguments.
- PowerShell transforms: standard and URL-safe Base64, hexadecimal,
  UTF-8/UTF-16/UTF-32, GZip/zlib, reversal, XOR, RC4, AES-CBC, and common
  hashes. Decoded data is retained as a provenance artifact.
- PowerShell host APIs: fixture-backed web requests, `WebClient`,
  `HttpClient`, `WebRequest`, virtual files, paths, ZIP archives, registry,
  scheduled-task/service/WMI persistence models, reconnaissance values, and
  recursive process dispatch.
- PowerShell cmdlets: provider-aware filesystem, registry, environment,
  variable, alias, and function operations; `Select-String`, sorting,
  grouping, comparison, CSV, hex formatting, and tee pipelines; scheduled
  tasks, Defender/security-control intents, deterministic service/network/user
  reconnaissance, module tracking, web sessions, and modeled COM objects such
  as `WScript.Shell`, `XMLHTTP`, `ADODB.Stream`, `Shell.Application`, and
  `FileSystemObject`.
- PowerShell compatibility details: unambiguous parameter abbreviation,
  array/hashtable splatting, multi-value function and scriptblock output,
  `begin`/`process`/`end` pipeline blocks, stateful `[Type]::new()` stream and
  web objects, mutable static properties, reflection-chain provenance,
  recursive provider filters, content encoding/tail/delimiter semantics, and
  modeled BITS job lifecycles.
- Dangerous PowerShell behavior: reflection, AMSI/ETW patterns, managed
  assembly loading, `Add-Type`, P/Invoke declarations, memory APIs, and
  process-injection calls are identified and traced but never executed.
- Standalone `cmd-emulator`: batch labels, arguments, `goto`, subroutine
  calls, `if`, bounded `for`, stdout pipelines, environment expansion,
  chaining, redirection, virtual files, and synchronous typed process results.
  Subroutine calls resume the enclosing command chain or loop on return;
  redirection targets support environment and batch-argument expansion.
- Runbox command utilities: `find`, `findstr`, `more`, `sort`, `where`,
  `curl`/`wget`, BITS, `certutil`, `reg`, basic `xcopy`/`robocopy`, `attrib`,
  `chcp`, scheduled tasks, services, firewall/portproxy state, WMIC process
  creation and remote XSL retrieval, event/audit changes, redacted credential
  targets, blocked MSI installation, `makecab`/`expand`/`extrac32`/`tar`
  archives, and `msbuild`/`installutil`/`cmstp`/`control`/`forfiles` launcher
  models execute outside cmd.
- Windows scripts: bounded JScript and VBScript interpretation for WScript,
  CScript, MSHTA, and scriptlets, including functions, loops, common decoding,
  `WScript.Shell`, `XMLHTTP`, `ADODB.Stream`, `FileSystemObject`, and
  `Shell.Application`. `WScript.Shell.Exec` exposes modeled `Status`,
  `ExitCode`, `StdOut`, and `StdErr` streams, while waiting `Run` calls receive
  synchronous modeled exit codes. Remote HTA and SCT fixtures can recurse into
  child PowerShell or cmd payloads through runbox.
- DLL launchers: scriptlet/JavaScript interpretation, URL extraction, hashes,
  and bounded structural inspection of virtual PE files.
- Native binaries: strict, bounded PE/ELF/Mach-O metadata including
  architecture, type, entry point, sections or segments, imports, exports,
  dependencies, hardening/signing flags, capability tags, and static
  indicators. Enrichment includes entropy, overlays, packer markers, PE
  certificate metadata, Mach-O entitlements, and ELF build IDs/interpreters.
  Malformed recognized files remain visible as partial reports.
- Shell associations: `.ps1`, `.cmd`, `.bat`, `.js`, `.vbs`, `.hta`, `.sh`,
  and `.command`.
- Bash/macOS: span-preserving shell tokenization; variables, parameter defaults,
  positional parameters, command and arithmetic substitution; command lists,
  pipelines, functions, groups, subshells, `if`, `for`, C-style arithmetic
  `for`, `while`, and `until`; expandable and quoted heredocs;
  indexed arrays, IFS splitting, virtual globbing, input/output process
  substitution, virtual POSIX files and directories, binary-safe Base64 and
  GZip decoding, and common shell/file/text builtins including `ls`; typed external process intents;
  `bash`, `sh`, and `zsh` dispatch; and modeled
  `osascript`, `launchctl`, `open`, `chmod`, `xattr`, `spctl`, `defaults`, and
  `scutil` behavior.
- Bash/Linux: deterministic `/home/analysis`, systemd, cron, init, package,
  privilege-wrapper, interpreter, base64, identity, file-discovery,
  remote-access, firewall, and security-control models. `sudo`, `nohup`,
  `setsid`, `timeout`, and `chroot` recursively dispatch nested commands.

Unsupported operations are always traced explicitly. The project does not
claim complete Windows PowerShell, JScript, VBScript, COM, DOM, or Win32
compatibility yet.

PowerShell generic arrays are modeled as `object[]`; their contents do not
make them instances of a more specific typed-array type. Casts preserve the
element type for modeled byte, character, integer, string, Boolean and double
arrays, including empty arrays.

Runbox profiles use a fixed clock by default. Set `"clock": "host"` to use
the host's UTC clock for modeled date/time operations; snapshots record the
selected clock source.
Set `"randomness": "host"` to use host entropy for modeled random operations;
snapshots record that choice. Unavailable host randomness stops the operation
instead of silently substituting deterministic values. CI exercises host clock
and randomness behavior, including entropy failures, in WebAssembly.

Report schema version 8 includes `script_signatures`: PowerShell and other
signable script inspections (Authenticode signature blocks) with their
sources, linked from virtual files by SHA-256. It also includes typed causal
edges between network activity,
artifacts, virtual files, extraction and decode operations, executable marking,
and modeled process launches, plus binary signature-validation and ELF GNU
property metadata. Detection uses causal edges for staged-execution and
safe-source correlation instead of relying on trace order.
Detector platform, trace events, causal edges, artifacts, network activity, and
virtual file and directory records are ClickFix-owned report types, mapped from
Runbox facts. When present, `virtual_symbolic_links` records live POSIX link
paths and targets, and `deleted_symbolic_links` retains deleted link targets.
`displaced_symbolic_links` includes replacement targets and indicates whether
the move completed, including the item that exhausts the evidence budget.
`deleted_files` and
`displaced_files` and `unlinked_file_writes` contain retained file metadata and
complete UTF-8 text when available, including evidence from interrupted moves.
Binary bytes remain queryable through Runbox's content accessors, not the JSON
report. Binary-inspection and
script-signature records and their nested metadata are also ClickFix-owned.
The WASM API returns JSON-compatible plain
objects and throws JavaScript `Error` objects.

Native binary reports distinguish content-digest integrity, CMS signer
cryptography, and certificate-chain trust. The first two are validated where
bounded cross-platform support exists; trust-chain validation remains `null`
unless a caller provides an explicit trust policy. Binary heuristic calibration
is available through `clickfix_detect::calibrate` and does not affect verdict
scores. It uses `binary_inspector::BinaryInspectionLimits` to bound inspection.
High-entropy section labels in detector reports are derived by ClickFix from
Runbox's neutral per-section entropy measurements; capability labels are
derived from imports and dependencies.

## CLI

```console
cargo run -p clickfix-detect -- \
  --kind command \
  'powershell.exe -NoProfile -Command "Write-Output safe"'

cargo run -p clickfix-detect -- \
  --kind powershell \
  --format json \
  --file sample.ps1

cat sample.ps1 | cargo run -p clickfix-detect -- --kind powershell
```

`--kind auto` is the default. Use `--max-steps` and `--max-depth` to override
the main resource budgets. `--analysis-mode hot-path` is the default and
permits prefilter-only reports; `--analysis-mode thorough` always attempts
emulation.

Real network access is disabled by default. `--allow-network` enables public
HTTP and HTTPS requests for `clickfix-detect`, `powershell-emulator`, and
`windows-script-emulator`. The policy rejects loopback, private, link-local,
carrier-grade NAT, documentation, multicast, unspecified, and URL-credential
destinations; ignores ambient proxy configuration; revalidates each redirect;
and defaults to a 10-second timeout, five redirects, and a 4 MiB response
limit. Exact `VirtualHost` fixtures still take precedence. Enabling networking
can retrieve real malicious bytes, but all process, filesystem, registry, DLL,
and script effects remain virtual or modeled.

Every report exposes `analysis_mode`, `analysis_status` (`prefilter_only`,
`emulated`, or `partial`), and `host_platform` (`windows`, `mac_os`, or
`linux`). A
partial report retains evidence collected before a parser or resource-limit
failure.

Every report exposes `network_urls` for direct reputation lookups and
`network_activity` for full context. Each activity record includes the HTTP
method, URL, origin, analysis depth, outcome (`blocked`, `fixture`, `fetched`,
or `failed`), redirect destinations and final URL when available, response
status/size, and any failure reason. Attempted URLs are recorded even when
access is disabled or rejected by the public-destination policy. Sensitive
authorization and cookie headers are removed on cross-origin redirects.

The detector also supports trusted source URLs for known-good installers and
bootstrap scripts. `https://gh.io/copilot-install` is trusted by default, so
the documented Copilot CLI installation command remains benign even though it
downloads content and pipes it to a shell:

```console
curl -fsSL https://gh.io/copilot-install | VERSION="v0.0.369" PREFIX="$HOME/custom" bash
```

Use repeatable `--safe-source URL` for exact URLs,
`--safe-source-prefix URL_PREFIX` for a path prefix constrained to the same
scheme/host/port, or `--no-default-safe-sources` to start with an empty trust
policy. Trusted sources suppress remote download/use chain findings only when
all observed network sources are trusted. Network activity, URLs, low-level
events, and safe-source evidence remain in the report. Persistence, autorun
writes, unrelated obfuscation, and mixed trusted/untrusted chains are never
suppressed.

With no input in a terminal, `clickfix-detect` opens a history-enabled
interactive analyzer:

```console
cargo run -p clickfix-detect
clickfix> mshta.exe https://example.invalid/fix-error
Verdict: Malicious
Risk: 54 / 100 (High)
...
clickfix> exit
```

Use `--interactive` or `-i` to force this mode when standard input is piped.
Each submitted payload is analyzed independently. Up/Down arrows navigate
history; unbalanced quotes, parentheses, brackets, and braces continue on a
secondary prompt; Ctrl-C cancels the current entry; and Ctrl-D exits. Commands
`:help`, `exit`, `quit`, `:exit`, and `:quit` are also available. `--kind`
selects command or PowerShell interpretation for every entry. With
`--format json`, interactive results are emitted as one compact JSON object per
line.

The PowerShell emulator also has a direct CLI. It prints captured
`Write-Output`, `Write-Host`, and `echo` output to stdout:

```console
cargo run --manifest-path runbox/Cargo.toml -p powershell-emulator -- -c "echo 'hello'"
cargo run --manifest-path runbox/Cargo.toml -p powershell-emulator -- "Write-Output 'hello'"
cargo run --manifest-path runbox/Cargo.toml -p powershell-emulator -- --file sample.ps1
cat sample.ps1 | cargo run --manifest-path runbox/Cargo.toml -p powershell-emulator
```

The standalone cmd emulator provides the same hermetic boundary for command
lines and batch input:

```console
cargo run --manifest-path runbox/Cargo.toml -p cmd-emulator -- -c "echo hello && ver"
cargo run --manifest-path runbox/Cargo.toml -p cmd-emulator -- --env NAME=tester "echo %NAME%"
cargo run --manifest-path runbox/Cargo.toml -p cmd-emulator -- --file runbox/samples/cmd/01-basics.cmd
cargo run --manifest-path runbox/Cargo.toml -p cmd-emulator -- --file runbox/samples/cmd/04-batch-control.cmd --arg tester
cat runbox/samples/cmd/02-virtual-files.cmd | cargo run --manifest-path runbox/Cargo.toml -p cmd-emulator
```

With no input in a terminal it opens a persistent
`C:\Users\analysis>` prompt. `--interactive` forces the prompt for piped
input, `--delayed-expansion` enables `!VAR!`, and `--trace` prints typed
effects. Built-ins operate only on the virtual host; external commands and
`start` emit `ProcessIntent` events and are never executed on the host. Runbox
can synchronously return modeled stdout, stderr, and exit codes. See
[`runbox/cmd-emulator/README.md`](runbox/cmd-emulator/README.md) for the current bounded
batch, control-flow, expansion, and pipeline scope.

In cmd, use `dir` rather than the PowerShell alias `ls`:

```console
C:\Users\analysis> echo 'hello' > test.txt
C:\Users\analysis> dir /b
test.txt
C:\Users\analysis> type test.txt
'hello'
```

Cmd does not treat single quotes as quoting characters, so they are retained
in the file contents.

For an interactive cmd prompt that recursively dispatches PowerShell and the
other Runbox application models, use the Runbox-backed shell:

```console
cargo run --manifest-path runbox/Cargo.toml -p runbox-emulator
C:\Users\analysis> powershell -c "Write-Output 'hello'"
hello
C:\Users\analysis> powershell -c "Set-Content shared.txt 'from PowerShell'"
C:\Users\analysis> type shared.txt
from PowerShell
```

The cmd runtime remains persistent between entries, while every PowerShell
launch receives a new PowerShell process state and shares the same virtual
environment, filesystem, registry, network fixtures, limits, and trace. Use
`--interactive` for piped commands, `--trace` for typed effects,
`--delayed-expansion` for `!VAR!`, and `--allow-network` only when bounded real
HTTP(S) retrieval is explicitly required.

The same shell works in the opposite direction with a persistent PowerShell
parent process:

```console
cargo run --manifest-path runbox/Cargo.toml -p runbox-emulator -- --shell powershell
PS> $env:SHARED = 'from PowerShell'
PS> cmd /c echo %SHARED%
from PowerShell
PS> cmd /c "echo from cmd>shared.txt"
PS> Get-Content shared.txt
from cmd
```

The Bash emulator provides the matching macOS-oriented shell boundary:

```console
cargo run --manifest-path runbox/Cargo.toml -p bash-emulator -- -c 'name=world; echo "hello $name"'
cargo run --manifest-path runbox/Cargo.toml -p bash-emulator -- --file runbox/samples/bash/01-basics.sh --arg one
cargo run --manifest-path runbox/Cargo.toml -p bash-emulator -- --platform linux -c 'pwd; cat /etc/os-release'
cargo run -p clickfix-detect -- --kind linux-bash --file runbox/samples/linux/01-systemd.sh
cat runbox/samples/bash/02-files-and-pipelines.sh | cargo run --manifest-path runbox/Cargo.toml -p bash-emulator
```

It defaults to a deterministic `/Users/analysis` macOS environment; use
`--platform linux` for `/home/analysis` and Linux directories/executables.
External commands become typed process intents; runbox synchronously models
supported utilities and recursively dispatches `bash`, `sh`, and `zsh`.
`ls` and Base64 decoding are implemented at the Bash layer, so directory
listing and exact binary redirection also work in the standalone emulator.

## License

Licensed under either the Apache License, Version 2.0 or the MIT License, at
your option. See [LICENSE](LICENSE), [LICENSE-APACHE](LICENSE-APACHE), and
[LICENSE-MIT](LICENSE-MIT).

The Windows script emulator can be used directly for JScript, VBScript, HTA,
and scriptlet compatibility work:

```console
cargo run --manifest-path runbox/Cargo.toml -p windows-script-emulator -- \
  -c 'WScript.Echo(String.fromCharCode(79,75))'
cargo run --manifest-path runbox/Cargo.toml -p windows-script-emulator -- \
  --language vbscript \
  -c 'WScript.Echo Chr(79) & Chr(75)'
cargo run --manifest-path runbox/Cargo.toml -p windows-script-emulator -- \
  --host mshta \
  --file runbox/samples/windows-script/download.hta \
  --web-response "fixture body"
```

Use `--host wscript|cscript|mshta|scriptlet`, repeatable `--arg` and
`--env NAME=VALUE`, and `--trace` to configure the virtual host. See
[`runbox/windows-script-emulator/README.md`](runbox/windows-script-emulator/README.md) for
the language and COM scope.

Running it without a script in a terminal opens a persistent interactive
session:

```console
cargo run --manifest-path runbox/Cargo.toml -p powershell-emulator
PS> $value = 40
PS> $value += 2
PS> Write-Output $value
42
PS> exit
```

Variables, functions, virtual files, registry values, aliases, web sessions,
and other emulator state persist between commands. Braces, parentheses,
here-strings, and backtick continuations can span multiple lines. Use `exit`,
`quit`, `:exit`, `:quit`, or Ctrl-D to leave. Pass `--interactive` to force
this mode when stdin is piped. In a real terminal, Up/Down arrows navigate
commands entered earlier in the current session, while Ctrl-C cancels the
current input without terminating the emulator.

PowerShell output redirection writes only to the virtual filesystem:

```console
PS> echo 'abc' > test.txt
PS> echo 'def' >> test.txt
PS> Get-Content test.txt
abc
def
```

Success (`>`/`1>`), error (`2>`), all-stream (`*>`), append (`>>`) and
`2>&1` merge forms are modeled. File output follows the Windows PowerShell 5.1
`Out-File` default of UTF-16LE.

Interactive filesystem objects use PowerShell-style table formatting:

```console
PS> ls
    Directory: c:\users\analysis

Mode                 LastWriteTime         Length Name
----                 -------------         ------ ----
d-----               01/01/2024     00:00                appdata
-a----               01/01/2024     00:00              4 note.txt
```

The displayed timestamp is deterministic under the default virtual clock.
`ls -Name` continues to print names only.

Pass `--trace` to print the emulation trace to stderr.

Web requests fail without accessing the network by default, unless an
exact/default fixture is configured. Pass `--web-response` to configure a
default synthetic response. ClickFix explicitly uses an empty synthetic
response for blocked requests to explore possible download chains; its
network activity still identifies those requests as blocked.
Modeled `curl`, `wget`, `finger`, and BITS transfers report a nonzero exit
status when no network response is available. Remote `mshta` documents also
report a failure when they cannot be retrieved; WMIC does not claim that a
remote stylesheet was retrieved when its request failed. `msiexec` reports an
unavailable package instead of a successful result.
WMIC also reports HTTP error statuses instead of treating error pages as stylesheets.
Synchronous PowerShell `Start-BitsTransfer` reports unavailable responses as
errors; asynchronous jobs retain their `TransientError` state.
BITS file counts distinguish unavailable transfers from successful empty files.
BITS records HTTP error responses as failed transfers rather than downloaded files.
The same applies to modeled `bitsadmin` transfers.
Its error output distinguishes unavailable responses from HTTP error statuses.
Modeled `wget` reports server error statuses instead of writing error pages.
`msiexec` also rejects HTTP error pages instead of treating them as packages.
Remote MSBuild projects are not executed from HTTP error responses.
Queued child processes remain pending if dispatch stops at a resource limit.
Interpreter input-size limits also interrupt the active queued process instead
of being treated as an ordinary emulation failure.
Runbox exposes session-local records for top-level submissions and registered
process requests, including
their parent IDs and queued, running, suspended, exited, interrupted, or handed-off state.
Records retain each request's origin and explicit working directory when provided.
`max_process_records` bounds these records independently of the child-process budget.
Runbox snapshots include the process records and their current lifecycle states.
Hosts can dispatch one queued process at a time with `run_next_process`.
Alternatively, `run_next_process_slice` cooperatively interleaves queued Bash
commands, virtual script files, and stdin scripts between top-level pipelines
within standalone brace and subshell groups, loops, `if`/`case` statements,
and literal function calls without output redirection, and between pipeline
stages, returning completed byte streams and status. Pipeline stages run
sequentially with buffered output. Output-redirected groups containing only
literal, unshadowed `:`, `true`, `false`, `cat`, `cd`, `echo`, `export`,
`printf`, `pwd`, and `read` commands also yield and write incrementally.
Other process models, simple Bash commands,
and other output-redirected compound commands remain synchronous.
Each suspended process retains
its own execution budget and parent context. New submissions through `emulate`
are rejected while cooperative processes remain suspended; finish them with
the slice, single-process, or drain API first.
An embedding can interrupt a suspended process with
`interrupt_suspended_process` without executing its remaining commands.
If a suspended process is externally finished, the scheduler releases its
redirection handles when a resume or interrupt detects the invalid state.
The cooperative API runs top-level Bash background pipelines and conditional
lists as separate children with isolated shell state and a shared execution
budget; their output is returned with the child's result. Nested background
commands in supported cooperative forms also run as children; unsupported
forms and non-cooperative execution remain synchronous and produce an
unsupported observation. Plain cooperative `wait`
and `wait [-f] [--] PID...` suspend until the specified background jobs finish.
`wait -n` returns after one unwaited child finishes, optionally restricted to
specified PIDs; `-f` can be combined with `-n`. Other wait options, pipelines,
redirections, and other job-control commands are not yet modeled. `wait -p`
stores the completed PID in a named variable; readonly variables are not modeled.
In cooperative Bash execution, `$!` is the most recently launched background
process's session-local Runbox process ID.
Modeled PowerShell WebClient and WebRequest methods raise errors for HTTP
error statuses.
PowerShell web cmdlets likewise report HTTP errors without writing output files.
HttpClient content methods reject non-success statuses, while `GetAsync`
returns the response for inspection.
`regsvr32` also reports failure when a remote scriptlet is unavailable.
HTTP error pages are not treated as scriptlets.
External markup scripts with HTTP errors are skipped while later scripts continue.
Modeled PowerShell `WebClient` transfer methods and `WebRequest.GetResponse`
raise catchable errors when their response is unavailable. The modeled
`HttpClient` methods also report these errors immediately; asynchronous tasks
are not modeled. PowerShell HTTP COM objects pass headers and bodies to
responders, and `Send` raises a catchable error when no response is available.
Windows Script HTTP COM `Send` stops execution on an unavailable response;
script-level exception handling is not yet modeled. The Windows Script CLI
still prints requested traces when execution fails.
Runbox retains PowerShell child error output independently of trace retention.
PowerShell web cmdlets report unavailable responses as non-terminating errors;
`-ErrorAction Stop` makes them catchable.
The PowerShell CLI prints non-terminating errors to stderr in batch and
interactive modes.
`--allow-network` opts into bounded public HTTP(S) retrieval:

```console
cargo run --manifest-path runbox/Cargo.toml -p powershell-emulator -- \
  --web-response "fixed fixture body" \
  -c '$response = Invoke-WebRequest "https://example.invalid/test"; Write-Output $response.Content'
```

Exact responses registered through `VirtualHost::register_network_response`
take precedence over both real networking and the fixed fallback. Use
`VirtualHost::clear_default_network_response` to restore a no-response model.

The virtual process starts with a deterministic Windows 11-style environment,
including `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `ProgramFiles`,
`ProgramData`, `SystemRoot`, `COMPUTERNAME`, `USERNAME`, `USERDOMAIN`, `PATH`,
`PATHEXT`, processor variables and `PSModulePath`. Overrides can be supplied
more than once:

```console
cargo run --manifest-path runbox/Cargo.toml -p powershell-emulator -- \
  --env USERNAME=tester \
  --env 'TEMP=C:\Scratch' \
  -c 'Write-Output "$($env:USERNAME):$($env:TEMP)"'
```

Environment access is case-insensitive and works through `$env:NAME`, the
`Env:` provider, and `[Environment]` methods and static properties.

The virtual filesystem also starts with common Windows 11 user, Program Files,
ProgramData, Windows, System32, PowerShell, WMI, task, Startup, temporary, and
.NET Framework directories. Modeled executables such as `cmd.exe`,
`powershell.exe`, `mshta.exe`, `wscript.exe`, `rundll32.exe`, `curl.exe`,
`msiexec.exe`, `schtasks.exe`, `tar.exe`, and the other runbox utilities appear
in normal cmd and PowerShell directory listings. Baseline entries are omitted
from analysis artifacts unless modified.

Benign compatibility samples are available under `runbox/samples/powershell`:

```console
for script in runbox/samples/powershell/*.ps1; do
  cargo run --manifest-path runbox/Cargo.toml -p powershell-emulator -- --file "$script"
done
```

The COM/security-intent sample expects a fixed synthetic web response:

```console
cargo run --manifest-path runbox/Cargo.toml -p powershell-emulator -- \
  --web-response "fixture body" \
  --trace \
  --file runbox/samples/powershell/08-com-and-security-intents.ps1
```

Library callers can register deterministic virtual HTTP responses with
`VirtualHost::register_network_response`; the emulator records the request and
uses the supplied bytes without opening a network connection. A
`NetworkResponder` can instead inspect the complete request and return a
response, decline it, or report an error. Exact fixtures take precedence;
declined requests fall through to the configured network policy or default
fixture, while responder errors stop fallback. Cloned hosts share the responder.
Alternatively,
callers can explicitly apply `NetworkPolicy::public_http()` to permit bounded
public HTTP(S) requests.

## Rust API

```rust
use clickfix_detect::{Detector, DetectorInput};

let detector = Detector::default();
let clipboard = "Meeting notes for Friday";
let prefilter = Detector::prefilter(clipboard);
let report = detector.analyze(DetectorInput::powershell_script(
    "Write-Output 'safe'",
))?;
println!("{:?}: {}", report.verdict, report.risk.score);
for url in &report.network_urls {
    println!("reputation lookup: {url}");
}
# Ok::<(), clickfix_detect::DetectorError>(())
```

`AnalysisReport::prefilter` records the decision and matched signals.
`InputSummary::sha256` is optional and omitted for the definitely-benign fast
path. Use `DetectorInput::from_bytes` for file or stream input: it decodes
UTF-8 (with or without a BOM) and BOM-marked UTF-16 for emulation, while
`InputSummary::size`, `InputSummary::sha256`, and script-signature
verification use the original bytes. The CLI does this for `--file` and
standard input. Browser clipboard integrations can call
`clickfix_wasm::prefilter_payload` and invoke full analysis only for a
`candidate` decision.

Script-signature status `limited` means a configured inspection limit stopped
verification. Completed checks are retained, while unperformed checks remain
unknown and lower analysis confidence.

Signature tests include a non-ASCII UTF-8 script signed with an ephemeral
self-signed test certificate; the signing key is not retained.

`Detector::analyze` preserves hot-path behavior. `Detector::analyze_full`
always attempts emulation, while `Detector::analyze_with_mode` accepts an
explicit `AnalysisMode`.

Network policy and virtual environment contents are configurable through the
library APIs:

```rust
use emulator_core::{AnalysisLimits, NetworkPolicy, VirtualHost};

let mut host = VirtualHost::new(AnalysisLimits::default());
host.add_virtual_directory(r"C:\Tools")?;
host.add_virtual_file(r"C:\Tools\config.txt", b"safe fixture")?;
host.add_virtual_executable(r"C:\Tools\tool.exe")?;
host.set_environment_variable("TOOL_HOME", r"C:\Tools");
host.set_registry_value(r"HKCU\Software\Example\Path", r"C:\Tools");
host.set_network_policy(NetworkPolicy::public_http());

assert!(host.virtual_executable_paths().contains(&r"c:\tools\tool.exe".into()));
# Ok::<(), emulator_core::HostError>(())
```

Matching remove/query methods are available for virtual files, directories,
executables, environment variables, registry values, and exact network
fixtures. `Detector::with_network_policy` and `Runbox::with_network_policy`
provide the same opt-in policy at higher layers.
Virtual-file writes that exceed byte limits return `HostError::DiskFull`
without changing the existing file or storing a partial new file.

When real HTTP(S) retrieval is enabled, each redirect hop is resolved once,
checked against the public-address policy, and the resulting socket-address set
is pinned into the HTTP client's resolver. The connection therefore cannot
silently use a different DNS answer after validation.

Safe sources are independently configurable. Their implementation is in
`clickfix-detect/src/safe_sources.rs`:

```rust
use clickfix_detect::{Detector, SafeSourcePolicy};

let mut safe_sources = SafeSourcePolicy::empty();
safe_sources.add_exact_url("https://downloads.example.com/bootstrap.ps1")?;
safe_sources.add_url_prefix("https://downloads.example.com/releases/")?;

let detector = Detector::default().with_safe_source_policy(safe_sources);
# Ok::<(), String>(())
```

## Browser build

`clickfix-wasm` exposes `analyze_payload(payload, input_kind)` for static,
client-side applications. Native and browser builds use the same
span-preserving Rust PowerShell parser and emulator. Real networking is
unavailable from this wrapper, so analysis remains local to the page.

## Development

Human-readable detector report rendering lives in
`clickfix-detect/src/human_report.rs`.

The documented MSRV is Rust 1.85. PowerShell input is tokenized once into a
validated, span-preserving source document and parsed into a typed AST.
Statements, expressions, command arguments, functions, pipelines, redirection,
and control flow retain source ranges into that document. The evaluator
dispatches on AST nodes rather than reclassifying source strings.

Nested `$()` expressions inside expandable strings retain nested token ranges in
the same parsed document. Dynamically decoded, generated, or loaded scripts
receive their own parsed document exactly once. Lexical errors such as
unterminated strings, here-strings, block comments, and braced variables stop
emulation before behavioral interpretation. Nonfatal structural diagnostics
cover mismatched delimiters while still allowing conservative analysis.

The tokenizer follows current PowerShell lexical behavior for nested
subexpressions in expandable strings, here-string header/footer syntax, Unicode
variables and whitespace, smart quotes, alternate dash characters,
null-conditional operators, and the native-command `--%` stop-parsing token.

`PowerShellEmulator::parse` exposes parse-only summary information without
evaluating the source.

```console
cargo fmt --all --check
cargo fmt --manifest-path runbox/Cargo.toml --all --check
cargo test --workspace
cargo test --manifest-path runbox/Cargo.toml --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --manifest-path runbox/Cargo.toml --workspace --all-targets -- -D warnings
cargo run --release -p clickfix-detect --example perf_gate
cargo bench -p clickfix-detect --bench hot_path
```

The strict Clippy check is kept clean on the Rust 1.85.1 CI toolchain and
newer Rust toolchains.
Rust source files use LF line endings; signed script fixtures retain their
original bytes.
The performance gate includes repeated virtual-file appends; binary and script
signature inspections still run on each applicable write.
Detection rules reuse a causal-graph index while considering all paths for
classification, even when displayed evidence is limited.

Pushing a `v<workspace-version>` tag runs the release workflow, verifies the
tag against Cargo metadata, tests the revision, and publishes Linux CLI and
web-WASM archives with SHA-256 checksums.

### Fuzzing

The `runbox/powershell-emulator/fuzz` project contains two `cargo-fuzz` targets:

- `tokenizer` asserts complete, ordered, UTF-8-safe token spans.
- `emulator` runs arbitrary valid UTF-8 scripts through the hermetic emulator
  with strict resource limits.

```console
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz --version 0.12.0 --locked
cd runbox/powershell-emulator
cargo +nightly fuzz run tokenizer -- -max_len=65536
cargo +nightly fuzz run emulator -- -max_len=65536
```

For a bounded smoke run, add `-runs=10000`. Seed corpora are stored under
`runbox/powershell-emulator/fuzz/corpus`, and crashing inputs are written under
`runbox/powershell-emulator/fuzz/artifacts`.

`runbox/cmd-emulator/fuzz` is an isolated cargo-fuzz workspace with matching
`tokenizer` and `emulator` targets plus command/batch seed corpora:

```console
cd runbox/cmd-emulator
cargo +nightly fuzz run tokenizer -- -max_len=65536
cargo +nightly fuzz run emulator -- -max_len=65536
```

`runbox/windows-script-emulator/fuzz` provides the same tokenizer and full-emulator
targets for JScript, VBScript, HTA, and scriptlet seeds.

`runbox/bash-emulator/fuzz` provides matching tokenizer and full-emulator targets with
shell quoting, substitution, pipeline, function, and control-flow seeds.

Synthetic fixtures use reserved `example.invalid` destinations and inert
content. No license is currently granted; no license file is included.

`clickfix-detect/tests/real_world_payloads` contains a separate source-attributed
regression corpus of commands published by threat-research vendors. Payloads
are Base64-encoded at rest and decoded only inside the tests. Publication
defanging is restored where the original host is known, while malformed
quoting, capitalization, placeholders, execution structure, and whitespace
remain unchanged.

`clickfix-detect/tests/benign_payloads.rs` provides negative controls for local
MSI installation, ordinary `rundll32`/`mshta`/`wscript` usage, inventory
PowerShell, local file/archive operations, and remote downloads that are not
subsequently executed. High-risk verdicts rely on correlated remote-launch or
download/extract/execute behavior rather than generic network and file events.
Network-sourced writes into user/all-users Startup or Windows scheduled-task
directories are treated as critical persistence even before execution.
