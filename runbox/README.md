# Runbox workspace

Runbox provides a virtual host, interpreters, and inspectors for bounded
emulation without running native payloads. Its crates and samples are
independent of the ClickFix workspace.

From this directory, run `cargo test --locked --workspace --all-targets` to
test Runbox, or `cargo run -p runbox-emulator` to start its interactive shell.
Bounded-stack subprocess tests verify that their selected child test actually ran.
PowerShell repetition and array-concatenation helpers live in
`powershell-emulator/src/engine_operators/repetition.rs`.
PowerShell user-function execution helpers live in
`powershell-emulator/src/engine_commands/functions.rs`.
PowerShell array, string, and map indexing lives in
`powershell-emulator/src/indexing.rs`.
PowerShell HTTP command handling lives in
`powershell-emulator/src/engine_commands/web_request.rs`.
PowerShell command routing and built-in invocation live in
`powershell-emulator/src/engine_commands/dispatch.rs`.
PowerShell Authenticode provider handling lives in
`powershell-emulator/src/providers/authenticode.rs`.
PowerShell provider command dispatch lives in
`powershell-emulator/src/providers/dispatch.rs`.
PowerShell provider path and location handling lives in
`powershell-emulator/src/providers/location.rs`.
CMD external launches and nested command dispatch live in
`cmd-emulator/src/builtins/process.rs`.
Bounded CMD FOR/CALL continuations preserve static input, stdout, and stderr
redirections, plus simple per-iteration dynamic output targets, without native
call-stack growth. Merged or complex dynamic redirects and unsupported grouped
or piped calls stay on the configured bounded fallback.
RFC 3161 and CMS countersignature verification lives in
`script-signature-inspector/src/verification/timestamp.rs`.
CMS signer attributes and algorithm mapping live in
`script-signature-inspector/src/verification/cms_helpers.rs`.
CMS signer certificate lookup and cryptographic verification live in
`script-signature-inspector/src/verification/cms_signer.rs`.
Bash Base64 and GZip handling lives in `bash-emulator/src/builtins/compression.rs`.
Bash file operations and umask handling live in
`bash-emulator/src/builtins/operations.rs`.
Bash `cd`, `pushd`, and `popd` handling lives in
`bash-emulator/src/builtins/navigation.rs`.
The ClickFix detector links this repository as a submodule and consumes its
crates through local path dependencies.
Virtual file move implementation lives in `emulator-core/src/moves.rs`.
Bounded warnings, limit events, causal edges, and retained trace recording live
in `emulator-core/src/recording.rs`.
Virtual file write inspection staging lives in `emulator-core/src/inspections.rs`.
Virtual handle identities and leases live in `emulator-core/src/handle_identity.rs`.
Shared host errors live in `emulator-core/src/error.rs`.
`Host::try_file_exists` checks file-size metadata before using a fallible read
for hosts that do not expose it.
Shared permission updates use it when the host does not expose file-mode
metadata.
PowerShell `.NET File.Copy` propagates resource failures when checking an
existing destination before an overwrite.
Virtual path access checks live in `emulator-core/src/file_access.rs`.
Virtual network configuration and request handling live in
`emulator-core/src/network_runtime.rs`.
Virtual execution scope lifecycle lives in `emulator-core/src/execution_scope.rs`.
Baseline platform files and directories are initialized in
`emulator-core/src/platform_defaults.rs`.
`Host::move_file` and `Host::finish_file_move` retain replaced file content as
evidence, including closed files and individual hard-link entries; a full
evidence budget stops the move. The latter records the destination after its
contents have been copied, not any earlier destination content.
Snapshots include deleted, displaced and unlinked-write file metadata and
complete UTF-8 text; binary content remains available through the host's
evidence accessors.
Snapshot content copies are not yet comprehensively memory-accounted.
Bash output accumulation updates unfinished lines incrementally, including
split or invalid UTF-8 chunks, while retaining the exact output bytes.
Cooperative Bash `wc -w` pipelines count Unicode whitespace incrementally
across bounded pipe chunks.

Drive-absolute Windows virtual paths resolve `.` and `..` components while
preserving path spelling for display.

POSIX file reads, writes, handles, deletions, moves, hard links, metadata,
extended attributes, directory creation, existence and access checks, directory
removal, and executable registration require directories traversed before `..`
to exist and be searchable. Other filesystem operations do not yet uniformly
enforce missing intermediate directories. Embedders can check this case with
`VirtualHost::check_posix_parent_traversal`. Host metadata lookups apply the
same check; `Host::check_path_search` reports missing traversed parents.
Direct virtual-file evidence inspection remains available.
Cmd `type` reports access denied for files blocked by POSIX read permissions.
Cmd `dir` propagates file-size fallback read errors when metadata is unavailable.
PowerShell provider item lookups and `Get-ChildItem` propagate file-size fallback read errors when metadata is unavailable.
PowerShell `Test-Path` and `Rename-Item` propagate path-existence fallback read errors.
Modeled `systemctl` propagates service-unit read failures instead of silently
omitting unit artifacts.
PowerShell `Get-FileHash` and `Get-AuthenticodeSignature` preserve access
denials and distinguish them from missing files.
Directory access checks follow symbolic links and update the target directory's
access time after successful reads. Directory mode, attributes, and timestamps
also follow final and intermediate symbolic links.
PowerShell content writes report missing traversed parents through their normal
error-action handling; copy and move check source and destination parents
before normalizing paths.
PowerShell `Get-ChildItem` follows linked directory roots while preserving the
requested path in returned item names. Listings include symbolic-link entries
without recursively traversing linked directories.
Modeled POSIX `find` lists symbolic links without descending through them; a
trailing slash on a linked root follows the target directory and rejects files
and dangling links.
Modeled external POSIX `ls` includes symbolic links and follows directory-link
operands.
Legacy `Host::finish_file_move` also checks traversed POSIX parents.

On Windows, `Host` exposes named alternate-data-stream operations for
files and directories, implemented by `VirtualHost`; other host implementations
may return `UnsupportedOperation`. Names preserve their spelling and are matched
ASCII-case-insensitively; hard links share streams and symbolic links follow
their targets. Complete stream values are retained as neutral artifacts and
count against virtual-file, volume, artifact and evidence budgets. The
`VirtualHost` accounted list and read variants hold shared-memory reservations
until dropped. `Host::read_alternate_stream_reserved` also returns a reservation;
`Host::list_alternate_streams_reserved` reserves staged names. The ordinary
`Host` list and read results do not. PowerShell `Get-Item -Stream` lists named
streams and the default file stream, including wildcard selection; its returned
metadata objects are not comprehensively memory-accounted. `Get-Content`,
`Set-Content` and `Add-Content` support named streams with `-Stream`; writes
require an existing owner. The `:$DATA` selector addresses the default file
stream for content reads, writes and clearing. Appending accounts staged stream
buffers, but text encoding allocations are not comprehensively accounted. `Remove-Item -Stream`
removes the named stream without removing its owner; recursive stream removal
is not modeled. `Clear-Content -Stream` empties an existing stream without
reading its bytes or changing its owner. `Copy-Item` copies named streams on
Windows files, removing stale destination
streams after copying. Copying is not atomic: a limit error may leave a
partially copied destination, and new streams must fit before stale streams are
removed. Like the local PowerShell provider, directory copying creates new
directories without copying their named streams. Modeled .NET `File.Copy` uses
the same file stream-copy behavior. PowerShell directory moves and renames
stage directory streams before removing their source. If inspection staging
reaches the shared memory limit, the move fails without creating a destination
or removing the source. POSIX trees containing inaccessible files or symbolic
links report access denied before mutating either tree. Other unsupported
shapes can still trigger the provider's copy fallback, which is not atomic and
may need temporary capacity. Supported trees move without copying stored
contents, preserving symbolic links, junctions, hard links, open handles and
associated data. Baseline files become reportable and must fit the configured
virtual-file quotas; inspections include the destination path.
Existing inspections are shared by content even when a file has not previously
been inspected under its current name.
Hard links retain their shared identity and do not consume additional file quota.
Native tree moves record destination paths without reporting file-content writes.
Case-only Windows directory renames update spelling in place.
`Host::move_directory` returns an unsupported-operation error for other shapes.
Its default implementation reports evidence exhaustion before unsupported operations.
Directory moves
include their contents without requiring `-Recurse` and reject an existing
destination entry rather than merging or replacing it. Symbolic links move as
links without traversing their targets, including directory and dangling links. File renames also
reject distinct existing destination entries. Windows `Host` file reads, writes
and size lookups route named and default data-stream paths; Cmd `type` and
output redirection use those paths. Named-stream writes require an existing
owner. Named-stream path deletion preserves the owner and evidence; deleting
the default stream through `::$DATA` is unsupported. Default-stream handles
address the owning file; named-stream handles return `UnsupportedOperation`.
Exclusive creation checks or creates the named stream without replacing an
existing stream or creating a literal colon-named file. Other stream commands
are not yet modeled. Moves involving a stream path are rejected rather than
moving the owner or creating an unrelated literal path.
Hard links and symbolic links involving stream paths are likewise unsupported.
Creating a directory at a Windows stream path is unsupported.
Executable registration accepts the default-stream path as its owner and
rejects named-stream paths. Its limit and inspection bookkeeping is isolated
in `emulator-core/src/virtual_host/executable.rs`.
Modeled Cmd `copy`, Xcopy and Robocopy copy file streams by default; Robocopy
`/COPY:...X` skips them unless `/B` or `/ZB` is supplied. The shared
`copy_file_alternate_streams` helper is also available to embedders and used
by the modeled Windows Script file-copy operations.

Directory- and file-move implementations are maintained in separate core modules.
Core process, network and path regressions are grouped under
`emulator-core/src/tests/`.
Runbox named-stream integration tests are grouped under
`runbox-emulator/src/tests/named_streams.rs`.
Runbox PowerShell Unicode and value-memory tests are grouped under
`runbox-emulator/src/tests/powershell_values.rs`.
Runbox Windows and POSIX dispatch integration tests are grouped in
`runbox-emulator/src/tests/{windows,posix}_dispatch.rs`.
Runbox child launch-context, byte-stream, and stdin tests are grouped in
`runbox-emulator/src/tests/process_{context,io,stdin}.rs`.
Cooperative Bash pipelines ending in `wc -c` or `wc -l` count bytes or newline
bytes as they pass through the bounded pipe rather than retaining full output.
Bash Base64 file encoding and decoding use reserved input reads and fallible,
budgeted intermediate-buffer and decoded-text allocations.
Bash `cat` reserves file reads and fallible raw and text output allocations.
Bash `head` and `tail` reserve selected raw output and decoded lines.
Bash text tools keep reserved file/stdin inputs and line buffers while
processing, including operand/source metadata; `wc` reserves lossy UTF-8
word-count conversion and output lines, including cooperative pipeline counts,
and `uniq` also accounts for output-file staging.
The shared memory budget includes staged inputs and intermediate buffers, not
only final output bytes.
Windows Script text-stream handling is maintained separately from COM dispatch.
Leased and unleased text reads have separate implementations behind that dispatch.
Text-write staging is also separated from stream dispatch.

Stable read and read-write file-handle reads can return a reservation that
remains held with the buffer; Bash redirected input uses this API. The legacy
read APIs return unaccounted buffers, and custom hosts may fall back to them.
PowerShell `StreamReader.ReadToEnd` uses reserved file-handle reads without
double-counting the returned buffer; lossy decoding accounts for both buffers.
PowerShell read-write file streams retain their staged-data reservation during
writes and resizing, including any buffer growth.
Path-based file reads also offer a reserved form, including Windows named
streams; the legacy path-read API returns an unaccounted buffer.
Windows Script text-stream `Read`, `ReadAll` and `ReadLine` account for input
and lossy-decoding buffers using the shared PowerShell decoder. Retained script
values are not yet comprehensively accounted.
On hosts without stable file leases, text reads propagate resource errors and
account for the input and decoded output instead of treating failures as EOF.
Positioned text writes on those hosts propagate read errors and reserve their
staging buffers before replacing file contents.
Append-only text streams do not reread files just to estimate the cursor when
the host cannot report file sizes.
When a host does not provide file sizes, text-stream opens propagate existence
read errors instead of treating an unreadable file as missing.
The `AtEndOfStream` property likewise propagates failed size-fallback reads
instead of reporting a false end of stream.
`FileExists` uses file-size metadata when available, without reading content or
emitting a file-read event; its fallback propagates host read errors.
These error distinctions require hosts to implement `Host::try_read_file`; its
legacy default cannot distinguish a failed read from a missing file.
Windows Script file copies propagate source-read failures and retain the
source buffer's reservation while writing the destination.
ADODB stream file loads propagate host read errors without clearing the stream;
retained ADODB stream contents are not yet comprehensively memory-accounted.

Virtual files and directories support named extended-attribute values; hard
links share them and symbolic-link paths follow their targets. Complete values
are retained as artifacts and count against
file, volume, artifact and evidence budgets. Live attribute names and estimated
entry metadata count against shared memory; other attribute-related allocations
are not yet fully accounted. `read_extended_attribute_accounted` keeps the
returned value's allocation reserved until it is dropped; the convenience
`read_extended_attribute` returns unaccounted bytes. Moving a symbolic link over a file releases obsolete
live chunks while retaining displaced-file evidence. The macOS `xattr` model supports
list, print, write, delete and clear operations over one or more paths,
including `-l` long output, `-x` hexadecimal values, `-v` filename prefixes
and recursive operations with `-r`. Hex input must contain complete byte pairs;
symlink-specific options remain
unsupported. Each output stream is bounded by `max_total_artifact_bytes` and
reports a limit error instead of truncating.
The `-v` flag does not change single-path write, delete or clear behavior.
Single-path verbose reads do not allocate a recursive traversal stack.
Modeled listing and clearing account for staged attribute names against the
shared memory budget.
Recursive traversal iterates immediate children without staging descendant
lists, including symbolic links without descending through them; a trailing
slash on a linked root traverses its target. Pending paths are accounted against
the same budget. Immediate-child
enumeration skips dense descendant subtrees and falls back to a sequential scan
for dispersed trees.
Recursive traversal accounts its pending stack, but directory-enumeration
temporary allocations are not yet accounted.

PowerShell string substring, insert and remove operations account for their
UTF-8 or UTF-16 result allocations against the shared memory budget.
String, byte-array, scalar and object reversal through `Emulator.Transforms`
account for their result allocations. Scalar conversion staging and reversal of
compound values are not yet comprehensively accounted.
UTF-16 string operations are organized under `dotnet/strings/utf16.rs`.
`Substring`, `Insert` and `Remove` reject invalid UTF-16 ranges.
Stream method dispatch and nested BinaryWriter snapshots account their
top-level byte-property copies; retained stream values and other allocations
are not yet comprehensively accounted.
Stream property lookup copies only the requested value, not the entire stream.
Value length and type checks likewise avoid copying unrelated stream contents.
Byte-property copies in member expressions, including enumerated streams, are
staged against the shared memory budget; other property lookup paths are not.
Memory-stream `ReadByte` and BinaryReader `ReadBytes` also account their
temporary byte buffers without double-charging StreamReader `ReadToEnd`.
Floating-point indices use PowerShell's nearest-even integer conversion.
Padding validates widths and UTF-16 character arguments.
`Insert` converts a PowerShell `$null` string argument to an empty string.
`ToCharArray`, `[char[]]` casts and string indexing split supplementary
characters into UTF-16 code units; surrogate units are represented as
`Value::Char(u16)`. Equality with text and `Char.ToString()` preserve isolated
units instead of replacing them with U+FFFD. Joining paired units reconstructs
the original text; mixed concatenation also preserves isolated `Char` units.
String joins account result and top-level mixed-value staging against the shared budget.
Their implementation is organized under `dotnet/strings/join.rs`.
PowerShell .NET static and instance dispatch are organized in separate
`dotnet/static_dispatch.rs` and `dotnet/instance_dispatch.rs` modules.
Modeled .NET `Assembly.LoadFile` and `LoadFrom` record only successfully read
virtual-file bytes; missing and unreadable paths remain errors, and assemblies
are never executed.
Mixed-value string concatenation also accounts its result and conversion staging.
Substring and related string operations retain isolated surrogate units for
indexing, joining (including separators), string searches, replacement, splitting,
trimming, padding, reversal (including `Emulator.Transforms`), formatting,
case conversion and selected casts; rendering to Rust strings is lossy,
and unmodeled string methods currently use a lossy fallback. General UTF-16
string fidelity remains incomplete.
Growing string replacement is bounded by the artifact limit, its complete
result allocation is accounted against shared memory, and empty search text
is rejected. Unmodeled replacement overloads are reported instead of ignored.
The `-f` formatting operator uses the same limits for each replacement result;
conversion of non-string format values is not yet comprehensively accounted.
The `-split` operator accounts for its result array and string contents; its
input conversion and regex allocations are not yet comprehensively accounted.
`String.Split` and UTF-16 split operations share their implementation in
`dotnet/strings/split.rs`.
Literal `-split` separators preserve isolated UTF-16 units with Unicode case
folding; `-csplit` supports Unicode literals. Surrogate `Char` separators also
match individual UTF-16 units. Other regex separator forms use the lossy fallback.
Literal UTF-16 separator values containing isolated surrogates are supported
when their other characters are regex literals: case-sensitively, or
case-insensitively when those characters are ASCII non-letters.
The `-replace` operator accounts for literal and capture-reference replacement
results, including invalid-regex fallback; regex and input-conversion allocations
are not yet comprehensively accounted. Literal `-creplace` patterns and
case-folded literal `-replace` patterns preserve isolated UTF-16 string and
character units when replacements contain no `$`. Other regex replacements
still use lossy text conversion. Surrogate `Char` patterns match individual
UTF-16 units when replacements contain no `$`. The same literal UTF-16 pattern
restrictions as splitting apply to replacement.
`Split` returns a typed `string[]`, accounts its result elements
and contents, and uses whitespace
separators when called without arguments. Character arrays, multiple
character separators, a maximum substring count, and `RemoveEmptyEntries` and
`TrimEntries` options are supported; other overloads remain incomplete.
Floating-point substring counts use nearest-even integer conversion.
Unmodeled array overloads are rejected rather than silently ignoring arguments.
The .NET string instance methods share a focused internal dispatcher.
The modeled case-conversion and trim results are memory-accounted. Case
conversion handles single-scalar Unicode mappings; locale-sensitive and
multi-scalar mappings are not modeled. Unsupported comparison, casing and
`ToCharArray` overloads are reported instead of ignored.
`Trim`, `TrimStart` and `TrimEnd` accept
character sets and remove whitespace when called without arguments.
Shared string allocation and transformation helpers live in
`powershell-emulator/src/dotnet/strings.rs`.

Windows virtual paths distinguish UNC share paths from rooted paths and resolve
dot components without traversing above the server/share root. A trailing
separator on the share root is optional. This is lexical virtual filesystem
behavior; it does not connect to network shares. Cmd file paths preserve UNC
share paths instead of prefixing the current drive; PowerShell filesystem
provider paths also treat UNC paths as absolute and keep parent navigation
within the share root.

Runbox core exposes bounded, nonblocking byte-pipe endpoints with backpressure,
EOF, broken-pipe detection, and allocated-buffer capacity accounting.
`Host::create_pipe` enforces the profile's per-pipe capacity and shared memory
budget and records rejected allocations. Pipe-capacity exhaustion propagates
as a resource-limit error through synchronous and scheduled dispatch.
Embedders can schedule resumable `CooperativeTask` processes, including
producers and consumers connected by these pipes. Tasks run round-robin with
independent process environments and execution budgets; interruption calls
their cleanup hook. Runbox and the default `Host::spawn_task` implementation
also invoke it when they cannot accept a task; custom overrides must do likewise.
`Host::spawn_process` returns an identifier when supported,
allowing a task to observe child process state without blocking. Runbox-managed
queued children retain their launch execution's step budget, including when
spawned during nested synchronous execution. Dispatch or hand off remaining
queued children before starting another Runbox submission.
`Host::spawn_task` can launch cooperative children within an outermost Runbox
execution, preserving process parentage and sharing the execution budget.
The Bash scheduler can stream supported unshadowed simple builtins, groups,
`if` and `case` statements, and `for`, arithmetic `for`, `while`, and `until`
loops into an unshadowed `cat` through a bounded byte pipe. All nested commands
must be supported. Supported builtins include `base64`, `gzip`, `gunzip`, `ls`,
`tee`, `grep`, `head`, `tail`, `sort`, `uniq`, `wc`, `test`, and `[`; loop
bodies may use unshadowed `break` and `continue`. Assignments, arithmetic, and
`[[ ... ]]` conditional expressions are supported, as are input redirections
on supported compound producers. Redirected file input retains its causal
source; later input redirections replace that source. Supported simple-command
groups can also stream with stderr redirected to a file. Modeled filesystem and
shell-state builtins may run within supported streaming producers.
Cooperative pipeline stages are recorded as child processes without being
queued for separate dispatch. Their process records track suspension,
resumption, completion, and interruption; streamed producer and sink stages
are tracked independently and count against the process budget.
When the host supports read leases, Bash builtins that do not consume stdin,
including `echo`, `printf`, `test`, and filesystem utilities, open input
redirections without reading their contents. Function overrides and builtins
that can execute other commands retain normal input handling. Denied input
opens are still recorded. Modeled text utilities also skip reading stdin when
their operands select files only.
`cat` may have an optional literal `--` followed by any number of literal `-`
operands, and optional stdout- and stderr-file
redirections, including stderr-only redirection. Destinations
are expanded in the isolated sink stage, except
that process-substitution targets use the buffered fallback. These stages are
interleaved within the Bash process, not registered as separate child
processes. Unredirected output is captured until completion; each producer
command also buffers its own output. An unredirected sink falls back to
buffered execution if no pipe memory is available or if a completed producer's
output fits the memory budget only without the pipe. Other Bash
pipeline forms remain sequential and buffered.
The Bash execution driver lives in `bash-emulator/src/execution.rs`, alongside
the specialized continuation modules.

The cmd emulator keeps filesystem command implementations in
`cmd-emulator/src/builtins/files.rs`, separate from command dispatch; directory
listing and rendering are handled separately.
Virtual file logical-size and attribute-metadata accounting helpers are in
`emulator-core/src/virtual_file.rs`.
Virtual registry operations are in `emulator-core/src/registry_runtime.rs`.
Some batch calls still use a recursive fallback. `AnalysisLimits` bounds these
with `max_cmd_native_call_depth` (default 8), independently of stack-safe
batch continuations. Supported single `IF` commands and unredirected `FOR`
commands can resume calls without native recursion. Standalone literal label
calls with input or output redirection also resume iteratively. Simple `FOR` bodies
containing a literal label call with one static input or output redirection can do so
as well. Simple literal `FOR` sets can also use one input or output target containing
the loop variable when its path and values have simple safe characters.
These values may contain periods, as well as letters, digits, `_`, and `-`.
Missing redirected input skips the call while retaining the usual output traces.
Other dynamic targets, expanded calls, active nested loop variables and other shapes may
still use the fallback. `FOR /L` ranges are
evaluated lazily. `FOR` continuation handling is
organized in `cmd-emulator/src/continuations/for_loop.rs`. Reaching the limit
stops execution and reports a resource limit; increasing it can
exhaust the native stack.
For simple loop-variable expansion, iterative `FOR` output traces include the
outer layers. Trace parity for complex expansions and active nested variables
is still incomplete.
Runbox tests verify that recursive fallback exhaustion interrupts the process.
Its `copy` and `move` commands recognize destination directories supplied
by the virtual host, including directories created outside the cmd session.
Failed cmd directory creation does not add a directory to the session state.
Modeled MSBuild propagates project-file read failures instead of reporting them
as missing files.
Modeled CMSTP propagates profile-file read failures instead of reporting them
as missing files.
Modeled `forfiles` substitutes file sizes from metadata without reading file
contents.
Modeled `msiexec` propagates package read failures instead of reporting the
package unavailable.
Runbox PE inspection propagates file-read failures instead of reporting DLLs
as absent.
Modeled `certutil` propagates read failures for decode-source files.
Modeled `regsvr32` propagates read failures for local scriptlets.
The Bash emulator shares inherited stdin with builtins and passes its bytes to
text and compression utilities without constructing an intermediate line list.
Its `cat` model reads `-` operands from stdin in operand order. Base64 tracks
file or pipeline provenance from the actual input, and unsupported `gzip`
compression requests leave stdin unread.
Bash signed integer division and remainder wrap the minimum integer divided
by -1, including compound assignments.
Synchronous Bash pipelines restore inherited causal context on failure.
Nested Bash `command` and `builtin` wrappers dispatch with bounded native stack use.
Bash `read` and its field-splitting helpers are in a separate builtin module.
File, directory, artifact, causal and host report models retain their
crate-root exports. Internal virtual file and directory storage models are
separate from the host entry point.
PowerShell session and archive builtins have separate dispatchers.
Copies passed as stdin to external Bash commands are fallibly allocated and
accounted against the shared memory budget while the child request runs.
Sourced Bash script bytes and any lossy UTF-8 conversion are accounted while
the source executes; parser and other allocations are not fully accounted.
The Bash `env` builtin forwards inherited stdin to its nested command and
restores its explicit environment assignments when that command finishes.
Managed processes inherit an environment snapshot at launch. Their changes
remain local across child execution and cooperative scheduling; the virtual
host's environment is unchanged when they exit. Bash subshells, pipeline
stages, and command/process substitutions isolate their environments;
cooperative stages retain their own values between slices and inherit the
pipeline's launch environment. Background jobs inherit the environment at
launch. `VirtualHost` uses copy-on-write environment snapshots; other `Host`
implementations can use the provided snapshot and swap defaults.
External schedulers can use `VirtualHost::pop_process_handoff` or
`take_process_handoffs` to obtain queued intents together with their captured
launch environments. The older intent-only methods do not include environments.
Starting a queued process by ID removes it from the pending queue.
If a suspended process is externally finished, the scheduler releases its
redirection handles when a resume or interrupt detects the invalid state.
Windows Script reclaims unreachable cyclic text streams at safe statement and
loop boundaries when open-file capacity is exhausted. It preserves unvisited
collection values; nested function/eval execution remains conservative.
Windows Script collection-loop staging uses fallible allocation and shares the
accounted-memory budget while the loop runs. Other allocations, including
expression parsing and collection construction, are not fully accounted.
Bounded stream reads account for allocated buffer capacity while reading.
`read_bounded_reserved` can transfer the reservation with the returned bytes;
Bash gzip holds it through artifact recording. Other returned buffers and
longer-lived output values are not yet uniformly accounted.
PowerShell automatic decode candidates are accounted while their artifacts
are recorded and candidate bytes are converted. Base64, hexadecimal and URL
candidate buffers are reserved before decoding, including during decompression
and lossy URL conversion. Other decode-related allocations are not yet fully
accounted.
Windows Script restores shadowed function arguments on success and errors.
Runbox archive integration tests are grouped in
`runbox-emulator/src/tests/archives.rs`.
PowerShell tokenizer unit tests are grouped in
`powershell-emulator/src/tokenizer/tests.rs`.
Windows Script COM unit tests are grouped in
`windows-script-emulator/src/com/tests.rs`.
Filesystem integration tests are grouped in
`runbox-emulator/src/tests/filesystem.rs`.
Evidence integration tests are grouped in
`runbox-emulator/src/tests/evidence.rs`.
Profile, network, and process lifecycle tests have dedicated modules in the
same directory.
Batch-call integration tests are grouped in `runbox-emulator/src/tests/batch_calls.rs`.
Virtual-file write and deletion internals live in
`emulator-core/src/filesystem.rs`.
Virtual hard-link implementation lives in `emulator-core/src/links.rs`.
Its core regression tests live in `emulator-core/src/tests/hard_links.rs`.
File-handle and memory-budget regressions are grouped alongside them.
Metadata, permission, and timestamp regressions also have focused modules.
The Runbox Windows `attrib` utility lives in `runbox-emulator/src/lolbins/attrib.rs`.
Runbox POSIX stream and utility integration tests are organized separately.
Scheduler regression tests are grouped by control flow, redirection, and jobs.
Bounded Bash pipeline streaming has a separate implementation module and
focused scheduler test modules for producers, control flow, provenance, and
resources, including synchronous-versus-scheduled result comparisons.
PowerShell FileStream construction lives in its own .NET handler module.
`CreateNew` checks parent search access and available file metadata before
attempting to read contents; custom hosts without metadata use the read fallback.
Opening an existing write-only stream uses file metadata and a write lease
without reading its contents when the host supports both.
On Linux and macOS, PowerShell temporary files use `TMPDIR` or `/tmp`.
Temporary files are created exclusively; custom hosts must support exclusive
creation rather than allowing an existing entry to be overwritten.
`Clear-Content` requires an existing file and does not require read permission
when the host provides file-size metadata. Access errors honor `-ErrorAction`.
PowerShell string repetition and string-to-string or byte-array concatenation
account their result allocations against the shared memory budget; retaining
resulting values is not yet comprehensively accounted.
PowerShell string padding also accounts its result allocation and rejects
growth beyond the configured artifact-byte limit.
Array concatenation accounts its result element storage and uses fallible growth.
Array repetition also accounts nested arrays, map entries, strings and bytes;
map node overhead and retained values remain unaccounted, and standard map node
allocation is not fallible. String and array repetition use dedicated handlers
with the same interpreter limits.
PowerShell string `Contains`, `StartsWith` and `EndsWith` use case-sensitive
matching by default; .NET comparison-mode and culture overloads are not modeled.
PowerShell integer addition promotes overflowing 32-bit and 64-bit results to
floating point. Integer subtraction and multiplication preserve 64-bit
precision until their result requires floating-point promotion; overflow
rounds the exact integer result. Exact integer division retains integer
precision, negation promotes signed minimum values, and the remainder of the
minimum signed integer divided by -1 is zero. Integer-to-integer comparisons
retain full 64-bit precision.
Symbolic `chmod` clauses without a class use the current process umask;
assignment clears existing permissions before applying the mask. Runbox carries
the mask in process handoffs and applies it to virtual content and directory
creation. Bash supports numeric and symbolic `umask` changes, including `-S`
and reusable `-p` output.
macOS `xattr` does not consume standard input.
On Linux, `chmod` preserves directory setuid/setgid bits unless the mode
explicitly specifies them, and evaluates conditional execute against the mode
at each action. macOS uses the original mode for conditional execute.
On POSIX profiles, file and directory attribute updates require search
permission on parent directories, as do timestamp and mode updates.
Hard-link creation also checks source and destination parent search permission
before resolving their entries.
Symbolic `chmod` supports conditional `X` based on the original mode and
whether the target is a directory.
Symbolic permission clauses can also copy `u`, `g`, or `o` permissions.
Each clause may contain multiple sequential `+`, `-`, and `=` actions.
PowerShell string `Insert`, `Remove`, and `Substring` use UTF-16 indices.
String length and padding widths also count UTF-16 code units.
String indexing selects UTF-16 units without materializing the entire string as
an array of values.
Member-expression reads of `Chars` account character-array staging against
the soft memory budget, including when accessed across a collection.
`Select-Object -ExpandProperty` also shares that budget across selected `Chars`
arrays and stream-byte properties; other property copies remain incompletely
accounted.
When an operation leaves an unpaired surrogate, the UTF-8 string
representation uses U+FFFD.

`VirtualHost::create_hard_link` creates a second path for the same virtual
file without copying data or charging file/byte quotas twice. Linked paths
share file identity and metadata on Windows, Linux, and macOS. Linking a
baseline file promotes its shared identity once under the normal retained-file
quotas so its paths are reportable; unlinking one path preserves the remaining
links and open-handle semantics. `AnalysisLimits::max_virtual_hard_links`
limits additional link paths beyond each file's first path (default 4,096)
without counting duplicate file content or volume usage; unlinking or replacing
a link frees a slot.
Bash `ln` creates hard links and, on Linux and macOS, symbolic links with
`-s`. Symbolic links retain their target text, can dangle, and resolve relative
targets from their parent directory; cycles stop after 40 traversals. Link
entries and target bytes count against virtual-file and volume limits.
Directory creation follows linked parents and refuses to replace a link with
a directory; dangling linked parents are not implicitly created.
Directory removal also follows linked parents while treating a bare final link
as a non-directory entry. With a trailing slash, Linux rejects a final link;
macOS follows it to its directory target.
POSIX directory removal rejects final `.` and `..` components rather than
normalizing them into removable directories.
Directory removal reports regular-file operands as non-directories.
Bash `rm` also rejects final `.` and `..` operands, even with `-f`.
Bash directory-listing implementation lives in `bash-emulator/src/builtins/listing.rs`.
Bash `touch` implementation lives in `bash-emulator/src/builtins/touch.rs`.
PowerShell provider enumeration lives in
`powershell-emulator/src/providers/enumeration.rs`.
Snapshots include live links and deleted targets; deleting a link retains the
complete target under the evidence budget, including the item that triggers
exhaustion. Hard links through intermediate symbolic links are supported, but
hard-linking a final symbolic link is not. Bash `readlink` prints stored link
targets, including dangling targets; canonicalization and other options are
not modeled. Its output is bounded by the artifact limit and its staging is
charged against the soft memory budget. Bash `ls` lists dangling and live
links, displays targets in long format and follows linked directory operands.
Symbolic links can be moved without following their targets, including over
regular files or other symbolic links. Displaced contents and link targets are
retained as evidence; an exhausted evidence budget stops the move before
replacement. Regular-file moves can also replace a symbolic link, without
following it. Moving regular files counts each live symbolic link only once
toward the entry limit.
Bash `ls -d` and
`--directory` list directory operands without reading their contents;
`ls -F`/`--classify` marks directories, executable files, and symbolic links;
`ls -L` is not yet modeled. `ln -f` and `ln -sf` replace existing files and
links while retaining deleted evidence. Forced hard links are refused when a
host cannot determine whether source and destination are the same entry.
Active link targets, path bytes and an estimated fixed-size index entry count
against the soft memory budget. Index allocation overhead and snapshot copies
are not yet comprehensively accounted.
The host API also models Windows symbolic links and directory junctions,
including link traversal, typed file and directory links, junction target
anchoring, and deletion without deleting the target. Generic symbolic links
remain untyped for compatibility. Typed-link and junction metadata are included
in the soft memory budget. Cmd `mklink /H` creates hard links, `/J` creates
junctions, `/D` creates directory symbolic links, and the default form creates
file links.
