# Changelog

All notable changes to this project will be documented in this file.

The project follows an unreleased-first changelog. Versioned releases should
move the relevant entries into a dated section.

## Unreleased

- Document non-applicable ZIP extraction advisories for virtual-only processing.
- Refresh isolated Runbox fuzz lockfiles for current emulator-core dependencies.
- Extract Runbox into its own repository and link it as a submodule.
- Group PowerShell string splitting with the UTF-16 split implementation.
- Isolate VirtualHost executable registration and inspection bookkeeping.
- Extract shared ClickFix causal-evidence helpers into a focused module.
- Move ClickFix behavioral rules into a focused module.
- Move ClickFix download and execution chain rules into a focused module.
- Move ClickFix input rule evaluation into a focused module.
- Isolate PowerShell signature scoring from the other ClickFix rule families.
- Move CMD directory listing and rendering into a focused module.
- Move ClickFix unit tests into a dedicated test module.
- Move detector analysis and report assembly into a focused module.
- Move ClickFix prefiltering and input-kind inference into a focused module.
- Move PowerShell Authenticode provider handling into a focused module.
- Move PowerShell provider path and location handling into a focused module.
- Move PowerShell provider command dispatch into a focused module.
- Move RFC 3161 timestamp verification into a focused signature-inspector module.
- Move Bash Base64 and GZip handling into a focused builtin module.
- Move Bash copy, move, link, and chmod handlers into a focused builtin module.
- Move CMD process-launch and nested-command handlers into a focused module.
- Move Bash `umask` handling beside file permission operations.
- Move bounded trace, limit, warning, and causal-edge recording into a focused core module.
- Move CMS signer attribute decoding and algorithm mapping into focused verification helpers.
- Move CMS signer verification and metadata extraction into a focused module.
- Move virtual-file write inspection staging into the inspection module.
- Move PowerShell array, string, and map indexing into a focused module.
- Continue CMD FOR/CALL loops with literal multi-stream redirections without native recursion.
- Move PowerShell command dispatch into a focused module.
- Move Bash directory-navigation builtins into a focused module.
- Track cooperative Bash pipeline stages as child process records with complete
  lifecycle transitions, including streamed producer and sink stages.
- Clarify supported CMD FOR/CALL redirections and bounded fallback shapes.

- Add a metadata-first, fallible virtual-file existence check to `Host`.

- Prevent .NET `File.Copy` from overwriting destinations when existence checks fail.

- Propagate fallback file-existence errors from shared permission updates.

- Propagate PowerShell provider size fallback read errors.

- Propagate PowerShell path-existence fallback read errors.

- Propagate CMD directory size fallback read errors.

- Extract PowerShell HTTP command handling into a focused module.

- Stream cooperative Bash `wc -w` pipelines with bounded memory and
  UTF-8-safe word counts.

- Move PowerShell function execution helpers into a focused module without
  changing behavior.

- Add configurable Runbox accounted-memory limits to the WASM analysis API.

- Propagate service-unit read failures from modeled `systemctl`.

- Propagate local `regsvr32` scriptlet read failures.

- Propagate `certutil` decode-source read failures.

- Propagate resource and access errors while inspecting PE files.

- Propagate MSIExec package read failures instead of reporting the package unavailable.

- Use virtual file metadata for `forfiles` sizes instead of reading contents.

- Propagate CMSTP profile read failures instead of reporting them missing.

- Keep Bash shared-memory regression tests independent of allocator-specific
  byte thresholds.

- Propagate MSBuild project-file read failures instead of reporting them missing.

- Preserve missing, denied, and resource errors when reading PowerShell signatures.

- Propagate missing and unreadable file errors from modeled .NET assembly loads.

- Preserve access-denied errors from PowerShell `Get-FileHash`.

- Report access-denied rather than missing-file for CMD `type` on
  unreadable files.

- Prevent partial PowerShell directory moves when POSIX subtrees are
  inaccessible.

- Stream cooperative Bash `wc -c` pipelines with bounded memory.

- Keep PowerShell directory moves atomic when inspection staging reaches the
  shared memory limit.

- Enforce the shared memory limit during Bash Base64 file encoding.

- Enforce the shared memory limit during Bash Base64 file decoding.

- Enforce the shared memory limit before materializing decoded Bash Base64 text.

- Enforce the shared memory limit for Bash `cat` output buffers.

- Enforce the shared memory limit for Bash `head` and `tail` output buffers.

- Enforce the shared memory limit for Bash text-tool inputs, line buffers, and output-file staging.

- Reserve Bash `wc` lossy decoding and output lines, including streamed pipeline counts, against the shared memory limit.

- Account Bash text operand and source metadata in the shared memory budget.

- Stream cooperative Bash `wc -l` consumers by counting newline bytes in the bounded pipe.

- Group Runbox Windows and POSIX dispatch integration tests by platform.

- Group Runbox process context, stream I/O, and stdin integration tests.

- Group Runbox PowerShell Unicode and value-memory tests in a dedicated module.

- Separate Windows Script text writes from stream dispatch.

- Separate Windows Script unleased text reads from stream dispatch.

- Avoid unnecessary legacy-host reads after appending Windows Script text.

- Separate Windows Script text-stream handling from COM dispatch.

- Avoid reading file contents for Windows Script FileExists when metadata is available.

- Clarify fallible-read requirements for custom Runbox hosts.

- Group Runbox named-stream integration tests in a dedicated module.

- Propagate Windows Script FileExists read errors instead of reporting missing files.

- Propagate Windows Script end-of-stream read errors on legacy hosts.

- Preserve Windows Script ADODB stream content when a file load fails.

- Propagate Windows Script file-copy read failures and account for source buffers.

- Preserve existing files when a legacy host cannot check their existence for text-stream opens.

- Preserve existing files when legacy-host positioned text writes cannot read or stage them.

- Preserve legacy-host text read errors and account for their decoding buffers.

- Account for Windows Script `ReadLine` input chunks and line buffers.

- Account for lossy Windows Script text-stream decoding and share the decoder with PowerShell.

- Expose reserved virtual-file path reads, including Windows named streams.

- Account for staged PowerShell file-stream data during writes and resizing.

- Avoid double-counting file buffers when PowerShell StreamReader reads to the end.

- Expose reserved reads for stable read-write file handles.

- Keep stable file-handle read buffers reserved while Bash materializes redirected input.

- Group core path and directory-listing tests in a dedicated module.

- Group core network policy and responder tests in a dedicated module.

- Honor separate file and hard-link limits when moving virtual directory trees.

- Reuse shared content-addressed inspections without staging duplicate file bytes.

- Group core process lifecycle tests in a dedicated module.

- Separate virtual directory-move implementation from file-move handling.

- Stage uncached inspections before moving supported virtual directory trees.

- Reuse cached inspections when moving supported virtual directory trees.

- Promote baseline files atomically when moving supported directory trees.

- Preserve symbolic links and junctions in capacity-safe directory tree moves.

- Move supported virtual file trees without copying contents, preserving hard-link and handle identity.

- Move directory-only trees without copying their named streams or extended attributes.

- Move empty virtual directories, including named streams, without copying their contents.

- Honor evidence exhaustion in the default directory-move host operation.

- Preserve descendant spelling, handles and streams in case-only Windows directory renames.

- Move PowerShell symbolic-link entries without following directory or dangling targets.

- Move PowerShell directories without requiring the Copy-Item `-Recurse` switch.

- Prevent PowerShell Rename-Item from overwriting existing files or symbolic links.

- Reject PowerShell directory moves that would overwrite an existing destination tree.

- Preserve Cmd trace output when a loop-dependent redirected input file is missing.

- Resume simple Cmd `FOR` calls with loop-dependent input redirection without native recursion.

- Support PowerShell directory renames while preserving contents and named streams.

- Preserve named file streams in modeled Cmd copy.

- Preserve named streams in modeled Windows Script file copies.

- Preserve named file streams in modeled Xcopy.

- Preserve named streams on recursively moved PowerShell directories.

- Preserve Robocopy file alternate streams by default and honor the stream-skip copy flag.

- Preserve Windows alternate streams in modeled .NET File.Copy.

- Preserve Windows file alternate streams with PowerShell Copy-Item; directory streams are not copied.

- Reject symbolic links targeting Windows stream paths until stream-aware link resolution is implemented.

- Prevent executable registration from creating literal Windows stream-path files.

- Reject Windows stream paths when creating virtual directories.

- Reject Windows stream paths as hard-link operands or symbolic-link destinations.

- Reject Windows stream-path moves rather than moving files to unrelated literal paths.

- Route exclusive Windows stream creation to the stream rather than a literal colon-named file.

- Reject unsupported named-stream handles without modifying files or panicking; route default-stream handles to their owners.

- Delete Windows named-stream paths without deleting their owning files.

- Route Windows virtual-file writes and Cmd redirection to named streams.

- Read Windows named and default data streams through virtual file paths.

- Add a Windows named and default data stream path parser.

- Support the default :$DATA selector in PowerShell content commands.

- List PowerShell alternate streams and sizes with Get-Item -Stream.

- Clear PowerShell named streams without truncating their owners or reading stream contents.

- Remove named streams with PowerShell Remove-Item -Stream without deleting their owners.

- Write named streams with PowerShell Set-Content and Add-Content without overwriting the default file.

- Read named streams with PowerShell Get-Content -Stream instead of the default file.

- Keep named-stream reads reserved through the Host trait.

- Expose named-stream operations to interpreter hosts through the Host trait.

- Add a Windows named-stream host API with retained stream evidence.

- Account for PowerShell automatic URL candidate staging and lossy conversion.

- Account for PowerShell automatic hexadecimal candidate staging before classification.

- Account for PowerShell automatic Base64 candidate staging before classification.

- Keep extended-attribute read values reserved against shared memory while in use.

- Resume Cmd FOR label calls with static input redirection without native recursion.

- Resume literal Cmd batch calls with input redirection without native recursion.

- Separate virtual registry operations from the host trait implementation.

- Separate PowerShell .NET static and instance dispatch modules.

- Avoid reading redirected Bash input when modeled text utilities use only file operands.

- Avoid reading redirected input for additional non-reading Bash builtins.

- Preserve literal PowerShell split and replace patterns containing isolated UTF-16 surrogates.

- Separate RFC 3161 timestamp verification from main CMS processing.

- Match surrogate character patterns as UTF-16 units in PowerShell replacement.

- Match surrogate character separators as UTF-16 units in PowerShell splitting.

- Preserve isolated UTF-16 units for case-folded literal split and replace patterns without marker exceptions.

- Centralize virtual-file accounting helpers used by deletion and moves.

- Preserve denied-input evidence for non-reading Bash redirections.

- Avoid reading redirected input for Bash builtins that do not consume it.

- Stream supported Bash pipelines into `cat` with any number of stdin operands.

- Move the Bash execution driver into a dedicated module.

- Resume simple redirected Cmd FOR calls with dotted loop values without native recursion.

- Resume simple per-iteration Cmd FOR label-call redirections without native recursion.

- Distinguish literal replacement characters from isolated surrogates in case-folded splitting and replacement.

- Preserve isolated UTF-16 units when case-insensitive literal replacement uses Unicode case folding.

- Preserve isolated UTF-16 units when case-insensitive literal splitting uses Unicode case folding.

- Stream supported Bash pipelines into cat with repeated stdin operands.

- Preserve isolated UTF-16 units in non-letter literal replacements.

- Preserve isolated UTF-16 characters in case-sensitive literal replacement.

- Preserve isolated UTF-16 units in case-sensitive literal replacement.

- Preserve isolated UTF-16 units when case-sensitive splitting uses Unicode literals.

- Preserve isolated UTF-16 units when case-sensitive splitting uses ASCII letter literals.

- Preserve isolated UTF-16 units when splitting on multi-character ASCII non-letter literals.

- Account scalar and object transform-reversal results against the shared memory budget.

- Resume simple Cmd FOR literal label calls with static output redirection without native recursion.

- Preserve outer Cmd FOR output trace layers for simple loop-variable expansion.

- Resume standalone literal Cmd label calls with output redirection without native recursion.

- Preserve isolated UTF-16 character units during mixed concatenation.

- Preserve isolated UTF-16 units for PowerShell `-split` with simple literal separators.

- Preserve isolated UTF-16 code units in PowerShell format-operator results.

- Bound and account PowerShell replace-operator capture-reference results.

- Bound and account PowerShell replace-operator literal replacement results.

- Account PowerShell split-operator result arrays and strings against the shared memory budget.

- Bound PowerShell format-operator replacement results by the configured artifact and memory limits.

- Extract Runbox Windows attrib utility into a focused module.

- Extract Cmd FOR batch continuation handling into a focused module.

- Extract baseline platform file and directory initialization.

- Stream supported Bash pipelines into cat with literal end-of-options arguments.

- Extract virtual execution scope lifecycle into a focused module.

- Group virtual network configuration with request handling.

- Extract virtual filesystem path access checks into a focused module.

- Extract shared host error definitions into a focused module.

- Extract virtual handle identity and lease definitions into a focused module.

- Account PowerShell byte-array reversal results against the shared memory budget.

- Account PowerShell transform string reversal results against the shared memory budget.

- Preserve isolated UTF-16 units in PowerShell transform reversal.

- Account ordinary PowerShell string reversal results against the shared memory budget.

- Preserve isolated UTF-16 units in PowerShell character ToString results.

- Preserve isolated UTF-16 character units when comparing them with text.

- Extract PowerShell repetition and array allocation helpers.

- Ensure bounded-stack subprocess tests run their intended child test.

- Move PowerShell string joining into a focused module.

- Cancel unsupported cooperative tasks in the default host implementation.

- Account mixed-value PowerShell string concatenation staging and output.

- Reclaim displaced live file chunks after symbolic-link replacement.

- Account retained extended-attribute names and estimated entry metadata.

- Account ordinary PowerShell string joins against the shared memory budget.

- Preserve UTF-16 code units in PowerShell join separators.

- Move PowerShell UTF-16 string operations into a focused module.

- Preserve UTF-16 units during PowerShell string reversal.

- Preserve UTF-16 units during PowerShell string splitting.

- Preserve UTF-16 code units during PowerShell string padding.

- Preserve UTF-16 code units during PowerShell string trimming.

- Preserve isolated UTF-16 units during PowerShell string replacement.

- Preserve isolated UTF-16 units during PowerShell case conversion.

- Preserve UTF-16 code units in PowerShell string searches.

- Account Windows junction metadata against the soft memory budget.

- Model Windows file symbolic-link types and Cmd's default `mklink` form.

- Keep the Runbox native-call-limit regression on a recursive Cmd fallback.

- Model Windows directory symbolic-link types and Cmd `mklink /D`.

- Resume supported Cmd batch `FOR` calls without recursive native frames.

- Support Cmd `mklink /J` using virtual directory junctions.

- Restore string methods, repetition and array concatenation for isolated surrogates.

- Model Windows virtual symbolic links and directory junctions in the host API.

- Move Windows Script COM tests into a dedicated module.

- Preserve isolated UTF-16 surrogate units in modeled PowerShell string operations.

### Improved

- Move PowerShell tokenizer tests into a dedicated module.
- Account PowerShell automatic decode candidates during artifact recording.
- Keep decompressed Bash output accounted while recording its artifact.
- Account allocated capacity during bounded stream reads.
- Reject trailing slashes on modeled `find` file-link operands.
- Move PowerShell provider enumeration into a focused module.
- Support forced Bash hard-link replacement without unlinking the source.
- Support forced Bash symbolic-link replacement with retained evidence.
- Move regular files over symbolic links while retaining displaced link targets.
- Avoid double-counting symbolic links after virtual file moves.
- Move symbolic links over symbolic links, reporting displaced-target evidence.
- Move Bash `touch` implementation into a focused module.
- Move symbolic links over regular files while retaining displaced evidence.
- Preserve tight-memory buffered fallback for stderr-redirected Bash pipelines.
- Stream supported Bash pipelines into `cat` with stderr-only file redirection.
- Retain closed destination evidence when finishing a virtual file move.
- Support Bash `ls -F`/`--classify` indicators for virtual filesystem entries.
- Account symbolic-link path bytes and estimated index entries against memory limits.
- Include retained writes to unlinked files in Runbox and ClickFix reports.
- Include retained deleted and displaced files in Runbox and ClickFix reports.
- Move Bash directory-listing implementation into a focused module.
- Retain closed move-replacement targets under the evidence budget.
- Report unsupported Bash `mv` replacements without aborting the shell.
- Support Bash `ls -d` and `--directory` for virtual entries.
- Move POSIX symbolic links to unoccupied paths without following their targets.
- Reject final `.` and `..` operands in Bash `rm`, including with `-f`.
- Report non-directory operands correctly when removing virtual directories.
- Reject virtual directory removal ending in `.` or `..` on POSIX hosts.
- Preserve platform-specific `rmdir` behavior for links with trailing slashes.
- Follow linked parents during virtual directory removal without removing links.
- Account `Select-Object -ExpandProperty` staging against the memory budget.
- Show virtual symbolic links and targets in Bash directory listings.
- Account PowerShell `Chars` member-expression staging against the memory budget.
- Avoid materializing entire PowerShell strings for UTF-16 indexing.
- Prevent directory creation from shadowing virtual POSIX symbolic links.
- Model basic Bash `readlink` for virtual POSIX symbolic links.
- Preserve live and deleted POSIX symbolic-link evidence in detector reports.
- Model POSIX symbolic links, including retained deleted-target evidence.
- Resume supported cmd batch calls inside conditional branches without native recursion.
- Model supplementary PowerShell characters as UTF-16 code units in char arrays.
- Move the detector's human report renderer into a focused module.
- Move the detector's safe-source policy into a focused module.
- Account PowerShell memory-stream binary read buffers.
- Avoid copying stream contents for PowerShell value length and type checks.
- Account PowerShell stream byte-property copies in member expressions.
- Avoid copying unrelated stream data when reading PowerShell stream properties.
- Account byte-property copies in PowerShell stream method snapshots.
- Append split or invalid UTF-8 output without rescanning unfinished Bash lines.
- Append complete UTF-8 chunks to unfinished Bash output lines incrementally.
- Append ASCII to unfinished Bash output lines incrementally.
- Avoid rebuilding all prior Bash output for each newline-terminated append.
- Reject missing traversed POSIX parents in legacy virtual file move completion.
- Move virtual file move implementation into a focused core module.
- Prevent PowerShell copy and move from skipping missing POSIX parents.
- Honor PowerShell error actions for content writes through missing POSIX parents.
- Check missing POSIX parents before shell and utility path normalization.
- Reject POSIX host metadata lookups through missing parent components.
- Reject POSIX directory and executable creation through missing parents.
- Reject POSIX directory lookups and removals through missing parents.
- Reject extended-attribute operations through missing POSIX parents.
- Reject file and directory metadata updates through missing POSIX parents.
- Reject whole-file writes through missing POSIX parent components.
- Reject missing POSIX parent traversal for file handles, deletion, moves and hard links.
- Reject POSIX file reads that traverse a missing directory before `..`.
- Stream Bash `cat` sinks with both stdout and stderr redirected to files.
- Compare streamed Bash control producers with synchronous execution.
- Organize Bash pipeline scheduler tests by behavior.
- Stream supported Bash producers containing filesystem and shell-state builtins.
- Stream supported Bash group producers with file-redirected stderr.
- Stream supported input-redirected Bash compound pipeline producers.
- Stream supported Bash pipeline producers containing variable assignments.
- Stream supported Bash file-utility pipeline producers into `cat` sinks.
- Stream supported Bash pipeline producers with arithmetic and conditional expressions.
- Stream supported Bash pipeline loops containing `break` or `continue`.
- Stream supported Bash `if` and `case` pipeline producers.
- Stream supported Bash `while`, `until`, and arithmetic `for` pipeline producers.
- Stream supported Bash `for` loop pipeline producers into `cat` sinks.
- Stream supported Bash text-tool producers into `cat` pipeline sinks.
- Separate Bash pipeline streaming from buffered pipeline execution.
- Stream supported Bash pipelines into unredirected `cat` sinks.
- Stream supported single-builtin Bash pipeline producers.
- Expand redirected streaming pipeline destinations in the isolated sink.
- Stream redirected Bash `cat -` pipeline sinks.
- Stream supported Bash producer groups into redirected `cat` through bounded pipes.
- Preserve execution step budgets for queued child processes.
- Clean up cooperative task resources when Runbox rejects a task launch.
- Let cooperative tasks spawn streaming child tasks in their process tree.
- Expose child process identifiers for cooperative launches and waits.
- Propagate pipe-capacity limits through synchronous process dispatch.
- Schedule resumable virtual tasks that can stream through bounded byte pipes.
- Apply configurable per-pipe and shared memory limits to host-created pipes.
- Account allocated pipe-buffer capacity until the buffer is released.
- Add bounded nonblocking byte pipes with backpressure and memory accounting.
- Keep PowerShell parent navigation within a UNC share root.
- Resolve PowerShell provider UNC paths as absolute virtual paths.
- Preserve UNC paths in cmd file operations.
- Treat a trailing separator on a UNC share root as optional.
- Preserve UNC share identity and resolve its virtual path dot components.
- Report unsupported PowerShell string comparison and casing overloads.
- Reject missing or unmodeled PowerShell `Replace` overload arguments.
- Organize Runbox string and stream behavior documentation.
- Validate PowerShell padding widths and character arguments.
- Convert PowerShell `Split` floating-point counts using nearest-even rounding.
- Round floating-point PowerShell string indices using nearest-even conversion.
- Convert PowerShell `$null` insertion text to an empty string.
- Resolve dot components in drive-absolute Windows virtual paths.
- Reject out-of-range PowerShell `Remove` arguments.
- Reject invalid PowerShell `Insert` arguments.
- Reject out-of-range PowerShell `Substring` arguments.
- Model macOS `xattr -l` text and hexadecimal long output.
- Preserve Bash standard input when unsupported gzip compression is requested.
- Track the actual input source through Bash Base64 encoding and decoding.
- Preserve standard input and file operand order in Bash `cat`.
- Group PowerShell .NET string instance dispatch in its string module.
- Reject unmodeled PowerShell Split array overloads instead of ignoring arguments.
- Support PowerShell Split trimming and empty-entry options.
- Reject empty PowerShell string replacement search text.
- Support PowerShell Split character sets and substring counts.
- Preserve the `string[]` type returned by PowerShell Split.
- Support PowerShell Trim character sets and arrays.
- Honor a single-character PowerShell Trim argument.
- Separate PowerShell .NET string helpers from the main dispatcher.
- Preserve the `char[]` type returned by PowerShell ToCharArray.
- Use whitespace separators for PowerShell Split with no arguments.
- Correct and account PowerShell TrimStart and TrimEnd results.
- Handle single-scalar Unicode case mappings in PowerShell string methods.
- Account PowerShell case-conversion and trim allocations.
- Account PowerShell string-splitting result allocations.
- Bound and account PowerShell string replacement allocations.
- Separate internal virtual file and directory storage models.
- Organize Runbox host, inspection and causal report models.
- Account PowerShell character-array result allocations.
- Account PowerShell substring, insert and remove result allocations.
- Skip dense descendant subtrees during immediate-child enumeration.
- Organize Runbox file and artifact models without changing their public exports.
- Separate the Bash read builtin and its field-splitting helpers.
- Prevent stack overflow in deeply nested Bash command and builtin wrappers.
- Clean up externally finished Bash processes during interruption requests.
- Release redirected Bash handles if a suspended process was externally finished.
- Separate PowerShell archive builtins from the extended command dispatcher.
- Separate PowerShell session builtins from the extended command dispatcher.
- Avoid recursive traversal overhead for single-path verbose xattr reads.
- Preserve inherited Bash pipeline causes when execution is interrupted.
- Keep single-path xattr writes independent of the verbose-output flag.
- Avoid staging entire descendant lists during recursive macOS xattr operations.
- Support verbose filename prefixes in macOS xattr operations.
- Account for staged macOS xattr names when listing or clearing attributes.
- Bound macOS xattr diagnostics by output and shared-memory limits.
- Bound single-path macOS xattr output and propagate memory-limit interruptions.
- Support multiple paths in macOS xattr operations.
- Support bounded recursive macOS xattr listing and printing.
- Support recursive macOS xattr deletion and clearing.
- Support recursive macOS xattr writes with an accounted traversal stack.
- Support hexadecimal macOS xattr values with bounded conversion.
- Model virtual extended attributes and basic macOS xattr operations.
- Bound PowerShell string padding and account its result allocation.
- Prevent Bash arithmetic division and remainder overflow from panicking.
- Separate PowerShell repetition handling from binary operator dispatch.
- Preserve 64-bit integer precision in PowerShell comparisons.
- Preserve inherited standard input when unsupported macOS xattr fails.
- Report macOS xattr as unsupported rather than falsely reporting success.
- Prevent PowerShell unary negation overflow and promote signed minimum values.
- Preserve precision and overflow promotion for exact PowerShell integer division.
- Round exact PowerShell integer arithmetic results when promoting overflow to floating point.
- Prevent a PowerShell remainder overflow panic on the minimum 64-bit integer.
- Preserve PowerShell integer precision and overflow promotion in subtraction and multiplication.
- Match PowerShell floating-point promotion for overflowing 32-bit integer sums.
- Prevent PowerShell 64-bit integer addition from overflowing or panicking.
- Account PowerShell array-concatenation result storage against the soft memory budget.
- Account nested PowerShell map entries and contents during array repetition.
- Account nested PowerShell array-repetition allocations against the soft memory budget.
- Correct default case sensitivity of PowerShell .NET string search methods.
- Support symbolic Bash umask changes and reusable symbolic output.
- Model numeric Bash umask changes and propagate them through virtual processes.
- Apply process umasks when creating POSIX virtual files and directories.
- Track inherited per-process POSIX umask state and expose it in process handoffs.
- Match Linux and macOS conditional chmod execute semantics across clauses.
- Preserve Linux directory setuid/setgid bits for implicit chmod modes.
- Correct omitted-class chmod assignment when the umask masks existing bits.
- Account immediate string and byte clones in PowerShell array repetition.
- Account PowerShell array-repetition element storage against the soft memory budget.
- Account PowerShell byte-array concatenation against the soft memory budget.
- Apply the default POSIX umask to symbolic chmod clauses without an explicit class.
- Account PowerShell string-to-string concatenation against the soft memory budget.
- Respect PowerShell error actions when Clear-Content cannot write a file.
- Account PowerShell string-repetition allocations against the soft memory budget.
- Prevent PowerShell Clear-Content from creating missing virtual files.
- Prevent PowerShell temporary files from overwriting existing virtual entries.
- Use POSIX temporary directories for PowerShell `New-TemporaryFile`.
- Group cooperative scheduler regressions into focused test modules.
- Avoid reading an existing file when PowerShell FileStream `CreateNew` fails.
- Move PowerShell FileStream construction into a focused handler.
- Support multiple actions in a symbolic `chmod` clause.
- Group POSIX stream and utility integration tests into focused modules.
- Group core metadata, permission, and timestamp regressions in focused modules.
- Group file-handle and memory-budget core regressions in focused modules.
- Group hard-link core regressions in a focused test module.
- Support copying symbolic `chmod` permission classes.
- Support conditional symbolic `chmod` execute permissions.
- Enforce POSIX parent search permissions when resolving hard-link paths.
- Clarify virtual file-attribute setter documentation.
- Enforce POSIX parent search permissions for virtual directory-attribute updates.
- Enforce POSIX directory search permissions for virtual file-attribute updates.
- Restore Windows Script function arguments after execution errors.
- Account Windows Script collection-loop staging against the shared memory budget.
- Separate virtual hard-link implementation from the core root module.
- Reclaim cyclic streams inside Windows Script collection loops.
- Reclaim discarded cyclic Windows Script streams within safe nested blocks.
- Group Runbox batch-call integration tests in a dedicated module.
- Reclaim cyclic Windows Script streams between collection-loop iterations.
- Reclaim discarded cyclic Windows Script streams between eligible loop iterations.
- Reclaim discarded cyclic VBScript text streams between top-level statements.
- Bound recursive cmd batch fallback calls and report the limit as partial execution.
- Separate virtual-file write and deletion internals from the core root module.
- Group Runbox profile, network, and process integration tests by topic.
- Group Runbox evidence integration tests in a dedicated module.
- Group Runbox filesystem integration tests in a dedicated module.
- Remove manually started processes from the pending process queue.
- Share copy-on-write environment snapshots across Bash execution slices.
- Expose queued process handoffs with their captured launch environments.
- Capture one launch environment for all cooperative Bash pipeline stages.
- Isolate cooperative Bash subshell and pipeline environments across slices.
- Isolate synchronous Bash subshell, pipeline, and substitution environments.
- Isolate managed process environments across child launches and scheduler slices.
- Count UTF-16 code units for PowerShell string length and padding.
- Use UTF-16 indices for PowerShell `Substring`.
- Prevent Unicode string edit panics in the PowerShell emulator.
- Account nested Bash source-file staging against the shared memory budget.
- Update Rust API documentation for cooperative Bash group support.
- Group Runbox archive integration tests in a dedicated module.
- Stream redirected Bash groups containing `cd`, `pwd`, and `export`.
- Stream redirected Bash groups containing `read`, preserving shell scope.
- Align cooperative scheduling documentation with supported Bash group commands.
- Restore Bash `env` assignments after command execution or errors.
- Forward inherited stdin through Bash `env` commands.
- Account Bash external-command stdin copies against the shared memory budget.
- Remove redundant Bash stdin line conversion for text and gzip utilities.
- Avoid copying and decoding Bash stdin for commands that do not need it.
- Stream redirected Bash groups containing simple status commands.
- Stream `cat` output in supported redirected Bash groups.
- Separate cmd directory listing rendering from enumeration.
- Avoid phantom cmd directories when virtual directory creation fails.
- Recognize host-created directory destinations in cmd `copy` and `move`.
- Separate cmd filesystem builtins from command dispatch.
- Make direct execution expose supported redirected-group writes to later commands.
- Model cmd `mklink /H` with shared virtual-file identity.
- Model basic Bash `ln` hard links using shared virtual-file identity.
- Cooperatively execute supported output-redirected Bash groups with incremental file writes.
- Bound additional Runbox hard-link paths with configurable `max_virtual_hard_links` accounting.
- Preserve destination inspection and failure atomicity when moving hard-linked files, and promote baseline files linked into reportable snapshots under normal quotas.
- Organize Runbox child I/O integration tests in a dedicated module.
- Propagate Bash gzip memory exhaustion instead of continuing with later commands.
- Organize Runbox cooperative scheduler integration tests in a dedicated module.
- Avoid native-stack growth for supported cmd pipeline calls with expanded values containing underscores, hyphens, or periods.
- Report file-valued parents when opening direct virtual-file handles.
- Report file targets correctly in Bash `cd` and `popd`.
- Report file-valued parent components during virtual directory-access checks.
- Report file-valued parent components during fallible virtual-file and directory deletion.
- Continue Bash `rm` after operand errors and report invalid file-valued parents.
- Prevent nonrecursive Bash `rm` from removing directories, including with `-f`.
- Preserve PowerShell stream positions when `ReadToEnd` conversion runs out of memory.
- Resume supported cmd pipeline calls when positional or environment expansions are empty.
- Resume cmd call groups with safe `echo` argument expansions while retaining group-wide snapshots.
- Resume safely expanded cmd call groups with `echo` commands before pipelines without native stack growth.
- Resume safely expanded single-call cmd groups before pipelines without native stack growth.
- Resume safely expanded cmd batch calls before pipelines without native stack growth.
- Cooperatively schedule Bash pipeline stages with buffered sequential output.
- Separate Bash pipeline execution and output aggregation into focused modules.
- Account for Bash pipeline input buffers while they are in use.
- Account for Bash here-document body and expanded-result overlap.
- Account for live Bash here-string and here-document input buffers.
- Account for live Bash file-redirection input buffers and chunk staging.
- Cooperatively schedule Bash loops and `if`/`case` statements with input redirection.
- Cooperatively schedule Bash brace and subshell groups with input redirection.
- Cooperatively schedule Bash functions with input redirection.
- Cooperatively schedule Bash function calls with assignment prefixes.
- Preserve declaration-style argument expansion in cooperative Bash functions.
- Cooperatively schedule literal unredirected Bash function calls.
- Cooperatively schedule Bash `if` conditions and selected branches.
- Cooperatively schedule Bash `case` arm bodies.
- Cooperatively schedule Bash arithmetic `for` loops.
- Cooperatively schedule Bash `while` and `until` conditions and bodies.
- Cooperatively schedule ordinary Bash `for` loop iterations.
- Cooperatively schedule standalone Bash subshell groups with isolated state.
- Cooperatively schedule negated Bash brace groups while preserving status.
- Cooperatively schedule pipelines inside standalone Bash brace groups.
- Separate PowerShell control-flow handlers from statement dispatch.
- Keep assignment-only invoked PowerShell scripts silent.
- Propagate Bash metadata fallback read limits from custom hosts.
- Preserve invoked command results when target or argument evaluation writes output.
- Propagate source read resource errors from modeled copy utilities.
- Propagate Bash output process-substitution read resource errors.
- Avoid full PowerShell byte-stream snapshots when reading shared streams.
- Avoid duplicating output from PowerShell `Invoke-Expression`.
- Avoid duplicating output from invoked PowerShell scripts.
- Propagate file-read limits from PowerShell script invocation and `switch -File`.
- Propagate PowerShell ADODB read limits and use metadata for COM `FileExists`.
- Separate PowerShell provider filesystem copy and move handling into a module.
- Propagate virtual-file resource errors from PowerShell static file reads.
- Avoid reading file contents for Bash file tests and listings when metadata exists.
- Account for PowerShell StreamReader read and lossy UTF-8 staging buffers.
- Separate cmd batch pipeline continuation handling into a focused module.
- Reject invalid PowerShell stream position assignments without changing aliases.
- Make PowerShell StreamReader `ReadToEnd` consume its shared stream position.
- Reject invalid explicit PowerShell FileStream modes.
- Enforce PowerShell FileStream access modes using appropriate virtual handles.
- Model write-only FileStream append mode with a bounded seek origin.
- Parse enum values in comma-separated PowerShell arguments and pass
  `New-Object` FileStream argument lists to the constructor.
- Model `CreateNew`, `OpenOrCreate` and `Truncate` FileStream modes.
- Honor `Create` and `Open` modes in PowerShell's static FileStream constructor.
- Model `New-Object IO.FileStream` using the shared FileStream implementation.
- Preserve single numeric elements in PowerShell byte-array casts.
- Support position-aware `ReadByte` on PowerShell memory and file streams.
- Use stable virtual handles for PowerShell FileStream reads, writes and
  resizing, preserving moved-file identity and unlinked-write evidence.
- Share PowerShell FileStream contents and positions across aliases and binary
  readers and writers.
- Share PowerShell memory-stream state across aliases and binary readers and
  writers; serialize stream values as map snapshots.
- Add shared-position virtual read-write handles with access checks.
- Add stable write-handle resizing, including unlinked-file evidence.
- Account for cmd pipeline and redirected-input buffers while they are in use.
- Propagate source-read resource errors from PowerShell FileStream construction.
- Preserve PowerShell stream contents across `New-Object` and static constructors.
- Check cmd `IF EXIST` with file metadata rather than reading file contents.
- Propagate source-read resource errors from cmd `type`, `copy`, and `FOR /F`.
- Preserve cmd child and file output bytes through pipelines, redirection and
  process results; expose byte streams alongside line views and write them from
  the cmd CLI. Cmd-generated output uses CRLF.
- Propagate source-read resource errors from Shell.Application archive extraction.
- Account for PowerShell ZIP creation with a fallible output writer.
- Account for Runbox TAR creation buffers with fallible staging.
- Account for Runbox cabinet input and output during fallible staging.
- Account for Runbox archive input while extracted files are staged.
- Stop TAR creation on source resource errors without writing a partial archive.
- Propagate source-read resource errors from Runbox archive utilities.
- Account for PowerShell ZIP input while extracted files are staged.
- Propagate source-file resource errors from PowerShell archive commands.
- Account for PowerShell gzip/zlib input while output is being decompressed.
- Separate Windows Script member operations from runtime control flow.
- Account for Bash gzip input while its output is being decompressed.
- Separate cooperative Bash wait handling into a focused module.
- Separate Bash redirection handling into a focused module.
- Separate Bash simple-command execution into a focused module.
- Separate Bash function invocation from simple-command dispatch.
- Separate Bash loop, case and redirection handling from compound-command dispatch.
- Group Bash compound-command handlers in a focused module.
- Account for virtual-file move inspection and displaced-file staging and decompression.
- Account for legacy virtual-file move comparison and displaced-file staging.
- Account for virtual-file deletion staging and decompression.
- Account for inspectable virtual-file append staging and decompression.
- Account for executable registration inspection staging and decompression.
- Account for direct virtual-file inspection staging and decompression.
- Execute PowerShell `-Command -` input from inherited stdin in Runbox.
- Execute PowerShell `-File -` input from inherited stdin in Runbox.
- Preserve POSIX absolute file operands for modeled Windows text utilities.
- Propagate staging memory-limit errors from recursive virtual-directory deletion.
- Report missing or unreadable modeled Windows text-utility file operands.
- Propagate accounted-memory exhaustion through synchronous child dispatch.
- Normalize virtual handle-read memory-limit errors across host adapters.
- Model PowerShell console line reads from inherited stdin.
- Forward inherited PowerShell stdin to direct native child commands.
- Forward PowerShell pipeline values as lines to native child commands.
- Preserve individual values when PowerShell output commands receive pipeline input.
- Avoid emitting a blank line for empty PowerShell pipeline input.
- Account for native PowerShell pipeline input staging in the soft memory budget.
- Dispatch modeled native text utilities, including argumentless PowerShell pipeline stages.
- Account for inherited PowerShell native stdin staging in the soft memory budget.
- Account for PowerShell console input staging in the soft memory budget.
- Avoid native-stack growth for supported positional-argument batch calls in pipelines.
- Use bounded-stack batch calls after literal `echo` pipeline stages.
- Continue positional batch calls after literal `echo` command prefixes.
- Continue safely expanded batch labels in pipelines without growing the native stack.
- Account for cmd console input staging in the soft memory budget.
- Account for cmd command text alongside inherited stdin.
- Account for inherited and piped cmd child input staging in the soft memory budget.
- Account for associated batch-script input staging in the soft memory budget.
- Account for inherited Bash input across cooperative scheduler slices.
- Account for Bash script text decoded from stdin during process execution.
- Account for virtual-file Bash script text alongside inherited stdin.
- Account for Bash `-c` command text alongside inherited stdin.
- Account for decoded text of associated script launches.
- Account for decoded text of associated JScript launches.
- Account for decoded text of associated VBScript launches.
- Propagate WScript and MSHTA virtual-file resource errors.
- Account for decoded WScript and MSHTA virtual-file text.
- Account for MSHTA launch target text.
- Account for decoded remote MSHTA document text.
- Account for PowerShell script text decoded from stdin during process execution.
- Account for PowerShell `-File` script text alongside inherited stdin.
- Account for PowerShell `-Command` text alongside inherited stdin.
- Account for implicit PowerShell command text alongside inherited stdin.
- Account for PowerShell encoded-command decoding and decoded text.
- Preserve carriage returns and non-IFS whitespace in Bash `read` input.
- Honor `IFS` and preserve the final field remainder in Bash `read`.
- Store unsplit Bash `read` input in `REPLY` when no names are supplied.
- Clear Bash `read` destination variables at EOF.
- Model Bash `read` backslash escapes, continuations and raw mode.
- Avoid decompressing ordinary virtual-file moves when inspection is unnecessary.
- Correct PowerShell .NET File.Delete output and access errors.
- Respect overwrite arguments and missing sources in PowerShell .NET file transfers.
- Move PowerShell .NET files without requiring content-read permission.
- Check PowerShell .NET file existence via metadata when available.
- Resolve PowerShell .NET temporary paths from the virtual platform environment.
- Make PowerShell .NET path combination and filename extraction platform-aware.
- Support filename patterns and recursive PowerShell .NET directory searches.
- Move cmd batch continuation machinery into a dedicated module.
- Account for live-file range reads against the shared memory budget.
- Support cmd input redirection from virtual files.
- Track shared cmd pipeline input consumption across sequential child commands.
- Pass inherited cmd and batch stdin to external children and track consumption.
- Report inherited stdin as unread for modeled Windows script hosts.
- Preserve unread stdin when associated scripts fail to launch or use Windows Script.
- Make Windows text utilities read file operands instead of inherited stdin.
- Report modeled Windows text utility stdin consumption, including find errors.
- Group virtual-file and directory metadata operations in a dedicated module.
- Account for ordinary virtual-file read buffers and decompression against the shared memory budget.
- Report PowerShell child stdin as unconsumed until stdin support is modeled.
- Report cmd and batch child stdin as unconsumed until inherited stdin is modeled.
- Account for source chunk decompression during positioned virtual-file writes.
- Account for unlinked-file chunk decompression during virtual-file handle reads.
- Account for live-file chunk decompression during virtual-file handle reads.
- Avoid materializing unrelated unfinished live-file blocks for range reads.
- Move virtual network request bookkeeping into a dedicated module.
- Account for virtual-file handle read buffers against the shared memory budget.
- Preserve native-child stderr bytes through PowerShell process results.
- Move virtual-file handle methods into a dedicated module.
- Account for positioned virtual-file write staging against the shared memory budget.
- Resume cmd batch calls with grouped echo preludes before pipelines without growing the native stack.
- Resume grouped cmd batch calls before pipelines without growing the native stack.
- Respect explicit Boolean values for PowerShell `Write-Host -NoNewline`.
- Bound modeled archive-utility TAR and CAB staging by virtual-file and shared memory limits.
- Validate Windows archive parent components without rejecting dotted names.
- Preserve POSIX paths when creating or extracting modeled tar and ZIP archives.
- Bound modeled archive-utility ZIP staging by virtual-file and shared memory limits.
- Account for Bash gzip expansion against the shared memory budget.
- Account for PowerShell gzip/zlib expansion against the shared memory budget.
- Preserve PowerShell `Write-Host -NoNewline` in child stdout bytes.
- Keep PowerShell `exit` values out of the success output stream.
- Preserve PowerShell `exit` values in child process results.
- Report PowerShell child launch errors through stderr and nonzero exit status.
- Move the `VirtualHost` host-trait implementation into a separate module.
- Separate PowerShell .NET compression dispatch into a dedicated module.
- Restrict PowerShell `.NET Directory.GetFiles` to accessible direct children.
- Add an optional shared accounted-memory budget for staged PowerShell ZIP contents.
- Create virtual directories through PowerShell `.NET Directory.CreateDirectory`.
- Detect empty virtual directories in PowerShell `.NET Directory.Exists`.
- Preserve literal backslashes in POSIX PowerShell ZIP source filenames.
- Preserve POSIX paths when extracting PowerShell ZIP archives.
- Use host-specific separators in PowerShell `Join-Path` and `Split-Path`.
- Preserve POSIX parent paths and literal backslashes in PowerShell renames.
- Reject invalid PowerShell stream write ranges without mutating stream data.
- Separate PowerShell path command dispatch into a dedicated module.
- Reject invalid PowerShell `BinaryReader.ReadBytes` counts without consuming data.
- Reject invalid PowerShell stream lengths without erasing virtual files.
- Bound staged PowerShell ZIP entries by the virtual-file count limit.
- Track the modeled stream cursor across PowerShell `BinaryReader.ReadBytes` calls.
- Move the PowerShell stream position when shortening past its current position.
- Honor PowerShell stream seek origins and reject invalid positions.
- Honor the current PowerShell stream position when writing bytes.
- Separate PowerShell .NET stream dispatch into a dedicated module.
- Apply PowerShell file-stream length changes to the underlying virtual file.
- Preserve PowerShell file-stream state when the virtual-file write fails.
- Reject oversized PowerShell stream writes without changing their content.
- Bound PowerShell gzip and zlib decompression by the artifact-byte limit.
- Reject oversized PowerShell stream growth instead of silently clamping it.
- Bound staged PowerShell ZIP expansion by the virtual-file byte limit.
- Separate PowerShell .NET environment dispatch into a dedicated handler.
- Separate PowerShell .NET filesystem dispatch into a dedicated handler.
- Separate PowerShell .NET text and encoding dispatch into focused handlers.
- Process skipped conditional cmd call pipelines without growing the native stack.
- Check PowerShell recursive removal paths before deleting descendants.
- Check PowerShell recursive transfer destinations before normalizing parent components.
- Check POSIX traversal permissions before resolving PowerShell parent path components.
- Prevent recursive PowerShell removal from selecting unrelated POSIX backslash-named files.
- Preserve POSIX paths and permissions in recursive PowerShell copies and moves.
- Enumerate POSIX PowerShell directories with correct names, boundaries and access checks.
- Resolve PowerShell direct file paths using the virtual host's POSIX semantics.
- Separate PowerShell output command dispatch into a dedicated module.
- Preserve the current cmd status for `exit` and `exit /b` without an explicit code.
- Resume multiple literal batch calls within a cmd pipeline without growing the native stack.
- Resume cmd batch calls following a skipped pipeline without growing the native stack.
- Include modeled file and directory attributes and POSIX modes in Runbox snapshots.
- Copy or move Bash files into virtual directories and report invalid empty paths.
- Resume conditionally executed cmd batch-call pipelines without growing the native stack.
- Resume supported cmd pipelines after a preceding literal batch call without growing the native stack.
- Resume supported cmd pipelines after simple commands without growing the native stack.
- Resume literal cmd batch calls receiving pipeline input without growing the native stack.
- Resume literal cmd batch calls at the start of supported pipelines without growing the native stack.
- Avoid recording a file read when cooperative Bash `wait` only opens its input.
- Reject empty Bash `chmod` operands without changing the current directory.
- Reject empty Bash `mkdir` and `rmdir` operands.
- Parse Bash `rm` flags separately from filenames.
- Prevent empty Bash `rm` operands from removing the current directory.
- Reject explicitly empty Bash `ls` operands.
- Preserve spaces, quotes and backslashes in POSIX virtual paths.
- Treat empty Bash `touch` targets as missing paths.
- Support UTC numeric timestamps for Bash `touch -t`.
- Resume conditional cmd batch calls in supported groups without growing the native stack.
- Keep redirected Bash `wait` input open without reading it.
- Resume commands after grouped cmd batch calls without growing the native stack.
- Resume cmd batch calls after simple grouped preludes without growing the native stack.
- Support output redirection for cooperative Bash `wait`.
- Select completed Bash `wait -n` children by termination order.
- Reject file-valued parent components in virtual attribute setters.
- Report invalid parent components in Bash and external POSIX `chmod`.
- Report invalid parent components in virtual mode setters.
- Report invalid parent components in virtual timestamp setters.
- Organize PowerShell conversion builtins separately from general dispatch.
- Report invalid parent components in modeled POSIX `ls` and `find`.
- Resume nested single-command cmd groups containing batch calls iteratively.
- Report file-valued parent components for Bash `ls` targets.
- Report invalid target parents for Bash `touch`, including `-c`.
- Report file-valued parent components for Bash `touch` references.
- Separate Runbox's path normalization helpers into a focused module.
- Organize Runbox process lifecycle methods alongside process models.
- Separate Runbox's inspection methods from the virtual host core.
- Separate Runbox snapshot and evidence accessors from the virtual host core.
- Separate Runbox's platform defaults from the virtual host implementation.
- Organize Runbox process and network data types into their respective modules.
- Update existing Bash `touch` targets without requiring content write access.
- Reject empty Bash `touch` reference paths.
- Support Bash `touch -r` reference timestamps.
- Support Bash `touch -c` and the option terminator.
- Support selective Bash `touch -a` and `touch -m` timestamp updates.
- Apply copied directory permissions after recursive PowerShell file transfers.
- Skip unreadable source subtrees during recursive PowerShell copies and moves.
- Respect directory permissions in recursive PowerShell `Get-ChildItem`.
- Enforce requested-directory read access for PowerShell `Get-ChildItem`.
- Use metadata instead of content reads for PowerShell filesystem listings.
- Avoid reading virtual file contents during cmd directory listings when possible.
- Include changed baseline-directory timestamps in Runbox snapshots.
- Track directory access times during Bash glob expansion.
- Track directory access times for modeled external POSIX `ls` and `find`.
- Track successful Bash directory listing access times.
- Enforce parent-directory permissions during executable registration.
- Avoid creating parent directories for resource-rejected executable registration.
- Update parent modification time when registering a new virtual executable.
- Update parent modification times when virtual directories are removed.
- Update parent modification times when virtual directories are created.
- Update source and destination parent-directory modification times on file moves.
- Update virtual parent-directory modification time when deleting a file.
- Update virtual parent-directory modification time when creating a file.
- Report invalid PowerShell `New-Item` parent paths as command errors.
- Avoid phantom PowerShell provider entries after failed directory creation.
- Report invalid recursive PowerShell copy and move destination parents.
- Report PowerShell content writes through file-valued parents as command errors.
- Report PowerShell move destinations with file-valued parents as command errors.
- Report PowerShell copy paths with file-valued parents as command errors.
- Report PowerShell content reads through file-valued parents as command errors.
- Reject virtual filesystem traversal through file-valued parent components.
- Reject virtual file and directory collisions at the same path.
- Update directory timestamps with Bash `touch` without creating a conflicting file.
- Store configurable virtual directory timestamps in Runbox.
- Update virtual access and modification times with Bash `touch`.
- Track virtual file creation, modification, and access timestamps in Runbox.
- Support cooperative Bash `wait -p` result variables.
- Support cooperative top-level Bash `wait -n` for unwaited children.
- Continue simple grouped batch calls without native recursion.
- Report missing PowerShell `Copy-Item` and `Move-Item` sources.
- Report PowerShell `Copy-Item` destination access failures without aborting by default.
- Report unreadable PowerShell `Copy-Item` sources and honor `-ErrorAction`.
- Rename unreadable virtual files with PowerShell `Rename-Item`.
- Move unreadable virtual files with PowerShell `Move-Item`.
- Check PowerShell `Test-Path` with metadata rather than file-read permission.
- Generate cmd `FOR /L` values on demand and stop at integer overflow.
- Continue batch chains after skipped or unsuccessful calls without native recursion.
- Resume successive batch label calls without native recursion.
- Continue conditional batch label calls without native recursion.
- Continue unconditional label calls later in non-pipeline command chains.
- Extend chained batch call continuations to supported expanded labels.
- Use iterative continuations for literal leading batch calls in command chains.
- Support the termination-only `wait -f` flag in cooperative Bash.
- Report file read errors in PowerShell `Import-Csv`, `Format-Hex`, and `Select-String`.
- Report missing and unreadable files in PowerShell `Get-Content`.
- Avoid inserting a byte-order mark when appending to nonempty write-only files.
- Bound PowerShell `Get-Random -Count` and report allocation failures.
- Seek directly to virtual file and directory prefix matches during listings.
- Separate PowerShell pipeline collection builtins from extended command dispatch.
- Use iterative continuations for supported double-expanded batch label calls.
- Avoid decompressing nonbinary virtual files during executable dispatch.
- Respect directory read permission during Bash glob expansion.
- Check parent traversal permissions in POSIX file utilities.
- Check parent traversal permissions for relative POSIX process launches.
- Check directory search access before expanding Bash glob paths.
- Preserve parent path components for Bash filesystem access checks.
- Preserve parent path components for Bash reads and redirection access checks.
- Check directory search permission before resolving parent path components.
- Group Bash text utility implementations in a dedicated module.
- Report denied Bash `uniq` output files as command failures.
- Report denied external POSIX `chmod` operands and preserve stdin.
- Preserve Bash `tee` output when a destination denies writes.
- Report denied Bash `cp` destinations as command failures.
- Report denied Bash `touch` operands without aborting emulation.
- Exclude the root directory itself from Linux external root listings.
- Group Bash file utility implementations in a dedicated module.
- Prevent Linux external `find` from traversing inaccessible directories.
- Enforce virtual permissions and file operands in Linux external `ls`.
- Separate shared trace and observable models into a core module.
- Separate the shared Host contract from its virtual-host implementation.
- Group Runbox profile and limit definitions in a dedicated core module.
- Separate signature verification from script decoding and block parsing.
- Move virtual-host regression tests into a dedicated module.
- Report permission denial for unreadable POSIX Base64 and crontab operands.
- Reject explicit POSIX process paths beneath unsearchable directories.
- Report failed Bash launches when a script or `-c` argument is missing.
- Report permission failure when launching an unreadable virtual shell script.
- Enforce virtual owner execute permission for direct POSIX process launches.
- Make Bash `-x` tests honor virtual owner execute and directory-search bits.
- Require searchable parents for virtual file and directory mode changes.
- Render virtual POSIX permission and special bits in Bash long listings.
- Enforce parent-directory search permissions for Bash file tests and `ls` targets.
- Preserve the Bash directory stack when `popd` cannot search its target.
- Enforce POSIX directory read and search permissions in Bash `ls` and `cd`.
- Enforce POSIX permissions for virtual directory removal, including recursion.
- Enforce POSIX parent-directory permissions when creating virtual directories.
- Enforce POSIX parent-directory permissions when unlinking virtual files.
- Enforce POSIX parent-directory write permissions when moving virtual files.
- Allow POSIX virtual files to be moved without read permission.
- Enforce POSIX parent-directory write permission when creating virtual files.
- Enforce POSIX parent-directory search permission for virtual file access.
- Release replaced Bash output handles while preserving duplicated descriptors.
- Route Bash redirect errors through earlier stderr redirects.
- Open mixed Bash input and output redirects in their specified order.
- Open Bash output redirects before execution and keep their virtual write handles.
- Report permission denial for unreadable Bash `base64`, `gzip`, and `cp` operands.
- Report permission denial when sourcing an unreadable Bash script.
- Report unreadable file operands accurately in Bash text tools.
- Fail Bash input redirection before execution when the file is missing or unreadable.
- Preserve unreadable virtual-file contents when Bash touches them.
- Expose fallible virtual reads and report denied Bash `cat` operands accurately.
- Enforce owner-read permissions for new reads of POSIX virtual files.
- Enforce owner-write permissions for new writes to POSIX virtual files.
- Extend stack-safe standalone batch label calls to ordinary expansion.
- Avoid native stack growth for standalone unexpanded batch label calls.
- Preserve PowerShell typed-array identities across casts and array operations.
- Distinguish PowerShell `int32` and `int64` values in type checks.
- Add opt-in host randomness to Runbox profiles and record its source in snapshots.
- Add an opt-in host clock to Runbox profiles and record its source in snapshots.
- Publish report schema 8; WASM reports use plain objects and throw `Error` objects.
- Map binary-inspection facts to ClickFix-owned report types.
- Map script-signature evidence to ClickFix-owned report types.
- Map the host platform to a ClickFix-owned report type.
- Map causal edges to ClickFix-owned report types.
- Map network activity to ClickFix-owned report types.
- Map artifact and virtual filesystem evidence to ClickFix-owned report types.
- Map Runbox trace events to ClickFix-owned report types.
- Stop treating PowerShell `object[]` values as typed arrays based on contents.
- Remove detector-only classification fields from Runbox binary inspection facts.
- Expose neutral observables in Runbox and map them to ClickFix-owned IOCs.
- Derive binary capability labels in ClickFix instead of Runbox.
- Derive high-entropy section labels in ClickFix instead of Runbox.
- Move labeled binary calibration from Runbox's binary inspector to ClickFix.
- Split detector evaluation into rule families and a dedicated internal module.
- Add golden reports for representative inert detector fixtures.
- Allow platform profiles to override or remove virtual environment variables.
- Expand cmd FOR loop redirection targets separately for each iteration.
- Evaluate parenthesized PowerShell pipelines without leaking intermediate output.
- Parse PowerShell casts before binary operators without swallowing comparisons.
- Respect read-only Windows virtual files during deletion, including force options.
- Prevent moves from replacing read-only Windows virtual files.
- Reject new writes to read-only Windows virtual files while preserving existing handles.
- Allow embedders to register virtual command and interpreter handlers.
- Keep Windows Script read streams attached to virtual files across moves and deletion.
- Keep Windows Script write streams attached to moved or unlinked virtual files.
- Reject Windows Script EOF checks on handles belonging to a different host.
- Preserve Windows Script streams when close is attempted on a different host.
- Reclaim discarded text streams between top-level JScript statements.
- Avoid repeated JScript heap scans while virtual file handle capacity remains.
- Read Windows Script text streams incrementally instead of reloading whole files.
- Allow custom hosts to allocate and track virtual-file handle leases.
- Reclaim unreferenced streams during nested JScript and VBScript execution.
- Preserve binary and newline-sensitive stdin across Bash process launches.
- Preserve binary stdout from modeled POSIX Base64 and nested Bash processes.
- Forward inherited stdin bytes to associated shell scripts.
- Preserve unread stdin after a nested Bash process exits.
- Propagate stdin consumption through modeled POSIX process wrappers.
- Keep stdin unread for modeled Linux identity, date, and process-control utilities.
- Preserve stdin when modeled POSIX Base64 reads a file operand.
- Avoid emitting a newline when POSIX Base64 encodes empty input.
- Avoid emitting a newline when Bash's Base64 builtin encodes empty input.
- Preserve binary bytes and newline fidelity in Bash stderr redirections.
- Preserve Bash stderr bytes across process boundaries.
- Respect Bash output descriptor duplication order.
- Report a missing POSIX Base64 input file without consuming stdin.
- Preserve stdin for modeled Linux file-inspection and permission utilities.
- Preserve stdin when modeled crontab reads an existing file.
- Report a missing crontab input file without consuming stdin.
- Expose process stdout and stderr as bytes, with text line helpers.
- Add resumable Bash execution at top-level pipeline boundaries.
- Add suspend and resume transitions for virtual process records.
- Preserve per-execution step budgets when suspending host execution scopes.
- Cooperatively schedule queued Bash command pipelines with per-process budgets.
- Cooperatively schedule Bash scripts launched from virtual files or stdin.
- Allow suspended cooperative processes to be interrupted.
- Report Bash's synchronous background fallback on the correct pipeline.
- Stop queued dispatch on interpreter input limits without discarding pending processes.
- Let related execution scopes share a step budget across cooperative yields.
- Schedule standalone top-level Bash background pipelines as isolated child processes.
- Schedule top-level Bash background conditional lists in their own child process.
- Expand Bash `$!` to the latest cooperative background process ID.
- Cooperatively wait for all Bash background jobs or one process ID.
- Accept multiple process IDs in cooperative Bash `wait` commands.
- Recognize the `--` end-of-options marker in cooperative Bash `wait`.
- Report failure when a remote `mshta` document is unavailable.
- Avoid claiming retrieval of an unavailable WMIC stylesheet.
- Report unavailable installer packages as failed `msiexec` requests.
- Report synchronous BITS network failures through PowerShell's error stream.
- Report unavailable remote `regsvr32` scriptlets as failed requests.
- Count failed and empty BITS transfers correctly, including after resumption.
- Propagate HTTP error statuses from modeled PowerShell WebClient operations.
- Propagate HTTP error statuses from modeled PowerShell WebRequest operations.
- Report HTTP error statuses from PowerShell web cmdlets.
- Reject non-success HTTP statuses in modeled HttpClient content methods.
- Treat HTTP error responses as failed BITS transfers.
- Return wget's server-error status for HTTP error responses.
- Reject HTTP error pages as remote MSI packages.
- Reject HTTP error responses as remote MSBuild projects.
- Reject HTTP error pages in modeled bitsadmin transfers.
- Reject HTTP error pages as WMIC stylesheets.
- Reject HTTP error pages as remote regsvr32 scriptlets.
- Skip external markup scripts whose HTTP response is an error.
- Distinguish bitsadmin HTTP errors from unavailable network responses.
- Preserve undispatched child processes when dispatch stops on a resource limit.
- Track requested child process identities, parent relationships, and lifecycle states.
- Track internally dispatched child commands and apply the child-process budget.
- Record top-level processes with an independently configurable record limit.
- Include process records in Runbox host snapshots.
- Allow deterministic one-at-a-time dispatch of queued processes.
- Retain origin and explicit working directory in process records.
- Preserve PowerShell HTTP COM request details and report unavailable responses.
- Stop Windows Script HTTP COM execution when a response is unavailable.
- Preserve Windows Script CLI traces when execution fails.
- Preserve PowerShell child error output even when tracing is disabled.
- Report unavailable PowerShell web cmdlet responses on the error stream.
- Print PowerShell CLI non-terminating errors in batch and interactive modes.
- Raise catchable errors for PowerShell WebClient download failures.
- Raise catchable errors when PowerShell WebRequest responses are unavailable.
- Raise catchable errors when modeled PowerShell HttpClient responses are unavailable.
- Model WebClient uploads with request bodies and report unavailable responses.
- Report modeled downloader failures when no network response is available.
- Report a failed BITS transfer when its network response is unavailable.
- Add pluggable virtual network responders with request details and explicit
  response, decline, and error handling.
- Preserve ClickFix's explicit empty-response model for blocked download chains.
- Unconfigured web requests now fail rather than returning an empty synthetic
  response; callers can still opt into fixtures or real network access.
- Add optional per-execution step budgets alongside cumulative session limits.
- Honor configurable detector input limits before prefiltering and byte decoding.
- Make Runbox and interpreter input limits configurable per profile.
- Add serde-compatible Runbox platform profiles with limit overrides.
- Propagate PowerShell's current location through modeled process launches.
- Start PowerShell child interpreters and associated scripts in the caller's directory.
- Start cmd child interpreters and associated batch scripts in the caller's directory.
- Start Bash child interpreters and associated scripts in the caller's directory.
- Add bounded nonblocking live event subscriptions with drop counts.
- Add a bounded cursor-based event observation log with gap reporting.
- Preserve POSIX modes in PowerShell file copies and recursive directory copies
  and moves.
- Support POSIX `chmod` on virtual directories.
- Track POSIX virtual-directory mode metadata.
- Model numeric and symbolic file-mode changes in POSIX `chmod`.
- Track POSIX virtual-file modes, including executable status and retained evidence.
- Support directory selection with `attrib /D`.
- Track Windows-style directory attributes as metadata.
- Support filename wildcards, default listing, and `/S` recursion in `attrib`.
- Track Windows-style virtual-file attributes as metadata across moves and
  retain them with deleted and displaced file evidence.
- Add bounded virtual-file write handles with independent positions, sparse and
  append writes, and complete queryable evidence for writes after unlinking.
- Add bounded virtual-file read handles that survive moves and deletion,
  retaining open files displaced by moves as queryable evidence.
- Honor the create flag when Windows Script opens a missing text file.
- Support character-counted reads and line skipping in Windows Script streams.
- Report end-of-stream accurately for Windows Script text files.
- Add stable host-local virtual-file identities as groundwork for handles.
- Record resource limits when Windows Script positioned writes are too large.
- Track Windows Script text-file stream positions across reads and writes.
- Report actual virtual-volume free space in cmd `dir`.
- Represent virtual-volume capacity as `u64`, including on WASM.
- Add a configurable single virtual-volume capacity and report logical usage,
  including baseline files and excluding deleted-file evidence.
- Reject recursive PowerShell directory moves into the source subtree.
- Move virtual files without requiring additional file slots or disk capacity,
  retaining complete contents and executable metadata.
- Preserve virtual file and directory path spelling independently of normalized
  lookups, and expose it through `VirtualHost` display-path accessors.
- Separate Runbox into its own in-repository Cargo workspace in preparation
  for extraction.
- Store live virtual files in compressed content-addressed chunks, with
  incremental appends and bounded ranged reads.
- Retain deleted virtual files as compressed, queryable evidence under the
  shared logical-byte budget while freeing their virtual-disk capacity.
- Let detector callers retain the Runbox and query complete artefact content.
- Retain complete compressed bytes of captured artefacts and stop with a partial
  analysis when the configurable logical evidence budget fills.
- Add logical-byte budgeting groundwork for complete compressed evidence.
- Add incremental chunk-based content building without rehashing earlier bytes.
- Add content-addressed, LZ4-compressed chunk storage groundwork; virtual file
  and artefact integration is still pending.
- Share multiline CLI session handling while preserving input limits.
- Share single-line interactive session handling across emulator CLIs.
- Share emulator CLI source input handling without changing ClickFix byte input.
- Share native CLI environment override parsing while preserving shell-specific behavior.
- Reuse compiled PowerShell wildcard and regular-expression filter patterns.
- Reuse causal-graph indexing and execution paths across detection rules.
- Avoid copying entire WSH child-process streams for each line read.
- Account for virtual-file sizes and SHA-256 incrementally, avoiding repeated
  whole-file work on ordinary appends while retaining per-write inspections.

### Fixed

- Include symbolic links in modeled external POSIX `ls` results.
- Include symbolic links in modeled POSIX `find` results without traversing them.
- Include symbolic-link entries in PowerShell directory listings.
- Enumerate linked directory roots in PowerShell `Get-ChildItem`.
- Follow symbolic links for virtual directory metadata.
- Include symbolic links in recursive macOS `xattr` traversal.
- Follow symbolic links for virtual directory access checks and read timestamps.
- Follow symbolic links for virtual extended-attribute operations.
- Avoid reading existing files when opening write-only PowerShell file streams.
- Preserve redirected Bash input-file provenance and clear overridden sources.
- Report partial analysis when recursive PowerShell file traversal is limited.
- Bound PowerShell directory traversal by the loop limit, not the file-count limit.
- Preserve virtual-file attributes in PowerShell copies.
- Preserve empty directories and their attributes in recursive PowerShell copies
  and moves, including directories created outside PowerShell.
- Include resulting flag values in virtual-file attribute change events.
- Do not describe attribute queries as metadata changes in the trace.
- Apply supported `attrib` changes to virtual files instead of treating them as a no-op.
- Preserve the source executable status during legacy virtual-file moves.
- Avoid rewriting or promoting baseline files for same-path virtual moves.
- Expose complete replacement-target evidence when the evidence budget stops a move.
- Prevent virtual-file handles from addressing files in unrelated hosts.
- Do not charge virtual file moves and renames to deleted-file evidence.
- Propagate exhausted analysis limits from synchronous Runbox child processes.
- Avoid exponential backtracking in shared cmd, Bash and Runbox wildcard matching.
- Reject virtual-file writes that exceed byte limits without truncating or
  replacing stored content; report `HostError::DiskFull` instead.
- Normalize Rust source files to LF without changing signed script fixtures.
- Kept workspace Clippy checks clean on newer Rust while preserving the
  Rust 1.85 minimum supported version.
- JScript arrays and objects preserve identity when mutated through aliases;
  cyclic values are reclaimed and emulator clones keep independent state.
- Signature inspection and CLI regression coverage now includes a signed
  non-ASCII UTF-8 fixture and checks its original byte offsets.
- Script-signature inspection reports exhausted budgets as `limited` rather
  than declaring an unverified signature invalid; completed failures remain
  invalid and unperformed checks remain unknown.
- PowerShell process argument strings preserve empty quoted arguments by
  using the shared Windows command-line splitter.
- Bash text tools read virtual file operands and report missing files; `head`
  and `tail` preserve exact bytes, including files without a final newline.
- Bash redirected input advances across reads, and pipes and redirections
  preserve byte content and final-newline fidelity. Input redirections are
  restored after errors.
- Bash assignments preserve quoted spaces, and IFS field splitting applies
  to unquoted expansions rather than literal word fragments.
- POSIX virtual file paths preserve unresolved parent components and create
  relative parent directories consistently, so relative create, list, and
  remove operations use the same paths.
- Windows Script tokenizer diagnostics survive runtime preparation, and
  JScript and VBScript loops consistently report attempts to exceed their
  iteration limit without rejecting loops that finish exactly at the limit.
- JScript hexadecimal literals are parsed completely, and expressions with
  unexpected trailing tokens report a syntax error.
- cmd redirection targets expand environment variables, delayed expansion,
  and batch arguments, including targets made of adjacent tokens.
- cmd `call :label` resumes the caller's command chain and loop after the
  subroutine returns.
- Signed UTF-8 BOM and UTF-16 PowerShell files read through `--file` or
  standard input are verified, hashed, and sized from their original bytes
  instead of re-encoded text. `DetectorInput` gains `original_bytes` and a
  `from_bytes` constructor, and `DetectorError` gains `InvalidEncoding`.
- Runbox synchronous child processes return the interpreter's or utility's
  actual stdout, stderr, and exit code instead of rebuilding them from trace
  events. Pipelines no longer duplicate intermediate output, failed filters
  no longer report filtered lines, and results are unchanged by trace caps.
- Reaching the trace event limit no longer attaches network response,
  redirect, or request-body metadata to an unrelated earlier trace event.
- Bash functions defined in one interactive submission or sourced file run
  from their defining source when called later, instead of reading spans
  from the caller's source (which produced wrong output or panicked).
  Positional parameters and control flow are restored when a function fails.
- Prose that only mentions tools (for example "discuss curl and bash") no
  longer produces a critical `chain.download-execute` finding. The text-based
  download/execution chain rules now require that the emulator invoked a known
  download or execution command, unambiguous code syntax such as
  `DownloadString`, or an analysis that ended early. Causal chain evidence is
  unchanged.
- cmd `del` with wildcards deletes only direct children (or descendants with
  `/s`) whose names match the whole pattern, including `?`; `del *.txt` no
  longer removes `note.dat`. `rmdir /s` removes only the directory's own
  descendants, not files in sibling directories sharing a name prefix.
- The Windows command-line splitter keeps empty quoted arguments: `tool one
  "" two ""` now yields five arguments instead of three.
- Promoting a baseline virtual file (by appending to it or registering it as
  executable) counts its existing bytes against the virtual file byte budget.
  When they do not fit, the operation is rejected with a limit event and the
  baseline content is left untouched rather than reported untruncated over
  budget.
- Automatic input-kind inference ignores terminal line endings, so a
  one-line command piped through standard input or submitted interactively is
  classified the same as when passed as an argument. Hashes and spans still
  use the original input.
- Human-readable reports print the "hashing and emulation skipped" prefilter
  line only when analysis actually stopped at the prefilter, and list up to
  ten warnings instead of reporting only counts.
- Signature inspection of direct PowerShell input goes through the virtual
  host, so it counts against `max_script_signature_inspections` and
  `max_script_signature_bytes` and shares the inspection cache with scripts
  seen during emulation. The hot path skips inspection only when no
  line-anchored signature block marker is present.
- Documentation now states report schema version 7 and describes
  `script_signatures`; the README crate table lists
  `script-signature-inspector`.
- WASM analysis rejects oversized payloads before automatic kind inference
  instead of lowercasing and scanning them first. The README documents that
  report maps such as `trace[].data` are JavaScript `Map` objects.
- Runbox resolves relative script paths launched through interpreters and
  file associations (`.cmd`/`.bat`/`.ps1`/`.sh`/`.js`/`.vbs`/`.hta`,
  `powershell -File`, `bash <script>`, `wscript`/`cscript`, `mshta`) from the
  caller's virtual working directory, so `cd C:\Work & stage.cmd` runs
  `C:\Work\stage.cmd` instead of reporting it absent.
- Runbox `xcopy` and `robocopy` directory copies only select files inside the
  source directory, not siblings that share its name as a prefix (such as
  `C:\Src-old` for `C:\Src`). Recursive copies (`/S`, `/E`, `/MIR`) keep each
  file's relative path rather than flattening same-named files onto one
  destination; non-recursive copies take only the top-level files.
- Runbox trace previews of long command lines end on a UTF-8 character
  boundary instead of panicking when the 2,048-byte limit falls inside a
  multibyte character. The dispatched command line is unchanged.
- PowerShell functions that throw (in the body or while evaluating a
  parameter default) now restore the caller's variables, so a caller's
  `catch` block and later statements no longer see the function's locals.
  Deliberate `$global:` writes still persist.
- PowerShell `-and` and `-or` short-circuit: the right operand is no longer
  evaluated when the left operand decides the result, so
  `$false -and $(throw 'x')` returns `False` instead of aborting.
- PowerShell `-is` and `-isnot` recognize type literals, so
  `'hello' -is [string]` and `3 -is [int]` are `True`. Type names are
  normalized once (brackets, `System.` prefix, aliases and `T[]` arrays)
  and shared by both operators.
- PowerShell `Sort-Object` orders numbers numerically (`10, 2, 9` sorts to
  `2, 9, 10`) instead of as text. A typed key is computed once per value and
  the same comparison drives `-Descending` and `-Unique`.
- Fuzz targets cover their intended inputs: the script-signature target no
  longer derives the extension from the content's first byte, the Mach-O
  target also covers 32-bit and universal binaries, the Windows Script target
  covers VBScript and all script hosts, and the Bash target runs two
  interactive submissions.
- ELF inspection reports `SHT_NOBITS` sections such as `.bss` with zero file
  bytes and no entropy while keeping their virtual size, and overlay
  calculation now includes the program- and section-header tables, so a
  normal relocatable object no longer reports a trailing overlay.
- Universal (fat) Mach-O inspection reports each slice's segment
  `file_offset` as an absolute file offset instead of an offset relative to
  its slice, so segments from different architectures with equal inner
  offsets no longer collide.
- Binary capability tags match imported symbol names and library identities
  separately, so linking `libSystem.B.dylib` (or importing APIs such as
  `GetSystemTimeAsFileTime` or `SendMessageW`) no longer implies process
  execution or network use. Symbols are normalized (leading underscores and
  ELF `@version` suffixes removed) and matched by exact name or API prefix;
  `SecItem*` keychain APIs now also tag credential access.
- ELF truncation warnings count the same entries that are collected: named
  imports and exports only, and section headers plus file-backed `PT_LOAD`
  segments, so the null dynamic symbol no longer triggers a spurious import
  truncation and appended load segments are not dropped silently.
- cmd batch blocks spanning several physical lines keep each line as its own
  statement, so a multiline `if (...)` or `for ... do (...)` block with two
  `echo` lines prints two lines. Caret (`^`) continuations still join lines,
  and `::`/`rem` lines inside a block no longer disable the whole block.


### Changed

- CI runs pushes only for `main`, cancels superseded runs, and caches Cargo
  build output and tools to reduce Actions usage.
- Runbox child-process bookkeeping and the interactive Runbox shell use cheap
  evidence counters (`VirtualHost::checkpoint`) and borrowed trace access
  (`VirtualHost::trace_events`) instead of full snapshots. Ten child requests
  with an unrelated 1 MiB virtual file dropped from about 67 ms to 0.04 ms
  locally; the performance gate now covers this workload.


### Security

- Updated `rustls` (0.23.49), `rustls-webpki` (0.103.17), `webpki-roots`
  (1.0.12), `serde_json` (1.0.157), and `url` (2.5.9) for current RustSec
  advisories.
- Documented accepted `zip` 0.6.6 advisories in `.cargo/audit.toml`: fixed
  releases require Rust 1.89, and the emulators only read archive entries in
  memory without filesystem extraction.

## 0.2.0 - 2026-10-02

### Added

- Cross-platform macOS and Linux Bash analysis and Runbox application models.
- Bidirectional persistent cmd and PowerShell parent shells.
- Source-attributed cross-platform ClickFix fixtures and false-negative
  regressions.
- Bounded PE, ELF, thin Mach-O, and universal Mach-O structural inspection.
- Binary entropy, overlay, packer-marker, signature, entitlement, build-ID,
  interpreter, and runtime-path metadata.
- Typed causal provenance linking network activity, artifacts, virtual files,
  extraction, executable marking, and modeled process launches.
- Detector CI covering formatting, strict Clippy, tests, dependency auditing,
  fuzz-target compilation, and the release WebAssembly target.
- Generated cross-format binary calibration metrics, signature-integrity
  validation, ELF GNU property parsing, and tag-driven release packaging.
- Indexed arrays, IFS field splitting, virtual globbing, output process
  substitution, and binary-safe GZip decompression in Bash.

### Changed

- Report schema version 6 adds binary inspection, signature validation, ELF GNU
  properties, and causal-provenance data.
- Bash now executes heredocs and C-style arithmetic loops and supports
  standalone deterministic `ls`.
- Alternate PowerShell process-launch surfaces return synchronous modeled
  output and preserve native stderr.
- Automatic input inference distinguishes zsh pipelines from PowerShell
  environment-variable syntax.
- `url` and `idna` use patched, Rust-1.85-compatible releases.
- Opt-in HTTP connections use the exact public address set that passed policy
  validation, preventing a second DNS lookup from changing the destination.

### Security

- Removed the vulnerable `idna` 0.4 dependency path associated with
  RUSTSEC-2024-0421.
