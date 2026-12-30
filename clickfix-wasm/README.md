# clickfix-wasm

Browser wrapper for `clickfix-detect`.

```javascript
import init, {
  analyze_payload,
  analyze_payload_thorough,
  analyze_payload_with_memory_limit,
  prefilter_payload,
} from './clickfix_wasm.js';

await init();
const prefilter = prefilter_payload(await navigator.clipboard.readText());
const { input_kind, report } = analyze_payload(
  'mshta.exe https://example.invalid/fix-error',
  'auto',
);
```

Accepted input kinds are `auto`, `command`, `powershell`, `bash`, and
`linux-bash`. The returned value is a JavaScript object containing the inferred
input kind and the complete serialized `AnalysisReport`.

`prefilter_payload` is intended for clipboard hot paths. Call
`analyze_payload` only when its decision is `candidate`; `definitely_benign`
inputs are not hashed, tokenized, or emulated.

`analyze_payload_thorough` bypasses the hot-path skip and always attempts
emulation. Reports identify their `analysis_mode` and whether analysis was
`prefilter_only`, `emulated`, or `partial`.
The default analysis functions use a 64 MiB Runbox accounted-memory budget.
Use `analyze_payload_with_memory_limit` or
`analyze_payload_thorough_with_memory_limit` to set a per-call budget in bytes.
This is a soft Runbox allocation budget, not a hard limit on total WebAssembly
or JavaScript memory; exhausted budgets produce partial reports.

The current report schema is version 8. It includes `script_signatures`,
`binary_inspections`, typed `causal_edges`, and optional binary-inspection and
script-signature SHA-256 links on artifacts and virtual files. In the browser,
signature results report content integrity (`integrity_valid`) rather than
native signer verification (`cryptographically_valid`). Binary inspections now include signature-validation and ELF
GNU-property results. Function signatures and accepted input kinds are
unchanged.

Report maps such as `trace[].data` are plain JavaScript objects and survive
`JSON.stringify`. Invalid inputs and serialization failures throw `Error`
objects. These replace schema 7's `Map` values and string exceptions.
The Node boundary smoke test runs in CI against the release WASM build.

The prefilter also returns `oversized` for inputs above the detector's 1 MiB
limit. Full reports include the same prefilter decision and signal list.

The browser build cannot enable the native HTTP transport. Payload emulation,
filesystem state, registry state, process dispatch, findings, URLs, IOCs,
artifacts, and trace output remain local to the WebAssembly instance.
