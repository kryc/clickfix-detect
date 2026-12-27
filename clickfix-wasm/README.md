# clickfix-wasm

Browser wrapper for `clickfix-detect`.

```javascript
import init, {
  analyze_payload,
  analyze_payload_thorough,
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

The current report schema is version 7. It includes `script_signatures`,
`binary_inspections`, typed `causal_edges`, and optional binary-inspection and
script-signature SHA-256 links on artifacts and virtual files. In the browser,
signature results report content integrity (`integrity_valid`) rather than
native signer verification (`cryptographically_valid`). Binary inspections now include signature-validation and ELF
GNU-property results. Function signatures and accepted input kinds are
unchanged.

Report maps such as `trace[].data` are converted to JavaScript `Map` objects
by `serde-wasm-bindgen`, so `JSON.stringify` serializes them as `{}`. Convert
them with `Object.fromEntries(map)` before JSON serialization. Plain-object
output is planned for the next report schema version.

The prefilter also returns `oversized` for inputs above the detector's 1 MiB
limit. Full reports include the same prefilter decision and signal list.

The browser build cannot enable the native HTTP transport. Payload emulation,
filesystem state, registry state, process dispatch, findings, URLs, IOCs,
artifacts, and trace output remain local to the WebAssembly instance.
