const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const wasm = require(process.argv[2]);

assert.throws(
  () => wasm.analyze_payload('echo hello', 'invalid'),
  (error) => error instanceof Error,
);
assert.throws(
  () => wasm.analyze_payload('x'.repeat(1024 * 1024 + 1), 'auto'),
  (error) => error instanceof Error,
);

assert.equal(typeof wasm.detector_version(), 'string');
assert.equal(wasm.prefilter_payload('ordinary meeting notes').decision, 'definitely_benign');
assert.equal(wasm.analyze_payload('ordinary meeting notes', 'auto').report.schema_version, '8');

const result = wasm.analyze_payload_thorough('Write-Output hello', 'powershell');
const event = result.report.trace.find((item) => item.data && Object.keys(item.data).length > 0);
assert.ok(event);
assert.equal(Object.getPrototypeOf(event.data), Object.prototype);
assert.deepEqual(JSON.parse(JSON.stringify(result)), result);

const signed = fs.readFileSync(
  path.join(__dirname, '../../runbox/script-signature-inspector/tests/fixtures/valid-ascii.ps1'),
  'utf8',
);
const signature = wasm.analyze_payload_thorough(signed, 'powershell').report.script_signatures[0];
assert.equal(signature.inspection.status, 'integrity_valid');
