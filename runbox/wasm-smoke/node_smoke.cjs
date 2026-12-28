const assert = require('node:assert/strict');

const failEntropy = process.argv[3] === 'unavailable';
Object.defineProperty(globalThis, 'crypto', {
  value: {
    getRandomValues(bytes) {
      if (failEntropy) throw new Error('unavailable');
      bytes.fill(0x42);
      return bytes;
    },
  },
});

const runbox = require(process.argv[2]);
const powershellScripts = [
  'Get-Random -Maximum 100',
  '[System.IO.Path]::GetRandomFileName()',
  '$r = New-Object Random; $r.Next(0, 100)',
];
assert.ok(Math.abs(Date.now() - Date.parse(runbox.host_clock())) < 5000);
if (failEntropy) {
  assert.match(runbox.cmd_random(), /host randomness unavailable/);
  for (const script of powershellScripts) {
    assert.match(runbox.powershell_random(script), /host randomness unavailable/);
  }
} else {
  assert.equal(runbox.cmd_random().trim(), String(0x4242));
  const expected = String(0x4242424242424242n % 100n);
  assert.equal(runbox.powershell_random(powershellScripts[0]), expected);
  assert.equal(runbox.powershell_random(powershellScripts[1]), 'cf_4242424242424242.tmp');
  assert.equal(runbox.powershell_random(powershellScripts[2]), expected);
}
