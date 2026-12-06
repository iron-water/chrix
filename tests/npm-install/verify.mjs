// SPDX-License-Identifier: GPL-2.0-or-later
// Outside the timed interval: confirm JS dependencies and the actual Linux platform binary.
import { h } from 'preact';
import { transform } from 'esbuild';
import { execFileSync } from 'node:child_process';
import { strict as assert } from 'node:assert';
assert.equal(process.platform, 'linux'); assert.equal(process.arch, 'x64');
assert.equal(process.version, 'v26.14.0');
assert.equal(h('span', { value: 42 }).props.value, 42);
assert.match((await transform('export const n: number = 42', {loader:'ts'})).code, /42/);
for (const name of ['tsc','eslint','vite']) {
  const output=execFileSync(`./node_modules/.bin/${name}`, ['--version'], {encoding:'utf8',timeout:60000});
  assert.ok(/\d+\.\d+/.test(output));
}
console.log('CHRIX-REGISTRY-SMOKE=42');
