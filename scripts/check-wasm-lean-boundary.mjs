#!/usr/bin/env node
// Build and execute the zero-import wasm32 probes of the extracted Lean modules in Node.js:
// 2^31 - 1 and 2^31 allocation indices across all three families, and the recorded native
// dispatch and pins oracles, whose ordinals cross 2^31 and 2^32 and reach the largest u64.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const targetDir = process.env.CARGO_TARGET_DIR
  ? path.resolve(process.env.CARGO_TARGET_DIR)
  : path.join(root, 'target');
const target = 'wasm32-unknown-unknown';

execFileSync(
  'cargo',
  ['build', '--locked', '--release', '-p', 'tau-web-lean', '--examples', '--target', target],
  { cwd: root, stdio: 'inherit' }
);

function fail(why) {
  console.error(`FAIL: ${why}`);
  process.exit(1);
}

function load(name) {
  const bytes = fs.readFileSync(path.join(targetDir, target, 'release', 'examples', `${name}.wasm`));
  const mod = new WebAssembly.Module(bytes);
  const imports = WebAssembly.Module.imports(mod);
  if (imports.length !== 0) fail(`expected 0 imports in ${name}.wasm, got ${imports.length}`);
  return { exports: new WebAssembly.Instance(mod, {}).exports, size: bytes.length };
}

const allocation = load('wasm_boundary');
const code = allocation.exports.check_allocation_boundaries();
if (code !== 0) fail(`wasm32 check_allocation_boundaries returned error code ${code}`);
console.log(`PASS: wasm32 allocation boundary check passed (0 imports, ${allocation.size} B raw)`);

for (const module of ['dispatch', 'pins']) {
  const { exports, size } = load(`wasm_${module}`);
  const compared = exports[`check_${module}_oracle`](1);
  if (compared < 1000) {
    const why = new Uint8Array(exports.memory.buffer, exports.failure(), exports.failure_length());
    fail(`wasm32 ${module} oracle: ${compared} traces matched: ${new TextDecoder().decode(why)}`);
  }
  if (exports.mutated_oracle_is_refused() !== 1) fail(`a mutated ${module} oracle passed`);
  console.log(`PASS: wasm32 ${module} matched ${compared} native Lean traces (0 imports, ${size} B raw)`);
}
