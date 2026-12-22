#!/usr/bin/env node
// Build and execute the zero-import wasm32 allocation boundary probe in Node.js to verify
// 2^31 - 1 and 2^31 behavior across all three families on 32-bit wasm32.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const targetDir = process.env.CARGO_TARGET_DIR
  ? path.resolve(process.env.CARGO_TARGET_DIR)
  : path.join(root, 'target');

execFileSync(
  'cargo',
  [
    'build',
    '--locked',
    '--release',
    '-p',
    'tau-web-lean',
    '--example',
    'wasm_boundary',
    '--target',
    'wasm32-unknown-unknown',
  ],
  { cwd: root, stdio: 'inherit' }
);

const wasmPath = path.join(
  targetDir,
  'wasm32-unknown-unknown',
  'release',
  'examples',
  'wasm_boundary.wasm'
);
const bytes = fs.readFileSync(wasmPath);
const mod = new WebAssembly.Module(bytes);
const imports = WebAssembly.Module.imports(mod);
if (imports.length !== 0) {
  console.error(`FAIL: expected 0 imports in wasm_boundary.wasm, got ${imports.length}`);
  process.exit(1);
}
const instance = new WebAssembly.Instance(mod, {});
const code = instance.exports.check_allocation_boundaries();
if (code !== 0) {
  console.error(`FAIL: wasm32 check_allocation_boundaries returned error code ${code}`);
  process.exit(1);
}
console.log(`PASS: wasm32 allocation boundary check passed (0 imports, ${bytes.length} B raw)`);
