#!/usr/bin/env node
// Verify dist/served/pkg/tau_web_bg.wasm stays within the gzipped size budget and imports nothing
// the recorded pre-extraction artifact did not: every (module, name, kind) tuple, counted.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const budgetPath = path.join(root, 'scripts', 'wasm-size-budget.json');
const wasmPath = process.argv[2]
  ? path.resolve(process.argv[2])
  : path.join(root, 'dist', 'served', 'pkg', 'tau_web_bg.wasm');

const budget = JSON.parse(fs.readFileSync(budgetPath, 'utf8'));
const wasmBytes = fs.readFileSync(wasmPath);
const rawBytes = wasmBytes.length;
const gzipBytes = execFileSync('gzip', ['-n', '-9', '-c', wasmPath], { maxBuffer: 64 * 1024 * 1024 }).length;
const gzipDelta = gzipBytes - budget.baseline_gzip_bytes;
const rawDelta = rawBytes - budget.baseline_raw_bytes;

const imports = WebAssembly.Module.imports(new WebAssembly.Module(wasmBytes));
const key = (module, name, kind) => JSON.stringify([module, name, kind]);
const allowed = new Map();
for (const [module, name, kind] of budget.baseline_imports) {
  allowed.set(key(module, name, kind), (allowed.get(key(module, name, kind)) ?? 0) + 1);
}
const added = [];
for (const { module, name, kind } of imports) {
  const left = allowed.get(key(module, name, kind)) ?? 0;
  if (left === 0) added.push(`${module}.${name} (${kind})`);
  else allowed.set(key(module, name, kind), left - 1);
}

console.log(
  `WASM budget check (${path.relative(root, wasmPath)}): raw=${rawBytes} B (${rawDelta >= 0 ? '+' : ''}${rawDelta} B), ` +
    `gzip=${gzipBytes} B (${gzipDelta >= 0 ? '+' : ''}${gzipDelta} B, limit <= +${budget.max_gzip_delta_bytes} B), ` +
    `imports=${imports.length} (baseline ${budget.baseline_imports.length}, added=${added.length})`
);

if (gzipDelta > budget.max_gzip_delta_bytes) {
  console.error(
    `FAIL: gzipped WASM delta ${gzipDelta} B exceeds budget +${budget.max_gzip_delta_bytes} B ` +
      `(baseline ${budget.baseline_gzip_bytes} B at ${budget.baseline_commit})`
  );
  process.exit(1);
}

if (added.length > 0) {
  console.error(`FAIL: WASM imports absent from the baseline at ${budget.baseline_commit}: ${added.join(', ')}`);
  process.exit(1);
}

console.log('PASS: WASM gzip size budget and baseline import checks passed');
