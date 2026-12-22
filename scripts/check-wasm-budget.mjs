#!/usr/bin/env node
// Verify dist/served/pkg/tau_web_bg.wasm stays within the gzipped size budget and introduces
// zero WebAssembly imports outside the allowed wasm-bindgen namespace.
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

const module = new WebAssembly.Module(wasmBytes);
const imports = WebAssembly.Module.imports(module);
const allowed = new Set(budget.allowed_import_modules);
const disallowed = imports.filter((imp) => !allowed.has(imp.module));

console.log(
  `WASM budget check (${path.relative(root, wasmPath)}): raw=${rawBytes} B (${rawDelta >= 0 ? '+' : ''}${rawDelta} B), ` +
    `gzip=${gzipBytes} B (${gzipDelta >= 0 ? '+' : ''}${gzipDelta} B, limit <= +${budget.max_gzip_delta_bytes} B), ` +
    `imports=${imports.length} (disallowed=${disallowed.length})`
);

if (gzipDelta > budget.max_gzip_delta_bytes) {
  console.error(
    `FAIL: gzipped WASM delta ${gzipDelta} B exceeds budget +${budget.max_gzip_delta_bytes} B ` +
      `(baseline ${budget.baseline_gzip_bytes} B at ${budget.baseline_commit})`
  );
  process.exit(1);
}

if (disallowed.length > 0) {
  const names = disallowed.map((i) => `${i.module}.${i.name} (${i.kind})`).join(', ');
  console.error(`FAIL: disallowed WASM imports outside ${JSON.stringify([...allowed])}: ${names}`);
  process.exit(1);
}

console.log('PASS: WASM gzip size budget and zero-new-import checks passed');
