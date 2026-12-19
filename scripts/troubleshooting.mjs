// Writes docs/troubleshooting.md from the failure table in www/ui/diagnostics.js, or with --check
// fails when the file, the harness's refusal variants or the relay's refusal words have drifted.
// Usage: node scripts/troubleshooting.mjs [--check]
import assert from 'node:assert/strict';
import {readFile, writeFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import {closeCodes, refusalVariants, relayReasons, table, troubleshootingMarkdown} from '../www/ui/diagnostics.js';

const root = fileURLToPath(new URL('..', import.meta.url));
const file = `${root}docs/troubleshooting.md`;
const text = troubleshootingMarkdown() + '\n';
if (process.argv[2] !== '--check') {
  await writeFile(file, text);
  process.exit(0);
}
assert.equal(process.argv.length, 3, 'Usage: node scripts/troubleshooting.mjs [--check]');
assert.equal(await readFile(file, 'utf8'), text, 'docs/troubleshooting.md differs from the table: run node scripts/troubleshooting.mjs');
const run = await readFile(`${root}src/harness/run.rs`, 'utf8');
const body = /pub enum Refusal \{([\s\S]*?)\n\}/.exec(run)[1];
const variants = [...body.matchAll(/^ {4}([A-Z][A-Za-z]*)\b/gm)].map(match => match[1]);
assert.deepEqual(variants.toSorted(), Object.keys(refusalVariants).toSorted(), 'every harness::Refusal variant has a table entry');
const auth = await readFile(`${root}relay/src/auth.rs`, 'utf8');
const words = [...auth.matchAll(/Refusal::[A-Za-z]+ => "([a-z]+)"/g)].map(match => match[1]);
assert.deepEqual(words.toSorted(), Object.keys(relayReasons).toSorted(), 'every relay refusal word has a table entry');
const server = await readFile(`${root}relay/src/server.rs`, 'utf8');
// The codes the relay closes a refused or broken connection with (1000 is a normal close).
const codes = [...new Set([...server.matchAll(/(?:close\([^;]*?|refuse\([^;]*?|\{ )\b(10\d\d)\b/g)].map(match => Number(match[1])))]
  .filter(code => code !== 1000);
assert.deepEqual(codes.toSorted(), Object.keys(closeCodes).map(Number).toSorted(), 'every relay close code has a table entry');
const ids = new Set(table.map(entry => entry.id));
for (const target of [...Object.values(refusalVariants), ...Object.values(relayReasons), ...Object.values(closeCodes)]) {
  assert.ok(target.startsWith('by ') || ids.has(target), `${target} is an entry`);
}
const faults = table.flatMap(entry => entry.faults);
assert.equal(faults.length, 14, 'the 14 lab faults each have exactly one entry');
for (const entry of table) {
  assert.ok(entry.next.action || entry.next.command, `${entry.id} offers a button or a command`);
  assert.ok(!/Harness failed|harness|\benroll|\bbind\b/i.test(entry.title + entry.cause), `${entry.id} speaks plainly`);
}
console.log(`PASS docs/troubleshooting.md matches the table (${table.length} entries, ${variants.length} refusal variants, ${words.length} relay reasons, close codes ${codes.join(', ')}, 14 lab faults)`);
