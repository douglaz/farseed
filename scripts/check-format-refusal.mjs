// A vault that holds a format 6 record, opened by a build that reads up to format 5 as 1.0.0 does:
// headless Chrome, the real page and worker, and the real files in the browser's private storage.
// The older build must say a newer Farseed saved the vault and leave every file byte-identical.
//   node scripts/check-format-refusal.mjs                the tracer build, limited to format 5
//   node scripts/check-format-refusal.mjs --reader DIR   a served 1.0.0 bundle as the older build
// Needs dist/served, and dist/tracer without --reader (scripts/build-web.sh).
import assert from 'node:assert/strict';
import {once} from 'node:events';
import {mkdtemp, readFile, rm} from 'node:fs/promises';
import {createServer} from 'node:http';
import {join, resolve} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {fileURLToPath} from 'node:url';
import {fixtureAssetType} from './live-www.mjs';
import {launchBrowser} from './offline-page.mjs';

const {CHROME, TMPDIR} = process.env;
assert(CHROME && TMPDIR, 'CHROME and TMPDIR are required');
const [flag, directory, ...extra] = process.argv.slice(2);
assert((flag === undefined || (flag === '--reader' && directory)) && extra.length === 0,
  'Usage: node scripts/check-format-refusal.mjs [--reader DIR]');
const dist = fileURLToPath(new URL('../dist/', import.meta.url));
const current = join(dist, 'served');
const older = flag ? resolve(directory) : join(dist, 'tracer');
const passphrase = 'format refusal fixture passphrase';
const newer = 'This vault was saved by a newer version of Farseed';
const unchanged = 'Data was left unchanged';

// One origin serves every build in turn, as an app upgraded and rolled back in place.
let bundle = current;
const server = createServer(async (req, res) => {
  const path = new URL(req.url, 'http://localhost').pathname;
  if (path === '/empty') { res.writeHead(200, {'Content-Type': 'text/html'}).end('<!doctype html><title>empty</title>'); return; }
  const file = path === '/' ? 'index.html' : path.slice(1);
  const type = fixtureAssetType(file);
  try {
    if (!type) throw Error('not served');
    const body = await readFile(join(bundle, file));
    res.writeHead(200, {'Content-Type': type, 'Cache-Control': 'no-store'}).end(body);
  } catch { res.writeHead(404).end(); }
});

const scratch = await mkdtemp(join(TMPDIR, 'format-refusal-'));
let browser;
try {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const origin = `http://127.0.0.1:${server.address().port}`;
  browser = await launchBrowser(scratch, 'profile', ['--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']);
  const {call, listeners} = browser;
  let workers = [];
  listeners.add(({method, params}) => {
    if (method === 'Target.attachedToTarget' && params.targetInfo.type === 'worker') workers.push(params.sessionId);
  });
  const {targetId} = await call('Target.createTarget', {url: 'about:blank'});
  const {sessionId} = await call('Target.attachToTarget', {targetId, flatten: true});
  await call('Page.enable', {}, sessionId);
  await call('Target.setAutoAttach', {autoAttach: true, waitForDebuggerOnStart: false, flatten: true}, sessionId);
  await call('Page.addScriptToEvaluateOnNewDocument', {source: `window.reports=[];const Original=Worker;
    window.Worker=class extends Original{constructor(...args){super(...args);this.addEventListener('message',e=>{if(e.data?.store)reports.push(e.data.store);});}};`}, sessionId);
  const evaluateIn = async (session, expression) => {
    const {result, exceptionDetails} = await call('Runtime.evaluate', {expression, awaitPromise: true, returnByValue: true}, session);
    assert(!exceptionDetails, `evaluation failed: ${exceptionDetails?.exception?.description}`);
    return result.value;
  };
  const evaluate = expression => evaluateIn(sessionId, expression);
  const wait = async (expression, what) => {
    for (let i = 0; i < 1200; i++) {
      if (await evaluate(`Boolean(${expression})`)) return;
      await delay(25);
    }
    assert.fail(`${what} did not happen; the page says: ${(await evaluate('document.body.innerText')).slice(0, 600)}`);
  };
  const inWorker = expression => evaluateIn(workers.at(-1),
    `(async()=>{const m=await import(new URL('./pkg/tau_web.js',self.location.href).href);${expression}})()`);
  const click = selector => evaluate(`document.querySelector(${JSON.stringify(selector)}).click()`);
  const state = name => `document.querySelector('#tau-store')?.dataset.state===${JSON.stringify(name)}`;

  async function load(directory, expected) {
    bundle = directory;
    workers = [];
    await call('Page.navigate', {url: origin + '/'}, sessionId);
    await wait(state(expected), `the store in state ${expected}`);
    assert.equal(workers.length, 1, 'the page runs one worker');
    if (directory === older && !flag) await inWorker('m.test_journal_reader(5);');
  }
  async function unlock(directory) {
    await load(directory, 'locked');
    await evaluate(`document.querySelector('#tau-passphrase').value=${JSON.stringify(passphrase)}`);
    await click('#tau-unlock');
  }
  // Every file in the origin's private storage, by path, read with no Farseed page or worker alive.
  async function files() {
    await call('Page.navigate', {url: origin + '/empty'}, sessionId);
    await wait("document.title==='empty'", 'the empty page');
    return evaluate(`(async()=>{
      const found={};
      const walk=async(directory,path)=>{for await(const [name,handle] of directory.entries()){
        if(handle.kind==='directory')await walk(handle,path+name+'/');
        else found[path+name]=[...new Uint8Array(await(await handle.getFile()).arrayBuffer())].map(b=>b.toString(16).padStart(2,'0')).join('');
      }};
      await walk(await navigator.storage.getDirectory(),'');
      return found;
    })()`);
  }

  await load(current, 'none');
  await evaluate(`document.querySelector('#tau-passphrase').value=document.querySelector('#tau-confirm').value=${JSON.stringify(passphrase)}`);
  await click('#tau-create');
  for (const step of ['#tau-seed-backup-answer', '#tau-seed-backup-skip']) {
    await wait(`document.querySelector('${step}')?.disabled===false`, step);
    await click(step);
  }
  await wait("reports.at(-1)?.store_state==='unlocked'&&reports.at(-1).seed_backup_stage==='inactive'", 'the new vault');
  const before = await files();

  // The control: every record so far is one 1.0.0 knows, and the older build opens them.
  await unlock(older);
  await wait("reports.at(-1)?.store_state==='unlocked'", 'the older build opening a format 5 vault');

  // A machine class chosen by default is a record 1.0.0 cannot read.
  await unlock(current);
  await wait("reports.at(-1)?.store_state==='unlocked'", 'this build opening its vault');
  await inWorker("const report=JSON.parse(await m.setup_approve());if(report.error)throw Error(report.error);");
  const written = await files();
  const records = Object.keys(written);
  assert(records.length > Object.keys(before).length, 'the approval added a record file');
  for (const [name, bytes] of Object.entries(before)) assert.equal(written[name], bytes, `${name} is append-only`);

  await unlock(older);
  await wait(`document.body.innerText.includes(${JSON.stringify(newer)})`, 'the newer-version refusal');
  assert((await evaluate('document.body.innerText')).includes(unchanged), 'the refusal says the data was left unchanged');
  assert.notEqual(await evaluate("reports.at(-1)?.store_state"), 'unlocked', 'the refused vault stays locked');
  assert.deepEqual(await files(), written, 'every file in private storage is byte-identical after the refusal');

  await unlock(current);
  await wait("reports.at(-1)?.store_state==='unlocked'", 'this build reopening the refused vault');
  assert.deepEqual(await evaluate("reports.at(-1).setup.map(m=>[m.entry.machine,m.class,m.class_provenance])"),
    [['fixture', 'multi_tenant', 'harness_default'], ['fixture-other', 'multi_tenant', 'harness_default']],
    'the format 6 record is intact');
  console.log(`PASS ${flag ? 'the given older bundle' : 'a format 5 reader'} opens a format 5 vault, refuses the format 6 one as newer, ` +
    `and leaves all ${records.length} files in private storage byte-identical; this build opens it again`);
} finally {
  await browser?.close();
  server.closeAllConnections();
  server.close();
  await rm(scratch, {recursive: true, force: true, maxRetries: 5, retryDelay: 200});
}
