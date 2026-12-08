// Checks `scripts/reproduce-local.sh serve` options:
// 1. without --machine-ssh (and with a build, which records the outputs for --no-build), the
//    model-script control's access rule, validation and host safety;
// 2. with --machine-ssh and --no-build, a stand-in machine: a second fixture SSH server on loopback
//    presenting its own host key. A browser buys the machine, its key reaches the output file and
//    three scripted sessions run: one, a replacement, and an exhausted script.
// Every listener is on loopback. Run it in the web development shell with CHROME set.
import assert from 'node:assert/strict';
import {spawn, spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {once} from 'node:events';
import {mkdtemp, readdir, readFile, rm, stat, writeFile} from 'node:fs/promises';
import {request} from 'node:https';
import {connect as tlsConnect} from 'node:tls';
import {tmpdir} from 'node:os';
import {dirname, join, resolve} from 'node:path';
import {createInterface} from 'node:readline';
import {fileURLToPath} from 'node:url';
import {localBrowserDirectory, localBrowserFlags, stopFixture} from './local-fixture.mjs';
import {machineHostKey} from './serve-options.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const tracer = process.env.TAU_POC_TRACER ?? join(root, process.env.CARGO_TARGET_DIR || 'target', 'debug/tracer');
const setupCommand = (await readFile(join(root, 'tracer/testdata/reproduction-setup.sh'), 'utf8')).trimEnd();
const listeners = 'ss -H -n -l -t -u';
const delivered = 'Delivered (service and TCP checks only)';
const sleep = ms => new Promise(done => setTimeout(done, ms));
const temp = await mkdtemp(join(process.env.TMPDIR ?? tmpdir(), 'serve-options-'));
const children = new Set();
let passed = 0;
const pass = label => {passed++;console.log(`PASS ${label}`);};

function lineReader(stream, onLine) {
  createInterface({input: stream}).on('line', onLine);
}

// The stack, through the documented entry point, until its ready line.
async function startServe(args) {
  const child = spawn(join(root, 'scripts/reproduce-local.sh'), ['serve', ...args],
    {cwd: root, stdio: ['ignore', 'pipe', 'pipe']});
  children.add(child);
  const serve = {child, lines: [], waiters: []};
  const record = line => {
    console.log(`  serve | ${line}`);
    serve.lines.push(line);
    for (const waiter of [...serve.waiters]) if (waiter.test(line)) {serve.waiters.splice(serve.waiters.indexOf(waiter), 1);waiter.done(line);}
  };
  lineReader(child.stdout, record);
  lineReader(child.stderr, record);
  serve.next = (test, limit = 120000) => new Promise((done, fail) => {
    const found = serve.lines.find(test);
    if (found) return done(found);
    const timer = setTimeout(() => fail(Error('serve output did not arrive')), limit);
    serve.waiters.push({test, done: line => {clearTimeout(timer);done(line);}});
    child.once('exit', code => fail(Error(`serve exited early (${code})`)));
  });
  const field = prefix => serve.lines.find(line => line.startsWith(prefix))?.slice(prefix.length);
  // Without --no-build the wrapper builds first.
  await serve.next(line => line.startsWith('Local certificate public-key pins '), 900000);
  serve.addresses = JSON.parse(field('Fixture listeners '));
  serve.settings = JSON.parse(field('Fixture settings '));
  serve.options = JSON.parse(field('Serve options '));
  serve.inference = field('Synthetic inference key ');
  serve.pins = field('Local certificate public-key pins ').split(',');
  return serve;
}

async function stopServe(serve) {
  const exited = once(serve.child, 'exit');
  serve.child.kill('SIGINT');
  const [code] = await exited;
  children.delete(serve.child);
  const final = serve.lines.find(line => line.startsWith('Fixture SSH server on this computer '));
  return {code, status: final && JSON.parse(final.slice('Fixture SSH server on this computer '.length))};
}

// HTTPS to a fixture listener as the lane tooling sends it: the TLS socket's certificate is
// compared with the printed public-key pin before any request byte is written.
function pinned(origin, path, {method = 'POST', headers = {}, body = ''} = {}, pin) {
  const url = new URL(path, origin);
  return new Promise((done, fail) => {
    const socket = tlsConnect({host: url.hostname, port: Number(url.port), rejectUnauthorized: false});
    socket.once('error', fail);
    socket.once('secureConnect', () => {
      const der = socket.getPeerX509Certificate().publicKey.export({type: 'spki', format: 'der'});
      if (createHash('sha256').update(der).digest('base64') !== pin) {
        socket.destroy();
        fail(Error('page certificate does not match its pin'));
        return;
      }
      const outgoing = request({host: url.hostname, port: url.port, path: url.pathname, method, headers,
        createConnection: () => socket}, response => {
        const chunks = [];
        response.on('data', chunk => chunks.push(chunk));
        response.on('end', () => done({status: response.statusCode, body: Buffer.concat(chunks).toString()}));
      });
      outgoing.on('error', fail);
      outgoing.end(body);
    });
  });
}

const scriptRequest = (serve, script, extra = {}) => {
  const headers = Object.fromEntries(Object.entries({Origin: serve.addresses.page, 'Content-Type': 'application/json', ...extra.headers})
    .filter(([, value]) => value !== undefined));
  return pinned(serve.addresses.page, '/fixture-model-script', {
    body: typeof script === 'string' ? script : JSON.stringify(script), ...extra, headers,
  }, serve.pins[0]);
};

// A model request as the page sends it, to the stand-in model behind the fake provider.
const modelRequest = (serve, tools) => pinned(serve.addresses.provider, '/inference', {
  headers: {Origin: serve.addresses.page, Authorization: `Bearer ${serve.inference}`, 'Content-Type': 'application/json'},
  body: JSON.stringify({model: 'fixture-a', messages: [], tools: tools.map(name => ({type: 'function', function: {name}}))}),
}, serve.pins[0]);

async function hostMode() {
  const serve = await startServe([]);
  assert.deepEqual(serve.options, {machine_ssh: null, machine_host_key: null, machine_user: null, authorized_key_out: null});
  assert.ok(serve.lines.includes('Commands run on this computer, in the fixture\'s restricted SSH server and its temporary machine directory.'));
  assert.ok(!serve.lines.some(line => line.startsWith('Serve option --no-build')), 'this run builds and records its outputs');
  pass('host mode: serve banner names the options in force and where commands run');
  for (const url of [serve.addresses.page, serve.addresses.provider, serve.addresses.relay]) assert.equal(new URL(url).hostname, '127.0.0.1');
  assert.ok(serve.addresses.ssh.startsWith('tcp://127.0.0.1:'));

  // The access rule: the page's own Origin on this pinned loopback listener.
  const script = {version: 1, replies: [{tool: 'done'}]};
  assert.equal((await scriptRequest(serve, script, {headers: {Origin: undefined}})).status, 403);
  assert.equal((await scriptRequest(serve, script, {headers: {Origin: serve.addresses.provider}})).status, 403);
  assert.equal((await scriptRequest(serve, script, {headers: {Origin: 'https://127.0.0.1:1'}})).status, 403);
  assert.equal((await scriptRequest(serve, script, {headers: {'Content-Type': 'text/plain'}})).status, 415);
  assert.equal((await scriptRequest(serve, script, {method: 'GET', body: ''})).status, 404);
  // A valid, allowed script with the right Origin, but a client holding another pin: nothing is sent,
  // so the fixed replies still answer.
  await assert.rejects(pinned(serve.addresses.page, '/fixture-model-script', {
    headers: {Origin: serve.addresses.page, 'Content-Type': 'application/json'},
    body: JSON.stringify({version: 1, replies: [{tool: 'exec', command: listeners}]}),
  }, createHash('sha256').update('another certificate').digest('base64')), /does not match its pin/);
  const unchanged = await modelRequest(serve, ['exec', 'done']);
  assert.equal(JSON.parse(JSON.parse(unchanged.body).choices[0].message.tool_calls[0].function.arguments).command, setupCommand);
  assert.ok(!serve.lines.some(line => line.startsWith('Fixture model script')), 'the control never saw the request');
  pass('model script control: page Origin, JSON type and the page pin are required');

  const malformed = [
    ['not JSON', '{'],
    ['larger than the bound', JSON.stringify({version: 1, replies: [{tool: 'exec', command: 'x'.repeat(70000)}]})],
    ['an array', '[]'],
    ['a wrong version', {version: 2, replies: [{tool: 'done'}]}],
    ['a missing version', {replies: [{tool: 'done'}]}],
    ['an unknown top field', {version: 1, replies: [{tool: 'done'}], note: 'x'}],
    ['no replies', {version: 1, replies: []}],
    ['too many replies', {version: 1, replies: Array(33).fill({tool: 'done'})}],
    ['an unknown tool', {version: 1, replies: [{tool: 'shell', command: listeners}]}],
    ['a tool that is not a string', {version: 1, replies: [{tool: ['done']}]}],
    ['a command with a lone surrogate', '{"version":1,"replies":[{"tool":"exec","command":"\\ud800"}]}'],
    ['a declaration key with a lone surrogate', '{"version":1,"replies":[{"tool":"propose_declaration","declaration":{"\\udc00":1}}]}'],
    ['an unknown reply field', {version: 1, replies: [{tool: 'done', checks: [listeners]}]}],
    ['an exec without a command', {version: 1, replies: [{tool: 'exec'}]}],
    ['a blank command', {version: 1, replies: [{tool: 'exec', command: ' '}]}],
    ['a declaration that is not an object', {version: 1, replies: [{tool: 'propose_declaration', declaration: []}]}],
  ];
  for (const [label, body] of malformed) {
    const response = await scriptRequest(serve, body);
    assert.equal(response.status, 400, label);
  }
  pass(`model script control: ${malformed.length} malformed scripts refused`);

  // Host safety: only commands the restricted sshd already runs, by its whole-wrapper comparison.
  for (const command of ['id', 'cat /etc/passwd', `${setupCommand}\nid`, `${listeners}; id`, "systemctl is-active -- 'fixture-service'.service"]) {
    const response = await scriptRequest(serve, {version: 1, replies: [{tool: 'propose_declaration'}, {tool: 'exec', command}, {tool: 'done'}]});
    assert.equal(response.status, 400, command);
    assert.match(JSON.parse(response.body).error, /exec reply 1 is not a command the fixture's restricted SSH server runs/);
  }
  pass('host mode: a script with any command outside the restricted mode is refused');

  // Accepted scripts answer in order, once each, then refuse.
  assert.deepEqual(JSON.parse((await scriptRequest(serve, {version: 1, replies: [{tool: 'exec', command: listeners}, {tool: 'done'}]})).body), {accepted: 2});
  const accepted = await scriptRequest(serve, {version: 1, replies: [{tool: 'exec', command: setupCommand}, {tool: 'done'}]});
  assert.deepEqual(JSON.parse(accepted.body), {accepted: 2});
  const calls = [];
  for (let n = 0; n < 3; n++) calls.push(await modelRequest(serve, ['exec', 'done']));
  const toolCall = response => JSON.parse(response.body).choices[0].message.tool_calls[0].function;
  assert.equal(toolCall(calls[0]).name, 'exec');
  assert.equal(JSON.parse(toolCall(calls[0]).arguments).command, setupCommand, 'the replacement, not the earlier script, answers');
  assert.equal(toolCall(calls[1]).name, 'done');
  assert.equal(calls[2].status, 409);
  assert.match(JSON.parse(calls[2].body).error.message, /model script is exhausted/);
  assert.ok(serve.lines.some(line => line === 'Fixture model script exhausted after 2 replies; model request refused'));
  pass('host mode: a replaced script answers in order, once each, then refuses and logs it');

  const {code, status} = await stopServe(serve);
  assert.equal(code, 130);
  assert.deepEqual(status, {connections: 0, commands: 0, relay_dials: []});
  pass('host mode: nothing reached the fixture SSH server');
}

async function standIn() {
  const child = spawn(tracer, ['poc-fixtures', 'purchase'], {stdio: ['pipe', 'pipe', 'inherit']});
  children.add(child);
  const responses = [], pending = [];
  lineReader(child.stdout, line => {const value = JSON.parse(line), next = pending.shift();next ? next(value) : responses.push(value);});
  const read = () => responses.length ? Promise.resolve(responses.shift()) : new Promise(done => pending.push(done));
  const control = value => {child.stdin.write(JSON.stringify(value) + '\n');return read();};
  const info = await read();
  await control({provisioning: true});
  await control({reads: {active: 'inactive', enabled: 'disabled'}});
  // The pinned key's published fingerprint is the page's own rule.
  assert.equal(machineHostKey(info.host_key).fingerprint_sha256, info.pin);
  await control({wrong_host_key: true});
  const scan = spawnSync(process.env.SSH_KEYSCAN ?? 'ssh-keyscan', ['-p', String(info.port), '-t', 'ed25519', '127.0.0.1'], {encoding: 'utf8', timeout: 30000});
  const scanned = scan.stdout.split('\n').find(line => line.startsWith('127.0.0.1 ssh-ed25519 ') || line.startsWith(`[127.0.0.1]:${info.port} ssh-ed25519 `));
  assert.ok(scanned, 'stand-in host key scanned');
  const key = scanned.split(' ').slice(1, 3).join(' ');
  assert.notEqual(key, info.host_key, 'the stand-in presents its own key, not the fixture pin');
  return {child, control, info, key, endpoint: `127.0.0.1:${info.port}`};
}

async function browserFor(serve, profile) {
  const pagePort = Number(new URL(serve.addresses.page).port);
  const browser = spawn(process.env.CHROME, ['--headless', '--no-sandbox', '--disable-gpu', '--disable-background-networking',
    '--disable-component-update', '--disable-sync', '--disable-default-apps', '--no-first-run', '--remote-debugging-port=0',
    `--ignore-certificate-errors-spki-list=${serve.pins.join(',')}`, ...localBrowserFlags(pagePort), `--user-data-dir=${profile}`,
    'about:blank'], {stdio: ['ignore', 'ignore', 'pipe'], ...localBrowserDirectory(temp)});
  children.add(browser);
  const endpoint = await new Promise((done, fail) => {
    let output = '';
    browser.stderr.on('data', chunk => {output = (output + chunk).slice(-8192);const found = output.match(/DevTools listening on (ws:\/\/\S+)/);if (found) done(found[1]);});
    browser.once('exit', code => fail(Error(`browser exited (${code})`)));
  });
  assert.equal(new URL(endpoint).hostname, '127.0.0.1');
  const socket = new WebSocket(endpoint);
  await once(socket, 'open');
  let sequence = 0;
  const calls = new Map();
  socket.addEventListener('message', event => {
    const message = JSON.parse(event.data), call = calls.get(message.id);
    if (call) {calls.delete(message.id);message.error ? call.fail(Error(`browser command failed: ${message.error.message}`)) : call.done(message.result);}
  });
  const call = (method, params = {}, sessionId) => new Promise((done, fail) => {
    const id = ++sequence;calls.set(id, {done, fail});socket.send(JSON.stringify({id, method, params, ...(sessionId ? {sessionId} : {})}));
  });
  const {targetId} = await call('Target.createTarget', {url: 'about:blank'});
  const {sessionId} = await call('Target.attachToTarget', {targetId, flatten: true});
  await call('Page.enable', {}, sessionId);
  // The same page-side capture the provisioning check uses: worker reports and fixture events.
  await call('Page.addScriptToEvaluateOnNewDocument', {source: `window.reports=[];window.events=[];window.workers=[];const Original=Worker;window.Worker=class extends Original{constructor(...args){super(...args);workers.push(this);this.addEventListener('message',e=>{if(e.data.store)reports.push(e.data.store);else if(Object.keys(e.data).some(k=>k.startsWith('fixture_'))){events.push(e.data);e.stopImmediatePropagation();}});}};`}, sessionId);
  const evaluate = async expression => {
    const result = await call('Runtime.evaluate', {expression, awaitPromise: true, returnByValue: true}, sessionId);
    if (result.exceptionDetails) throw Error(`page evaluation failed: ${result.exceptionDetails.exception?.description?.split('\n', 1)[0]}`);
    return result.result.value;
  };
  const invoke = (fn, ...args) => evaluate(`(${fn.toString()})(...${JSON.stringify(args)})`);
  const wait = (expression, limit = 60000) => evaluate(`new Promise((resolve,reject)=>{const started=performance.now();const poll=()=>{const result=(${expression});if(result)return resolve(result);if(performance.now()-started>${limit})return reject(Error('fixture wait'));setTimeout(poll,25);};poll();})`);
  const report = () => evaluate('reports.at(-1)');
  const close = async () => {
    const exited = once(browser, 'exit');
    await Promise.race([call('Browser.close').catch(() => {}), exited]);
    await exited;
    children.delete(browser);
    socket.close();
  };
  return {call, sessionId, evaluate, invoke, wait, report, close, click: selector => invoke(s => document.querySelector(s).click(), selector)};
}

// Buys the fixture machine through the page and waits for the handoff to its target.
async function purchase(page, serve) {
  await page.call('Page.navigate', {url: serve.addresses.page + '/'}, page.sessionId);
  await page.wait("reports.at(-1)?.store_state==='none'");
  await page.invoke(() => {document.querySelector('#tau-passphrase').value = document.querySelector('#tau-confirm').value = 'serve options passphrase';document.querySelector('#tau-create').click();});
  await page.wait("!document.querySelector('#tau-seed-backup-answer').disabled");await page.click('#tau-seed-backup-answer');
  await page.wait("!document.querySelector('#tau-seed-backup-skip').disabled");await page.click('#tau-seed-backup-skip');
  await page.wait("!document.querySelector('#tau-provider-catalogue').disabled");
  const step = async (act, label) => {
    await sleep(1100);
    const before = await page.evaluate('reports.length');
    await act();
    await page.wait(`reports.length>${before}`);
    const current = await page.report();
    if (label && !label(current)) throw Error(`purchase step failed: ${JSON.stringify({error: current.store_error, phase: current.procurement?.phase})}`);
    return current;
  };
  await step(() => page.click('#tau-provider-catalogue'), current => current.provider_catalogue);
  await step(() => page.invoke(() => {
    document.querySelector('#tau-provider-offer').value = 'fixed:1';document.querySelector('#tau-provider-image').value = '3';
    document.querySelector('#tau-provider-resources').value = '{}';document.querySelector('#tau-provider-selection-form').requestSubmit();
  }), current => current.procurement?.selection);
  await step(() => page.invoke(relay => {
    for (const [name, value] of Object.entries({machine: 'machine-a', relay, class: 'no'})) document.querySelector('#tau-provider-' + name).value = value;
    document.querySelector('#tau-provider-approve-charge').checked = document.querySelector('#tau-provider-approve-access').checked = true;
    document.querySelector('#tau-provider-approval-form').requestSubmit();
  }, serve.settings.relay_url), current => current.procurement?.phase === 'initial_invoice');
  await step(() => page.click('#tau-provider-invoice'));
  await page.wait("reports.at(-1)?.procurement?.payment?.id==='aabb'");
  await page.click('#fixture-pay');
  await page.wait("document.querySelector('#fixture-pay-status').textContent==='Synthetic payment recorded'");
  await page.wait('reports.at(-1)?.procurement?.phase==="handed_off"', 120000);
  return page.report();
}

async function session(page, goal) {
  try {
    return await runSession(page, goal);
  } catch (error) {
    console.log('Session diagnostic ' + JSON.stringify(await page.evaluate(`({error:reports.at(-1)?.store_error,
      tasks:reports.at(-1)?.tasks?.map(t=>({id:t.id,status:t.status,pause:t.pause_reason,verdict:t.verdict,ended:t.session_ended,requests:t.requests})),
      approve:document.querySelectorAll('[data-requirements-decision=approve]').length})`)));
    throw error;
  }
}

async function runSession(page, goal) {
  const earlier = JSON.stringify(await page.evaluate('(reports.at(-1)?.tasks??[]).map(t=>t.id)'));
  await page.invoke(goal => {
    document.querySelector('#tau-poc-targets [data-start-goal]').value = goal;
    [...document.querySelectorAll('#tau-poc-targets button')].find(button => button.textContent === 'Start session machine-a').click();
  }, goal);
  const id = await page.wait(`(reports.at(-1)?.tasks??[]).map(t=>t.id).find(id=>!${earlier}.includes(id))`);
  const task = `reports.at(-1).tasks.find(t=>t.id===${JSON.stringify(id)})`;
  const exhausted = '/model script is exhausted/.test(JSON.stringify(reports.at(-1)))';
  const settled = `(['complete','paused'].includes(${task}.status) && ${task}.requests>0) || ${exhausted}`;
  // The page asks for the requirements decision unless this machine's declaration is already approved.
  await page.wait(`document.querySelector('[data-requirements-decision=approve]') || ${settled}`, 120000);
  if (await page.evaluate("Boolean(document.querySelector('[data-requirements-decision=approve]'))")) {
    await page.click('[data-requirements-decision=approve]');
    await page.wait("!document.querySelector('[data-requirements-decision=approve]')");
  }
  await page.wait(settled, 120000);
  for (let resumes = 0; resumes < 4 && await page.evaluate(`${task}.status`) !== 'complete'; resumes++) {
    if (await page.evaluate(exhausted)) break;
    const count = await page.evaluate('events.filter(e=>e.fixture_task_complete).length');
    await page.invoke(id => [...document.querySelectorAll('[data-task] button')]
      .find(button => button.textContent === 'Resume' && button.closest('[data-task]').dataset.task === id).click(), id);
    await page.wait(`events.filter(e=>e.fixture_task_complete).length>${count}`, 120000);
  }
  return {...await page.evaluate(task), report: await page.report()};
}

// A finished session ends from its task card before the machine takes the next one.
async function endSession(page, id) {
  await page.invoke(() => document.querySelector('[data-end-session]').click());
  await page.wait(`reports.at(-1).tasks.find(t=>t.id===${JSON.stringify(id)}).session_ended===true`);
  await page.wait("document.querySelector('#tau-poc-targets [data-start-goal]')");
}

async function machineMode() {
  const machine = await standIn();
  const keyFile = join(temp, 'authorized-key');
  // An earlier file is replaced whole, by a rename: a new inode, never a partial write.
  await writeFile(keyFile, 'an earlier key\n', {mode: 0o640});
  const earlier = await stat(keyFile);
  const serve = await startServe(['--no-build', '--machine-ssh', machine.endpoint, '--machine-host-key', machine.key,
    '--machine-user', 'tracer', '--authorized-key-out', keyFile]);
  assert.ok(serve.lines.some(line => line.startsWith('Serve option --no-build: build skipped')));
  const published = machineHostKey(machine.key);
  assert.deepEqual(serve.options, {machine_ssh: machine.endpoint, machine_host_key: `${machine.key} (${published.fingerprint_sha256})`,
    machine_user: 'tracer', authorized_key_out: keyFile});
  assert.ok(serve.lines.includes(`Commands run on the machine at ${machine.endpoint}, through the local relay. The fixture's own SSH server is closed.`));
  assert.equal(serve.addresses.machineSsh, `tcp://${machine.endpoint}`);
  assert.equal(serve.addresses.ssh, undefined, 'the fixture publishes no SSH port of its own');
  pass('machine mode: serve banner names the machine, its key, user and output file');

  const page = await browserFor(serve, join(temp, 'profile'));
  const handed = await purchase(page, serve);
  assert.deepEqual(handed.procurement.publication.selected_key, published);
  assert.equal(handed.poc_targets[0].pin, published.fingerprint_sha256);
  assert.equal(handed.poc_targets[0].host, '192.0.2.10');
  assert.equal(handed.poc_targets[0].user, 'tracer');
  pass('machine mode: the page pins the stand-in\'s published host key and logs in as --machine-user');

  const keyText = await readFile(keyFile, 'utf8');
  assert.match(keyText, /^ssh-ed25519 [A-Za-z0-9+/]+=*( [^\n]*)?\n$/);
  assert.ok(!keyText.includes('PRIVATE'));
  const written = await stat(keyFile);
  assert.equal(written.mode & 0o777, 0o644);
  assert.notEqual(written.ino, earlier.ino, 'the file was replaced by a rename');
  assert.deepEqual((await readdir(temp)).filter(name => name.endsWith('.tmp')), [], 'no temporary file is left');
  pass('machine mode: the app\'s public key replaced the output file by a rename, mode 0644');
  await machine.control({keys: {authorized_keys: keyText, relay_pubkey: '11'.repeat(32)}});

  await page.wait("!document.querySelector('#tau-poc-inference-form button').disabled");
  await page.invoke((url, key) => {
    document.querySelector('#tau-poc-endpoint').value = url;document.querySelector('#tau-poc-model').value = 'fixture-a';
    document.querySelector('#tau-poc-key').value = key;document.querySelector('#tau-poc-inference-form').requestSubmit();
  }, serve.settings.chat_endpoint, serve.inference);
  await page.wait('reports.at(-1)?.poc_configuration?.key_set');

  // Any command may be scripted here: commands go to the machine, never to this computer.
  assert.equal((await scriptRequest(serve, {version: 1, replies: [{tool: 'exec', command: 'id'}]})).status, 200);
  // But never longer than the page can launch with sudo. The fixture's `largest` is the longest
  // command its plain wrapper takes; the page's sudo wrapper is larger, so that command is refused.
  const long = await scriptRequest(serve, {version: 1, replies: [{tool: 'exec', command: 'x'.repeat(machine.info.largest)}]});
  assert.equal(long.status, 400);
  assert.match(JSON.parse(long.body).error, /exec reply 1 is longer than the page can launch on the machine/);
  assert.equal((await scriptRequest(serve, {version: 1, replies: [{tool: 'exec', command: 'x'.repeat(Math.floor(machine.info.largest * 0.9))}]})).status, 200);
  const first = {version: 1, replies: [{tool: 'propose_declaration'}, {tool: 'exec', command: setupCommand}, {tool: 'done'}]};
  assert.deepEqual(JSON.parse((await scriptRequest(serve, first)).body), {accepted: 3});
  const one = await session(page, 'Install the fixture service');
  assert.equal(one.status, 'complete', JSON.stringify({pause: one.pause_reason}));
  assert.equal(one.verdict, delivered);
  let observed = await machine.control({inspect: true});
  assert.equal(observed.launches.filter(job => job.command === setupCommand).length, 1);
  assert.ok(observed.execs.length && observed.execs.every(exec => exec.startsWith('sudo -n sh -c')));
  assert.ok(observed.authentication.some(([user, , admitted]) => user === 'tracer' && admitted));
  assert.ok(serve.lines.includes('Fixture model script reply 3 of 3: done'));
  pass('machine mode: a scripted session\'s commands ran on the stand-in, delivered');
  await endSession(page, one.id);

  const second = {version: 1, replies: [{tool: 'propose_declaration'}, {tool: 'exec', command: listeners}, {tool: 'exec', command: setupCommand}, {tool: 'done'}]};
  assert.deepEqual(JSON.parse((await scriptRequest(serve, second)).body), {accepted: 4});
  const two = await session(page, 'Install the fixture service again');
  assert.equal(two.status, 'complete', JSON.stringify({pause: two.pause_reason}));
  observed = await machine.control({inspect: true});
  assert.equal(observed.launches.filter(job => job.command === setupCommand).length, 2);
  assert.ok(serve.lines.includes('Fixture model script reply 4 of 4: done'));
  pass('machine mode: a replacement script drove the next session, in order');
  await endSession(page, two.id);

  assert.deepEqual(JSON.parse((await scriptRequest(serve, {version: 1, replies: [{tool: 'propose_declaration'}]})).body), {accepted: 1});
  const three = await session(page, 'Run out of replies');
  assert.notEqual(three.status, 'complete');
  assert.match(JSON.stringify(three.report), /inference provider request refused \(HTTP 409\): the fixture model script is exhausted/);
  assert.ok(serve.lines.includes('Fixture model script exhausted after 1 replies; model request refused'));
  pass('machine mode: an exhausted script reaches the page as an ordinary model error and is logged');

  await page.close();
  const {code, status} = await stopServe(serve);
  assert.equal(code, 130);
  assert.equal(status.connections, 0);
  assert.equal(status.commands, 0);
  assert.ok(status.relay_dials.length >= 2 && status.relay_dials.every(address => address === machine.endpoint), JSON.stringify(status));
  pass('machine mode: the relay dialled only the stand-in; the fixture SSH server had no connection');
  await stopFixture(machine.child);
  children.delete(machine.child);
  assert.equal(machine.child.exitCode, 0);
}

try {
  if (!process.env.CHROME) throw Error('CHROME is not set: enter the web development shell');
  await hostMode();
  await machineMode();
  console.log(`check-serve-options: ${passed} checks passed`);
} finally {
  for (const child of children) if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
  await rm(temp, {recursive: true, force: true, maxRetries: 5, retryDelay: 100});
}
