import {fixturePaymentId} from './lightning-fixture.mjs';
// Checks `scripts/reproduce-local.sh serve` options:
// 1. without --machine-ssh (and with a build, which records the outputs for --no-build), the
//    model-script control's access rule, validation and host safety;
// 2. with --machine-ssh and --no-build, a stand-in machine: a second fixture SSH server on loopback
//    presenting its own host key. A browser buys the machine, its key reaches the output file and
//    three scripted sessions run: one, a replacement, and an exhausted script.
// Every listener is on loopback. Run it in the web development shell with CHROME set.
import assert from 'node:assert/strict';
import {pairCommand, parsePairingCode} from '../www/ui/pairing.js';
import {spawn, spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {once} from 'node:events';
import {lstat, mkdir, mkdtemp, readdir, readFile, rm, stat, symlink, unlink, writeFile} from 'node:fs/promises';
import {request} from 'node:https';
import {createServer} from 'node:http';
import {createConnection} from 'node:net';
import {connect as tlsConnect} from 'node:tls';
import {tmpdir} from 'node:os';
import {dirname, join, resolve} from 'node:path';
import {createInterface} from 'node:readline';
import {fileURLToPath} from 'node:url';
import {stopFixture} from './local-fixture.mjs';
import {serveBrowserHarness} from './serve-browser.mjs';
import {machineHostKey, parseServeOptions} from './serve-options.mjs';
import {readLiveAsset} from './live-www.mjs';

const args = process.argv.slice(2);
const quick = args.length === 1 && args[0] === '--quick';
const devLab = args.length === 1 && args[0] === '--dev-lab-smoke';
if (args.length && !quick && !devLab) {
  console.error('Usage: node scripts/check-serve-options.mjs [--quick] [--dev-lab-smoke]');
  process.exit(2);
}

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const tracer = process.env.TAU_POC_TRACER ?? resolve(root, process.env.CARGO_TARGET_DIR || 'target', 'debug/tracer');
const setupCommand = (await readFile(join(root, 'tracer/testdata/reproduction-setup.sh'), 'utf8')).trimEnd();
const listeners = 'ss -H -n -l -t -u';
const delivered = 'Delivered (service and TCP checks only)';
const sleep = ms => new Promise(done => setTimeout(done, ms));
// The answer to a request can arrive before the line that the server prints beside it.
const printed = async (serve, line) => {
  for (let n = 0; n < 100 && !serve.lines.includes(line); n++) await sleep(50);
  assert.ok(serve.lines.includes(line), line);
};
const temp = await mkdtemp(join(process.env.TMPDIR ?? tmpdir(), 'serve-options-'));
const children = new Set();
const {startServe, stopServe, browserFor} = serveBrowserHarness(root, temp, children);
let passed = 0;
const pass = label => {passed++;console.log(`PASS ${label}`);};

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
        response.on('end', () => done({status: response.statusCode, headers: response.headers, body: Buffer.concat(chunks).toString()}));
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
  assert.deepEqual(serve.options, {machine_ssh: null, machine_host_key: null, machine_user: null, authorized_key_out: null,
    credit: false, custom_offer: false, extra_page_origin: null});
  assert.equal(serve.addresses.credit, undefined, 'no credit stand-in without --credit');
  assert.ok(!serve.lines.some(line => line.startsWith('Credit ') || line.startsWith('Custom offer')));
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
  await printed(serve, 'Fixture model script exhausted after 2 replies; model request refused');
  pass('host mode: a replaced script answers in order, once each, then refuses and logs it');

  const {code, status} = await stopServe(serve);
  assert.equal(code, 130);
  // The four model requests are the ones this case made itself: one above, three just now.
  assert.deepEqual(status, {connections: 0, commands: 0, relay_dials: [], model_requests: 4});
  pass('host mode: nothing reached the fixture SSH server');
}

async function standIn() {
  const lineReader = (stream, onLine) => createInterface({input: stream}).on('line', onLine);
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

// Buys the fixture machine through the page and waits for the handoff to its target: the fixed
// offer, or with `custom` the custom offer at that size.
async function purchase(page, serve, custom = null) {
  const navigation = await page.call('Page.navigate', {url: serve.addresses.page + '/'}, page.sessionId);
  assert.equal(navigation.errorText, undefined);
  await page.wait("reports.at(-1)?.store_state==='none'");
  await page.invoke(() => {document.querySelector('#tau-passphrase').value = document.querySelector('#tau-confirm').value = 'serve options passphrase';document.querySelector('#tau-create').click();});
  await page.wait("!document.querySelector('#tau-seed-backup-answer').disabled");await page.click('#tau-seed-backup-answer');
  await page.wait("!document.querySelector('#tau-seed-backup-skip').disabled");await page.click('#tau-seed-backup-skip');
  await page.wait("!document.querySelector('#tau-provider-catalogue').disabled");
  // Written instructions make the setup the AI's work, which the model script answers.
  await page.evaluate("document.querySelector('#m2-custom-goal').value = 'Follow the fixture.'");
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
  await step(() => page.invoke(custom => {
    document.querySelector('#tau-provider-offer').value = custom ? `custom:${custom.pricing_id}` : 'fixed:1';document.querySelector('#tau-provider-image').value = '3';
    document.querySelector('#tau-provider-resources').value = JSON.stringify(custom ?? {});document.querySelector('#tau-provider-selection-form').requestSubmit();
  }, custom), current => current.procurement?.selection);
  await step(() => page.invoke(relay => {
    for (const [name, value] of Object.entries({machine: 'machine-a', relay})) document.querySelector('#tau-provider-' + name).value = value;
    document.querySelector('#tau-provider-approve-charge').checked = document.querySelector('#tau-provider-approve-access').checked = true;
    document.querySelector('#tau-provider-approval-form').requestSubmit();
  }, serve.settings.relay_url), current => current.procurement?.phase === 'initial_invoice');
  // The first-period quote the page records and asks the user to review before the invoice.
  const quoted = await page.report();
  // The page draws after its report, so wait for the line.
  const quoteText = custom && await page.wait("(() => { const f = document.querySelector('#tau-provider-progress details[data-billing-details]'); if (f) f.open = true; return document.querySelector('#tau-provider-progress').innerText.split('\\n').find(line=>line.startsWith('Initial Lightning quote: ')); })()");
  await step(() => page.click('#tau-provider-invoice'));
  await page.wait(`reports.at(-1)?.procurement?.payment?.id==="${fixturePaymentId}"`);
  if (custom) Object.assign(serve, {quoted, quoteText});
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
    machine_user: 'tracer', authorized_key_out: keyFile, credit: false, custom_offer: false, extra_page_origin: null});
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
  await printed(serve, 'Fixture model script exhausted after 1 replies; model request refused');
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

// 3. With --credit, --custom-offer and --extra-page-origin: the page buys a custom size of the
//    public-shaped custom offer, reviews its millisat quote, tops up credit through the stand-in
//    credit service, settles that invoice with the credit control, runs a session whose model
//    requests carry the minted key, and Ends it, which deletes the key.
async function creditMode() {
  const extra = 'https://127.0.0.1:9443';
  const serve = await startServe(['--no-build', '--credit', '--custom-offer', '--extra-page-origin', extra]);
  assert.deepEqual(serve.options, {machine_ssh: null, machine_host_key: null, machine_user: null, authorized_key_out: null,
    credit: true, custom_offer: true, extra_page_origin: extra});
  const creditOrigin = serve.addresses.credit;
  assert.match(creditOrigin, /^https:\/\/127\.0\.0\.1:[0-9]+$/);
  assert.notEqual(creditOrigin, serve.addresses.page);
  assert.ok(serve.lines.includes(`Credit stand-in ${creditOrigin}; the page's credit origin is set to it. Model requests with a key it mints go to the stand-in model at ${serve.settings.chat_endpoint}`));
  assert.ok(serve.lines.includes(`Credit settlement control POST ${serve.addresses.page}/fixture-credit-payment, or the page's "Mark synthetic credit invoice paid" button; it settles the newest unpaid credit invoice at 0.001 USD per sat`));
  assert.ok(serve.lines.some(line => line.startsWith('Custom offer: 7 (main_2026_2, Dublin, per month)')));
  assert.ok(serve.lines.includes(`The fake provider also answers the page origin ${extra}`));
  pass('credit mode: serve names the credit stand-in, its settlement control, the custom offer and the extra origin');

  // Access rules. The settlement control: the page's own Origin, and an unpaid invoice.
  const settle = origin => pinned(serve.addresses.page, '/fixture-credit-payment', {headers: origin ? {Origin: origin} : {}}, serve.pins[0]);
  assert.equal((await settle(null)).status, 403);
  assert.equal((await settle(serve.addresses.provider)).status, 403);
  assert.equal((await settle(serve.addresses.page)).status, 409, 'no credit invoice yet');
  // The credit stand-in answers the page's Origin only, cross-origin, and only its own routes.
  const creditCall = (path, headers, method = 'POST') => pinned(creditOrigin, path, {method, headers}, serve.pins[0]);
  assert.equal((await creditCall('/accounts/create', {})).status, 403);
  assert.equal((await creditCall('/accounts/create', {Origin: extra})).status, 403);
  const preflight = await creditCall('/keys', {Origin: serve.addresses.page, 'Access-Control-Request-Method': 'POST'}, 'OPTIONS');
  assert.equal(preflight.status, 204);
  assert.equal((await creditCall('/api/v1/vm/templates', {Origin: serve.addresses.page}, 'GET')).status, 404);
  // The fake provider answers the extra page origin as it answers the page, and no other.
  const providerPreflight = origin => new Promise((done, fail) => {
    const url = new URL('/api/v1/vm/templates', serve.addresses.provider);
    const socket = tlsConnect({host: url.hostname, port: Number(url.port), rejectUnauthorized: false});
    socket.once('error', fail);
    socket.once('secureConnect', () => {
      const der = socket.getPeerX509Certificate().publicKey.export({type: 'spki', format: 'der'});
      if (createHash('sha256').update(der).digest('base64') !== serve.pins[0]) {socket.destroy();fail(Error('pin'));return;}
      request({host: url.hostname, port: url.port, path: url.pathname, method: 'OPTIONS', createConnection: () => socket,
        headers: {Origin: origin, 'Access-Control-Request-Method': 'GET', 'Access-Control-Request-Headers': 'authorization'}},
      response => {response.resume();response.on('end', () => done({status: response.statusCode, allow: response.headers['access-control-allow-origin']}));}).end();
    });
  });
  assert.deepEqual(await providerPreflight(extra), {status: 204, allow: extra});
  assert.deepEqual(await providerPreflight(serve.addresses.page), {status: 204, allow: serve.addresses.page});
  assert.equal((await providerPreflight('https://127.0.0.1:9444')).status, 400);
  pass('credit mode: the settlement control, the credit stand-in and the extra provider origin keep their access rules');

  const page = await browserFor(serve, join(temp, 'credit-profile'));
  const size = {pricing_id: 7, cpu: 2, memory: 2147483648, disk: 21474836480, disk_type: 'ssd', disk_interface: 'pcie',
    ip4_count: 1, ip6_count: 0, transfer_gb: 1000, network_mbps: 1000};
  // 2 CPUs, 2 GiB and 20 GiB of SSD: 200*2 + 150*2 + 4*20 = 780 EUR cents a month, 7,800,000 millisats.
  const handed = await purchase(page, serve, size);
  assert.deepEqual(handed.procurement.approved_selection.resources, size);
  assert.deepEqual(handed.procurement.approved_selection.charge, {currency: 'EUR', amount: 780, interval_amount: 1, interval_type: 'month'});
  assert.deepEqual(serve.quoted.procurement.billing.terms, {amount: 7800000, tax: 0, processing_fee: 0, currency: 'BTC', time: 2678400});
  assert.equal(serve.quoteText, 'Initial Lightning quote: 7800000, plus tax 0 and processing fee 0 (millisats), covering 2678400 seconds. Review these terms before requesting the invoice. Refresh may update the quote.');
  const ordered = serve.lines.filter(line => line.startsWith('Fixture custom order: '));
  assert.equal(ordered.length, 1, 'one custom order');
  const orderLine = /^Fixture custom order: (\{.*\}) at 780 EUR cents a month; first-period quote 7800000 millisats$/.exec(ordered[0]);
  assert.deepEqual(JSON.parse(orderLine[1]), size);
  assert.equal(handed.poc_targets[0].host, '192.0.2.10');
  pass('credit mode: a custom size was priced, ordered once, quoted in millisats for review, paid and handed off');

  // Top up: the page creates the credit account and one invoice for the default amount.
  const creditWait = async (expression, limit) => {
    try {
      return await page.wait(expression, limit);
    } catch (error) {
      console.log('Credit diagnostic ' + JSON.stringify(await page.evaluate(`({credit:reports.at(-1)?.credit,creditError:reports.at(-1)?.credit_error,
        storeError:reports.at(-1)?.store_error,invoiceDisabled:document.querySelector('#tau-credit-invoice')?.disabled,
        text:document.querySelector('#tau-credit')?.innerText})`)));
      throw error;
    }
  };
  await creditWait("!document.querySelector('#tau-credit-invoice').disabled");
  await page.click('#tau-credit-invoice');
  await creditWait('reports.at(-1)?.credit?.invoices?.length===1');
  await serve.next(line => line.startsWith('Fixture credit invoice invoice-1: 1200 sats, payable until '));
  assert.ok(serve.lines.includes('Fixture credit account created'));
  await page.click('#fixture-credit-pay');
  await page.wait("document.querySelector('#fixture-credit-pay-status').textContent==='Synthetic credit payment recorded for invoice-1'");
  assert.ok(serve.lines.includes('Fixture credit invoice invoice-1 settled: 1200 sats; balance 1.2 USD'));
  assert.equal((await settle(serve.addresses.page)).status, 409, 'a settled invoice is not settled again');
  await page.click('#tau-credit-check');
  await creditWait('reports.at(-1)?.credit?.can_start===true && reports.at(-1)?.credit?.balance===1.2', 60000);
  await creditWait("reports.at(-1)?.credit?.invoices?.[0]?.outcome==='paid'", 60000);
  const funded = (await page.report()).credit;
  assert.deepEqual({id: funded.invoices[0].id, amount: funded.invoices[0].amount_sat, status: funded.invoices[0].last_status},
    {id: 'invoice-1', amount: 1200, status: 'Settled'});
  assert.deepEqual(funded.last_topup, {sat: 1200, usd: 1.2});
  pass('credit mode: a credit invoice was created, settled by the credit control and read back as a positive balance');

  // A session on credit: the page mints a key, and its model requests reach the stand-in model with it.
  const script = {version: 1, replies: [{tool: 'propose_declaration'}, {tool: 'exec', command: setupCommand}, {tool: 'done'}]};
  assert.deepEqual(JSON.parse((await scriptRequest(serve, script)).body), {accepted: 3});
  const one = await session(page, 'Install the fixture service on credit');
  assert.equal(one.status, 'complete', JSON.stringify({pause: one.pause_reason}));
  assert.equal(one.verdict, delivered);
  assert.ok(serve.lines.some(line => /^Fixture credit key key-1 minted: 1 USD, expires /.test(line)), 'a session key of 1 USD for 24 hours');
  assert.ok(serve.lines.includes('Fixture model request 3 with credit key key-1'), 'every scripted reply went to the minted key');
  assert.ok(serve.lines.includes('Fixture model script reply 3 of 3: done'));
  pass('credit mode: the session minted a key and its model requests carried it to the stand-in model, delivered');

  await endSession(page, one.id);
  await serve.next(line => line === 'Fixture credit key key-1 deleted (HTTP 200)', 60000);
  const expired = await pinned(serve.addresses.provider, '/inference', {
    headers: {Origin: serve.addresses.page, Authorization: 'Bearer synthetic-session-credential-1-482700', 'Content-Type': 'application/json'},
    body: JSON.stringify({model: 'fixture-a', messages: [], tools: [{type: 'function', function: {name: 'done'}}]}),
  }, serve.pins[0]);
  assert.equal(expired.status, 401, 'a deleted credit key no longer reaches the model');
  pass('credit mode: End deleted the session key, and the deleted key is refused');

  await page.close();
  const {code, status} = await stopServe(serve);
  assert.equal(code, 130);
  assert.ok(status.relay_dials.length >= 1, JSON.stringify(status));
  const summary = JSON.parse(serve.lines.find(line => line.startsWith('Fixture credit on this computer ')).slice('Fixture credit on this computer '.length));
  assert.deepEqual({...summary, model_requests: undefined}, {accounts: 1, invoices: 1, settled: 1, balance_usd: 1.2, keys_minted: 1, keys_deleted: 1, model_requests: undefined});
  assert.ok(summary.model_requests['key-1'] >= 3);
  pass('credit mode: the shutdown summary counts one account, invoice, settlement, key mint and deletion');
}

async function liveAssets() {
  await mkdir(join(temp, 'www'));
  await mkdir(join(temp, 'dist/tracer/pkg'), {recursive: true});
  await writeFile(join(temp, 'dist/tracer/pkg/tau_web.js'), 'compiled');
  const css = join(temp, 'www/site style.css');
  await writeFile(css, 'body {}');
  await mkdir(join(temp, 'www/ui'));
  await writeFile(join(temp, 'www/ui/view.js'), 'export {};');
  await symlink(join(temp, 'dist/tracer/pkg/tau_web.js'), join(temp, 'www/out.js'));
  assert.equal((await readLiveAsset('/pkg/tau_web.js', temp)).data.toString(), 'compiled');
  assert.equal((await readLiveAsset('/site%20style.css', temp)).contentType, 'text/css');
  const module = await readLiveAsset('/ui/view.js', temp);
  assert.equal(module.contentType, 'text/javascript');
  assert.equal(module.data.toString(), 'export {};');
  await writeFile(css, 'main {}');
  assert.equal((await readLiveAsset('/site%20style.css?reload', temp)).data.toString(), 'main {}');
  for (const path of ['/out.js', '/pkg/../site%20style.css', '/%2e%2e/site%20style.css', '/%5csite%20style.css', '/%ZZ']) {
    assert.equal(await readLiveAsset(path, temp), null);
  }
  pass('live assets come from disk, with compiled package routing and checkout boundaries');
}

async function liveMode() {
  const assets = await mkdtemp(join(root, 'www/m1-check-'));
  const file = join(assets, 'page style.css');
  try {
    await writeFile(file, 'body {}');
    const serve = await startServe(['--no-build', '--live-www']);
    assert.equal(serve.options.live_www, true);
    const get = path => pinned(serve.addresses.page, path, {method: 'GET'}, serve.pins[0]);
    const path = '/' + encodeURI(file.slice(join(root, 'www').length + 1));
    assert.equal((await get(path)).body, 'body {}');
    await writeFile(file, 'main {}');
    const asset = await get(path);
    assert.equal(asset.body, 'main {}');
    assert.equal(asset.headers['cache-control'], 'no-store');
    const index = await get('/');
    assert.match(index.headers['content-security-policy'], /script-src 'self'/);
    assert.match(index.body, /SYNTHETIC/);
    const worker = await get('/worker.js');
    assert.match(worker.body, /fetch\(wasmUrl, \{redirect: "error"\}\)/);
    assert.equal(worker.headers['content-security-policy'], index.headers['content-security-policy']);
    const pkg = await get('/pkg/tau_web.js');
    assert.equal(pkg.body, await readFile(join(root, 'dist/tracer/pkg/tau_web.js'), 'utf8'));
    assert.equal((await stopServe(serve)).code, 130);
    pass('live serve reloads edited CSS with no-store and keeps its policy and compiled package');
  } finally {
    await rm(assets, {recursive: true, force: true});
  }
}

async function publicProxy(serve) {
  const authorities = new Map();
  for (const [service, setting] of [['page', 'public_page_origin'], ['provider', 'public_provider_origin'], ['relay', 'public_relay_url']]) {
    const alias = new URL(serve.options[setting]);
    const local = new URL(serve.addresses[service]);
    assert.match(alias.hostname, /\.test$/);
    assert.equal(local.hostname, '127.0.0.1');
    authorities.set(`${alias.hostname}:${alias.port || 443}`, Number(local.port));
  }
  const proxy = createServer((_, response) => response.writeHead(403).end());
  proxy.on('connect', (request, client, head) => {
    const port = authorities.get(request.url);
    if (!port) {client.destroy(); return;}
    const upstream = createConnection({host: '127.0.0.1', port});
    upstream.once('connect', () => {
      client.write('HTTP/1.1 200 Connection established\r\n\r\n');
      if (head.length) upstream.write(head);
      client.pipe(upstream).pipe(client);
    });
    upstream.once('error', () => client.destroy());
    client.once('error', () => upstream.destroy());
    client.once('close', () => upstream.destroy());
  });
  proxy.listen(0, '127.0.0.1');
  await once(proxy, 'listening');
  return proxy;
}

async function publicMode() {
  const pageOrigin = 'https://page.example.test';
  const providerOrigin = 'https://provider.example.test:8443';
  const relayUrl = 'wss://relay.example.test:9443/relay/';
  const serve = await startServe(['--no-build', '--public-page-origin', pageOrigin,
    '--public-provider-origin', providerOrigin, '--public-relay-url', relayUrl]);
  const proxy = await publicProxy(serve);
  let page;
  try {
    page = await browserFor(serve, join(temp, 'public-profile'), {proxyPort: proxy.address().port});
    const handed = await purchase(page, {...serve, addresses: {...serve.addresses, page: pageOrigin}});
    assert.equal(handed.poc_targets[0].relay, relayUrl);
    assert.equal(serve.settings.provider_origin, providerOrigin + '/');
    assert.equal(serve.settings.chat_endpoint, providerOrigin + '/inference');
    await page.invoke((url, key) => {
      document.querySelector('#tau-poc-endpoint').value = url;
      document.querySelector('#tau-poc-model').value = 'fixture-a';
      document.querySelector('#tau-poc-key').value = key;
      document.querySelector('#tau-poc-inference-form').requestSubmit();
    }, serve.settings.chat_endpoint, serve.inference);
    await page.wait('reports.at(-1)?.poc_configuration?.key_set');
    assert.equal((await session(page, 'Install test service')).verdict, delivered);
    pass('reverse-proxy URLs work for page defaults, signed provider requests and relay authentication');
  } finally {
    try {
      if (page) await page.close();
    } finally {
      proxy.close();
      assert.equal((await stopServe(serve)).code, 130);
    }
  }
}

async function pairingCode() {
  const pub = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl';
  const path = join(temp, 'machine.pub');
  await writeFile(path, pub + ' pairing test\n');
  // The script asks `sudo -n true` whether administrator access needs a password; here a stand-in
  // answers no, so this check never calls the computer's own sudo.
  const bin = join(temp, 'bin');
  await mkdir(bin, {recursive: true});
  await writeFile(join(bin, 'sudo'), '#!/bin/sh\nexit 1\n', {mode: 0o755});
  const env = {...process.env, PATH: `${bin}:${process.env.PATH}`, SSH_CONNECTION: ''};
  const pair = (args, extra = {}) => spawnSync('scripts/pair-machine.sh', args, {encoding: 'utf8', env: {...env, ...extra}});
  const result = pair(['--host', 'machine.example', '--port', '2222', '--user', 'operator', '--host-key', path]);
  assert.equal(result.status, 0, result.stderr);
  const pin = machineHostKey(pub).fingerprint_sha256;
  assert.deepEqual(parsePairingCode(result.stdout), {host:'machine.example', port:2222, user:'operator', pin});
  const encode = (json, version = 2) => `farseed-pair-v${version}:` + Buffer.from(json).toString('base64url');
  const code = result.stdout.trim();
  assert.ok(code.startsWith('farseed-pair-v2:'), code);
  const json = Buffer.from(code.split(':')[1], 'base64url').toString();
  assert.deepEqual(JSON.parse(json), {host:'machine.example', port:2222, user:'operator', pin, authorized:false, sudo:false});
  // A v1 code from an older script still pairs.
  const v1 = encode(JSON.stringify({host:'machine.example', port:2222, user:'operator', pin}), 1);
  assert.deepEqual(parsePairingCode(v1), {host:'machine.example', port:2222, user:'operator', pin});
  for (const malformed of [code + '=', code.replace('v2:', 'v1:'), v1.replace('v1:', 'v2:'), encode(json.replace('2222', '65536')),
    encode(json.replace('machine.example', 'machine.example/path')), encode(json.replace(pin, pin + '=')),
    encode(json.replace('}', ',"port":22}')), encode(json.replace('"port":2222', '"other":2222')),
    encode(json.replace('"sudo":false', '"sudo":"no"')), encode(json.replace('"authorized":false,', ''))]) {
    assert.throws(() => parsePairingCode(malformed), malformed);
  }
  const relayed = pair(['--host', 'home-lab', '--port', '22', '--user', 'operator', '--host-key', path,
    '--relay', 'wss://relay.example.org:8443/farseed/']);
  assert.equal(relayed.status, 0, relayed.stderr);
  assert.deepEqual(parsePairingCode(relayed.stdout),
    {host:'home-lab', port:22, user:'operator', pin, relay:'wss://relay.example.org:8443/farseed/'});
  const relayJson = Buffer.from(relayed.stdout.trim().split(':')[1], 'base64url').toString();
  for (const relay of ['ws://relay.example.org/', 'wss://relay.example.org', 'wss://relay.example.org/../', 'wss://u@relay.example.org/',
    'wss://relay.example.org/?q/', 'wss://relay.example.org:0/', 'wss://relay.example.org/a b/']) {
    const refused = pair(['--host', 'home-lab', '--host-key', path, '--relay', relay]);
    assert.equal(refused.status, 2, relay);
    assert.match(refused.stderr, /--relay/);
    assert.throws(() => parsePairingCode(encode(relayJson.replace('wss://relay.example.org:8443/farseed/', relay))), relay);
  }
  assert.throws(() => parsePairingCode(encode(JSON.stringify({host: 'home-lab', port: 22, user: 'operator',
    pin, relay: 'wss://relay.example.org\n/', authorized: false, sudo: false}))));
  // --authorize is refused for another login, and for a line whose key does not match its tag.
  const tagged = `${pub} # farseed:device-abcdef:${pin}`;
  for (const relay of ['wss://relay.example.org//', 'wss://relay.example.org:022/']) {
    assert.equal(parsePairingCode(encode(JSON.stringify({host: 'home-lab', port: 22, user: 'operator', pin, relay}), 1)).relay, relay);
    assert.match(pairCommand({relay, target: 'home-lab:22'}, tagged).missing, /relay address/);
    assert.equal(pair(['--host', 'home-lab', '--host-key', path, '--relay', relay]).status, 2);
  }
  assert.match(pair(['--host', 'h', '--user', 'someone-else', '--host-key', path, '--authorize', tagged]).stderr, /run it as someone-else/);
  const me = spawnSync('id', ['-un'], {encoding: 'utf8'}).stdout.trim();
  for (const line of [`${pub} # farseed:device-abcdef:SHA256:${'A'.repeat(43)}`, `${pub} # farseed:Device:${pin}`, pub, `${tagged} extra`]) {
    const refused = pair(['--host', 'h', '--user', me, '--host-key', path, '--authorize', line], {HOME: join(temp, 'no-home')});
    assert.equal(refused.status, 2, line);
    assert.match(refused.stderr, /--authorize/);
    assert.equal(refused.stdout, '');
  }
  const login = join(temp, 'pairing-home');
  await mkdir(join(login, '.ssh'), {recursive: true});
  const keyFile = join(login, '.ssh', 'authorized_keys');
  const linked = join(login, 'login-keys');
  await symlink('../login-keys', keyFile);
  const authorize = line => pair(['--host', 'h', '--host-key', path, '--authorize', line], {HOME: login});
  assert.match(authorize(tagged + '\n').stderr, /exactly one tagged key line/);
  // Pairing shares the device-key lock and edits only a regular file: a linked key file is refused untouched.
  const viaLink = authorize(tagged);
  assert.equal(viaLink.status, 2, viaLink.stderr);
  assert.match(viaLink.stderr, /must be a readable file, not a link/);
  await assert.rejects(readFile(linked), 'a refused link target is not created');
  assert.ok((await lstat(keyFile)).isSymbolicLink(), 'the refused link remains in place');
  await unlink(keyFile);
  const missing = authorize(tagged);
  assert.equal(missing.status, 0, missing.stderr);
  assert.equal(await readFile(keyFile, 'utf8'), tagged + '\n', 'a missing key file receives exactly the tagged line');
  const prior = Buffer.from('# existing\r\n# last line without a newline');
  await writeFile(keyFile, prior);
  const priorMode = (await stat(keyFile)).mode;
  for (let attempt = 0; attempt < 2; attempt++) {
    const added = authorize(tagged);
    assert.equal(added.status, 0, added.stderr);
    assert.deepEqual(await readFile(keyFile), Buffer.concat([Buffer.from(tagged + '\n'), prior]));
    assert.equal((await stat(keyFile)).mode, priorMode, 'the key file keeps its mode');
  }
  // Behind NAT: --target names the machine on its relay, and the connector's matching flags follow on stderr.
  const behindNat = (...args) => pair(['--user', 'operator', '--host-key', path, ...args], {SSH_CONNECTION: '192.0.2.1 50000 192.0.2.2 2022'});
  const relay = 'wss://relay.example.org/';
  for (const [target, named] of [['Home-Lab:2222', 'home-lab:2222'], ['home-lab', 'home-lab:22']]) {
    const natted = behindNat('--relay', relay, '--target', target);
    assert.equal(natted.status, 0, natted.stderr);
    const [host, port] = named.split(':');
    assert.deepEqual(parsePairingCode(natted.stdout), {host, port: Number(port), user: 'operator', pin, relay});
    assert.ok(natted.stderr.includes(`farseed-relay agent --relay ${relay} --target ${named} --local 127.0.0.1:2022 --key-file `), natted.stderr);
  }
  for (const args of [['--target', 'home-lab:22'], ['--relay', relay, '--target', 'home-lab', '--port', '22'],
    ...['home lab', 'home-lab:', 'home-lab:0', 'home-lab:022', 'home-lab:65536', '-lab:22', 'wss://x/', '[::1]:22', 'a:1:2', '']
      .map(target => ['--relay', relay, `--target=${target}`])]) {
    const refused = behindNat(...args);
    assert.equal(refused.status, 2, args.join(' '));
    assert.match(refused.stderr, /--target/);
    assert.equal(refused.stdout, '');
  }
  const refusedPort = pair(['--host-key', path, '--relay', relay, '--target', 'home-lab'], {SSH_CONNECTION: '192.0.2.1 50000 192.0.2.2 65536'});
  assert.equal(refusedPort.status, 2);
  assert.match(refusedPort.stderr, /valid local SSH port/);
  assert.equal(refusedPort.stdout, '');
  assert.throws(() => parsePairingCode(encode(relayJson.replace('"relay"', '"relays"'))));
  assert.throws(() => parsePairingCode(encode(relayJson.replace('}', ',"relay":"wss://r.example/"}'))));
  pass('pairing command and form agree on the trusted fingerprint and reject malformed codes; v1 codes still pair');
}

async function devLabSmoke() {
  const serve = JSON.parse(await readFile('/dev/stdin', 'utf8'));
  const page = await browserFor(serve, join(temp, 'profile'));
  try {
    const handed = await purchase(page, serve);
    const published = machineHostKey(serve.key);
    assert.deepEqual(handed.procurement.publication.selected_key, published);
    assert.equal(handed.poc_targets[0].pin, published.fingerprint_sha256);
    assert.equal(handed.poc_targets[0].user, 'farseed');
    await page.wait("!document.querySelector('#tau-poc-inference-form button').disabled");
    await page.invoke((url, key) => {
      document.querySelector('#tau-poc-endpoint').value = url;
      document.querySelector('#tau-poc-model').value = 'fixture-a';
      document.querySelector('#tau-poc-key').value = key;
      document.querySelector('#tau-poc-inference-form').requestSubmit();
    }, serve.settings.chat_endpoint, serve.inference);
    await page.wait('reports.at(-1)?.poc_configuration?.key_set');
    const finished = await session(page, 'Install demo-harness');
    assert.equal(finished.status, 'complete', finished.pause_reason);
    assert.equal(finished.verdict, delivered);
    pass('the browser pinned the lab target and verified its service and TCP listener');
  } finally {
    await page.close();
  }
}

try {
  if (!quick && !process.env.CHROME) throw Error('CHROME is not set: enter the web development shell');
  if (devLab) {
    await devLabSmoke();
  } else {
    assert.equal(parseServeOptions([]).no_build, false);
    assert.equal(parseServeOptions(['--no-build']).no_build, true);
    assert.throws(() => parseServeOptions(['--no-build=yes']), /takes no value/);
    assert.equal(parseServeOptions(['--live-www']).live_www, true);
    assert.equal(parseServeOptions(['--public-relay-url=wss://relay.example.test/ssh/']).public_relay_url,
      'wss://relay.example.test/ssh/');
    pass('serve flags parse without a build or browser');
    await liveAssets();
    await pairingCode();
    if (!quick) {
      await hostMode();
      await machineMode();
      await creditMode();
      await liveMode();
      await publicMode();
    }
  }
  console.log(`check-serve-options: ${passed} checks passed`);
} finally {
  for (const child of children) if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
  await rm(temp, {recursive: true, force: true, maxRetries: 5, retryDelay: 100});
}
