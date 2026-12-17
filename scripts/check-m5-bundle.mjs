// The Standard AI Bundle end to end through a self-hosted relay and its reverse connector:
// the real browser harness -> farseed-relay serve -> farseed-relay agent -> a disposable Docker
// sshd reached via the registered connector. The lab uses scripted responses and offline tool
// probes: 0 sat, no internet. Usage: node scripts/check-m5-bundle.mjs (web shell).
import assert from 'node:assert/strict';
import {spawn, spawnSync} from 'node:child_process';
import {createHash, randomBytes, X509Certificate} from 'node:crypto';
import {once} from 'node:events';
import {chmod, mkdtemp, readFile, readdir, rm, stat, writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {createInterface} from 'node:readline';
import {fileURLToPath} from 'node:url';
import {parsePairingCode} from '../www/ui/pairing.js';
import {machineHostKey} from './serve-options.mjs';
import {serveBrowserHarness} from './serve-browser.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const docker = ['--host', 'unix:///var/run/docker.sock'];
const label = 'org.farseed.dev-lab';
const target = 'home-lab:22';
const delivered = 'Delivered (service and TCP checks only)';
// An Ed25519 key that is not the lab's: its fingerprint is the wrong pin.
const otherKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl';

const pass = message => console.log(`PASS ${message}`);

function run(program, args, {input, timeout = 60000, env} = {}) {
  const result = spawnSync(program, args, {cwd: root, input, encoding: 'utf8', timeout, env: env ?? process.env});
  assert.equal(result.status, 0, `${program} ${args[0]} failed (${result.status ?? result.error?.code}): ${result.stderr?.slice(-600)}`);
  return result.stdout.trim();
}

const labContainers = () => run('docker', [...docker, 'ps', '--all', '--filter', `label=${label}=1`, '--format', '{{.Names}}'])
  .split('\n').filter(Boolean).sort();

// A child whose stderr and stdout lines are kept and can be awaited.
function watched(children, program, args, secret) {
  const child = spawn(program, args, {cwd: root, stdio: ['ignore', 'pipe', 'pipe']});
  children.add(child);
  child.lines = [];
  const waiters = new Set();
  for (const stream of [child.stdout, child.stderr]) {
    createInterface({input: stream}).on('line', line => {
      console.log(`  ${args[0]} | ${line.replaceAll(secret, '[redacted]')}`);
      child.lines.push(line);
      for (const waiter of waiters) waiter();
    });
  }
  child.next = (test, limit = 30000) => new Promise((done, fail) => {
    const check = () => {
      const found = child.lines.find(test);
      if (found) { clearTimeout(timer); waiters.delete(check); done(found); }
    };
    const timer = setTimeout(() => { waiters.delete(check); fail(Error(`${args[0]} output did not arrive`)); }, limit);
    waiters.add(check);
    check();
  });
  return child;
}

async function stop(child, children) {
  if (child.exitCode === null && child.signalCode === null) {
    const exited = once(child, 'exit');
    child.kill('SIGTERM');
    const timer = setTimeout(() => child.kill('SIGKILL'), 5000);
    await exited;
    clearTimeout(timer);
  }
  children.delete(child);
}

// Processes still running with the scratch directory on their command line.
async function leftovers(scratch) {
  const found = [];
  for (const pid of (await readdir('/proc')).filter(name => /^\d+$/.test(name) && Number(name) !== process.pid)) {
    try {
      const command = (await readFile(`/proc/${pid}/cmdline`)).toString().replaceAll('\0', ' ');
      if (command.includes(scratch)) found.push(`${pid} ${command.slice(0, 120)}`);
    } catch { /* The process ended while we looked. */ }
  }
  return found;
}

const before = labContainers();
const children = new Set();
const scratch = await mkdtemp(join(process.env.TMPDIR ?? '/tmp', 'm5-bundle-'));
let container;
let page;
let serve;
let harness;
try {
  assert.ok(process.env.CHROME, 'CHROME is not set: enter the web development shell');
  run('cargo', ['build', '--locked', '-p', 'farseed-relay'], {timeout: 900000});
  const relayBinary = join(process.env.CARGO_TARGET_DIR ?? join(root, 'target'), 'debug/farseed-relay');
  const image = run('python3', ['-c', "import importlib.util as u; s=u.spec_from_file_location('lab','scripts/dev-lab.py'); m=u.module_from_spec(s); s.loader.exec_module(m); m.ensure_image(True); print(m.IMAGE)"], {timeout: 900000});

  // The home-lab machine: its sshd is published on loopback for the connector only. The relay has
  // no direct route, so every session has to come through the reverse connector.
  container = `farseed-dev-lab-${randomBytes(6).toString('hex')}`;
  run('docker', [...docker, 'run', '--detach', '--rm', '--init', '--pull', 'never', '--label', `${label}=1`,
    '--name', container, '--publish', '127.0.0.1::22', image]);
  const sshPort = Number(run('docker', [...docker, 'port', container, '22/tcp']).match(/^127\.0\.0\.1:(\d+)$/)[1]);
  const inside = (args, input) => run('docker', [...docker, 'exec', '-i', container, ...args], {input});
  for (let tries = 0; spawnSync('docker', [...docker, 'exec', container, 'test', '-s', '/run/dev-lab/host_key.pub']).status !== 0; tries++) {
    assert.ok(tries < 100, 'the lab did not create its host key');
    await new Promise(done => setTimeout(done, 100));
  }
  const hostKey = inside(['cat', '/run/dev-lab/host_key.pub']).split(' ').slice(0, 2).join(' ');

  // The relay's certificate, its pin for the browser, and the connector's key.
  const cert = join(scratch, 'relay-cert.pem'), key = join(scratch, 'relay-key.pem');
  run('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1',
    '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1', '-addext', 'basicConstraints=critical,CA:FALSE',
    '-addext', 'keyUsage=critical,digitalSignature', '-addext', 'extendedKeyUsage=serverAuth', '-keyout', key, '-out', cert]);
  const relayPin = createHash('sha256').update(new X509Certificate(await readFile(cert)).publicKey.export({type: 'spki', format: 'der'}))
    .digest('base64');
  const agentKey = join(scratch, 'agent.key');
  const agentPublic = run(relayBinary, ['keygen', '--out', agentKey]);
  assert.match(agentPublic, /^[0-9a-f]{64}$/);
  assert.equal((await stat(agentKey)).mode & 0o777, 0o600);
  const secret = (await readFile(agentKey, 'utf8')).trim();
  assert.equal(secret.length, 64, 'keygen wrote a secret');
  await chmod(agentKey, 0o640);
  const modeRefusal = spawnSync(relayBinary, ['pubkey', '--key-file', agentKey], {encoding: 'utf8', timeout: 5000});
  assert.equal(modeRefusal.status, 2, 'group-readable connector keys are refused');
  assert.ok(modeRefusal.stderr.includes('owner-only permissions') && !modeRefusal.stderr.includes(secret));
  await chmod(agentKey, 0o600);
  const pairCode = (...args) => inside(['sh', '-s', '--', '--host', 'home-lab', '--port', '22', '--user', 'farseed',
    '--host-key', '/run/dev-lab/host_key.pub', ...args], pairingScript);
  const pairingScript = await readFile(join(root, 'scripts/pair-machine.sh'));

  process.env.TAU_DEV_LAB = '1';
  process.env.TAU_DEV_LAB_BUNDLE = '1';
  harness = serveBrowserHarness(root, scratch, children);
  serve = await harness.startServe(['--machine-ssh', `127.0.0.1:${sshPort}`, '--machine-host-key', hostKey, '--machine-user', 'farseed']);
  page = await harness.browserFor({...serve, pins: [...serve.pins, relayPin]}, join(scratch, 'profile'), {captureIssues: true});
  const wait = (expression, what, limit = 90000) => page.wait(expression, limit).catch(() => { throw Error(what); });
  const taskFor = (machine, prefix) => `reports.at(-1)?.tasks?.find(t=>t.machine===${JSON.stringify(machine)} && t.goal?.startsWith(${JSON.stringify(prefix)}))`;
  const done = (machine, prefix) => {
    const task = taskFor(machine, prefix);
    return wait(`(${task})?.status === 'complete' && (${task})`, `Task did not complete: ${prefix}`, 180000);
  };
  const card = machine => `#tau-poc-targets [data-work-machine="${machine}"]`;
  const end = async task => {
    await page.tap(`[data-task="${task.id}"] [data-end-session]`);
    await wait(`!reports.at(-1)?.sessions?.some(s=>s.identity===${JSON.stringify(task.start_session)} && s.session_state!=='ended')`,
      'The work session stayed open');
  };
  const pair = async (code, machine, relayUrl) => {
    await page.screen('pair-connect');
    const observed = await page.invoke((code, name) => {
      const field = document.querySelector('#tau-poc-pairing-code');
      field.value = code;
      field.dispatchEvent(new Event('input', {bubbles: true}));
      document.querySelector('#tau-poc-machine').value = name;
      document.querySelector('#tau-poc-elevation').value = 'sudo -n';
      return document.querySelector('#tau-poc-relay').value;
    }, code, machine);
    if (relayUrl) assert.equal(observed, relayUrl, 'the pairing code fills the relay field');
    await page.tap('#m4-pair-next');
    await page.screen('pair-confirm');
    await page.tap('[name=poc-audience][value=no]');
    await page.tap('#tau-poc-approve-existing');
    await page.tap('#tau-poc-approve-access');
    await page.tap('#tau-poc-target-form button[type=submit]');
    await wait(`reports.at(-1)?.poc_targets?.some(t=>t.machine===${JSON.stringify(machine)})`, `${machine} was not saved`);
    await page.screen('pair-goal');
  };
  // Starts work and approves the requirements card when it comes, until `settled` holds.
  const startUntil = async (machine, settled, what) => {
    await page.tap(card(machine) + ' [data-m2-start]');
    const deadline = Date.now() + 180000;
    while (!(await page.evaluate(settled))) {
      assert.ok(Date.now() < deadline, what);
      if (await page.evaluate("Boolean(document.querySelector('[data-requirements-decision=approve]')?.checkVisibility())")) {
        await page.click('[data-requirements-decision=approve]');
      }
      await new Promise(resolve => setTimeout(resolve, 250));
    }
  };

  await page.call('Emulation.setDeviceMetricsOverride', {width: 390, height: 844, deviceScaleFactor: 1, mobile: true}, page.sessionId);
  await page.call('Page.navigate', {url: serve.addresses.page + '/'}, page.sessionId);
  await wait("reports.at(-1)?.store_state==='none'", 'Vault did not load');
  await page.invoke(() => {
    document.querySelector('#tau-passphrase').value = document.querySelector('#tau-confirm').value = 'bundle relay lab vault';
  });
  await page.tap('#tau-create');
  await page.tap('#tau-seed-backup-answer');
  await page.tap('#tau-seed-backup-skip');
  await page.screen('home');
  // The relay key is vault-wide. A saved enrollment exposes its public half without any SSH work.
  await page.tap('#m2-existing');
  await pair(pairCode(), 'relay-enrollment');
  await page.tap('#m4-pair-goal-next');
  await page.screen('ai-credit');
  await page.invoke((url, value) => {
    document.querySelector('#tau-poc-endpoint').value = url;
    document.querySelector('#tau-poc-model').value = 'fixture-a';
    document.querySelector('#tau-poc-key').value = value;
    document.querySelector('#tau-poc-inference-form').requestSubmit();
  }, serve.settings.chat_endpoint, serve.inference);
  await wait('reports.at(-1)?.poc_configuration?.key_set', 'Fixture connection not ready');
  await page.screen('installing');
  await page.tap(card('relay-enrollment') + ' [data-m4-public-keys]');
  const relayKeys = await wait("reports.at(-1)?.poc_keys?.machine==='relay-enrollment' && reports.at(-1).poc_keys",
    'No public relay key');

  const config = join(scratch, 'relay.toml');
  await writeFile(config, `url = "wss://127.0.0.1:0/"\nlisten = "127.0.0.1:0"\ntls_cert = "${cert}"\ntls_key = "${key}"\n` +
    `[[client]]\npubkey = "${relayKeys.relay_pubkey}"\ndestinations = ["${target}"]\n` +
    `[[agent]]\npubkey = "${agentPublic}"\ntargets = ["${target}"]\n`);
  const relay = watched(children, relayBinary, ['serve', '--config', config], secret);
  const listening = /^farseed-relay: listening on (127\.0\.0\.1:[1-9]\d{0,4}) for (wss:\/\/\1\/)$/;
  const [, , relayUrl] = listening.exec(await relay.next(line => listening.test(line)));
  const agent = watched(children, relayBinary, ['agent', '--relay', relayUrl, '--key-file', agentKey, '--target', target,
    '--local', `127.0.0.1:${sshPort}`, '--ca-file', cert], secret);
  await relay.next(line => line.includes(`holds ${target}`), 60000);

  const pairing = pairCode('--relay', relayUrl);
  const expected = parsePairingCode(pairing);
  assert.deepEqual(expected, {host: 'home-lab', port: 22, user: 'farseed', pin: machineHostKey(hostKey).fingerprint_sha256, relay: relayUrl});
  const wrongPairing = 'farseed-pair-v1:' + Buffer.from(JSON.stringify({...expected, pin: machineHostKey(otherKey).fingerprint_sha256}))
    .toString('base64url');
  await page.tap('#m4-back');
  await page.screen('home');
  await page.tap('#m4-add');
  await page.tap('#m2-existing');
  await pair(pairing, 'machine-a', relayUrl);
  await page.tap('#m4-pair-goal-next');
  await page.screen('installing');
  await page.tap(card('machine-a') + ' [data-m4-public-keys]');
  const keys = await wait("reports.at(-1)?.poc_keys?.machine==='machine-a' && reports.at(-1).poc_keys", 'No public keys for machine-a');
  assert.equal(keys.relay_pubkey, relayKeys.relay_pubkey);
  inside(['/usr/local/bin/lab-control', 'install-key'], keys.authorized_keys + '\n');

  pass('the connector registered home-lab:22 with its own key; the relay has no direct route');

  await startUntil('machine-a', `(${taskFor('machine-a', 'Install and configure these selected tools')})?.status === 'complete'`,
    'The bundle install did not complete');
  const installed = await done('machine-a', 'Install and configure these selected tools');
  assert.equal(installed.verdict, delivered, installed.pause_reason);
  for (const command of ['hermes', 'openclaw', 'claude', 'codex', 'agy']) {
    assert.match(inside([command, '--version']), /offline lab probe/);
  }
  for (const service of ['hermes', 'openclaw']) assert.equal(inside(['systemctl', 'is-active', `${service}.service`]), 'active');
  await page.screen('ready');
  const chips = await page.evaluate("[...document.querySelectorAll('#m4-verified-tools li')].map(li => li.textContent)");
  assert.deepEqual(chips, ['Hermes', 'OpenClaw', 'Claude Code', 'Codex', 'Antigravity']);
  await end(installed);
  await page.tap('#m4-open-server');
  await page.screen('machine-detail');
  const status = () => page.evaluate("Object.fromEntries([...document.querySelectorAll('#m2-machine-tools li')].map(li => [li.dataset.tool, li.dataset.verified]))");
  assert.deepEqual(await status(), {hermes: 'service', openclaw: 'service', 'claude-code': 'cli', codex: 'cli', antigravity: 'cli'});
  assert.ok(relay.lines.some(line => line.includes(`to ${target} via reverse`)) && !relay.lines.some(line => line.includes('via direct')));
  pass('the bundle installed over the reverse relay and machine-detail shows each tool verified by service or version check');

  for (const [fault, question] of [['break-config', /names an invalid model/], ['break-service', /hermes\.service is stopped/]]) {
    run('scripts/dev-lab.sh', ['fault', container, fault, 'hermes']);
    assert.notEqual(spawnSync('docker', [...docker, 'exec', container, 'systemctl', 'is-active', 'hermes.service']).status, 0);
    await page.screen('machine-detail');
    const repairs = `reports.at(-1)?.tasks?.filter(t=>t.machine==='machine-a' && t.goal?.startsWith('Diagnose broken'))`;
    const previous = await page.evaluate(`(${repairs} ?? []).map(t => t.id)`);
    await page.tap('[data-maintenance=repair]');
    await page.screen('installing');
    const approve = '[data-operator-choice][data-choice="Approve repair"]';
    await startUntil('machine-a', `document.querySelector(${JSON.stringify(approve)})?.checkVisibility()`, `${fault}: no repair approval`);
    assert.match(await page.evaluate("document.querySelector('[data-operator-question]').textContent"), question);
    assert.notEqual(spawnSync('docker', [...docker, 'exec', container, 'systemctl', 'is-active', 'hermes.service']).status, 0,
      'nothing changed before the approval');
    await page.tap(approve);
    const repaired = await wait(`(${repairs})?.find(t => !${JSON.stringify(previous)}.includes(t.id) && t.status === 'complete')`,
      `${fault}: the repair did not complete`, 180000);
    assert.equal(repaired.verdict, delivered, repaired.pause_reason);
    assert.equal(inside(['systemctl', 'is-active', 'hermes.service']), 'active');
    assert.equal(inside(['cat', '/home/farseed/.hermes/config.yaml']), 'model: farseed-lab');
    await page.screen('ready');
    await end(repaired);
    await page.tap('#m4-open-server');
    await page.screen('machine-detail');
    assert.equal((await status()).hermes, 'service');
    pass(`${fault} on hermes was diagnosed, approved, repaired and verified over the reverse relay`);
  }
  assert.equal(inside(['sh', '-c', 'cat /home/farseed/.hermes/config.yaml.before-repair.*']), 'model: invalid', 'the repair kept a backup');

  // A pairing code whose pin is not the machine's key: the page refuses the presented key.
  const logins = () => {
    const logs = spawnSync('docker', [...docker, 'logs', container], {encoding: 'utf8', timeout: 30000});
    assert.equal(logs.status, 0, 'reading the disposable sshd logs');
    return (logs.stdout + logs.stderr).split('\n').filter(line => line.includes('Accepted publickey')).length;
  };
  const loginsBefore = logins();
  assert.ok(loginsBefore > 0, 'the sshd logs show the earlier authenticated connections');
  await page.tap('#m4-back');
  await page.screen('home');
  await page.tap('#m4-add');
  await page.tap('#m2-existing');
  await pair(wrongPairing, 'machine-pin', relayUrl);
  await page.tap('#m4-pair-goal-next');
  await page.screen('installing');
  const pinned = taskFor('machine-pin', 'Install and configure these selected tools');
  await startUntil('machine-pin', `(${pinned})?.pause_reason?.includes('host-key')`, 'The mismatched pin was not refused');
  const refused = await page.evaluate(pinned);
  assert.equal(refused.verdict ?? null, null);
  const ran = refused.completed.filter(([, tool, outcome]) => tool.name === 'exec' && Number.isInteger(outcome?.content?.exit_status));
  assert.deepEqual(ran, [], 'no command ran on a mismatched key');
  assert.equal(logins(), loginsBefore, 'the machine accepted no login for the mismatched pin');
  pass('a mismatched Ed25519 pin was refused through the relay before any command (no TOFU)');

  assert.deepEqual(page.issues, [], 'no console, CSP, browser or uncaught page errors');
  await page.close();
  page = undefined;
  const final = await harness.stopServe(serve);
  serve = undefined;
  assert.equal(final.code, 130);
  assert.equal(final.status?.relay_dials?.length ?? 0, 0, 'the fixture relay was never used');
  await stop(agent, children);
  await stop(relay, children);
  assert.ok(![...relay.lines, ...agent.lines].some(line => line.includes(secret)), 'the connector secret is never logged');
} finally {
  try {
    if (page) await page.close().catch(() => {});
    if (serve) await harness.stopServe(serve).catch(() => {});
    for (const child of children) await stop(child, children);
  } finally {
    if (container) spawnSync('docker', [...docker, 'rm', '--force', container], {encoding: 'utf8', timeout: 30000});
    const remaining = await leftovers(scratch);
    await rm(scratch, {recursive: true, force: true, maxRetries: 5});
    assert.deepEqual(labContainers(), before, 'disposable containers were left behind');
    assert.deepEqual(remaining, [], 'child processes were left behind');
  }
}
pass('no containers or child processes were left behind (0 sat)');
