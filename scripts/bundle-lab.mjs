// What the bundle checks share: disposable Docker machines, a local farseed-relay with reverse
// connectors, the page in headless Chrome, and a teardown that runs on success, failure and signals.
import assert from 'node:assert/strict';
import {spawn, spawnSync} from 'node:child_process';
import {createHash, randomBytes, X509Certificate} from 'node:crypto';
import {once} from 'node:events';
import {accessSync, constants} from 'node:fs';
import {mkdtemp, readFile, readdir, rm, stat, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {delimiter, join, resolve} from 'node:path';
import {createInterface} from 'node:readline';
import {fileURLToPath} from 'node:url';
import {saveGuidedPoint, screenProblems, serveBrowserHarness} from './serve-browser.mjs';

export const root = fileURLToPath(new URL('..', import.meta.url));
export const docker = ['--host', 'unix:///var/run/docker.sock'];
export const delivered = 'Delivered (service and TCP checks only)';
const label = 'org.farseed.dev-lab';
// How a machine starts: it turns itself off when the lab holding its input is gone. A lab that is
// killed runs no teardown, so its machines cannot depend on one. The same as HOLD in dev-lab.py.
const hold = 'exec 3<&0; (cat <&3 >/dev/null; kill 1) & exec 3<&- </dev/null /usr/local/bin/lab-control boot';
const passphrase = 'bundle relay lab vault';

// Match the complete audit record, including the full client identity and timestamps.
export function relaySession(line, kind, client, target, route) {
  const record = /^farseed-relay: session (start|end) client=([a-f0-9]{64}) target=(\S+) route=(direct|reverse) start=(\d+)(?: end=(\d+) up=(\d+) down=(\d+))?$/.exec(line);
  if (!record) return false;
  const [, phase, key, destination, via, start, end, up, down] = record;
  return phase === kind && key === client && destination === target && via === route &&
    Number(start) > 0 && (kind === 'start' ? end === undefined :
      Number(end) >= Number(start) && Number(up) > 0 && Number(down) > 0);
}

export const pass = message => console.log(`PASS ${message} [${Math.round(performance.now() / 1000)}s]`);

export function run(program, args, {input, timeout = 60000} = {}) {
  const result = spawnSync(program, args, {cwd: root, input, encoding: 'utf8', timeout});
  assert.equal(result.status, 0, `${program} ${args[0]} failed (${result.status ?? result.error?.code}): ${result.stderr?.slice(-600)}`);
  return result.stdout.trim();
}

// CHROME, as the web shell and CI set it, or an installed Chrome or Chromium.
function chrome() {
  if (process.env.CHROME) return process.env.CHROME;
  for (const name of ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser']) {
    for (const directory of (process.env.PATH ?? '').split(delimiter).filter(Boolean)) {
      const path = join(directory, name);
      try { accessSync(path, constants.X_OK); return path; } catch { /* Not in this directory. */ }
    }
  }
  throw Error('CHROME is not set and no Chrome is installed: enter the web development shell');
}

export function relayBinary() {
  run('cargo', ['build', '--locked', '-p', 'farseed-relay'], {timeout: 900000});
  return resolve(root, process.env.CARGO_TARGET_DIR ?? 'target', 'debug/farseed-relay');
}

// The image for a distribution, built when it is missing.
const image = distro => run('scripts/dev-lab.sh', ['prepare', '--distro', distro], {timeout: 900000});

// A child whose stderr and stdout lines are kept and can be awaited.
function watched(children, program, args, secrets) {
  const child = spawn(program, args, {cwd: root, stdio: ['ignore', 'pipe', 'pipe']});
  children.add(child);
  child.lines = [];
  const waiters = new Set();
  let stopped;
  const onStop = error => {
    stopped = error;
    for (const waiter of waiters) waiter();
  };
  child.once('error', onStop);
  child.once('exit', (status, signal) => onStop(Error(`${args[0]} exited (${status ?? signal})`)));
  for (const stream of [child.stdout, child.stderr]) {
    createInterface({input: stream}).on('line', line => {
      const safe = secrets.reduce((output, secret) => output.replaceAll(secret, '[redacted]'), line);
      console.log(`  ${args[0]} | ${safe}`);
      child.lines.push(line);
      for (const waiter of waiters) waiter();
    });
  }
  child.next = (test, limit = 30000) => new Promise((done, fail) => {
    const check = () => {
      const found = child.lines.find(test);
      if (found) { clearTimeout(timer); waiters.delete(check); done(found); }
      else if (stopped) { clearTimeout(timer); waiters.delete(check); fail(stopped); }
    };
    const timer = setTimeout(() => { waiters.delete(check); fail(Error(`${args[0]} output did not arrive`)); }, limit);
    waiters.add(check);
    check();
  });
  return child;
}

async function stopChild(child, children) {
  if (child.pid && child.exitCode === null && child.signalCode === null) {
    const exited = once(child, 'exit');
    child.kill('SIGTERM');
    // The fixture runner can spend five seconds stopping its own children before reaping them.
    const timer = setTimeout(() => child.kill('SIGKILL'), 10000);
    try { await exited; } finally { clearTimeout(timer); }
  }
  children.delete(child);
}

// Processes still running with the scratch directory on their command line. A browser's helpers end a
// moment after the browser itself, so only what is still there after five seconds was left behind.
export async function leftovers(scratch) {
  for (const deadline = performance.now() + 5000; ;) {
    const found = [];
    for (const pid of (await readdir('/proc')).filter(name => /^\d+$/.test(name) && Number(name) !== process.pid)) {
      try {
        const command = (await readFile(`/proc/${pid}/cmdline`)).toString().replaceAll('\0', ' ');
        if (command.includes(scratch)) found.push(pid);
      } catch { /* The process ended while we looked. */ }
    }
    if (!found.length || performance.now() > deadline) return found;
    await new Promise(resolve => setTimeout(resolve, 50));
  }
}

// Runs `body` with a lab of its own and releases everything the lab started, whatever happens.
export async function withBundleLab(name, body) {
  process.env.CHROME = chrome();
  const ownLabel = `${label}.run=${randomBytes(6).toString('hex')}`;
  const containers = () => run('docker', [...docker, 'ps', '--all', '--quiet', '--filter', `label=${ownLabel}`]).split('\n').filter(Boolean);
  const children = new Set();
  const scratch = await mkdtemp(join(process.env.TMPDIR ?? tmpdir(), `${name}-`));
  let cleanup;
  const checkActive = () => assert.ok(!cleanup, 'the lab is shutting down');
  const close = () => cleanup ??= (async () => {
    try {
      try {
        await Promise.all([...children].map(child => stopChild(child, children)));
      } finally {
        const found = containers();
        if (found.length) spawnSync('docker', [...docker, 'rm', '--force', ...found], {timeout: 60000});
        assert.deepEqual(containers(), [], 'disposable containers were left behind');
        assert.deepEqual(await leftovers(scratch), [], 'child processes were left behind');
      }
    } finally {
      await rm(scratch, {recursive: true, force: true, maxRetries: 5});
    }
    pass('no containers or child processes were left behind (0 sat)');
  })();
  const interrupted = signal => {
    close().then(() => process.exit(signal === 'SIGINT' ? 130 : 143), error => {
      console.error(error);
      process.exit(1);
    });
  };
  for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, interrupted);
  try {
    await body(createLab(scratch, children, ownLabel, checkActive));
  } finally {
    try { await close(); } finally {
      for (const signal of ['SIGINT', 'SIGTERM']) process.off(signal, interrupted);
    }
  }
}

// Runs this check's own teardown case, `--fail` or `--interrupt`, when its command line names one:
// `start` leaves a lab running, which then fails or is interrupted.
export async function teardownCase(name, start) {
  const mode = process.argv[2];
  if (mode === '--fail' || mode === '--interrupt') {
    await withBundleLab(name, async lab => {
      await start(lab);
      if (mode === '--fail') throw Error('deliberate failure with the lab running');
      process.kill(process.pid, 'SIGTERM');
      await new Promise(() => {});
    });
  }
  assert.equal(process.argv.length, 2, `Usage: node ${process.argv[1]}`);
}

// Runs `script` in each teardown case and checks that it removed everything it started.
// Forward a signal to nested checks and let them close their browser or lab before exiting.
export async function runCheck(script, args, timeout) {
  const child = spawn(process.execPath, [script, ...args], {cwd: root, stdio: ['ignore', 'pipe', 'pipe']});
  let stdout = '', stderr = '', signal;
  child.stdout.setEncoding('utf8').on('data', chunk => { stdout += chunk; });
  child.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk; });
  const interrupt = received => {
    signal ??= received;
    child.kill(received);
  };
  const signals = ['SIGINT', 'SIGTERM'];
  for (const name of signals) process.on(name, interrupt);
  const timer = setTimeout(() => interrupt('SIGTERM'), timeout);
  try {
    const [status] = await once(child, 'close');
    if (signal) process.exit(signal === 'SIGINT' ? 130 : 143);
    return {status, stdout, stderr};
  } finally {
    clearTimeout(timer);
    for (const name of signals) process.off(name, interrupt);
  }
}

export async function checkTeardowns(script) {
  for (const [mode, status] of [['--fail', 1], ['--interrupt', 143]]) {
    const result = await runCheck(fileURLToPath(script), [mode], 300000);
    assert.equal(result.status, status, result.stderr);
    assert.match(result.stdout, /PASS no containers or child processes were left behind/, result.stderr);
    if (mode === '--fail') assert.match(result.stderr, /deliberate failure with the lab running/);
  }
  pass('failed and interrupted labs also remove their containers and child processes');
}

function createLab(scratch, children, ownLabel, checkActive) {
  const harness = serveBrowserHarness(root, scratch, children);
  let serve;
  let page;
  let relayPin;
  let keyTests = 0;
  const cert = join(scratch, 'relay-cert.pem'), key = join(scratch, 'relay-key.pem');
  const wait = (expression, what, limit = 90000) => page.wait(expression, limit).catch(() => { throw Error(what); });
  const taskFor = (machine, prefix) => `reports.at(-1)?.tasks?.find(t=>t.machine===${JSON.stringify(machine)} && t.goal?.startsWith(${JSON.stringify(prefix)}))`;
  const card = machine => `#tau-poc-targets [data-work-machine="${machine}"]`;

  // A machine whose sshd is published on loopback for its connector only. The relay has no direct
  // route, so every session has to come through the reverse connector.
  // `hostname` is the name the pairing command finds for itself.
  async function machine(distro = 'debian', {hostname} = {}) {
    checkActive();
    const container = `farseed-dev-lab-${randomBytes(6).toString('hex')}`;
    const attempt = (...args) => spawnSync('docker', [...docker, 'exec', container, ...args], {encoding: 'utf8', timeout: 60000});
    const holder = spawn('docker', [...docker, 'run', '--interactive', '--sig-proxy=false', '--rm', '--init', '--pull', 'never', '--label', `${label}=1`, '--label', ownLabel,
      '--dns', '127.0.0.1', '--name', container, ...(hostname ? ['--hostname', hostname] : []), '--publish', '127.0.0.1::22',
      '--entrypoint', 'sh', image(distro), '-c', hold], {stdio: ['pipe', 'ignore', 'pipe'], detached: true});
    let said = '';
    holder.stderr.on('data', data => { said = (said + data).slice(-2000); });
    let sshPort;
    for (let tries = 0; !sshPort; tries++) {
      try {
        assert.ok(holder.exitCode === null && tries < 300, `the lab machine did not start: ${said}`);
        await new Promise(done => setTimeout(done, 100));
        checkActive();
      } catch (error) { holder.stdin.end(); throw error; }
      const port = spawnSync('docker', [...docker, 'port', container, '22/tcp'], {encoding: 'utf8', timeout: 60000});
      sshPort = Number(/^127\.0\.0\.1:(\d+)$/m.exec(port.stdout)?.[1]);
    }
    for (let tries = 0; attempt('test', '-s', '/run/dev-lab/host_key.pub').status !== 0; tries++) {
      assert.ok(tries < 100, 'the lab did not create its host key');
      await new Promise(done => setTimeout(done, 100));
    }
    const inside = (args, input) => run('docker', [...docker, 'exec', '-i', container, ...args], {input});
    const hostKey = inside(['cat', '/run/dev-lab/host_key.pub']).split(' ').slice(0, 2).join(' ');
    // A server's public host key is readable by its logins, who run the pairing command.
    inside(['chmod', '755', '/run/dev-lab']);
    const pairingScript = await readFile(join(root, 'scripts/pair-machine.sh'));
    // As the person runs it: in the login's own shell, with the public host key this lab publishes.
    const pair = (...args) => run('docker', [...docker, 'exec', '-i', '--user', 'farseed', '--env', 'HOME=/home/farseed', container,
      'sh', '-s', '--', '--host-key', '/run/dev-lab/host_key.pub', ...args], {input: pairingScript});
    return {
      container, sshPort, hostKey, inside, attempt,
      // The machine is switched off: its container is gone and its connector finds nothing to reach.
      stop: () => run('docker', [...docker, 'stop', '--time', '1', container]),
      fault: (kind, tool) => run('scripts/dev-lab.sh', ['fault', container, kind, tool]),
      pairCode: (host, ...args) => pair('--host', host, '--port', '22', ...args),
      pairBehindNat: (relay, target, ...args) => pair('--relay', relay, '--target', target, ...args),
    };
  }

  // The relay's certificate and its pin for the browser. `untrusted` makes another one, which the
  // browser was never told to trust, and returns its files.
  async function certificate(untrusted) {
    const files = untrusted ? {cert: join(scratch, 'untrusted-cert.pem'), key: join(scratch, 'untrusted-key.pem')} : {cert, key};
    run('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1',
      '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1', '-addext', 'basicConstraints=critical,CA:FALSE',
      '-addext', 'keyUsage=critical,digitalSignature', '-addext', 'extendedKeyUsage=serverAuth', '-keyout', files.key, '-out', files.cert]);
    if (untrusted) return files;
    relayPin = createHash('sha256').update(new X509Certificate(await readFile(cert)).publicKey.export({type: 'spki', format: 'der'}))
      .digest('base64');
  }

  // A connector's key: {file, pubkey, secret}. The secret is only for checking it is never logged.
  async function connectorKey(binary, name = 'agent') {
    const file = join(scratch, `${name}.key`);
    const pubkey = run(binary, ['keygen', '--out', file]);
    assert.match(pubkey, /^[0-9a-f]{64}$/);
    assert.equal((await stat(file)).mode & 0o777, 0o600);
    const secret = (await readFile(file, 'utf8')).trim();
    assert.equal(secret.length, 64, 'keygen wrote a secret');
    return {file, pubkey, secret};
  }

  // The relay for one client key and one connector per {target, sshPort, key}, once each holds its target.
  // A route marked `direct` is dialled by the relay itself at its sshPort, read again at each start.
  // A restart keeps the relay's address, and waits for connectors that are still running to return.
  async function startRelay(binary, firstClient, routes) {
    let clientKey = firstClient;
    const list = JSON.stringify(routes.map(route => route.target));
    const config = join(scratch, 'relay.toml');
    const secrets = routes.filter(route => !route.direct).map(route => route.key.secret);
    const started = [];
    const watch = args => {
      checkActive();
      const child = watched(children, binary, args, secrets);
      started.push(child);
      return child;
    };
    const holds = (relay, target) => relay.next(line => line.includes(`holds ${target}`), 60000);
    // `change` alters one start: {client, destinations, announce (the URL the relay says it is), sessions,
    // tls: {cert, key} instead of the certificate the browser trusts}.
    async function serve(address, change = {}) {
      const tls = change.tls ?? {cert, key};
      await writeFile(config, `url = "${change.announce ?? `wss://${address}/`}"\nlisten = "${address}"\ntls_cert = "${tls.cert}"\ntls_key = "${tls.key}"\n` +
        (change.sessions ? `max_sessions_per_client = ${change.sessions}\n` : '') +
        `[[client]]\npubkey = "${change.client ?? clientKey}"\ndestinations = ${change.destinations ? JSON.stringify(change.destinations) : list}\n` +
        routes.map(route => route.direct ? `[[direct]]\ntarget = "${route.target}"\naddress = "127.0.0.1:${route.sshPort}"\n`
          : `[[agent]]\npubkey = "${route.key.pubkey}"\ntargets = ["${route.target}"]\n`).join(''));
      run(binary, ['check-config', '--config', config]);
      const relay = watch(['serve', '--config', config]);
      const listeningAt = /^farseed-relay: listening on (127\.0\.0\.1:[1-9]\d{0,4}) for (wss:\/\/\1\/)$/;
      const listening = change.announce ? /^farseed-relay: listening on (127\.0\.0\.1:[1-9]\d{0,4}) for (wss:\/\/\S+)$/ : listeningAt;
      const [, , url] = listening.exec(await relay.next(line => listening.test(line)));
      return {relay, url};
    }
    const first = await serve('127.0.0.1:0');
    const lab = {url: first.url, relay: first.relay, agents: []};
    lab.startAgent = async ({target, sshPort, key: agentKey}) => {
      const agent = watch(['agent', '--relay', lab.url, '--key-file', agentKey.file, '--target', target,
        '--local', `127.0.0.1:${sshPort}`, '--ca-file', cert]);
      agent.target = target;
      lab.agents.push(agent);
      await holds(lab.relay, target);
    };
    // The connector for `target`, or the newest one.
    lab.stopAgent = async target => {
      const index = target ? lab.agents.findIndex(agent => agent.target === target) : lab.agents.length - 1;
      assert.ok(index >= 0, `no connector holds ${target}`);
      await stopChild(lab.agents.splice(index, 1)[0], children);
    };
    lab.stopRelay = () => stopChild(lab.relay, children);
    // The phone's key, once the page shows it: the next start lets that phone through.
    lab.setClient = key => { clientKey = key; };
    lab.restartRelay = async (onListening = () => {}, change = {}) => {
      const {relay, url} = await serve(new URL(lab.url).host, change);
      if (!change.announce) assert.equal(url, lab.url, 'the restarted relay kept its address');
      lab.relay = relay;
      onListening();
      const running = new Set(lab.agents.map(agent => agent.target));
      for (const {target} of routes) if (running.has(target)) await holds(relay, target);
    };
    lab.stop = async () => {
      for (const child of started.reverse()) await stopChild(child, children);
      const lines = started.flatMap(child => child.lines);
      assert.ok(!secrets.some(secret => lines.some(line => line.includes(secret))), 'a connector secret is never logged');
    };
    for (const route of routes) if (!route.direct) await lab.startAgent(route);
    return lab;
  }

  // The page on a phone-sized screen with a new vault, left on the connect screen, whose relay entry
  // shows the vault-wide relay key before anything is saved. `replies` names the scripted model.
  // With `gate`, the new vault's AI gate is left by its "I already have a server" link; `serve`
  // adds fixture options. `waited` is the time from opening the page to a pairing command shown.
  async function openPage(lab, replies, {gate = false, serve: serveArgs = []} = {}) {
    checkActive();
    process.env.TAU_DEV_LAB = '1';
    process.env.TAU_DEV_LAB_BUNDLE = replies;
    serve = await harness.startServe(['--machine-ssh', `127.0.0.1:${lab.sshPort}`, '--machine-host-key', lab.hostKey, '--machine-user', 'farseed', ...serveArgs]);
    checkActive();
    page = await harness.browserFor({...serve, pins: [...serve.pins, relayPin]}, join(scratch, 'profile'), {captureIssues: true});
    await page.call('Emulation.setDeviceMetricsOverride', {width: 390, height: 844, deviceScaleFactor: 1, mobile: true}, page.sessionId);
    const opened = performance.now();
    await page.call('Page.navigate', {url: serve.addresses.page + '/'}, page.sessionId);
    await wait("reports.at(-1)?.store_state==='none'", 'Vault did not load');
    await page.invoke(value => {
      document.querySelector('#tau-passphrase').value = document.querySelector('#tau-confirm').value = value;
    }, passphrase);
    await page.tap('#tau-create');
    await page.tap('#tau-seed-backup-answer');
    await page.tap('#tau-seed-backup-skip');
    // A new vault opens on the AI gate; the lab starts from the step-by-step screens.
    await page.screen('ai-gate');
    if (gate) await page.tap('#v1-have-server');
    else {
      await page.tap('#v1-typed');
      await page.screen('home');
      await page.tap('#m2-existing');
    }
    await deviceLine();
    const waited = performance.now() - opened;
    const relay_pubkey = await page.evaluate("document.querySelector('#m13-relay-entry').textContent.match(/pubkey = \"([0-9a-f]{64})\"/)?.[1]");
    assert.match(relay_pubkey ?? '', /^[0-9a-f]{64}$/, 'the connect screen shows this phone’s relay key');
    return {page, keys: {relay_pubkey}, waited};
  }

  // The tagged authorized_keys line the pairing command on the connect screen carries.
  async function deviceLine() {
    await page.screen('pair-connect');
    return wait("document.querySelector('#m2-pair-command').textContent.match(/--authorize '([^']+)'/)?.[1]", 'The pairing command holds no key');
  }

  // The operator's own inference key, which a lock or a reload clears: from the AI gate's own
  // endpoint choice (one test turn) or the work's own key form, on to the work.
  async function enterInferenceKey() {
    await wait("['ai-gate', 'ai-credit'].includes(document.body.dataset.screen)", 'No inference step before the work');
    if (await page.evaluate("document.body.dataset.screen === 'ai-gate'")) {
      await page.tap('#v1-choose-own');
      await page.screen('ai-own');
      keyTests++;
    }
    await sendInferenceKey();
    await page.screen('installing');
  }

  async function sendInferenceKey() {
    await page.invoke((url, value) => {
      document.querySelector('#tau-poc-endpoint').value = url;
      document.querySelector('#tau-poc-model').value = 'fixture-a';
      document.querySelector('#tau-poc-key').value = value;
      document.querySelector('#tau-poc-inference-form').requestSubmit();
    }, serve.settings.chat_endpoint, serve.inference);
    await wait('reports.at(-1)?.poc_configuration?.key_set', 'Fixture connection not ready');
  }

  async function publicKeys(machine) {
    await page.tap(card(machine) + ' [data-m4-public-keys]');
    return wait(`reports.at(-1)?.poc_keys?.machine===${JSON.stringify(machine)} && reports.at(-1).poc_keys`, `No public keys for ${machine}`);
  }

  // Pairs from the connect screen: `code` is a pairing code, or a function that runs the pairing
  // command with this phone's line and returns its code. Leaves the confirm screen ready to send.
  async function confirm(code, machine, relayUrl) {
    const line = await deviceLine();
    const value = typeof code === 'function' ? code(line) : code;
    const observed = await page.invoke(value => {
      const field = document.querySelector('#tau-poc-pairing-code');
      field.value = value;
      field.dispatchEvent(new Event('input', {bubbles: true}));
      return document.querySelector('#tau-poc-relay').value;
    }, value);
    if (relayUrl) assert.equal(observed, relayUrl, 'the pairing code fills the relay field');
    // A code whose command added the key moves on by itself; an older code asks for the access.
    if (typeof code !== 'function') {
      await page.invoke(() => { document.querySelector('#tau-poc-elevation').value = 'sudo -n'; });
      await page.tap('#m4-pair-next');
    }
    await page.screen('pair-confirm');
    await page.invoke(name => { document.querySelector('#tau-poc-machine').value = name; }, machine);
    await page.tap('#tau-poc-approve-existing');
    await page.tap('#tau-poc-approve-access');
  }

  // Connects and saves: the page signs in once before the server is saved.
  async function pair(code, machine, relayUrl) {
    await confirm(code, machine, relayUrl);
    await page.tap('#m13-connect');
    await wait(`reports.at(-1)?.poc_targets?.some(t=>t.machine===${JSON.stringify(machine)})`, `${machine} was not saved`);
    await page.screen('machine-detail');
  }

  // To the connect screen, from the home screen or a screen one step from it.
  async function connectScreen() {
    if (await page.evaluate("document.querySelector('#m2-pair-command').checkVisibility()")) return;
    await page.tap('#m4-back');
    await page.screen('home');
    await page.tap('#m4-add');
    await page.tap('#m2-existing');
  }

  // A paired machine ready to start the standard setup, which needs no AI. The first one turns on the
  // operator's own AI for the work after it, from a repair's AI gate; the page tests that with one
  // model turn (`keyTests` counts them). The whole bundle is picked and the restore point required
  // before setup is saved.
  async function addMachine(code, machine, relayUrl) {
    await connectScreen();
    await pair(code, machine, relayUrl);
    if (!(await page.evaluate('Boolean(reports.at(-1)?.poc_configuration?.key_set)'))) {
      await page.tap('[data-maintenance=repair]');
      await enterInferenceKey();
      await page.tap('#m4-back');
      if (await page.evaluate("document.body.dataset.screen === 'home'")) await page.tap(`[data-machine-name="${machine}"]`);
      await page.screen('machine-detail');
    }
    await page.tap('#m2-continue');
    await page.screen('installing');
    await saveGuidedPoint(page, machine, ['hermes', 'openclaw', 'claude-code', 'codex', 'antigravity', 't3code']);
  }

  // Starts work and approves the requirements card when it comes, until `settled` holds.
  async function startUntil(machine, settled, what) {
    await page.tap(card(machine) + ' [data-m2-start]');
    await approveUntil(machine, settled, what);
  }

  async function approveUntil(machine, settled, what) {
    const deadline = Date.now() + 180000;
    while (!(await page.evaluate(settled))) {
      if (Date.now() > deadline) {
        const found = await page.evaluate(`reports.at(-1)?.tasks?.filter(t => t.machine===${JSON.stringify(machine)})
          .map(({goal, status, verdict, pause_reason, findings}) => ({goal: goal?.slice(0, 30), status, verdict, pause_reason, findings}))`);
        throw Error(`${what}: ${JSON.stringify(found)}`);
      }
      if (await page.evaluate("Boolean(document.querySelector('[data-requirements-decision=approve]')?.checkVisibility())")) {
        await page.click('[data-requirements-decision=approve]');
      }
      await new Promise(resolve => setTimeout(resolve, 250));
    }
  }

  // This machine's tasks whose goal starts with `prefix`.
  const tasks = (machine, prefix) => `(reports.at(-1)?.tasks?.filter(t=>t.machine===${JSON.stringify(machine)} && t.goal?.startsWith(${JSON.stringify(prefix)})) ?? [])`;
  const taskIds = (machine, prefix) => page.evaluate(`${tasks(machine, prefix)}.map(t => t.id)`);
  // The task with this goal that is not one of `previous`, once verification gave it a verdict.
  // Findings leave a task paused, so its status alone does not say it finished.
  const newTask = (machine, prefix, previous) =>
    `${tasks(machine, prefix)}.find(t => !${JSON.stringify(previous)}.includes(t.id) && t.verdict)`;

  // A completed task offers End itself; a task paused with findings leaves it to its open session.
  async function endSession(task) {
    await page.tap(`${task.status === 'complete' ? `[data-task="${task.id}"] ` : ''}[data-end-session="${task.start_session}"]`);
    await wait(`!reports.at(-1)?.sessions?.some(s=>s.identity===${JSON.stringify(task.start_session)} && s.session_state!=='ended')`,
      'The work session stayed open');
  }

  const toolPills = () => page.evaluate("Object.fromEntries([...document.querySelectorAll('#m2-machine-tools li')].map(li => [li.dataset.tool, li.dataset.verified]))");

  // Opens the vault with the lab's passphrase, once it has locked.
  async function unlock() {
    await wait("reports.at(-1)?.store_state === 'locked' && document.querySelector('#tau-unlock').checkVisibility()", 'The vault did not lock');
    await guard('vault-unlock');
    await page.invoke(value => { document.querySelector('#tau-passphrase').value = value; }, passphrase);
    await page.tap('#tau-unlock');
  }

  // The screen, once shown: no overflow, one sticky action, readable text, no failure, a way on.
  async function guard(name) {
    await page.screen(name);
    assert.deepEqual(await page.invoke(screenProblems), [], `on ${name}`);
  }

  // Closes the page and the fixture; returns the fixture's final status.
  async function finish() {
    assert.deepEqual(page.issues, [], 'no console, CSP, browser or uncaught page errors');
    await page.close();
    page = undefined;
    const final = await harness.stopServe(serve);
    serve = undefined;
    assert.equal(final.code, 130);
    assert.equal(final.status?.connections, 0, 'the fixture SSH server never accepted a connection');
    assert.equal(final.status?.commands, 0, 'the fixture SSH server never ran a command');
    assert.ok(final.status.relay_dials.length === 0,
      'the page never used the fixture relay');
    return final.status;
  }

  // A second browser profile on the same page, with a vault of its own and the lab's passphrase.
  async function secondPage(name) {
    checkActive();
    const other = await harness.browserFor({...serve, pins: [...serve.pins, relayPin]}, join(scratch, name), {captureIssues: true});
    await other.call('Emulation.setDeviceMetricsOverride', {width: 390, height: 844, deviceScaleFactor: 1, mobile: true}, other.sessionId);
    await other.call('Page.navigate', {url: serve.addresses.page + '/'}, other.sessionId);
    await other.wait("reports.at(-1)?.store_state==='none'", 90000);
    await other.invoke(value => {
      document.querySelector('#tau-passphrase').value = document.querySelector('#tau-confirm').value = value;
    }, passphrase);
    await other.tap('#tau-create');
    await other.tap('#tau-seed-backup-answer');
    await other.tap('#tau-seed-backup-skip');
    await other.screen('ai-gate');
    await other.tap('#v1-typed');
    await other.screen('home');
    return other;
  }

  return {scratch, labels: ['--label', `${label}=1`, '--label', ownLabel], machine, certificate, connectorKey, startRelay, openPage, secondPage, publicKeys, deviceLine, confirm, pair, connectScreen, addMachine, startUntil, approveUntil, wait, taskFor,
    taskIds, newTask, endSession, toolPills, enterInferenceKey, unlock, guard, finish, keyTests: () => keyTests};
}
