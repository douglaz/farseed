// An existing server in under five minutes, and every lab fault explained: the real browser harness
// at 390x844 -> farseed-relay serve -> disposable Docker sshd servers without Python. A fresh phone
// profile goes from Home to "Connect a server I already have", runs the pairing command exactly as
// the page prints it (the download replaced by a local copy of the pinned script), and lands on the
// server's live health card with no model request and no payment screen. Then each fault the failure
// table names is caused for real and shown with its plain cause and one next step, and the read-only
// server check, pasted back, names the same cause. Scripted responses, 0 sat, loopback only.
// Usage: node scripts/check-m13-onboarding.mjs [--quick] (web shell).
import assert from 'node:assert/strict';
import {execFile, spawnSync} from 'node:child_process';
import {chmod, mkdir, mkdtemp, readFile, writeFile} from 'node:fs/promises';
import {createServer as createHttpsServer} from 'node:https';
import {createServer} from 'node:net';
import {join} from 'node:path';
import {promisify} from 'node:util';
import {checkTeardowns, pass, relayBinary, root, runCheck, teardownCase, withBundleLab} from './bundle-lab.mjs';
import {parseDiagCode, table} from '../www/ui/diagnostics.js';

const docker = ['--host', 'unix:///var/run/docker.sock'];
const alphaTarget = 'alpha-lab:22', betaTarget = 'beta-lab:22';
const quick = process.argv.length === 3 && process.argv[2] === '--quick';
const exec = promisify(execFile);
// What a person must never see on a failure: the harness's own words or a raw relay reason.
const raw = /Harness failed|harness|refused the connection|websocket|transport or authentication|pending call|\b(?:pace|dial|AUTH)\b|Refusal|close code/;

// A run that fails or is interrupted with the relay and a server running still removes both.
if (!quick) await teardownCase('m13-teardown', async lab => {
  const binary = relayBinary();
  const machine = await lab.machine('debian', {hostname: 'alpha-lab'});
  await lab.certificate();
  const client = await lab.connectorKey(binary, 'client');
  await lab.startRelay(binary, client.pubkey, [{target: alphaTarget, sshPort: machine.sshPort, direct: true}]);
});

// The table, its generated page and the offline flows of the same screens.
const docs = spawnSync(process.execPath, [join(root, 'scripts/troubleshooting.mjs'), '--check'], {cwd: root, encoding: 'utf8', timeout: 60000});
assert.equal(docs.status, 0, docs.stdout + docs.stderr);
const flows = await runCheck(join(root, 'scripts/check-m5-flows.mjs'), ['pair', 'check', 'connection', 'healthAdvice'], 120000);
assert.equal(flows.status, 0, flows.stdout + flows.stderr);
pass('docs/troubleshooting.md matches the failure table, and the offline pairing, check and health screens have no dead end');

// Every lab fault the table names, and where this check saw it explained.
const allFaults = table.flatMap(entry => entry.faults);
assert.equal(allFaults.length, 14, 'the table names the 14 lab faults');
const expectedFaults = quick ? allFaults.filter(fault => fault !== 'connection stalled') : allFaults;
const seen = new Map();
const mapped = (fault, how) => {
  assert.ok(expectedFaults.includes(fault), `unknown fault ${fault}`);
  seen.set(fault, [...(seen.get(fault) ?? []), how]);
};
const entryFor = id => table.find(entry => entry.id === id);

await withBundleLab('m13-onboarding', async lab => {
  const {wait, guard} = lab;
  const binary = relayBinary();
  await lab.certificate();
  const scratch = await mkdtemp(join(lab.scratch, 'm13-'));

  // A port that accepts and never answers, and one where nothing listens.
  const held = new Set();
  const blackhole = createServer(socket => { held.add(socket); socket.on('close', () => held.delete(socket)); });
  await new Promise(done => blackhole.listen(0, '127.0.0.1', done));
  const closed = createServer();
  await new Promise(done => closed.listen(0, '127.0.0.1', done));
  const closedPort = closed.address().port;
  await new Promise(done => closed.close(done));

  // Two servers without Python, each with its public host key where sshd keeps it and systemd's
  // marker, as on a real server. The lab's own service stand-ins are Python, so alpha gets it back
  // once paired, to run Hermes for the service faults.
  const alpha = await lab.machine('debian', {hostname: 'alpha-lab'});
  const beta = await lab.machine('debian', {hostname: 'beta-lab'});
  for (const server of [alpha, beta]) {
    server.inside(['sh', '-c', 'mkdir -p /run/systemd/system /root/python && ln -sf /run/dev-lab/host_key.pub /etc/ssh/ssh_host_ed25519_key.pub && mv /usr/bin/python3* /root/python/']);
    assert.notEqual(server.attempt('sh', '-c', 'command -v python3 || command -v python').status, 0, 'the server has no Python');
  }
  const asLogin = (server, args, input) => spawnSync('docker', [...docker, 'exec', '-i', '--user', 'farseed', '--env', 'HOME=/home/farseed',
    '--workdir', '/home/farseed', server.container, ...args], {input, encoding: 'utf8', timeout: 60000});
  const script = await readFile(join(root, 'scripts/pair-machine.sh'), 'utf8');
  // The read-only check as the login runs it; returns its code. It exits 1 when a line failed.
  function serverCheck(server, ...args) {
    const result = asLogin(server, ['sh', '-s', '--', '--check', ...args], script);
    assert.ok([0, 1].includes(result.status), result.stderr);
    assert.equal(asLogin(server, ['sh', '-c', 'cat ~/.ssh/authorized_keys 2>/dev/null || true']).stdout, beforeCheck(server), '--check changes nothing');
    const code = /^farseed-diag-v1:\S+$/m.exec(result.stdout)?.[0];
    assert.ok(code, result.stdout);
    // The code carries only these facts: no key, path or host name.
    assert.deepEqual(Object.keys(parseDiagCode(code)), ['v', 'sshd', 'port', 'host_key', 'keys', 'sudo', 'tls', 'clock', 'connector',
      'disk_used', 'disk_free_mib', 'init', 'os', 'os_like']);
    assert.ok(!/PRIVATE KEY|ssh-ed25519 /.test(result.stdout), 'the check prints no key');
    return code;
  }
  const keyFiles = new Map();
  const beforeCheck = server => keyFiles.get(server.container) ?? '';
  const keysNow = server => {
    const text = asLogin(server, ['sh', '-c', 'cat ~/.ssh/authorized_keys 2>/dev/null || true']).stdout;
    keyFiles.set(server.container, text);
    return text;
  };

  // The relay dials alpha itself (direct) and reaches beta through beta's connector; its first
  // client key is a stand-in until the page shows this phone's key.
  const stranger = await lab.connectorKey(binary, 'stranger');
  const alphaRoute = {target: alphaTarget, sshPort: alpha.sshPort, direct: true};
  const betaRoute = {target: betaTarget, sshPort: beta.sshPort, key: await lab.connectorKey(binary)};
  const relay = await lab.startRelay(binary, stranger.pubkey, [alphaRoute, betaRoute]);

  // 1. The acceptance journey: a fresh profile, one command, one paste, Connect.
  const serve = ['--public-relay-url', relay.url, ...(quick ? ['--no-build'] : [])];
  const {page, keys, waited: toCommand} = await lab.openPage(alpha, '1', {serve});
  await page.call('Page.bringToFront', {}, page.sessionId);
  // openPage tapped Get started, typed the passphrase twice and tapped Create, the backup question, Skip
  // and the connect card. It went from the words to Home to the connect screen, with none between.
  let taps = 7;
  const tap = selector => { taps++; return page.tap(selector); };
  // What the page shows, for a failure message.
  const state = () => page.evaluate(`({screen: document.body.dataset.screen, diagnosis: document.querySelector('#m13-diagnosis').dataset.cause,
    errors: [...document.querySelectorAll('.step-error')].map(node => node.textContent).filter(Boolean), health: document.querySelector('#m11-health-meters .health')?.dataset.health,
    advice: document.querySelector('#m13-health-advice').dataset.cause, saved: Object.keys(JSON.parse(localStorage.getItem('farseed-servers') ?? '{}').known ?? {}),
    store: reports.at(-1)?.store_error, targets: reports.at(-1)?.poc_targets?.map(t => t.machine)})`);
  await page.evaluate(`(() => {
    window.m13Screens = new Set([document.body.dataset.screen]);
    new MutationObserver(() => window.m13Screens.add(document.body.dataset.screen)).observe(document.body, {attributes: true, attributeFilter: ['data-screen']});
    navigator.clipboard.writeText = async text => { window.copiedText = text; };
  })()`);
  assert.equal(await page.evaluate("document.querySelector('#tau-poc-relay').value"), relay.url, 'the relay field holds the deployment relay');
  // The operator lets this phone in: the relay entry the page shows, in the relay's configuration.
  await relay.stopRelay();
  relay.setClient(keys.relay_pubkey);
  await relay.restartRelay();
  await tap('#m2-copy-pair-command');
  await wait("document.querySelector('#m2-pair-copy-status').textContent === 'Copied.'", 'The pairing command was not copied');
  const command = await page.evaluate('window.copiedText');
  assert.equal(command, await page.evaluate("document.querySelector('#m2-pair-command').textContent"));
  const sum = await page.evaluate("document.querySelector('#m13-script-sum').textContent");
  assert.ok(command.includes(`echo '${sum}  farseed-pair.sh' | sha256sum -c -`), command);
  const download = /curl -q -fsSL https:\/\/raw\.githubusercontent\.com\/douglaz\/farseed\/[0-9a-f]{40}\/scripts\/pair-machine\.sh -o farseed-pair\.sh && /;
  assert.match(command, download);
  // On the server: the download becomes a copy of /tmp/farseed-pair.sh; the rest runs as printed.
  const asPrinted = command.replace(download, 'cp /tmp/farseed-pair.sh farseed-pair.sh && ');
  const place = (server, text) => server.inside(['sh', '-c', 'cat > /tmp/farseed-pair.sh && chmod 644 /tmp/farseed-pair.sh'], text);
  place(alpha, script.replace('set -eu', 'set -eu\ntouch /tmp/tampered-ran'));
  const tampered = asLogin(alpha, ['sh', '-c', asPrinted]);
  assert.notEqual(tampered.status, 0, 'a tampered script is refused');
  assert.match(tampered.stdout + tampered.stderr, /FAILED/);
  assert.notEqual(alpha.attempt('test', '-e', '/tmp/tampered-ran').status, 0, 'the tampered script never ran');
  assert.equal(keysNow(alpha), '', 'nothing was authorized');
  pass('a pairing script that differs from the pinned one fails its SHA-256 check before it runs');
  place(alpha, script);
  const printed = asLogin(alpha, ['sh', '-c', asPrinted]);
  assert.equal(printed.status, 0, printed.stdout + printed.stderr);
  const alphaCode = /^farseed-pair-v2:\S+$/m.exec(printed.stdout)?.[0];
  assert.ok(alphaCode, printed.stdout);
  const tagged = /--authorize '([^']+)'/.exec(command)[1];
  assert.equal(keysNow(alpha), tagged + '\n', 'the command added exactly this phone’s tagged line');
  taps++;
  await page.invoke(value => {
    const field = document.querySelector('#tau-poc-pairing-code');
    field.value = value;
    field.dispatchEvent(new Event('input', {bubbles: true}));
  }, alphaCode);
  await guard('pair-confirm');
  assert.equal(await page.evaluate("document.querySelector('#tau-poc-machine').value"), 'alpha-lab', 'the name comes from the server');
  await tap('#tau-poc-approve-existing');
  await tap('#tau-poc-approve-access');
  const connecting = performance.now();
  await tap('#m13-connect');
  await page.wait("document.body.dataset.screen === 'machine-detail' && document.querySelector('#m11-health-meters .health')?.dataset.health === 'ok'", 90000)
    .catch(async () => { throw Error(`The saved server did not show its live health: ${JSON.stringify(await state())}\n${relay.relay.lines.slice(-12).join('\n')}`); });
  const toHealth = performance.now() - connecting;
  await guard('machine-detail');
  assert.equal(await page.evaluate("document.querySelector('#m2-continue').textContent"), 'Install the Standard AI Bundle');
  assert.equal(await page.evaluate("document.querySelector('#m2-continue').classList.contains('primary') && document.querySelector('#m2-continue').checkVisibility()"), true);
  const screens = await page.evaluate('[...window.m13Screens]');
  assert.ok(!screens.some(name => ['rent-server', 'rent-confirm', 'rent-pay', 'ai-credit', 'ai-own'].includes(name)), screens.join());
  const report = await page.report();
  assert.deepEqual(report.setup.map(row => [row.entry.machine, row.answer, row.class, row.class_provenance]),
    [['alpha-lab', null, 'multi_tenant', 'harness_default']], 'pairing asked no class question and journaled the default (ARC-36a)');
  assert.equal(report.credit ?? null, null, 'no credit was asked for');
  assert.equal(report.procurement ?? null, null, 'no invoice was made');
  assert.ok(taps <= 12, `${taps} taps and pastes`);
  const pageWait = toCommand + toHealth;
  assert.ok(pageWait < 60000, `${Math.round(pageWait)} ms of page-side waiting`);
  console.log(`JOURNEY taps_and_pastes=${taps} page_wait_ms=${Math.round(pageWait)} (to the command ${Math.round(toCommand)}, Connect to health ${Math.round(toHealth)})`);
  pass(`fresh profile -> "Connect a server I already have" -> one command -> one paste -> Connect -> live health card: ${taps} taps and pastes, ${Math.round(pageWait / 1000)} s of page-side waiting, no payment screen`);

  // A diagnosis box shows `id`: its plain lines from the table and one next step, nothing raw.
  async function explains(box, id, what) {
    const shown = await wait(`(() => { const box = document.querySelector('#${box}');
      if (!box?.checkVisibility({visibilityProperty: true}) || box.dataset.cause !== ${JSON.stringify(id)}) return null;
      return {text: box.innerText, next: [...box.querySelectorAll('[data-next-action], [data-next-command]')].map(node => node.dataset.nextAction ?? node.dataset.nextCommand)};
    })()`, `${what}: ${box} did not visibly show ${id}, it showed ${await page.evaluate(`document.querySelector('#${box}')?.dataset.cause`)}`, 120000);
    const entry = entryFor(id);
    assert.ok(shown.text.includes(entry.title) && shown.text.includes(entry.cause) && shown.text.includes(entry.next.label), `${what}: ${shown.text}`);
    assert.equal(shown.next.length, 1, `${what}: one next step`);
    assert.ok(!raw.test(shown.text), `${what} shows a raw word: ${shown.text}`);
    return shown;
  }
  // The read-only check's code, pasted on the connect or confirm screen, names `id`.
  async function pasted(code, id, what) {
    if (!(await page.evaluate("document.querySelector('#m13-check').open"))) await page.tap('#m13-check summary');
    await page.invoke(value => {
      const field = document.querySelector('#m13-diag-code');
      field.value = value;
      field.dispatchEvent(new Event('input', {bubbles: true}));
    }, code);
    await explains('m13-diag-result', id, what);
  }
  const checkNow = async () => {
    const before = await page.evaluate("JSON.parse(localStorage.getItem('farseed-servers')).known['alpha-lab'].health?.checked_utc ?? 0");
    await page.tap('#m11-check-now');
    await wait(`(JSON.parse(localStorage.getItem('farseed-servers')).known['alpha-lab'].health?.checked_utc ?? 0) > ${before} && !document.querySelector('#m11-check-now').disabled`,
      'alpha was not read again', 120000);
  };
  const browserErrors = () => assert.ok(page.issues.splice(0).every(issue => issue === 'browser error'), 'only refused connections were logged');
  const codes = {};

  // 2. On the saved server's page: a stopped service, then a full disk. Hermes is installed by hand.
  alpha.inside(['sh', '-c', 'mv /root/python/* /usr/bin/ && farseed-lab-install hermes && systemctl enable --now hermes.service']);
  await checkNow();
  assert.equal(await page.evaluate("document.querySelector('#m11-health-meters .health').dataset.health"), 'ok', 'Hermes runs');
  alpha.fault('break-service', 'hermes');
  await checkNow();
  await explains('m13-health-advice', 'service-failed', 'stopped service');
  await page.tap('#m13-health-next [data-next-action=view-log]');
  await wait("document.querySelector('#m11-log-lines').textContent.includes('Stopped hermes.service.')", 'View log did not open the stopped service’s log');
  await page.tap('#m11-log-close');
  mapped('service failed after install', 'health card: service-failed, View log opens the service log');
  alpha.inside(['systemctl', 'start', 'hermes.service']);
  alpha.inside(['sh', '-c', "echo '20971520 153600' > /etc/farseed-lab/disk"]);
  await checkNow();
  await explains('m13-health-advice', 'disk-full', 'full disk');
  codes.disk = serverCheck(alpha);
  alpha.inside(['sh', '-c', "echo '20971520 15728640' > /etc/farseed-lab/disk"]);
  codes.healthy = serverCheck(alpha);
  await guard('machine-detail');
  pass('a stopped service and a full disk are named on the server’s page with View log and the next step');

  // beta before pairing: no sudo, then an unsupported distribution, an SSH port with nothing on it,
  // no connector, and no Farseed key, each read by the server check.
  alpha.inside(['mv', '/etc/sudoers.d/farseed', '/root/farseed.sudoers']);
  codes.sudo = serverCheck(alpha);
  alpha.inside(['mv', '/root/farseed.sudoers', '/etc/sudoers.d/farseed']);
  keysNow(beta);
  beta.inside(['mv', '/etc/sudoers.d/farseed', '/root/farseed.sudoers']);
  const unauthorized = beta.pairBehindNat(relay.url, betaTarget).match(/^farseed-pair-v2:\S+$/m)[0];
  beta.inside(['mv', '/root/farseed.sudoers', '/etc/sudoers.d/farseed']);
  beta.inside(['sh', '-c', 'cp --remove-destination /usr/lib/os-release /root/os-release && printf "ID=alpine\\nNAME=Alpine\\n" > /root/alpine && cp --remove-destination /root/alpine /etc/os-release']);
  codes.unsupported = serverCheck(beta);
  beta.inside(['cp', '--remove-destination', '/root/os-release', '/etc/os-release']);
  codes.sshDown = serverCheck(beta, '--port', String(closedPort));
  codes.connector = serverCheck(beta, '--relay', relay.url, '--target', betaTarget);
  codes.keys = serverCheck(beta);

  // 3. The relay paced: alpha's log read holds this phone's only session while beta connects.
  alpha.fault('break-service', 'hermes');
  await checkNow();
  await explains('m13-health-advice', 'service-failed', 'stopped service again');
  alphaRoute.sshPort = blackhole.address().port;
  await relay.stopRelay();
  await relay.restartRelay(() => {}, {sessions: 1});
  await page.tap('#m13-health-next [data-next-action=view-log]');
  for (let tries = 0; held.size === 0; tries++) {
    assert.ok(tries < 200, 'the log read did not reach the stalled server');
    await new Promise(done => setTimeout(done, 100));
  }
  await page.tap('#m11-log-close').catch(() => {});
  await lab.connectScreen();
  // An older code moves on once the access is chosen; this one comes from a run without --authorize.
  const facts = async code => {
    await page.invoke(value => {
      const field = document.querySelector('#tau-poc-pairing-code');
      field.value = value;
      field.dispatchEvent(new Event('input', {bubbles: true}));
    }, code);
    return page.evaluate("document.querySelector('#m13-pair-facts').textContent");
  };
  const note = await facts(unauthorized);
  assert.match(note, /did not add this phone’s key/);
  assert.ok(note.includes(entryFor('sudo-password').title), note);
  assert.equal(await page.evaluate('document.body.dataset.screen'), 'pair-connect', 'a code without this phone’s key does not move on');
  mapped('sudo asks for a password', 'pairing code facts: sudo-password title');
  // The same fields as a v1 code, from before the command added keys.
  const fields = JSON.parse(Buffer.from(unauthorized.slice('farseed-pair-v2:'.length), 'base64url').toString());
  delete fields.authorized;
  delete fields.sudo;
  const v1 = 'farseed-pair-v1:' + Buffer.from(JSON.stringify(fields)).toString('base64url');
  await facts(v1);
  await page.invoke(() => { document.querySelector('#tau-poc-elevation').value = 'sudo -n'; });
  await page.tap('#m4-pair-next');
  await guard('pair-confirm');
  assert.equal(await page.evaluate("document.querySelector('#tau-poc-machine').value"), 'beta-lab');
  await page.tap('#tau-poc-approve-existing');
  await page.tap('#tau-poc-approve-access');
  const connect = async (id, what) => {
    await wait("!document.querySelector('#m13-connect').disabled", 'Connect stayed disabled');
    await page.evaluate("Object.assign(document.querySelector('#m13-diagnosis').dataset, {cause: '', shown: ''})");
    await page.tap('#m13-connect');
    const shown = await explains('m13-diagnosis', id, what);
    assert.equal(await page.evaluate("document.querySelector('#m13-connect').textContent"), 'Try again');
    assert.equal(await page.evaluate("JSON.parse(localStorage.getItem('farseed-servers')).known['beta-lab'] ?? null"), null, 'nothing was saved');
    await guard('pair-confirm');
    return shown;
  };
  await connect('paced', 'one session held');
  mapped('paced', 'connection test: paced');
  // The stalled server hangs up, which ends the held session.
  for (const socket of held) socket.destroy();
  alphaRoute.sshPort = alpha.sshPort;
  pass('a relay at its session limit is explained as busy for a moment, with Try again');

  // 4. Relay faults while beta waits on the confirm screen.
  await relay.stopRelay();
  await connect('relay-unreachable', 'relay stopped');
  await page.evaluate("window.opened = []; window.open = url => { window.opened.push(url); };");
  await page.tap('#m13-diagnosis-next [data-next-action=relay-check]');
  assert.deepEqual(await page.evaluate('window.opened'), [relay.url.replace('wss:', 'https:') + 'healthz']);
  browserErrors();
  mapped('relay unreachable', 'connection test: relay-unreachable, Open the relay check opens /healthz');
  await relay.stopAgent(betaTarget);
  const untrusted = await lab.certificate(true);
  await relay.restartRelay(() => {}, {tls: untrusted});
  // A browser hides why TLS failed: the relay check it opens shows the certificate warning.
  await connect('relay-unreachable', 'untrusted certificate');
  browserErrors();
  mapped('certificate invalid or expired', 'connection test: relay-unreachable, whose cause names the certificate');
  await relay.stopRelay();
  await relay.restartRelay(() => {}, {announce: `wss://127.0.0.1:${closedPort}/`});
  await connect('clock', 'a relay that signs for another address');
  mapped('clock skew', 'connection test: clock (the relay refused the sign-in time window)');
  await relay.stopRelay();
  await relay.restartRelay(() => {}, {client: stranger.pubkey});
  const enrol = await connect('relay-key', 'phone not enrolled');
  const entry = await page.evaluate("document.querySelector('#m13-diagnosis [data-next-command]').textContent");
  assert.ok(entry.includes(keys.relay_pubkey) && entry.includes(betaTarget), entry);
  assert.deepEqual(enrol.next, ['relay-key']);
  mapped('device key not enrolled at the relay', 'connection test: relay-key with the [[client]] entry to copy');
  await relay.stopRelay();
  await relay.restartRelay(() => {}, {destinations: [alphaTarget]});
  await connect('relay-destination', 'destination not listed');
  mapped('destination not allowed', 'connection test: relay-destination');
  await relay.stopRelay();
  await relay.restartRelay();
  // No connector: the relay cannot pass through, and the cause names the agent.
  await connect('relay-destination', 'no connector');
  await relay.startAgent({...betaRoute, sshPort: closedPort});
  await connect('server-offline', 'SSH down behind the connector');
  await relay.stopAgent(betaTarget);
  mapped('connector offline or SSH service down', 'connection test: server-offline when SSH is down, relay-destination naming the agent when the connector is off');
  if (!quick) {
    await relay.startAgent({...betaRoute, sshPort: blackhole.address().port});
    await connect('stalled', 'a server that never answers');
    await relay.stopAgent(betaTarget);
    mapped('connection stalled', 'connection test: stalled');
  }
  await relay.startAgent(betaRoute);
  await connect('key-refused', 'key not authorized');
  mapped('key not authorized', 'connection test: key-refused');
  pass('real relay and sign-in failures are explained');

  // 5. The server check, pasted back, names the same causes.
  await pasted(codes.keys, 'key-refused', 'no Farseed key');
  mapped('key not authorized', 'server check: key-refused');
  await pasted(codes.sshDown, 'server-offline', 'SSH port closed');
  await pasted(codes.connector, 'server-offline', 'connector not running');
  mapped('connector offline or SSH service down', 'server check: server-offline for both');
  await pasted(codes.sudo, 'sudo-password', 'sudo asks for a password');
  mapped('sudo asks for a password', 'server check: sudo-password');
  await pasted(codes.unsupported, 'unsupported-system', 'Alpine');
  mapped('unsupported distribution', 'server check: unsupported-system');
  await pasted(codes.disk, 'disk-full', 'disk full');
  mapped('disk full', 'health card and server check: disk-full');
  await page.invoke(value => {
    const field = document.querySelector('#m13-diag-code');
    field.value = value;
    field.dispatchEvent(new Event('input', {bubbles: true}));
  }, codes.healthy);
  await wait("document.querySelector('#m13-diag-result').dataset.cause === 'none'", 'A healthy server check was not shown as healthy');
  await guard('pair-confirm');
  pass('the read-only check, pasted back, names the same cause as the page');

  // The check's relay probe, run on this computer (the lab image has no curl) with a stub sudo and a
  // clock an hour ahead, against the lab relay: certificate, clock and a stopped relay.
  const bin = join(scratch, 'bin');
  await mkdir(bin);
  await writeFile(join(bin, 'sudo'), '#!/bin/sh\nexit 1\n');
  const realDate = spawnSync('sh', ['-c', 'command -v date'], {encoding: 'utf8'}).stdout.trim();
  await writeFile(join(bin, 'date'), `#!/bin/sh\ncase "$*" in *-d*) exec ${realDate} "$@" ;; *+%s*) exec ${realDate} -u -d "@$(( $(${realDate} -u +%s) + 3600 ))" +%s ;; esac\nexec ${realDate} "$@"\n`);
  await chmod(join(bin, 'sudo'), 0o755);
  await chmod(join(bin, 'date'), 0o755);
  const hostCheck = async (...args) => {
    const {stdout} = await exec('sh', [join(root, 'scripts/pair-machine.sh'), '--check', '--relay', relay.url, ...args],
      {encoding: 'utf8', timeout: 60000, env: {...process.env, PATH: `${bin}:${process.env.PATH}`, HOME: scratch}})
      .catch(error => { if (error.code === 1) return error; throw error; });
    return {stdout, diag: parseDiagCode(/^farseed-diag-v1:\S+$/m.exec(stdout)[0])};
  };
  const good = parseDiagCode(codes.healthy);
  const pasteRelayFact = (facts, cause, description) =>
    pasted('farseed-diag-v1:' + Buffer.from(JSON.stringify({...good, ...facts})).toString('base64url'), cause, description);
  const {diag: cert} = await hostCheck();
  assert.equal(cert.tls, 'cert');
  await pasteRelayFact({tls: cert.tls}, 'relay-certificate', 'untrusted relay certificate');
  const {diag: skewed} = await hostCheck('--ca-file', join(lab.scratch, 'relay-cert.pem'));
  assert.equal(skewed.tls, 'ok');
  assert.ok(Math.abs(skewed.clock - 3600) <= 5, `clock ${skewed.clock}`);
  await relay.stopRelay();
  const {diag: down} = await hostCheck('--ca-file', join(lab.scratch, 'relay-cert.pem'));
  assert.equal(down.tls, 'unreachable');
  // A proxy still answering for the stopped relay, with its certificate and a 502.
  const proxy = createHttpsServer({key: await readFile(join(lab.scratch, 'relay-key.pem')), cert: await readFile(join(lab.scratch, 'relay-cert.pem'))},
    (request, response) => { response.writeHead(502); response.end(); });
  await new Promise(done => proxy.listen(new URL(relay.url).port, '127.0.0.1', done));
  try {
    const proxied = await hostCheck('--ca-file', join(lab.scratch, 'relay-cert.pem'));
    assert.match(proxied.stdout, /answered HTTP 502/);
    assert.equal(proxied.diag.tls, 'unreachable', 'a proxy’s 502 is not the relay');
  } finally {
    await new Promise(done => proxy.close(done));
  }
  await relay.restartRelay();
  await pasteRelayFact({clock: skewed.clock}, 'clock', 'clock skew');
  await pasteRelayFact({tls: down.tls}, 'relay-unreachable', 'stopped relay');
  mapped('certificate invalid or expired', 'server check on this computer: relay-certificate');
  mapped('clock skew', 'server check on this computer: clock');
  mapped('relay unreachable', 'server check on this computer: relay-unreachable');
  pass('the check reads an untrusted relay certificate, a clock an hour off, a stopped relay and a proxy answering for it');

  // 6. An older code still pairs once the key is on the server.
  const line = /--authorize '([^']+)'/.exec(await page.evaluate("document.querySelector('#m2-pair-command').textContent"))[1];
  const authorized = asLogin(beta, ['sh', '-s', '--', '--host-key', '/run/dev-lab/host_key.pub', '--relay', relay.url, '--target', betaTarget,
    '--authorize', line], script);
  assert.equal(authorized.status, 0, authorized.stderr);
  const pinned = await page.evaluate("document.querySelector('#tau-poc-pin').value");
  await page.invoke(pin => { document.querySelector('#tau-poc-pin').value = pin; },
    pinned.replace(/^SHA256:./, pinned.startsWith('SHA256:A') ? 'SHA256:B' : 'SHA256:A'));
  await connect('host-key', 'a valid pin for a different host');
  await page.invoke(pin => { document.querySelector('#tau-poc-pin').value = pin; }, pinned);
  await page.tap('#m13-connect');
  await wait("JSON.parse(localStorage.getItem('farseed-servers')).known['beta-lab'] && document.body.dataset.screen === 'machine-detail'", 'The v1 code did not pair', 120000);
  pass('a farseed-pair-v1 code still pairs, with the access chosen on the page');

  // 7. A changed host key on a saved server: the card says so and Pair again opens the re-pair step.
  await page.tap('#m4-back');
  await guard('home');
  await page.tap('#m2-home-machines [data-machine-name="alpha-lab"]');
  await guard('machine-detail');
  alpha.inside(['lab-control', 'rotate-host-key']);
  await checkNow();
  await explains('m13-health-advice', 'host-key', 'rotated host key');
  await page.tap('#m13-health-next [data-next-action=repair]');
  await wait("document.querySelector('#m12-access').open && document.querySelector('#m12-repair-code').getClientRects().length > 0",
    'Pair again did not open the re-pair step');
  await wait("document.activeElement?.id === 'm12-repair-code'", 'Pair again did not focus the code field', 3000);
  mapped('host key changed', 'health card: host-key, Pair again opens the re-pair step');
  pass('a changed host key is refused, named, and leads to re-pairing');

  assert.deepEqual([...seen.keys()].sort(), [...expectedFaults].sort(), 'every lab fault was caused and explained');
  for (const [fault, how] of seen) console.log(`FAULT ${fault}: ${how.join('; ')}`);
  for (const socket of held) socket.destroy();
  await new Promise(done => blackhole.close(done));
  const status = await lab.finish();
  assert.equal(status.model_requests, 0, 'no model request on the way');
  await relay.stop();
  pass(`all ${expectedFaults.length} selected lab faults were caused for real and explained with one next step; no model request`);
});

if (!quick) await checkTeardowns(import.meta.url);
