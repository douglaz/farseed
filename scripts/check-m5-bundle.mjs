// The Standard AI Bundle end to end through a self-hosted relay and its reverse connector:
// the real browser harness -> farseed-relay serve -> farseed-relay agent -> a disposable Docker
// sshd reached via the registered connector. The lab uses scripted responses and offline tool
// probes: 0 sat, no internet. Usage: node scripts/check-m5-bundle.mjs (web shell).
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {chmod} from 'node:fs/promises';
import {parsePairingCode} from '../www/ui/pairing.js';
import {delivered, docker, pass, relayBinary, relaySession, withBundleLab} from './bundle-lab.mjs';
import {machineHostKey} from './serve-options.mjs';

const target = 'home-lab:22';
const install = 'Install and configure these selected tools';
const repair = 'Diagnose broken';
// An Ed25519 key that is not the lab's: its fingerprint is the wrong pin.
const otherKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl';

await withBundleLab('m5-bundle', async lab => {
  const {startUntil, taskFor, wait} = lab;
  const binary = relayBinary();
  const machine = await lab.machine();
  const {container, hostKey, inside, attempt, pairCode} = machine;
  await lab.certificate();
  const key = await lab.connectorKey(binary);
  await chmod(key.file, 0o640);
  const modeRefusal = spawnSync(binary, ['pubkey', '--key-file', key.file], {encoding: 'utf8', timeout: 5000});
  assert.equal(modeRefusal.status, 2, 'group-readable connector keys are refused');
  assert.ok(modeRefusal.stderr.includes('owner-only permissions') && !modeRefusal.stderr.includes(key.secret));
  await chmod(key.file, 0o600);

  const {page, keys: relayKeys} = await lab.openPage(machine, '1');
  const {url: relayUrl, relay, stop} = await lab.startRelay(binary, relayKeys.relay_pubkey, [{target, sshPort: machine.sshPort, key}]);

  const pairing = line => pairCode('home-lab', '--authorize', line, '--relay', relayUrl);
  const expected = parsePairingCode(pairCode('home-lab', '--relay', relayUrl));
  assert.deepEqual(expected, {host: 'home-lab', port: 22, user: 'farseed', pin: machineHostKey(hostKey).fingerprint_sha256, relay: relayUrl});
  const wrongPairing = 'farseed-pair-v1:' + Buffer.from(JSON.stringify({...expected, pin: machineHostKey(otherKey).fingerprint_sha256}))
    .toString('base64url');
  await lab.addMachine(pairing, 'machine-a', relayUrl);
  const keys = await lab.publicKeys('machine-a');
  assert.equal(keys.relay_pubkey, relayKeys.relay_pubkey);
  assert.equal(inside(['cat', '/home/farseed/.ssh/authorized_keys']), keys.tagged, 'the pairing command authorized the saved key');

  pass('the connector registered home-lab:22 with its own key; the relay has no direct route');

  await startUntil('machine-a', `(${taskFor('machine-a', install)})?.status === 'complete'`, 'The bundle install did not complete');
  const installed = await page.evaluate(taskFor('machine-a', install));
  assert.equal(installed.verdict, delivered, installed.pause_reason);
  assert.equal(installed.requests, 0, 'the standard setup asks the AI for nothing');
  for (const command of ['hermes', 'openclaw', 'claude', 'codex', 'agy', 't3']) {
    assert.match(inside(['su', '-', 'farseed', '-c', `${command} --version`]), /offline lab probe/);
  }
  for (const service of ['hermes', 'openclaw', 't3code']) assert.equal(inside(['systemctl', 'is-active', `${service}.service`]), 'active');
  await page.screen('ready');
  const chips = await page.evaluate("[...document.querySelectorAll('#m4-verified-tools li')].map(li => li.textContent)");
  assert.deepEqual(chips, ['Hermes', 'OpenClaw', 'Claude Code', 'Codex', 'Antigravity', 'T3 Code']);
  assert.equal(await page.evaluate("document.querySelector('#m4-verdict').textContent"), 'Installed and responding');
  assert.equal(await page.evaluate("document.querySelector('#m13-verdict-fold').checkVisibility()"), true);
  assert.equal(await page.evaluate("document.querySelector('#m13-verdict-details').textContent"), delivered);
  await lab.endSession(installed);
  await page.tap('#m4-open-server');
  await page.screen('machine-detail');
  assert.deepEqual(await lab.toolPills(), {hermes: 'service', openclaw: 'service', 'claude-code': 'cli', codex: 'cli', antigravity: 'cli', t3code: 'service'});
  await relay.next(line => relaySession(line, 'end', relayKeys.relay_pubkey, target, 'reverse'));
  assert.ok(!relay.lines.some(line => line.includes(' route=direct')));
  pass('the bundle installed over the reverse relay and machine-detail shows each tool verified by service or version check');

  // T3 Code is connected with the link of the server; the page says so only after the server does.
  const t3 = (state, what) => wait(`document.querySelector('#t3-server').dataset.state === '${state}'`, what, 120000);
  await t3('off', 'The server did not say how T3 Code stands');
  await page.tap('#t3-server [data-connect=link]');
  await t3('waiting', 'The server gave no link');
  const code = await page.evaluate("document.querySelector('#t3-server .connect-code').textContent");
  assert.match(code, /^LABX-/);
  assert.equal(await page.evaluate("document.querySelector('#t3-server [data-connect=open]').href"), `https://accounts.t3.codes/device?user_code=${code}`);
  inside(['lab-control', 'approve-t3']);
  await t3('connected', 'The approval was not noticed');
  assert.equal(inside(['systemctl', 'is-active', 't3code.service']), 'active');
  assert.equal(attempt('grep', '-rq', '-D', 'skip', code, '/run/farseed-t3', '/home/farseed', '/var/log').status, 1, 'the used code is gone from the server and its logs');
  await page.screen('machine-detail');
  await page.tap('#t3-server [data-connect=leave]');
  await page.tap('#t3-server [data-connect=disconnect]');
  await t3('off', 'T3 Code was not disconnected');
  pass('T3 Code was connected by its link and code, noticed by the page, and disconnected again');

  for (const [fault, question] of [['break-config', /names an invalid model/], ['break-service', /hermes\.service is stopped/]]) {
    machine.fault(fault, 'hermes');
    assert.notEqual(attempt('systemctl', 'is-active', 'hermes.service').status, 0);
    await page.screen('machine-detail');
    const previous = await lab.taskIds('machine-a', repair);
    await page.tap('[data-maintenance=repair]');
    await page.tap('#m11-approve-skip');
    await page.screen('installing');
    const approve = '[data-operator-choice][data-choice="Approve repair"]';
    await startUntil('machine-a', `document.querySelector(${JSON.stringify(approve)})?.checkVisibility()`, `${fault}: no repair approval`);
    assert.match(await page.evaluate("document.querySelector('[data-operator-question]').textContent"), question);
    assert.notEqual(attempt('systemctl', 'is-active', 'hermes.service').status, 0, 'nothing changed before the approval');
    await page.tap(approve);
    const repaired = await wait(lab.newTask('machine-a', repair, previous), `${fault}: the repair did not complete`, 180000);
    assert.equal(repaired.verdict, delivered, repaired.pause_reason);
    assert.equal(inside(['systemctl', 'is-active', 'hermes.service']), 'active');
    assert.equal(inside(['cat', '/home/farseed/.hermes/config.yaml']), 'model: farseed-lab');
    await page.screen('ready');
    await lab.endSession(repaired);
    await page.tap('#m4-open-server');
    await page.screen('machine-detail');
    assert.equal((await lab.toolPills()).hermes, 'service');
    pass(`${fault} on hermes was diagnosed, approved, repaired and verified over the reverse relay`);
  }
  assert.equal(inside(['sh', '-c', 'cat /home/farseed/.hermes/config.yaml.before-repair.*']), 'model: invalid', 'the repair kept a backup');

  // A pairing code whose pin is not the machine's key: the page refuses the presented key.
  const logins = () => {
    const logs = spawnSync('docker', [...docker, 'logs', container], {encoding: 'utf8', timeout: 30000});
    assert.equal(logs.status, 0, 'reading the disposable sshd logs');
    return (logs.stdout + logs.stderr).split('\n').filter(line => line.includes('Accepted publickey')).length;
  };
  await lab.connectScreen();
  // Passing Home read machine-a's health on its own saved pin; that login is counted first.
  await wait("!document.querySelector('[data-checking]')", 'A health read stayed open');
  const loginsBefore = logins();
  assert.ok(loginsBefore > 0, 'the sshd logs show the earlier authenticated connections');
  await lab.confirm(wrongPairing, 'machine-pin', relayUrl);
  await page.tap('#m13-connect');
  await wait("document.querySelector('#m13-diagnosis').dataset.cause === 'host-key'", 'The mismatched pin was not refused');
  await lab.guard('pair-confirm');
  assert.equal(await page.evaluate("reports.at(-1).poc_targets.some(target => target.machine === 'machine-pin')"), false, 'a refused server is not saved');
  assert.equal(logins(), loginsBefore, 'the machine accepted no login for the mismatched pin');
  pass('a mismatched Ed25519 pin was refused through the relay before any command (no TOFU)');

  await lab.finish();
  await stop();
});
