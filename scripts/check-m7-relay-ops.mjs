// A home server behind NAT, from pairing to a relay restart: the real browser harness at 390x844 ->
// farseed-relay serve -> farseed-relay agent -> a disposable Docker sshd. The page explains an
// offline connector and an unreachable relay, and finishes its work once each is back. Scripted
// responses and offline tool probes: 0 sat, no internet, loopback only.
// Usage: node scripts/check-m7-relay-ops.mjs (web shell).
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFile} from 'node:fs/promises';
import {request} from 'node:https';
import {join} from 'node:path';
import {checkTeardowns, delivered, pass, relayBinary, relaySession, root, teardownCase, withBundleLab} from './bundle-lab.mjs';

const target = 'home-lab:22';
const install = 'Install and configure these selected tools';
const health = 'Check this machine';

// A connector left running through a relay restart is removed like everything else.
await teardownCase('m7-teardown', async lab => {
  const binary = relayBinary();
  const machine = await lab.machine();
  await lab.certificate();
  const client = await lab.connectorKey(binary, 'client');
  const relay = await lab.startRelay(binary, client.pubkey, [{target, sshPort: machine.sshPort, key: await lab.connectorKey(binary)}]);
  await relay.stopRelay();
  await relay.restartRelay();
});

// Both themes at 390x844, with the contrast, overflow and single-action guard after every step.
const screens = spawnSync(process.execPath, [join(root, 'scripts/check-m5-flows.mjs'), 'pair', 'connection'],
  {cwd: root, encoding: 'utf8', timeout: 120000});
assert.equal(screens.status, 0, screens.stdout + screens.stderr);
pass('pairing and connection help screens: dark and light, contrast, overflow and one sticky action');

await withBundleLab('m7-relay-ops', async lab => {
  const {approveUntil, startUntil, wait} = lab;
  const binary = relayBinary();
  const machine = await lab.machine();
  await lab.certificate();
  const route = {target, sshPort: machine.sshPort, key: await lab.connectorKey(binary)};
  const {page, keys} = await lab.openPage(machine, 'distros');
  const relay = await lab.startRelay(binary, keys.relay_pubkey, [route]);

  // The page names the failing part and the next step, without the raw reason, and offers Resume.
  async function explains(pill, advice) {
    await wait(`document.querySelector('#m2-progress .pill').textContent === ${JSON.stringify(pill)}`, `The page did not say ${pill}`);
    await page.screen('installing');
    // The page hides the task for a moment after each change, until the worker cleared its text.
    const shown = await wait(`(text => text.includes(${JSON.stringify(advice)}) && text)(document.body.innerText)`, 'The page did not advise: ' + advice);
    assert.ok(!/Harness failed:|transport or authentication|refused the connection|websocket/.test(shown), shown);
    assert.equal(await page.evaluate("document.querySelector('#m4-task-action button.primary:not(:disabled)')?.textContent"), 'Resume');
  }
  const resume = () => page.tap('#m4-task-action button.primary');

  await lab.addMachine(line => machine.pairBehindNat(relay.url, target, '--authorize', line), 'home', relay.url);
  await relay.stopAgent();
  const installed = lab.newTask('home', install, []);
  await startUntil('home', "document.querySelector('#m7-connection-help').checkVisibility()", 'No explanation for an offline connector');
  await explains('Server offline', 'start its farseed-relay agent with the same --target');
  await wait(`document.body.innerText.includes(${JSON.stringify(`destinations = ["${target}"]`)})`, 'the entry does not name this server');
  pass('an offline connector is named with its next step');
  await relay.startAgent(route);
  await resume();
  // A quick relay restart in the middle of the work needs no press: the connector and the page both return.
  await approveUntil('home', `${lab.taskFor('home', install)}?.pending`, 'The install sent no command once the connector was back');
  assert.deepEqual(page.issues, [], 'no page error before the relay restarts');
  await relay.stopRelay();
  await relay.restartRelay();
  await approveUntil('home', installed, 'The install did not continue by itself after the relay restarted');
  const task = await page.evaluate(installed);
  assert.equal(task.verdict, delivered, task.pause_reason);
  await page.screen('ready');
  await lab.endSession(task);
  await page.tap('#m4-open-server');
  await page.screen('machine-detail');
  pass('the home server paired behind NAT and was set up over the reverse connector, through a relay restart');

  await relay.stopRelay();
  await page.tap('[data-maintenance=health]');
  await page.screen('installing');
  await startUntil('home', "document.querySelector('#m7-connection-help').checkVisibility()", 'No explanation for a stopped relay');
  await explains('Relay unreachable', 'Open the relay check, the relay’s /healthz page');
  const check = await page.evaluate("document.querySelector('[data-relay-check]').href");
  assert.equal(check, relay.url.replace('wss:', 'https:') + 'healthz');
  // The browser itself logs each WebSocket a stopped relay refused; nothing else may fail.
  assert.ok(page.issues.splice(0).every(issue => issue === 'browser error'), 'only the refused connections were logged');
  pass('a stopped relay is named with a link to its health check');

  await relay.restartRelay();
  const ca = await readFile(join(lab.scratch, 'relay-cert.pem'));
  const answer = await new Promise((done, fail) => request(check, {ca}, async response => {
    done([response.statusCode, (await response.toArray()).join('')]);
  }).on('error', fail).end());
  assert.deepEqual(answer, [200, 'ok\n']);
  await resume();
  const checked = lab.newTask('home', health, []);
  await approveUntil('home', checked, 'The health check did not finish over the restarted relay');
  const result = await page.evaluate(checked);
  assert.equal(result.verdict, delivered, result.pause_reason);
  await page.screen('ready');
  await relay.relay.next(line => relaySession(line, 'end', keys.relay_pubkey, target, 'reverse'));
  pass('the connector came back by itself after the relay restarted and the page finished its verified check');

  await lab.finish();
  await relay.stop();
});

await checkTeardowns(import.meta.url);
