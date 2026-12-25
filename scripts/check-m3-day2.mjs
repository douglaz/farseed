import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtemp, readFile, rm} from 'node:fs/promises';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {parsePairingCode} from '../www/ui/pairing.js';
import {machineHostKey} from './serve-options.mjs';
import {saveGuidedPoint, serveBrowserHarness} from './serve-browser.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const docker = ['--host', 'unix:///var/run/docker.sock'];
const label = 'label=org.farseed.dev-lab=1';
const machine = 'machine-a';
const delivered = 'Delivered (service and TCP checks only)';
const card = '#tau-poc-targets [data-work-machine="machine-a"]';
const start = card + ' [data-m2-start]';
const selectors = {
  install: 'Install and configure these selected tools',
  repair: 'Diagnose broken services or configuration',
  health: 'Check this machine',
};

function command(program, args, input) {
  const result = spawnSync(program, args, {cwd: root, input, encoding: 'utf8', timeout: 30000});
  assert.equal(result.status, 0, `${program} ${args[0]} failed (${result.status ?? result.error?.code})`);
  return result.stdout.trim();
}

async function browserCheck() {
  const fixture = JSON.parse(await readFile('/dev/stdin', 'utf8'));
  assert.match(fixture.container, /^farseed-dev-lab-[a-f0-9]{12}$/);
  const inside = (args, input) => command('docker', [...docker, 'exec', '-i', fixture.container, ...args], input);
  const fault = action => command('scripts/dev-lab.sh', ['fault', fixture.container, action]);
  const script = await readFile(join(root, 'scripts/pair-machine.sh'));
  // A server's public host key is readable by its logins, who run the pairing command.
  inside(['chmod', '755', '/run/dev-lab']);
  // The service the repair is about already runs, so the setup declares its port as it is.
  inside(['systemctl', 'enable', '--now', 'demo-harness.service']);
  // The pairing command as the login runs it, with this phone's tagged line when given.
  const pair = (...args) => command('docker', [...docker, 'exec', '-i', '--user', 'farseed', '--env', 'HOME=/home/farseed', fixture.container,
    'sh', '-s', '--', '--host', '192.0.2.10', '--host-key', '/run/dev-lab/host_key.pub', ...args], script);
  const expected = parsePairingCode(pair());
  assert.equal(expected.pin, machineHostKey(fixture.key).fingerprint_sha256);

  const scratch = await mkdtemp(join(process.env.TMPDIR, 'm3-day2-'));
  const children = new Set();
  let page;
  try {
    page = await serveBrowserHarness(root, scratch, children).browserFor(fixture, join(scratch, 'profile'), {captureIssues: true});
    const wait = (expression, label) => page.wait(expression, 90000)
      .catch(() => { throw Error(label); });
    const taskFor = prefix => `reports.at(-1)?.tasks?.find(t=>t.machine===${JSON.stringify(machine)} && t.goal?.startsWith(${JSON.stringify(prefix)}))`;
    const done = async prefix => {
      const expr = taskFor(prefix);
      return wait(`(${expr})?.status === 'complete' && (${expr})`, 'Task did not complete: ' + prefix);
    };
    await page.call('Emulation.setDeviceMetricsOverride', {width: 390, height: 844, deviceScaleFactor: 1, mobile: true}, page.sessionId);
    await page.call('Page.navigate', {url: fixture.addresses.page + '/'}, page.sessionId);
    await wait("reports.at(-1)?.store_state==='none'", 'Vault did not load');
    await page.invoke(() => {
      document.querySelector('#tau-passphrase').value = document.querySelector('#tau-confirm').value = 'day two lab vault';
    });
    await page.screen('vault-create');
    await page.tap('#tau-create');
    await page.screen('vault-seed');
    await page.tap('#tau-seed-backup-answer');
    await page.tap('#tau-seed-backup-skip');
    await page.screen('ai-gate');
    await page.tap('#v1-typed');
    await page.screen('home');
    await page.tap('#m2-existing');
    await page.screen('pair-connect');
    const line = await wait("document.querySelector('#m2-pair-command').textContent.match(/--authorize '([^']+)'/)?.[1]", 'The pairing command holds no key');
    const pairing = pair('--authorize', line);
    const observed = await page.invoke(code => {
      const field = document.querySelector('#tau-poc-pairing-code');
      field.value = code;
      field.dispatchEvent(new Event('input', {bubbles: true}));
      const value = part => document.querySelector('#tau-poc-' + part).value;
      return {host:value('host'), port:Number(value('port')), user:value('user'), pin:value('pin'), elevation:value('elevation')};
    }, pairing);
    assert.deepEqual(observed, {...expected, elevation: 'sudo -n'}, 'the code fills the connection and the access it found');
    await page.screen('pair-confirm');
    await page.invoke(name => { document.querySelector('#tau-poc-machine').value = name; }, machine);
    await page.tap('#tau-poc-approve-existing');
    await page.tap('#tau-poc-approve-access');
    await page.tap('#m13-connect');
    await wait("reports.at(-1)?.poc_targets?.some(t=>t.machine==='machine-a')",
      'Existing machine was not saved');
    await page.screen('machine-detail');
    await page.tap('#m2-continue');
    await page.screen('installing');
    await saveGuidedPoint(page, 'machine-a');
    await page.tap(start);
    await page.tap('[data-requirements-decision=approve]');
    const initial = await done(selectors.install);
    assert.equal(initial.verdict, delivered);
    const end = async task => {
      await page.tap(`[data-task="${task.id}"] [data-end-session]`);
      await wait(`!reports.at(-1)?.sessions?.some(s=>s.identity===${JSON.stringify(task.start_session)} && s.session_state!=='ended')`,
        'The work session stayed open');
    };
    await page.screen('ready');
    await end(initial);
    await page.tap('#m4-open-server');
    console.log('PASS existing machine paired, approved and verified over SSH');

    fault('break-config');
    await page.screen('machine-detail');
    await wait("document.querySelector('#m11-health').textContent.includes('Demo service is not running')", 'The stopped service was not reported');
    await page.tap('[data-maintenance=repair]');
    await page.tap('#m11-approve-skip');
    // The setup needed no AI; the repair does.
    await page.screen('ai-gate');
    await page.tap('#v1-choose-own');
    await page.screen('ai-own');
    await page.invoke((url, value) => {
      document.querySelector('#tau-poc-endpoint').value = url;
      document.querySelector('#tau-poc-model').value = 'fixture-a';
      document.querySelector('#tau-poc-key').value = value;
      document.querySelector('#tau-poc-inference-form').requestSubmit();
    }, fixture.settings.chat_endpoint, fixture.inference);
    await wait('reports.at(-1)?.poc_configuration?.key_set', 'Fixture connection not ready');
    await page.screen('installing');
    assert.match(await page.evaluate("document.querySelector('#m2-goal-text').textContent"), /approve the exact change/);
    assert.equal(await page.evaluate("document.querySelector('#m2-progress li:last-child span').textContent"), 'Review findings');
    await page.tap(start);
    const approve = '[data-operator-choice][data-choice="Approve repair"]';
    await wait(`document.querySelector(${JSON.stringify(approve)})?.checkVisibility()`, 'Repair approval was not offered');
    assert.match(await page.evaluate("document.querySelector('[data-operator-question]').textContent"), /port is invalid.*restart/);
    assert.equal(inside(['cat', '/etc/demo-harness/port']), 'invalid');
    await page.tap(approve);
    const repaired = await done(selectors.repair);
    assert.notEqual(repaired.start_session, initial.start_session);
    assert.equal(repaired.verdict, delivered);
    assert.equal(inside(['systemctl', 'is-active', 'demo-harness.service']), 'active');
    assert.equal(inside(['cat', '/etc/demo-harness/port']), '8080');
    assert.equal(inside(['sh', '-c', 'cat /etc/demo-harness/port.before-repair.*']), 'invalid');
    await page.screen('ready');
    await end(repaired);
    await page.tap('#m4-open-server');
    await page.screen('machine-detail');
    assert.match(await page.evaluate("document.querySelector('#m2-machine-latest').textContent"), /Latest check · Delivered/);
    console.log('PASS diagnosis waited for the repair approval and verified the restored service');

    await page.tap('[data-maintenance=health]');
    await page.screen('installing');
    await page.tap(start);
    const health = await done(selectors.health);
    assert.equal(health.verdict, delivered);
    assert.equal(new Set([initial.id, repaired.id, health.id]).size, 3);
    assert.ok(await page.evaluate(`Boolean(reports.at(-1)?.tasks?.some(t=>t.id===${JSON.stringify(initial.id)}))`));
    await page.screen('ready');
    await end(health);
    assert.deepEqual(page.issues, [], 'no console, CSP, browser or uncaught page errors');
    console.log('PASS a new health check retained the earlier work');
  } finally {
    try {
      if (page) await page.close();
    } finally {
      for (const child of children) {
        if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
      }
      await rm(scratch, {recursive: true, force: true, maxRetries: 5});
    }
  }
}

if (process.argv.length === 3 && process.argv[2] === '--browser') {
  await browserCheck();
} else {
  assert.equal(process.argv.length, 2, 'Usage: node scripts/check-m3-day2.mjs');
  const list = () => command('docker', [...docker, 'ps', '--all', '--filter', label, '--format', '{{.Names}}']);
  const before = list().split('\n').sort();
  const lab = spawnSync('scripts/dev-lab.sh', ['smoke'], {cwd: root, stdio:'inherit',
    env:{...process.env, TAU_DEV_LAB_DAY2:'1'}});
  assert.deepEqual(list().split('\n').sort(), before, 'Disposable containers were left behind');
  assert.equal(lab.status, 0, 'Day-2 lab did not pass');
  console.log('PASS Day-2 repair through the disposable lab (0 sat)');
}
