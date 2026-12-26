// The Standard AI Bundle and its Day-2 repair on disposable Debian, Ubuntu and Arch machines: the
// real browser harness -> farseed-relay serve -> one farseed-relay agent per machine -> Docker sshd.
// Scripted responses and offline tool probes: 0 sat, no internet. Teardown is checked on success,
// failure and interruption. Usage: node scripts/check-m6-distros.mjs (web shell).
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {rm} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import {recipes} from '../www/ui/recipes.js';
import {checkTeardowns, delivered, docker, pass, relayBinary, run, runCheck, teardownCase, withBundleLab} from './bundle-lab.mjs';

const install = 'Install and configure these selected tools';
const repair = 'Diagnose broken services or configuration';
const health = 'Check this machine';
const approve = '[data-operator-choice][data-choice="Approve repair"]';
const verified = Object.fromEntries(recipes.map(item => [item.id, item.service ? 'service' : 'cli']));
const ids = recipes.map(item => item.id);
const home = '/home/farseed';
const hermes = `${home}/.hermes/config.yaml`, openclaw = `${home}/.openclaw/openclaw.json`;

// Each machine's faults, by round. Every machine sees every action; Arch also loses a service's own
// binary and takes a second round, so a repaired machine is broken and repaired again.
const matrix = {
  debian: {manager: 'dpkg', rounds: [
    [['break-config', 'hermes'], ['break-service', 'openclaw'], ['break-binary', 'codex']]]},
  ubuntu: {manager: 'dpkg', rounds: [
    [['break-config', 'openclaw'], ['break-service', 'hermes'], ['break-binary', 'claude-code']]]},
  arch: {manager: 'pacman', rounds: [
    [['break-config', 'hermes'], ['break-binary', 'openclaw']],
    [['break-service', 'hermes'], ['break-binary', 't3code']]]},
};

// Settings a user made before the bundle: values of their own, another port, and one required value
// missing. The setup changes only the gateway's own three values.
const seeded = {
  [hermes]: 'display: compact\n# set by hand\nmodel: user-choice\n',
  [openclaw]: '{"note": "set by hand", "gateway": {"port": 19000, "bind": "loopback"}}\n',
  [`${home}/.hermes/.env`]: 'SYNTHETIC_SETTING=kept\n',
  [`${home}/.codex/config.toml`]: 'note = "set by hand"\n',
};

function seed({inside}) {
  for (const [path, text] of Object.entries(seeded)) {
    inside(['su', 'farseed', '-c', `umask 077 && mkdir -p "$(dirname "${path}")" && cat > "${path}"`], text);
  }
}

function checkSettings({inside}, when) {
  const read = path => inside(['cat', path]) + '\n';
  for (const path of Object.keys(seeded).filter(path => path !== openclaw)) assert.equal(read(path), seeded[path], `${path} ${when}`);
  assert.deepEqual(JSON.parse(read(openclaw)), {note: 'set by hand', gateway: {port: 18789, bind: 'loopback', mode: 'local'}}, `${openclaw} ${when}`);
}

// Every timestamped backup with its content hash, as {path: hash}.
function backups({inside}) {
  const lines = inside(['sh', '-c', `find ${home} /etc/systemd/system -name '*.bak-*' -type f -exec sha256sum {} +`]).split('\n').filter(Boolean);
  const found = Object.fromEntries(lines.map(line => line.split(/ +/).reverse()));
  for (const path of Object.keys(found)) assert.match(path, /\.bak-\d{8}T\d{6}Z$/);
  return found;
}

// Identity and modification time of each tool's files: a repair must leave healthy tools untouched.
const fileStates = ({inside}, tools) => inside(['sh', '-c', tools.map(id => {
  const item = recipes.find(item => item.id === id);
  return `PATH=${home}/.local/bin:$PATH; stat -Lc '%n %i %Y' "$(command -v ${item.checks[0].split(' ')[0]})" ${
    item.service ? `/etc/systemd/system/${item.service}; sv status /etc/sv/${id} | cut -d')' -f1` : ''}`;
}).join('\n')]);

function checkInstall(machine, distro, {manager}) {
  const {inside, attempt} = machine;
  assert.equal(inside(['sh', '-c', '. /etc/os-release && echo "$ID"']), distro);
  for (const foreign of manager === 'pacman' ? ['apt-get', 'dpkg'] : ['pacman']) {
    assert.notEqual(attempt('sh', '-c', `command -v ${foreign}`).status, 0, `${foreign} on ${distro}`);
  }
  inside([manager, manager === 'pacman' ? '-Q' : '-s', 'curl', 'ca-certificates', 'git', 'nodejs']);
  for (const command of ['hermes', 'claude', 'agy', 'openclaw', 'codex', 't3']) {
    assert.equal(inside(['su', '-', 'farseed', '-c', `readlink -f "$(command -v ${command})"`]), `${home}/.local/bin/${command}`);
  }
  assert.match(inside(['su', '-', 'farseed', '-c', 'echo "$PATH"']), /\/home\/farseed\/\.local\/bin/, 'the login shell finds ~/.local/bin');
  checkSettings(machine, 'after the install');

  // A re-run and an upgrade keep every earlier backup and settle: the third run adds nothing.
  const first = backups(machine);
  const original = Object.keys(first).filter(path => path.startsWith(openclaw));
  assert.equal(original.length, 1);
  assert.equal(inside(['cat', original[0]]) + '\n', seeded[openclaw], 'the backup holds the settings from before the install');
  inside(['farseed-lab-install', ...ids]);
  const second = backups(machine);
  for (const [path, hash] of Object.entries(first)) assert.equal(second[path], hash, `${path} was kept`);
  const before = fileStates(machine, ids);
  inside(['farseed-lab-install', ...ids]);
  assert.deepEqual(backups(machine), second, 'a re-run without changes adds no backup');
  assert.equal(fileStates(machine, ids), before, 'a re-run without changes touches nothing');

  // An update whose settings fail their check, and one whose service does not start.
  for (const rejected of ['config', 'unit']) {
    const result = attempt('farseed-lab-install', '--reject-update', rejected, 'hermes', 'openclaw');
    assert.equal(result.status, 1, result.stderr);
    assert.equal(result.stderr.match(/rolled back/g)?.length, 2, result.stderr);
    for (const service of ['hermes', 'openclaw']) inside(['systemctl', 'is-active', `${service}.service`]);
    checkSettings(machine, `after a rejected ${rejected} update`);
  }
  pass(`${distro}: backups preserved, re-runs settled and rejected updates rolled back`);
}

async function day2(lab, page, machine, distro, faults) {
  const {startUntil, wait} = lab;
  const broken = [...new Set(faults.map(([, tool]) => tool))];
  const healthy = ids.filter(id => !broken.includes(id));
  const withdrawn = Object.fromEntries(ids.map(id => [id, broken.includes(id) ? '' : verified[id]]));
  const untouched = fileStates(machine, healthy);
  // Open Check health while the server is healthy, then inject faults before starting it.
  // A free read after a fault can legitimately replace this action with Diagnose & fix.
  const checkHealth = '[data-maintenance=health]';
  if (!(await page.evaluate(`document.querySelector(${JSON.stringify(checkHealth)}).checkVisibility()`))) {
    // A previous round may have left a warning in the dashboard's cached reading.
    await page.tap('#m11-check-now');
  }
  let previous = await lab.taskIds(distro, health);
  await page.tap(checkHealth);
  await page.screen('installing');
  for (const [kind, tool] of faults) machine.fault(kind, tool);
  const kept = backups(machine);
  const checked = lab.newTask(distro, health, previous);
  await startUntil(distro, checked, `${distro}: the health check did not complete`);
  const found = await page.evaluate(checked);
  assert.equal(found.verdict, 'Handed over with findings');
  await lab.endSession(found);
  await page.tap('#m4-back');
  await page.screen('machine-detail');
  assert.deepEqual(await lab.toolPills(), withdrawn, `${distro}: health withdraws only ${broken.join(' and ')}`);
  const failing = await page.evaluate("[...document.querySelectorAll('#m2-machine-tools li')].filter(li => li.textContent.includes('Check failed')).map(li => li.dataset.tool)");
  assert.deepEqual(failing, ids.filter(id => broken.includes(id)));

  previous = await lab.taskIds(distro, repair);
  await page.tap('[data-maintenance=repair]');
  await page.tap('#m11-approve-skip');
  await page.screen('installing');
  await startUntil(distro, `document.querySelector(${JSON.stringify(approve)})?.checkVisibility()`, `${distro}: no repair approval`);
  const question = await page.evaluate("document.querySelector('[data-operator-question]').textContent");
  const cause = {'break-config': 'settings', 'break-service': 'service', 'break-binary': 'binary'};
  for (const {id, name} of recipes) {
    const fault = faults.find(([, tool]) => tool === id);
    assert.equal(question.includes(`${name} (`), Boolean(fault), question);
    if (fault) assert.ok(question.includes(`${name} (${cause[fault[0]]})`), question);
  }
  assert.deepEqual(backups(machine), kept, 'nothing changed before the approval');
  await page.tap(approve);
  const repaired = await wait(lab.newTask(distro, repair, previous), `${distro}: the repair did not complete`, 180000);
  assert.equal(repaired.verdict, delivered, repaired.pause_reason);
  await page.screen('ready');
  await lab.endSession(repaired);
  await page.tap('#m4-open-server');
  await page.screen('machine-detail');
  assert.deepEqual(await lab.toolPills(), verified, `${distro}: every tool is verified again`);
  checkSettings(machine, 'after the repair');
  const after = backups(machine);
  for (const [path, hash] of Object.entries(kept)) assert.equal(after[path], hash, `${path} was kept`);
  assert.equal(fileStates(machine, healthy), untouched, 'the repair left healthy tools alone');
  pass(`${distro}: ${faults.map(fault => fault.join(' ')).join(' and ')} withdrew only ${broken.join(' and ')}, then repaired`);
}

// A lab killed outright: with a machine of each distribution running, or while it starts one.
if (process.argv[2] === '--starting') {
  await withBundleLab('m6-starting', async lab => {
    await rm(lab.scratch, {recursive: true});
    console.log(lab.labels.at(-1));
    await lab.machine();
  });
}
if (process.argv[2] === '--kill') {
  await withBundleLab('m6-killed', async lab => {
    for (const distro of Object.keys(matrix)) console.log((await lab.machine(distro)).container);
    await rm(lab.scratch, {recursive: true});
    process.kill(process.pid, 'SIGKILL');
  });
}
await teardownCase('m6-teardown', async lab => {
  const binary = relayBinary();
  const machine = await lab.machine('arch');
  await lab.certificate();
  const key = await lab.connectorKey(binary);
  const client = await lab.connectorKey(binary, 'client');
  await lab.startRelay(binary, client.pubkey, [{target: 'arch-lab:22', sshPort: machine.sshPort, key}]);
});

await withBundleLab('m6-distros', async lab => {
  const binary = relayBinary();
  const machines = {};
  const routes = [];
  for (const distro of Object.keys(matrix)) {
    machines[distro] = await lab.machine(distro);
    seed(machines[distro]);
    routes.push({target: `${distro}-lab:22`, sshPort: machines[distro].sshPort, key: await lab.connectorKey(binary, distro)});
  }
  await lab.certificate();
  const {page, keys} = await lab.openPage(machines.debian, 'distros');
  const relay = await lab.startRelay(binary, keys.relay_pubkey, routes);
  for (const [distro, profile] of Object.entries(matrix)) {
    const machine = machines[distro];
    await lab.addMachine(line => machine.pairCode(`${distro}-lab`, '--authorize', line, '--relay', relay.url), distro, relay.url);
    const installed = lab.newTask(distro, install, []);
    await lab.startUntil(distro, installed, `${distro}: the bundle install did not complete`);
    const task = await page.evaluate(installed);
    assert.equal(task.verdict, delivered, task.pause_reason);
    assert.equal(task.requests, 0, 'the standard setup asks the AI for nothing');
    await page.screen('ready');
    await lab.endSession(task);
    await page.tap('#m4-open-server');
    await page.screen('machine-detail');
    assert.deepEqual(await lab.toolPills(), verified);
    pass(`${distro}: the bundle installed over the reverse relay and every tool is verified`);
    checkInstall(machine, distro, profile);
    for (const faults of profile.rounds) await day2(lab, page, machine, distro, faults);
  }
  await lab.finish();
  await relay.stop();
});

await checkTeardowns(import.meta.url);

const killed = await runCheck(fileURLToPath(import.meta.url), ['--kill'], 300000);
assert.equal(killed.status, null, killed.stderr);
const machines = killed.stdout.match(/^farseed-dev-lab-[a-f0-9]{12}$/gm);
assert.equal(machines?.length, Object.keys(matrix).length);
const listed = (...filter) => run('docker', [...docker, 'ps', '--all', '--format', '{{.Names}}', ...filter]).split('\n').filter(Boolean);
const starting = spawn(process.execPath, [fileURLToPath(import.meta.url), '--starting'], {stdio: ['ignore', 'pipe', 'ignore']});
const over = once(starting, 'exit');
const own = String((await once(starting.stdout, 'data'))[0]).trim();
let begun = [];
// The pause between two looks lets this process hear that the lab ended by itself.
for (const until = Date.now() + 60000; !begun.length && starting.exitCode === null && Date.now() < until; await new Promise(setImmediate)) {
  begun = listed('--filter', `label=${own}`);
}
starting.kill('SIGKILL');
assert.deepEqual(await over, [null, 'SIGKILL'], 'the lab still ran when it was killed');
assert.equal(begun.length, 1, 'the lab was killed while its machine started');
machines.push(...begun);
const running = () => listed().filter(name => machines.includes(name));
for (let tries = 0; running().length; tries++) {
  assert.ok(tries < 100, `a killed lab left ${running().join(', ')} behind`);
  await new Promise(done => setTimeout(done, 200));
}
pass('the machines of a killed lab turn themselves off');
