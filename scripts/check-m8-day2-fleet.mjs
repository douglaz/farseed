// Several servers kept from one phone, from Day-2 work to recovery: the real browser harness at
// 390x844 -> farseed-relay serve -> one farseed-relay agent per machine -> disposable Docker sshd.
// Two servers get the bundle and keep their own state while the page moves between them; one takes
// a settings backup, loses settings and gets them back; the vault shows its recovery phrase again,
// locks, unlocks and reloads; a server leaves the list and returns. Scripted responses and offline
// tool probes: 0 sat, no internet, loopback only. Usage: node scripts/check-m8-day2-fleet.mjs (web shell).
import assert from 'node:assert/strict';
import {join} from 'node:path';
import {recipes} from '../www/ui/recipes.js';
import {checkTeardowns, delivered, pass, relayBinary, root, runCheck, teardownCase, withBundleLab} from './bundle-lab.mjs';

const install = 'Install and configure these selected tools';
const health = 'Check this machine';
const backup = 'Back up the settings';
const restore = 'Restore the settings';
const verified = Object.fromEntries(recipes.map(item => [item.id, item.service ? 'service' : 'cli']));
const home = '/home/farseed';
const backups = `${home}/.farseed/backups`;
// Settings a user made by hand before the backup, on the first server only.
const seeded = {
  [`${home}/.hermes/config.yaml`]: 'display: compact\n# set by hand\nmodel: user-choice\n',
  [`${home}/.hermes/.env`]: 'SYNTHETIC_SETTING=kept\n',
  [`${home}/.codex/config.toml`]: 'note = "set by hand"\n',
};
const servers = {alpha: {distro: 'debian', target: 'alpha-lab:22'}, beta: {distro: 'ubuntu', target: 'beta-lab:22'}};

await teardownCase('m8-teardown', async lab => {
  const binary = relayBinary();
  const machine = await lab.machine();
  await lab.certificate();
  const client = await lab.connectorKey(binary, 'client');
  await lab.startRelay(binary, client.pubkey, [{target: servers.alpha.target, sshPort: machine.sshPort, key: await lab.connectorKey(binary)}]);
});

// Both themes at 390x844, with the contrast, overflow, single-action and dead-end guard after every step.
const screens = await runCheck(join(root, 'scripts/check-m5-flows.mjs'), ['fleet', 'backups', 'offboard', 'recovery'], 180000);
assert.equal(screens.status, 0, screens.stdout + screens.stderr);
pass('fleet, backup, offboarding and recovery screens: dark and light, contrast, overflow, one sticky action and no dead end');

await withBundleLab('m8-day2-fleet', async lab => {
  const {guard, startUntil, wait} = lab;
  const binary = relayBinary();
  const routes = [];
  for (const [name, server] of Object.entries(servers)) {
    server.machine = await lab.machine(server.distro);
    routes.push({target: server.target, sshPort: server.machine.sshPort, key: await lab.connectorKey(binary, name)});
  }
  const {alpha, beta} = servers;
  // A third address, answered by alpha until its connector stops for good.
  routes.push({target: 'spare-lab:22', sshPort: alpha.machine.sshPort, key: await lab.connectorKey(binary, 'spare')});
  for (const [path, text] of Object.entries(seeded)) {
    alpha.machine.inside(['su', 'farseed', '-c', `umask 077 && mkdir -p "$(dirname "${path}")" && cat > "${path}"`], text);
  }
  await lab.certificate();
  const {page, keys} = await lab.openPage(alpha.machine, 'distros');
  const relay = await lab.startRelay(binary, keys.relay_pubkey, routes);
  const relayHost = new URL(relay.url).host;
  const read = (machine, path) => machine.inside(['cat', path]) + '\n';

  // Each server's card on the home screen: {name: {health, reach, tools, work}}.
  // Home refreshes each status and reads each server's health by itself, so read the cards once both have ended.
  const cards = async () => {
    await wait(`!document.querySelector('[data-checking]') &&
      ![...document.querySelectorAll('#m2-home-machines .pill')].some(pill => pill.textContent === 'Checking…')`,
      'A server kept Checking…');
    return page.evaluate(`Object.fromEntries([...document.querySelectorAll('#m2-home-machines [data-machine-name]')].map(card =>
      [card.dataset.machineName, {health: card.querySelector('.pill').textContent, reach: card.querySelector('[data-server-reach]')?.textContent,
        tools: card.querySelector('[data-server-tools]')?.textContent, work: card.querySelector('[data-server-work]')?.textContent}]))`);
  };
  const card = name => `#m2-home-machines [data-machine-name="${name}"]`;
  const healthy = {health: 'Healthy', tools: '6 AI tools verified · Hermes is the default assistant'};
  async function openServer(name) {
    await guard('home');
    await page.tap(card(name));
    await guard('machine-detail');
  }
  async function toHome() {
    await page.tap('#m4-back');
    await guard('home');
  }
  // One goal on the open server, from its button to its verdict; `approve` answers the model's question.
  async function work(name, action, prefix, approve) {
    const previous = await lab.taskIds(name, prefix);
    if (!(await page.evaluate(`document.querySelector('[data-maintenance=${action}]').checkVisibility()`))) await page.tap('#m8-backups summary');
    await page.tap(`[data-maintenance=${action}]`);
    await guard('installing');
    const done = lab.newTask(name, prefix, previous);
    if (approve) {
      await startUntil(name, `document.querySelector(${JSON.stringify(approve)})?.checkVisibility()`, `${name}: no question for ${action}`);
      const question = await page.evaluate("document.querySelector('[data-operator-question]').textContent");
      await page.tap(approve);
      return {question, task: await wait(done, `${name}: ${action} did not complete`, 180000)};
    }
    await startUntil(name, done, `${name}: ${action} did not complete`);
    return {task: await page.evaluate(done)};
  }

  await lab.pair(line => alpha.machine.pairCode('spare-lab', '--authorize', line, '--relay', relay.url), 'spare', relay.url);
  await relay.stopAgent();

  // 1. Two servers, each with the bundle, each with its own state.
  for (const [name, {machine, target}] of Object.entries(servers)) {
    await lab.addMachine(line => name === 'alpha' ? machine.pairBehindNat(relay.url, target, '--authorize', line)
      : machine.pairCode(target.split(':')[0], '--authorize', line, '--relay', relay.url), name, relay.url);
    const installed = lab.newTask(name, install, []);
    await startUntil(name, installed, `${name}: the bundle install did not complete`);
    const task = await page.evaluate(installed);
    assert.equal(task.verdict, delivered, task.pause_reason);
    await guard('ready');
    await lab.endSession(task);
    await page.tap('#m4-open-server');
    await guard('machine-detail');
    assert.deepEqual(await lab.toolPills(), verified, `${name}: every tool is verified`);
  }
  await toHome();
  const sparePill = `${card('spare')} .pill`;
  await wait(`document.querySelector(${JSON.stringify(sparePill)})?.textContent === 'Unreachable'`,
    'Home did not show the server whose connector stopped as unreachable');
  const reach = name => `${servers[name].target.split(':')[0]} · Via relay ${relayHost}`;
  const fleet = {
    spare: {health: 'Unreachable', reach: `spare-lab · Via relay ${relayHost}`, tools: 'No AI tools verified yet'},
    alpha: {...healthy, reach: reach('alpha')}, beta: {...healthy, reach: reach('beta')},
  };
  assert.deepEqual(await cards(), fleet, 'each server has its own card');
  await openServer('alpha');
  assert.deepEqual(await lab.toolPills(), verified, 'alpha keeps its verified tools after work on beta');
  await page.tap('#m8-backups summary');
  await toHome();
  await openServer('beta');
  assert.equal(await page.evaluate("document.querySelector('#m8-backups').open"), false, 'a fold opened on alpha stays closed on beta');
  await toHome();
  await openServer('alpha');
  assert.equal(await page.evaluate("document.querySelector('#m8-backups').open"), true, 'alpha keeps its open fold');
  pass('two servers behind one relay keep their own cards, verified tools and open folds');

  // 2. A settings backup on alpha, lost settings, and the restore that brings them back.
  assert.equal(await page.evaluate("document.querySelector('#m8-backup-latest').textContent"), 'No backup taken from this phone yet.');
  const saved = await work('alpha', 'backup', backup);
  assert.equal(saved.task.verdict, delivered, saved.task.pause_reason);
  await guard('ready');
  assert.equal(await page.evaluate("document.querySelector('#ready-title').textContent"), 'alpha settings are backed up');
  await lab.endSession(saved.task);
  await page.tap('#m4-open-server');
  await guard('machine-detail');
  const [first, ...others] = alpha.machine.inside(['ls', backups]).split('\n');
  assert.match(first, /^\d{8}T\d{6}Z$/);
  assert.deepEqual(others, [], 'one backup was taken');
  assert.equal(alpha.machine.inside(['stat', '-c', '%U %a', `${backups}/${first}`]), 'farseed 700', 'the backup is the login user’s alone');
  for (const path of Object.keys(seeded)) {
    assert.equal(read(alpha.machine, path.replace(home, `${backups}/${first}`)), read(alpha.machine, path), `the backup holds ${path}`);
  }
  const stamp = first.replace(/^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d).*$/, '$1-$2-$3 $4:$5');
  assert.equal(await page.evaluate("document.querySelector('#m8-backup-latest').textContent"), `Last backup: ${stamp} UTC.`);
  const kept = Object.fromEntries(Object.keys(seeded).map(path => [path, read(alpha.machine, path)]));
  const snapshot = alpha.machine.inside(['sh', '-c', `cd ${backups}/${first} && find . -type f -exec sha256sum {} + | sort`]);

  alpha.machine.fault('wipe-config', 'hermes');
  alpha.machine.fault('wipe-config', 'codex');
  // The page's own status read may see Hermes stopped first: it then offers the repair in place of the check.
  const previous = await lab.taskIds('alpha', health);
  const offered = await page.evaluate(`(() => {
    const button = name => document.querySelector('[data-maintenance=' + name + ']');
    if (button('health').checkVisibility()) { button('health').click(); return 'health'; }
    return button('repair').checkVisibility() && button('repair').textContent;
  })()`);
  let tools = fleet.alpha.tools;
  if (offered === 'health') {
    await guard('installing');
    const done = lab.newTask('alpha', health, previous);
    await startUntil('alpha', done, 'alpha: health did not complete');
    const task = await page.evaluate(done);
    assert.equal(task.verdict, 'Handed over with findings');
    await lab.endSession(task);
    await page.tap('#m4-back');
    await guard('machine-detail');
    assert.deepEqual(await lab.toolPills(), {...verified, hermes: ''}, 'the health check withdraws only Hermes');
    tools = '5 AI tools verified · Hermes needs attention';
  } else assert.equal(offered, 'Diagnose & fix problem', 'a stopped service offers its repair');
  await toHome();
  assert.deepEqual(await cards(), {...fleet, alpha: {health: 'Needs attention', reach: reach('alpha'), tools}}, 'only alpha needs attention');
  await openServer('beta');
  assert.deepEqual(await lab.toolPills(), verified, 'beta is untouched by the fault on alpha');
  await toHome();
  await openServer('alpha');

  const answer = '[data-operator-choice][data-choice="Restore backup"]';
  const restored = await work('alpha', 'restore', restore, answer);
  assert.ok(restored.question.includes(first) && restored.question.includes('backed up first'), restored.question);
  assert.equal(restored.task.verdict, delivered, restored.task.pause_reason);
  await guard('ready');
  assert.equal(await page.evaluate("document.querySelector('#ready-title').textContent"), 'alpha settings are restored');
  await lab.endSession(restored.task);
  await page.tap('#m4-open-server');
  await guard('machine-detail');
  assert.deepEqual(await lab.toolPills(), verified, 'every tool on alpha is verified again');
  for (const [path, text] of Object.entries(kept)) assert.equal(read(alpha.machine, path), text, `${path} is back`);
  const [, second, ...more] = alpha.machine.inside(['ls', backups]).split('\n');
  assert.ok(/^\d{8}T\d{6}Z-before-restore$/.test(second) && second > first && !more.length, 'the restore first kept the settings it replaced, under a name of its own');
  assert.equal(alpha.machine.inside(['sh', '-c', `cd ${backups}/${first} && find . -type f -exec sha256sum {} + | sort`]), snapshot, 'the backup itself is unchanged');
  await toHome();
  assert.deepEqual(await cards(), fleet, 'both servers are healthy again');
  pass('a settings backup outlived wiped settings; an approved restore brought them and the verified tools back');

  // 3. The recovery phrase again, App Lock and a reload, in the light theme: the same servers each time.
  await page.tap('#m2-theme');
  assert.equal(await page.evaluate('document.documentElement.dataset.theme'), 'light');
  await page.tap('#m4-vault-options summary');
  await guard('home');
  await page.tap('#tau-redisplay');
  await lab.unlock();
  await wait("document.querySelectorAll('#tau-seed-backup-words li').length === 12", 'The recovery phrase was not shown again');
  await guard('vault-seed');
  const phrase = await page.evaluate("[...document.querySelectorAll('#tau-seed-backup-words li')].map(word => word.textContent).join(' ')");
  await page.tap('#tau-seed-backup-answer');
  await wait("reports.at(-1)?.seed_backup_stage === 'answering'", 'The re-entry check did not open');
  await guard('vault-seed');
  await page.invoke(words => { document.querySelector('#tau-seed-backup-input').value = words; }, phrase);
  await page.tap('#tau-seed-backup-check');
  await guard('home');
  assert.equal((await page.report()).seed_backup_completion, 'full_reentry', 'all twelve words were re-entered');
  assert.deepEqual(await cards(), fleet, 'the servers are as they were after the recovery phrase');
  await page.tap('#tau-lock');
  await lab.unlock();
  await guard('home');
  assert.deepEqual(await cards(), fleet, 'the servers are as they were after App Lock');
  const reload = async () => {
    await page.call('Page.reload', {}, page.sessionId);
    await lab.unlock();
    await guard('home');
  };
  await reload();
  assert.equal(await page.evaluate('document.documentElement.dataset.theme'), 'light');
  assert.deepEqual(await cards(), fleet, 'the servers are as they were after a reload');
  await openServer('alpha');
  assert.deepEqual(await lab.toolPills(), verified, 'alpha’s verified tools outlive the reload');
  assert.equal(await page.evaluate("document.querySelector('#m8-backup-latest').textContent"), `Last backup: ${stamp} UTC.`);
  pass('the recovery phrase shown again, App Lock and a reload each returned to the same servers');

  // 4. A server leaves the list with its reminders, stays away through a reload, and comes back untouched.
  const authorized = read(alpha.machine, `${home}/.ssh/authorized_keys`);
  await page.tap('#m2-task-logs summary');
  await page.tap('#m8-remove');
  await guard('remove-server');
  await page.wait("document.querySelector('#m8-remove-server').innerText.includes('Remove alpha?')");
  const reminders = await page.evaluate("document.querySelector('#m8-remove-server').innerText");
  for (const words of ['Remove alpha?', 'stop farseed-relay agent', '[[agent]] entry', 'alpha-lab:22 from this browser’s [[client]] destinations',
    '~/.ssh/authorized_keys for farseed', 'no AI credit key to revoke', 'Nothing on the server is stopped, changed or deleted']) {
    assert.ok(reminders.includes(words), `${words}: ${reminders}`);
  }
  await page.tap('#m8-remove-confirm');
  await guard('home');
  const {alpha: gone, ...rest} = fleet;
  assert.deepEqual(await cards(), rest, 'alpha left the list');
  assert.match(await page.evaluate("document.querySelector('#m8-home-notice').textContent"), /alpha was removed from this list/);
  await reload();
  assert.deepEqual(await cards(), rest, 'alpha stays removed after a reload');
  await page.tap('#m4-vault-options summary');
  await guard('home');
  await page.tap('[data-restore-server="alpha"]');
  await guard('home');
  assert.deepEqual(await cards(), fleet, 'alpha is back as it was');
  assert.equal(read(alpha.machine, `${home}/.ssh/authorized_keys`), authorized, 'removing the server changed nothing on it');
  // The restored server still works: its key and connector were left alone, and the inference key a reload cleared is asked for again.
  await page.tap(card('alpha'));
  await guard('machine-detail');
  const earlier = await lab.taskIds('alpha', health);
  await page.tap('[data-maintenance=health]');
  await lab.enterInferenceKey();
  const again = lab.newTask('alpha', health, earlier);
  await startUntil('alpha', again, 'alpha: the health check after the restore did not complete');
  assert.equal((await page.evaluate(again)).verdict, delivered);
  await guard('ready');
  pass('a removed server showed its reminders, stayed away through a reload and came back working');

  await lab.finish();
  await relay.stop();
});

await checkTeardowns(import.meta.url);
