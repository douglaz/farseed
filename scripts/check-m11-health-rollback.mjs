// Server health without the AI, and restore points with one-tap rollback: the real browser harness
// at 390x844 -> farseed-relay serve -> one farseed-relay agent per machine -> disposable Docker sshd
// (Debian, Ubuntu and Arch profiles, with the lab's systemctl, journalctl and df stand-ins).
// Health is read by fixed commands only: the health lab ends with 0 model requests and no task,
// session or credit. 0 sat, no internet, loopback only.
// Usage: node scripts/check-m11-health-rollback.mjs (web shell).
import assert from 'node:assert/strict';
import {checkTeardowns, pass, relayBinary, teardownCase, withBundleLab} from './bundle-lab.mjs';

const servers = {
  alpha: {distro: 'debian', target: 'alpha-lab:22'},
  beta: {distro: 'ubuntu', target: 'beta-lab:22'},
  gamma: {distro: 'arch', target: 'gamma-lab:22'},
};
// A saved server whose address now answers with another machine's host key.
const moved = 'moved-lab:22';

await teardownCase('m11-teardown', async lab => {
  const binary = relayBinary();
  const machine = await lab.machine();
  await lab.certificate();
  const client = await lab.connectorKey(binary, 'client');
  await lab.startRelay(binary, client.pubkey, [{target: servers.alpha.target, sshPort: machine.sshPort, key: await lab.connectorKey(binary)}]);
});

// What every lab below shares: the machines behind one relay, each paired from the page.
async function fleet(lab, extra = []) {
  const binary = relayBinary();
  const routes = [];
  for (const [name, server] of Object.entries(servers)) {
    server.machine = await lab.machine(server.distro);
    routes.push({target: server.target, sshPort: server.machine.sshPort, key: await lab.connectorKey(binary, name)});
  }
  for (const {name, target, machine} of extra) {
    routes.push({target, sshPort: servers[machine].machine.sshPort, key: await lab.connectorKey(binary, name)});
  }
  await lab.certificate();
  const {page, keys} = await lab.openPage(servers.alpha.machine, 'distros');
  const relay = await lab.startRelay(binary, keys.relay_pubkey, routes);
  for (const [name, {machine, target}] of Object.entries(servers)) {
    await lab.addMachine(machine.pairCode(target.split(':')[0], '--relay', relay.url), name, relay.url);
    machine.inside(['lab-control', 'install-key'], (await lab.publicKeys(name)).authorized_keys + '\n');
  }
  return {page, relay};
}

// The page's own view of the servers.
function views(lab, page) {
  const card = name => `#m2-home-machines [data-machine-name="${name}"]`;
  // Each card on the home screen, in the order shown.
  const cards = () => page.evaluate(`Object.fromEntries([...document.querySelectorAll('#m2-home-machines [data-machine-name]')].map(card =>
    [card.dataset.machineName, {
      pill: card.querySelector('.pill').textContent,
      tone: card.querySelector('.pill').dataset.tone,
      health: card.querySelector('.health')?.dataset.health,
      stale: card.querySelector('.health')?.hasAttribute('data-stale') ?? false,
      meters: Object.fromEntries([...card.querySelectorAll('[data-meter]')].map(row => [row.dataset.meter, row.querySelector('meter').value])),
      services: card.querySelector('[data-health-services]')?.textContent,
      age: card.querySelector('[data-health-age]')?.textContent,
      hint: card.querySelector('[data-health-hint]')?.textContent,
    }]))`);
  // The time of each server's saved reading, as the page keeps it.
  const checked = () => page.evaluate(`Object.fromEntries(Object.entries(JSON.parse(localStorage.getItem('farseed-servers')).known)
    .map(([name, server]) => [name, server.health?.checked_utc]))`);
  const settled = "!document.querySelector('#m2-home-machines [data-checking]')";
  async function toHome() {
    await page.tap('#m4-back');
    await lab.guard('home');
  }
  async function openServer(name) {
    await lab.guard('home');
    await page.tap(card(name));
    await lab.guard('machine-detail');
  }
  // Every server read again from the home screen, each newer than `before`.
  async function checkAll(names, before = {}) {
    await page.tap('#m11-check-all');
    await lab.wait(`(() => { const known = JSON.parse(localStorage.getItem('farseed-servers')).known;
      return ${JSON.stringify(names)}.every(name => (known[name]?.health?.checked_utc ?? 0) > (${JSON.stringify(before)}[name] ?? 0)) && ${settled}; })()`,
      'The servers were not all read', 120000);
    return cards();
  }
  // The page's clock, moved forward; the worker and the servers keep the real time.
  const shiftClock = seconds => page.evaluate(`(() => { window.realNow ??= Date.now.bind(Date); Date.now = () => window.realNow() + ${seconds * 1000}; })()`);
  // Nothing here started work, opened a session or touched credit.
  async function free() {
    const report = await page.report();
    assert.deepEqual([report.tasks ?? [], report.sessions ?? [], report.credit ?? null], [[], [], null], 'no task, no session and no credit');
  }
  return {card, cards, checked, toHome, openServer, checkAll, shiftClock, free, settled};
}

const percent = value => Number.isInteger(value) && value >= 0 && value <= 100;

await withBundleLab('m11-health', async lab => {
  const {guard, wait} = lab;
  const {page, relay} = await fleet(lab, [{name: 'moved', target: moved, machine: 'alpha'}]);
  const {card, cards, checked, toHome, openServer, checkAll, shiftClock, free, settled} = views(lab, page);
  const {alpha, beta, gamma} = servers;
  // Hermes and OpenClaw were installed by hand on two servers; the third has no bundle service.
  for (const {machine} of [alpha, beta]) {
    machine.inside(['farseed-lab-install', 'hermes', 'openclaw']);
    for (const unit of ['hermes.service', 'openclaw.service']) machine.inside(['systemctl', 'enable', '--now', unit]);
  }
  // The address beta's pairing code names is answered by alpha's sshd.
  await lab.addMachine(beta.machine.pairCode(moved.split(':')[0], '--relay', relay.url), 'moved', relay.url);
  await toHome();
  // The first server was saved with the fixture's own relay; it leaves the list and is never read.
  await openServer('relay-enrollment');
  await page.tap('#m2-task-logs summary');
  await page.tap('#m8-remove');
  await guard('remove-server');
  await page.tap('#m8-remove-confirm');
  await guard('home');

  // 1. Three paired servers on the home screen, read without the AI.
  assert.deepEqual(Object.values(await cards()).map(server => server.health), [undefined, undefined, undefined, undefined],
    'a server that was only paired is not read until Check now');
  let fleetCards = await checkAll(['alpha', 'beta', 'gamma', 'moved']);
  for (const name of ['alpha', 'beta', 'gamma']) {
    const server = fleetCards[name];
    assert.equal(server.health, 'ok', `${name}: ${JSON.stringify(server)}`);
    assert.deepEqual(Object.keys(server.meters), ['cpu', 'ram', 'disk'], name);
    assert.ok(Object.values(server.meters).every(percent), `${name}: ${JSON.stringify(server.meters)}`);
    assert.ok(server.meters.ram > 0 && server.meters.disk > 0, `${name} reports used memory and disk`);
    assert.equal(server.age, 'Checked just now', name);
    assert.equal(server.stale, false, name);
  }
  assert.equal(fleetCards.alpha.services, '2 of 2 services running');
  assert.equal(fleetCards.beta.services, '2 of 2 services running');
  assert.equal(fleetCards.gamma.services, 'No bundle service yet');
  await guard('home');
  await free();
  pass('three paired servers (Debian, Ubuntu, Arch) show live CPU, RAM, disk and service health on Home, with no task, session or credit');

  // A wrong host key refuses the read, and says what to do.
  assert.deepEqual([fleetCards.moved.pill, fleetCards.moved.health], ['Unreachable', 'unreachable']);
  assert.match(fleetCards.moved.hint, /different host key than the one you saved, so Farseed did not connect/);
  pass('a server that answers with another host key is refused and shown Unreachable with its next step');

  // A reading older than five minutes is greyed, dated and never Healthy.
  await shiftClock(6 * 60);
  await wait("document.querySelectorAll('#m2-home-machines .health[data-stale]').length === 4", 'Old readings were not greyed');
  fleetCards = await cards();
  for (const name of ['alpha', 'beta', 'gamma']) {
    assert.deepEqual([fleetCards[name].pill, fleetCards[name].tone, fleetCards[name].age],
      ['Checked 6 min ago', 'stale', 'Checked 6 min ago · out of date'], name);
  }
  assert.ok(Number(await page.evaluate(`getComputedStyle(document.querySelector('${card('alpha')} .health')).opacity`)) < 1, 'an old reading is greyed');
  await guard('home');
  await shiftClock(0);
  await wait("!document.querySelector('#m2-home-machines .health[data-stale]')", 'The readings stayed greyed');
  pass('a reading older than five minutes is greyed, shows its age and is not counted as healthy');

  // The header switches servers, and each keeps its own folds.
  await openServer('alpha');
  assert.deepEqual(await page.evaluate(`[document.querySelector('#m4-header-name').textContent,
    document.querySelector('#m11-health-meters .health').dataset.health,
    [...document.querySelectorAll('#m11-health-services li')].map(row => [row.dataset.service, row.querySelector('.pill').textContent])]`),
    ['alpha', 'ok', [['hermes', 'Running'], ['openclaw', 'Running']]]);
  await page.tap('#m2-task-logs summary');
  const switchTo = async name => {
    await page.tap('#m4-header-name .switcher-toggle');
    await page.tap(`#m11-switcher [data-switch-server="${name}"]`);
    await wait(`document.querySelector('#m4-header-name').textContent === ${JSON.stringify(name)}`, `The header did not switch to ${name}`);
    await guard('machine-detail');
  };
  await switchTo('beta');
  assert.equal(await page.evaluate("document.querySelector('#m2-task-logs').open"), false, 'a fold opened on alpha stays closed on beta');
  await switchTo('alpha');
  assert.equal(await page.evaluate("document.querySelector('#m2-task-logs').open"), true, 'alpha keeps its open fold');
  pass('the header switcher moves between servers in one tap and keeps each server’s folds');

  // The open server is read again by itself after a minute.
  let before = await checked();
  await shiftClock(61);
  await wait(`JSON.parse(localStorage.getItem('farseed-servers')).known.alpha.health.checked_utc > ${before.alpha}`, 'The open server was not read again', 60000);
  await shiftClock(0);
  assert.deepEqual({...await checked(), alpha: before.alpha}, before, 'only the open server was read');
  pass('the open server is read again after a minute, and no other server is');

  // 2. A stopped service: only that server needs attention, and its log can be read and copied.
  beta.machine.fault('break-service', 'hermes');
  await switchTo('beta');
  before = await checked();
  await page.tap('#m11-check-now');
  await wait(`JSON.parse(localStorage.getItem('farseed-servers')).known.beta.health.checked_utc > ${before.beta} && !document.querySelector('#m11-check-now').disabled`,
    'beta was not read again', 60000);
  assert.deepEqual(await page.evaluate("[...document.querySelectorAll('#m11-health-services li')].map(row => [row.dataset.service, row.querySelector('.pill').textContent])"),
    [['hermes', 'Stopped'], ['openclaw', 'Running']]);
  await guard('machine-detail');
  await page.evaluate("navigator.clipboard.writeText = async text => { window.copiedText = text; }");
  await page.tap('[data-view-log="hermes"]');
  await wait("document.querySelector('#m11-log-lines').textContent.includes('Stopped hermes.service.')", 'The service log did not show the stop');
  const log = await page.evaluate(`({title: document.querySelector('#m11-log-title').textContent, state: document.querySelector('#m11-log-state').textContent,
    text: document.querySelector('#m11-log-lines').textContent, wrap: getComputedStyle(document.querySelector('#m11-log-lines')).whiteSpace,
    end: document.querySelector('#m11-log-end').checkVisibility()})`);
  assert.equal(log.title, 'Hermes log');
  assert.match(log.state, /^\d+ lines?, newest last\.$/);
  assert.ok(log.text.includes('Started hermes.service.') && log.text.trimEnd().endsWith('Stopped hermes.service.'), log.text);
  assert.deepEqual([log.wrap, log.end], ['pre-wrap', true], 'the log wraps and offers Jump to end');
  await guard('machine-detail');
  await page.tap('#m11-log-copy');
  await wait("document.querySelector('#m11-log-copied').textContent === 'Copied.'", 'The log was not copied');
  assert.equal(await page.evaluate('window.copiedText'), log.text, 'the copy is the log as shown');
  await page.tap('#m11-log-close');
  await toHome();
  await wait(settled, 'A read stayed open');
  fleetCards = await cards();
  assert.deepEqual([fleetCards.beta.pill, fleetCards.beta.services], ['Needs attention', '1 of 2 services running · Hermes is not running']);
  assert.equal(Object.keys(fleetCards)[0], 'beta', 'the server that needs attention is listed first');
  assert.deepEqual([fleetCards.alpha.health, fleetCards.gamma.health], ['ok', 'ok'], 'the other servers are untouched');
  assert.notEqual(fleetCards.alpha.pill, 'Needs attention');
  pass('a stopped service turned only its own server to Needs attention, and its log was read and copied');

  // A server that is switched off: only its card says Unreachable, with the next step.
  gamma.machine.stop();
  fleetCards = await checkAll(['alpha', 'beta', 'gamma'], await checked());
  assert.deepEqual([fleetCards.gamma.pill, fleetCards.gamma.health], ['Unreachable', 'unreachable']);
  assert.match(fleetCards.gamma.hint, /did not answer\. Check that it is switched on and online, then tap Check now\./);
  assert.deepEqual([fleetCards.alpha.health, fleetCards.alpha.age, fleetCards.beta.pill, fleetCards.beta.age],
    ['ok', 'Checked just now', 'Needs attention', 'Checked just now'], 'the other servers stay live');
  assert.deepEqual(Object.keys(fleetCards), ['beta', 'gamma', 'moved', 'alpha'], 'most urgent first');
  await guard('home');
  pass('a switched-off server is Unreachable with its next step while the others stay live');

  // Unlocking reads the servers again without a tap.
  before = await checked();
  await page.tap('#m4-vault-options summary');
  await page.tap('#tau-lock');
  await lab.unlock();
  await guard('home');
  await wait(`(() => { const known = JSON.parse(localStorage.getItem('farseed-servers')).known;
    return known.alpha.health.checked_utc > ${before.alpha} && known.beta.health.checked_utc > ${before.beta} && ${settled}; })()`,
    'Unlocking did not read the servers again', 120000);
  await free();
  const final = await lab.finish();
  assert.equal(final.model_requests, 0, 'the whole health lab asked the model nothing');
  await relay.stop();
  pass('unlocking read the servers again; the lab ended with 0 model requests and 0 sat');
});

await checkTeardowns(import.meta.url);
