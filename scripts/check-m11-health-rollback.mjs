// Server health without the AI, and restore points with one-tap rollback: the real browser harness
// at 390x844 -> farseed-relay serve -> one farseed-relay agent per machine -> disposable Docker sshd
// (Debian, Ubuntu and Arch profiles, with the lab's systemctl, journalctl and df stand-ins).
// Health is read by fixed commands only: the health lab ends with 0 model requests and no task,
// session or credit. The rollback lab installs the bundle with the scripted model, then saves,
// rolls back, undoes and prunes restore points without one more model request. 0 sat, no
// internet, loopback only.
// Usage: node scripts/check-m11-health-rollback.mjs (web shell).
import assert from 'node:assert/strict';
import {checkTeardowns, delivered, pass, relayBinary, teardownCase, withBundleLab} from './bundle-lab.mjs';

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

// Settings made by hand before the bundle: a rollback has to bring back these exact bytes.
const home = '/home/farseed';
const seeded = {
  [`${home}/.hermes/config.yaml`]: 'display: compact\n# set by hand\nmodel: user-choice\n',
  [`${home}/.hermes/.env`]: 'SYNTHETIC_SETTING=kept\n',
};

// What every lab below shares: the machines behind one relay, each paired from the page. With
// `install`, the page also installs the Standard AI Bundle on each and ends on its server screen.
async function fleet(lab, extra = [], {install = false} = {}) {
  const binary = relayBinary();
  const routes = [];
  // The model requests the installs made, as each finished task reports them.
  let requests = 0;
  for (const [name, server] of Object.entries(servers)) {
    server.machine = await lab.machine(server.distro);
    if (install) {
      for (const [path, text] of Object.entries(seeded)) {
        server.machine.inside(['su', 'farseed', '-c', `umask 077 && mkdir -p "$(dirname "${path}")" && cat > "${path}"`], text);
      }
    }
    routes.push({target: server.target, sshPort: server.machine.sshPort, key: await lab.connectorKey(binary, name)});
  }
  for (const {name, target, machine} of extra) {
    routes.push({target, sshPort: servers[machine].machine.sshPort, key: await lab.connectorKey(binary, name)});
  }
  await lab.certificate();
  const {page, keys} = await lab.openPage(servers.alpha.machine, 'distros');
  const relay = await lab.startRelay(binary, keys.relay_pubkey, routes);
  for (const [name, {machine, target}] of Object.entries(servers)) {
    const code = line => machine.pairCode(target.split(':')[0], '--authorize', line, '--relay', relay.url);
    if (!install) {
      await lab.connectScreen();
      await lab.pair(code, name, relay.url);
      continue;
    }
    await lab.addMachine(code, name, relay.url);
    const goal = 'Install and configure these selected tools';
    const installed = lab.newTask(name, goal, []);
    await lab.startUntil(name, installed, `${name}: the bundle install did not complete`);
    const task = await page.evaluate(installed);
    assert.equal(task.verdict, delivered, task.pause_reason);
    requests += task.requests;
    await page.screen('ready');
    await lab.endSession(task);
    await page.tap('#m4-open-server');
    await page.screen('machine-detail');
  }
  return {page, relay, requests, routes};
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
  const spares = ['spare-1', 'spare-2', 'spare-3', 'spare-4'];
  const {page, relay, routes} = await fleet(lab, [...spares.map(name => ({name, target: `${name}-lab:22`, machine: 'alpha'})),
    {name: 'moved', target: moved, machine: 'beta'}]);
  const {card, cards, checked, toHome, openServer, checkAll, shiftClock, free, settled} = views(lab, page);
  const {alpha, beta, gamma} = servers;
  // A server paired at beta's address, which alpha's sshd answers from now on.
  await lab.connectScreen();
  await lab.pair(line => beta.machine.pairCode(moved.split(':')[0], '--authorize', line, '--relay', relay.url), 'moved', relay.url);
  await relay.stopAgent();
  await relay.startAgent({...routes.at(-1), sshPort: alpha.machine.sshPort});
  // The routine report's size while the vault holds four servers, for the last step below.
  const sizes = async () => {
    const report = await page.report();
    return {servers: report.setup.length, short: report.setup.filter(row => row.summary === true).length,
      setup: JSON.stringify(report.setup).length, whole: JSON.stringify(report).length};
  };
  const four = await sizes();
  assert.deepEqual([four.servers, four.short], [4, 0], 'four servers keep their full setup rows');
  // Hermes and OpenClaw were installed by hand on two servers; the third has no bundle service.
  for (const {machine} of [alpha, beta]) {
    machine.inside(['farseed-lab-install', 'hermes', 'openclaw']);
    for (const unit of ['hermes.service', 'openclaw.service']) machine.inside(['systemctl', 'enable', '--now', unit]);
  }
  await toHome();

  // 1. Three paired servers on the home screen, read without the AI.
  await wait(`${settled} && ${JSON.stringify(['alpha', 'beta', 'gamma'])}.every(name =>
    document.querySelector('[data-machine-name="' + name + '"] .health')?.dataset.health === 'ok') &&
    document.querySelector('[data-machine-name="moved"] .health')?.dataset.health === 'unreachable'`,
    'Home did not read each paired server automatically', 120000);
  let fleetCards = await cards();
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

  const longLines = Array.from({length: 200}, (_, line) => `log ${line} ${'é'.repeat(600)}`).join('\n') + '\n';
  beta.machine.inside(['sh', '-c', 'cat >> /var/log/farseed-lab/hermes.log'], longLines);
  await page.tap('#m11-health-services [data-service="hermes"] button');
  await wait("document.querySelector('#m11-log-lines').textContent.includes('log 199 ')", 'The bounded log omitted its newest line');
  assert.match(await page.evaluate("document.querySelector('#m11-log-state').textContent"), /Older lines or parts of long lines were left out/);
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

  // 3. Twice the servers: the routine report says less about each, and every card stays whole.
  await openServer('alpha');
  for (const spare of spares) {
    await lab.connectScreen();
    await lab.pair(line => alpha.machine.pairCode(`${spare}-lab`, '--authorize', line, '--relay', relay.url), spare, relay.url);
  }
  await toHome();
  const eight = await sizes();
  assert.equal(eight.servers, 8);
  assert.ok(eight.short >= 7, `idle servers send a short setup row: ${JSON.stringify(eight)}`);
  assert.ok(eight.setup < four.setup, `setup rows: ${four.setup} bytes for 4 servers, ${eight.setup} for 8`);
  const each = Math.round((eight.whole - four.whole) / 4);
  assert.ok(each < 1000, `each added server costs ${each} bytes of routine report`);
  fleetCards = await cards();
  assert.equal(Object.keys(fleetCards).length, 8, 'every listed server keeps its card');
  assert.deepEqual([fleetCards.alpha.health, Object.keys(fleetCards.alpha.meters), fleetCards.alpha.services],
    ['ok', ['cpu', 'ram', 'disk'], '2 of 2 services running'], 'a card with a reading is unchanged');
  await guard('home');
  // The full approved setup of an idle server comes with its delivery details, when asked for.
  const setupShown = "[...document.querySelectorAll('section[data-machine=\"alpha\"]')].map(section => section.textContent).join(' ')";
  assert.match(await page.evaluate(setupShown), /Approved setup is saved\. Show its delivery details to see it\./);
  await page.evaluate(`document.querySelector('[data-delivery-card="alpha"] [data-delivery-details="entry"]').click()`);
  await wait(`(() => { const text = ${setupShown}; return text.includes('Machine: alpha.') && !text.includes('Approved setup is saved'); })()`,
    'The full setup did not come with the delivery details');
  await free();
  console.log(`  routine report: ${four.whole} bytes for 4 servers (setup rows ${four.setup}), ${eight.whole} for 8 (setup rows ${eight.setup}); ${each} bytes a server added`);
  pass('with twice the servers, the setup rows of the routine report shrank and each card and its details stayed whole');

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
  pass('unlocking read the servers again without a tap');

  const final = await lab.finish();
  assert.equal(final.model_requests, 0, 'the whole health lab asked the model nothing');
  await relay.stop();
  pass('the health lab ended with 0 model requests and 0 sat');
});

await withBundleLab('m11-rollback', async lab => {
  const {guard, wait} = lab;
  const {page, relay, requests} = await fleet(lab, [], {install: true});
  const {toHome, openServer} = views(lab, page);
  const {alpha, beta, gamma} = servers;
  const points = `${home}/.farseed/restore-points`;
  const config = `${home}/.hermes/config.yaml`, binary = `${home}/.local/bin/hermes`, unit = '/etc/systemd/system/hermes.service';
  const pointName = /^\d{8}T\d{6}Z-[0-9a-f]{8}$/;
  const onServer = ({inside}) => inside(['sh', '-c', `ls -1A ${points} 2>/dev/null || true`]).split('\n').filter(Boolean);
  const hashes = ({inside}) => inside(['sh', '-c', `sha256sum ${config} ${binary} ${unit} 2>&1 || true`]);
  const active = ({attempt}) => attempt('systemctl', 'is-active', 'hermes.service').status === 0;
  // What the model and the wallet have been asked for so far, as the page reports it.
  const spend = async () => {
    const report = await page.report();
    return {requests: (report.tasks ?? []).reduce((sum, task) => sum + (task.requests ?? 0), 0), tasks: (report.tasks ?? []).length,
      sessions: (report.sessions ?? []).length, credit: report.credit ?? null};
  };
  const card = () => page.evaluate(`({state: document.querySelector('#m11-points-state').textContent,
    pill: document.querySelector('#m11-points-state .pill')?.textContent ?? '',
    rows: [...document.querySelectorAll('#m11-points-list li')].map(row => ({name: row.dataset.point, text: row.firstElementChild.textContent,
      badge: row.querySelector('.pill').textContent, rollback: row.querySelector('[data-rollback]') ? !row.querySelector('[data-rollback]').disabled : null})),
    save: !document.querySelector('#m11-points-save').disabled,
    undo: document.querySelector('#m11-points-undo').checkVisibility(), prune: document.querySelector('#m11-points-prune').checkVisibility()})`);
  // The approval card for one step, read and then approved.
  async function approve(title, button) {
    await wait("document.querySelector('#m11-approve').open && !document.querySelector('#m11-approve-yes').disabled && !document.querySelector('#m11-approve-yes').hidden",
      `No approval card: ${title}`);
    const shown = await page.evaluate(`({title: document.querySelector('#m11-approve-title').textContent, yes: document.querySelector('#m11-approve-yes').textContent,
      state: document.querySelector('#m11-approve-state').textContent, lines: [...document.querySelectorAll('#m11-approve-lines li')].map(line => line.textContent)})`);
    assert.deepEqual([shown.title, shown.yes], [title, button]);
    assert.ok(shown.lines.length > 0 && shown.lines.every(line => line.length > 0), 'the card says what the step does');
    assert.match(shown.state, /Free: no AI request and no sats\./);
    await page.tap('#m11-approve-yes');
    return shown;
  }
  // The step ended and the card shows this result.
  const settled = (pill, sentence, what, limit = 240000) => wait(`(() => { const state = document.querySelector('#m11-points-state');
    return !document.querySelector('#m11-approve').open && (state.querySelector('.pill')?.textContent ?? '') === ${JSON.stringify(pill)} &&
      ${sentence}.test(state.textContent); })()`, what, limit);
  async function save(count) {
    await page.tap('#m11-points-save');
    await approve('Save a restore point', 'Save restore point');
    await wait(`!document.querySelector('#m11-approve').open && document.querySelectorAll('#m11-points-list li').length === ${count}`,
      `Restore point ${count} was not saved`, 120000);
  }
  await toHome();
  const installed = await spend();
  assert.ok(requests === 0 && installed.requests === 0 && installed.tasks === 3, JSON.stringify({requests, installed}));

  // Each install first saved its required restore point, which covers every tool it was to install.
  const before = {};
  for (const [name, {machine}] of Object.entries(servers)) {
    const saved = onServer(machine);
    assert.equal(saved.length, 1, `${name}: one restore point from before the install: ${saved}`);
    assert.match(saved[0], pointName);
    const {tools} = JSON.parse(machine.inside(['cat', `${points}/${saved[0]}/manifest.json`]));
    assert.deepEqual(tools.map(tool => tool.id).sort(), ['antigravity', 'claude-code', 'codex', 'hermes', 'openclaw', 't3code']);
    before[name] = saved[0];
  }
  pass('each install saved one verified restore point covering all six tools before it started');

  // 4. Manage tools saves a verified restore point first, with no model request.
  await openServer('alpha');
  const good = hashes(alpha.machine);
  assert.equal(alpha.machine.inside(['cat', config]) + '\n', seeded[config], 'the install kept the settings made by hand');
  assert.ok(active(alpha.machine));
  // T3 Code is connected in the restore point.
  const token = '/home/farseed/.t3/userdata/secrets/cloud-cli-oauth-token.bin';
  const t3 = command => alpha.machine.inside(['su', 'farseed', '-c', `/home/farseed/.local/bin/t3 connect ${command}`]);
  const connect = () => alpha.machine.inside(['install', '-o', 'farseed', '-m', '600', '/dev/null', token]);
  connect();
  await page.tap('[data-maintenance="bundle"]');
  await page.tap('#m2-customize button[value="apply"]');
  const first = await approve('Save a restore point first', 'Save and continue');
  assert.ok(first.lines.some(line => line.includes('.hermes')), first.lines.join(' | '));
  await guard('installing');
  assert.deepEqual(await spend(), installed, 'saving the restore point asked the model nothing and started no task');
  const [point, ...others] = onServer(alpha.machine).filter(name => name !== before.alpha);
  assert.match(point, pointName);
  assert.deepEqual(others, []);
  assert.deepEqual(onServer(alpha.machine).sort(), [before.alpha, point].sort());
  assert.equal(alpha.machine.inside(['stat', '-c', '%a %U', points, `${points}/${point}`]), '700 farseed\n700 farseed');
  assert.match(alpha.machine.inside(['cat', `${points}/${point}/manifest.json`]), /"format":"farseed-restore-point-v1"/);
  assert.ok(alpha.machine.inside(['ls', `${points}/${point}`]).split('\n').includes('hermes.tar'));
  await page.tap('#m4-back');
  await guard('machine-detail');
  let shown = await card();
  assert.deepEqual([shown.pill, shown.rows.length, shown.rows[0].name, shown.rows[0].badge, shown.rows[0].rollback], ['Saved · verified', 2, point, 'Verified', true]);
  assert.match(shown.rows[0].text, /^\d{4}-\d\d-\d\d \d\d:\d\d UTC · .*Hermes/);
  const guarantee = await page.evaluate("document.querySelector('#m11-points .hint').textContent");
  assert.match(guarantee, /copies live settings.*this server’s disk/);
  assert.match(guarantee, /helps undo bad edits.*leaves SSH, network and firewall settings alone/);
  assert.match(guarantee, /Disk failure can erase the copy/);
  pass('Manage tools saved a verified restore point on the server first, with no model request, task or credit');

  // The settings and the binary break; one tap on Roll back brings both back, checked.
  alpha.machine.fault('break-binary', 'hermes');
  alpha.machine.fault('break-config', 'hermes');
  assert.equal(alpha.machine.inside(['cat', config]), 'model: invalid');
  assert.notEqual(alpha.machine.attempt('test', '-e', binary).status, 0);
  assert.ok(!active(alpha.machine));
  t3('logout');
  await page.tap(`[data-rollback="${point}"]`);
  const rollback = await approve('Roll back this server', 'Roll back now');
  assert.ok(rollback.lines.some(line => /^First saves the current state as \S+, so this can be undone\.$/.test(line)), rollback.lines.join(' | '));
  await settled('Rolled back · verified', /the tools’ checks pass/, 'The rollback did not end verified');
  assert.equal(hashes(alpha.machine), good, 'the settings, the binary and the unit are byte-identical');
  assert.ok(active(alpha.machine), 'the service runs again');
  assert.match(t3('status --json'), /"linked": false/, 'an ended T3 Code connection stays ended');
  await wait(`[...document.querySelectorAll('#m11-health-services li')].some(row => row.dataset.service === 'hermes' && row.querySelector('.pill').textContent === 'Running')`,
    'The health card did not show the service running again', 120000);
  shown = await card();
  assert.deepEqual([shown.rows.length, shown.undo], [3, true]);
  const safety = shown.rows.find(row => ![before.alpha, point].includes(row.name));
  assert.match(safety.text, /before a rollback/);
  assert.deepEqual(onServer(alpha.machine).sort(), [before.alpha, point, safety.name].sort(), 'the server holds both points and one safety point, and no work files');
  assert.deepEqual(await spend(), installed);
  await guard('machine-detail');
  pass('broken settings and a removed binary: one tap on Roll back restored byte-identical files and a running, verified service');

  // Undo brings the state from just before the rollback back: the broken one.
  connect();
  await page.tap('#m11-points-undo');
  await approve('Undo the rollback', 'Undo rollback now');
  await settled('Rolled back · verified', /already failed then and still fail: .*hermes --version/, 'The undo did not end');
  assert.equal(alpha.machine.inside(['cat', config]), 'model: invalid');
  assert.notEqual(alpha.machine.attempt('test', '-e', binary).status, 0);
  assert.ok(!active(alpha.machine));
  assert.match(t3('status --json'), /"linked": true/, 'a T3 Code connection made since stays');
  assert.equal(onServer(alpha.machine).length, 4);
  assert.deepEqual(await spend(), installed);
  pass('Undo returned the server to its state from just before the rollback');

  // 5. A full disk refuses the save and offers to delete old points.
  await toHome();
  await openServer('beta');
  beta.machine.inside(['sh', '-c', "echo '20971520 153600' > /etc/farseed-lab/disk"]);
  await page.tap('#m11-points-save');
  await approve('Save a restore point', 'Save restore point');
  await wait("document.querySelector('#m11-approve-yes').hidden && /Only 150 MiB is free on this server/.test(document.querySelector('#m11-approve-state').textContent)",
    'The save was not refused for a full disk', 120000);
  await page.tap('#m11-approve-no');
  shown = await card();
  assert.deepEqual([shown.pill, shown.rows.length, shown.prune], ['Not saved', 1, true]);
  assert.match(shown.state, /a restore point is saved only while 200 MiB stays free\. Delete old restore points to make room\./);
  assert.deepEqual(onServer(beta.machine), [before.beta], 'nothing was written');
  await guard('machine-detail');
  pass('with 150 MiB free the save was refused, nothing was written and deleting old points was offered');

  // Seven points are pruned to the newest five; a folder that is not ours stays.
  beta.machine.inside(['sh', '-c', "echo '20971520 15728640' > /etc/farseed-lab/disk"]);
  for (let count = 2; count <= 7; count++) await save(count);
  beta.machine.inside(['su', 'farseed', '-c', `mkdir ${points}/keep-me && echo mine > ${points}/keep-me/note`]);
  const seven = onServer(beta.machine).filter(name => pointName.test(name)).sort();
  assert.equal(seven.length, 7);
  assert.ok((await card()).prune, 'more than five points offer the clean-up');
  await page.tap('#m11-points-prune');
  await approve('Delete old restore points', 'Delete old restore points');
  await settled('', /2 old restore points deleted\./, 'The old restore points were not deleted');
  assert.deepEqual(onServer(beta.machine).sort(), [...seven.slice(2), 'keep-me'].sort(), 'the newest five and the foreign folder remain');
  assert.equal(beta.machine.inside(['cat', `${points}/keep-me/note`]), 'mine');
  shown = await card();
  assert.deepEqual(shown.rows.map(row => row.name).sort(), seven.slice(2));
  assert.deepEqual(await spend(), installed);
  pass('seven restore points were pruned to the newest five and a foreign folder was left alone');

  // The connection is cut in the middle of a rollback: the page reads the recorded job back and
  // never sends the step a second time.
  await toHome();
  await openServer('gamma');
  await save(2);
  const [saved] = onServer(gamma.machine).filter(name => name !== before.gamma);
  const intact = hashes(gamma.machine);
  gamma.machine.fault('break-config', 'hermes');
  gamma.machine.inside(['sh', '-c', 'echo 25 > /run/dev-lab/slow-start']);
  const jobs = () => Number(gamma.machine.inside(['sh', '-c', 'ls -1 /var/lib/tau-web/jobs | wc -l']));
  const launched = jobs();
  await page.tap(`[data-rollback="${saved}"]`);
  await approve('Roll back this server', 'Roll back now');
  for (let tries = 0; gamma.machine.attempt('test', '-f', `${points}/.restore-state`).status !== 0; tries++) {
    assert.ok(tries < 600, 'the rollback did not start on the server');
    await new Promise(done => setTimeout(done, 100));
  }
  // The page may dial while the relay is down: only that refusal is expected.
  page.expectRelayRefusals(['alpha', 'beta', 'gamma'].map(name => new URL(`v1/tcp/${name}-lab/22`, relay.url).href));
  await relay.stopRelay();
  // The rollback is followed on its card as still running, not in a dialog that reads as failed.
  const followed = state => `document.querySelector('#rollback-card').checkVisibility() && document.querySelector('#rollback-card').dataset.rollbackState === '${state}'`;
  await wait(`!document.querySelector('#m11-approve').open && ${followed('pending')} && /Checking what the last step/.test(document.querySelector('#m11-points-state').textContent)`,
    'The cut connection was not noticed', 120000);
  shown = await card();
  assert.match(shown.state, /Checking what the last step did on the server/);
  assert.deepEqual([shown.save, shown.rows.map(row => row.rollback)], [false, [false, false]], 'no step can be sent while the last one is unknown');
  await relay.restartRelay(() => page.expectRelayRefusals());
  await settled('Rolled back · verified', /the tools’ checks pass/, 'The interrupted rollback was not read back');
  await wait(followed('verified'), 'The rollback card did not show the result that was read back');
  assert.equal(jobs(), launched + 1, 'the rollback ran as one job, once');
  const kept = onServer(gamma.machine);
  assert.equal(kept.length, 3, `both points and one safety point: ${kept}`);
  assert.equal(hashes(gamma.machine), intact);
  assert.ok(active(gamma.machine));
  assert.deepEqual(await spend(), installed);
  await guard('machine-detail');
  pass('a connection cut mid-rollback converged on Rolled back · verified from the recorded job, with the step sent once');

  const final = await lab.finish();
  assert.equal(final.model_requests, lab.keyTests(), 'every model request belongs to the key test');
  await relay.stop();
  pass(`restore points, rollback, undo and pruning asked the model nothing (${final.model_requests} requests, all from the key test) and cost 0 sat`);
});

await checkTeardowns(import.meta.url);
