// Devices, re-pair, key rotation and offline resilience: the real browser harness at 390x844 ->
// farseed-relay serve -> one farseed-relay agent per machine -> disposable Docker sshd, with two
// browser profiles, A and B, each a vault of its own. A loses its network and then its server
// freezes mid-command: a tap made offline is held and sent once, the page's own timer drops the
// silent link, and the command runs once with no extra model request. A server's host key changes
// and is re-paired side by side from a fresh code. A rotates its key on a server. B asks for access,
// A adds it on both servers and revokes it server by server: on the one that is down, nothing waits,
// and A revokes it there again once it is back, which leaves the other server untouched, even a key
// added there since under the same label, and on its own server a key enrolled since the listing.
// The keys shown under a label go in one edit or not at all, and every line left under it is
// named by the key it holds. Lines in authorized_keys
// without a Farseed tag stay byte-identical. Scripted model, 0 sat, no internet, loopback only.
// Usage: node scripts/check-m12-devices-offline.mjs (web shell).
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {checkTeardowns, delivered, docker, pass, relayBinary, relaySession, run, teardownCase, withBundleLab} from './bundle-lab.mjs';

const servers = {alpha: {target: 'alpha-lab:22'}, beta: {target: 'beta-lab:22'}};
const install = 'Install and configure these selected tools';
const keysFile = '/home/farseed/.ssh/authorized_keys';
// Lines the operator wrote by hand: no step may change them.
const byHand = ['# written by hand', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl operator@laptop'];
const unreachable = "Can't reach the machine.";
// Each service start on the frozen server takes this long, so the freeze lands mid-command.
const slow = 37;
const deviceB = 'phone-b';

await teardownCase('m12-teardown', async lab => {
  const binary = relayBinary();
  const machine = await lab.machine();
  await lab.certificate();
  const client = await lab.connectorKey(binary, 'client');
  await lab.startRelay(binary, client.pubkey, [{target: servers.alpha.target, sshPort: machine.sshPort, key: await lab.connectorKey(binary)}]);
});

const pause = ms => new Promise(done => setTimeout(done, ms));
async function until(test, what, limit) {
  const deadline = Date.now() + limit;
  while (!(await test())) {
    assert.ok(Date.now() < deadline, what);
    await pause(250);
  }
}
// The Farseed tag of an authorized_keys line: [label, fingerprint].
const tagOf = line => line.match(/ # farseed:([a-z0-9][a-z0-9-]*):(SHA256:[A-Za-z0-9+/]{43})$/)?.slice(1);
const tags = ({inside}) => inside(['cat', keysFile]).split('\n').map(tagOf).filter(Boolean);
const untagged = ({inside}) => inside(['sh', '-c', `grep -v ' # farseed:' ${keysFile} | sha256sum`]);
// The job records on a server whose command is exactly `command`.
// The jobs that started a service, by their command: one for each service when nothing ran twice.
const starts = ({inside}) => inside(['sh', '-c', "grep -lF 'did not become ready' /var/lib/tau-web/jobs/*/command | xargs sha256sum | cut -d' ' -f1 | sort"]).split('\n');

await withBundleLab('m12-devices-offline', async lab => {
  const {guard, wait} = lab;
  const binary = relayBinary();
  for (const [name, server] of Object.entries(servers)) {
    server.machine = await lab.machine('debian');
    server.route = {target: server.target, sshPort: server.machine.sshPort, key: await lab.connectorKey(binary, name)};
  }
  const {alpha, beta} = servers;
  await lab.certificate();
  const {page, keys} = await lab.openPage(alpha.machine, 'distros');
  const relay = await lab.startRelay(binary, keys.relay_pubkey, [alpha.route, beta.route]);
  const card = name => `#tau-poc-targets [data-work-machine="${name}"]`;
  const homeCard = name => `#m2-home-machines [data-machine-name="${name}"]`;
  const task = name => page.evaluate(lab.taskFor(name, install));
  const offline = (browser, value) => browser.call('Network.emulateNetworkConditions',
    {offline: value, latency: 0, downloadThroughput: -1, uploadThroughput: -1}, browser.sessionId);
  const sessionsTo = server => relay.relay.lines.filter(line => relaySession(line, 'start', keys.relay_pubkey, server.target, 'reverse')).length;
  const write = (browser, selector, value) => browser.invoke((selector, value) => {
    const field = document.querySelector(selector);
    field.value = value;
    field.dispatchEvent(new Event('input', {bubbles: true}));
  }, selector, value);
  async function toHome() {
    if (await page.evaluate('document.body.dataset.screen') !== 'home') await page.tap('#m4-back');
    await guard('home');
  }
  async function openServer(name) {
    await toHome();
    await page.tap(homeCard(name));
    await guard('machine-detail');
  }
  // Every server on a page read again from its home screen, each newer than before.
  async function checkAll(browser, names) {
    const checked = () => browser.evaluate(`Object.fromEntries(Object.entries((JSON.parse(localStorage.getItem('farseed-servers'))?.known ?? {}))
      .map(([name, server]) => [name, server.health?.checked_utc ?? 0]))`);
    const before = await checked();
    await browser.tap('#m11-check-all');
    await browser.wait(`(() => { const known = (JSON.parse(localStorage.getItem('farseed-servers'))?.known ?? {});
      return ${JSON.stringify(names)}.every(name => (known[name]?.health?.checked_utc ?? 0) > (${JSON.stringify(before)}[name] ?? 0)) &&
        !${JSON.stringify(names)}.some(name => document.querySelector('#m2-home-machines [data-machine-name="' + name + '"] [data-checking]')); })()`, 180000)
      .catch(async () => { throw Error(`The servers were not all read again: ${JSON.stringify(await checked())} after ${JSON.stringify(before)}`); });
    return browser.evaluate(`Object.fromEntries([...document.querySelectorAll('#m2-home-machines [data-machine-name]')].map(card =>
      [card.dataset.machineName, card.querySelector('.health')?.dataset.health]))`);
  }

  // Both servers paired from A. Each login's authorized_keys holds the lines written by hand and A's
  // tagged line. The first install, on beta, is the measure for the interrupted one.
  for (const name of ['beta', 'alpha']) {
    const {machine, target} = servers[name];
    machine.inside(['lab-control', 'install-key'], byHand.join('\n') + '\n');
    await lab.addMachine(line => machine.pairCode(target.split(':')[0], '--authorize', line, '--relay', relay.url), name, relay.url);
    servers[name].own = (await lab.publicKeys(name)).tagged;
    assert.equal(machine.inside(['cat', keysFile]), [...byHand, servers[name].own].join('\n'), 'the pairing command only appended this phone’s line');
    servers[name].untagged = untagged(machine);
    if (name === 'alpha') break;
    await lab.startUntil(name, lab.newTask(name, install, []), 'beta: the install did not complete');
    const measured = await task(name);
    assert.equal(measured.verdict, delivered, measured.pause_reason);
    assert.equal(measured.requests, 0, 'the standard setup asks the AI for nothing');
    await page.screen('ready');
    await lab.endSession(measured);
    await page.tap('#m4-open-server');
    await page.screen('machine-detail');
  }
  const [[labelA, fingerprintA]] = tags(alpha.machine);
  assert.match(labelA, /^device-[0-9a-f]{6}$/);
  assert.deepEqual(tags(beta.machine), [[labelA, tagOf(beta.own)[1]]]);

  // 1. Offline, the requirements approval is held with Cancel and the banner says so.
  alpha.machine.inside(['sh', '-c', `echo ${slow} > /run/dev-lab/slow-start`]);
  await page.tap(card('alpha') + ' [data-m2-start]');
  const approve = "document.querySelector('[data-requirements-decision=approve]')";
  await wait(`${approve}?.checkVisibility() && !${approve}.disabled`, 'No requirements card');
  const asked = (await task('alpha')).requests;
  await page.call('Network.enable', {}, page.sessionId);
  await offline(page, true);
  await wait("!document.querySelector('#m12-offline').hidden && !navigator.onLine", 'The offline banner did not show');
  await page.click('[data-requirements-decision=approve]');
  await wait("reports.at(-1)?.held?.length === 1 && document.querySelector('#m12-held [data-held]')?.checkVisibility()", 'The approval was not held');
  assert.match(await page.evaluate("document.querySelector('#m12-held [data-held]').textContent"), /^Held — sends when you are back online\. alpha: /);
  await guard('installing');
  await page.tap('#m12-held [data-held] button');
  await wait(`!reports.at(-1)?.held && document.querySelector('#m12-held').hidden && !${approve}.disabled`, 'Cancel did not give the approval back');
  await page.click('[data-requirements-decision=approve]');
  await wait('reports.at(-1)?.held?.length === 1', 'The approval was not held again');
  assert.equal((await task('alpha')).requests, asked, 'nothing more was asked of the model while the approval was held');
  await offline(page, false);
  await wait("!reports.at(-1)?.held && document.querySelector('#m12-offline').hidden", 'The held approval was not sent');
  pass('offline, the banner showed and the approval was held with Cancel; back online it was sent once');

  // The server freezes mid-command: the page's timer drops the silent link and connects again.
  const frozen = `for p in /proc/[0-9]*; do [ "$(tr '\\0' ' ' < "$p/cmdline" 2>/dev/null)" = 'sleep ${slow} ' ] && exit 0; done; exit 1`;
  await until(() => alpha.machine.attempt('sh', '-c', frozen).status === 0, 'The service start did not begin', 240000);
  const links = sessionsTo(alpha);
  run('docker', [...docker, 'pause', alpha.machine.container]);
  const frozenAt = Date.now();
  await until(() => sessionsTo(alpha) > links, 'The page did not drop the stalled link', 120000);
  const stalled = Math.round((Date.now() - frozenAt) / 1000);
  assert.ok(stalled >= 25 && stalled <= 80, `the silent link was dropped after ${stalled} s`);
  pass(`a frozen server's silent link was dropped by the browser timer after ${stalled} s and connected again`);

  // The network is cut too: the task pauses with its reason and nothing is sent again.
  assert.deepEqual(page.issues, [], 'no page errors before the cut');
  page.expectRelayRefusals(Object.values(servers).map(({target}) => {
    const [host, port] = target.split(':');
    return new URL(`v1/tcp/${host}/${port}`, relay.url).href;
  }));
  await relay.stopRelay();
  await wait(`${lab.taskFor('alpha', install)}?.pause_reason?.startsWith(${JSON.stringify(unreachable)})`, 'The task did not pause as unreachable', 300000);
  run('docker', [...docker, 'unpause', alpha.machine.container]);
  alpha.machine.inside(['rm', '-f', '/run/dev-lab/slow-start']);
  await relay.restartRelay(() => page.expectRelayRefusals());
  assert.deepEqual(page.issues, [], 'no unexpected browser errors during the stopped relay');
  assert.ok((await task('alpha')).pause_reason.startsWith(unreachable), 'the task waits for its next read');
  // The network returns: the task is read again at once, not at its next timer.
  const waiting = sessionsTo(alpha);
  await offline(page, true);
  await pause(500);
  await offline(page, false);
  const back = Date.now();
  await until(() => sessionsTo(alpha) > waiting, 'The returning network did not wake the task', 20000);
  const woke = Math.round((Date.now() - back) / 1000);
  await lab.approveUntil('alpha', lab.newTask('alpha', install, []), 'alpha: the interrupted install did not complete');
  const finished = await task('alpha');
  assert.equal(finished.verdict, delivered, finished.pause_reason);
  assert.equal(finished.requests, 0, 'the interrupted setup asked the AI for nothing either');
  assert.equal(new Set(starts(beta.machine)).size, 3, 'each service was started on beta');
  assert.deepEqual(starts(alpha.machine), starts(beta.machine), 'each start ran once on each server');
  await page.screen('ready');
  await lab.endSession(finished);
  pass(`back online the task was read within ${woke} s and delivered: each start has one job record, and no model request`);

  // 2. beta is reinstalled with a new host key: refused with no way to trust it, then re-paired
  // side by side from a fresh pairing code, keeping its history.
  const history = (await page.report()).tasks.filter(item => item.machine === 'beta').map(item => item.id);
  beta.machine.inside(['lab-control', 'rotate-host-key']);
  await page.tap('#m4-open-server');
  await toHome();
  assert.equal((await checkAll(page, ['alpha', 'beta'])).beta, 'unreachable');
  await openServer('beta');
  await wait("document.querySelector('#m12-access').open && /different host key/.test(document.querySelector('#m12-access-state').textContent)",
    'The host key change was not explained');
  const choices = await page.evaluate("[...document.querySelectorAll('#m12-access button')].filter(b => b.checkVisibility()).map(b => [b.textContent, b.disabled])");
  assert.deepEqual(choices, [['Rotate this device’s key', true], ['Re-pair this server', false]], 'no button trusts the new key');
  await guard('machine-detail');
  await page.tap('#m12-repair-open');
  await write(page, '#m12-repair-code', beta.machine.pairCode('beta-lab', '--relay', relay.url));
  await page.tap('#m12-repair-check');
  await wait("!document.querySelector('#m12-repair-compare').hidden", 'The fingerprints were not compared');
  const [saved, fresh] = await page.evaluate("[document.querySelector('#m12-repair-old').textContent, document.querySelector('#m12-repair-new').textContent]");
  assert.match(saved, /^SHA256:/);
  assert.match(fresh, /^SHA256:/);
  assert.notEqual(saved, fresh);
  await guard('machine-detail');
  await page.tap('#m12-repair-confirm');
  await wait("/re-paired with the new fingerprint/.test(document.querySelector('#m12-access-state').textContent)", 'The re-pair did not finish', 120000);
  await wait("document.querySelector('#m11-health-meters .health')?.dataset.health === 'ok'", 'beta was not read after the re-pair', 120000);
  const kept = (await page.report()).tasks.filter(item => item.machine === 'beta').map(item => item.id);
  assert.deepEqual(kept, history, 'beta keeps its task history');
  assert.equal(untagged(beta.machine), beta.untagged);
  pass('a changed host key was refused with no trust button, and a fresh pairing code re-paired beta side by side with its history kept');

  // 3. A rotates its key on alpha: the new key signs in before the old line is removed. The first
  // try stops after the switch, at a line with a wrong tag that holds the old key, and then alpha
  // loses the new key's line: the old key, kept until its lines are gone, finishes the rotation.
  await openServer('alpha');
  if (!(await page.evaluate("document.querySelector('#m12-access').open"))) await page.tap('#m12-access summary');
  const accessState = "document.querySelector('#m12-access-state').textContent";
  const rotate = async () => {
    await page.tap('#m12-rotate');
    await page.wait(`${accessState} && ${accessState} !== 'Working on this server’s keys…'`, 180000)
      .catch(async () => { throw Error(`The key rotation did not end: ${await page.evaluate(accessState)}`); });
  };
  alpha.machine.inside(['cp', keysFile, '/tmp/keys-before-rotation']);
  // The line is added under the editor's own lock on ~/.ssh, so not while an edit reads its file back.
  const wrongTag = `${alpha.own.split(' ').slice(0, 2).join(' ')} # farseed:${labelA}:SHA256:${'A'.repeat(43)}`;
  alpha.machine.inside(['sh', '-c', `(for _ in $(seq 6000); do [ "$(grep -c '# farseed:' "$1")" -lt 2 ] || { flock "$(dirname "$1")" sh -c 'printf "%s\\n" "$2" >> "$1"' sh "$1" "$2"; break; }; sleep 0.01; done) > /dev/null 2>&1 &`, 'sh', keysFile, wrongTag]);
  await rotate();
  assert.match(await page.evaluate(accessState), /^The new key signed in, and this device now uses it\. The old key's lines were not all removed\./);
  // A restriction that someone put on the new key's line is not undone.
  const newLine = tags(alpha.machine).find(([, fp]) => fp !== fingerprintA && fp !== `SHA256:${'A'.repeat(43)}`);
  assert.ok(newLine, 'the new key has its line');
  const held = () => alpha.machine.inside(['cat', keysFile]);
  alpha.machine.inside(['sh', '-c', `{ cat /tmp/keys-before-rotation; grep -F "$1" ${keysFile} | sed 's/^/from="192.0.2.1" /'; } > /tmp/keys-restricted && cat /tmp/keys-restricted > ${keysFile}`, 'sh', newLine[1]]);
  const restricted = held();
  assert.match(restricted, /from="192\.0\.2\.1" ssh-ed25519 /);
  await rotate();
  assert.match(await page.evaluate(accessState), /is still in this server's key list but does not let it sign in/);
  assert.equal(held(), restricted, 'the restricted line stayed alone');
  alpha.machine.inside(['sh', '-c', `cat /tmp/keys-before-rotation > ${keysFile}`]);
  await rotate();
  assert.match(await page.evaluate(accessState), /^The key was rotated\. Its new fingerprint is SHA256:/);
  const rotated = tags(alpha.machine);
  assert.equal(rotated.length, 1, JSON.stringify(rotated));
  assert.equal(rotated[0][0], labelA);
  assert.notEqual(rotated[0][1], fingerprintA);
  const oldBlob = alpha.own.split(' ')[1];
  assert.ok(!alpha.machine.inside(['cat', keysFile]).includes(oldBlob), 'the old key is no longer accepted');
  const alphaHealth = "JSON.parse(localStorage.getItem('farseed-servers')).known.alpha.health";
  const checkedBeforeRotation = await page.evaluate(`${alphaHealth}?.checked_utc ?? 0`);
  await page.tap('#m11-check-now');
  await wait(`${alphaHealth}?.checked_utc > ${checkedBeforeRotation} &&
    document.querySelector('#m11-health-meters .health')?.dataset.health === 'ok' && !document.querySelector('#m11-check-now').disabled`,
    'alpha was not read with the new key', 120000);
  assert.equal(untagged(alpha.machine), alpha.untagged);
  await guard('machine-detail');
  pass('A rotated its key on alpha: with the new key’s line lost after the switch, the old key put it back; the new key signs in and the old line is gone, with the lines written by hand untouched');

  // 4. B asks for access with A's server list; A adds B on both servers.
  await toHome();
  await page.tap('#m4-vault-options summary');
  await page.tap('#m10-export-button');
  const list = await wait("document.querySelector('#m10-export-code').value.startsWith('farseed-servers-v1:') && document.querySelector('#m10-export-code').value",
    'The server list was not exported');
  const other = await lab.secondPage('profile-b');
  const waitB = (expression, what, limit = 90000) => other.wait(expression, limit).catch(() => { throw Error(what); });
  await other.tap('#m4-vault-options summary');
  await other.tap('#m12-request summary');
  await write(other, '#m12-request-list', list);
  await other.tap('#m12-request-preview');
  await waitB("!document.querySelector('#m12-request-save').hidden", 'B did not read the server list');
  const listed = await other.evaluate("[...document.querySelectorAll('#m12-request-servers li')].map(li => li.textContent)");
  for (const name of ['alpha', 'beta']) assert.ok(listed.some(line => line.startsWith(`${name} · farseed@`)), listed.join(' | '));
  await other.tap('#m12-request-save');
  await waitB("!document.querySelector('#m12-request-make').hidden", 'B did not save the servers');
  await write(other, '#m12-request-label', deviceB);
  await other.tap('#m12-request-make');
  const request = await waitB("document.querySelector('#m12-request-code').value.startsWith('farseed-access-v1:') && document.querySelector('#m12-request-code').value",
    'B made no access request');
  await other.screen('home');

  await page.tap('#m12-add-device summary');
  await page.invoke(code => {
    const field = document.querySelector('#m12-add-code');
    field.value = code;
    document.querySelector('#m12-add-check').click();
    field.value = '';
  }, request);
  await wait("!document.querySelector('#m12-add-review').hidden", 'A did not read the access request');
  const review = await page.evaluate("[...document.querySelectorAll('#m12-add-lines li')].map(li => li.textContent)");
  assert.equal(review[0], `Device: ${deviceB}`);
  for (const name of ['alpha', 'beta']) assert.ok(review.some(line => new RegExp(`^${name}: add key SHA256:`).test(line)), review.join(' | '));
  await page.tap('#m12-add-approve');
  const status = "document.querySelector('#m12-devices-status').textContent";
  await wait(`/alpha: added · beta: added/.test(${status})`, 'A did not add B', 180000);
  // The lab's pages sign in to the relay with the deployment's key, so the relay already lets B in
  // and no relay entry is shown.
  assert.match(await page.evaluate(status), /This device uses the same relay key as this one, so the relay needs no change\.$/);
  assert.equal(await page.evaluate("document.querySelector('#m12-add-relay').hidden"), true);
  for (const server of [alpha, beta]) {
    assert.deepEqual(tags(server.machine).map(([label]) => label).sort(), [deviceB, labelA].sort());
    assert.equal(untagged(server.machine), server.untagged);
  }
  const reached = await checkAll(other, ['alpha', 'beta']);
  assert.deepEqual([reached.alpha, reached.beta], ['ok', 'ok'], JSON.stringify(reached));
  pass('B asked for access with a code, A added it on both servers with one tagged line each, and B reads both');

  // A sees both devices; its own key has no Revoke. B is revoked on each server from that server's
  // row, while beta's connector is down.
  await page.tap('#m12-devices-check');
  await wait(`['alpha', 'beta'].every(name => document.querySelectorAll('[data-device-server="' + name + '"] [data-device-label]').length === 2)`,
    'A did not list the devices', 120000);
  const rows = await page.evaluate(`[...document.querySelectorAll('[data-device-server] [data-device-label]')].map(row =>
    [row.closest('[data-device-server]').dataset.deviceServer, row.dataset.deviceLabel, row.textContent.includes('This device'), Boolean(row.querySelector('[data-revoke]'))])`);
  assert.deepEqual(rows.filter(([, label]) => label === labelA).map(([, , own, revoke]) => [own, revoke]), [[true, false], [true, false]], 'A cannot revoke its own key');
  assert.deepEqual(rows.filter(([, label]) => label === deviceB).map(([, , own, revoke]) => [own, revoke]), [[false, true], [false, true]]);
  // Every server's read has to end first: the enrollment address the lab never serves takes longest.
  await wait(`!document.querySelector('[data-revoke="${deviceB}"]').disabled`, 'Revoke stayed disabled', 120000);
  await relay.stopAgent();
  const revokeOn = name => `[data-device-server="${name}"] [data-revoke="${deviceB}"]`;
  const revokeStatus = "document.querySelector('#m12-devices-status').textContent";
  await page.tap(revokeOn('alpha'));
  await page.wait(`/alpha: removed/.test(${revokeStatus})`, 300000).catch(async () => {
    throw Error(`B was not revoked: ${await page.evaluate(revokeStatus)}`);
  });
  assert.deepEqual(tags(alpha.machine).map(([label]) => label), [labelA], 'B left alpha at once');
  assert.ok(tags(beta.machine).some(([label]) => label === deviceB), 'the revocation on alpha left beta alone');
  await wait(`!document.querySelector('${revokeOn('beta')}').disabled`, 'Revoke on beta stayed disabled', 120000);
  await page.tap(revokeOn('beta'));
  await page.wait(`/beta: The server did not answer, so nothing was removed there and nothing waits for it\\./.test(${revokeStatus})`, 300000).catch(async () => {
    throw Error(`beta did not say it was not reached: ${await page.evaluate(revokeStatus)}`);
  });
  await wait("!document.querySelector('#m12-devices-check').disabled", 'the revocation on beta did not end', 120000);
  assert.ok(tags(beta.machine).some(([label]) => label === deviceB), 'beta was not reached');
  assert.equal((await page.report()).revocations?.beta, undefined, 'nothing waits for beta');
  // A tagged line under `label` holding the key whose 32 bytes are all `fill`, its tag naming the
  // key of `tagFill`.
  const keyBlob = fill => Buffer.concat([Buffer.from([0, 0, 0, 11]), Buffer.from('ssh-ed25519'), Buffer.from([0, 0, 0, 32]), Buffer.alloc(32, fill)]);
  const fingerprint = fill => `SHA256:${createHash('sha256').update(keyBlob(fill)).digest('base64').replace(/=+$/, '')}`;
  const keyLine = (label, fill, tagFill = fill) => `ssh-ed25519 ${keyBlob(fill).toString('base64')} # farseed:${label}:${fingerprint(tagFill)}`;
  const append = (server, ...lines) => server.machine.inside(['sh', '-c', 'file=$1; shift; printf "%s\\n" "$@" >>"$file"', 'sh', keysFile, ...lines]);
  const dropLabel = (server, label) => server.machine.inside(['sh', '-c', 'grep -v " # farseed:$1:" "$2" >"$2.new"; cat "$2.new" >"$2"; rm "$2.new"', 'sh', label, keysFile]);
  // The rows shown under `label` in a server's device list.
  const shownRows = (name, label) => page.evaluate(`[...document.querySelectorAll('[data-device-server="${name}"] [data-device-label="${label}"]')].map(row => row.textContent)`);
  // Taps a Revoke button and returns the status line once that revocation has ended.
  async function revokeAndRead(selector) {
    const before = await page.evaluate(revokeStatus);
    await page.tap(selector);
    await wait(`${revokeStatus} !== ${JSON.stringify(before)} && !document.querySelector('#m12-devices-check').disabled`, `the revocation at ${selector} did not end`, 300000);
    return page.evaluate(revokeStatus);
  }
  // Meanwhile B is added on alpha again, with a new key under the same label.
  const readded = keyLine(deviceB, 7);
  append(alpha, readded);
  const alphaNow = alpha.machine.inside(['cat', keysFile]);
  await guard('home');
  await relay.startAgent(beta.route);
  // Once beta answers, A lists its devices again. Before A revokes B there, B enrolls another key
  // on beta that the page has not shown: only the line shown goes, the status says that another
  // key under the label is left, and alpha is left untouched.
  await page.tap('#m12-devices-check');
  await wait(`document.querySelectorAll('[data-device-server="beta"] [data-device-label]').length === 2 && document.querySelector('${revokeOn('beta')}') && !document.querySelector('${revokeOn('beta')}').disabled`,
    'A did not list beta again', 120000);
  const enrolled = keyLine(deviceB, 8);
  append(beta, enrolled);
  const stale = await revokeAndRead(revokeOn('beta'));
  const betaLeft = beta.machine.inside(['cat', keysFile]).split('\n').filter(line => tagOf(line)?.[0] === deviceB);
  const betaRows = await shownRows('beta', deviceB);
  const alphaAfter = alpha.machine.inside(['cat', keysFile]);
  dropLabel(alpha, deviceB);
  dropLabel(beta, deviceB);
  // The keys shown under one label on a server go in one edit or not at all. Under `tablet` on
  // alpha, two keys have a line each, and the later key in the order the old build removed them one
  // by one has a second line whose tag names a third key, which refuses the edit. Under `watch`,
  // after the listing, a line holding another key is added with the tag of the key shown: the shown
  // key's line goes, and that line stays and is named by the key it holds.
  const [first, second] = [9, 10].sort((a, b) => fingerprint(a) < fingerprint(b) ? -1 : 1);
  const mistagged = keyLine('watch', 13, 12);
  append(alpha, keyLine('tablet', first), keyLine('tablet', second), keyLine('tablet', second, 11), keyLine('watch', 12));
  const alphaTablet = alpha.machine.inside(['cat', keysFile]);
  const revokeTablet = '[data-device-server="alpha"] [data-revoke="tablet"]';
  await page.tap('#m12-devices-check');
  await wait(`document.querySelectorAll('[data-device-server="alpha"] [data-device-label="tablet"]').length === 3 &&
    document.querySelectorAll('[data-device-server="alpha"] [data-device-label="watch"]').length === 1 && !document.querySelector('${revokeTablet}').disabled`,
    'A did not list the tablet and watch keys on alpha', 120000);
  const mixed = await revokeAndRead(revokeTablet);
  const alphaMixed = alpha.machine.inside(['cat', keysFile]);
  append(alpha, mistagged);
  const watch = await revokeAndRead('[data-device-server="alpha"] [data-revoke="watch"]');
  const watchLeft = alpha.machine.inside(['cat', keysFile]).split('\n').filter(line => tagOf(line)?.[0] === 'watch');
  const watchRows = await shownRows('alpha', 'watch');
  dropLabel(alpha, 'tablet');
  dropLabel(alpha, 'watch');
  // All are checked only here, so one run shows each.
  console.log(JSON.stringify({stale, betaLeft: betaLeft.length, betaRows, mixed, mixedUnchanged: alphaMixed === alphaTablet, watch, watchLeft: watchLeft.length, watchRows}));
  assert.equal(stale, `beta: the Farseed lines shown were removed. Another key under phone-b is still on this server and was left as it was: ${fingerprint(8)}`,
    'the status names the key left under the label');
  assert.deepEqual(betaLeft, [enrolled], 'only the line shown was removed; the key enrolled since is untouched');
  assert.deepEqual(betaRows.map(row => row.includes(fingerprint(8))), [true], 'the list read after the revocation replaced the rows shown');
  assert.equal(watch, `alpha: the Farseed lines shown were removed. Another key under watch is still on this server and was left as it was: ${fingerprint(13)}, whose tag names ${fingerprint(12)}`,
    'a remaining line whose tag names the removed key does not turn the removal into a refusal');
  assert.deepEqual(watchLeft, [mistagged], 'only the line holding the key shown was removed');
  assert.deepEqual(watchRows.map(row => row.includes(`${fingerprint(12)} · key does not match its tag`)), [true], 'the remaining line replaced the rows shown');
  assert.equal(alphaAfter, alphaNow, 'the second revocation left alpha untouched');
  assert.match(mixed, /^alpha: A key line on this server has a Farseed tag that names another key, so nothing was removed/, mixed);
  assert.equal(alphaMixed, alphaTablet, 'a refused revocation left the key file byte-identical');
  for (const server of [alpha, beta]) {
    assert.deepEqual(tags(server.machine).map(([label]) => label), [labelA]);
    assert.equal(untagged(server.machine), server.untagged, 'the lines written by hand are byte-identical');
  }
  const refused = await checkAll(other, ['alpha', 'beta']);
  assert.deepEqual([refused.alpha, refused.beta], ['unreachable', 'unreachable'], JSON.stringify(refused));
  assert.deepEqual(other.issues, [], 'no console, CSP, browser or uncaught page errors on B');
  await other.close();
  pass('A revoked B at once on alpha, and on beta again once it was back, with nothing queued and alpha untouched by the second revocation; a key enrolled on beta since the listing stayed and was named; a set of shown keys that one line refused left the file byte-identical; a line left under a revoked label with the removed key’s tag was named, not taken for a refusal; B is refused on both, and untagged lines are byte-identical');

  const final = await lab.finish();
  assert.equal(final.model_requests, lab.keyTests(), 'every model request belongs to the key test');
  await relay.stop();
  pass(`devices, re-pair, rotation and the offline drill asked the model ${final.model_requests} times, for the key test only, and cost 0 sat`);
});

await checkTeardowns(import.meta.url);
