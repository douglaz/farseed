// A lost phone, a mistyped passphrase and a flaky load, end to end: the real browser harness at
// 390x844 -> farseed-relay serve -> farseed-relay agent -> a disposable Docker sshd.
// The offline flows first, at 390x844 and 360x740 in both themes: wrong passphrase, Forgot
// passphrase, the restore form, the tolerant re-entry, load and offers retries, the image filter,
// the purchase exits, End session and the server list. Then the drill: a server is paired and
// given its tools; the recovery phrase is re-entered with a typo and then in capitals; the server
// list is exported; a wrong passphrase is recovered from without a reload; the vault is started
// over in two presses; a mismatched phrase and an edited list are refused with nothing written;
// the vault is restored from the twelve words and the list; and the restored server is reached
// and checked on its original host-key pin and SSH key. Scripted responses and offline tool
// probes: 0 sat, no internet, loopback only. Usage: node scripts/check-m10-restore.mjs (web shell).
import assert from 'node:assert/strict';
import {join} from 'node:path';
import {recipes} from '../www/ui/recipes.js';
import {checkTeardowns, delivered, pass, relayBinary, root, runCheck, teardownCase, withBundleLab} from './bundle-lab.mjs';

const install = 'Install and configure these selected tools';
const health = 'Check this machine';
const verified = Object.fromEntries(recipes.map(item => [item.id, item.service ? 'service' : 'cli']));
const target = 'alpha-lab:22';
const prefix = 'farseed-servers-v1:';
// The lab's vault passphrase (bundle-lab.mjs), and the one the restored vault is given.
const labPassphrase = 'bundle relay lab vault';
const restoredPassphrase = 'restored vault on a second phone';
// A valid recovery phrase that is not this vault's.
const otherPhrase = 'legal winner thank year wave sausage worth useful legal winner thank yellow';
const serverFields = ['machine', 'relay', 'profile', 'host', 'port', 'user', 'elevation', 'pin', 'allocation_index', 'audience', 'state', 'host_pins'];
const m10Flows = ['wrongPassphrase', 'forgot', 'restoreForm', 'reentry', 'loadRetry', 'defaultsRetry', 'defaultsAbsent', 'imageFilter', 'purchaseExits',
  'endSession', 'exportList', 'creditHistory', 'recovery'];

await teardownCase('m10-teardown', async lab => {
  const binary = relayBinary();
  const machine = await lab.machine();
  await lab.certificate();
  const client = await lab.connectorKey(binary, 'client');
  await lab.startRelay(binary, client.pubkey, [{target, sshPort: machine.sshPort, key: await lab.connectorKey(binary)}]);
});

// Every flow at 360x740, and this milestone's dark at 390x844 and light at 360x644: both themes, with the
// contrast, overflow, single-action, covered-field and dead-end guard after every step.
for (const [args, what] of [[m10Flows, 'the recovery, retry and purchase-exit flows, dark at 390x844 and light at 360x644'], [['--viewport=360x740'], 'every flow at 360x740']]) {
  const flows = await runCheck(join(root, 'scripts/check-m5-flows.mjs'), args, 300000);
  assert.equal(flows.status, 0, flows.stdout + flows.stderr);
  pass(`${what}: dark and light, contrast, no overflow, one sticky action that covers no field, no dead end`);
}

const decodeList = code => JSON.parse(Buffer.from(code.slice(prefix.length), 'base64url').toString());
const encodeList = signed => prefix + Buffer.from(JSON.stringify(signed)).toString('base64url');

await withBundleLab('m10-restore', async lab => {
  const {guard, startUntil, wait} = lab;
  const binary = relayBinary();
  const machine = await lab.machine('debian');
  const route = {target, sshPort: machine.sshPort, key: await lab.connectorKey(binary, 'alpha')};
  await lab.certificate();
  const {page, keys} = await lab.openPage(machine, 'distros');
  // A second address, answered by the same machine until its connector stops for good.
  const relay = await lab.startRelay(binary, keys.relay_pubkey,
    [route, {target: 'spare-lab:22', sshPort: machine.sshPort, key: await lab.connectorKey(binary, 'spare')}]);
  const relayHost = new URL(relay.url).host;
  const text = selector => page.evaluate(`document.querySelector(${JSON.stringify(selector)}).textContent`);
  const shown = selector => page.evaluate(`Boolean(document.querySelector(${JSON.stringify(selector)})?.checkVisibility())`);
  // Home refreshes each status by itself after an unlock, so read the cards once that has ended.
  const cards = async () => {
    await wait(`![...document.querySelectorAll('#m2-home-machines .pill')].some(pill => pill.textContent === 'Checking…')`,
      'A server kept Checking…');
    return page.evaluate(`Object.fromEntries([...document.querySelectorAll('#m2-home-machines [data-machine-name]')].map(card =>
      [card.dataset.machineName, {health: card.querySelector('.pill').textContent, reach: card.querySelector('[data-server-reach]')?.textContent,
        tools: card.querySelector('[data-server-tools]')?.textContent}]))`);
  };
  // The vault's files in this browser, or the name of the error that says there are none.
  const storeFiles = () => page.evaluate(`(async () => {
    try {
      const names = [];
      for await (const name of (await (await navigator.storage.getDirectory()).getDirectoryHandle('tau-web-store')).keys()) names.push(name);
      return names;
    } catch (error) { return error.name; }
  })()`);
  const noStore = async what => {
    const files = await storeFiles();
    assert.ok(files === 'NotFoundError' || (Array.isArray(files) && !files.length), `${what}: ${JSON.stringify(files)}`);
    assert.equal((await page.report()).store_state, 'none', what);
  };
  const type = (selector, value) => page.invoke((selector, value) => {
    const field = document.querySelector(selector);
    field.value = value;
    field.dispatchEvent(new Event('input', {bubbles: true}));
  }, selector, value);
  const lock = async () => {
    await page.tap('#tau-lock');
    await wait("reports.at(-1)?.store_state === 'locked' && document.querySelector('#tau-unlock').checkVisibility()", 'The vault did not lock');
    await guard('vault-unlock');
  };
  const unlockWith = async value => {
    await type('#tau-passphrase', value);
    await page.tap('#tau-unlock');
  };
  // Anything that reloads the page loses this mark.
  await page.evaluate("window.sameDocument = true");
  const notReloaded = async what => assert.equal(await page.evaluate('window.sameDocument === true'), true, `${what}: the page was reloaded`);

  // 1. A server behind the relay, with its tools installed and verified.
  await lab.pair(line => machine.pairCode('spare-lab', '--authorize', line, '--relay', relay.url), 'spare', relay.url);
  await relay.stopAgent();
  await lab.addMachine(line => machine.pairCode(target.split(':')[0], '--authorize', line, '--relay', relay.url), 'alpha', relay.url);
  const original = await lab.publicKeys('alpha');
  const authorized = machine.inside(['cat', '/home/farseed/.ssh/authorized_keys']);
  const installed = lab.newTask('alpha', install, []);
  await startUntil('alpha', installed, 'alpha: the bundle install did not complete');
  const first = await page.evaluate(installed);
  assert.equal(first.verdict, delivered, first.pause_reason);
  await guard('ready');
  // End session, from the server's own screen, beside the line that asks for it.
  await page.tap('#m4-open-server');
  await guard('machine-detail');
  assert.equal(await text('#m2-active-work'), 'End the open session before starting a different goal.');
  assert.equal(await page.evaluate("document.querySelector('#m2-active-work').nextElementSibling.querySelector('button')?.textContent"), 'End session');
  await page.tap('#m10-end-session button');
  await wait(`!reports.at(-1)?.sessions?.some(s => s.identity === ${JSON.stringify(first.start_session)} && s.session_state !== 'ended')`, 'The work session stayed open');
  await guard('machine-detail');
  assert.equal(await shown('#m10-end-session button'), false, 'the button goes with the session');
  assert.deepEqual(await lab.toolPills(), verified, 'every tool is verified');
  await page.tap('#m4-back');
  await guard('home');
  const reach = `${target.split(':')[0]} · Via relay ${relayHost}`;
  const before = await cards();
  assert.deepEqual(before.alpha, {health: 'Healthy', reach, tools: '6 AI tools verified · Hermes is the default assistant'});
  pass('a server behind the relay has its tools, and its open session ends from the button beside the reminder');

  // 2. The storage note names no browser. Once storage is granted it stands in a closed fold, which has no innerText.
  const note = await page.evaluate("({state: document.querySelector('#tau-persist').dataset.state, text: document.querySelector('#tau-persist').textContent})");
  assert.ok(!note.text.includes('Chrome') && note.text.startsWith('Your browser'), `${note.state}: ${note.text}`);
  if (note.state === 'refused') {
    assert.ok(await shown('#tau-persist [data-persist-check]') && !(await page.evaluate("Boolean(document.querySelector('#tau-persist').closest('details'))")),
      'a refused storage request stays on Home with Check again');
  }
  pass(`the storage note (${note.state}) names no browser brand`);

  // 3. The recovery phrase: a warning first, a typo that keeps what was typed, then capitals and stray spaces.
  await page.tap('#m4-vault-options summary');
  await page.tap('#tau-redisplay');
  await wait("reports.at(-1)?.store_state === 'locked' && document.querySelector('#tau-unlock').checkVisibility()", 'The vault did not lock');
  assert.ok((await text('#m10-words-warning')).includes('Stay on this screen until you have copied them. Leaving it hides them.') && await shown('#m10-words-warning'),
    'the warning comes before the words');
  await unlockWith(labPassphrase);
  await wait("document.querySelectorAll('#tau-seed-backup-words li').length === 12", 'The recovery phrase was not shown');
  await guard('vault-seed');
  assert.equal(await page.evaluate("Boolean(document.querySelector('#tau-seed-backup-words-slot').closest('[aria-live], [role=status], [role=alert]'))"), false,
    'the words are in no live region');
  const phrase = await page.evaluate("[...document.querySelectorAll('#tau-seed-backup-words li')].map(word => word.textContent).join(' ')");
  const words = phrase.split(' ');
  await page.tap('#tau-seed-backup-answer');
  await wait("reports.at(-1)?.seed_backup_stage === 'answering'", 'The re-entry check did not open');
  const mistyped = words.with(4, 'zzzz').join(' ');
  await type('#tau-seed-backup-input', `  ${mistyped.toUpperCase().replaceAll(' ', '   ')}\n`);
  await page.tap('#tau-seed-backup-check');
  await wait("reports.at(-1)?.store_error?.includes('position 5')", 'The mistyped word was not named');
  await guard('vault-seed');
  await page.tap('#tau-seed-backup-answer');
  await wait("reports.at(-1)?.seed_backup_stage === 'answering'", 'The re-entry check did not reopen');
  // Compared in the page, so a failure never prints the phrase.
  assert.deepEqual(await page.evaluate(`(() => { const field = document.querySelector('#tau-seed-backup-input');
    return [field.value === ${JSON.stringify(mistyped)}, field.value.slice(field.selectionStart, field.selectionEnd), document.querySelector('#tau-seed-backup-state').textContent.includes('position 5')]; })()`),
  [true, 'zzzz', true], 'a mistyped word keeps the typed words, and is named and selected');
  await type('#tau-seed-backup-input', ` ${phrase.toUpperCase().replaceAll(' ', '\t \n')} `);
  await page.tap('#tau-seed-backup-check');
  await guard('home');
  assert.equal((await page.report()).seed_backup_completion, 'full_reentry', 'capitals and stray spaces are accepted');
  pass('the backup re-entry kept a mistyped phrase, named its word, and accepted capitals and stray spaces');

  // 4. The server list: asked for on Home, exported, and holding nothing secret.
  assert.ok(await shown('#m10-export-prompt') && (await text('#m10-export-prompt')).includes('Export your server list'), 'Home asks for a first export');
  await page.tap('#m10-export-open');
  const code = await wait(`document.querySelector('#m10-export-code').value.startsWith(${JSON.stringify(prefix)}) && document.querySelector('#m10-export-code').value`,
    'The server list was not exported');
  await guard('home');
  assert.equal(await shown('#m10-export-prompt'), false, 'an exported list is not asked for again');
  const exported = decodeList(code);
  assert.deepEqual(Object.keys(exported).sort(), ['body', 'check']);
  assert.deepEqual(Object.keys(exported.body).sort(), ['allocation', 'seed_id', 'servers', 'version']);
  assert.equal(exported.body.version, 1);
  for (const server of exported.body.servers) assert.deepEqual(Object.keys(server).sort(), [...serverFields].sort(), server.machine);
  const listed = exported.body.servers.find(server => server.machine === 'alpha');
  assert.deepEqual(listed.host_pins.pins, [{installation: 0, keys: [listed.pin], route: 'operator'}],
    'the list says how the host key was learned');
  assert.deepEqual([listed.relay, listed.host, listed.port, listed.user, listed.state], [relay.url, target.split(':')[0], 22, 'farseed', 'active']);
  const listText = JSON.stringify(exported);
  // The exact key sets above are the check; this adds that no value is the phrase or the passphrase.
  for (const secret of [phrase, labPassphrase]) assert.ok(!listText.includes(secret), 'the list holds neither the recovery phrase nor the passphrase');
  assert.ok(!/PRIVATE|mnemonic|passphrase|secret/i.test(listText), 'the list names nothing secret');
  pass(`the exported server list names ${exported.body.servers.length} servers and holds only what reconnecting needs`);

  // 5. A wrong passphrase: said inline, Show and Hide, and the right one opens the vault with no reload.
  await lock();
  await type('#tau-passphrase', 'not the passphrase');
  await page.tap('[data-reveal="tau-passphrase"]');
  assert.deepEqual(await page.evaluate("[document.querySelector('#tau-passphrase').type, document.querySelector('[data-reveal=\"tau-passphrase\"]').textContent]"), ['text', 'Hide']);
  await guard('vault-unlock');
  await page.tap('#tau-unlock');
  await wait("document.querySelector('#tau-step-store-error').textContent === 'The vault did not open. The passphrase may be wrong, or the saved vault was changed. Try again.'", 'The refused passphrase was not explained');
  await wait("reports.at(-1)?.store_state === 'locked'", 'The vault did not come back locked');
  await guard('vault-unlock');
  assert.deepEqual(await page.evaluate(`[document.querySelector('#tau-passphrase').type, document.querySelector('#tau-passphrase').checkVisibility(),
    document.querySelector('#tau-unlock').disabled, document.querySelector('#m10-reload').checkVisibility(), document.querySelector('#tau-store').inert]`),
  ['password', true, false, false, false], 'the passphrase field and Unlock stay in use');
  assert.ok(Array.isArray(await storeFiles()) && (await storeFiles()).includes('envelope.json'), 'a wrong passphrase erases nothing');
  await type('#tau-passphrase', labPassphrase);
  const racedErase = await page.evaluate(`new Promise(resolve => {
    const worker = workers.at(-1);
    const onMessage = ({data}) => {
      if (typeof data.vault_erased !== 'boolean') return;
      worker.removeEventListener('message', onMessage);
      resolve(data.vault_erased);
    };
    worker.addEventListener('message', onMessage);
    document.querySelector('#tau-unlock').click();
    worker.postMessage({erase_vault: true});
  })`);
  assert.equal(racedErase, false, 'the worker refuses erase while the vault is opening');
  assert.ok((await storeFiles()).includes('envelope.json'), 'a racing erase leaves the envelope intact');
  await guard('home');
  await notReloaded('wrong passphrase');
  assert.deepEqual(await cards(), before, 'the servers are as they were');
  pass('a wrong passphrase was named inline and the right one opened the vault without a reload');

  // 6. Forgot passphrase: two presses of the operator's own, and back to creating a vault.
  await lock();
  assert.equal(await shown('#m10-start-over'), false, 'the way out is collapsed');
  await page.tap('#m10-forgot summary');
  await guard('vault-unlock');
  await page.tap('#m10-start-over');
  await guard('vault-unlock');
  assert.ok((await storeFiles()).includes('envelope.json'), 'the first press erases nothing');
  await page.tap('#m10-erase');
  await wait("reports.at(-1)?.store_state === 'none'", 'The vault was not erased');
  await guard('vault-create');
  await noStore('after Erase local vault');
  await notReloaded('start over');
  pass('Forgot passphrase erased the local vault only after two presses, and returned to creating one');

  // 7. Restore: a mismatched phrase, an edited list and a mistyped word are refused with nothing written.
  await page.tap('#m10-mode-restore');
  await guard('vault-create');
  assert.equal(await text('#vault-title'), 'Restore your vault');
  const lost = await text('#m10-restore-lost');
  for (const item of ['AI credit', 'provider account', 'task history']) assert.ok(lost.includes(item), lost);
  const edited = structuredClone(exported);
  edited.body.servers.find(server => server.machine === 'alpha').host = 'elsewhere.example';
  const attempt = async (typedWords, typedList, refusal) => {
    await type('#m10-restore-words', typedWords);
    await type('#m10-restore-list', typedList);
    await type('#tau-passphrase', restoredPassphrase);
    await type('#tau-confirm', restoredPassphrase);
    const reports = await page.evaluate('reports.length');
    await page.tap('#m10-restore-submit');
    await wait(`reports.length > ${reports} && reports.at(-1).store_state !== 'working'`, 'The restore did not answer');
    if (!refusal) return;
    await guard('vault-create');
    assert.match(await text('#tau-step-store-error'), refusal);
    await noStore(`refused restore (${refusal})`);
    assert.ok(await page.evaluate("document.querySelector('#m10-restore-words').value !== '' && document.querySelector('#tau-passphrase').value !== ''") &&
      await page.evaluate(`document.querySelector('#m10-restore-list').value === ${JSON.stringify(typedList)}`),
      'a refused restore keeps the form');
  };
  await attempt(otherPhrase, code, /belongs to a different recovery phrase/);
  await attempt(phrase, encodeList(edited), /was changed after it was exported/);
  await attempt(words.with(2, 'zzzz').join(' '), code, /^Word 3 is not a recovery word/);
  await attempt(phrase, '', /recovery phrase alone brings back no servers/);
  pass('a mismatched phrase, an edited list, a mistyped word and a missing list were each refused, with no vault written');

  // 8. The restore itself, typed as a phone would: capitals, stray spaces, a list broken across lines.
  await attempt(`  ${phrase.toUpperCase().replaceAll(' ', '  ')} `, `${code.slice(0, 40)}\n${code.slice(40)} `);
  await guard('home');
  await notReloaded('restore');
  const report = await page.report();
  assert.deepEqual([report.store_state, report.restored, report.seed_backup_completion, report.seed_backup_stage], ['unlocked', true, 'full_reentry', 'inactive'],
    'the restored vault is open and owes no backup ceremony');
  const uncheckedTools = 'No AI tools verified yet';
  await lab.wait(`document.querySelector('[data-machine-name="alpha"] .health')?.dataset.health === 'ok' &&
    document.querySelector('[data-machine-name="spare"] .health')?.dataset.health === 'unreachable'`,
    'Home did not check the restored servers');
  assert.deepEqual(await cards(), {
    spare: {health: 'Unreachable', tools: uncheckedTools, reach: before.spare.reach},
    alpha: {health: 'Healthy', tools: uncheckedTools, reach},
  }, 'both restored servers are checked, and full tool verification is still available');
  assert.deepEqual([await shown('#m4-add'), await shown('#m10-restored-note'), await shown('#m10-export-prompt')], [false, true, false],
    'a restored vault says it adds no server, and is not asked to export again');
  pass('the twelve words and the server list restored the vault and Home read both servers');

  // 9. The restored server is reached on its original pin and keys, and its tools are checked live.
  await page.tap('#m2-home-machines [data-machine-name="alpha"]');
  await guard('machine-detail');
  assert.ok((await text('#m4-server-connection')).includes(listed.pin), 'the restored server keeps its pinned host key');
  await page.tap('[data-maintenance=health]');
  await lab.enterInferenceKey();
  const restored = await lab.publicKeys('alpha');
  assert.deepEqual([restored.authorized_keys, restored.relay_pubkey], [original.authorized_keys, keys.relay_pubkey],
    'the restored vault derives the same SSH key and relay key');
  const checked = lab.newTask('alpha', health, []);
  await startUntil('alpha', checked, 'alpha: the health check after the restore did not complete');
  const task = await page.evaluate(checked);
  assert.equal(task.verdict, delivered, task.pause_reason);
  await guard('ready');
  assert.equal(machine.inside(['cat', '/home/farseed/.ssh/authorized_keys']), authorized, 'the server was reached with the key it already trusted');
  await lab.endSession(task);
  await page.tap('#m4-open-server');
  await guard('machine-detail');
  assert.deepEqual(await lab.toolPills(), verified, 'every tool is verified again, live');
  await page.tap('#m4-back');
  await guard('home');
  const after = {spare: {health: 'Unreachable', tools: uncheckedTools, reach: before.spare.reach}, alpha: before.alpha};
  assert.deepEqual(await cards(), after, 'the verified server is Healthy; the other is Unreachable');
  pass('the restored server was reached through the relay on its original pin and SSH key, and its tools verified live');

  // 10. The restored vault is an ordinary vault: its new passphrase, a lock and a reload.
  await lock();
  await unlockWith(labPassphrase);
  await wait("document.querySelector('#tau-step-store-error').textContent === 'The vault did not open. The passphrase may be wrong, or the saved vault was changed. Try again.'", 'The old passphrase was not refused');
  await wait("reports.at(-1)?.store_state === 'locked'", 'The vault did not come back locked');
  await unlockWith(restoredPassphrase);
  await guard('home');
  await page.call('Page.reload', {}, page.sessionId);
  await wait("reports.at(-1)?.store_state === 'locked' && document.querySelector('#tau-unlock').checkVisibility()", 'The vault did not reopen locked');
  await unlockWith(restoredPassphrase);
  await guard('home');
  assert.deepEqual(await cards(), after, 'the restored servers outlive a lock and a reload');
  assert.equal((await page.report()).restored, true);
  pass('the restored vault opens with its new passphrase only, and outlives a lock and a reload');

  await lab.finish();
  await relay.stop();
});

await checkTeardowns(import.meta.url);
