// The whole way of a person who rents a server from the second provider, through the served page on a
// phone-size browser: invitation, payment, order, first contact, setup, more time, the server list, a
// restore on a second phone, more time there, and the deletion from the first one.
// check-provisiond-journey.mjs walks it in the lab, check-provisiond-real.mjs at a real provider.
import {spawn} from 'node:child_process';
import {lookup} from 'node:dns/promises';
import {createInterface} from 'node:readline';
import {mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import {join, resolve} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {expect, run, startApp, startFront, stopLab, waitFor} from './provisiond-lab.mjs';
import {openPhone} from './lab-phone.mjs';

let machine = 'my-server';
const passphrase = 'a long passphrase for the lab', phones = [], proved = [];
// The link to the wallet, whatever its words are: they name the amount, but not for every invoice.
const gone = /This server is gone/;
const wallet = '[href^="lightning:"]', link = `[...document.querySelectorAll('${wallet}')].find(node => node.checkVisibility())?.href`;
// `world`: who pays, where the server comes from, and how long each part may take.
// `ordered`: the order was pressed, so there may be a server that costs money.
// `direct`: the browser's rule for the provider's public name, when the page reaches it itself and not through the front.
// `halt`: ends the way from outside, when the script is stopped by hand or a browser ends.
// `settling`: a payment was sent and has not arrived yet, so an invoice on the screen does not say that there is no order.
// `stopped`: the way has ended from outside. Its steps may still run beside the cleanup, and approve and pay nothing more.
let world, direct = '', front, relay, relayUrl, server, halt, stopped = false, settling = false, ordered = false, step = 'start';
const halted = new Promise((_, fail) => { halt = error => { stopped = true; fail(error); }; });
const goesOn = () => expect(!stopped, 'the way has ended: nothing more is approved or paid');
halted.catch(() => {});
// Codes, invoices, keys and addresses never reach the output.
const hide = text => String(text).replace(/pvd_\w+|ln(?:bcrt|bc|tb)\w{20,}|(?!127\.0\.0\.1)\b(?:\d{1,3}\.){3}\d{1,3}\b|[0-9a-f]{32,}/g, 'CODE');
// One step of the way: its name is what a failure reports, and what the end lists as proved.
async function walk(text, act) {
  goesOn();
  step = text;
  const at = Date.now(), got = await act();
  proved.push(text);
  console.log(`PASS ${text} [${Math.round((Date.now() - at) / 1000)}s]`);
  return got;
}

// A relay of the person's own: its operator lets one key through to one address.
async function startRelay(client, target, address) {
  if (relay && relay.exitCode === null) await new Promise(done => { relay.once('exit', done); relay.kill(); });
  const at = relayUrl ? new URL(relayUrl).host : '127.0.0.1:0', config = join(run, 'relay.toml');
  await writeFile(config, `url = "wss://${at}/"\nlisten = "${at}"\ntls_cert = "${front.certFile}"\ntls_key = "${front.keyFile}"\n`
    + `[[client]]\npubkey = "${client}"\ndestinations = ["${target}"]\n[[direct]]\ntarget = "${target}"\naddress = "${address}"\n`);
  relay = spawn(resolve(process.env.CARGO_TARGET_DIR ?? 'target', 'debug/farseed-relay'), ['serve', '--config', config], {stdio: ['ignore', 'pipe', 'pipe']});
  await new Promise((done, fail) => {
    relay.once('error', fail);
    relay.once('exit', code => fail(Error(`the relay ended (${code})`)));
    for (const stream of [relay.stdout, relay.stderr]) createInterface({input: stream}).on('line', line => {
      const heard = /listening on (127\.0\.0\.1:\d+) for/.exec(line);
      if (heard) { relayUrl = `wss://${heard[1]}/`; done(); }
    });
  });
}

// The operator of the relay adds the entry that the page shows for the ordered server.
async function letIn(phone) {
  const entry = await read(phone, '#m13-relay-entry'), target = /"([^"]+:22)"/.exec(entry)[1];
  expect(!server || server.target === target, 'the entry names another address');
  await startRelay(/pubkey = "([0-9a-f]{64})"/.exec(entry)[1], target, server?.address ?? target);
}

// At a real provider the screen may show what is private: its headings and what it says about the last step are enough.
const screenOf = async phone => (await (world.real ? phone.evaluate("[document.body.dataset.screen, ...[...document.querySelectorAll('h1, h2, [role=status], [role=alert]')].filter(node => node.checkVisibility()).map(node => node.textContent)].join(' | ')") : phone.text())).slice(0, 700);
const need = async (phone, what, seconds = 40) => {
  if (!await phone.wait(what, seconds)) throw Error(`${what} did not come. The screen: ${await screenOf(phone)}`);
};
const press = async (phone, what, seconds) => { await need(phone, what, seconds); await phone.tap(what); };
const fill = async (phone, field, text) => { await need(phone, field); await phone.fill(field, text); };
const read = (phone, selector) => phone.evaluate(`document.querySelector(${JSON.stringify(selector)}).textContent`);
// Pays what the screen asks for, as a wallet that opens the link does, and waits until the provider has it.
async function pay(phone) {
  await need(phone, wallet);
  const invoice = (await phone.evaluate(link)).slice('lightning:'.length);
  goesOn();
  settling = true;
  // An invoice above the limit is refused here, and nobody pays it.
  try { await world.pay(invoice); } catch (error) { settling = false; throw error; }
  await waitFor(async () => await phone.evaluate(link) !== 'lightning:' + invoice, 'the payment did not arrive', world.patience.payment);
  settling = false;
  // An invoice that expires leaves the screen too.
  expect(!await phone.wait(/This invoice has expired/, 1), 'the invoice expired, and no payment arrived');
}

// The most that the screen asks to approve, before it is pressed.
async function limitOn(phone) {
  const [most, ...more] = new Set([...(await phone.text()).matchAll(/At most ([\d,]+) sats/g)].map(([, sats]) => Number(sats.replaceAll(',', ''))));
  expect(most > 0 && !more.length, 'the screen names no single limit');
  await world.limit?.(most);
}
// After an approval: an invoice, or none because the balance covers it. `done`: what the screen says then.
async function payIfAsked(phone, done, seconds) {
  await waitFor(async () => await phone.wait(done, 1) || await phone.wait(wallet, 1), 'neither an invoice nor the next step came', 60);
  if (await phone.wait(done, 1)) console.log('Nothing to pay: the balance covers it.');
  else await pay(phone);
  await need(phone, done, seconds);
}

async function newVault(phone, origin) {
  await phone.open(origin + '/');
  await press(phone, '#welcome-start');
  await fill(phone, '#tau-passphrase', passphrase);
  await phone.fill('#tau-confirm', passphrase);
  await phone.tap('#tau-create');
  await need(phone, '#tau-seed-backup-answer');
  const words = await phone.evaluate("[...document.querySelectorAll('#tau-seed-backup-words li')].map(word => word.textContent).join(' ')");
  await phone.tap('#tau-seed-backup-answer');
  await fill(phone, '#tau-seed-backup-input', words);
  await phone.tap('#tau-seed-backup-check');
  await need(phone, '#m2-new');
  return words;
}

// A provider can be busy for a moment. The page then says that the code still works, and it is pressed again.
async function useCode(phone, invitation) {
  await phone.tap('#m2-new');
  await press(phone, 'Provider settings & purchase history');
  await fill(phone, '#m16-fold-code', invitation);
  let turns = 0;
  do await phone.tap('Use code');
  while (!await phone.wait('Go to the payment of', 20) && await phone.wait(/your code still works/, 1) && ++turns < 3);
  await need(phone, 'Go to the payment of', 1);
}
// From the invitation to the saved recovery code and the first payment.
async function openBalance(phone, invitation) {
  await useCode(phone, invitation);
  await phone.tap('Go to the payment of');
  await need(phone, '#m16-recovery');
  const recovery = await read(phone, '#m16-recovery');
  await world.keep?.(recovery);
  await phone.tap('I saved it. Go to payment');
  await pay(phone);
  return recovery;
}
// A balance that was paid into earlier, opened in a new vault with its recovery code.
async function openKept(phone, recovery) {
  await phone.tap('#m2-new');
  await press(phone, 'Provider settings & purchase history');
  await press(phone, 'Open a balance you already have');
  await fill(phone, '#m16-old-code', recovery);
  await phone.tap('Open balance');
  // The line of the balance is there once it is open. It stays blank when nothing is left in it.
  await need(phone, '[data-rental-balance]');
}

// The person closes the page and opens it again after some time. Nothing runs for the server meanwhile.
async function away(phone, origin, seconds) {
  await phone.open('about:blank');
  // In short waits: a long one would keep the way from ending when it is stopped.
  for (const end = Date.now() + seconds * 1000; Date.now() < end;) { goesOn(); await delay(Math.min(5_000, end - Date.now())); }
  await phone.open(origin + '/');
  await fill(phone, '#tau-passphrase', passphrase);
  await phone.tap('#tau-unlock');
  // The page opens on the unfinished order by itself.
  await waitFor(async () => await phone.screen() === 'rent-pay', 'the page does not open on the order', 40)
    .catch(async error => { throw Error(`${error.message}. The screen: ${await screenOf(phone)}`); });
}
// The return was too late for the first connection: one press deletes the server and orders the same one again.
async function replaceServer(phone) {
  await press(phone, 'Replace this server', world.patience.company);
  await need(phone, '[id^=m16-replace]');
  const sats = /at most ([\d,]+) sats for 30 days/.exec(await phone.text())?.[1];
  expect(sats, 'the replacement names no limit');
  await world.limit?.(Number(sats.replaceAll(',', '')));
  await phone.tap('[id^=m16-replace]');
  goesOn();
  await phone.tap('Delete and order again');
  await waitFor(async () => await phone.screen() === 'rent-pay', 'no new order', world.patience.company);
  // The page names the new server itself. The old one is gone before it is ordered.
  machine = 'server-1';
  await payIfAsked(phone, /Your server is on its way/, 60);
}

// The server, and the relay that reaches it: with a pass bought here, or the person's own.
async function choose(phone) {
  // A provider shows what it sells only after the first payment.
  const card = [world.offer].flat().map(offer => `[data-rental-card^='["${offer}",']`).join();
  // The page reads the offers once. While the wanted size is sold out, it is loaded again, as a visitor would do.
  const until = Date.now() + (world.patience.stock ?? 0) * 1000;
  while (!await phone.wait(card, 40)) {
    goesOn();
    if (Date.now() < until) {
      await delay(15_000);
      await phone.reload();
      await fill(phone, '#tau-passphrase', passphrase);
      await phone.tap('#tau-unlock');
      await press(phone, '#m2-new');
      continue;
    }
    const sold = await phone.evaluate("[...document.querySelectorAll('[data-rental-card]')].map(card => JSON.parse(card.dataset.rentalCard)[0]).join()");
    throw Error(`${world.offer} is not on the page. Nothing was ordered; the money stays in the balance. For sale: ${sold || 'nothing'}. The screen: ${await screenOf(phone)}`);
  }
  console.log('Chosen: ' + await phone.evaluate(`JSON.parse([...document.querySelectorAll(${JSON.stringify(card)})].find(card => card.checkVisibility()).dataset.rentalCard)[0]`));
  await phone.tap(card);
  await phone.tap('Continue');
  await need(phone, '#tau-pass-mode');
  await phone.fill('#tau-pass-mode', world.sellPasses ? 'direct' : 'manual');
  await fill(phone, '#tau-provider-relay', relayUrl);
  if (!world.sellPasses) return;
  await press(phone, '#tau-pass-buy');
  await need(phone, '#tau-pass-wallet');
  const invoice = (await phone.evaluate(link)).slice('lightning:'.length);
  goesOn();
  await world.pay(invoice);
  await need(phone, /Your relay pass is paid and active until/, world.patience.payment);
}
async function order(phone) {
  await phone.fill('#m16-machine', machine);
  for (const box of ['#m16-approve-charge', '#m16-approve-access']) await phone.tap(box);
  await limitOn(phone);
  let last = '#m16-order-button';
  if (world.balance) {
    // The page first reminds of the code that opened this balance. The press after that orders.
    await phone.tap(last);
    last = 'I have it. Go on';
    await need(phone, last);
  }
  goesOn();
  ordered = true;
  await phone.tap(last);
  await payIfAsked(phone, /Your server is on its way/);
}

const until = async phone => Date.parse(/Paid until about\n([^\n]+)/.exec(await phone.text())?.[1]);
// Thirty days more, from the server's page and back to it.
async function addTime(phone) {
  await need(phone, 'Add time');
  const before = await until(phone);
  await phone.tap('Add time');
  // The button says “Approve”, or “Approve and pay”.
  await need(phone, 'Approve');
  await limitOn(phone);
  goesOn();
  await phone.tap('Approve');
  await payIfAsked(phone, /The provider confirmed the added time/, 60);
  // The date moves with the read that follows the confirmation.
  await waitFor(async () => { const days = (await until(phone) - before) / 86400000; return days > 28 && days < 32; }, 'the paid time did not move by 30 days');
}
async function reopen(phone, recovery) {
  await fill(phone, '#m16-reopen-code', recovery);
  await phone.tap('Open balance');
  await need(phone, 'Add time');
}
// A deletion that is under way ends by itself. One that the provider did not carry out is approved again.
async function deleteServer(phone) {
  const again = 'Delete it again', giveUp = 'Give up this server';
  await waitFor(async () => await phone.wait(gone, 1) || await phone.wait(again, 1) || phone.wait(giveUp, 1), 'the page offers no deletion', world.patience.company);
  if (await phone.wait(gone, 1)) return;
  if (await phone.wait(again, 1)) await phone.tap(again);
  else {
    await phone.tap(giveUp);
    await press(phone, 'Delete server');
  }
  if (await phone.wait('[id^=m16-open]', 3)) {
    await phone.tap('[id^=m16-open]');
    await phone.tap('Go on without');
  }
  await confirmDelete(phone);
}
async function confirmDelete(phone) {
  await press(phone, '#m16-delete');
  await phone.tap('Delete server');
  await waitFor(async () => await phone.wait(gone, 1) || phone.wait('Delete it again', 1), 'the server is not gone', world.patience.company);
  await need(phone, gone, 1);
}

// The provider's name is looked up once, before anything is bought: no later lookup can fail then.
async function ruleFor(name) {
  for (let turn = 1; turn <= 5; turn++) {
    try { return `MAP ${name} ${(await lookup(name, {family: 4})).address}, `; } catch { await delay(5_000); }
  }
  throw Error('the name of the provider was not found. Nothing was ordered.');
}
async function newPhone(name) {
  // Every other name than this machine's is unknown to the browser.
  const phone = await openPhone(join(run, name), ['--no-sandbox', '--no-proxy-server', `--host-resolver-rules=${direct}MAP * ~NOTFOUND, EXCLUDE 127.0.0.1`, `--ignore-certificate-errors-spki-list=${front.certificatePin}`]);
  phone.ended = new Promise((_, fail) => phone.chrome.once('exit', () => fail(Error('the browser ended'))));
  phone.ended.catch(halt);
  phones.push(phone);
  // The dates on the screen are read here, so they must not depend on this machine's language.
  await phone.call('Emulation.setLocaleOverride', {locale: 'en-US'});
  return phone;
}
async function quit(phone) {
  void phone.close();
  await Promise.race([phone.ended.catch(() => {}), delay(10_000)]);
  phone.chrome.kill('SIGKILL');
}

// Whether the page of an order says something, and still says it a little later: a payment may just be arriving.
async function staysOn(phone, says) {
  const now = async () => await phone.screen() === 'rent-pay' && await says();
  return await now() && await delay(15_000, true) && await now();
}
// The provider took no order, and the page knows it. A lost order, or one that may have a server, has other words.
const refused = phone => staysOn(phone, () => phone.wait(/(Nothing|No server) (was bought|is ordered yet)\./, 5));
const noOrder = 'the provider took no order, so there is no server.';
// The end of every way with an order: the vault is opened in a fresh browser, and the page asks the provider
// for the server. If it is still there, it is deleted from whatever state it is in. Returns what the last line
// says, once there is no server.
async function goneOrDeleted(phone, origin, recovery) {
  await phone.open(origin + '/');
  await fill(phone, '#tau-passphrase', passphrase);
  await phone.tap('#tau-unlock');
  // With an open session the page opens on its work. That ends first.
  if (await phone.wait('End session', 10)) await phone.tap('End session');
  for (let turns = 0; turns < 5 && !await phone.wait('#m16-server', 5); turns++) {
    const screen = await phone.screen();
    if (screen === 'rent-pay') {
      // The order goes out after its payment, and only from this page. A payment may just be arriving.
      if (!settling && await staysOn(phone, async () => await phone.wait(wallet, 5) || phone.wait(/This invoice has expired/, 5))) return 'the order was not paid, so there is no server. Do not pay its invoice now.';
      if (await refused(phone)) return noOrder;
      // The first contact goes on by itself here, once the relay lets this phone in. A server that never proved itself is offered for deletion when its time is over.
      let added = Boolean(world.sellPasses);
      const offered = async () => { for (const words of ['Only delete it', 'Delete this server']) if (await phone.wait(words, 1)) return words; };
      await waitFor(async () => {
        if (!added && await phone.wait('#m13-copy-relay-entry', 1)) { added = true; await letIn(phone); }
        return await phone.screen() !== screen || offered();
      }, 'the page offers no deletion', world.patience.company);
      if (await phone.screen() !== screen) continue;
      await phone.tap(await offered());
      await confirmDelete(phone);
      return undefined;
    }
    // A replacement may have been ordered, or not yet.
    if (screen === 'home' && !await phone.wait(`[data-machine-name="${machine}"]`, 3)) machine = machine === 'my-server' ? 'server-1' : 'my-server';
    await phone.tap(screen === 'home' ? `[data-machine-name="${machine}"]` : '#m4-back');
  }
  if (await phone.wait(gone, 10)) return 'the provider shows no server any more.';
  if (await phone.wait('#m16-reopen-code', 3)) await reopen(phone, recovery);
  await deleteServer(phone);
  return undefined;
}
// The last line of the output: does the provider still show a server?
async function lastWord(origin, recovery) {
  if (!ordered) return console.log('\nLAST: no server was ordered.');
  // Some refusals stand only on the screen where the order was made, and not in a new browser.
  if (await Promise.race([refused(phones[0]), phones[0].ended]).catch(() => false)) return console.log('\nLAST: ' + noOrder);
  for (let turn = 0; turn < 4; turn++) {
    let phone;
    try {
      await quit(phones[0]);
      phone = await newPhone('first');
      const word = await Promise.race([goneOrDeleted(phone, origin, recovery), phone.ended]);
      // An order goes out only from an open page: no payment that arrives after this line can send one.
      if (word) await quit(phone);
      if (word) return console.log('\nLAST: ' + word);
    } catch (error) {
      console.error(`The page did not delete the server: ${hide(error.message)}`);
    } finally {
      if (phone) phones[0] = phones.pop();
    }
  }
  process.exitCode = 1;
  console.error('\nLAST: A SERVER MAY STILL RUN AND COST MONEY. The provider must look, and delete it.');
}

export async function journey(given) {
  world = given;
  // One replacement at most: the cleanup knows two names.
  expect(!world.away || [1, 2].includes(world.away.length) && world.away.every(time => time > 0), 'the times away are not one or two numbers of seconds');
  const extensions = world.extensions ?? 2;
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(signal, () => halt(Error('stopped by hand')));
  // An error that nobody waits for ends the way too, and never the cleanup after it.
  process.on('uncaughtException', error => { console.error(hide(error.stack ?? error)); halt(error); });
  let recovery, origin;
  // A browser does not start without its folder for temporary files. That of a development shell may be cleaned away
  // during a long run, and then the last browser, which deletes the server, would not start either.
  const scratch = process.env.TMPDIR = await mkdtemp('/tmp/farseed-journey-');
  const steps = async () => {
    if (world.api.startsWith('https:')) direct = await ruleFor(new URL(world.api).hostname);
    goesOn();
    front = await startFront(undefined, direct ? undefined : world.api, world.asReal);
    origin = await startApp({'/': await readFile('dist/served/index.html', 'utf8'), '/poc-defaults.json': JSON.stringify({
      provider_origin: 'https://127.0.0.1:1', relay_url: 'wss://127.0.0.1:1/', chat_endpoint: 'https://127.0.0.1:1/v1/chat/completions', model: 'none', topup_sat: 1000,
      provisiond_origin: direct ? world.api : front.origin, provisiond_name: 'Lab Cloud', provisiond_terms: front.origin + '/terms', provisiond_contact: 'help@lab.example', provisiond_account: world.account})},
    {cert: await readFile(front.certFile), key: await readFile(front.keyFile)});
    await world.start?.();
    goesOn();
    if (world.sellPasses) relayUrl = await world.sellPasses(front);
    else await startRelay('79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', '198.51.100.1:22', '127.0.0.1:9');
    const first = await newPhone('first');
    const words = await walk('a new vault, with its 12 words checked', () => newVault(first, origin));
    if (world.balance) await walk('a balance that was there, opened with its recovery code', async () => openKept(first, recovery = await world.balance()));
    else recovery = await walk('the invitation, the recovery code and the first payment', async () => openBalance(first, await world.invitation()));
    await walk(world.sellPasses ? 'the server chosen, and a relay pass bought for it' : 'the server chosen, with a relay of one’s own', () => choose(first));
    await walk('the order and its payment', () => order(first));
    // `away`: how many seconds the person is away after each order, once or twice. The first of two is too long.
    for (const seconds of world.away?.slice(0, -1) ?? []) {
      await walk(`a return after ${Math.round(seconds / 60)} minutes, too late for the first connection`, async () => {
        await away(first, origin, seconds);
        await need(first, /The time for the first connection is over/, world.patience.company);
      });
      await walk('the old server deleted and the same one ordered again, with one approval', () => replaceServer(first));
    }
    server = await world.server?.(walk);
    if (world.away) await walk(`a return after ${Math.round(world.away.at(-1) / 60)} minutes, which opens on the order`, () => away(first, origin, world.away.at(-1)));
    if (!world.sellPasses) await walk('the relay entry of “Secure connection”, with this server’s address', async () => {
      await need(first, '#m13-copy-relay-entry', world.patience.company);
      await letIn(first);
    });
    await walk('the first contact, and the server saved', () => need(first, '[data-guided-consent]', world.patience.company));
    await walk('a restore point on the server', async () => {
      await first.tap('[data-guided-consent]');
      await first.tap('#guided-save');
      if (await first.wait('#m11-approve-yes', 3)) await first.tap('#m11-approve-yes');
      await need(first, '[data-m2-start]', 60);
    });
    await walk('the standard setup up to “Delivered”', async () => {
      await first.tap('[data-m2-start]');
      await press(first, '[data-requirements-decision=approve]');
      await need(first, /is ready!/, world.patience.setup);
      await press(first, '#m4-open-server');
      await need(first, /Latest check · Delivered/);
    });
    if (extensions > 0) await walk('more time on the first phone', async () => {
      await addTime(first);
      // The time is now paid for longer than the pass lasts.
      if (world.sellPasses) await need(first, /Your relay pass lasts until/);
    });
    const list = await walk('the server list, exported', async () => {
      await first.tap('← Servers');
      await press(first, '#m10-export-open');
      await press(first, '#m10-export-button');
      return waitFor(() => first.evaluate("document.querySelector('#m10-export-code').value"), 'no server list');
    });
    const second = await newPhone('second');
    await walk('a restore on a second phone, which reaches the server', async () => {
      await second.open(origin + '/');
      await press(second, '#welcome-restore');
      await fill(second, '#m10-restore-words', words);
      await second.fill('#m10-restore-list', list);
      for (const field of ['#tau-passphrase', '#tau-confirm']) await second.fill(field, passphrase);
      await second.tap('#m10-restore-submit');
      await need(second, RegExp(`${machine}\\nHealthy`), 60);
    });
    await walk('the balance opened on the second phone', async () => {
      await fill(second, '#m16-old-code', recovery);
      await second.tap('Open balance');
      await press(second, 'I have it. Go on');
      await press(second, machine);
      await need(second, 'Add time');
    });
    if (extensions > 1) await walk('more time on the second phone', () => addTime(second));
    await walk('the first phone is shut out, and opens the balance again with the recovery code', async () => {
      await press(first, machine);
      await need(first, /This browser can no longer open your balance/);
      await reopen(first, recovery);
    });
    await walk('the deletion on the first phone', async () => {
      await press(first, 'End session');
      await deleteServer(first);
      await world.deleted?.();
    });
    console.log(`\nProved, each step through the page:\n${proved.map(text => `- ${text}`).join('\n')}\n${world.words}`);
  };
  const way = steps();
  try {
    await Promise.race([way, halted]);
  } catch (error) {
    process.exitCode = 1;
    console.error(`FAIL at “${step}”:`, hide(error.stack ?? error));
  } finally {
    await lastWord(origin, recovery);
    // What the way was still opening when it was stopped is closed too.
    await Promise.race([way.catch(() => {}), delay(10_000)]);
    for (const phone of phones) await quit(phone);
    relay?.kill();
    await world.stop?.();
    await stopLab();
    await rm(scratch, {recursive: true, force: true});
  }
}
