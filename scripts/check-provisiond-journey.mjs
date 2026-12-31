// The whole way of a person who rents a server from the second provider, through the served page on a
// phone-size browser: invitation, payment, order, first contact, setup, more time, the server list, a
// restore on a second phone, more time there, and the deletion from the first one. The provider, its ledger
// and its Lightning node on regtest are the real programs (provisiond-lab.mjs); the hosting company is a
// stand-in, and the server is a container that boots from the start data the company was given.
// By hand, at the end of a stage: node scripts/check-provisiond-journey.mjs <provisiond checkout> <first port>
import {execFileSync, spawn} from 'node:child_process';
import {createInterface} from 'node:readline';
import {readFile, writeFile} from 'node:fs/promises';
import {join, resolve} from 'node:path';
import {data, expect, localApi, operator, payRegtest, run, standIn, startApp, startFront, startLab, stopLab, waitFor} from './provisiond-lab.mjs';
import {openPhone} from './lab-phone.mjs';

const machine = 'my-server', passphrase = 'a long passphrase for the lab', phones = [], proved = [], began = Date.now();
let container, relay, relayUrl, sshPort, step = 'start';
const quiet = {encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe']};
const docker = (args, input) => execFileSync('docker', args, {...quiet, input});
// One step of the way: its name is what a failure reports, and what the end lists as proved.
async function walk(text, act) {
  step = text;
  const got = await act();
  proved.push(text);
  console.log(`PASS ${text} [${Math.round((Date.now() - began) / 1000)}s]`);
  return got;
}

// A relay of the person's own: its operator lets one key through to one address.
async function startRelay(front, client, target, port) {
  if (relay && relay.exitCode === null) await new Promise(done => { relay.once('exit', done); relay.kill(); });
  const at = relayUrl ? new URL(relayUrl).host : '127.0.0.1:0', config = join(run, 'relay.toml');
  await writeFile(config, `url = "wss://${at}/"\nlisten = "${at}"\ntls_cert = "${front.certFile}"\ntls_key = "${front.keyFile}"\n`
    + `[[client]]\npubkey = "${client}"\ndestinations = ["${target}"]\n[[direct]]\ntarget = "${target}"\naddress = "127.0.0.1:${port}"\n`);
  relay = spawn(resolve(process.env.CARGO_TARGET_DIR ?? 'target', 'debug/farseed-relay'), ['serve', '--config', config], {stdio: ['ignore', 'pipe', 'pipe']});
  await new Promise((done, fail) => {
    relay.once('exit', code => fail(Error(`the relay ended (${code})`)));
    for (const stream of [relay.stdout, relay.stderr]) createInterface({input: stream}).on('line', line => {
      const heard = /listening on (127\.0\.0\.1:\d+) for/.exec(line);
      if (heard) { relayUrl = `wss://${heard[1]}/`; done(); }
    });
  });
}

// The first boot: the container reads the start data that the hosting company was given, and nothing else.
async function boot(userData) {
  const image = execFileSync('scripts/dev-lab.sh', ['prepare', '--distro', 'ubuntu'], {encoding: 'utf8'}).trim(), name = `farseed-dev-lab-journey-${process.pid}`;
  const hold = 'exec 3<&0; (cat <&3 >/dev/null; kill 1) & exec sleep infinity';
  container = spawn('docker', ['run', '-i', '--rm', '--init', '--pull', 'never', '--sig-proxy=false', '--label', 'org.farseed.dev-lab=1', '--name', name, '--hostname', 'rented', '--dns', '127.0.0.1',
    '--memory', '512m', '--security-opt', 'writable-cgroups=true', '--publish', '127.0.0.1::22', '--mount', `type=bind,source=${resolve('tests/fixtures/host-certificate-sshd.py')},target=/boot.py,readonly`, '--entrypoint', 'sh', image, '-c', hold],
  {stdio: ['pipe', 'ignore', 'inherit']});
  const port = await waitFor(() => { try { return Number(/:(\d+)$/m.exec(docker(['port', name, '22/tcp']))[1]); } catch { return false; } }, 'the container did not start');
  // The tools' stand-ins know one login, farseed. On a rented server it is root. Their systemctl knows no ssh.
  docker(['exec', name, 'sh', '-ec', 'usermod -o -u 0 -g 0 -d /root farseed; rm -rf /home/farseed; ln -s /root /home/farseed; mkdir -p /run/sshd /run/dev-lab; mv /usr/local/bin/systemctl /usr/local/bin/lab-systemctl; for unit in hermes openclaw t3code; do mv /etc/sv/$unit/run /etc/sv/$unit/lab-run; done']);
  docker(['exec', '-i', name, 'python3', '/boot.py', 'cloud'], userData);
  docker(['exec', '-i', name, 'sh', '-ec', 'cat > /usr/local/bin/systemctl; chmod 755 /usr/local/bin/systemctl'],
    '#!/bin/sh\ncase "$*" in *ssh.service) exec kill -HUP "$(cat /run/sshd.pid)";; *) exec /usr/local/bin/lab-systemctl "$@";; esac\n');
  // The setup asks the kernel which service a listening program belongs to, so each has its own group here too.
  docker(['exec', '-i', name, 'sh', '-ec', 'cat > /run/unit; for unit in hermes openclaw t3code; do install -m 755 /run/unit /etc/sv/$unit/run; done'],
    '#!/bin/sh\nset -e\ngroup=/sys/fs/cgroup/system.slice/$(basename "$(pwd)").service\nmkdir -p "$group"\necho $$ > "$group/cgroup.procs"\nexec ./lab-run\n');
  docker(['exec', '-d', name, 'sh', '-c', 'for unit in hermes openclaw t3code; do runsv /etc/sv/$unit & done; wait']);
  return port;
}

const need = async (phone, what, seconds = 40) => {
  if (!await phone.wait(what, seconds)) throw Error(`${what} did not come. The screen: ${(await phone.text()).replace(/pvd_\w+/g, 'CODE').slice(0, 700)}`);
};
const press = async (phone, what, seconds) => { await need(phone, what, seconds); await phone.tap(what); };
const fill = async (phone, field, text) => { await need(phone, field); await phone.fill(field, text); };
const read = (phone, selector) => phone.evaluate(`document.querySelector(${JSON.stringify(selector)}).textContent`);
// Pays what the screen asks for, as a wallet that opens the link does.
async function pay(phone) {
  await need(phone, 'Open in wallet');
  payRegtest((await phone.evaluate('document.querySelector(\'a[href^="lightning:"]\').href')).slice('lightning:'.length));
}
const companyServers = async () => (await localApi(standIn, '/inspect')).value.servers;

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

// From the invitation to the saved recovery code and the first payment.
async function openBalance(phone, invitation) {
  await phone.tap('#m2-new');
  await press(phone, 'Provider settings & purchase history');
  await fill(phone, '#m16-fold-code', invitation);
  await phone.tap('Use code');
  await press(phone, 'Go to the payment of');
  await need(phone, '#m16-recovery');
  const recovery = await read(phone, '#m16-recovery');
  await phone.tap('I saved it. Go to payment');
  await pay(phone);
  return recovery;
}

async function order(phone) {
  await press(phone, 'Helsinki, Finland');
  await phone.tap('Continue');
  await need(phone, '#tau-pass-mode');
  await phone.fill('#tau-pass-mode', 'manual');
  await fill(phone, '#tau-provider-relay', relayUrl);
  await phone.fill('#m16-machine', machine);
  for (const box of ['#m16-approve-charge', '#m16-approve-access']) await phone.tap(box);
  await phone.tap('#m16-order-button');
  await pay(phone);
  await need(phone, /Your server is on its way/);
  return waitFor(async () => (await companyServers()).at(-1), 'the order did not reach the hosting company');
}

const until = async phone => Date.parse(/Paid until about\n([^\n]+)/.exec(await phone.text())?.[1]);
// Thirty days more, from the server's page and back to it.
async function addTime(phone) {
  await need(phone, 'Add time');
  const before = await until(phone);
  await phone.tap('Add time');
  await press(phone, 'Approve and pay');
  await pay(phone);
  await need(phone, /The provider confirmed the added time/, 60);
  const days = (await until(phone) - before) / 86400000;
  expect(days > 28 && days < 32, `the paid time moved by ${days} days`);
}
async function deleteServer(phone) {
  await press(phone, 'Give up this server');
  await press(phone, 'Delete server');
  await press(phone, '#m16-delete');
  await phone.tap('Delete server');
  await need(phone, /This server is gone/, 60);
}

try {
  const front = await startFront();
  const origin = await startApp({'/': await readFile('dist/served/index.html', 'utf8'), '/poc-defaults.json': JSON.stringify({
    provider_origin: 'https://127.0.0.1:1', relay_url: 'wss://127.0.0.1:1/', chat_endpoint: 'https://127.0.0.1:1/v1/chat/completions', model: 'none', topup_sat: 1000,
    provisiond_origin: front.origin, provisiond_name: 'Lab Cloud', provisiond_terms: front.origin + '/terms', provisiond_contact: 'help@lab.example', provisiond_account: 'hetzner'})},
  {cert: await readFile(front.certFile), key: await readFile(front.keyFile)});
  await startLab();
  const newPhone = async name => {
    // Every name but this machine's is unknown to the browser.
    const phone = await openPhone(join(run, name), ['--no-sandbox', '--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1', `--ignore-certificate-errors-spki-list=${front.certificatePin}`]);
    phones.push(phone);
    return phone;
  };
  await startRelay(front, '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', '198.51.100.1:22', 9);
  const first = await newPhone('first');
  const words = await walk('a new vault, with its 12 words checked', () => newVault(first, origin));
  const invitation = (await localApi(operator, '/v1/invitations', {}, (await readFile(join(data, 'service/operator-token'), 'utf8')).trim())).value.invitation_code;
  const recovery = await walk('the invitation, the recovery code and the first payment', () => openBalance(first, invitation));
  const server = await walk('the order and its payment, up to the hosting company', () => order(first));
  const target = `${server.public_net.ipv4.ip}:22`;
  await walk('the first boot from the start data', async () => { sshPort = await boot(server.user_data); });
  await walk('the relay entry of “Secure connection”, with this server’s address', async () => {
    await need(first, '#m13-copy-relay-entry', 60);
    const entry = await read(first, '#m13-relay-entry');
    expect(entry.includes(`"${target}"`), `the entry names another address: ${entry}`);
    await startRelay(front, /pubkey = "([0-9a-f]{64})"/.exec(entry)[1], target, sshPort);
  });
  await walk('the first contact, and the server saved', () => need(first, '[data-guided-consent]', 60));
  await walk('a restore point on the server', async () => {
    await first.tap('[data-guided-consent]');
    await first.tap('#guided-save');
    if (await first.wait('#m11-approve-yes', 3)) await first.tap('#m11-approve-yes');
    await need(first, '[data-m2-start]', 60);
  });
  await walk('the standard setup up to “Delivered”', async () => {
    await first.tap('[data-m2-start]');
    await press(first, '[data-requirements-decision=approve]');
    await need(first, /is ready!/, 420);
    await press(first, '#m4-open-server');
    await need(first, /Latest check · Delivered/);
  });
  await walk('more time on the first phone', () => addTime(first));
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
    await need(second, /my-server\nHealthy/, 60);
  });
  await walk('the balance opened on the second phone', async () => {
    await fill(second, '#m16-old-code', recovery);
    await second.tap('Open balance');
    await press(second, 'I have it. Go on');
    await press(second, machine);
  });
  await walk('more time on the second phone', () => addTime(second));
  await walk('the first phone is shut out, and opens the balance again with the recovery code', async () => {
    await press(first, machine);
    await need(first, /This browser can no longer open your balance/);
    await fill(first, '#m16-reopen-code', recovery);
    await first.tap('Open balance');
    await need(first, 'Add time');
  });
  await walk('the deletion on the first phone, down to the hosting company', async () => {
    await press(first, 'End session');
    await deleteServer(first);
    await waitFor(async () => (await companyServers()).length === 0, 'the hosting company still has the server');
  });
  console.log(`\nProved, each step through the page:\n${proved.map(text => `- ${text}`).join('\n')}`);
  console.log(`\nDone beside the page: the invitation was made at the provider's operator interface, the relay's operator added the shown entry, and a wallet on regtest paid.
\nNot proved:
- the hosting company and its first boot: both are stand-ins, and the server is a container
- the installers of the tools: the container has offline stand-ins for them
- a relay pass: the relay here is the person's own
- the way of the payments and of the relay through the internet`);
} catch (error) {
  process.exitCode = 1;
  console.error(`FAIL at “${step}”:`, String(error.stack ?? error).replace(/pvd_\w+/g, 'CODE'));
} finally {
  for (const phone of phones) await phone.close().catch(() => {});
  container?.stdin.end();
  relay?.kill();
  await stopLab();
}
