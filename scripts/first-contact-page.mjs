import assert from 'node:assert/strict';
import {execFileSync, spawn} from 'node:child_process';
import {once} from 'node:events';
import {createServer} from 'node:net';
import {pipeline} from 'node:stream/promises';
import {setTimeout as delay} from 'node:timers/promises';

export async function firstBootFixture(image) {
  const reservation = createServer().listen(0, '127.0.0.1');
  await once(reservation, 'listening');
  const port = reservation.address().port;
  await new Promise(resolve => reservation.close(resolve));
  const script = new URL('../tests/fixtures/host-certificate-sshd.py', import.meta.url).pathname;
  const shims = new URL('../scripts/dev-lab', import.meta.url).pathname;
  const id = execFileSync('docker', ['run', '--rm', '-d', '--network', 'host', '--memory', '384m',
    '--memory-swap', '384m', '--cpus', '1', '--mount', `type=bind,source=${script},target=/boot-fixture.py,readonly`,
    '--mount', `type=bind,source=${shims},target=/opt/farseed-lab,readonly`,
    '--entrypoint', '/bin/sleep', image, 'infinity'], {encoding:'utf8'}).trim();
  const guest = (...args) => execFileSync('docker', ['exec', id, ...args], {encoding:'utf8', stdio:['ignore','pipe','ignore']});
  let started = false;
  return {
    address: `127.0.0.1:${port}`,
    async create(request, response) {
      assert.equal(started, false, 'typed create is issued once');
      started = true;
      guest('sh', '-ec', `
        test -x /opt/farseed-lab/packages
        mkdir -p /var/lib/farseed-lab
        ln -sf /opt/farseed-lab/packages /usr/local/bin/apt-get
        ln -sf /opt/farseed-lab/packages /usr/local/bin/dpkg-query
        printf '#!/bin/sh\nexit 1\n' > /usr/local/bin/curl
        chmod 755 /usr/local/bin/curl
      `);
      const boot = spawn('docker', ['exec', '-i', id, 'python3', '/boot-fixture.py', 'staged', String(port)],
        {stdio:['pipe','ignore','ignore']});
      await pipeline(request, boot.stdin);
      response.writeHead(204).end();
    },
    guest,
    close() { execFileSync('docker', ['stop', '-t', '1', id], {stdio:'ignore'}); },
  };
}

export async function firstContactProof(c, boot) {
  const {name, info, call, sessionId, evaluate, invoke, wait, click, message, hold, point, release,
    configure, check, control, pageOrigin} = c;
  const launch = async (operation, data) => {
    const id = ++serial;
    await message({fixture:{first_contact:{operation, data, id}}});
    return () => wait(`fixtureEvents.find(e=>e.fixture_first_contact?.id===${id})?.fixture_first_contact.value`);
  };
  let serial = 0;
  const perform = async (...args) => (await launch(...args))();
  const start = () => launch('run', info.relay);
  const state = () => perform('state', false);
  const pinned = () => ({
    pinned: boot.guest('ssh-keygen', '-lf', '/etc/ssh/ssh_host_ed25519_key.pub').split(/\s+/)[1],
  });
  const contacts = async () => (await control({inspect:true})).contacts;
  const dials = async () => (await control({inspect:true})).dials.length;
  const waitFor = async (read, condition) => {
    for (let i=0; i<150; i++) {
      const observed = await read();
      if (condition(observed)) return observed;
      await delay(50);
    }
    throw Error('first contact observation did not arrive');
  };
  const signIns = () => {
    try { return boot.guest('cat', '/run/sshd-fixture.log').split('Accepted publickey').length - 1; }
    catch { return 0; }
  };
  const guestReady = path => waitFor(() => {
    try { boot.guest('test', '-f', '/run/'+path); return true; } catch { return false; }
  }, Boolean);
  const lifecycle = async transition => {
    const before = await evaluate('fixtureEvents.length');
    await message({lifecycle:transition});
    await wait(`fixtureEvents.slice(${before}).some(e=>e.fixture_lifecycle_complete===${JSON.stringify(transition)})`);
  };
  const reopen = async (lock = false) => {
    if (lock) await click('#tau-lock');
    else await call('Page.reload', {}, sessionId);
    await wait("document.querySelector('#tau-store')?.dataset.state==='locked'");
    const before = await contacts();
    await delay(Number(info.relay_spacing_ms)+50);
    assert.equal(await contacts(), before, 'locked vault has no dials');
    await invoke(() => {document.querySelector('#tau-passphrase').value='durable fixture passphrase';document.querySelector('#tau-unlock').click();});
    await wait("fixtureReports.at(-1)?.store_state==='unlocked'");
  };

  await call('Page.navigate', {url:pageOrigin+'/'}, sessionId);
  await wait("document.querySelector('#tau-store')?.dataset.state==='none'");
  await invoke(() => {document.querySelector('#tau-passphrase').value=document.querySelector('#tau-confirm').value='durable fixture passphrase';document.querySelector('#tau-create').click();});
  await wait("!document.querySelector('#tau-seed-backup-answer').disabled");
  await click('#tau-seed-backup-answer');
  await wait("!document.querySelector('#tau-seed-backup-skip').disabled");
  await click('#tau-seed-backup-skip');
  await wait("!document.querySelector('#tau-poc-inference-form button').disabled");
  assert.deepEqual(await (await start())(), {refused:'no-pin'});
  const {relayKey, fixtureError} = await perform('prepare');
  assert.ok(relayKey, fixtureError);
  await control({provisioning:true});
  assert.ok((await control({relay_pass:relayKey})).installed);
  const opened = await state();
  assert.equal(opened.state, 'open');

  if (name === 'first-contact-deadline') {
    boot.guest('touch', '/run/closing', '/run/listen', '/run/wrong-cert', '/run/certify');
    await guestReady('certified-ready');
    await hold('first_contact_consumed_append');
    await hold('first_contact_deadline');
    assert.deepEqual(await perform('arm-deadline'), {armed:true});
    const pending = await start();
    await point('first_contact_consumed_append');
    assert.deepEqual(await perform('fire-deadline'), {fired:true});
    await point('first_contact_deadline');
    const socket = await perform('socket');
    await release('first_contact_deadline');
    await release('first_contact_consumed_append');
    assert.deepEqual(await pending(), pinned());
    assert.ok(socket.state >= 2, 'the end of the round closes the first dial before consulting the writer');
    assert.equal(signIns(), 1);
    const removed = await state();
    assert.equal(removed.state, 'removed');
    assert.equal(removed.records, opened.records + 3, 'one endpoint, acceptance and removal');
    check(true, 'the end of a round during acceptance releases the first dial and completes with the committed pin');
    return;
  }

  const denial = await perform('ordinary', info.relay);
  assert.ok(denial.bind && denial.start && denial.utility && denial.typed && denial.enroll, 'ordinary admission paths refuse the introduced but unpinned machine');
  assert.equal(await contacts(), 0);
  await hold('first_contact_before_dial');
  await start();
  await point('first_contact_before_dial');
  assert.deepEqual(await perform('refusals'), {model:true,restore:true});
  await reopen();
  assert.equal((await state()).deadline, opened.deadline);
  assert.equal(await contacts(), 0);
  check(true, 'model tools and restored lists refuse an unpinned target, and reload keeps the original endpoint');

  const waiting = await start();
  await waitFor(dials, count => count === 1);
  const firstDial = performance.now();
  await waitFor(dials, count => count === 2);
  const dialInterval = performance.now() - firstDial;
  assert.ok(dialInterval >= 2_900 && dialInterval <= 4_000, 'unavailable server is retried about every three seconds');
  await lifecycle('hidden');
  assert.deepEqual(await waiting(), {paused:true});
  await delay(3_100);
  assert.equal(await contacts(), 2);
  await lifecycle('visible');
  boot.guest('touch', '/run/closing');
  await guestReady('closing-ready');
  const plain = await start();
  await waitFor(dials, count => count === 4);
  check(true, 'a server that closes before its host key is retried');
  boot.guest('touch', '/run/listen');
  await guestReady('sshd.pid');
  const booting = await dials();
  await waitFor(dials, count => count > booting);
  await waitFor(dials, count => count > booting + 1);
  assert.equal(signIns(), 0);
  assert.equal((await state()).state, 'open');
  boot.guest('touch', '/run/wrong-cert');
  await guestReady('wrong-ready');
  assert.equal((await plain()).refused, 'host-certificate-refused');
  assert.equal(signIns(), 0);
  assert.equal((await state()).state, 'open');
  check(true, 'offline and bare-key boots wait at a bounded cadence, hide pauses, wrong signer refuses before sign-in');
  console.log(JSON.stringify({case:'first-contact', dial_interval_ms:Math.round(dialInterval)}));

  boot.guest('touch', '/run/certify');
  await guestReady('certified-ready');
  await hold('first_contact_before_login');
  await start();
  await point('first_contact_before_login');
  let accepted = await state();
  assert.equal(accepted.state, 'consumed');
  assert.equal(accepted.deadline, opened.deadline);
  assert.equal(signIns(), 0);
  await reopen(true);
  assert.deepEqual(await state(), accepted);
  await hold('first_contact_before_removal');
  await start();
  await point('first_contact_before_removal');
  assert.equal(signIns(), 1);
  await reopen();
  assert.deepEqual(await state(), accepted);
  check(true, 'second and third interruption boundaries replay the same single acceptance');

  boot.guest('touch', '/run/fail-removal');
  const pending = await (await start())();
  assert.match(pending.why, /could not remove.*still pending/);
  assert.deepEqual(await state(), accepted);
  await perform('state', true);
  const repair = await perform('probe');
  assert.equal(repair?.health?.state, 'read', 'a failed cleanup leaves the pinned server reachable');
  await reopen();
  accepted = await state();
  assert.equal(accepted.state, 'consumed');
  check(true, 'an ordinary connection goes on while the certificate removal is pending');
  boot.guest('rm', '/run/fail-removal');
  boot.guest('touch', '/run/hold-removal');
  await hold('first_contact_removal_sent');
  const dropped = await start();
  await point('first_contact_removal_sent');
  await guestReady('removing');
  await perform('drop');
  await release('first_contact_removal_sent');
  assert.equal((await dropped()).connection_lost, true);
  assert.deepEqual(await state(), accepted);
  boot.guest('rm', '/run/hold-removal');
  await hold('first_contact_removed_append');
  const removing = await start();
  await point('first_contact_removed_append');
  const hiding = lifecycle('hidden');
  assert.deepEqual(await removing(), {paused:true});
  assert.ok((await perform('socket')).state >= 2, 'hide closes SSH while the writer is still held');
  await release('first_contact_removed_append');
  await hiding;
  await lifecycle('visible');
  const removed = await state();
  assert.equal(removed.state, 'removed');
  assert.equal(removed.records, accepted.records + 1);
  assert.deepEqual(await (await start())(), pinned());
  check(true, 'cleanup failure and link loss stay pending, then one confirmed removal is recorded');

  await perform('state', true);
  const beforeProbe = signIns();
  const read = await perform('probe');
  assert.ok(read?.health?.state === 'read' && signIns() === beforeProbe + 1, 'first ordinary pinned read reaches sshd');
  await configure('synthetic-fixture-key');
  await wait('fixtureReports.at(-1)?.poc_configuration?.key_set');
  const configured = await state();
  assert.ok(configured.records > removed.records, 'another append follows removal in the same worker');
  await reopen();
  assert.deepEqual(await state(), configured);
  await perform('state', true);
  await message({poc_bind:{machine:'machine-a',goal:'Set up the selected tools', document_source:null,
    template:'standard-bundle@1',options:{hermes:true}}});
  await wait("document.querySelector('[data-requirements-decision=approve]')");
  await click('[data-requirements-decision=approve]');
  await wait("fixtureReports.at(-1)?.tasks?.[0]?.completed?.some(step=>step[0].startsWith('$fixed:system:prerequisites:') && step[2].content.exit_status===0)");
  boot.guest('grep', '-qx', 'git', '/var/lib/farseed-lab/installed');
  check(true, 'ordinary pinned read and the standard setup prerequisites run through SSH across reload');
}
