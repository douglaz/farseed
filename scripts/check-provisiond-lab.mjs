#!/usr/bin/env node
// Manual loopback exercise of the served worker and the provider's disposable regtest lab.
// Run within a capped unit. Set RUNDIR, CHROME and the provider's development-shell tools.
import {execFileSync, spawn} from 'node:child_process';
import {X509Certificate, createHash, randomUUID} from 'node:crypto';
import {createServer, request} from 'node:http';
import {createServer as createTlsServer} from 'node:https';
import {createReadStream} from 'node:fs';
import {mkdir, mkdtemp, open, readFile, stat, writeFile} from 'node:fs/promises';
import {dirname, extname, isAbsolute, join, resolve, sep} from 'node:path';
import {fileURLToPath} from 'node:url';
import {setTimeout as delay} from 'node:timers/promises';
import {launchBrowser} from './offline-page.mjs';

const pin = 'd9b8f251e5e7357c1b8a79af4e5a186573665e30';
const host = '127.0.0.1';
const work = process.env.RUNDIR;
const source = process.argv[2];
const firstPort = Number(process.argv[3] ?? '25480');
const served = resolve(dirname(fileURLToPath(import.meta.url)), '../dist/served');
if (!work || !isAbsolute(work) || !source || !Number.isInteger(firstPort) ||
    firstPort < 1024 || firstPort > 65500 || process.argv.length > 4) {
  console.error('Usage: RUNDIR=/absolute/run node scripts/check-provisiond-lab.mjs /provider/source [first-port]');
  process.exit(2);
}
process.umask(0o077);
const run = await mkdtemp(join(work, 'provisiond-lab-'));
const checkout = join(run, 'source');
const data = join(run, 'lab');
const venueRate = join(run, 'venue-rate');
const labEnv = {...process.env, TMPDIR:run, CARGO_TARGET_DIR:join(work, 'provisiond-lab-target'),
  CARGO_PROFILE_DEV_DEBUG:'0', PYTHONDONTWRITEBYTECODE:'1', LEAN_ABORT_ON_PANIC:'1',
  LAB_VENUE_RATE:venueRate};
const standIn = `http://${host}:${firstPort + 9}`;
const customer = `http://${host}:${firstPort + 10}`;
const operator = `http://${host}:${firstPort + 13}`;
const record = name => console.log(name);
const expect = (condition, message) => { if (!condition) throw Error(message); };
let current = 'setup';
let browser, lab, labExited;
const servers = [];

async function waitFor(check, message, seconds = 45) {
  const deadline = Date.now() + seconds * 1000;
  while (Date.now() < deadline) {
    const value = await check();
    if (value) return value;
    await delay(500);
  }
  throw Error(message);
}

async function localApi(origin, path, body, token, key) {
  const reply = await fetch(origin + path, {
    method: body === undefined ? 'GET' : 'POST', redirect: 'error', signal: AbortSignal.timeout(5000),
    headers: {...(body === undefined ? {} : {'Content-Type':'application/json'}),
      ...(token ? {Authorization:`Bearer ${token}`} : {}),
      ...(key ? {'Idempotency-Key':key} : {})},
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return {status:reply.status, value:await reply.json().catch(() => null)};
}

async function startLab() {
  await mkdir(checkout);
  const archive = join(run,'source.tar');
  const output = await open(archive,'wx');
  try {
    execFileSync('git', ['-C', source, 'archive', pin, 'Cargo.toml', 'Cargo.lock', 'build.rs',
      'crates', 'lean', 'migrations', 'src', 'tests', 'tools/regtest'],
    {stdio:['ignore',output.fd,'inherit']});
  } finally {
    await output.close();
  }
  execFileSync('tar', ['-xf', archive, '-C', checkout], {env:labEnv});
  await writeFile(venueRate, '1');
  // Use the provider's lab entry point with short catalogue and pricing intervals and an enabled grace.
  const entry = `
from decimal import Decimal
import os
from pathlib import Path
import sys
sys.path.insert(0, "tools/regtest")
import exchange, hetzner, lab, service
account = hetzner.account
hetzner.account = lambda *args: account(*args, grace_seconds=150)
rates = hetzner.Hetzner.rates
def short_rate_window(self):
    settings = rates(self)
    settings['currencies']['USD']['window_seconds'] = 60
    return settings
hetzner.Hetzner.rates = short_rate_window
rate = Path(os.environ['LAB_VENUE_RATE'])
class AdjustableTrades(dict):
    def __getitem__(self, venue):
        price = super().__getitem__(venue)
        return str(Decimal(price) * 2) if venue != 'dollar' and rate.read_text() == '2' else price
class AdjustableExchange(exchange.Exchange):
    def __init__(self, port):
        super().__init__(port)
        self.trades = AdjustableTrades(self.trades)
exchange.Exchange = AdjustableExchange
service.PARAMETERS.update(listing_refresh_seconds=7, listing_age_seconds=120, rederivation_seconds=3)
sys.exit(lab.main())
`;
  lab = spawn('python3', ['-c', entry, '--dir', data, '--port', String(firstPort),
    '--provider', 'hetzner', '--lightning-only'],
  {cwd:checkout, env:labEnv, stdio:['ignore','pipe','inherit']});
  labExited = new Promise(resolve => {
    lab.once('exit', (code, signal) => resolve(`provider lab exited (${code ?? signal})`));
    lab.once('error', () => resolve('provider lab could not be started'));
  });
  await Promise.race([
    new Promise(resolve => {
      let output = '';
      lab.stdout.setEncoding('utf8').on('data', chunk => {
        output = (output + chunk).slice(-4096);
        if (/^ready in \d+ s$/m.test(output)) resolve();
      });
    }),
    labExited.then(reason => { throw Error(reason); }),
    delay(55 * 60_000, null, {ref:false}).then(() => { throw Error('provider lab startup exceeded 55 minutes'); }),
  ]);
}

function labSql(input, variables) {
  const bindings = Object.entries(variables).flatMap(([name, value]) => ['-v', name + '=' + value]);
  execFileSync('psql',['-Xq','-v','ON_ERROR_STOP=1','-h',host,'-p',String(firstPort + 11),
    '-U','administrator','-d','postgres',...bindings], {
    env:{...labEnv, PGPASSFILE:join(data,'service','pgpass')},
    input, stdio:['pipe','ignore','ignore'], timeout:10_000,
  });
}

function elapsePaidRunway(machine, runwayUntil) {
  // Follow the provider's metering-test method in the disposable database. Its own meter
  // and grace worker still make the transition and its API reports what happened.
  const seconds = Math.ceil((Date.parse(runwayUntil) - Date.now()) / 1000) + 10;
  expect(/^[0-9a-f-]{36}$/.test(machine) && Number.isInteger(seconds) && seconds > 0 && seconds < 7200,
    'invalid machine or paid runway for the lab clock');
  labSql(`BEGIN;
    UPDATE provisiond.rate_observations SET accepted_at=now()-interval '1 day'
    WHERE currency='USD' AND acceptance_order=(
      SELECT min(acceptance_order) FROM provisiond.rate_observations
      WHERE currency='USD' AND window_rate_num IS NOT NULL);
    UPDATE provisiond.machines SET created_at=now()-interval '2 hours',
      meter_seed_at=meter_seed_at-make_interval(secs=>:'seconds'::double precision),
      runway_until=runway_until-make_interval(secs=>:'seconds'::double precision)
    WHERE id=:'machine'::uuid AND state='running';
    UPDATE provisiond.meter_totals
    SET billing_period=to_char(now() AT TIME ZONE 'UTC','YYYY-MM'),
        high_water_mark=clock_timestamp()-make_interval(secs=>:'seconds'::double precision)
    WHERE subject_id=:'machine'::uuid;
    COMMIT;
`, {machine, seconds});
}

function expireFractionalRunway(machine) {
  // Once the meter has consumed the reserved sats, price the last fractional interval
  // above the tick cadence so the next provider sweep observes exhaustion.
  labSql(`BEGIN;
    SELECT pg_advisory_xact_lock(1347572820,hashtext('USD'));
    INSERT INTO provisiond.rate_observations(currency,acceptance_order,observed_at,accepted_at,
      staleness_bound_seconds,rate_num,rate_den,source,haircut_bps,minor_scale,rounding_version,
      window_rate_num,window_rate_den)
    SELECT currency,acceptance_order+1,clock_timestamp(),clock_timestamp(),
      staleness_bound_seconds,rate_num*1000,rate_den,'regtest-runway-clock',haircut_bps,minor_scale,
      rounding_version,window_rate_num*1000,window_rate_den
    FROM provisiond.rate_observations WHERE currency='USD' ORDER BY acceptance_order DESC LIMIT 1;
    UPDATE provisiond.machines SET runway_until=clock_timestamp()-interval '1 second'
    WHERE id=:'machine'::uuid AND state='running';
    COMMIT;
`, {machine});
}

async function listen(server) {
  servers.push(server);
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, host, resolve);
  });
  return server.address().port;
}

async function browserTransport() {
  const keyFile = join(run, 'loopback.key');
  const certFile = join(run, 'loopback.crt');
  execFileSync('openssl', ['req','-x509','-newkey','rsa:2048','-nodes','-days','1',
    '-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1',
    '-keyout',keyFile,'-out',certFile], {stdio:'ignore', env:labEnv});
  const cert = await readFile(certFile);
  const spki = new X509Certificate(cert).publicKey.export({type:'spki',format:'der'});
  const certificatePin = createHash('sha256').update(spki).digest('base64');
  const routed = {counts:new Map(), responses:new Map(), drop:null, dropBefore:null, redirect:false, redirected:0, authorization:null, beforeCreate:null, held:null};
  const gateway = createTlsServer({cert,key:await readFile(keyFile)}, async (incoming, outgoing) => {
    const target = new URL(incoming.url, customer);
    if (target.origin !== customer || !target.pathname.startsWith('/v1/')) {
      if (target.pathname === '/redirect-check') routed.redirected += 1;
      outgoing.writeHead(404).end();
      return;
    }
    const path = target.pathname;
    const name = `${incoming.method} ${path}`;
    routed.counts.set(name, (routed.counts.get(name) ?? 0) + 1);
    if (name === 'GET /v1/balance') {
      routed.authorization = incoming.headers.authorization;
      if (routed.redirect) {
        routed.redirect = false;
        outgoing.writeHead(302, {'Access-Control-Allow-Origin':'*', Location:'/redirect-check'}).end();
        return;
      }
    }
    if (routed.dropBefore === name) {
      routed.dropBefore = null;
      routed.responses.delete(name);
      outgoing.destroy();
      return;
    }
    if (routed.held === name) {
      routed.held = null;
      return;
    }
    const depositReply = name === 'POST /v1/deposits' ? routed.depositReply : null;
    if (depositReply) routed.depositReply = null;
    const drop = routed.drop === name;
    if (drop) routed.drop = null;
    try {
      if (name === 'POST /v1/machines' && routed.beforeCreate) {
        const arrange = routed.beforeCreate;
        routed.beforeCreate = null;
        await arrange();
      }
    } catch {
      outgoing.destroy();
      return;
    }
    const upstream = request(target, {method:incoming.method, headers:{...incoming.headers,host:target.host}}, reply => {
      routed.responses.set(name, reply.statusCode);
      if (drop) {
        let body = '';
        reply.setEncoding('utf8');
        reply.on('data', chunk => { if (body.length < 8192) body += chunk; });
        reply.on('end', () => {
          try {
            const error = JSON.parse(body).error;
            if (error?.kind) routed.droppedError = [error.kind, error.details?.field, error.details?.reason]
              .filter(value => typeof value === 'string' && !value.includes('pvd_') && /^[a-z0-9_/-]{1,80}$/.test(value)).join(' ');
          } catch { /* Only a structured refusal is diagnostic. */ }
          outgoing.destroy();
        });
      } else {
        const forward = () => {
          if (outgoing.destroyed) {
            reply.resume();
            return;
          }
          outgoing.writeHead(reply.statusCode, reply.headers);
          reply.pipe(outgoing);
        };
        if (depositReply) void depositReply.then(forward);
        else forward();
      }
    });
    upstream.on('error', () => outgoing.destroy());
    incoming.pipe(upstream);
  });
  const providerOrigin = `https://${host}:${await listen(gateway)}`;
  const app = createServer(async (req, res) => {
    if (req.url === '/') {
      res.writeHead(200, {'Content-Type':'text/html'}).end('<!doctype html><meta charset="utf-8"><title>Regtest</title>');
      return;
    }
    try {
      const path = resolve(served, '.' + new URL(req.url, 'http://loopback').pathname);
      if (!path.startsWith(served + sep)) throw Error('invalid path');
      const types = {'.js':'text/javascript','.wasm':'application/wasm','.json':'application/json'};
      const file = await stat(path);
      if (!file.isFile()) throw Error('missing file');
      res.writeHead(200, {'Content-Type':types[extname(path)] ?? 'application/octet-stream',
        'Content-Length':file.size});
      createReadStream(path).pipe(res);
    } catch {
      res.writeHead(404).end();
    }
  });
  const appOrigin = `http://${host}:${await listen(app)}`;
  browser = await launchBrowser(run, 'browser', ['--no-proxy-server',
    '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
    '--ignore-certificate-errors-spki-list=' + certificatePin]);
  const page = await browser.open({url:appOrigin, script:'', width:400});
  await page.afterLoad(`(${installDriver.toString()})(${JSON.stringify(providerOrigin)})`);
  const call = (method, args) => page.evaluate(`labDriver[${JSON.stringify(method)}](...${JSON.stringify(args)})`);
  await call('open', [true]);
  return {routed, ask:request => call('ask',[request]), reopen:() => call('open',[false]),
    show:visible => call('show',[visible]),
    recordCount:() => call('recordCount',[])};
}

function installDriver(origin) {
  let worker, incarnation, generation, sequence = 0;
  const pass = new TextEncoder().encode('Local regtest only fixture passphrase');
  function expectMessage(predicate, send) {
    return new Promise((resolve, reject) => {
      const timeout = setTimeout(() => {
        worker.removeEventListener('message', receive);
        reject(Error('worker response timed out'));
      }, 35_000);
      function receive({data}) {
        if (!predicate(data)) return;
        clearTimeout(timeout);
        worker.removeEventListener('message', receive);
        resolve(data);
      }
      worker.addEventListener('message', receive);
      send();
    });
  }
  const send = request => worker.postMessage({incarnation,generation,request});
  globalThis.labDriver = {
    async open(fresh) {
      if (worker) {
        await expectMessage(data => data.runtime_retired, () => send({retire_runtime:true}));
        worker.terminate();
      }
      worker = new Worker('/worker.js', {type:'module'});
      incarnation = crypto.randomUUID();
      generation = '0';
      worker.addEventListener('message', ({data}) => {
        if (typeof data.store?.lifecycle_generation === 'string') generation = data.store.lifecycle_generation;
      });
      const ready = await expectMessage(data => data.harness_ready || data.harness_error, () => {
        worker.postMessage({initialize:incarnation, presence:{visible:true,online:true},
          deployment:{public_fields:JSON.stringify({provisiond_origin:origin})}});
      });
      if (!ready.harness_ready) throw Error('worker failed initialization');
      await expectMessage(data => data.store, () => {});
      const store = await expectMessage(data => data.store?.store_state === 'unlocked' || data.store?.store_error,
        () => send(fresh ? {create:pass} : {unlock:pass}));
      if (store.store.store_state !== 'unlocked' || store.store.store_error) throw Error('test vault did not unlock');
      if (fresh) {
        await expectMessage(data => data.store?.seed_backup_stage === 'answering' || data.store?.store_error,
          () => send({seed_backup_answer:true}));
        const backup = await expectMessage(data => data.store?.seed_backup_stage === 'inactive' || data.store?.store_error,
          () => send({seed_backup_skip:true}));
        if (backup.store.store_error) throw Error('test vault backup ceremony did not finish');
      }
      return true;
    },
    show(visible) {
      send({lifecycle: visible ? 'visible' : 'hidden'});
    },
    async recordCount() {
      const root = await navigator.storage.getDirectory();
      const vault = await root.getDirectoryHandle('tau-web-store');
      let count = 0;
      for await (const key of vault.keys()) if (/^[0-9]+$/.test(key)) count += 1;
      return count;
    },
    async ask(ask) {
      const request = String(++sequence);
      const reply = await expectMessage(data => data.provisiond?.request === request,
        () => send({provisiond:{origin,request,ask}}));
      return reply.provisiond;
    },
  };
}

try {
  current = 'provider startup';
  await startLab();
  record('Provider lab ready on loopback');
  current = 'served worker';
  const harness = await browserTransport();
  const {ask, routed, reopen, recordCount, show} = harness;
  const read = (read, fields = {}, enrollment_id) => ask({action:'read',request:{read,...fields},enrollment_id});
  current = 'first recovery refusal';
  const wrong = await ask({action:'restore',recovery:'pvd_r_' + 'f'.repeat(64)});
  expect(wrong.phase === 'recovery_rejected' && routed.responses.get('POST /v1/recovery/revoke') === 401,
    'provider recovery refusal was not recognized');
  await reopen();
  current = 'invitation and enrolment';
  const operatorToken = (await readFile(join(data,'service','operator-token'),'utf8')).trim();
  const invite = await localApi(operator,'/v1/invitations',{},operatorToken);
  expect(invite.status === 200 && invite.value?.invitation_code, 'operator invitation unavailable');
  const refused = await ask({action:'enrol',invitation:'invalid-lab-invitation'});
  expect(refused.phase === 'invitation_refused',
    'invitation refusal was not recognized (' + [...routed.responses].map(([path,status]) => path + ' ' + status).join(', ') + ')');
  const enrol = () => ask({action:'enrol',invitation:invite.value.invitation_code});
  const first = await enrol();
  expect(first.enrollment_id && !first.recovery, 'enrolment did not keep credentials in worker memory');
  await reopen();
  const spare = await enrol();
  const spareRecovery = await ask({action:'show_recovery',enrollment_id:spare.enrollment_id});
  expect((await ask({action:'confirm_recovery_saved',enrollment_id:spare.enrollment_id})).confirmed,
    'second balance recovery was not confirmed');
  // Replace the unused spending credential outside the vault so it can explicitly enrol again.
  expect((await localApi(customer,'/v1/recovery/revoke',{},spareRecovery.recovery,randomUUID())).status === 200,
    'second balance credential could not be replaced');
  expect((await read('balance')).phase === 'closed', 'unused balance did not close');
  const nextInvite = await localApi(operator,'/v1/invitations',{},operatorToken);
  const {enrollment_id} = await ask({action:'enrol',invitation:nextInvite.value.invitation_code,replace_closed:true});
  expect(enrollment_id && enrollment_id !== first.enrollment_id, 'unused invitation did not enrol again');
  const pending = await read('offers',{provider:'hetzner'},enrollment_id);
  expect(pending.phase === 'not_activated', 'unpaid offers did not report activation');
  const offersRoute = 'GET /v1/providers/hetzner/offers', readsBefore = routed.counts.get(offersRoute);
  routed.held = offersRoute;
  void read('offers',{provider:'hetzner'},enrollment_id).catch(() => {});
  await waitFor(() => routed.counts.get(offersRoute) > readsBefore, 'the held read did not reach the provider');
  await show(false);
  await show(true);
  expect((await ask({action:'status'})).enrollment_id === enrollment_id, 'hiding the page during a read lost the new balance');
  expect((await read('offers',{provider:'hetzner'},enrollment_id)).phase === 'not_activated', 'the new balance could not read offers after a hide');
  const saved = await ask({action:'show_recovery',enrollment_id});
  expect(saved.recovery?.startsWith('pvd_r_'), 'one-time recovery display unavailable');
  expect((await ask({action:'show_recovery',enrollment_id})).error, 'recovery displayed twice');
  expect((await ask({action:'confirm_recovery_saved',enrollment_id})).confirmed, 'recovery was not confirmed');
  record('Recovery refusal, enrolment after reopen, unused invitation, and recovery confirmation');

  current = 'lost deposit and regtest payment';
  routed.drop = 'POST /v1/deposits';
  const activate = another_deposit => ask({action:'activate',another_deposit});
  expect((await activate(false)).unknown && routed.responses.get('POST /v1/deposits') === 200,
    'accepted deposit answer did not remain unresolved when dropped');
  await reopen();
  const count = () => routed.counts.get('POST /v1/deposits');
  expect((await activate(false)).unknown && count() === 1, 'activation replayed a lost deposit');
  current = 'late replacement deposit across a balance switch';
  const heldReply = Promise.withResolvers();
  routed.depositReply = heldReply.promise;
  expect((await activate(true)).unknown && count() === 2, 'replacement did not reach the soft timeout');
  expect((await ask({action:'restore',recovery:spareRecovery.recovery})).restored,
    'could not switch away from the pending deposit');
  const beforeReply = await recordCount();
  heldReply.resolve();
  await waitFor(async () => await recordCount() > beforeReply, 'late invoice was not journaled', 8);
  expect((await ask({action:'status'})).last_invoice === null, 'the other balance saw an invoice');
  await reopen();
  expect((await ask({action:'restore',recovery:saved.recovery})).restored,
    'could not restore the deposit balance');
  const funding = await activate(false);
  const invoice = funding.deposit?.lightning?.invoice;
  expect(invoice?.startsWith('lnbcrt') && count() === 2, 'late regtest invoice unavailable after reopen');
  const payRegtest = invoice => {
    expect(invoice?.startsWith('lnbcrt'), 'regtest invoice unavailable');
    execFileSync('python3',[join(checkout,'tools/regtest/network.py'),'--dir',join(data,'network'),
      'pay-invoice',invoice], {cwd:checkout, env:labEnv, stdio:'ignore', timeout:60_000});
  };
  payRegtest(invoice);
  await waitFor(async () => (await activate(false)).available_sats >= funding.deposit.requested_sats,
    'activation did not return the credited balance');
  expect(count() === 2, 'credited activation opened an extra invoice');
  record('Lost deposit, delayed replacement across a balance switch and reopen, one payment, and credited activation');

  current = 'real worker redirect refusal';
  routed.redirect = true;
  expect((await read('balance')).phase === 'no_network' && routed.redirected === 0,
    'worker followed a redirect');
  record('Cross-origin fetch and redirect rejection');

  current = 'replaced spending credential';
  const old = routed.authorization;
  expect(old?.startsWith('Bearer pvd_s_'), 'no old credential observed on the test transport');
  expect((await ask({action:'restore',recovery:saved.recovery})).restored, 'credential replacement failed');
  const stale = await localApi(customer,'/v1/balance',undefined,old.slice(7));
  expect(stale.status === 401 && (await read('balance')).available_sats >= funding.deposit.requested_sats,
    'credential replacement did not revoke the old token');
  routed.authorization = null;
  record('Replaced spending credential and old credential refusal');

  current = 'stock and order';
  const offers = () => read('offers',{provider:'hetzner'});
  const catalogue = await waitFor(async () => {
    const view = await offers();
    return view.offers?.find(offer => offer.id === 'small');
  }, 'Hetzner stand-in offers unavailable');
  const runway_seconds = catalogue.min_runway_seconds + 120;
  const quote = await ask({action:'quote',offer:catalogue,runway_seconds,headroom_sats:100});
  expect(Number.isSafeInteger(quote.maximum_sats) && quote.maximum_sats <= funding.deposit.requested_sats,
    'catalogue quote exceeds test funding');
  const plan = {offer:catalogue, machine:'regtest-machine', relay:'wss://127.0.0.1:1/', user:'root',
    region:'hel1', runway_seconds, max_commitment_sats:quote.maximum_sats, acknowledge_purchase:true,
    approve_maintained_access:true};
  const approve = () => ask({action:'approve',plan});
  const advance = retry_sold_out => ask({action:'advance',retry_sold_out:retry_sold_out === true});
  const stock = inStock => localApi(standIn,'/control',{stock:{cpx22:inStock}});
  expect((await approve()).phase === 'approved', 'machine approval refused');
  await stock(false);
  await waitFor(async () => (await offers()).offers?.every(offer => offer.id !== catalogue.id),
    'sold-out offer stayed listed');
  expect((await advance()).phase === 'not_on_sale', 'missing offer lost the approval');
  await stock(true);
  await waitFor(async () => (await offers()).offers?.some(offer => offer.id === catalogue.id), 'offer remained unavailable');
  record('Sold-out size omitted from the provider catalogue');

  current = 'both sold-out operation responses';
  const stockChanges = async inStock => {
    expect((await stock(inStock)).status === 200, 'stand-in stock control failed');
  };
  const stillListed = async () => (await offers()).offers?.some(offer => offer.id === catalogue.id);
  routed.beforeCreate = async () => {
    await stockChanges(false);
    const bearer = routed.authorization.slice(7);
    await waitFor(async () => {
      const response = await localApi(customer,'/v1/providers/hetzner/offers',undefined,bearer);
      return response.value?.offers?.every(offer => offer.id !== catalogue.id);
    }, 'stock change did not reach the stored catalogue', 12);
  };
  const refusal = await advance();
  expect(refusal.refused?.reason === 'sold_out', 'create did not return the direct sold-out refusal');
  record('Direct sold-out mutation refusal');
  await stockChanges(true);
  await waitFor(stillListed, 'offer remained absent after direct refusal');
  routed.beforeCreate = () => stockChanges(false);
  const accepted = await advance(true);
  expect(accepted.accepted?.id, 'order was not accepted from the still-current listing');
  await waitFor(async () => {
    const view = await advance();
    if (view.phase === 'failed') {
      expect(view.operation?.failure === 'sold_out', 'accepted operation failed for another reason');
      return true;
    }
  }, 'accepted sold-out operation did not settle');
  record('Accepted create operation that failed sold out');
  await stockChanges(true);
  await waitFor(stillListed, 'offer remained absent after operation failure');
  expect((await approve()).phase === 'approved', 'approval did not recover from the failed operation');

  current = 'lost create and exact address';
  // Drop the response after the real server has handled the order.
  routed.drop = 'POST /v1/machines';
  const creates = () => routed.counts.get('POST /v1/machines');
  const priorCreates = creates() ?? 0;
  expect((await advance()).unknown && creates() === priorCreates + 1, 'lost create did not stay unresolved');
  await reopen();
  current = 'second balance after a lost order';
  expect((await ask({action:'restore',recovery:spareRecovery.recovery})).restored, 'second balance could not be restored');
  const spareFunding = await activate(false);
  payRegtest(spareFunding.deposit?.lightning?.invoice);
  await waitFor(async () => (await activate(false)).available_sats >= plan.max_commitment_sats,
    'second balance did not have funds for an order');
  const sparePlan = {...plan,machine:'regtest-spare'};
  expect((await ask({action:'approve',plan:sparePlan})).phase === 'approved',
    'lost order blocked approval on a different balance');
  expect((await advance()).accepted?.id, 'different balance order was not accepted');
  await waitFor(async () => (await advance()).endpoint?.host, 'different balance order did not reach first contact');
  expect(creates() === priorCreates + 2, 'different balance sent more than one order');
  expect((await ask({action:'restore',recovery:saved.recovery})).restored, 'first balance could not be restored');
  await reopen();
  record('Second balance placed its own order while the lost first order remained unresolved');

  current = 'lost create and exact address';
  let lastOrderPhase;
  const endpoint = await waitFor(async () => {
    const view = await advance();
    lastOrderPhase = view.phase ?? (view.error ? 'worker_refused' : 'unrecognized');
    if (view.phase === 'order_not_found' && routed.responses.get('POST /v1/machines') !== 202) {
      throw Error(`order POST returned ${routed.responses.get('POST /v1/machines')} ${routed.droppedError ?? ''}`);
    }
    if (view.phase === 'first_contact' && view.endpoint?.host) return view.endpoint;
    if (view.error || view.phase === 'failed') throw Error('order did not reach the address');
  }, 'create did not reconcile to an address').catch(error => {
    throw Error(error.message + ' (last phase ' + lastOrderPhase + ')');
  });
  expect(creates() === priorCreates + 2 && endpoint.host, 'worker re-sent the lost create');
  expect((await ask({action:'status'})).phase === 'first_contact', 'the saved order was not readable after its first contact');
  record('Lost create, reopen, operation read and address');

  current = 'running extension';
  const machineStatus = () => ask({action:'machine_status',machine:plan.machine});
  const running = await machineStatus();
  expect(running.phase === 'running' && running.machine?.runway_until, 'provider did not report a paid runway');
  const vendor_id = running.machine.id;
  const approveExtension = async (seconds, maximum) => {
    const view = await ask({action:'approve_extension',approval:{machine:plan.machine,vendor_id,
      additional_seconds:seconds,max_commitment_sats:maximum,acknowledge_extension:true}});
    expect(view.phase === 'extension_approved', 'extension approval was refused');
    return view.extension_key;
  };
  const extend = () => ask({action:'advance_extension',machine:plan.machine});
  const extensionStatus = () => ask({action:'extension_status',machine:plan.machine});
  const dispose = (key, continuation) => ask({action:'dispose_extension',machine:plan.machine,key,continuation});
  const extensionCap = async () => {
    const {available_sats} = await read('balance');
    expect(Number.isSafeInteger(available_sats) && available_sats >= 2, 'no lab extension funds');
    return Math.floor(available_sats / 2);
  };
  const extensionRoute = `POST /v1/machines/${vendor_id}/actions/extend-runway`;
  const extensionPosts = () => routed.counts.get(extensionRoute) ?? 0;
  // The provider's list leaves this size out now, and still it names what more time costs.
  await stockChanges(false);
  await waitFor(async () => !(await stillListed()), 'sold-out offer stayed listed');
  const fundsBefore = await read('balance');
  const price = await ask({action:'extension_price',machine:plan.machine,additional_seconds:180});
  expect(price.phase === 'extension_price' && price.price_sats > 0 && extensionPosts() === 1,
    'the provider named no price for more time');
  const fundsAfter = await read('balance'), unextended = await machineStatus();
  expect(fundsAfter.available_sats === fundsBefore.available_sats && !unextended.extension,
    'asking for a price changed the balance or left an extension');
  record('Price of more time for a sold-out size, with nothing charged or left open');
  await approveExtension(180, price.price_sats + 100);
  expect((await extend()).phase === 'extension_accepted', 'running extension was not accepted');
  record('Exact success for a running extension at the price that was asked');
  await stockChanges(true);

  current = 'extension maximum';
  await approveExtension(30, 0);
  const tooLow = await extend();
  expect(tooLow.phase === 'extension_refused' && tooLow.answer?.refused?.reason?.cap_too_low?.required_sats > 0,
    'low extension maximum did not settle as a refusal');
  record('Provider refused an extension below its required maximum');

  current = 'extension arrived without its answer';
  const arrived = await approveExtension(120, await extensionCap());
  const beforeArrival = extensionPosts();
  routed.drop = extensionRoute;
  expect((await extend()).phase === 'extension_open' && routed.responses.get(extensionRoute) === 200,
    'an arrived extension lost its unresolved state');
  await reopen();
  const arrivedRead = await extensionStatus();
  expect(arrivedRead.phase === 'extension_open' &&
    Date.parse(arrivedRead.observed?.runway_until) > Date.parse(arrivedRead.before?.runway_until),
    'a later paid end incorrectly settled an arrived extension');
  expect((await extend()).phase === 'extension_open' && extensionPosts() === beforeArrival + 1,
    'an unanswered extension was sent again');
  expect((await dispose(arrived, 'as_if_done')).phase === 'extension_disposed',
    'the arrived extension could not be disposed as done');
  record('Arrived lost extension, reopen, no resend and explicit disposition as done');

  current = 'extension did not arrive and only the rate moved';
  const absent = await approveExtension(45, await extensionCap());
  routed.dropBefore = extensionRoute;
  const unknown = await extend();
  expect(unknown.phase === 'extension_open' && !routed.responses.has(extensionRoute),
    'the extension intended for the lost-send variant reached the provider');
  await writeFile(venueRate, '2');
  await waitFor(async () => {
    const view = await extensionStatus();
    expect(view.phase === 'extension_open' && view.extension_key === absent, 'rate change settled the extension');
    return view.observed?.state === 'running' &&
      Date.parse(view.observed.runway_until) > Date.parse(unknown.before?.runway_until) + 30_000;
  }, 'a rate-only change did not move the paid end', 65);
  expect((await dispose(absent, 'as_if_not_done')).phase === 'extension_disposed',
    'the unsent extension could not be disposed as not done');
  record('Lost send, rate-only runway change and explicit disposition as not done');

  current = 'paid runway and provider grace';
  const lastRunning = await machineStatus();
  elapsePaidRunway(vendor_id, lastRunning.machine.runway_until);
  const spent = await waitFor(async () => {
    const view = await machineStatus();
    return (view.machine?.committed_sats === 0 || view.machine?.grace?.ends_at) && view;
  }, 'provider meter did not exhaust the prepaid reservation', 35);
  if (!spent.machine.grace) expireFractionalRunway(running.machine.id);
  const grace = await waitFor(async () => {
    const view = await machineStatus();
    if (view.error) throw Error('machine lifecycle view unavailable');
    return view.phase === 'stopped' && view.machine?.grace?.ends_at && view;
  }, 'paid time did not reach a provider-reported grace', 120);
  expect(grace.machine.id && Number.isSafeInteger(grace.balance?.available_sats), 'incomplete grace or balance view');
  record('Paid time ended and the worker read the provider grace');

  current = 'revival from grace';
  await approveExtension(120, await extensionCap());
  const acceptedRevival = await extend();
  expect(acceptedRevival.phase === 'extension_reviving' && acceptedRevival.answer?.accepted?.read?.state === 'stopped',
    'the accepted extension did not distinguish revival from a running server');
  await waitFor(async () => {
    const view = await extensionStatus();
    return view.phase === 'extension_accepted' && view.observed?.state === 'running';
  }, 'the revived server did not report running');
  record('Grace extension accepted while stopped, followed by a running read');

  current = 'exact machine deletion';
  const deleteRoute = `POST /v1/machines/${vendor_id}/actions/delete`;
  const approveDeletion = () => ask({action:'delete',approval:{machine:plan.machine,vendor_id,
    acknowledge_destruction:true,abandon_unfinished:true}});
  routed.dropBefore = deleteRoute;
  expect((await approveDeletion()).unknown && !routed.responses.has(deleteRoute),
    'the first delete reached the provider');
  await reopen();
  expect((await approveDeletion()).deletion?.phase === 'deletion_unknown',
    'the deletion was replaceable before the waiting period');
  const absentDeletion = await waitFor(async () => {
    const view = await machineStatus();
    return view.deletion?.phase === 'deletion_not_found' && view.deletion;
  }, 'the provider never received the deletion but the worker did not offer a way forward', 135);
  expect(routed.counts.get(deleteRoute) === 1, 'a read resent the unanswered deletion');
  expect((await ask({action:'dispose_delete',machine:plan.machine,key:absentDeletion.key})).outcome === 'unknown',
    'the explicit disposition did not settle the unanswered deletion');
  await reopen();
  const deletion = await approveDeletion();
  expect(routed.counts.get(deleteRoute) === 2, 'the new approval did not send exactly one deletion');
  record('Deletion never delivered, explicit disposition after a complete read, and one newly approved deletion');
  expect(deletion.phase === 'deletion_accepted', 'provider did not accept the approved deletion');
  const gone = await waitFor(async () => {
    const view = await machineStatus();
    return view.phase === 'gone' && view;
  }, 'deletion did not settle to a deleted machine');
  expect(gone.machine.end_reason === 'customer', 'provider did not report customer deletion');
  await reopen();
  const route = 'GET /v1/machines/' + grace.machine.id;
  const before = routed.counts.get(route);
  expect((await machineStatus()).phase === 'gone' && routed.counts.get(route) === before,
    'worker attempted another exact-machine read after confirmed deletion');
  record('Exact deletion, terminal read and durable contact fence');

} catch (error) {
  console.error(`Failed at ${current}: ${error.message.split('\n')[0]}`);
  process.exitCode = 1;
} finally {
  await browser?.close();
  for (const server of servers) {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
  if (lab && lab.exitCode === null && lab.signalCode === null) {
    lab.kill('SIGTERM');
    await labExited;
  }
}
