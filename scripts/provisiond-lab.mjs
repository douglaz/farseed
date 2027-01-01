// The provider's disposable regtest lab on loopback, an HTTPS front for it, and the served page.
// Shared by check-provisiond-lab.mjs and check-provisiond-journey.mjs.
import {execFileSync, spawn} from 'node:child_process';
import {X509Certificate, createHash, randomBytes} from 'node:crypto';
import {createServer, request} from 'node:http';
import {createServer as createTlsServer} from 'node:https';
import {createReadStream} from 'node:fs';
import {mkdir, mkdtemp, open, readFile, stat, writeFile} from 'node:fs/promises';
import {basename, dirname, extname, isAbsolute, join, resolve, sep} from 'node:path';
import {fileURLToPath} from 'node:url';
import {setTimeout as delay} from 'node:timers/promises';
import {reencode} from './lab-invoice.mjs';

const pin = '85260c471c891cd4cd7d91892349bee850a73e92';
export const host = '127.0.0.1';
const work = process.env.RUNDIR;
const source = process.argv[2];
export const firstPort = Number(process.argv[3] ?? '25480');
// The hosting company's stand-in: cloud servers, or with LAB_PROVIDER=robot dedicated ones from an auction.
export const dedicated = process.env.LAB_PROVIDER === 'robot';
// Only the journey takes it: with it, the way goes through a relay that sells passes.
export const passRelaySource = basename(process.argv[1]) === 'check-provisiond-journey.mjs' ? process.argv[4] : undefined;
const served = resolve(dirname(fileURLToPath(import.meta.url)), '../dist/served');
if (!work || !isAbsolute(work) || !source || !Number.isInteger(firstPort) ||
    firstPort < 1024 || firstPort > 65500 || process.argv.length > (passRelaySource ? 5 : 4)) {
  console.error(`Usage: RUNDIR=/absolute/run node scripts/${basename(process.argv[1])} /provider/source [first-port]${basename(process.argv[1]) === 'check-provisiond-journey.mjs' ? ' [/paid-tcp-relay/source]' : ''}`);
  process.exit(2);
}
process.umask(0o077);
export const run = await mkdtemp(join(work, 'provisiond-lab-'));
const checkout = join(run, 'source');
export const data = join(run, 'lab');
export const venueRate = join(run, 'venue-rate');
export const labEnv = {...process.env, TMPDIR:run, CARGO_TARGET_DIR:join(work, 'provisiond-lab-target'),
  CARGO_PROFILE_DEV_DEBUG:'0', PYTHONDONTWRITEBYTECODE:'1', LEAN_ABORT_ON_PANIC:'1',
  LAB_VENUE_RATE:venueRate};
export const standIn = `http://${host}:${firstPort + 9}`;
export const customer = `http://${host}:${firstPort + (dedicated ? 11 : 10)}`;
export const operator = `http://${host}:${firstPort + (dedicated ? 14 : 13)}`;
export const expect = (condition, message) => { if (!condition) throw Error(message); };
let lab, labExited;
const servers = [];

export async function waitFor(check, message, seconds = 45) {
  const deadline = Date.now() + seconds * 1000;
  while (Date.now() < deadline) {
    const value = await check();
    if (value) return value;
    await delay(500);
  }
  throw Error(message);
}

export async function localApi(origin, path, body, token, key) {
  const reply = await fetch(origin + path, {
    method: body === undefined ? 'GET' : 'POST', redirect: 'error', signal: AbortSignal.timeout(5000),
    headers: {...(body === undefined ? {} : {'Content-Type':'application/json'}),
      ...(token ? {Authorization:`Bearer ${token}`} : {}),
      ...(key ? {'Idempotency-Key':key} : {})},
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return {status:reply.status, value:await reply.json().catch(() => null)};
}

export async function startLab() {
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
    '--provider', dedicated ? 'robot' : 'hetzner', '--lightning-only'],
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

// The page shows a test invoice in other words than a real one. `asReal` gives an answer the form it has at a
// real provider or relay. The lab still pays the original.
const originals = new Map(), secret = randomBytes(32);
export const asReal = text => text.replace('"code":"test_only"', '"code":"lab"').replace(/lnbcrt[0-9a-z]+/g, invoice => {
  const shown = reencode(invoice, secret);
  originals.set(shown, invoice);
  return shown;
});
export const payRegtest = shown => {
  const invoice = originals.get(shown) ?? shown;
  expect(invoice?.startsWith('lnbcrt'), 'regtest invoice unavailable');
  execFileSync('python3',[join(checkout,'tools/regtest/network.py'),'--dir',join(data,'network'),
    'pay-invoice',invoice], {cwd:checkout, env:labEnv, stdio:'ignore', timeout:60_000});
};

export async function listen(server) {
  servers.push(server);
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, host, resolve);
  });
  return server.address().port;
}

// `routed`: what a check counts, holds back or drops on its way to the provider. `api`: where the provider listens.
// `change`: what becomes of the text of its answers.
export async function startFront(routed = {counts:new Map(), responses:new Map()}, api = customer, change) {
  const keyFile = join(run, 'loopback.key');
  const certFile = join(run, 'loopback.crt');
  execFileSync('openssl', ['req','-x509','-newkey','rsa:2048','-nodes','-days','1',
    '-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1','-addext','basicConstraints=critical,CA:FALSE',
    '-keyout',keyFile,'-out',certFile], {stdio:'ignore', env:labEnv});
  const cert = await readFile(certFile);
  const spki = new X509Certificate(cert).publicKey.export({type:'spki',format:'der'});
  const certificatePin = createHash('sha256').update(spki).digest('base64');
  const gateway = createTlsServer({cert,key:await readFile(keyFile)}, async (incoming, outgoing) => {
    const target = new URL(incoming.url, api);
    if (target.origin !== new URL(api).origin || !target.pathname.startsWith('/v1/')) {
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
          if (change) {
            let text = '';
            reply.setEncoding('utf8').on('data', chunk => { text += chunk; }).on('end', () => {
              text = change(text);
              outgoing.writeHead(reply.statusCode, {...reply.headers, 'content-length':Buffer.byteLength(text)}).end(text);
            });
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
  return {certificatePin, keyFile, certFile, origin:`https://${host}:${await listen(gateway)}`};
}

// The served build. `files`: what stands in for single paths of it. `tls`: the front's key and certificate.
export async function startApp(files, tls) {
  const answer = async (req, res) => {
    const given = files[req.url];
    if (given !== undefined) {
      res.writeHead(200, {'Content-Type':req.url === '/' ? 'text/html' : 'application/json'}).end(given);
      return;
    }
    try {
      const path = resolve(served, '.' + new URL(req.url, 'http://loopback').pathname);
      if (!path.startsWith(served + sep)) throw Error('invalid path');
      const types = {'.js':'text/javascript','.wasm':'application/wasm','.json':'application/json','.html':'text/html','.css':'text/css','.svg':'image/svg+xml'};
      const file = await stat(path);
      if (!file.isFile()) throw Error('missing file');
      res.writeHead(200, {'Content-Type':types[extname(path)] ?? 'application/octet-stream',
        'Content-Length':file.size});
      createReadStream(path).pipe(res);
    } catch {
      res.writeHead(404).end();
    }
  };
  const app = tls ? createTlsServer(tls, answer) : createServer(answer);
  return `${tls ? 'https' : 'http'}://${host}:${await listen(app)}`;
}

export async function stopLab() {
  for (const server of servers) {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
  if (lab && lab.exitCode === null && lab.signalCode === null) {
    lab.kill('SIGTERM');
    await labExited;
  }
}
