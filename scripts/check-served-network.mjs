import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer as createProxy } from 'node:http';
import { createServer } from 'node:https';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

const { CHROME, TMPDIR } = process.env;
assert(CHROME && TMPDIR, 'CHROME and TMPDIR are required');
const scratch = await mkdtemp(join(TMPDIR, 'served-network-'));

// Ephemeral TLS serves the shipped policies without disabling certificate validation.
function certificate() {
  const made = spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', '-'],
  { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
  assert.equal(made.status, 0, 'create ephemeral TLS certificate');
  const key = made.stdout.match(/-----BEGIN PRIVATE KEY-----[\s\S]*?-----END PRIVATE KEY-----/)[0];
  const cert = made.stdout.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/)[0];
  const pub = new X509Certificate(cert).publicKey.export({ type: 'spki', format: 'der' });
  return { key, cert, pin: createHash('sha256').update(pub).digest('base64') };
}

async function listen(server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return server.address().port;
}

async function observe(tls, settings) {
  const files = new Map([
    ['/', ['index.html', 'text/html']],
    ['/boot.js', ['boot.js', 'text/javascript']],
    ['/styles.css', ['styles.css', 'text/css']],
    ['/ui/workspace.js', ['ui/workspace.js', 'text/javascript']],
    ['/ui/goals.js', ['ui/goals.js', 'text/javascript']],
    ['/ui/pairing.js', ['ui/pairing.js', 'text/javascript']],
    ['/ui/recipes.js', ['ui/recipes.js', 'text/javascript']],
    ['/worker.js', ['worker.js', 'text/javascript']],
    ['/pkg/tau_web.js', ['pkg/tau_web.js', 'text/javascript']],
    ['/pkg/tau_web_bg.wasm', ['pkg/tau_web_bg.wasm', 'application/wasm']],
  ]);
  // The home-screen files: the browser fetches them when it chooses, so neither is required here.
  const shell = new Map([
    ['/app.webmanifest', ['app.webmanifest', 'application/manifest+json']],
    ['/icon.svg', ['icon.svg', 'image/svg+xml']],
  ]);
  const bundle = new URL('../dist/served/', import.meta.url);
  const pageRequests = [];
  const page = createServer(tls, async (req, res) => {
    pageRequests.push(req.url);
    try {
      if (req.url === '/poc-defaults.json' && settings) {
        res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify(settings));
      } else if (files.has(req.url) || shell.has(req.url)) {
        const [file, type] = files.get(req.url) ?? shell.get(req.url);
        const body = await readFile(new URL(file, bundle));
        res.writeHead(200, { 'Content-Type': type }).end(body);
      } else res.writeHead(404).end();
    } catch { res.writeHead(500).end(); }
  });
  // Keep a regression from sending a packet to any non-loopback destination.
  const proxy = createProxy((_, res) => res.writeHead(502).end());
  proxy.on('connect', (_, socket) => socket.destroy());
  const [port, proxyPort] = await Promise.all([listen(page), listen(proxy)]);
  const origin = `https://127.0.0.1:${port}`;
  const profile = await mkdtemp(join(scratch, 'profile-'));
  const child = spawn(CHROME, ['--headless', '--no-sandbox', '--disable-gpu', '--no-first-run',
    '--disable-background-networking', '--disable-component-update', '--disable-sync', '--disable-default-apps',
    `--proxy-server=http://127.0.0.1:${proxyPort}`, `--ignore-certificate-errors-spki-list=${tls.pin}`,
    '--remote-debugging-port=0', `--user-data-dir=${profile}`, 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
  const exited = new Promise(resolve => {
    let spawnError;
    child.once('error', error => { spawnError = error; });
    // The streams may still have output when the process emits 'exit'.
    child.once('close', (code, signal) => resolve(spawnError?.message ?? (signal || `exit ${code}`)));
  });
  const stop = () => {
    child.kill('SIGKILL');
    // A browser subprocess can keep the inherited pipe open after Chrome has exited.
    child.stderr.destroy();
  };
  const watchdog = setTimeout(stop, 30_000);
  const observations = [], workerSessions = new Set(), pending = new Map();
  let socket, serial = 0, attachFailure;
  try {
    const endpoint = await new Promise((resolve, reject) => {
      let tail = '';
      child.stderr.on('data', chunk => {
        tail = (tail + chunk).slice(-8192);
        const match = tail.match(/DevTools listening on (ws:\/\/\S+)/);
        if (match) resolve(match[1]);
      });
      exited.then(status => reject(Error(
        `browser exited before opening its control socket (${status})\nChrome stderr: ${tail.trim() || '(empty)'}`)));
    });
    socket = new WebSocket(endpoint);
    await once(socket, 'open');
    const call = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
      const id = ++serial;
      pending.set(id, { resolve, reject });
      socket.send(JSON.stringify({ id, method, params, sessionId }));
    });
    socket.addEventListener('close', () => {
      for (const { reject } of pending.values()) reject(Error('browser control socket closed'));
      pending.clear();
    });
    const autoAttach = { autoAttach: true, waitForDebuggerOnStart: true, flatten: true };
    socket.addEventListener('message', ({ data }) => {
      const { id, method, params, result, error, sessionId } = JSON.parse(data);
      if (id) {
        const reply = pending.get(id);
        pending.delete(id);
        if (error) reply?.reject(Error(error.message));
        else reply?.resolve(result);
      } else if (method === 'Target.attachedToTarget') {
        const attached = params.sessionId;
        if (params.targetInfo.type === 'worker') workerSessions.add(attached);
        Promise.all([call('Network.enable', {}, attached), call('Target.setAutoAttach', autoAttach, attached)])
          .then(() => call('Runtime.runIfWaitingForDebugger', {}, attached))
          .catch(error => { attachFailure ??= error; });
      } else if (method === 'Network.requestWillBeSent' || method === 'Network.webSocketCreated') {
        observations.push({ url: params.request?.url ?? params.url, sessionId });
      }
    });
    const { targetId } = await call('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await call('Target.attachToTarget', { targetId, flatten: true });
    await call('Network.enable', {}, sessionId);
    await call('Target.setAutoAttach', autoAttach, sessionId);
    const navigation = await call('Page.navigate', { url: origin + '/' }, sessionId);
    assert.equal(navigation.errorText, undefined);
    let status;
    for (let i = 0; i < 150; i++) {
      if (attachFailure) throw attachFailure;
      const { result, exceptionDetails } = await call('Runtime.evaluate', {
        expression: `({ loaded: document.readyState === 'complete', store: document.querySelector('#tau-store')?.dataset.state,
          defaults: document.querySelector('#tau-defaults-status')?.textContent, provider: document.querySelector('#tau-provider-origin')?.value,
          catalogue: document.querySelector('#tau-provider-catalogue')?.disabled })`, returnByValue: true,
      }, sessionId);
      assert(!exceptionDetails, 'read page readiness');
      status = result.value;
      if (status?.loaded && status.store === 'none') break;
      await delay(100);
    }
    assert(status?.loaded && status.store === 'none', 'served page finishes loading with no store');
    assert.equal(status.catalogue, true, 'provider action is unavailable before store creation');
    if (settings) {
      assert.match(status.defaults, /^Deployment defaults loaded\./);
      assert.equal(status.provider, settings.provider_origin);
    } else {
      assert.match(status.defaults, /^The provider is not configured\./);
      assert.equal(status.provider, '');
    }
    if (attachFailure) throw attachFailure;
    assert(observations.some(({ url, sessionId }) => workerSessions.has(sessionId) &&
      url === `${origin}/pkg/tau_web_bg.wasm`), 'recorded the worker’s own WASM fetch');
    for (const { url } of observations) {
      const parsed = new URL(url);
      if (parsed.protocol === 'data:' || parsed.protocol === 'blob:') continue;
      assert.equal(parsed.origin, origin, `unexpected startup request: ${url}`);
      assert(files.has(parsed.pathname) || shell.has(parsed.pathname) || parsed.pathname === '/poc-defaults.json', `unexpected startup path: ${url}`);
    }
    assert.deepEqual(new Set(pageRequests.filter(url => !shell.has(url))), new Set([...files.keys(), '/poc-defaults.json']),
      'only the app, its home-screen files and the settings file were served');
    console.log(`${settings ? 'Local settings' : 'Missing settings'}: ${observations.length} browser requests, ${workerSessions.size} worker, no service contact`);
  } finally {
    clearTimeout(watchdog);
    socket?.close();
    stop();
    await exited;
    page.close();
    proxy.close();
  }
}

try {
  const tls = certificate();
  await observe(tls, null);
  await observe(tls, {
    provider_origin: 'https://127.0.0.2:8443',
    relay_url: 'wss://127.0.0.2:8444/',
    chat_endpoint: 'https://127.0.0.2:8445/v1/chat/completions',
    model: 'fixture', topup_sat: 1000,
  });
} finally {
  await rm(scratch, { recursive: true, force: true, maxRetries: 5 });
}
