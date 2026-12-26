import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer as createProxy } from 'node:http';
import { createServer } from 'node:https';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { leftovers } from './bundle-lab.mjs';
import { launchBrowser } from './offline-page.mjs';
import { loopbackCertificate } from './release-origin.mjs';

const { CHROME, TMPDIR } = process.env;
assert(CHROME && TMPDIR, 'CHROME and TMPDIR are required');
const scratch = await mkdtemp(join(TMPDIR, 'served-network-'));

const interrupted = new AbortController();
let activeBrowser;
const stop = signal => {
  interrupted.abort(Error(signal));
  void activeBrowser?.close();
};
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, stop);

async function startBrowser(profile, network) {
  // Only retry a lost control channel before any page navigation or observation.
  for (const attempt of [1, 2]) {
    interrupted.signal.throwIfAborted();
    const browser = await launchBrowser(profile, `chrome-${attempt}`, network);
    activeBrowser = browser;
    const startup = setTimeout(() => void browser.close(), 45000);
    try {
      interrupted.signal.throwIfAborted();
      await browser.call('Browser.getVersion');
      return browser;
    } catch (error) {
      await browser.close();
      interrupted.signal.throwIfAborted();
      if (attempt === 2 || !error.message.startsWith('browser control pipe closed')) throw error;
      console.warn(`Chrome closed before the startup probe completed. Retrying with a fresh profile.\n${error.message}`);
    } finally { clearTimeout(startup); }
  }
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
    ['/ui/connect.js', ['ui/connect.js', 'text/javascript']],
    ['/ui/voice.js', ['ui/voice.js', 'text/javascript']],
    ['/ui/diagnostics.js', ['ui/diagnostics.js', 'text/javascript']],
    ['/worker.js', ['worker.js', 'text/javascript']],
    ['/pkg/tau_web.js', ['pkg/tau_web.js', 'text/javascript']],
    ['/pkg/tau_web_bg.wasm', ['pkg/tau_web_bg.wasm', 'application/wasm']],
  ]);
  // The home-screen files: the browser fetches them when it chooses, so neither is required here.
  const shell = new Map([
    ['/app.webmanifest', ['app.webmanifest', 'application/manifest+json']],
    ['/icon.svg', ['icon.svg', 'image/svg+xml']],
    ['/apple-touch-icon.png', ['apple-touch-icon.png', 'image/png']],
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
  const observations = [], workerSessions = new Set(), attaching = [];
  let watchdog, attachFailure;
  try {
    const [port, proxyPort] = await Promise.all([listen(page), listen(proxy)]);
    const origin = `https://127.0.0.1:${port}`;
    const profile = await mkdtemp(join(scratch, 'profile-'));
    const {call, listeners, close} = await startBrowser(profile, [
      `--proxy-server=http://127.0.0.1:${proxyPort}`, `--ignore-certificate-errors-spki-list=${tls.pin}`,
    ]);
    watchdog = setTimeout(() => void close(), 45000);
    const autoAttach = { autoAttach: true, waitForDebuggerOnStart: true, flatten: true };
    listeners.add(({ method, params, sessionId }) => {
      if (method === 'Target.attachedToTarget') {
        const attached = params.sessionId;
        if (params.targetInfo.type === 'worker') workerSessions.add(attached);
        attaching.push(Promise.all([call('Network.enable', {}, attached), call('Target.setAutoAttach', autoAttach, attached)])
          .then(() => call('Runtime.runIfWaitingForDebugger', {}, attached))
          .catch(error => { attachFailure ??= error; }));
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
      assert.match(status.defaults, /^poc-defaults\.json: File missing\./);
      assert.equal(status.provider, '');
    }
    await Promise.all(attaching);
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
    await activeBrowser?.close();
    activeBrowser = undefined;
    await Promise.all([page, proxy].map(server => {
      server.closeAllConnections();
      return new Promise(resolve => server.close(resolve));
    }));
  }
}

try {
  const tls = loopbackCertificate();
  await observe(tls, null);
  await observe(tls, {
    provider_origin: 'https://127.0.0.2:8443',
    relay_url: 'wss://127.0.0.2:8444/',
    chat_endpoint: 'https://127.0.0.2:8445/v1/chat/completions',
    model: 'fixture', topup_sat: 1000,
  });
} catch (error) {
  if (!interrupted.signal.aborted) throw error;
  process.exitCode = interrupted.signal.reason.message === 'SIGINT' ? 130 : 143;
} finally {
  try {
    // Chrome's subprocesses may still be exiting after the browser PID is reaped.
    const deadline = performance.now() + 5000;
    let remaining = await leftovers(scratch);
    while (remaining.length && performance.now() < deadline) {
      await delay(100);
      remaining = await leftovers(scratch);
    }
    assert.deepEqual(remaining, [], 'browser processes left behind');
  } finally {
    await rm(scratch, { recursive: true, force: true, maxRetries: 5 });
    for (const signal of ['SIGINT', 'SIGTERM']) process.off(signal, stop);
  }
}
