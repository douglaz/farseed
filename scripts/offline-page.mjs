// The real page (HTML, CSS, boot.js and the UI modules) in headless Chrome from a file URL, with no
// worker, network or service: a test drives it with synthetic reports. One browser, a fresh page
// per run, and every console error, uncaught error and CSP violation captured.
import {readFile, writeFile} from 'node:fs/promises';
import {spawn} from 'node:child_process';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';

export const uiModules = ['recipes', 'goals', 'diagnostics', 'pairing', 'connect', 'rented', 'provider', 'workspace', 'voice'];

// The modules a page fetches before it runs: what boot.js imports, and what those import.
async function importedModules() {
  const found = new Set(), read = async (file, base) => {
    const source = await readFile('www/' + file, 'utf8');
    const imports = [...source.matchAll(/^import [^\n;]* from '\.\/([^'\n]+)';$/gm)];
    // Finding and removing imports both read only this one-line form. Any other one fails here.
    if (imports.length !== [...source.matchAll(/^\s*import\b(?!\s*[.(])|^\s*export\b[^'"\n]*\bfrom\b|^\s*\}\s*from\b/gm)].length) throw Error(`www/${file} has an import that is not one line of the form: import … from './…';`);
    for (const [, path] of imports) {
      if (found.has(base + path)) continue;
      found.add(base + path);
      await read(base + path, 'ui/');
    }
  };
  await read('boot.js', '');
  return found;
}

// Sources as one classic script: module imports and exports removed, in dependency order.
export async function pageSources() {
  const boot = await readFile('www/boot.js', 'utf8');
  const ui = (await Promise.all(uiModules.map(name => readFile(`www/ui/${name}.js`, 'utf8'))))
    .map(source => source.replace(/^import .*;\n/gm, '').replace(/^export /gm, '')).join('\n');
  // Only the shipped install links are stripped from the file URL.
  const shellLinks = new Set([
    '<link rel="manifest" href="app.webmanifest">',
    '<link rel="icon" href="icon.svg" type="image/svg+xml">',
    '<link rel="apple-touch-icon" sizes="180x180" href="apple-touch-icon.png">',
  ]);
  // The page names exactly the modules it imports in its head, so they are fetched together with boot.js and not after it.
  // At low priority they leave the first paint, which waits for the stylesheet, where it was.
  const early = new Set([...await importedModules()].map(file => `<link rel="modulepreload" href="${file}" fetchpriority="low">`));
  const html = (await readFile('www/index.html', 'utf8')).replace('<script type="module" src="boot.js"></script>', '')
    .replace(/<link\b[^>]*>/gi, tag => {
      if (shellLinks.delete(tag) || early.delete(tag)) return '';
      if (tag === '<link rel="stylesheet" href="styles.css">') return tag;
      throw Error('offline page contains an unexpected <link> tag');
    });
  if (early.size) throw Error(`www/index.html does not preload ${[...early].join(' ')}`);
  const styles = await readFile('www/styles.css', 'utf8');
  return {boot: boot.replace(/^import .*;\n/gm, '').replaceAll('import.meta.url', 'location.href'), ui, html, styles};
}

export async function writePage(directory, {html, styles}) {
  const file = join(directory, 'page.html');
  await writeFile(file, html);
  await writeFile(join(directory, 'styles.css'), styles);
  return pathToFileURL(file).href;
}

// `network` replaces the flags that keep an offline page off the network.
export async function launchBrowser(directory, name = 'profile', network = ['--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND']) {
  const args = ['--headless', '--no-sandbox', '--disable-gpu', '--disable-background-networking', '--disable-component-update',
    '--disable-sync', '--disable-default-apps', '--no-first-run', ...network,
    '--user-data-dir=' + join(directory, name), '--remote-debugging-pipe', 'about:blank'];
  const child = spawn(process.env.CHROME ?? 'chromium', args, {stdio: ['ignore', 'ignore', 'pipe', 'pipe', 'pipe']});
  let stderr = '';
  child.stderr.setEncoding('utf8').on('data', chunk => { stderr = (stderr + chunk).slice(-8192); });
  const stopped = new Promise(resolve => {
    child.once('error', error => resolve(error.code));
    child.once('exit', (code, signal) => resolve(signal ?? `exit ${code}`));
  });
  let sequence = 0, buffer = '';
  const calls = new Map();
  const listeners = new Set();
  child.stdio[4].setEncoding('utf8').on('data', chunk => {
    buffer += chunk;
    let end;
    while ((end = buffer.indexOf('\0')) !== -1) {
      const message = JSON.parse(buffer.slice(0, end));
      buffer = buffer.slice(end + 1);
      for (const listener of listeners) listener(message);
      if (calls.has(message.id)) {
        const {resolve, reject} = calls.get(message.id);
        calls.delete(message.id);
        message.error ? reject(Error(JSON.stringify(message.error))) : resolve(message.result);
      }
    }
  });
  let disconnected;
  const disconnect = reason => {
    disconnected ??= Error(`browser control pipe closed (${reason})${stderr ? '\n' + stderr.trim() : ''}`);
    for (const {reject} of calls.values()) reject(disconnected);
    calls.clear();
  };
  for (const pipe of [child.stdio[3], child.stdio[4]]) pipe.on('error', error => disconnect(error.code));
  child.stdio[4].on('end', () => disconnect('EOF'));
  stopped.then(disconnect);
  const call = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    if (disconnected) { reject(disconnected); return; }
    const id = ++sequence;
    calls.set(id, {resolve, reject});
    child.stdio[3].write(JSON.stringify({id, method, params, ...(sessionId ? {sessionId} : {})}) + '\0');
  });

  // A fresh page: `script` runs before the page's own content; `run` is evaluated after load.
  async function open({url, script, width, height = 844}) {
    const issues = [];
    const {targetId} = await call('Target.createTarget', {url: 'about:blank'});
    const {sessionId} = await call('Target.attachToTarget', {targetId, flatten: true});
    const listener = message => {
      if (message.sessionId !== sessionId) return;
      if (message.method === 'Runtime.exceptionThrown') {
        issues.push(message.params.exceptionDetails?.exception?.description?.split('\n', 1)[0] ?? 'uncaught page error');
      } else if (message.method === 'Runtime.consoleAPICalled' && message.params.type === 'error') {
        issues.push('console error: ' + message.params.args.map(arg => arg.value ?? arg.description).join(' '));
      } else if (message.method === 'Log.entryAdded' && message.params.entry.level === 'error') {
        issues.push('browser error: ' + message.params.entry.text);
      }
    };
    listeners.add(listener);
    for (const method of ['Page.enable', 'Runtime.enable', 'Log.enable']) await call(method, {}, sessionId);
    await call('Page.addScriptToEvaluateOnNewDocument', {source: script}, sessionId);
    await call('Emulation.setDeviceMetricsOverride', {width, height, deviceScaleFactor: 1, mobile: true}, sessionId);
    await call('Page.navigate', {url}, sessionId);
    const evaluate = async expression => {
      const result = await call('Runtime.evaluate', {expression, awaitPromise: true, returnByValue: true}, sessionId);
      if (result.exceptionDetails) throw Error(result.exceptionDetails.exception?.description ?? JSON.stringify(result.exceptionDetails));
      return result.result.value;
    };
    // Waits for the load before evaluating `expression`.
    const afterLoad = expression => evaluate(`new Promise((resolve, reject) => {const run = async () => {try {resolve(await (${expression}));} catch (error) {resolve({error: error.stack ?? String(error)});}};` +
      `if (document.readyState === 'complete') run(); else addEventListener('load', run, {once: true});})`);
    const close = async () => {
      listeners.delete(listener);
      await call('Target.closeTarget', {targetId});
    };
    return {evaluate, afterLoad, close, issues, sessionId};
  }

  let closing;
  const close = () => closing ??= (async () => {
    disconnect('stopping');
    child.kill('SIGTERM');
    const force = setTimeout(() => child.kill('SIGKILL'), 5000);
    try { await stopped; } finally {
      clearTimeout(force);
      for (const stream of child.stdio.slice(2)) stream?.destroy();
    }
  })();
  const timeout = setTimeout(() => child.kill('SIGKILL'), 10 * 60 * 1000);
  stopped.then(() => clearTimeout(timeout));
  return {open, close, call, listeners};
}
