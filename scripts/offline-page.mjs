// The real page (HTML, CSS, boot.js and the UI modules) in headless Chrome from a file URL, with no
// worker, network or service: a test drives it with synthetic reports. One browser, a fresh page
// per run, and every console error, uncaught error and CSP violation captured.
import {readFile, writeFile} from 'node:fs/promises';
import {spawn} from 'node:child_process';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';

export const uiModules = ['recipes', 'goals', 'pairing', 'workspace'];

// Sources as one classic script: module imports and exports removed, in dependency order.
export async function pageSources() {
  const boot = await readFile('www/boot.js', 'utf8');
  const ui = (await Promise.all(uiModules.map(name => readFile(`www/ui/${name}.js`, 'utf8'))))
    .map(source => source.replace(/^import .*;\n/gm, '').replace(/^export /gm, '')).join('\n');
  // A file URL cannot load the home-screen manifest and icon: check-m9-release.mjs reads those from a host.
  const html = (await readFile('www/index.html', 'utf8')).replace('<script type="module" src="boot.js"></script>', '')
    .replace(/<link rel="(?:manifest|icon)"[^>]*>\n/g, '');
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
  const child = spawn(process.env.CHROME ?? 'chromium', args, {stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe']});
  const stopped = new Promise(resolve => child.once('exit', resolve));
  let sequence = 0, buffer = '';
  const calls = new Map();
  const listeners = new Set();
  child.stdio[4].on('data', chunk => {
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
  const rejectCalls = error => {
    for (const {reject} of calls.values()) reject(error);
    calls.clear();
  };
  for (const pipe of [child.stdio[3], child.stdio[4]]) pipe.on('error', rejectCalls);
  child.once('exit', () => rejectCalls(Error('browser exited')));
  const call = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    if (child.stdio[3].destroyed) { reject(Error('browser pipe closed')); return; }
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

  const close = async () => {
    child.kill('SIGTERM');
    const force = setTimeout(() => child.kill('SIGKILL'), 5000);
    try { await stopped; } finally { clearTimeout(force); }
  };
  const timeout = setTimeout(() => child.kill('SIGKILL'), 10 * 60 * 1000);
  stopped.then(() => clearTimeout(timeout));
  return {open, close, call, listeners};
}
