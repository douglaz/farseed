import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {join} from 'node:path';
import {createInterface} from 'node:readline';
import {localBrowserDirectory, localBrowserFlags} from './local-fixture.mjs';

export function serveBrowserHarness(root, temp, children) {
  function lineReader(stream, onLine) {
    createInterface({input: stream}).on('line', onLine);
  }

  // The stack, through the documented entry point, until its ready line.
  async function startServe(args) {
    const child = spawn(join(root, 'scripts/reproduce-local.sh'), ['serve', ...args],
      {cwd: root, stdio: ['ignore', 'pipe', 'pipe']});
    children.add(child);
    const serve = {child, lines: []};
    const waiters = new Set();
    const record = line => {
      if (!line.startsWith('Synthetic inference key ')) console.log(`  serve | ${line}`);
      serve.lines.push(line);
      for (const waiter of waiters) waiter(line);
    };
    lineReader(child.stdout, record);
    lineReader(child.stderr, record);
    serve.next = (test, limit = 120000) => new Promise((done, fail) => {
      const found = serve.lines.find(test);
      if (found) return done(found);
      const finish = (complete, value) => {
        clearTimeout(timer);
        waiters.delete(onLine);
        child.off('exit', onExit);
        child.off('error', onError);
        complete(value);
      };
      const onLine = line => { if (test(line)) finish(done, line); };
      const onExit = (code, signal) => finish(fail, Error(`serve exited early (${code ?? signal})`));
      const onError = error => finish(fail, error);
      const timer = setTimeout(() => finish(fail, Error('serve output did not arrive')), limit);
      waiters.add(onLine);
      child.once('exit', onExit);
      child.once('error', onError);
      if (child.exitCode !== null || child.signalCode !== null) onExit(child.exitCode, child.signalCode);
    });
    const field = prefix => serve.lines.find(line => line.startsWith(prefix))?.slice(prefix.length);
    // Without --no-build the wrapper builds first.
    await serve.next(line => line.startsWith('Local certificate public-key pins '), 900000);
    serve.addresses = JSON.parse(field('Fixture listeners '));
    serve.settings = JSON.parse(field('Fixture settings '));
    serve.options = JSON.parse(field('Serve options '));
    serve.inference = field('Synthetic inference key ');
    serve.pins = field('Local certificate public-key pins ').split(',');
    return serve;
  }

  async function stopServe(serve) {
    const exited = once(serve.child, 'exit');
    serve.child.kill('SIGINT');
    const [code] = await exited;
    children.delete(serve.child);
    const final = serve.lines.find(line => line.startsWith('Fixture SSH server on this computer '));
    return {code, status: final && JSON.parse(final.slice('Fixture SSH server on this computer '.length))};
  }

  async function browserFor(serve, profile, {captureIssues = false, proxyPort} = {}) {
    const pagePort = Number(new URL(serve.addresses.page).port);
    const browserFlags = localBrowserFlags(proxyPort ?? pagePort);
    const browser = spawn(process.env.CHROME, ['--headless', '--no-sandbox', '--disable-gpu', '--disable-background-networking',
      '--disable-component-update', '--disable-sync', '--disable-default-apps', '--no-first-run', '--remote-debugging-port=0',
      `--ignore-certificate-errors-spki-list=${serve.pins.join(',')}`, ...browserFlags, `--user-data-dir=${profile}`,
      'about:blank'], {stdio: ['ignore', 'ignore', 'pipe'], ...localBrowserDirectory(temp)});
    children.add(browser);
    const endpoint = await new Promise((done, fail) => {
      let output = '';
      browser.stderr.on('data', chunk => {output = (output + chunk).slice(-8192);const found = output.match(/DevTools listening on (ws:\/\/\S+)/);if (found) done(found[1]);});
      browser.once('exit', code => fail(Error(`browser exited (${code})`)));
      browser.once('error', fail);
    });
    assert.equal(new URL(endpoint).hostname, '127.0.0.1');
    const socket = new WebSocket(endpoint);
    await once(socket, 'open');
    let sequence = 0;
    const issues = [];
    const calls = new Map();
    socket.addEventListener('message', event => {
      const message = JSON.parse(event.data), call = calls.get(message.id);
      if (call) {calls.delete(message.id);message.error ? call.fail(Error(`browser command failed: ${message.error.message}`)) : call.done(message.result);}
      if (captureIssues && message.method === 'Runtime.bindingCalled' && message.params.name === 'recordPagePolicyViolation') {
        issues.push('CSP violation');
      }
      if (captureIssues && message.method === 'Runtime.exceptionThrown') issues.push('uncaught page error');
      if (captureIssues && message.method === 'Runtime.consoleAPICalled' && message.params.type === 'error') issues.push('console error');
      if (captureIssues && message.method === 'Log.entryAdded' && message.params.entry.level === 'error') issues.push('browser error');
    });
    const call = (method, params = {}, sessionId) => new Promise((done, fail) => {
      const id = ++sequence;calls.set(id, {done, fail});socket.send(JSON.stringify({id, method, params, ...(sessionId ? {sessionId} : {})}));
    });
    const {targetId} = await call('Target.createTarget', {url: 'about:blank'});
    const {sessionId} = await call('Target.attachToTarget', {targetId, flatten: true});
    await call('Page.enable', {}, sessionId);
    if (captureIssues) {
      await call('Runtime.enable', {}, sessionId);
      await call('Log.enable', {}, sessionId);
      await call('Runtime.addBinding', {name: 'recordPagePolicyViolation'}, sessionId);
      await call('Page.addScriptToEvaluateOnNewDocument', {source:
        "addEventListener('securitypolicyviolation', () => recordPagePolicyViolation('CSP violation'))"}, sessionId);
    }
    // The same page-side capture the provisioning check uses: worker reports and fixture events.
    await call('Page.addScriptToEvaluateOnNewDocument', {source: `window.reports=[];window.events=[];window.workers=[];const Original=Worker;window.Worker=class extends Original{constructor(...args){super(...args);workers.push(this);this.addEventListener('message',e=>{if(e.data.store)reports.push(e.data.store);else if(Object.keys(e.data).some(k=>k.startsWith('fixture_'))){events.push(e.data);e.stopImmediatePropagation();}});}};`}, sessionId);
    const evaluate = async expression => {
      const result = await call('Runtime.evaluate', {expression, awaitPromise: true, returnByValue: true}, sessionId);
      if (result.exceptionDetails) throw Error(`page evaluation failed: ${result.exceptionDetails.exception?.description?.split('\n', 1)[0]}`);
      return result.result.value;
    };
    const invoke = (fn, ...args) => evaluate(`(${fn.toString()})(...${JSON.stringify(args)})`);
    const wait = (expression, limit = 60000) => evaluate(`new Promise((resolve,reject)=>{const started=performance.now();const poll=()=>{const result=(${expression});if(result)return resolve(result);if(performance.now()-started>${limit})return reject(Error('fixture wait'));setTimeout(poll,25);};poll();})`);
    const report = () => evaluate('reports.at(-1)');
    const screen = async name => {
      const route = 'document.body.dataset.screen';
      await wait(`${route} === ${JSON.stringify(name)}`).catch(async () => {
        throw Error(`Expected screen ${name}, found ${await evaluate(route)}`);
      });
      assert.equal(await invoke(assertMobileLayout), name);
    };
    const tap = async selector => {
      const target = `document.querySelector(${JSON.stringify(selector)})`;
      await wait(`${target}?.checkVisibility() && !${target}.matches(':disabled') && !${target}.closest('[inert]')`)
        .catch(() => { throw Error('Unavailable control ' + selector); });
      await invoke(s => document.querySelector(s).click(), selector);
    };
    const close = async () => {
      const exited = once(browser, 'exit');
      await Promise.race([call('Browser.close').catch(() => {}), exited]);
      await exited;
      children.delete(browser);
      socket.close();
    };
    return {call, sessionId, evaluate, invoke, wait, report, screen, close, issues, tap, click: selector => invoke(s => document.querySelector(s).click(), selector)};
  }

  return {startServe, stopServe, browserFor};
}

export function assertMobileLayout() {
  const screen = document.body.dataset.screen;
  if (document.documentElement.scrollWidth > innerWidth) throw Error(`Horizontal overflow on ${screen}`);
  const primary = [...document.querySelectorAll('button.primary, .sticky-cta a[href^="lightning:"]')]
    .filter(node => node.checkVisibility());
  if (primary.length > 1 || primary.some(node => {
    const bar = node.closest('.sticky-cta');
    return !bar || getComputedStyle(bar).position !== 'fixed';
  })) {
    throw Error(`Expected one sticky primary action at most on ${screen}`);
  }
  for (const badge of document.querySelectorAll('.pill')) {
    if (!badge.checkVisibility()) continue;
    const style = getComputedStyle(badge);
    if (style.backgroundColor === 'rgba(0, 0, 0, 0)' || parseFloat(style.borderTopLeftRadius) < 12) {
      throw Error(`Missing background or radius on a pill on ${screen}`);
    }
  }
  return screen;
}
