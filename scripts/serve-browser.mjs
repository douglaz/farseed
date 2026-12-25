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

  async function browserFor(serve, profile, {captureIssues = false, proxyPort, flags = []} = {}) {
    const pagePort = Number(new URL(serve.addresses.page).port);
    const browserFlags = localBrowserFlags(proxyPort ?? pagePort);
    const browser = spawn(process.env.CHROME, ['--headless', '--no-sandbox', '--disable-gpu', '--disable-background-networking',
      '--disable-component-update', '--disable-sync', '--disable-default-apps', '--no-first-run', '--remote-debugging-port=0',
      `--ignore-certificate-errors-spki-list=${serve.pins.join(',')}`, ...browserFlags, ...flags, `--user-data-dir=${profile}`,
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
    let refusedRelaySockets = [];
    const calls = new Map();
    socket.addEventListener('message', event => {
      const message = JSON.parse(event.data), call = calls.get(message.id);
      if (call) {calls.delete(message.id);message.error ? call.fail(Error(`browser command failed: ${message.error.message}`)) : call.done(message.result);}
      if (captureIssues && message.method === 'Runtime.bindingCalled' && message.params.name === 'recordPagePolicyViolation') {
        issues.push('CSP violation');
      }
      if (captureIssues && message.method === 'Runtime.exceptionThrown') issues.push('uncaught page error');
      if (captureIssues && message.method === 'Runtime.consoleAPICalled' && message.params.type === 'error') issues.push('console error');
      if (captureIssues && message.method === 'Log.entryAdded' && message.params.entry.level === 'error') {
        const entry = message.params.entry;
        const expected = entry.source === 'worker' && refusedRelaySockets.some(url =>
          entry.text === `WebSocket connection to '${url}' failed: Error in connection establishment: net::ERR_CONNECTION_REFUSED`);
        if (!expected) {
          if (refusedRelaySockets.length) {
            const knownRoute = refusedRelaySockets.some(url => entry.text.includes(`'${url}'`));
            const failure = entry.text.match(/\bnet::ERR_[A-Z_]+\b/)?.[0];
            issues.push(`browser error (${entry.source}, ${knownRoute ? 'relay route' : 'other route'}, ${failure ?? 'no network error code'})`);
          } else issues.push('browser error');
        }
      }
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
    return {call, sessionId, evaluate, invoke, wait, report, screen, close, issues, expectRelayRefusals: (urls = []) => { refusedRelaySockets = urls; }, tap, click: selector => invoke(s => document.querySelector(s).click(), selector)};
  }

  return {startServe, stopServe, browserFor};
}

// The guided setup up to its Start: picks the wanted tools, or keeps the ones shown, and saves the
// required restore point. Start stays away until the point is saved and verified. Returns the tools.
export async function saveGuidedPoint(page, machine, tools) {
  const {evaluate, invoke, tap, wait} = page;
  const start = `[data-work-machine="${machine}"] [data-m2-start]`;
  const visible = selector => invoke(s => document.querySelector(s)?.checkVisibility() ?? false, selector);
  const picked = () => evaluate(`[...document.querySelectorAll('#guided-gate [data-guided-tool][aria-pressed="true"]')].map(pick => pick.dataset.guidedTool)`);
  await wait("document.querySelector('#guided-save')?.checkVisibility()").catch(() => { throw Error('No restore point was asked for before setup'); });
  if (tools) {
    // Added before removed: the picker keeps at least one tool.
    const shown = await picked();
    for (const id of tools.filter(id => !shown.includes(id))) await tap(`#guided-gate [data-guided-tool="${id}"]`);
    for (const id of shown.filter(id => !tools.includes(id))) await tap(`#guided-gate [data-guided-tool="${id}"]`);
  }
  const chosen = await picked();
  if (tools) assert.deepEqual([...chosen].sort(), [...tools].sort(), 'the picker shows the wanted tools');
  assert.equal(await visible(start), false, 'Start waits for the restore point');
  assert.equal(await evaluate("document.querySelector('#guided-save').disabled"), true, 'saving waits for consent');
  await tap('[data-guided-consent]');
  await tap('#guided-save');
  await wait("document.querySelector('#m11-approve').open && document.querySelector('#m11-approve-yes').checkVisibility() && !document.querySelector('#m11-approve-yes').disabled");
  assert.equal(await visible('#m11-approve-skip'), false, 'the restore point cannot be skipped');
  assert.equal(await visible(start), false, 'Start waits for the approved save');
  await tap('#m11-approve-yes');
  // A finished Hermes is about 3 GB: the window says when its copy ended, well or not.
  await wait("!document.querySelector('#m11-approve').open || document.querySelector('#m11-approve-yes').hidden", 1200000);
  await wait(`!document.querySelector('#m11-approve').open && document.querySelector('#guided-gate').hidden && document.querySelector(${JSON.stringify(start)})?.checkVisibility()`)
    .catch(async () => { throw Error(`The restore point was not saved: ${await evaluate("document.querySelector('#m11-approve-state').textContent")}`); });
  assert.equal(await evaluate(`document.querySelector('#m2-progress [data-guided-step="restore-point"] .pill').textContent`), 'Saved · verified');
  return chosen;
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

// What a phone user could not read or get past on the current screen, as a list: text or controls
// under 4.5:1 contrast, a harness failure, more than one sticky action, or a dead end. It runs in
// the page and needs nothing outside itself.
export function screenProblems() {
  const visible = node => Boolean(node?.checkVisibility());
  const screen = document.body.dataset.screen;
  const parse = text => {
    let match = /^rgba?\(([^)]+)\)$/.exec(text);
    if (match) {
      const parts = match[1].split(/[\s,/]+/).filter(Boolean).map(Number);
      return [parts[0], parts[1], parts[2], parts[3] ?? 1];
    }
    match = /^color\(srgb ([^)]+)\)$/.exec(text);
    if (match) {
      const parts = match[1].split(/[\s/]+/).filter(Boolean).map(Number);
      return [parts[0] * 255, parts[1] * 255, parts[2] * 255, parts[3] ?? 1];
    }
    return null;
  };
  const over = (top, bottom) => [0, 1, 2].map(i => top[i] * top[3] + bottom[i] * (1 - top[3])).concat(1);
  const luminance = color => {
    const [r, g, b] = color.slice(0, 3).map(value => {
      const c = value / 255;
      return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  // The colour behind `node`: its own and its ancestors' backgrounds, composed over white.
  const backdrop = node => {
    const layers = [];
    for (let current = node; current; current = current.parentElement) {
      const style = getComputedStyle(current);
      if (style.backgroundImage !== 'none') return null;
      const colour = parse(style.backgroundColor);
      if (colour === null) return null;
      if (colour[3] > 0) layers.push(colour);
      if (colour[3] >= 1) break;
    }
    return layers.reverse().reduce((below, layer) => over(layer, below), [255, 255, 255, 1]);
  };
  const problems = [];
  for (const node of document.body.querySelectorAll('*')) {
    const text = ['INPUT', 'TEXTAREA', 'SELECT'].includes(node.tagName) ? node.value
      : [...node.childNodes].filter(child => child.nodeType === Node.TEXT_NODE).map(child => child.textContent).join('');
    if (!text.trim() || node.matches(':disabled, :disabled *, option, script, style') || !visible(node)) continue;
    if (['checkbox', 'radio', 'hidden'].includes(node.type)) continue;
    const box = node.getBoundingClientRect();
    if (box.width <= 1 || box.height <= 1) continue;
    const background = backdrop(node), foreground = parse(getComputedStyle(node).color);
    if (!background || !foreground) continue;
    const [light, dark] = [luminance(over(foreground, background)), luminance(background)].sort((a, b) => b - a);
    const ratio = (light + 0.05) / (dark + 0.05);
    if (ratio < 4.5) {
      problems.push(`contrast below 4.5:1 on ${screen} (${document.documentElement.dataset.theme ?? 'dark'}): ` +
        `${node.tagName.toLowerCase()}${node.id ? '#' + node.id : ''} "${text.trim().slice(0, 40)}" ${ratio.toFixed(2)}:1`);
    }
  }
  if (document.body.innerText.includes('Harness failed:')) problems.push(`Harness failed on ${screen}`);
  const sticky = [...document.querySelectorAll('.sticky-cta')].filter(bar => getComputedStyle(bar).display !== 'none' && visible(bar));
  if (sticky.length > 1) problems.push(`${sticky.length} sticky actions on ${screen}`);
  const header = document.querySelector('header');
  const forward = [...document.querySelectorAll('button, a[href], summary, input:not([type=hidden]), select')]
    .filter(node => visible(node) && !node.matches(':disabled') && !node.closest('[inert]') && !header?.contains(node));
  if (!forward.length && !visible(document.querySelector('#m4-back'))) problems.push(`dead end on ${screen}`);
  return problems;
}
