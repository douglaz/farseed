// One phone-size Chromium held open for a live journey, driven step by step the way a person would:
// by what is visible on the screen. Nothing in the page is replaced or instrumented.
// Usage: CHROME=<chromium> node scripts/lab-phone.mjs <profile folder> <control socket>
//   curl -s --unix-socket <control socket> http://phone/ -d 'await phone.open("https://..."); return phone.text()'
// The control socket runs the posted JavaScript with `phone` in scope; it is for the person who started it.
import {spawn} from 'node:child_process';
import {chmodSync, rmSync, writeFileSync} from 'node:fs';
import {createServer} from 'node:http';
import {createInterface} from 'node:readline';
import {pathToFileURL} from 'node:url';

const pause = ms => new Promise(done => setTimeout(done, ms));

// `options`: more of the browser's own options, such as a test certificate it may trust.
export async function openPhone(profile, options = []) {
  const chrome = spawn(process.env.CHROME, ['--headless=new', '--no-first-run', '--no-default-browser-check', '--disable-sync', '--disable-background-networking',
    '--disable-component-update', '--disable-gpu', '--remote-debugging-port=0', ...options, '--user-data-dir=' + profile, 'about:blank'], {stdio: ['ignore', 'ignore', 'pipe']});
  const endpoint = await new Promise((done, fail) => {
    chrome.once('error', fail);
    chrome.once('exit', code => fail(Error(`Chromium exited (${code})`)));
    createInterface({input: chrome.stderr}).on('line', line => { const at = /DevTools listening on (\S+)/.exec(line); if (at) done(at[1]); });
  });
  const socket = new WebSocket(endpoint), calls = new Map(), log = [];
  await new Promise((done, fail) => { socket.onopen = done; socket.onerror = fail; });
  let sequence = 0, session;
  const call = (method, params = {}) => new Promise((done, fail) => {
    calls.set(++sequence, {done, fail});
    socket.send(JSON.stringify({id: sequence, method, params, sessionId: session}));
  });
  const note = (kind, text) => { log.push({at: new Date().toISOString(), kind, text: String(text).slice(0, 600)}); if (log.length > 500) log.shift(); };
  socket.onmessage = ({data}) => {
    const {id, result, error, method, params} = JSON.parse(data);
    if (id) {
      const {done, fail} = calls.get(id);
      calls.delete(id);
      return error ? fail(Error(error.message)) : done(result);
    }
    if (method === 'Runtime.exceptionThrown') note('exception', params.exceptionDetails.exception?.description ?? params.exceptionDetails.text);
    if (method === 'Log.entryAdded') note(params.entry.level, `${params.entry.text} ${params.entry.url ?? ''}`);
    if (method === 'Page.javascriptDialogOpening') { note('dialog', params.message); call('Page.handleJavaScriptDialog', {accept: true}); }
  };
  const {targetInfos} = await call('Target.getTargets');
  session = (await call('Target.attachToTarget', {targetId: targetInfos.find(t => t.type === 'page').targetId, flatten: true})).sessionId;
  for (const domain of ['Page', 'Runtime', 'Log', 'Network']) await call(domain + '.enable');
  await call('Emulation.setDeviceMetricsOverride', {width: 390, height: 844, deviceScaleFactor: 2, mobile: true});
  await call('Emulation.setTouchEmulationEnabled', {enabled: true});

  const evaluate = async expression => {
    const {result, exceptionDetails} = await call('Runtime.evaluate', {expression, awaitPromise: true, returnByValue: true, userGesture: true});
    if (exceptionDetails) throw Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
    return result.value;
  };
  // A control by its selector (#id, [attr], .class) or by its visible words.
  const find = `(what, fields) => {
    const seen = e => e.checkVisibility({visibilityProperty: true}) && e.getClientRects().length;
    if (/^[#.[]/.test(what)) return [...document.querySelectorAll(what)].find(seen);
    const words = e => (e.getAttribute('aria-label') ?? e.innerText ?? '').replace(/\\s+/g, ' ').trim();
    if (fields) {
      const label = [...document.querySelectorAll('label')].filter(seen).find(e => words(e).startsWith(what));
      return label?.control ?? [...document.querySelectorAll('input,textarea,select')].filter(seen).find(e => [e.placeholder, e.getAttribute('aria-label')].includes(what));
    }
    const all = [...document.querySelectorAll('button,a,summary,label,[role=button],[role=tab],input[type=submit]')].filter(seen);
    return all.find(e => words(e) === what) ?? all.find(e => words(e).startsWith(what));
  }`;
  const phone = {
    call, evaluate, log, chrome,
    open: url => call('Page.navigate', {url}).then(() => pause(1500)),
    reload: () => call('Page.reload').then(() => pause(1500)),
    text: () => evaluate('`[${document.body.dataset.screen}] ` + document.body.innerText.replace(/\\n\\s*\\n+/g, "\\n")'),
    screen: () => evaluate('document.body.dataset.screen'),
    // Every visible control, for choosing the next step.
    controls: () => evaluate(`[...document.querySelectorAll('button,a,summary,input,textarea,select')].filter(e => e.checkVisibility({visibilityProperty: true}) && e.getClientRects().length)
      .map(e => (e.id ? '#' + e.id + ' ' : '') + e.tagName.toLowerCase() + (e.type ? ':' + e.type : '') + (e.disabled ? ' (off)' : '') + ' ' + (e.getAttribute('aria-label') ?? (e.labels?.[0]?.innerText || e.innerText || e.placeholder || '')).replace(/\\s+/g, ' ').slice(0, 90))`),
    // A real tap: the control is scrolled into view and must be the topmost thing under the finger.
    async tap(what) {
      const at = await evaluate(`(async () => {
        const e = (${find})(${JSON.stringify(what)}, false);
        if (!e) return 'not on the screen';
        if (e.disabled) return 'switched off';
        e.scrollIntoView({block: 'center', behavior: 'instant'});
        await new Promise(requestAnimationFrame);
        const r = e.getClientRects()[0], x = r.x + r.width / 2, y = r.y + r.height / 2, top = document.elementFromPoint(x, y);
        return top && (e.contains(top) || top.contains(e) || top.closest('label')?.control === e) ? {x, y} : 'covered by ' + (top?.id || top?.className || top?.tagName);
      })()`);
      if (typeof at === 'string') throw Error(`${what}: ${at}`);
      await call('Input.dispatchTouchEvent', {type: 'touchStart', touchPoints: [at]});
      await call('Input.dispatchTouchEvent', {type: 'touchEnd', touchPoints: []});
      await pause(400);
    },
    async fill(what, value) {
      const kind = await evaluate(`(() => {
        const e = (${find})(${JSON.stringify(what)}, true);
        if (!e) return null;
        e.scrollIntoView({block: 'center', behavior: 'instant'});
        e.focus();
        if (e.tagName === 'SELECT') {
          const o = [...e.options].find(o => o.value === ${JSON.stringify(value)} || o.text.trim().startsWith(${JSON.stringify(value)}));
          if (!o) return 'no option; ' + [...e.options].map(o => o.text).join(' | ');
          e.value = o.value;
          e.dispatchEvent(new Event('input', {bubbles: true}));
          e.dispatchEvent(new Event('change', {bubbles: true}));
          return 'select';
        }
        e.select?.();
        return 'text';
      })()`);
      if (kind === null) throw Error(`${what}: no such field on the screen`);
      if (kind.startsWith('no option')) throw Error(`${what}: ${kind}`);
      if (kind === 'text') await call('Input.insertText', {text: value});
      await pause(200);
    },
    // Waits for words on the screen, or for a selector.
    async wait(what, seconds = 30) {
      const test = what instanceof RegExp ? `${what}.test(document.body.innerText)` : `Boolean((${find})(${JSON.stringify(what)}, false))`;
      for (const end = Date.now() + seconds * 1000; Date.now() < end; await pause(500)) if (await evaluate(test).catch(() => false)) return true;
      return false;
    },
    offline: offline => call('Network.emulateNetworkConditions', {offline, latency: 0, downloadThroughput: -1, uploadThroughput: -1}),
    async shot(path) {
      const {data} = await call('Page.captureScreenshot', {format: 'png'});
      writeFileSync(path, Buffer.from(data, 'base64'));
    },
    close: () => call('Browser.close').catch(() => {}),
  };
  return phone;
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [profile, control] = process.argv.slice(2);
  const phone = await openPhone(profile);
  const run = Object.getPrototypeOf(async () => {}).constructor;
  rmSync(control, {force: true});
  createServer(async (req, res) => {
    let code = '';
    for await (const part of req) code += part;
    const answer = await new run('phone', 'pause', code)(phone, pause).catch(error => `ERROR ${error.message}`);
    res.end((typeof answer === 'string' ? answer : JSON.stringify(answer, null, 1) ?? 'ok') + '\n');
  }).listen(control, () => { chmodSync(control, 0o600); console.log(`phone ready on ${control}`); });
  const stop = async () => { await phone.close(); rmSync(control, {force: true}); process.exit(0); };
  phone.chrome.once('exit', stop);
  for (const signal of ['SIGTERM', 'SIGINT']) process.on(signal, stop);
}
