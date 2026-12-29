// Release readiness, as a dry run: the real dist/served bundle on a loopback HTTPS host that sends
// the headers a public host must send, opened in headless Chromium at 390x844 in both themes.
// It runs scripts/preflight-release.sh, shows that each release rule refuses a host or a bundle
// that breaks it, installs nothing, deploys nothing and reaches nothing but loopback: 0 sat.
// Usage: node scripts/check-m9-release.mjs (web shell).
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {appendFile, cp, mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import {createServer as createProxy} from 'node:http';
import {createServer as createHTTPS} from 'node:https';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {brotliCompressSync, gzipSync} from 'node:zlib';
import {leftovers, pass, root, runCheck} from './bundle-lab.mjs';
import {launchBrowser} from './offline-page.mjs';
import {bundleFiles, checkBundle, inspectOrigin, loopbackCertificate, policy, serveBundle} from './release-origin.mjs';
import {assertMobileLayout, screenProblems} from './serve-browser.mjs';

const mode = process.argv[2];
assert.ok(process.argv.length === 2 || (process.argv.length === 3 && ['--fail', '--interrupt'].includes(mode)), `Usage: node ${process.argv[1]}`);
const bundle = join(root, 'dist/served');
const passphrase = 'release check vault phrase';
const themes = {dark: '#0b1310', light: '#f4f7f4'};

// Runs `body` with a scratch directory and stops everything it registered, whatever happens.
async function withScratch(body) {
  const scratch = await mkdtemp(join(process.env.TMPDIR ?? tmpdir(), 'm9-release-'));
  const closers = [];
  let cleanup;
  const close = () => cleanup ??= (async () => {
    try {
      const failures = [];
      for (const closer of closers.reverse()) await closer().catch(error => failures.push(String(error)));
      assert.deepEqual(failures, [], 'everything the check started was stopped');
      assert.deepEqual(await leftovers(scratch), [], 'a browser or host process was left behind');
    } finally {
      await rm(scratch, {recursive: true, force: true, maxRetries: 5});
    }
    pass('no browser or host process was left behind (0 sat)');
  })();
  const interrupted = signal => close().then(() => process.exit(signal === 'SIGINT' ? 130 : 143), error => {
    console.error(error);
    process.exit(1);
  });
  for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, interrupted);
  try {
    await body(scratch, closer => closers.push(closer));
  } finally {
    try { await close(); } finally {
      for (const signal of ['SIGINT', 'SIGTERM']) process.off(signal, interrupted);
    }
  }
}

// A command in its own process group, so an interrupted check can stop all of it.
async function command(closing, program, args) {
  const child = spawn(program, args, {cwd: root, stdio: ['ignore', 'pipe', 'pipe'], detached: true});
  closing(async () => {
    if (child.exitCode === null && child.signalCode === null) {
      const closed = once(child, 'close');
      try { process.kill(-child.pid, 'SIGTERM'); } catch { /* It has just ended. */ }
      await closed;
    }
  });
  let output = '';
  for (const stream of [child.stdout, child.stderr]) stream.setEncoding('utf8').on('data', chunk => { output += chunk; });
  const [status] = await once(child, 'close');
  return {status, output};
}

async function preflight(closing) {
  const {status, output} = await command(closing, 'scripts/preflight-release.sh', []);
  const lines = output.split('\n').filter(line => /^(==|PASS|FAIL|  FAIL|  note)/.test(line));
  console.log(lines.map(line => `  preflight | ${line}`).join('\n'));
  assert.equal(status, 0, output.slice(-4000));
  assert.equal(lines.filter(line => line.startsWith('== ')).length, 13, 'every step ran');
  for (const step of ['paid pass refusals and vault recovery', 'paid rental review and handover',
    'publisher relay locator builds and refusal']) {
    assert.ok(lines.includes('PASS ' + step), step);
  }
  assert.ok(lines.at(-1).startsWith('PASS preflight: ') && !lines.some(line => line.includes('FAIL')), 'every step passed');
  pass('preflight-release.sh: build, absence, policy, local paths, dependency graph, relay template, bundle, host headers, licence notices, paid passes, rental review, publisher locator and tracked-file scan');
}

// Each rule on its own: a host that breaks one header is refused for that header and nothing else.
async function brokenHostsAreRefused(tls) {
  const only = (file, change) => (headers, name) => name === file ? change(headers) : headers;
  const without = field => headers => Object.fromEntries(Object.entries(headers).filter(([name]) => name !== field));
  const cases = [
    ['no policy header on the worker', only('worker.js', without('Content-Security-Policy')), /^worker\.js: no Content-Security-Policy header/],
    ['a policy that allows inline script', only('index.html', headers => ({...headers, 'Content-Security-Policy': policy.replace("'self'", "'self' 'unsafe-inline'")})),
      /^index\.html: in its Content-Security-Policy header, the policy differs from ARC-33 in script-src/],
    ['a second policy beside the right one', only('worker.js', headers => ({...headers, 'Content-Security-Policy': [policy, "default-src 'none'"]})),
      /^worker\.js: in its Content-Security-Policy header, more than one policy is sent/],
    ['a repeated directive whose first value is weaker', only('worker.js', headers => ({...headers,
      'Content-Security-Policy': "script-src https:; " + policy})), /^worker\.js: in its Content-Security-Policy header, a policy directive is repeated$/],
    ['a policy using non-ASCII whitespace', only('worker.js', headers => ({...headers,
      'Content-Security-Policy': policy.replace('script-src ', 'script-src\u00a0')})), /^worker\.js: in its Content-Security-Policy header, the policy contains invalid whitespace or characters$/],
    ['a page that others may frame', only('index.html', without('X-Frame-Options')), /^index\.html: no X-Frame-Options: DENY/],
    ['a page that others may frame at its file name', (headers, name, path) => path === '/index.html' ? without('X-Frame-Options')(headers) : headers,
      /^index\.html: no X-Frame-Options: DENY at its own file name/],
    ['a page framed by its own origin', only('index.html', headers => ({...headers, 'X-Frame-Options': 'SAMEORIGIN'})), /^index\.html: no X-Frame-Options: DENY/],
    ['a compressed worker without Vary', only('worker.js', without('Vary')), /^worker\.js: compressed response lacks Vary: Accept-Encoding$/],
    ['a worker cached for a year', only('worker.js', headers => ({...headers, 'Cache-Control': 'public, max-age=31536000, immutable'})), /^worker\.js: unsafe Cache-Control/],
    ['nothing to revalidate with', only('boot.js', without('ETag')), /^boot\.js: no ETag or Last-Modified/],
    ['WebAssembly sent as a download', only('pkg/tau_web_bg.wasm', headers => ({...headers, 'Content-Type': 'application/octet-stream'})),
      /^pkg\/tau_web_bg\.wasm: wrong Content-Type; expected application\/wasm/],
    ['any site may read the files', headers => ({...headers, 'Access-Control-Allow-Origin': '*'}), /Access-Control-Allow-Origin is \*/],
  ];
  for (const [what, alter, expected] of cases) {
    const host = await serveBundle(bundle, tls, alter);
    try {
      const {problems} = await inspectOrigin(host.origin + '/', {ca: tls.cert, bundle});
      assert.ok(problems.length && problems.every(problem => expected.test(problem)), `${what}: ${JSON.stringify(problems)}`);
    } finally { await host.close(); }
  }
  pass(`a host is refused for each broken header alone: ${cases.map(([what]) => what).join('; ')}`);
}

async function originBoundaries(tls) {
  const hidden = 'untrusted-value-should-stay-private';
  const paths = [];
  const host = createHTTPS(tls, (req, res) => {
    paths.push(req.url);
    assert.equal(req.method, 'GET');
    assert.equal(req.headers.host, authority);
    if (req.url === '/prefix/') {
      res.writeHead(302, {Location: `http://127.0.0.1/other?${hidden}`}).end();
    } else if (req.url === '/prefix/worker.js') {
      res.writeHead(200, {'Content-Length': String(64 * 1024 * 1024 + 1)}).end();
    } else if (req.url === '/prefix/poc-defaults.json') {
      res.writeHead(200, {'Content-Encoding': 'gzip'}).end(gzipSync(Buffer.alloc(65537)));
    } else {
      res.writeHead(404).end();
    }
  });
  host.listen(0, '127.0.0.1');
  await once(host, 'listening');
  const authority = `127.0.0.1:${host.address().port}`;
  const prefix = `https://${authority}/prefix/`;
  try {
    const tlsFailure = await inspectOrigin(prefix);
    assert.ok(tlsFailure.problems[0].includes('HTTPS request failed'));
    assert.deepEqual(paths, [], 'a certificate failure must prevent every HTTP request');
    for (const invalid of [prefix.replace('https:', 'http:'), prefix + '?', prefix + '#',
      prefix.replace(authority, `sign-in:${hidden}@${authority}`), prefix + '%0d%0a/', prefix + '\r\n/']) {
      await assert.rejects(inspectOrigin(invalid, {ca: tls.cert}), /the address must be https:/);
    }
    assert.deepEqual(paths, [], 'invalid input must open no connection');
    const {problems} = await inspectOrigin(prefix, {ca: tls.cert});
    assert.ok(!JSON.stringify(problems).includes(hidden));
    assert.ok(problems.includes('index.html: answered 302; redirects are refused'));
    assert.ok(problems.includes('worker.js: not read (response exceeds the byte limit)'));
    assert.ok(problems.includes('poc-defaults.json: could not read a bounded JSON object over HTTPS'));
    assert.ok(paths.every(path => path.startsWith('/prefix/')));
    assert.ok(!paths.includes('/other'));
  } finally {
    host.closeAllConnections();
    await new Promise(resolve => host.close(resolve));
  }
  pass('origin inspection refuses redirects, invalid authorities, untrusted TLS and oversized responses without echoing input');
}

// A bundle that differs from the build, by one file or one rule, is refused where it is read.
async function brokenBundlesAreRefused(scratch, tls, closing) {
  let copies = 0;
  const altered = async change => {
    const copy = join(scratch, `bundle-${++copies}`);
    await cp(bundle, copy, {recursive: true});
    await change(copy);
    return copy;
  };
  const dropSidecars = (copy, name) => Promise.all(['.br', '.gz'].map(suffix => rm(join(copy, name + suffix))));
  const rewrite = async (copy, name, change) => {
    const file = join(copy, name);
    const text = change(await readFile(file, 'utf8'));
    await Promise.all([writeFile(file, text), writeFile(file + '.br', brotliCompressSync(text)),
      writeFile(file + '.gz', gzipSync(text))]);
  };

  const served = [
    ['a changed file', copy => rewrite(copy, 'icon.svg', text => text.replace('#8ee0a9', '#ff0000')),
      /^icon\.svg: differs from /],
    ['a missing manifest', async copy => { await rm(join(copy, 'app.webmanifest')); await dropSidecars(copy, 'app.webmanifest'); }, /^app\.webmanifest: answered 404/],
    ['an uncompressed app', copy => dropSidecars(copy, 'pkg/tau_web_bg.wasm'), /^pkg\/tau_web_bg\.wasm: sent uncompressed/],
  ];
  let refused;
  for (const [what, change, expected] of served) {
    const host = await serveBundle(await altered(change), tls);
    try {
      const {problems} = await inspectOrigin(host.origin + '/', {ca: tls.cert, bundle});
      assert.ok(problems.length === 1 && expected.test(problems[0]), `${what}: ${JSON.stringify(problems)}`);
      // The documented command gives the same answer, as an exit status.
      if (!refused) {
        const ca = join(scratch, 'loopback-ca.pem');
        await writeFile(ca, tls.cert);
        refused = await command(closing, 'scripts/preflight-release.sh', ['--check-url', host.origin + '/', '--bundle', 'dist/served', '--ca-file', ca]);
        assert.equal(refused.status, 1, refused.output);
        assert.match(refused.output, /FAIL icon\.svg: differs from /);
        const plain = await command(closing, 'scripts/preflight-release.sh', ['--check-url', host.origin.replace('https:', 'http:') + '/']);
        assert.equal(plain.status, 1, plain.output);
        assert.match(plain.output, /the address must be https:/);
      }
    } finally { await host.close(); }
  }

  const built = [
    ['a Service Worker', copy => rewrite(copy, 'boot.js', text => text + "\nnavigator.serviceWorker.register('sw.js');\n"), /^boot\.js: registers or mentions a Service Worker/],
    ['a browser-tab manifest', copy => rewrite(copy, 'app.webmanifest', text => text.replace('"standalone"', '"browser"')), /^app\.webmanifest: display must be "standalone"/],
    ['an icon that loads another file', copy => rewrite(copy, 'icon.svg', text => text.replace('<title>', '<image href="https://example.org/x.png"/><title>')),
      /^icon\.svg: refers to something outside itself/],
    ['a page without its manifest link', copy => rewrite(copy, 'index.html', text => text.replace('<link rel="manifest" href="app.webmanifest">\n', '')),
      /^index\.html: lacks <link rel="manifest"/],
    ['a looser policy in the page', copy => rewrite(copy, 'index.html', text => text.replace("script-src 'self'", "script-src 'self' https:")),
      /^index\.html: in its <meta>, the policy differs from ARC-33 in script-src/],
    ['a missing Brotli sidecar', copy => rm(join(copy, 'styles.css.br')), /^styles\.css: its \.br file is missing or does not decode to it/],
  ];
  for (const [what, change, expected] of built) {
    const {problems} = await checkBundle(await altered(change));
    assert.ok(problems.length === 1 && expected.test(problems[0]), `${what}: ${JSON.stringify(problems)}`);
  }
  // The absence check reads this bundle too: a test switch's name planted in it is found.
  const planted = await altered(copy => appendFile(join(copy, 'boot.js'), '\n// fail_append\n'));
  const absence = await command(closing, 'cargo', ['run', '--locked', '--quiet', '-p', 'tracer', '--', 'check-absence', planted]);
  assert.notEqual(absence.status, 0, 'check-absence passed a bundle that names a test switch');
  assert.match(absence.output, /test-only parts found:\s+[^\n]*\/boot\.js: test switch: fail_append\s*$/);
  pass(`a bundle is refused for ${[...served, ...built].map(([what]) => what).join(', ')} and a planted test switch`);
}

// The page in Chromium, with every request it and its worker make, and what the browser complained of.
async function openPhone(scratch, tls, closing) {
  const host = await serveBundle(bundle, tls);
  closing(async () => host.close());
  // Anything not on loopback would go to this proxy, which forwards nothing.
  const proxy = createProxy((_, response) => response.writeHead(502).end());
  proxy.on('connect', (_, socket) => socket.destroy());
  proxy.listen(0, '127.0.0.1');
  await once(proxy, 'listening');
  closing(() => new Promise(resolve => {
    proxy.closeAllConnections();
    proxy.close(resolve);
  }));
  const browser = await launchBrowser(scratch, 'profile', [`--proxy-server=http://127.0.0.1:${proxy.address().port}`,
    `--ignore-certificate-errors-spki-list=${tls.pin}`]);
  closing(browser.close);
  const page = await browser.open({url: 'about:blank', width: 390, height: 844, script:
    "addEventListener('securitypolicyviolation', event => console.error('CSP violation: ' + event.violatedDirective + ' ' + event.blockedURI));"});
  const call = (method, params = {}, session = page.sessionId) => browser.call(method, params, session);
  const requests = [], responses = [], attaching = [];
  let attachFailure;
  const attach = {autoAttach: true, waitForDebuggerOnStart: true, flatten: true};
  browser.listeners.add(({method, params}) => {
    if (method === 'Target.attachedToTarget') {
      attaching.push(Promise.all([call('Network.enable', {}, params.sessionId), call('Target.setAutoAttach', attach, params.sessionId)])
        .then(() => call('Runtime.runIfWaitingForDebugger', {}, params.sessionId))
        .catch(error => { attachFailure ??= error; }));
    } else if (method === 'Network.requestWillBeSent' || method === 'Network.webSocketCreated') {
      requests.push(params.request?.url ?? params.url);
      if (params.redirectResponse) responses.push({url: params.redirectResponse.url, status: params.redirectResponse.status});
    } else if (method === 'Network.responseReceived') {
      responses.push({url: params.response.url, status: params.response.status});
    }
  });
  await call('Network.enable');
  await call('Target.setAutoAttach', attach);

  const until = async (expression, what, limit = 60000) => {
    const deadline = Date.now() + limit;
    while (!(await page.evaluate(`Boolean(${expression})`))) {
      assert.ok(Date.now() < deadline, `${what} (screen ${await page.evaluate('document.body.dataset.screen')}, ${JSON.stringify(page.issues)})`);
      await new Promise(resolve => setTimeout(resolve, 50));
    }
  };
  const tap = async selector => {
    const node = `document.querySelector(${JSON.stringify(selector)})`;
    await until(`${node}?.checkVisibility() && !${node}.matches(':disabled') && !${node}.closest('[inert]')`, `${selector} is not available`);
    await page.evaluate(`${node}.click()`);
  };
  // A screen in a theme: the status bar colour, no overflow, one sticky action, readable text and a way on.
  const guard = async (screen, theme) => {
    await until(`document.body.dataset.screen === ${JSON.stringify(screen)}`, `no ${screen} screen`);
    assert.equal(await page.evaluate('document.documentElement.dataset.theme ?? "dark"'), theme);
    assert.equal(await page.evaluate(`getComputedStyle(document.documentElement).getPropertyValue('--bg').trim()`), themes[theme]);
    assert.equal(await page.evaluate(`document.querySelector('meta[name="theme-color"]').content`), themes[theme]);
    assert.equal(await page.evaluate(`(${assertMobileLayout})()`), screen);
    assert.deepEqual(await page.evaluate(`(${screenProblems})()`), [], `on ${screen} in the ${theme} theme`);
  };
  const load = async reload => {
    await (reload ? call('Page.reload') : call('Page.navigate', {url: host.origin + '/'}));
    await until("document.readyState === 'complete' && ['welcome', 'vault-unlock'].includes(document.body.dataset.screen) && " +
      "['#welcome-start', '#tau-unlock'].some(id => document.querySelector(id).checkVisibility())", 'the vault screen did not come up');
  };
  const finishAttaching = async () => {
    await Promise.all(attaching);
    if (attachFailure) throw attachFailure;
  };
  return {host, page, call, requests, responses, finishAttaching, until, tap, guard, load};
}

await withScratch(async (scratch, closing) => {
  const tls = loopbackCertificate();
  if (!mode) {
    await preflight(closing);
    await brokenHostsAreRefused(tls);
    await originBoundaries(tls);
    await brokenBundlesAreRefused(scratch, tls, closing);
  }
  const phone = await openPhone(scratch, tls, closing);
  const {host, page, call, until, tap, guard} = phone;
  await phone.load(false);
  if (mode === '--fail') throw Error('deliberate failure with the browser running');
  if (mode === '--interrupt') {
    process.kill(process.pid, 'SIGTERM');
    await new Promise(() => {});
  }

  // 1. A fresh phone: the welcome, then the create screen, in both themes, with the status bar following the theme.
  await guard('welcome', 'dark');
  await tap('#m2-theme');
  await guard('welcome', 'light');
  await tap('#m2-theme');
  await tap('#welcome-start');
  await until("document.querySelector('#tau-create').checkVisibility()", 'the create screen did not come up');
  await guard('vault-create', 'dark');
  await tap('#m2-theme');
  await guard('vault-create', 'light');
  pass('the served bundle boots under its policy to a readable welcome and create screen at 390x844, dark and light');

  // 2. What makes it installable: the manifest and the icon, from this origin, and no Service Worker.
  const manifest = await call('Page.getAppManifest');
  assert.equal(manifest.url, host.origin + '/app.webmanifest');
  assert.deepEqual(manifest.errors, []);
  assert.deepEqual((({name, display, start_url, scope}) => ({name, display, start_url, scope}))(JSON.parse(manifest.data)),
    {name: 'Farseed', display: 'standalone', start_url: './', scope: './'});
  const {installabilityErrors} = await call('Page.getInstallabilityErrors');
  const blamed = installabilityErrors.map(error => error.errorId).filter(id => /manifest|icon|start-url|display/.test(id));
  assert.deepEqual(blamed, [], 'the browser finds the manifest and its icon installable');
  for (const [rel, filename, type] of [['icon', 'icon.svg', 'image/svg+xml'],
    ['apple-touch-icon', 'apple-touch-icon.png', 'image/png']]) {
    const icon = await page.evaluate(`(async () => {
      const response = await fetch(document.querySelector('link[rel=${rel}]').href);
      const image = new Image();
      image.src = response.url;
      await image.decode();
      return {status: response.status, type: response.headers.get('Content-Type'), url: response.url,
        width: image.naturalWidth, height: image.naturalHeight};
    })()`);
    assert.deepEqual({status: icon.status, type: icon.type, url: icon.url}, {status: 200, type, url: host.origin + '/' + filename});
    if (rel === 'apple-touch-icon') assert.deepEqual([icon.width, icon.height], [180, 180]);
    else assert.ok(icon.width > 0);
  }
  assert.equal(await page.evaluate('navigator.serviceWorker.getRegistrations().then(found => found.length)'), 0, 'no Service Worker is registered');
  pass(`app.webmanifest (standalone) and both icons load from the page's origin; no Service Worker (other install notes: ${
    installabilityErrors.map(error => error.errorId).join(', ') || 'none'})`);

  // 3. A vault made on this phone, then a reload: every file is asked for again and the vault opens.
  await page.evaluate(`document.querySelector('#tau-passphrase').value = document.querySelector('#tau-confirm').value = ${JSON.stringify(passphrase)}`);
  await tap('#tau-create');
  await guard('vault-seed', 'light');
  const asked = name => host.requests.filter(({path}) => path === name).length;
  const first = Object.fromEntries(['/', '/boot.js', '/worker.js', '/pkg/tau_web.js', '/pkg/tau_web_bg.wasm'].map(name => [name, asked(name)]));
  assert.ok(Object.values(first).every(count => count >= 1), JSON.stringify(first));
  await phone.load(true);
  await guard('vault-unlock', 'light');
  await tap('#m2-theme');
  await guard('vault-unlock', 'dark');
  for (const [name, count] of Object.entries(first)) assert.ok(asked(name) > count, `${name} was not asked for again on reload`);
  await page.evaluate(`document.querySelector('#tau-passphrase').value = ${JSON.stringify(passphrase)}`);
  await tap('#tau-unlock');
  await until("document.body.dataset.screen !== 'vault-unlock'", 'the vault did not unlock after the reload');
  await guard('vault-seed', 'dark');
  pass('after a reload the page, worker and app are fetched again and the vault unlocks: no stale copy is kept');

  // 4. Nothing left the origin, nothing was redirected, and no test control is in the page.
  await phone.finishAttaching();
  const names = new Set(['/', '/poc-defaults.json', ...(await bundleFiles(bundle)).map(name => '/' + name)]);
  assert.ok(phone.requests.includes(host.origin + '/pkg/tau_web_bg.wasm'), 'the worker’s own fetch of the app was recorded');
  for (const url of phone.requests) {
    const parsed = new URL(url);
    if (['data:', 'blob:', 'about:'].includes(parsed.protocol)) continue;
    assert.equal(parsed.origin, host.origin, `a request left the origin: ${url}`);
    assert.ok(names.has(parsed.pathname) && !parsed.search, `an unexpected path was requested: ${url}`);
  }
  for (const {path, status} of host.requests) assert.ok(status === 200 || path === '/poc-defaults.json', `the host could not serve ${path}`);
  for (const {url, status} of phone.responses) {
    assert.ok([200, 304].includes(status) || (status === 404 && url === host.origin + '/poc-defaults.json'), `${url} answered ${status}`);
  }
  assert.equal(await page.evaluate('location.href'), host.origin + '/');
  // The settings file is absent on this host; the browser logs that once per load and nothing else.
  assert.ok(page.issues.length === 2 && page.issues.every(issue => /^browser error: Failed to load resource: .* status of 404\b/.test(issue)),
    `a console, policy, browser or uncaught page error: ${JSON.stringify(page.issues)}`);
  assert.equal(await page.evaluate(`document.querySelectorAll('[id^="fixture-"], [data-fixture]').length + Number(document.body.innerText.includes('SYNTHETIC'))`), 0,
    'no fixture control or banner');
  // The build writes one value into the source: the project relay of the pinned specification.
  const relay = await readFile(join(root, 'spec/bundle/relay-locator.toml'), 'utf8');
  const [operator, url] = ['operator', 'url'].map(key => JSON.parse(relay.match(new RegExp(`^${key} = (".*")$`, 'm'))[1]));
  for (const name of (await bundleFiles(bundle)).filter(name => !name.startsWith('pkg/'))) {
    let served = await readFile(join(bundle, name));
    if (name === 'boot.js') {
      const text = served.toString();
      const declared = text.match(/^const publisherRelay = (.*);$/m);
      assert.deepEqual(JSON.parse(declared[1]), {operator, url}, 'boot.js names another project relay');
      served = Buffer.from(text.replace(declared[0], 'const publisherRelay = null;'));
    }
    assert.ok(served.equals(await readFile(join(root, 'www', name))), `${name} is not the source file`);
  }
  pass(`${phone.requests.length} requests, all to the page's own origin; no redirect, test control or page error`);

  // 5. The bundle holds no voice files: Listen says so in plain words, and the text path goes on.
  await tap('#tau-seed-backup-answer');
  await tap('#tau-seed-backup-skip');
  await tap('#v1-open-ai');
  await tap('#v1-listen');
  await until("document.body.dataset.speech === 'failed'", 'Listen did not report the missing voice files');
  assert.equal(await page.evaluate("document.querySelector('#v1-gate-status').textContent"),
    'Voice is unavailable. The text on screen has everything you need.');
  await tap('#v1-have-server');
  await until("document.body.dataset.screen !== 'ai-gate'", 'the gate did not go on without voice');
  pass('without the voice files Listen says voice is unavailable, and setup goes on in text');
});

if (!mode) {
  for (const [flag, status] of [['--fail', 1], ['--interrupt', 143]]) {
    const result = await runCheck(fileURLToPath(import.meta.url), [flag], 120000);
    assert.equal(result.status, status, result.stderr);
    assert.match(result.stdout, /PASS no browser or host process was left behind/, result.stderr);
    if (flag === '--fail') assert.match(result.stderr, /deliberate failure with the browser running/);
  }
  pass('a failed and an interrupted check also stop their browser and host');
}
