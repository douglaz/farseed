import assert from 'node:assert/strict';
import {once} from 'node:events';
import {mkdtemp, rm} from 'node:fs/promises';
import {join} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {fileURLToPath} from 'node:url';
import {serveBrowserHarness} from './serve-browser.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const {CHROME, TMPDIR} = process.env;
assert(CHROME && TMPDIR, 'enter the web development shell with a temporary directory');
const scratch = await mkdtemp(join(TMPDIR, 'mobile-ui-'));
const children = new Set();
const {startServe, stopServe, browserFor} = serveBrowserHarness(root, scratch, children);
const passphrase = 'mobile test phrase';
let serve;
let page;

async function tap(selector) {
  const target = `document.querySelector(${JSON.stringify(selector)})`;
  await page.wait(`${target}?.checkVisibility() && !${target}.matches(':disabled') && !${target}.closest('[inert]')`, 15000)
    .catch(() => { throw Error('Unavailable control ' + selector); });
  await page.click(selector);
}

async function providerTap(selector) {
  await delay(1100);
  await tap(selector);
}

async function view(name) {
  await page.wait(`document.body.dataset.view === "${name}"`);
  assert(await page.invoke(name => document.querySelector('#m2-' + name + '-title').checkVisibility(), name));
  assert(await page.evaluate('document.documentElement.scrollWidth <= innerWidth'), `${name} fits the phone viewport`);
}

try {
  serve = await startServe(['--live-www']);
  page = await browserFor(serve, join(scratch, 'profile'), {captureIssues: true});
  const cdp = (method, params = {}) => page.call(method, params, page.sessionId);
  await cdp('Emulation.setDeviceMetricsOverride', {width: 390, height: 844, deviceScaleFactor: 1, mobile: true});
  await cdp('Emulation.setEmulatedMedia', {features: [{name: 'prefers-color-scheme', value: 'light'}]});
  await cdp('Page.addScriptToEvaluateOnNewDocument', {source: `
    window.goalStarts = [];
    const InstrumentedWorker = Worker;
    Worker = class extends InstrumentedWorker {
      postMessage(message, ...args) {
        const start = message.request?.poc_bind ?? message.request?.credit_request;
        if (typeof start?.goal === 'string') goalStarts.push({machine: start.machine, goal: start.goal});
        super.postMessage(message, ...args);
      }
    };
  `});
  await cdp('Page.navigate', {url: serve.addresses.page + '/'});
  await page.wait("reports.at(-1)?.store_state === 'none' && !document.querySelector('#tau-store').inert");
  await view('home');
  assert.equal(await page.evaluate('innerWidth'), 390);
  assert(await page.evaluate("document.querySelector('#m2-home-machines').textContent.includes('Open your vault')"));
  assert.equal(await page.evaluate("getComputedStyle(document.documentElement).colorScheme"), 'light');
  await tap('#m2-theme');
  assert.equal(await page.evaluate("getComputedStyle(document.documentElement).colorScheme"), 'dark');
  await cdp('Page.reload');
  await page.wait("reports.at(-1)?.store_state === 'none' && !document.querySelector('#tau-store').inert");
  assert.equal(await page.evaluate("getComputedStyle(document.documentElement).colorScheme"), 'dark');
  await tap('#m2-theme');
  assert.equal(await page.evaluate("getComputedStyle(document.documentElement).colorScheme"), 'light');

  await page.invoke(value => { document.querySelector('#tau-passphrase').value = document.querySelector('#tau-confirm').value = value; }, passphrase);
  await tap('#tau-create');
  await tap('#tau-seed-backup-answer');
  await tap('#tau-seed-backup-skip');
  await page.wait("reports.at(-1)?.seed_backup_stage === 'inactive'");
  await tap('#m2-existing');
  await view('setup');
  assert(await page.evaluate("document.querySelector('#tau-poc-target-form').checkVisibility()"));
  for (const id of ['#tau-poc-class', '#tau-provider-class']) {
    const label = await page.invoke(selector => document.querySelector(selector).closest('label').textContent, id);
    assert.match(label, /Will this machine serve people you have never met/);
    assert.doesNotMatch(label, /Who will use this machine/);
  }
  assert(!(await page.evaluate("document.querySelector('#tau-provider-catalogue').checkVisibility()")));
  const selectedTools = selector => page.invoke(selector => Array.from(document.querySelectorAll(selector), item => item.textContent), selector);
  const assertChipsStyled = selector => page.invoke(selector => {
    const items = [...document.querySelectorAll(selector)];
    if (!items.length) throw Error(`Missing chips for ${selector}`);
    for (const item of items) {
      const style = getComputedStyle(item);
      if (!item.classList.contains('pill')) throw Error(`${item.textContent} missing pill class`);
      if (style.backgroundColor === 'rgba(0, 0, 0, 0)' || style.backgroundColor === 'transparent') {
        throw Error(`${item.textContent} missing pill background`);
      }
      if (parseFloat(style.borderTopWidth) <= 0) throw Error(`${item.textContent} missing pill border`);
    }
  }, selector);
  assert.deepEqual(await selectedTools('#m2-bundle-tools li'), ['Hermes', 'OpenClaw', 'Claude Code', 'Codex', 'Antigravity']);
  await assertChipsStyled('#m2-bundle-tools li');
  await tap('#m2-customize summary');
  await tap('[value=openclaw]');
  assert(await page.evaluate("document.querySelector('.top-bar #tau-store-state').textContent === 'Vault open'"));
  await tap('.top-bar #tau-lock');
  await page.wait("document.querySelector('.top-bar #tau-store-state').textContent === 'Vault locked'");
  assert(!(await page.evaluate("document.querySelector('#m2-home-machines-card').checkVisibility()")));
  await tap('#m2-existing');
  await page.wait("document.querySelector('#m2-vault-prompt').checkVisibility()");
  assert(await page.evaluate("document.querySelector('#m2-vault-prompt').textContent.includes('Unlock your vault')"));
  assert.equal(await page.evaluate("document.body.dataset.view"), 'home');
  await page.invoke(value => { document.querySelector('#tau-passphrase').value = value; }, passphrase);
  await tap('#tau-unlock');
  await page.wait("document.querySelector('.top-bar #tau-store-state').textContent === 'Vault open'");
  await view('setup');
  assert(!(await page.evaluate("document.querySelector('#m2-vault-prompt').checkVisibility()")));
  assert(await page.evaluate("document.querySelector('[name=m2-destination][value=existing]').checked"));
  assert.deepEqual(await selectedTools('#m2-bundle-tools li'), ['Hermes', 'Claude Code', 'Codex', 'Antigravity']);
  await tap('[name=m2-destination][value=rent]');
  assert(await page.evaluate("document.querySelector('#tau-provider-catalogue').checkVisibility()"));
  assert(!(await page.evaluate("document.querySelector('#tau-poc-target-form').checkVisibility()")));
  await page.invoke(() => {
    const field = document.querySelector('#m2-custom-goal');
    field.value = 'Keep the current service settings.';
    field.dispatchEvent(new Event('input', {bubbles: true}));
  });
  await tap('.view-nav [data-go=plan]');
  await view('plan');
  assert.deepEqual(await selectedTools('#m2-plan-tools li'), ['Hermes', 'Claude Code', 'Codex', 'Antigravity']);
  const bundle = await page.evaluate("document.querySelector('#m2-goal-text').textContent");
  assert.match(bundle, /Hermes, Claude Code, Codex, Antigravity/);
  assert.match(bundle, /Keep the current service settings/);
  assert.doesNotMatch(bundle, /OpenClaw/);
  await assertChipsStyled('#m2-plan-tools li');
  await tap('.view-nav [data-go=machines]');
  await view('machines');
  assert(!(await page.evaluate("document.querySelector('#m2-work').checkVisibility()")), 'empty machines hides work card');
  assert(await page.evaluate("document.querySelector('#m2-machine-picker .quick-actions')?.checkVisibility()"), 'empty machines shows quick actions');
  await tap('.view-nav [data-go=setup]');
  await tap('#tau-provider-catalogue');
  await page.wait("reports.at(-1)?.provider_catalogue && document.querySelector('#tau-provider-selection-form').checkVisibility()");
  await page.invoke(() => {
    for (const id of ['tau-provider-offer', 'tau-provider-image']) {
      const select = document.getElementById(id);
      select.value = Array.from(select.options).find(option => option.value && !option.disabled).value;
      select.dispatchEvent(new Event('input', {bubbles: true}));
    }
  });
  await providerTap('#tau-provider-selection-form button[type=submit]');
  await view('plan');
  await page.invoke(() => {
    for (const [id, value] of Object.entries({'provider-machine': 'machine-a', 'provider-class': 'no'})) {
      document.querySelector('#tau-' + id).value = value;
    }
  });
  await tap('#tau-provider-approve-charge');
  await tap('#tau-provider-approve-access');
  await providerTap('#tau-provider-approval-form button[type=submit]');
  await page.wait("reports.at(-1)?.procurement?.phase === 'initial_invoice'");
  await providerTap('#tau-provider-invoice');
  await page.wait("reports.at(-1)?.procurement?.payment?.data?.lightning");
  await tap('#fixture-pay');
  await page.wait("reports.at(-1)?.poc_targets?.some(target => target.machine === 'machine-a')");
  await view('plan');

  await tap('#tau-step-credit-fold > summary');
  await tap('#tau-step-credit-fold details:has(#tau-poc-inference-form) > summary');
  await page.invoke(key => {
    document.querySelector('#tau-poc-key').value = key;
  }, serve.inference);
  await tap('#tau-poc-inference-form button');
  await page.wait("reports.at(-1)?.poc_configuration?.key_set");
  const start = '#tau-poc-targets button[data-m2-start]';
  await tap(start);
  await page.wait("reports.at(-1)?.tasks?.some(task => task.machine === 'machine-a')");
  assert.deepEqual(await page.evaluate('goalStarts[0]'), {machine: 'machine-a', goal: bundle});
  await tap('#tau-session-controls [data-end-session]');
  await page.wait("!reports.at(-1)?.sessions?.some(session => session.session_state !== 'ended')");

  await tap('.view-nav [data-go=home]');
  await tap('#m2-home-machines [data-machine-name="machine-a"]');
  await view('machines');
  assert.equal(await page.evaluate("document.querySelector('#m2-machine-name').textContent"), 'machine-a');
  await tap('[data-maintenance=health]');
  await view('plan');
  assert.match(await page.evaluate("document.querySelector('#m2-goal-text').textContent"), /only read-only commands/);
  await tap('.view-nav [data-go=machines]');
  await tap('[data-maintenance=repair]');
  await view('plan');
  const repair = await page.evaluate("document.querySelector('#m2-goal-text').textContent");
  assert.match(repair, /approve the exact change and any restart/);
  await tap(start);
  await page.wait("goalStarts.length === 2 && reports.at(-1)?.sessions?.some(session => session.session_state !== 'ended' && session.goal?.text === goalStarts[1].goal)");
  assert.deepEqual(await page.evaluate('goalStarts[1]'), {machine: 'machine-a', goal: repair});
  await tap('.view-nav [data-go=machines]');
  await tap('[data-maintenance=bundle]');
  await view('setup');
  assert(await page.evaluate("document.querySelector('#m2-customize').open && document.querySelector('#m2-selected-machine').textContent.includes('machine-a')"));
  assert.deepEqual(page.issues, [], 'no console, browser or uncaught page errors');
  console.log('PASS mobile navigation, theme, bundle dispatch and maintenance dispatch');
} finally {
  try {
    if (page) await page.close();
    if (serve) assert.equal((await stopServe(serve)).code, 130, 'fixture shutdown');
  } finally {
    for (const child of children) {
      if (child.exitCode === null && child.signalCode === null) {
        const exited = once(child, 'exit');
        child.kill('SIGTERM');
        await exited;
      }
    }
    await rm(scratch, {recursive: true, force: true});
  }
}
