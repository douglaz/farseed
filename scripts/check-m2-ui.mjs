import assert from 'node:assert/strict';
import {once} from 'node:events';
import {mkdtemp, rm} from 'node:fs/promises';
import {join} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {fileURLToPath} from 'node:url';
import {saveGuidedPoint, serveBrowserHarness} from './serve-browser.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const {CHROME, TMPDIR} = process.env;
assert(CHROME && TMPDIR, 'enter the web development shell with a temporary directory');
const scratch = await mkdtemp(join(TMPDIR, 'mobile-ui-'));
const children = new Set();
const {startServe, stopServe, browserFor} = serveBrowserHarness(root, scratch, children);
const passphrase = 'mobile test phrase';
let serve;
let page;

try {
  serve = await startServe(['--live-www', '--credit']);
  page = await browserFor(serve, join(scratch, 'profile'), {captureIssues: true});
  const {tap, screen, wait, evaluate, invoke} = page;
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
  await wait("reports.at(-1)?.store_state === 'none' && !document.querySelector('#tau-store').inert");
  await screen('vault-create');
  assert.equal(await evaluate('innerWidth'), 390);
  const theme = () => invoke(() => {
    const luminance = color => color.match(/\d+/g).slice(0, 3).reduce((sum, value, i) => {
      const channel = Number(value) / 255;
      return sum + [0.2126, 0.7152, 0.0722][i] * (channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4);
    }, 0);
    const root = getComputedStyle(document.documentElement);
    const button = getComputedStyle(document.getElementById('tau-create'));
    for (const style of [root, button]) {
      const pair = [luminance(style.color), luminance(style.backgroundColor)].sort((a, b) => a - b);
      if ((pair[1] + 0.05) / (pair[0] + 0.05) < 4.5) throw Error('Insufficient text contrast');
    }
    return root.colorScheme;
  });
  assert.equal(await theme(), 'dark');
  await tap('#m2-theme');
  await cdp('Page.reload');
  await wait("reports.at(-1)?.store_state === 'none' && !document.querySelector('#tau-store').inert");
  assert.equal(await theme(), 'light');
  await tap('#m2-theme');

  const enter = (selector, value) => invoke((selector, value) => {
    const field = document.querySelector(selector);
    field.value = value;
    field.dispatchEvent(new Event('input', {bubbles: true}));
  }, selector, value);
  const visible = selector => invoke(selector => document.querySelector(selector)?.checkVisibility() ?? false, selector);
  await enter('#tau-passphrase', passphrase);
  await enter('#tau-confirm', passphrase);
  await tap('#tau-create');
  await screen('vault-seed');
  assert.equal(await evaluate("document.querySelectorAll('#tau-seed-backup-words li').length"), 12);
  assert.equal(await visible('#tau-poc'), false);
  await tap('#tau-seed-backup-answer');
  await tap('#tau-seed-backup-skip');
  // A new vault opens on the AI gate; this check starts from the step-by-step screens.
  await screen('ai-gate');
  await tap('#v1-typed');
  await screen('home');
  await tap('#tau-lock');
  await screen('vault-unlock');
  assert.equal(await visible('#tau-poc'), false);
  await enter('#tau-passphrase', passphrase);
  await tap('#tau-unlock');
  await screen('ai-gate');
  await tap('#v1-typed');
  await screen('home');

  await tap('#m2-existing');
  await screen('pair-connect');
  await enter('#tau-poc-pairing-code', 'invalid pairing code');
  await tap('#m4-pair-next');
  assert.equal(await evaluate('document.body.dataset.screen'), 'pair-connect');
  assert.match(await evaluate("document.querySelector('#m2-pair-status').textContent"), /Check the pairing code/);
  await tap('#m4-back');

  await tap('#m2-new');
  await screen('rent-server');
  assert.equal(await visible('#tau-poc-target-form'), false);
  await wait("reports.at(-1)?.provider_catalogue && document.querySelector('#tau-provider-selection-form').checkVisibility()");
  await tap('#m4-edit-bundle');
  await tap('[name=bundle-tool][value=openclaw]');
  await enter('#m2-custom-goal', 'Keep the current service settings.');
  await tap('#m2-customize button[value=apply]');
  assert.match(await evaluate("document.querySelector('#m4-bundle-summary').textContent"), /Hermes and T3 Code \(default\) \+ 3 more tools/);
  await tap('#m4-offer-cards button:not(:disabled)');
  await invoke(() => {
    const image = document.querySelector('#tau-provider-image');
    image.value = [...image.options].find(option => option.value && !option.disabled).value;
    image.dispatchEvent(new Event('input', {bubbles: true}));
  });
  const providerTap = async selector => { await delay(1100); await tap(selector); };
  await providerTap('#tau-provider-selection-form button[type=submit]');
  await screen('rent-confirm');
  // ARC-36a: a one-machine rental asks no class question; the conservative default is stated.
  assert.equal(await evaluate("document.querySelector('#tau-provider-approval-form select, [name=provider-audience]')"), null);
  assert.equal(await evaluate("document.querySelector('#tau-provider-class-default').hidden"), false);
  await enter('#tau-provider-machine', 'machine-a');
  await tap('#tau-provider-approve-charge');
  await tap('#tau-provider-approve-access');
  await providerTap('#tau-provider-approval-form button[type=submit]');
  await screen('rent-pay');
  assert.equal(await visible('#tau-provider-approval-form'), false);
  await wait("reports.at(-1)?.procurement?.phase === 'initial_invoice'");
  assert(await visible('#tau-provider-progress .pay-amount'));
  assert.equal(await evaluate("document.querySelector('#tau-provider-progress details[data-billing-details]')?.open"), false);
  assert.equal(await evaluate("document.querySelector('#tau-status').textContent.includes('Harness failed')"), false);
  assert.equal(await evaluate("document.querySelector('#tau-step-machine-error').textContent"), '');
  await providerTap('#tau-provider-invoice');
  await wait("reports.at(-1)?.procurement?.payment?.data?.lightning");
  await screen('rent-pay');
  assert(await visible('#tau-provider-progress a[href^="lightning:"]'));
  assert.equal(await evaluate("document.querySelector('#tau-step-machine-error').textContent"), '');
  assert.equal(await evaluate("(() => { const qr = document.querySelector('#tau-provider-progress .invoice-qr'); return Boolean(qr?.checkVisibility() && qr.getBoundingClientRect().bottom <= innerHeight - 60); })()"), true);
  await tap('#fixture-pay');
  await screen('ai-credit');
  assert.equal(await evaluate("document.querySelector('#tau-credit-amount').value"), '1200');
  await tap('[name=credit-preset][value="2"]');
  assert.equal(await evaluate("document.querySelector('#tau-credit-amount').value"), '4000');
  assert.equal(await evaluate("document.querySelector('#m4-credit-estimate').textContent"), 'Invoice amount: 4,000 sats (about $2.00)');
  await tap('#tau-credit-invoice');
  await wait("document.querySelector('#tau-credit-invoices .invoice-qr')?.checkVisibility()");
  await screen('ai-credit');
  assert.equal(await visible('#m4-credit-presets'), false);
  await tap('#fixture-credit-pay');
  await wait("document.querySelector('#fixture-credit-pay-status').textContent.includes('recorded')");
  await invoke(() => {
    if (document.body.dataset.screen === 'ai-credit') document.querySelector('#tau-credit-check').click();
  });
  await screen('installing');
  assert.deepEqual(await saveGuidedPoint(page, 'machine-a'), ['hermes', 'claude-code', 'codex', 'antigravity', 't3code'], 'setup keeps the tools of the order');
  assert.equal(await evaluate('goalStarts.length'), 0, 'saving the restore point starts no work');
  const goal = await evaluate("document.querySelector('#m2-goal-text').textContent");
  assert.match(goal, /Hermes, Claude Code, Codex, Antigravity, T3 Code/);
  assert.match(goal, /Keep the current service settings/);
  assert.match(goal, /\b\d{8}T\d{6}Z-[0-9a-f]{8}\b/, 'the goal names the saved restore point');
  await tap('#m4-task-action button');
  await wait("reports.at(-1)?.tasks?.some(task => task.machine === 'machine-a')");
  assert.deepEqual(await evaluate('goalStarts[0]'), {machine: 'machine-a', goal});
  await tap('[data-requirements-decision=approve]');
  await screen('ready');
  // The fixture's scripted work is delivered but runs none of the tools' own checks, so the page must
  // not call the tools installed. check-m5-bundle.mjs covers a bundle whose checks do pass.
  assert.match(await evaluate("reports.at(-1).tasks.find(task => task.machine === 'machine-a').verdict"), /^Delivered \(/);
  assert.equal(await evaluate("document.querySelector('#ready-title').textContent"), 'Review machine-a’s verification checks');
  assert.equal(await evaluate("document.querySelector('#m4-verdict').textContent"), 'These checks reported no result: hermes --version, ' +
    'hermes config check, systemctl is-active hermes.service, claude --version, codex --version, agy --version, t3 --version, systemctl is-active t3code.service.');
  assert.equal(await visible('#m13-verdict-fold'), false);
  await tap('#m4-open-server');
  await screen('machine-detail');
  assert.match(await evaluate("document.querySelector('#m2-machine-latest').textContent"), /Latest check · Delivered/);
  await tap('#m2-task-logs summary');
  // The opened screen reads the credit again: the worker's own mark, through its real publication, ends the wait.
  const beforeOpening = await evaluate('reports.length');
  await tap('#m4-top-up');
  await screen('ai-credit');
  await wait(`reports.slice(${beforeOpening}).some(report => report?.credit_checked === true)`);
  assert.doesNotMatch(await evaluate("document.querySelector('#tau-credit-status').textContent"), /reading the current figure/);
  assert.equal(await visible('#m4-credit-continue'), false);
  assert.equal(await evaluate("document.querySelector('#m4-credit-note').textContent"), 'Add more credit below, or tap Back when finished.');
  await tap('[name=credit-preset][value="0.5"]');
  await tap('#tau-credit-invoice');
  await wait("document.querySelector('#tau-credit-invoices .invoice-qr')?.checkVisibility()");
  const beforeTopupStatus = await evaluate("document.querySelector('#fixture-credit-pay-status').textContent");
  await tap('#fixture-credit-pay');
  await wait(`document.querySelector('#fixture-credit-pay-status').textContent !== ${JSON.stringify(beforeTopupStatus)} && !document.querySelector('#fixture-credit-pay').disabled`);
  assert.match(await evaluate("document.querySelector('#fixture-credit-pay-status').textContent"), /recorded/);
  await invoke(() => {
    if (document.querySelector('#m4-credit-continue')?.hidden) document.querySelector('#tau-credit-check').click();
  });
  await wait("!document.querySelector('#m4-credit-continue').hidden");
  await screen('ai-credit');
  assert.equal(await evaluate("document.querySelector('#tau-credit-invoices details')?.open"), false);
  assert.equal(await evaluate("document.querySelector('#tau-credit-invoices details summary')?.textContent"), 'Earlier invoices (1)');
  assert.equal(await evaluate("document.querySelectorAll('#tau-credit-invoices [data-credit-invoice]').length"), 1);
  assert.equal(await evaluate("document.querySelector('#m4-credit-continue').textContent"), 'Done — back to server');
  assert.equal(await evaluate("Boolean(document.getElementById('m4-credit-continue').closest('.sticky-cta'))"), true);
  assert.equal(await evaluate("Boolean(document.getElementById('tau-credit-invoice').closest('.sticky-cta'))"), false);
  await tap('#m4-credit-continue');
  await screen('machine-detail');
  await tap('#m4-back');
  await screen('home');
  await tap('#m4-add');
  await screen('add-server');
  assert.deepEqual(page.issues, [], 'no console, CSP, browser or uncaught page errors');
  console.log('PASS linear mobile navigation, theme, purchase, bundle dispatch and delivery');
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
