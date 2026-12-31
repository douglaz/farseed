// The page's flows as a state machine, dark at 390x844 and light at 360x644 (or both at --viewport=WIDTHxHEIGHT). Each scenario
// opens a fresh page (the real HTML, CSS, boot.js and UI modules, with a stand-in worker) and
// drives it with synthetic worker reports and taps. Every transition is guarded: no console,
// uncaught or CSP error, no "Harness failed:", no horizontal overflow, text and controls at 4.5:1
// contrast or better, one sticky primary action at most, and a forward action or a way back.
// Usage: node scripts/check-m5-flows.mjs [--viewport=360x740] [scenario...] (web shell; offline, about a minute).
import assert from 'node:assert/strict';
import {mkdtemp, rm, writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {launchBrowser, pageSources, writePage} from './offline-page.mjs';
import {assertMobileLayout, screenProblems} from './serve-browser.mjs';
import {rentalKit, rentalScenarios, rentalSettings, settingsOf} from './rental-flows.mjs';

// ---------------------------------------------------------------------------------------------
// In-page helpers. These functions are serialized into the page and share its scope.
// ---------------------------------------------------------------------------------------------

function flowKit() {
  const q = selector => document.querySelector(selector);
  const visible = node => Boolean(node?.checkVisibility());
  const screen = () => document.body.dataset.screen;
  const log = [];
  const fail = message => { throw Error(`${message} [after: ${log.slice(-3).join(' > ')}]`); };
  const check = (ok, label) => { if (!ok) fail(label); };
  const delivered = 'Delivered (service and TCP checks only)';
  const expiry = () => Math.floor(Date.now() / 1000) + 600;

  // The guard after every transition.
  const describe = node => `${node.tagName.toLowerCase()}${node.id ? '#' + node.id : ''} "${node.textContent.trim().slice(0, 30)}"`;
  const guard = label => {
    log.push(label);
    const primaries = [...document.querySelectorAll('button.primary, .sticky-cta a[href^="lightning:"]')].filter(visible);
    check(primaries.length <= 1, `${label}: ${primaries.length} primary actions on ${screen()}: ${primaries.map(describe).join(', ')}`);
    const current = assertMobileLayout();
    check(document.documentElement.scrollWidth <= innerWidth, `${label}: horizontal overflow on ${current}`);
    // The fixed action bar leaves the last field or hint reachable: the page scrolls it clear.
    const bar = [...document.querySelectorAll('.sticky-cta')].find(visible);
    const last = [...document.querySelectorAll('main input, main textarea, main select, main .hint, main button')]
      .filter(node => visible(node) && !node.closest('.sticky-cta')).at(-1);
    if (bar && last) {
      const hidden = last.getBoundingClientRect().bottom + scrollY - (document.documentElement.scrollHeight - bar.getBoundingClientRect().height);
      check(hidden <= 0, `${label}: the sticky action covers ${describe(last)} by ${Math.round(hidden)}px on ${current}`);
    }
    const sticky = [...document.querySelectorAll('.sticky-cta button.primary, .sticky-cta a.primary')].filter(visible);
    check(sticky.length <= 1, `${label}: ${sticky.length} sticky primary actions on ${current}`);
    check(window.pageIssues.length === 0, `${label}: ${window.pageIssues.join('; ')}`);
    // A one-word button keeps its word on one line: a narrow row must not squeeze it to "Edi" / "t".
    // A word with no break opportunity (letters and digits only) is checked; "machine-a" may break at its hyphen.
    const broken = [...document.querySelectorAll('button')].filter(button => visible(button) && /^[\p{L}\p{N}]+$/u.test(button.textContent.trim())
      && (() => { const range = document.createRange(); range.selectNodeContents(button); return new Set([...range.getClientRects()].map(rect => Math.round(rect.top))).size > 1; })());
    check(broken.length === 0, `${label}: a one-word button wraps inside its word: ${broken.map(describe).join(', ')}`);
    // The header's server switcher stays one line; a long name is shortened, not wrapped.
    const toggle = document.querySelector('.switcher-toggle');
    if (toggle && visible(toggle)) {
      const range = document.createRange(); range.selectNodeContents(toggle);
      check(new Set([...range.getClientRects()].map(rect => Math.round(rect.top))).size === 1, `${label}: the server switcher wraps: ${toggle.textContent}`);
    }
    const problems = screenProblems();
    check(problems.length === 0, `${label}: ${problems.slice(0, 4).join(', ')}`);
    return current;
  };
  const expect = (name, label) => {
    const current = guard(label);
    check(current === name, `${label}: expected screen ${name}, found ${current}`);
  };
  const tap = (selector, label = `tap ${selector}`) => {
    const node = typeof selector === 'string' ? q(selector) : selector;
    check(visible(node) && !node.matches(':disabled') && !node.closest('[inert]'), `${label}: control unavailable on ${screen()}`);
    node.click();
  };
  // A vault opens on Home, or on the conversation when it holds AI credit: these flows start from
  // the step-by-step screens, one tap away.
  const typedEntry = (from, label) => {
    expect(from, label);
    tap('#v1-chat-typed', `${label}: open the step-by-step screens`);
    expect('home', `${label}: step-by-step screens`);
  };
  const tapText = (text, label) => tap([...document.querySelectorAll('button')].find(button => visible(button) && button.textContent === text), label ?? `tap "${text}"`);

  // Reports go through the page's real worker message path, to the worker it started last.
  const message = data => workers.at(-1).onmessage({data});
  const send = report => {
    if (report.state === 'unlocked') message({fleet_vault: report.vault ?? 'A'.repeat(22)});
    const {state, vault, ...rest} = structuredClone(report);
    message({store: {store_state: state, ...rest}});
  };
  // The locking worker acknowledges, the page starts the next one, and the vault reports locked.
  const relock = () => {
    for (const heard of workers.at(-1).heard) heard({data: {runtime_retired: true}});
    message({harness_ready: 'flows'});
    send({state: 'locked', seed_backup_stage: 'inactive', lifecycle_state: 'running', lifecycle_generation: '2'});
  };
  const settled = () => new Promise(resolve => setTimeout(resolve, 20));
  // Answers each vault read of a server's restore points: none saved, no rollback. Each is answered once.
  const pointsRead = new Set();
  const answerPoints = () => {
    for (const {machine, request, ask} of posted().map(item => (item?.request ?? item)?.restore_points).filter(Boolean)) {
      if (ask.kind !== 'view' || pointsRead.has(request)) continue;
      pointsRead.add(request);
      message({restore_points: {generation: '1', machine, request, view: {known: false, points: [], more: 0, free_kib: null, leftover: 0,
        interrupted: null, rollback: null, unsettled: null, relist: false}}});
    }
  };
  const pin = letter => 'SHA256:' + letter.repeat(43);
  const posted = () => window.postedToWorker;
  const base = () => ({holdings_stamp: 1, state: 'unlocked', seed_backup_stage: 'inactive', lifecycle_state: 'running', lifecycle_generation: '1',
    credit: {can_start: false}, poc_targets: [], tasks: [], sessions: []});
  const exec = (command, exit_status, stdout = '') => [`call-${command}`, {name: 'exec', arguments: {machine: 'machine-a', command}},
    {content: {exit_status, stdout, stderr: '', job: `job-${command}`}}];
  // A finished bundle install: both gateways verified running, the CLIs by their version checks.
  const bundleTask = (machine, id = `install-${machine}`, session = `session-${id}`) => ({
    id, machine, start_session: session, status: 'complete', verdict: delivered, findings: [],
    goal: 'Install and configure these selected tools on this machine: Hermes, OpenClaw, Claude Code, Codex, Antigravity.',
    requests: 4, steps: 9, limits: {requests: 100, steps: 200}, template: null, block_origins: {}, cycle_timings: [],
    read_plan: [{kind: 'running', service: {name: 'hermes'}}, {kind: 'running', service: {name: 'openclaw'}}, {kind: 'listeners'}],
    verification: [
      {command: "systemctl is-active -- 'hermes'.service", observation: {kind: 'running', value: true}},
      {command: "systemctl is-active -- 'openclaw'.service", observation: {kind: 'running', value: true}},
      {command: 'ss -H -n -l -t -u', observation: {kind: 'sockets', value: []}},
    ],
    completed: [exec('farseed-lab-install hermes openclaw claude-code codex antigravity', 0, 'installed'),
      exec('claude --version', 0, '2.0.14 (Claude Code)'), exec('codex --version', 0, 'codex-cli 0.46.0'),
      exec('agy --version', 1, '')].map(([id, tool, outcome]) => [id, {...tool, arguments: {...tool.arguments, machine}}, outcome]),
  });
  const session = (identity, machine, extra = {}) => ({identity, session_state: 'active', bound_set: [machine],
    goal: {text: 'Install and configure these selected tools on this machine: Hermes.', source: 'operator_session_goal_card'},
    standing_modes: [], ...extra});

  // Presses Back until home, refusing a press that keeps the screen or revisits one (a loop).
  const backToHome = label => {
    const seen = [screen()];
    for (let presses = 0; screen() !== 'home'; presses++) {
      check(presses < 8 && visible(q('#m4-back')), `${label}: no way back from ${screen()} (path ${seen.join(' > ')})`);
      tap('#m4-back', `${label}: back from ${screen()}`);
      guard(`${label}: back to ${screen()}`);
      check(!seen.includes(screen()), `${label}: Back loops to ${screen()} (path ${seen.join(' > ')})`);
      seen.push(screen());
    }
    return seen;
  };
  // A rented server handed over with written instructions: the AI does that setup, so credit comes first.
  const writtenHandover = report => {
    send({...report, poc_targets: [], procurement: {phase: 'payment_readiness', machine: 'rented-a', vm_id: 7, payment: {id: 8, vm_id: 7, is_paid: false,
      expires: new Date(Date.now() + 900000).toISOString(), amount: 100000, tax: 0, processing_fee: 0, currency: 'BTC', data: {lightning: 'lnbc1000synthetic'}}}});
    tap('[data-machine-name="rented-a"]');
    expect('rent-pay', 'the rental with written instructions waits for payment');
    q('#m2-custom-goal').value = 'Also set the time zone.';
    send(report);
  };
  // What the standard setup asks approval for.
  const port = (number, from) => ({proto: 'tcp', port: number, from});
  const needed = {
    setup: [{entry: {machine: 'rented-a', vendor: 'fixture', product: 'vm', region: 'r', cost: {amount: '1', unit: 'sat', period: 'month'}},
      family: 'f', index: 0, class: 'multi-tenant', class_provenance: 'harness_default'}],
    pending: machine => ({proposal: {kind: 'declaration', machine, declaration: {
      services: ['hermes', 'openclaw'].map(name => ({name, scope: {kind: 'system'}, lifecycle: 'enabled-at-boot'})),
      listeners: {inbound: [port(22, 'any'), port(8787, 'none'), port(18789, 'none')], outbound: []},
      key_material: {spendable: false, permitted: []}, drift_checks: [], required: [], default_credentials: 'none'}}}),
  };
  // An order up to its review: the sizes, the chosen one, and the worker's answer to it.
  const catalogue = {offers: {templates: [{id: 1, name: 'Small', region: {id: 1, name: 'Dublin'}, cpu: 2, memory: 4 * 1024 ** 3, disk_size: 20 * 1024 ** 3, cpu_arch: 'x86_64',
    cost_plan: {amount: 500, currency: 'EUR', interval_amount: 1, interval_type: 'month'}}]},
  images: [{id: 3, distribution: 'archlinux', flavour: 'server', version: '1', default_username: 'arch', encrypted: false}]};
  const order = () => {
    const report = {...base(), provider_configuration: {recorded: true}, provider_catalogue: catalogue};
    const selection = {offer: catalogue.offers.templates[0], image: catalogue.images[0], charge: {amount: 500, currency: 'EUR', interval_amount: 1, interval_type: 'month'}};
    return {report, selection, review: {...report, provider_selection_reviewed: true, procurement: {origin: 'https://provider.example', selection}}};
  };
  const openReview = () => {
    const {report, review} = order();
    send(report);
    expect('home', 'a new vault');
    tap('#m2-new');
    q('#tau-provider-image').value = '3';
    tap(q('#m4-offer-cards button'));
    tap('#tau-provider-selection-form button[type=submit]');
    send(review);
    q('#tau-provider-relay').value = 'wss://relay.example/';
    q('#tau-pass-mode').value = 'manual';
    q('#tau-pass-mode').dispatchEvent(new Event('change'));
  };
  const payControls = root => root.querySelectorAll('.invoice-qr, a[href^="lightning:"], [aria-label="Copy invoice"], [data-invoice-expires]').length
    + [...root.querySelectorAll('button')].filter(button => button.textContent === 'Copy').length;

  // The stand-in worker reports a loaded harness, as the real one does before any store.
  message({harness_ready: 'flows'});
  return {q, visible, screen, check, fail, guard, expect, typedEntry, tap, tapText, send, message, posted, base, bundleTask, session, exec,
    backToHome, writtenHandover, needed, order, openReview, payControls, delivered, expiry, log, relock, settled, answerPoints, pin};
}

// Each scenario receives the kit; it runs in the page after the boot code.
const scenarios = {
  // The first visit: the welcome before any vault, while the engine still loads or after, and only then.
  welcome({q, send, base, expect, check, tap, visible, posted}) {
    const none = {state: 'none', seed_backup_stage: 'inactive', lifecycle_state: 'running', lifecycle_generation: '1'};
    send({state: 'starting'});
    check(document.body.dataset.screen === 'vault-unlock', 'an unknown browser waits for the engine');
    workspace.noVault();
    expect('welcome', 'no vault in the browser, engine loading');
    check(visible(q('#welcome-start')) && visible(q('#welcome-restore')) && !visible(q('#tau-loading')), 'the welcome offers both ways on while loading');
    // A load that stopped shows its message and Retry here too.
    const loading = q('#tau-loading').hidden;
    q('#tau-loading').hidden = q('#m10-load-retry').hidden = false;
    check(visible(q('#tau-loading')) && visible(q('#m10-load-retry')), 'a stalled load offers Retry on the welcome');
    q('#m10-load-retry').hidden = true;
    check(!visible(q('#tau-loading')), 'an ordinary load stays behind the welcome');
    q('#tau-loading').hidden = loading;
    const words = q('#welcome').textContent;
    check(['What it costs', 'Free and open source', 'cannot be refunded', 'preview', 'a relay you run'].every(text => words.includes(text)), 'costs and limits are said first');
    const security = q('#welcome-security');
    check(!security.open, 'the security notes start closed');
    security.open = true;
    expect('welcome', 'security notes open');
    check(['without one, anyone', '12 recovery words', 'do not come back', 'as administrator', 'disk wipes', 'in memory indefinitely', 'without asking again', 'Lock pauses', 'End stops', 'which key reaches which server']
      .every(text => security.textContent.includes(text)), 'the security notes keep every caveat');
    tap('#welcome-restore');
    send({state: 'in-use'});
    check(document.body.dataset.screen === 'vault-unlock' && !visible(q('#welcome')), 'leaving early waits for the engine');
    send(none);
    expect('vault-create', 'restore chosen before the engine was ready');
    check(q('#vault-title').textContent === 'Restore your vault', 'the early choice of restore is kept');
    send({...base(), state: 'locked'});
    expect('vault-unlock', 'a vault exists');
    workspace.noVault();
    expect('vault-unlock', 'a late answer never covers a vault');
    check(posted().every(sent => !sent.request?.restore && !sent.request?.create), 'the welcome sends nothing');
  },

  // Vault creation, the seed backup ceremony and the empty home screen; CNF-82's help and warnings.
  vault({q, send, base, expect, check, tap, visible}) {
    send({state: 'none', seed_backup_stage: 'inactive', lifecycle_state: 'running', lifecycle_generation: '1'});
    expect('welcome', 'no vault');
    tap('#welcome-start');
    expect('vault-create', 'get started');
    const help = q('#tau-create-help').textContent;
    check(help.includes('16 characters or more') && help.includes('password manager') && help.includes('leave it empty'), 'CNF-82 help copy');
    const warning = q('#tau-passphrase-warning');
    const type = value => { q('#tau-passphrase').value = value; q('#tau-passphrase').dispatchEvent(new Event('input', {bubbles: true})); };
    type('fifteen chars!!');
    check(visible(warning) && warning.textContent.includes('shorter than 16 characters'), 'short passphrase warning');
    type('');
    check(visible(warning) && warning.textContent.includes('With no passphrase'), 'empty passphrase warning');
    expect('vault-create', 'warnings shown');
    send({...base(), seed_backup_stage: 'showing_words', seed_backup_owed: true});
    expect('vault-seed', 'seed words');
    send({...base(), seed_backup_stage: 'answering', seed_backup_owed: true});
    expect('vault-seed', 'seed check');
    send(base());
    expect('home', 'vault open');
    check(visible(q('#m4-empty-hero')) && visible(q('#m2-new')) && visible(q('#m2-existing')), 'an empty home offers both paths');
    check(q('#m4-empty-hero').textContent.includes('No AI account or credit is needed') && visible(q('#v1-open-ai')), 'no AI is asked for first, and one is a tap away');
    tap('#v1-open-ai');
    expect('ai-gate', 'the AI only when asked for');
    tap('#v1-typed');
    send({...base(), state: 'locked'});
    expect('vault-unlock', 'locked');
    send(base());
    expect('home', 'unlocked again');
    tap('#m2-theme');
    const theme = document.documentElement.dataset.theme ?? 'dark';
    expect('home', `theme switched to ${theme}`);
    tap('#m2-theme');
    expect('home', 'theme switched back');
  },

  // Renting: the purchase invoice, its countdown and expiry, the handoff into AI credit.
  rent({q, send, base, expect, check, tap, payControls, backToHome}) {
    const report = base();
    send(report);
    expect('home', 'home');
    tap('#m2-new');
    expect('rent-server', 'rent chosen');
    backToHome('rent server');
    // After issuance the purchase waits for payment with its saved invoice.
    const invoice = seconds => ({phase: 'payment_readiness', machine: 'rented-a', vm_id: 7, payment: {id: 8, vm_id: 7, is_paid: false,
      expires: new Date(Date.now() + seconds * 1000).toISOString(), amount: 100000, tax: 0, processing_fee: 0, currency: 'BTC',
      data: {lightning: 'lnbc1000synthetic'}}});
    send({...report, procurement: invoice(900)});
    tap('[data-machine-name="rented-a"]');
    expect('rent-pay', 'purchase invoice');
    const progress = q('#tau-provider-progress');
    check(progress.querySelector('a[href^="lightning:"]') && progress.querySelector('[data-invoice-expires]')?.textContent.includes('minutes left'),
      'invoice-expiry-display: wallet link and countdown');
    send({...report, procurement: invoice(-60)});
    expect('rent-pay', 'purchase invoice expired');
    check(progress.innerText.includes('Invoice expired') && payControls(progress) === 0, 'an expired purchase invoice has no pay controls');
    send({...report, procurement: {phase: 'handed_off', machine: 'rented-a'}, poc_targets: [{machine: 'rented-a', host: '192.0.2.10', port: 22, user: 'arch', pin: 'SHA256:' + 'A'.repeat(43)}]});
    expect('installing', 'a handed-off purchase continues to the standard setup, with no credit step');
    backToHome('standard setup');
    tap('[data-machine-name="rented-a"]');
    expect('machine-detail', 'purchased machine');
    tap('#m2-continue');
    expect('installing', 'purchased machine resumes at the standard setup');
  },

  // A server the provider no longer sells: the review says so, sends no order and keeps the relay, and Back leads to the sizes.
  goneSize({q, order, openReview, expect, check, tap, message, send, posted, visible}) {
    const why = 'This server is no longer for sale, so it was not ordered.';
    const approvals = () => posted().map(item => item.request?.provider_request).filter(item => item?.action === 'approve');
    openReview();
    check(visible(q('#tau-provider-selection-view')), 'the review shows its server');
    for (const id of ['charge', 'access']) q('#tau-provider-approve-' + id).checked = true;
    tap('#tau-provider-order');
    const sent = approvals().length;
    send({...order().report, provider_catalogue: undefined, procurement: {origin: 'https://provider.example', selection: null}, page_error_step: 'machine', error: why});
    message({provider_reply: approvals().at(-1).request, provider_read: false});
    expect('rent-confirm', 'the server is gone');
    check(visible(q('#tau-step-machine-error')) && q('#tau-step-machine-error').textContent === why, 'the reason is shown');
    q('#tau-provider-order').click();
    check(sent === 1 && approvals().length === sent && q('#tau-provider-order').disabled, 'no order can be sent');
    check(visible(q('#tau-pass-mode')) && !visible(q('#tau-provider-selection-view')), 'the relay stays, without an empty card');
    tap('#m4-back');
    expect('rent-server', 'back at the sizes');
  },

  // The first rental from the size to the paid invoice, with the relay pass bought on the way.
  async firstRental({q, send, order, expect, check, tap, message, posted, visible}) {
    const relay = 'wss://relay.example/', {report, selection, review} = order();
    const step = () => q('#tau-step-machine-status').textContent;
    const orders = () => posted().map(item => item.request?.provider_request).filter(item => item?.action === 'approve');
    const passes = () => posted().map(item => item.relay_pass ?? item.request?.relay_pass).filter(Boolean);
    const answer = value => message({relay_pass: {id: passes().at(-1).id, generation: '1', value}});
    send(report);
    expect('home', 'a new vault');
    tap('#m2-new');
    expect('rent-server', 'sizes');
    check(step() === 'Choose a system and a size.', `the size screen has its own heading: ${step()}`);
    q('#tau-provider-image').value = '3';
    tap('#tau-provider-selection-form button[type=submit]');
    check(q('#tau-provider-size-missing').innerText === 'Choose a server size first.', 'Continue without a size names the size');
    tap(q('#m4-offer-cards button'));
    check(q('#tau-provider-size-missing').textContent === '', 'a chosen size clears the message');
    tap('#tau-provider-selection-form button[type=submit]');
    send(review);
    expect('rent-confirm', 'review');
    check(step().startsWith('Check your order.'), `the review has its own heading: ${step()}`);

    // The pass is paid in another app: on return the page asks the relay only once the worker listens again.
    q('#tau-provider-relay').value = relay;
    q('#tau-pass-mode').value = 'direct';
    q('#tau-pass-mode').dispatchEvent(new Event('change'));
    const terms = {operator: 'Example relay', price_sat: 100, length_secs: 86400, max_destinations: 4};
    const price = () => q('#tau-provider-selection-view dl').lastChild.textContent;
    check(price() === '5.00 EUR per month for the server. Whether it needs a new relay pass is not known yet.', `a pass whose price is not known yet: ${price()}`);
    answer({status: 'none', terms});
    check(price() === '5.00 EUR per month for the server, plus 100 sats for 1 day of relay access. You pay them separately.', `both first payments: ${price()}`);
    check(q('#tau-provider-selection-view').innerText.includes('The provider may add tax'), 'the price names what can come on top');
    // What the relay is stands before its price; its limits are one press away, whatever the pass is.
    const about = q('#tau-relay-limits'), seen = () => q('#tau-relay-access').innerText;
    const explained = when => {
      const text = seen();
      check(text.includes('This page cannot reach a server by itself, so the relay you choose passes the connection on.') && text.includes('Best effort, no uptime guarantee.')
        && text.indexOf('cannot reach a server') < text.indexOf(q('#tau-pass-text').textContent), `${when}: the relay is explained before its offer: ${text}`);
      check(text.includes('Ordering authorizes this pass'), `${when}: what ordering approves is in sight`);
      check(!about.open && !visible(q('#tau-pass-operator')), `${when}: the limits are folded`);
      tap(about.querySelector('summary'));
      check(['wss://relay.example/ sees which key reaches which servers and when. Best effort only.', 'covers SSH over IPv4 (TCP/22)'].every(part => seen().includes(part)), `${when}: the fold holds the limits: ${seen()}`);
      tap(about.querySelector('summary'));
    };
    explained('without a pass');
    // Without its pass the order button leads to it, also with nothing ticked, and sends and ticks nothing.
    const order1 = q('#tau-provider-order'), sent = posted().length;
    for (const ticked of [false, true]) {
      for (const id of ['charge', 'access']) q('#tau-provider-approve-' + id).checked = ticked;
      scrollTo(0, document.documentElement.scrollHeight);
      check(!order1.disabled && order1.textContent === 'Buy the relay pass first', `the order names its first step: ${order1.textContent}`);
      tap(order1);
      const buy = q('#tau-pass-buy').getBoundingClientRect();
      check(buy.top > 0 && buy.bottom < innerHeight - 70, `the pass is in sight: ${buy.top}`);
      check(document.activeElement === q('#tau-pass-text'), `the focus is above the buying button, not on it: ${document.activeElement.id}`);
      check(posted().length === sent && ['charge', 'access'].every(id => q('#tau-provider-approve-' + id).checked === ticked), 'the press sends and ticks nothing');
    }
    for (const id of ['charge', 'access']) q('#tau-provider-approve-' + id).checked = false;
    // While another relay is typed, the button does not lead to a pass that is gone.
    const field = q('#tau-provider-relay');
    field.value = 'wss://other.exam';
    field.dispatchEvent(new Event('input', {bubbles: true}));
    check(!visible(q('#tau-pass-buy')) && order1.textContent === 'Order server', `a changed relay address has no pass to lead to: ${order1.textContent}`);
    field.value = relay;
    field.dispatchEvent(new Event('change'));
    answer({status: 'none', terms});
    check(order1.textContent === 'Buy the relay pass first', 'the relay that sells a pass is back');
    // The server's offer is read again first: a pass is bought only while it still stands.
    const reads = () => posted().map(item => item.request?.provider_request).filter(item => item?.action === 'select');
    const quotes = passes().length;
    tap('#tau-pass-buy');
    const first = reads().at(-1).request;
    send({...report, procurement: {origin: 'https://provider.example'}, page_error_step: 'machine', error: 'This server is no longer for sale, so it was not ordered.'});
    message({provider_reply: first, provider_read: false});
    check(passes().length === quotes && q('#tau-pass-text').textContent.startsWith('The provider did not confirm that this server is still for sale.'),
      `a server that is gone sells no pass: ${q('#tau-pass-text').textContent}`);
    const boxes = ['#tau-provider-approve-charge', '#tau-provider-approve-access'].map(q);
    send(review);
    for (const box of boxes) box.checked = true;
    send({...review, procurement: {...review.procurement,
      review_scope: {origin: review.procurement.origin, vendor: 'fixture'}}});
    check(boxes.every(box => !box.checked), 'a different provider scope clears both approvals');
    const press = changed => {
      const before = reads().length;
      tap('#tau-pass-buy');
      check(reads().length === before + 1 && passes().length === quotes, 'the pass waits for the answer');
      check(q('#tau-provider-order').disabled && q('#tau-provider-order').textContent === 'Checking the server…', 'Order server waits too');
      const {request} = reads().at(-1);
      // As from the worker, the answer carries no list of sizes.
      send({...review, provider_catalogue: undefined, provider_selection_reviewed: request, procurement: {...review.procurement, selection: {...selection, ...changed}}});
      message({provider_reply: request, provider_read: true});
    };
    send(review);
    for (const box of boxes) box.checked = true;
    press({charge: {amount: 600, currency: 'EUR'}});
    check(passes().length === quotes && boxes.every(box => !box.checked) && q('#tau-pass-text').textContent.startsWith('An offer changed.'), 'a new price sells no pass');
    send(review);
    for (const box of boxes) box.checked = true;
    press({image: {...selection.image, popularity: 12}});
    check(boxes.every(box => box.checked), 'an image statistic takes no approval back');
    check(passes().length === quotes + 1 && passes().at(-1).request.op === 'buy', 'a server still for sale sells its pass');
    check(q('#tau-provider-order').disabled && q('#tau-provider-order').textContent === 'Waiting for the relay invoice…',
      `Order server waits for the invoice: ${q('#tau-provider-order').textContent}`);
    answer({status: 'pending', invoice: 'lnbc1fixture', terms});
    const pass = q('#tau-pass-text'), button = q('#tau-provider-order');
    const waits = label => check(button.disabled && button.textContent === 'Checking the relay…', `${label}: Order server waits for the check of the relay: ${button.textContent}`);
    const unpaid = () => button.disabled && button.textContent === 'Pay for the relay pass first';
    check(unpaid(), `Order server waits for the open invoice and says so: ${button.textContent}`);
    explained('with an open invoice');
    q('#tau-pass-mode').value = 'manual';
    q('#tau-pass-mode').dispatchEvent(new Event('change'));
    check(!button.disabled && button.textContent === 'Order server', 'a relay without a pass does not wait for the invoice');
    check(seen().includes('so your relay passes the connection on.') && !seen().includes('Best effort'), `an own relay is explained: ${seen()}`);
    q('#tau-pass-mode').value = 'direct';
    q('#tau-pass-mode').dispatchEvent(new Event('change'));
    answer({status: 'pending', invoice: 'lnbc1fixture', terms});
    check(unpaid(), 'back at the relay with the open invoice, it waits again');
    const show = hidden => { Object.defineProperty(document, 'hidden', {configurable: true, value: hidden}); document.dispatchEvent(new Event('visibilitychange')); };
    show(true);
    const asked = passes().length;
    show(false);
    check(passes().length === asked, 'nothing is asked before the worker reports: it would drop the question');
    waits('on return');
    send(review);
    check(passes().length > asked && pass.textContent.startsWith('Checking whether the relay has your payment'), `the return checks the payment: ${pass.textContent}`);
    answer({status: 'unavailable'});
    check(!/offline/.test(pass.textContent), 'one unanswered check blames nobody');
    waits('after one unanswered check');
    // The page asks again by itself, for the invoice that was open before.
    for (let tries = 0, before = passes().length; passes().length === before; tries++) {
      check(tries < 100, 'the relay is asked again');
      await new Promise(resolve => setTimeout(resolve, 50));
    }
    waits('while the relay is asked again');
    answer({status: 'active', remaining: 3, expires: Date.now() / 1000 + 30 * 86400});
    check(pass.textContent.startsWith('Payment received. Your relay pass is paid and active'), `the paid pass is confirmed in words: ${pass.textContent}`);
    check(!button.disabled && button.textContent === 'Order server', 'the button comes back by itself');
    explained('with a pass');
    check(price().endsWith('so no new pass is needed.'), `a pass with room is not bought again: ${price()}`);
    // The saved paid relay typed as an own one is ordered over the paid route.
    send({...review, provider_configuration: {recorded: true, paid_relay: relay}});
    q('#tau-pass-mode').value = 'manual';
    q('#tau-pass-mode').dispatchEvent(new Event('change'));
    check(price().endsWith('is not known yet.'), `the saved paid relay as an own relay: ${price()}`);
    q('#tau-pass-mode').value = 'direct';
    q('#tau-pass-mode').dispatchEvent(new Event('change'));
    answer({status: 'active', remaining: 3, expires: Date.now() / 1000 + 30 * 86400});
    send(review);

    q('#tau-provider-machine').value = 'rented-a';
    for (const box of ['#tau-provider-approve-charge', '#tau-provider-approve-access']) q(box).checked = true;
    tap(button);
    check(button.disabled && button.textContent === 'Placing your order…' && visible(q('#tau-provider-ordering')), 'the order shows at once that it is being placed');
    button.click();
    q('#tau-provider-approval-form').requestSubmit();
    check(orders().length === 1, `one order is sent: ${orders().length}`);
    const paidRelay = {recorded: true, paid_relay: relay, paid_relay_servers: ['rented-a']};
    const paid = {phase: 'payment_readiness', machine: 'rented-a', vm_id: 7, relay, public_keys: {relay_pubkey: 'ab'.repeat(32)}, origin: 'https://provider.example', selection, paid_at: Math.floor(Date.now() / 1000),
      payment: {id: 8, vm_id: 7, is_paid: true, expires: new Date(Date.now() + 900000).toISOString(), amount: 100000, tax: 0, currency: 'BTC', data: {lightning: 'lnbc1000synthetic'}}};
    send({...report, provider_configuration: paidRelay, procurement: paid, page_error_step: 'machine', error: 'Waiting for provider boot readiness; unknown state is not ready. Refresh later.',
      readiness: {kind: 'starting', checked_at: null, inactive: null, expired: false}});
    expect('rent-pay', 'paid');
    check(q('#tau-step-machine-error').textContent === '', 'a normal wait after paying is no error');
    const progress = () => q('#tau-provider-progress').textContent;
    check(progress().includes('Your relay pass covers this server') && !/relay operator to enroll/.test(progress()), 'an active pass asks for no enrolled key');
    send({...report, procurement: {...paid, relay: 'wss://own.example/'}});
    check(/relay operator to enroll/.test(progress()), 'a relay that needs its key keeps the text');
    // While the server before is being registered, it may take the pass's last place.
    send({...review, provider_configuration: paidRelay, procurement: {...review.procurement, phase: 'handed_off', machine: 'rented-a', relay, target: {profile: 'paid-v2'}}});
    check(passes().some(item => item.request.op === 'record'), 'the server before is being registered');
    q('#tau-pass-mode').dispatchEvent(new Event('change'));
    answer({status: 'active', remaining: 1, expires: Date.now() / 1000 + 30 * 86400});
    check(button.disabled && pass.textContent.includes('1 destinations left') && price().endsWith('is not known yet.'), `no place is promised before that: ${price()}`);
  },

  // A pass that ends within a week can be renewed from Home and from the review of an order.
  renewOnReview({q, send, order, openReview, expect, check, message, posted, visible}) {
    const relay = 'wss://relay.example/', {review} = order();
    openReview();
    const report = {...review, provider_configuration: {recorded: true, paid_relay: relay, paid_relay_servers: ['srv-1']}};
    send(report);
    for (const {id, request} of posted().map(item => item.relay_pass ?? item.request?.relay_pass).filter(item => item?.request.op === 'status')) {
      message({relay_pass: {id, generation: '1', value: {status: 'active', remaining: 2, expires: Date.now() / 1000 + 86400, url: request.url}}});
    }
    expect('rent-confirm', 'the review with a pass that ends soon');
    check(visible(q('#tau-pass-renew')), 'the review offers the renewal');
    q('#m4-back').click();
    q('#m4-back').click();
    expect('home', 'home with a pass that ends soon');
    check(visible(q('#tau-pass-renew')), 'home offers the renewal');
  },

  // A quote answers the choice it was asked for. A newer choice stays, and its own quote opens the review.
  lateQuote({q, send, order, expect, check, tap, posted, visible}) {
    const {report, review} = order(), [small] = report.provider_catalogue.offers.templates;
    const both = {...report, provider_catalogue: {...report.provider_catalogue, offers: {templates: [small, {...small, id: 2, name: 'Large', cpu: 4}]}}};
    const asked = () => posted().map(item => item.request?.provider_request).filter(item => item?.action === 'select');
    const answer = ({request}) => send({...both, procurement: review.procurement, provider_selection_reviewed: request ?? true});
    const cards = () => [...q('#m4-offer-cards').querySelectorAll('button')];
    const submit = () => tap('#tau-provider-selection-form button[type=submit]');
    send(both);
    expect('home', 'a new vault');
    tap('#m2-new');
    q('#tau-provider-image').value = '3';
    tap(cards()[0]);
    submit();
    tap(cards()[1]);
    answer(asked()[0]);
    expect('rent-server', 'a quote for the earlier size');
    check(q('#tau-provider-offer').value === 'fixed:2' && cards()[1].getAttribute('aria-pressed') === 'true', 'the newer size stays chosen');
    check(q('#tau-provider-size-missing').textContent === 'You changed your choice. Press Continue for its price.', 'the page says what to press');
    submit();
    check(asked().length === 2 && asked()[1].choice.offer_id === 2, 'Continue asks for the newer size');
    answer(asked()[0]);
    expect('rent-server', 'the earlier quote once more');
    answer(asked()[1]);
    expect('rent-confirm', 'the quote for the newer size');
    check(!q('#tau-provider-approve-charge').disabled && !visible(q('#tau-provider-size-missing')), 'the review can be approved');
  },

  // The first reply of an AI turns it on. It changes the screen only while an AI screen is open.
  async lateFirstReply({q, send, base, expect, check, tap, posted, message, relock, settled}) {
    const credit = {...base(), credit: {account: true, can_start: true, selected: true, invoices: []}};
    const reply = value => message({conversation: {request: posted().map(item => item?.conversation ?? item?.request?.conversation).filter(Boolean).at(-1).request, ...value}});
    const ok = {ok: {speak: 'Fine.', proposed_action: null, card_payload: null}, source: 'credit'};
    for (const [late, name] of [[{lost: true, error: 'down'}, 'a failed first reply'], [ok, 'a first reply']]) {
      send(credit);
      expect('ai-chat', 'the chat starts its first turn');
      tap('#v1-chat-typed');
      tap('#m4-vault-options summary');
      reply(late);
      await settled();
      expect('home', `${name} leaves the opened screen`);
      relock();
    }
    send(credit);
    expect('ai-chat', 'the chat again');
    reply({lost: true, error: 'down'});
    await settled();
    expect('ai-gate', 'a failed first reply on the chat shows the AI screen');
    check(q('#v1-gate').textContent.includes('Your AI isn’t answering'), 'with its reason');
  },

  // A press that brings changed terms back in place of the invoice says so, for that order only.
  changedPrice({q, send, order, openReview, check}) {
    openReview();
    const {report: {provider_catalogue: sizes, ...report}, review} = order();
    const send1 = (index, terms) => send({...report, procurement: {...review.procurement, machine: 'rented-a', relay: 'wss://relay.example/', phase: 'initial_invoice',
      vm_id: index, identity: {index}, billing: {vm_id: index, terms: {amount: 1000100, tax: 0, processing_fee: 0, currency: 'BTC', time: 2592000, ...terms}}}});
    const said = () => /The provider changed [^]*?accept this\./.exec(q('#tau-provider-progress').textContent)?.[0];
    send1(1);
    check(!said(), 'nothing is claimed before a press');
    q('#tau-provider-invoice').click();
    send1(1);
    check(!said(), 'nothing is claimed while the terms are the same');
    send1(1, {amount: 2000000});
    check(said()?.startsWith('The provider changed the price from 1,001 sat to 2,000 sat. Nothing is charged yet'), 'both prices are named: ' + said());
    send1(1, {amount: 1000200});
    check(said()?.includes('from 1,001 sat (1000100 millisats) to 1,001 sat (1000200 millisats)'), 'a change below one sat is visible: ' + said());
    send1(1, {time: 2678400});
    check(said()?.startsWith('The provider changed the terms of this price. Nothing is charged yet'), 'other changed terms are named: ' + said());
    send1(2, {amount: 2000000});
    check(!said(), 'a later order with the same name starts without a claim');
  },

  // Sizes paid for a year at once come last, fixed and custom ones.
  yearlyLast({q, send, order, check, tap, expect}) {
    const {report} = order(), [small] = report.provider_catalogue.offers.templates;
    const custom = (id, interval_type) => ({id, name: 'Custom ' + interval_type, region: small.region, min_cpu: 1, max_cpu: 8, min_memory: 2 ** 30, max_memory: 2 ** 34,
      disks: [{min_disk: 10 * 2 ** 30, max_disk: 200 * 2 ** 30, disk_type: 'ssd', disk_interface: 'pcie'}], interval_amount: 1, interval_type});
    send({...report, provider_catalogue: {...report.provider_catalogue, offers: {
      templates: [{...small, id: 2, name: 'Yearly', cost_plan: {...small.cost_plan, interval_type: 'year'}}, small],
      custom_template: [custom(8, 'year'), custom(7, 'month')]}}});
    expect('home', 'a new vault');
    tap('#m2-new');
    const kinds = [...q('#tau-provider-offer').options].map(option => option.value).filter(Boolean).map(value => /^(fixed:2|custom:8)/.test(value) ? 'year' : 'month');
    check(kinds.includes('month') && kinds.filter(kind => kind === 'year').length >= 2 && kinds.indexOf('year') > kinds.lastIndexOf('month'), 'yearly sizes come last: ' + kinds);
    check(q('#m4-offer-cards').querySelectorAll('button').length === kinds.length, 'each has its card');
    // The review names a ready size as its card does, and the provider's own name only in the details.
    const offer = {...custom(7, 'month'), name: 'main_2026', transfer: {min: 1000, max: 9000, default: 1000}}, [{resources}] = readySizes(offer);
    const review = (offers, more, interval_type = 'month') => {
      send({...report, provider_catalogue: {...report.provider_catalogue, offers: {templates: [], custom_template: offers}},
        procurement: {origin: 'https://provider.example', selection: {offer, image: report.provider_catalogue.images[0], charge: {amount: 1080, currency: 'EUR', interval_amount: 1, interval_type}, resources: {...resources, ...more}}}});
      return q('#tau-provider-selection-view dd').textContent;
    };
    check(review([offer]).startsWith(`Small · ${small.region.name} · `) && q('#tau-provider-selection-view details').textContent.includes('main_2026'), `the size by its name: ${review([offer])}`);
    check(review([offer, custom(9, 'month')]).startsWith('Small · main_2026 · '), 'two offers in one region are told apart');
    check(review([offer], {transfer_gb: 2000}).startsWith('Custom size · '), 'a size with another transfer allowance is no ready size');
    review([offer], {}, 'year');
    check(q('#tau-provider-selection-view dl').lastChild.textContent.startsWith('10.80 EUR per year for the server'), 'a yearly price reads as one');
  },

  // One rule for the three order buttons: off until the answer to that request, an error, a changed
  // purchase, or a minute after which the saved purchase is read again.
  orderButtons({q, send, order, openReview, expect, check, tap, message, posted, visible}) {
    const limits = [], later = window.setTimeout;
    window.setTimeout = (run, ms, ...rest) => ms === 60000 ? limits.push(run) : later(run, ms, ...rest);
    openReview();
    for (const box of ['charge', 'access']) q('#tau-provider-approve-' + box).checked = true;
    // A redraw carries the saved purchase, not the sizes again.
    const {report: {provider_catalogue: sizes, ...report}, review: {provider_catalogue: same, ...review}} = order();
    const saved = {...review.procurement, machine: 'rented-a', relay: 'wss://relay.example/'};
    const billing = {terms: {amount: 100000, tax: 0, processing_fee: 0, currency: 'BTC', time: 2592000}};
    const at = procurement => ({...report, procurement});
    for (const [selector, action, shown, line] of [
      ['#tau-provider-order', 'approve', review, '#tau-provider-unanswered'],
      ['#tau-provider-resume', 'resume', at({...saved, phase: 'approved'}), '#tau-provider-unanswered-pay'],
      ['#tau-provider-invoice', 'initial_invoice', at({...saved, phase: 'initial_invoice', vm_id: 7, billing}), '#tau-provider-unanswered-pay'],
    ]) {
      const button = q(selector);
      const sent = kind => posted().map(item => item.request?.provider_request).filter(item => item?.action === kind);
      const off = label => check(button.disabled, `${action}: off ${label}`);
      const press = label => { check(visible(button) && !button.disabled, `${action}: on ${label}`); button.click(); off('from the press'); };
      send(shown);
      press('at first');
      send(shown);
      off('through a redraw while the request runs');
      message({provider_reply: sent(action).at(-1).request});
      press('after the answer');
      send({...shown, error: 'The provider refused.', page_error_step: 'machine'});
      send(shown);
      press('after an error');
      const reads = sent('read').length, count = sent(action).length;
      check(limits.length > 0, `${action}: a lost answer has a limit`);
      limits.at(-1)();
      check(sent('read').length === reads + 1 && !visible(q(line)), `${action}: the saved purchase is read again first`);
      off('until it is read');
      send(shown);
      off('until that read is answered');
      window.setTimeout = (run, ms, ...rest) => ms === 60000 || ms === 5000 ? limits.push(run) : later(run, ms, ...rest);
      send({...shown, error: 'The vault could not be read.', page_error_step: 'machine'});
      message({provider_reply: sent('read').at(-1).request, provider_read: false});
      off('after a read that failed');
      check(!visible(q(line)), `${action}: a failed read is not called one`);
      limits.at(-1)();
      check(sent('read').length === reads + 2, `${action}: the read is tried again`);
      window.setTimeout = (run, ms, ...rest) => ms === 60000 ? limits.push(run) : later(run, ms, ...rest);
      send(shown);
      message({provider_reply: sent('read').at(-1).request, provider_read: true});
      check(visible(q(line)) && q(line).textContent.includes('read again'), `${action}: the button returns with a sentence`);
      expect(action === 'approve' ? 'rent-confirm' : 'rent-pay', `${action}: no answer`);
      check(sent(action).length === count, `${action}: nothing is sent twice by itself`);
      press('after the saved purchase was read');
      check(!visible(q(line)), `${action}: a new press clears the sentence`);
      message({provider_reply: sent(action).at(-2).request});
      off('when an earlier request is answered late');
      send(at({...saved, phase: 'registered'}));
      check(!q('#tau-provider-resume').disabled, `${action}: a changed purchase ends the wait`);
    }
  },

  // What the user asks in the chat becomes the suggested goal, editable, for the server it leads to.
  chatRequest({q, send, base, expect, check, tap, posted, message, backToHome, visible, pin}) {
    const saved = {machine: 'paired-a', host: 'a.lan', port: 22, user: 'farseed', pin: pin('A')};
    const report = {...base(), poc_configuration: {key_set: true, configuration: {endpoint: 'https://ai.example/v1/chat/completions', model: 'm'}},
      poc_targets: [saved]};
    send(report);
    expect('ai-chat', 'own AI opens the conversation');
    const turns = () => posted().map(item => item?.conversation ?? item?.request?.conversation).filter(Boolean);
    const answer = ok => message({conversation: {request: turns().at(-1).request, ok: {speak: 'Fine.', proposed_action: null, card_payload: null, ...ok}, source: 'own'}});
    answer({speak: 'What do you want to set up?'});
    const say = (text, ok) => {
      q('#v1-text').value = text;
      tap('#v1-send');
      answer(ok);
    };
    say('My disk is full.', {});
    say('Find what fills it and free some space.', {proposed_action: 'open_server', card_payload: {machine: 'paired-a'}});
    tap('#v1-proposal-open');
    expect('installing', 'the saved server opens on its work');
    const box = () => q('[data-start-goal="paired-a"]');
    check(visible(box()) && !box().readOnly && box().value === 'My disk is full.\nFind what fills it and free some space.',
      `the request is the saved server's goal, editable: ${box()?.value}`);
    box().value = 'Find what fills the disk.';
    box().dispatchEvent(new Event('input', {bubbles: true}));
    send(report);
    check(box().value === 'Find what fills the disk.', 'an edit survives the next report');
    tap('[data-m2-start]');
    const bind = posted().map(item => item?.poc_bind ?? item?.request?.poc_bind).filter(Boolean).at(-1);
    check(bind?.machine === 'paired-a' && bind.goal === 'Find what fills the disk.' && bind.document_source === null, `Start sends the edited goal: ${JSON.stringify(bind)}`);
    // A rental from the chat: the order screen says the request is the goal, and the handed-over server starts with it.
    send(report);
    backToHome('saved server');
    tap('#v1-open-ai');
    expect('ai-chat', 'back to the chat');
    say('Rent a small server for a PostgreSQL database with a daily backup.', {proposed_action: 'rent_server'});
    tap('#v1-proposal-open');
    expect('rent-server', 'the rental opens');
    check(q('#m4-bundle-summary').previousElementSibling.textContent === 'Your goal, from the chat' && !visible(q('#m4-edit-bundle'))
      && q('#m4-bundle-summary').textContent.includes('PostgreSQL'), 'the order screen names the request instead of the bundle');
    tap('#m4-back');
    expect('ai-chat', 'Back from the rental returns to the chat');
    tap('#v1-chat-typed');
    expect('home', 'step-by-step screens');
    send({...report, procurement: {phase: 'payment_readiness', machine: 'rented-b', vm_id: 7, payment: {id: 8, vm_id: 7, is_paid: false,
      expires: new Date(Date.now() + 900000).toISOString(), amount: 100000, tax: 0, processing_fee: 0, currency: 'BTC', data: {lightning: 'lnbc1000synthetic'}}}});
    tap('[data-machine-name="rented-b"]');
    expect('rent-pay', 'the rental waits for payment');
    send({...report, procurement: {phase: 'handed_off', machine: 'rented-b'}, poc_targets: [saved, {...saved, machine: 'rented-b', host: '192.0.2.10'}]});
    expect('installing', 'the handed-over server goes to its work');
    const rented = q('[data-start-goal="rented-b"]');
    check(visible(rented) && !rented.readOnly && rented.value === 'Rent a small server for a PostgreSQL database with a daily backup.',
      `the rented server's goal is the request, editable: ${rented?.value}`);
  },

  // AI credit: a pending invoice's QR, then payment advances to setup by itself.
  creditPending({writtenHandover, q, send, base, expect, check, expiry, visible}) {
    const report = {...base(), procurement: {phase: 'handed_off', machine: 'rented-a'}, poc_targets: [{machine: 'rented-a'}]};
    send(base());
    expect('home', 'no credit yet');
    writtenHandover(report);
    expect('ai-credit', 'credit needed');
    const pending = {id: 'pending', outcome: 'pending', amount_sat: 1000, bolt11: 'lnbc10u1fixtureinvoice', expires_at: expiry()};
    send({...report, credit: {account: true, can_start: false, invoices: [pending]}});
    expect('ai-credit', 'credit invoice pending');
    check(visible(q('#tau-credit-invoices .invoice-qr')) || visible(q('#tau-credit-invoices a[href^="lightning:"]')), 'pending invoice shows its QR or wallet link');
    check(q('#ai-credit-title').textContent === 'AI credit payment', `a pending invoice titles the screen as a payment: ${q('#ai-credit-title').textContent}`);
    send({...report, credit: {account: true, can_start: true, balance: 1, balance_text: 'Inference credit: 1.00 USD',
      invoices: [{...pending, outcome: 'paid'}]}});
    expect('installing', 'paid credit advances to setup');
  },

  // Seven invoices: six earlier ones folded above the latest card; expired or abandoned ones pay nothing.
  creditHistory({q, send, base, expect, check, tap, expiry, payControls}) {
    const paid = Array.from({length: 6}, (_, i) => ({id: `inv-${i}`, outcome: i ? 'paid' : 'expired_unpaid', amount_sat: 800,
      bolt11: `lnbc8u1hist${i}`, expires_at: expiry()}));
    const report = {...base(), procurement: {phase: 'handed_off', machine: 'rented-a'}, poc_targets: [{machine: 'rented-a'}],
      tasks: [], credit: {account: true, can_start: false, invoices: [...paid, {id: 'inv-6', outcome: 'pending', amount_sat: 800,
        bolt11: 'lnbc8u1hist6', expires_at: expiry()}]}};
    send(report);
    // An unresolved invoice comes back by itself after unlock, with its Check now.
    expect('ai-credit', 'seven invoices, reopened on the unresolved one');
    check(!q('#tau-credit-check').hidden, 'the reopened invoice offers Check now');
    const fold = q('#tau-credit-invoices details');
    check(fold?.querySelector('summary')?.textContent === 'Earlier invoices (6)' && fold.open === false, 'six earlier invoices folded');
    const cards = q('#tau-credit-invoices').querySelectorAll(':scope [data-credit-invoice]');
    const shown = [...cards].filter(card => !fold.contains(card));
    check(shown.length === 1 && (fold.compareDocumentPosition(shown[0]) & Node.DOCUMENT_POSITION_FOLLOWING), 'one latest card below the fold');
    for (const outcome of ['expired_unpaid', 'abandoned']) {
      const invoices = structuredClone(report.credit.invoices);
      invoices.at(-1).outcome = outcome;
      send({...report, credit: {...report.credit, invoices}});
      expect('ai-credit', `latest invoice ${outcome}`);
      const latest = [...q('#tau-credit-invoices').querySelectorAll('[data-credit-invoice]')].filter(card => !card.closest('details'));
      check(latest.length === 1 && payControls(latest[0]) === 0, `${outcome} invoice offers no payment`);
    }
  },

  // A paid invoice whose balance is unread asks for Check now; a top-up ends with Done.
  creditTopUp({typedEntry, writtenHandover, q, send, base, expect, check, tap, expiry, bundleTask, posted, visible}) {
    const paid = {id: 'paid-unread', outcome: 'paid', amount_sat: 800, bolt11: 'lnbc8u1fixture', expires_at: expiry()};
    const report = {...base(), procurement: {phase: 'handed_off', machine: 'rented-a'}, poc_targets: [{machine: 'rented-a'}]};
    const unread = {account: true, can_start: false, balance: null, invoices: [paid]};
    send({...base(), credit: unread});
    typedEntry('ai-chat', 'AI credit');
    writtenHandover({...report, credit: unread});
    expect('ai-credit', 'paid, balance unread');
    check(q('#m4-credit-note').textContent.includes('Check now') && visible(q('#tau-credit-check')) && !q('#tau-credit-check').disabled,
      'unread balance asks to Check now');
    const funded = {...report, tasks: [bundleTask('rented-a')], credit: {account: true, can_start: true, balance: 0.8,
      balance_text: 'Inference credit: 0.80 USD', invoices: [paid]}};
    send(funded);
    tap('#m4-back');
    send(funded);
    tap('[data-machine-name="rented-a"]');
    expect('machine-detail', 'funded server');
    tap('#m2-task-logs summary');
    const reads = () => posted().filter(item => (item.request ?? item).credit_request?.action === 'check').length;
    const before = reads();
    tap('#m4-top-up');
    expect('ai-credit', 'top-up');
    send(funded);
    check(reads() === before + 1 && q('#tau-credit-status').textContent.endsWith('reading the current figure…'), 'the opened screen reads the credit again, once');
    send({...funded, credit_checked: true});
    check(q('#tau-credit-status').textContent === 'Inference credit: 0.80 USD', 'the figure read now stands alone');
    q('#tau-credit-amount').value = 1000;
    q('#tau-credit-amount').dispatchEvent(new Event('input', {bubbles: true}));
    check(q('#m4-credit-estimate').textContent.includes('1,000 sats (about $0.50)') && q('#v1-credit-note').textContent.includes('1,000 sats (about $0.50)'),
      `both screens price the same credit alike: ${q('#m4-credit-estimate').textContent} | ${q('#v1-credit-note').textContent}`);
    send({...funded, credit: {...funded.credit, invoices: [paid, {...paid, id: 'top-up'}], balance: 1.6}});
    expect('ai-credit', 'top-up paid');
    const done = q('#m4-credit-continue');
    check(done.textContent === 'Done — back to server' && done.classList.contains('primary') && done.closest('.sticky-cta'), 'Done is the primary action');
    const more = q('#tau-credit-invoice');
    check(more.textContent === 'Add more credit' && !more.classList.contains('primary') && !more.closest('.sticky-cta'), 'Add more credit is secondary');
    tap(done);
    expect('machine-detail', 'back to the server');
  },

  // The standard setup on a server: what it needs is approved once, a failed step waits for the
  // person, and the result names a tool the server cannot run. No step of it needs AI credit.
  async standardSetup({q, send, message, base, needed, expect, check, posted, visible, delivered, backToHome, tap}) {
    const ids = ['hermes', 'openclaw', 'claude-code', 'codex', 'antigravity'];
    const goal = {text: 'Install and configure these selected tools on this machine: Hermes, OpenClaw, Claude Code, Codex, Antigravity.',
      template: 'standard-bundle@1', options: Object.fromEntries(ids.map(id => [id, true]))};
    const guided = guidedBundleGoal('bundle', ids, '', {restorePoint: {name: 'before-setup', created_utc: '20261229T040000Z'}, standard: true});
    const live = {identity: 'std', session_state: 'active', bound_set: ['rented-a'], credit_backed: true, standing_modes: [], goal};
    const setup = {done: 3, total: 15, step: 'OpenClaw: install', failed: false, detail: null, help: null, unsupported: []};
    const helpLabel = 'Use AI to diagnose & finish setup', backLabel = 'Roll back to the restore point';
    const task = {id: 'std-task', revision: 7, machine: 'rented-a', start_session: 'std', status: 'running', goal: goal.text, requests: 0, steps: 4,
      limits: {requests: 100, steps: 200}, completed: [], verification: [], cycle_timings: [], standard_setup: setup};
    const report = {...base(), credit: {account: true, can_start: false, balance: 0}, poc_targets: [{machine: 'rented-a'}], sessions: [live], tasks: [task]};
    const group = name => [...document.querySelectorAll('[data-task] [role=group]')].find(node => visible(node) && node.getAttribute('aria-label') === name);
    const button = (root, text) => [...root.querySelectorAll('button')].find(node => node.textContent === text);
    const asked = () => posted().map(item => (item?.request ?? item)?.task).filter(Boolean).at(-1);
    send({...report, setup: needed.setup, sessions: [{...live, pending_requirements: needed.pending('rented-a')}]});
    expect('installing', 'the requirements of the standard setup');
    const needs = q('[data-requirements-card]');
    check(visible(needs) && needs.querySelector('strong').textContent === 'This is what the standard setup needs.' && needs.innerText.includes('You approve it once.')
      && ['hermes', 'openclaw', '8787', '18789'].every(word => needs.innerText.includes(word)) && visible(button(needs, 'Approve these requirements')),
      `one plain sentence, then the ports and services: ${needs?.innerText.slice(0, 300)}`);
    send(report);
    expect('installing', 'fixed steps at work');
    const card = () => q('[data-task="std-task"]');
    check(card().innerText.includes('3 of 15 setup steps done · now OpenClaw: install') && !/credit|AI key/i.test(card().innerText)
      && !visible(q('#m4-restore-inference')), `progress names the step and asks for no AI: ${card().innerText.slice(0, 300)}`);
    // The step and its number stand in the first view of a phone.
    const now = q('#m2-setup-step');
    check(visible(now) && now.innerText.includes('3 of 15') && now.innerText.includes('OpenClaw: install') && now.getBoundingClientRect().bottom + scrollY < innerHeight,
      `the running step without scrolling: ${now?.innerText} at ${now?.getBoundingClientRect().bottom}`);
    // Between two steps nothing asks for a press or says that it waits, and no words speak of an AI at work.
    const calm = (label, tasks, step) => {
      send({...report, tasks});
      const said = q('#tau-step-task-status').textContent + q('#m2-work').innerText;
      const found = /.*(\bResume\b|waiting for|Waiting for|: null|AI repl|the AI (wrote|went on|handed)|handover from the AI|AI connection selected|AI is working|Farseed's AI).*/.exec(said);
      check(!found && (!step || card().innerText.includes(step)), `${label}: ${found?.[0] ?? card().innerText.slice(0, 300)}`);
    };
    calm('a step at work', [{...task, status: 'waiting', pending: {call: 5, job: 'ab'},
      proposal: {call_id: '$fixed:openclaw:install:4', tool: {name: 'exec', arguments: {machine: 'rented-a', command: 'x'}}, check: null, report: null}}], 'Now: OpenClaw: install');
    calm('the last look', [{...task, standard_setup: {...setup, done: 15, step: null},
      proposal: {call_id: '$fixed:done', tool: {name: 'done', arguments: {}}, check: null, report: null}}], 'Next: the final checks.');
    calm('the checks', [{...task, status: 'verifying', verifying: true, standard_setup: {...setup, done: 15, step: null}}]);
    send(report);
    // A phone with no credit account at all draws the same work.
    send({...report, credit: undefined});
    check(card().innerText.includes('3 of 15 setup steps done') && q('#tau-poc-targets').textContent.includes('A session is running for rented-a.'), 'the setup is drawn without a credit account');
    // A failed step says which, what the server said, and waits for one of two presses.
    const failed = {...report, tasks: [{...task, status: 'paused', pause_reason: 'OpenClaw: install did not work.',
      standard_setup: {...setup, failed: true, tries: 1, detail: 'npm error network timeout'}}]};
    send(failed);
    expect('installing', 'a failed step');
    let fix = group('OpenClaw: install did not work');
    check(fix?.innerText.includes('The server said: npm error network timeout') && button(fix, 'Try again').classList.contains('primary')
      && fix.innerText.includes('Sorry') && fix.innerText.includes('3 of 15 steps are done and stay done') && fix.innerText.includes('It is free')
      && fix.innerText.includes('without asking before each one') && !button(fix, backLabel)
      && visible(button(fix, helpLabel)) && !button(card(), 'Resume'), `the failed step and its two choices: ${card().innerText.slice(0, 500)}`);
    tap(button(fix, 'Try again'));
    check(asked()?.action === 'resume' && asked().session === 'std', `Try again runs the step again: ${JSON.stringify(asked())}`);
    send(report); send({...failed, credit: {account: true, can_start: true, balance: 1}});
    fix = group('OpenClaw: install did not work');
    tap(button(fix, helpLabel));
    check(asked()?.action === 'fixed-help' && asked().revision === 7, `the AI is asked only by that press: ${JSON.stringify(asked())}`);
    // It failed again: help comes first and trying stays free. With no credit and no key the press asks for
    // either; Back sends nothing, and an own key goes on with this step at once.
    const again = {...failed, sessions: [{...live, goal: {...goal, text: guided}}], tasks: [{...failed.tasks[0], revision: 8, goal: guided, standard_setup: {...failed.tasks[0].standard_setup, tries: 2}}]};
    send(report); send(again);
    expect('installing', 'the step failed again');
    fix = group('OpenClaw: install did not work');
    check(!button(fix, backLabel) && !q('.setup-why').textContent.includes('rolling back'), 'no way back is offered before the server lists the point');
    const pointAsks = (kind = 'view') => posted().map(item => (item?.request ?? item)?.restore_points).filter(item => item?.ask.kind === kind);
    const list = (asks, position, more) => asks.forEach(({machine, request}) => message({restore_points: {generation: '1', machine, request, settled: 'done',
      view: {known: true, position, points: [{name: 'before-setup', created_utc: '20261229T040000Z', verified: true, tools: ids}],
        more: 0, free_kib: 900000, leftover: 0, interrupted: null, rollback: null, unsettled: null, relist: false, ...more}}}));
    list(pointAsks(), 5, {relist: true});
    check(!button(group('OpenClaw: install did not work'), backLabel), 'no way back while the list of points must be read again');
    // The vault recorded something newer: the page asks for its view again by itself.
    const seen = pointAsks().length;
    send({...again, journal_position: 9});
    for (let i = 0; i < 80 && pointAsks().length === seen; i++) await new Promise(done => setTimeout(done, 50));
    check(pointAsks().length > seen, 'the page asks for the points again by itself');
    list(pointAsks().slice(seen), 9);
    fix = group('OpenClaw: install did not work');
    check(visible(button(fix, backLabel)), 'the way back shows once the list is read');
    const read = pointAsks().length;
    send({...again, journal_position: 12});
    check(!button(group('OpenClaw: install did not work'), backLabel), 'an older list offers no way back');
    for (let i = 0; i < 80 && pointAsks().length === read; i++) await new Promise(done => setTimeout(done, 50));
    list(pointAsks().slice(read), 12);
    fix = group('OpenClaw: install did not work');
    check(visible(button(fix, backLabel)), 'the way back shows again from the new list');
    // A list asked for before this session opened is still on its way: the server takes one such step at a time.
    send({...again, journal_position: 12, sessions: []});
    q('#m11-points-refresh').disabled = false;
    q('#m11-points-refresh').click();
    send({...again, journal_position: 12});
    const running = pointAsks('list');
    check(running.length === 1 && !button(group('OpenClaw: install did not work'), backLabel), 'no way back while a restore point step runs');
    list(running, 13);
    fix = group('OpenClaw: install did not work');
    check(visible(button(fix, backLabel)), 'the way back returns when that step is answered');
    check(fix.innerText.includes('This step ran 2 times.') && button(fix, helpLabel).classList.contains('primary') && !button(fix, 'Try again').classList.contains('primary')
      && fix.innerText.includes('small amount of prepaid credit or your own AI key'), `help named first after another try: ${fix.innerText}`);
    const why = q('.setup-why');
    check(visible(why) && ['Sorry', 'after 2 tries', 'prepaid credit or your own AI key', 'rolling back are free'].every(text => why.textContent.includes(text))
      && why.getBoundingClientRect().bottom + scrollY < innerHeight, `the reason and the costs without scrolling: ${why?.textContent}`);
    tap(button(fix, backLabel));
    const rollback = q('#work-rollback-card').getBoundingClientRect();
    check(visible(q('#work-rollback-card')) && rollback.top < innerHeight && rollback.bottom > 0 && visible(button(fix, 'Try again')) && !button(fix, 'Try again').disabled,
      'the way back is one press away and takes no choice');
    const before = posted().length;
    tap(button(fix, helpLabel));
    expect('ai-credit', 'help needs credit or a key');
    check(!visible(q('#m15-work')), 'the setup just left is not announced again');
    check(q('#m4-credit-note').textContent.includes('Your setup waits where it stopped') && q('#m4-credit-note').textContent.includes(q('#tau-step-credit-fold summary').textContent), 'the screen says why, and both ways');
    tap('#m4-back');
    expect('installing', 'back without paying');
    const helps = () => posted().slice(before).filter(item => (item?.request ?? item)?.task?.action === 'fixed-help').length;
    check(helps() === 0, 'nothing is asked of an AI without a connection');
    tap(button(group('OpenClaw: install did not work'), helpLabel));
    // The key a session made from its credit is not the person's own: nothing goes on by itself.
    send({...again, credit: {...again.credit, selected: true}, poc_configuration: {key_set: true, configuration: {endpoint: 'https://ai.example/v1/chat/completions', model: 'm'}}});
    expect('ai-credit', 'a key made from credit does not count as an own key');
    check(helps() === 0, 'no AI starts by itself');
    send({...again, poc_configuration: {key_set: true, configuration: {endpoint: 'https://ai.example/v1/chat/completions', model: 'm'}}});
    expect('installing', 'an own key goes on with the setup');
    check(helps() === 1 && asked().revision === 8, `the own key is used for this step: ${JSON.stringify(asked())}`);
    // A setup started with no AI connection cannot use credit: it says so and offers no purchase.
    const unconnected = {...live, no_ai: true, inference_configuration: {endpoint: 'https://no-ai.invalid/v1/chat/completions', model: 'none'}};
    q('#tau-poc-endpoint').value = '';
    send({...failed, sessions: [unconnected]});
    fix = group('OpenClaw: install did not work');
    check(!/credit/i.test([...document.querySelectorAll('button')].filter(visible).map(node => node.textContent).join()) && !button(fix, helpLabel)
      && visible(button(fix, 'Try again')) && fix.innerText.includes('started without an AI connection') && fix.innerText.includes('Use my own AI'),
      `no AI help and no purchase without a connection: ${fix.innerText}`);
    check(q('#tau-poc-endpoint').value === '', 'the stand-in address never reaches the connection form');
    tap(button(fix, 'End this session'));
    check(asked()?.action === 'end-session' && asked().session === 'std', `the way on ends the session: ${JSON.stringify(asked())}`);
    // The server restarted under a step: its result is lost, and one press runs it again.
    const offer = {task: 'std-task', revision: 9, read: 'ended', remaining: [], pending: {call: 60, job: 'ab'}};
    send({...report, tasks: [{...task, revision: 9, status: 'paused', pending: offer.pending, disposition_offer: offer,
      proposal: {call_id: '$fixed:openclaw:install:4', tool: {name: 'exec', arguments: {machine: 'rented-a', command: 'x'}}, check: null, report: null},
      pause_reason: 'collection recorded process ended without a trustworthy exit status for pending call 60 job ab; pending identity retained'}]});
    fix = group('OpenClaw: install was cut off');
    check(fix && !button(card(), 'Resume') && !card().querySelector('[data-pending-assumption]') && !/could not establish|without running it twice/.test(card().innerText),
      `a step cut by a restart has one plain way on: ${card().innerText.slice(0, 500)}`);
    tap(button(fix, 'Try again'));
    check(asked()?.action === 'dispose-pending' && asked().continuation === 'as_if_not_done' && asked().confirmation.revision === 9, `Try again after the cut: ${JSON.stringify(asked())}`);
    // Delivered without the tool this server cannot run, which is named as that and not as working.
    const unsupported = [{id: 'antigravity', name: 'Antigravity', reason: 'its processor has no pclmulqdq instruction'}];
    const ran = (command, stdout) => [`$fixed:${command}`, {name: 'exec', arguments: {machine: 'rented-a', command}}, {content: {exit_status: 0, stdout, stderr: ''}}];
    const delivery = [{machine: 'rented-a', verdict: 'delivery evidence not yet supplied', findings: [], applications: [], reports_count: 15, reports_revision: 1, report_label: 'Checks the AI wrote \u2014 not part of Delivered'}];
    send({...report, setup: needed.setup, delivery, tasks: [{...task, status: 'complete', verdict: delivered, findings: [], standard_setup: {...setup, done: 15, step: null, unsupported},
      read_plan: [{kind: 'running', service: {name: 'hermes'}}, {kind: 'running', service: {name: 'openclaw'}}],
      verification: ['hermes', 'openclaw'].map(name => ({command: `systemctl is-active -- '${name}'.service`, observation: {kind: 'running', value: true}})),
      completed: [ran('sudo -n -u farseed timeout 60 /home/farseed/.local/bin/hermes --version', 'Hermes 0.9.1'),
        ran('sudo -n -u farseed timeout 60 /home/farseed/.local/bin/openclaw --version', '2026.12.1'),
        ran('sudo -n -u farseed timeout 60 /home/farseed/.local/bin/claude --version', '2.0.14 (Claude Code)'),
        ran('sudo -n -u farseed timeout 60 /home/farseed/.local/bin/codex --version', 'codex-cli 0.46.0')]}]});
    expect('ready', 'delivered without the unsupported tool');
    const spoken = /.*(AI repl|the AI (wrote|went on|handed)|AI connection selected|stops Farseed's AI).*/.exec(q('main').textContent);
    check(!spoken, `no AI took part, and none is named: ${spoken?.[0]?.slice(0, 200)}`);
    const line = q('li[data-unsupported-tool="antigravity"]');
    check(visible(line) && line.innerText.includes('not supported on this server') && line.innerText.includes('pclmulqdq'), `the result says it honestly: ${line?.innerText}`);
    const working = [...line.parentElement.querySelectorAll('li:not([data-unsupported-tool])')].map(node => node.innerText).join(' ');
    check(working.includes('Codex') && !working.includes('Antigravity'), `it is not counted as working: ${working}`);
    // What each delivered tool is, what it still needs and how to start it: here and on the server page, and no secret is asked for.
    const guide = (root, where) => {
      check(visible(root) && ['Hermes', 'OpenClaw', 'Claude Code', 'Codex'].every(name => root.innerText.includes(name)) && !root.innerText.includes('Antigravity')
        && root.innerText.includes('its own AI connection') && !root.querySelector('details').open
        && ['hermes setup', 'openclaw configure', 'claude auth login', 'codex login --device-auth', 'no terminal of its own'].every(word => root.querySelector('details').textContent.includes(word))
        && !root.querySelector('input, textarea'), `${where} says how to start: ${root?.innerText}`);
    };
    guide(q('#m4-tool-notes'), 'the result');
    check(visible(q('#m4-checked')) && q('#m4-checked').innerText.includes('did not try a sign-in, an AI answer or a restart') && q('#m13-verdict-details').textContent === delivered,
      `what was checked, in plain words beside the verdict: ${q('#m4-checked')?.innerText}`);
    tap('#m4-open-server');
    guide(q('#m2-tool-notes'), 'the server page');
    // The tool this server cannot run reads so on every screen, also once the report keeps only a summary; no picker preselects it.
    const over = {...task, status: 'complete', verdict: delivered, session_ended: true, summary: true, standard_setup: undefined};
    send({...report, sessions: [], tasks: [over]});
    check(q('#m4-step').textContent === '' && !visible(q('#m4-wizard-progress')), `no step counter on a finished server: ${q('#m4-step').textContent}`);
    check([...document.querySelectorAll('#guided-bundle [aria-pressed="true"]')].map(node => node.dataset.guidedTool).join() === 'hermes,t3code' && visible(q('[data-add-t3]')), 'the only new thing offered is T3 Code');
    const unsupportedPill = () => q('#m2-machine-tools [data-tool="antigravity"]').innerText;
    const pick = () => q('#guided-bundle [data-guided-tool="antigravity"]') ?? q('[data-guided-tool="antigravity"]');
    check(unsupportedPill().includes('Not supported on this server'), `the server page: ${unsupportedPill()}`);
    check(visible(pick()) && pick().getAttribute('aria-pressed') === 'false' && pick().innerText.includes('not supported on this server'), `the picker: ${pick()?.innerText}`);
    tap('[data-maintenance="bundle"]');
    check(!q('[name="bundle-tool"][value="antigravity"]').checked && q('[name="bundle-tool"][value="codex"]').checked, 'Manage tools leaves it out');
    const hint = () => q('#m2-custom-hint').textContent;
    check(hint().startsWith('An AI makes changes') && !hint().includes('no AI'), `Manage tools says that an AI does it: ${hint()}`);
    q('#m2-customize').close();
    q('#m4-edit-bundle').click();
    check(hint().includes('no AI and no credit'), `a new setup names its fixed steps again: ${hint()}`);
    q('#m2-customize').close();
    backToHome('the unsupported tool');
    check(q('[data-machine-name="rented-a"]').innerText.includes('Antigravity not supported on this server'), `the first screen: ${q('[data-machine-name="rented-a"]').innerText}`);
    backToHome('standard setup');
  },

  // T3 Code: added to a server set up before it, connected by a link whose code only the unlocked page
  // holds, and never called connected before the server says so. Then Hermes gets its key by a press.
  async connectT3({typedEntry, q, send, message, base, bundleTask, exec, expect, check, posted, visible, tap, tapText, needed, backToHome, settled}) {
    const url = 'https://accounts.t3.codes/device?user_code=ABCD-1234';
    const sent = name => posted().map(item => (item?.request ?? item)?.[name]).filter(Boolean);
    const asked = () => sent('connect').at(-1);
    const answer = body => message({connect: {generation: '1', request: asked().request, ...body}});
    const say = (state, more) => answer({connection: {state, ...more}});
    const card = () => q('#t3-server');
    // One question at a time: the health read of the server's page is answered first.
    const heard = new Set();
    const health = () => sent('server_health').filter(({request}) => !heard.has(request) && heard.add(request))
      .forEach(({request, machine}) => message({server_health: {generation: '1', request, machine, error: 'none'}}));
    // The page looks after the link every five seconds; its clock is moved instead of waited for.
    const now = Date.now;
    let ahead = 0;
    Date.now = () => now() + ahead;
    const later = async (step, wait = 6000) => {
      health();
      const before = sent('connect').length;
      ahead += wait;
      for (let i = 0; i < 40 && sent('connect').length === before; i++, health()) await new Promise(done => setTimeout(done, 50));
      check(sent('connect').length === before + 1 && asked().step === step, `the page asks for ${step} by itself: ${JSON.stringify(asked())}`);
    };
    const old = {...bundleTask('rented-a'), creation_rank: 1};
    const target = {machine: 'rented-a', ai_key_limit_usd: 25, application_inference_keys: []};
    const report = {...base(), setup: needed.setup, credit: {account: true, can_start: true, balance: 5}, poc_targets: [target], tasks: [old]};
    q('#tau-poc-endpoint').value = 'https://chat.example/v1/chat/completions';
    q('#tau-poc-model').value = 'm';
    send(report);
    typedEntry('ai-chat', 'a vault of the version before');
    tap('[data-machine-name="rented-a"]');
    expect('machine-detail', 'a server from before T3 Code');
    check(visible(card()) && !asked(), `T3 Code is offered and nothing is asked: ${card().innerText}`);
    tap('[data-add-t3]');
    expect('installing', 'adding T3 Code');
    check([...document.querySelectorAll('#guided-gate [aria-pressed="true"]')].map(node => node.dataset.guidedTool).join() === 't3code', 'only T3 Code is chosen');
    backToHome('not yet');
    tap('[data-machine-name="rented-a"]');
    // What was approved stays out of the question; only the addition is shown.
    const pending = needed.pending('rented-a'), {declaration} = pending.proposal;
    const more = structuredClone(declaration);
    more.services.push({name: 't3code', scope: {kind: 'system'}, lifecycle: 'enabled-at-boot'});
    more.listeners.inbound.push({proto: 'tcp', port: 3773, from: 'none'});
    more.listeners.outbound.push({proto: 'tcp', port: 7844, host: 'any'});
    const goal = {text: 'Install and configure these selected tools on this machine: T3 Code.', template: 'standard-bundle@1', options: {t3code: true}};
    const live = {identity: 'add', session_state: 'active', bound_set: ['rented-a'], credit_backed: true, standing_modes: [], goal};
    const adding = {...old, id: 'add', creation_rank: 2, start_session: 'add', status: 'running', verdict: undefined, goal: goal.text, template: goal.template, completed: [], verification: [],
      standard_setup: {done: 1, total: 5, step: null, failed: false, detail: null, help: null, unsupported: []}};
    const [row] = needed.setup;
    send({...report, setup: [{...row, declaration}], tasks: [old, adding],
      sessions: [{...live, pending_requirements: {proposal: {...pending.proposal, declaration: more}}}]});
    tap('#m2-continue');
    expect('installing', 'what T3 Code needs');
    const needs = q('[data-requirements-card]').innerText;
    check(['t3code', '3773', '7844', 'stays as it is'].every(word => needs.includes(word)) && !needs.includes('8787') && !needs.includes('openclaw'), `only what is new: ${needs}`);
    const done = {...adding, status: 'complete', verdict: old.verdict, read_plan: [...old.read_plan, {kind: 'running', service: {name: 't3code'}}],
      verification: [...old.verification, {command: "systemctl is-active -- 't3code'.service", observation: {kind: 'running', value: true}}],
      completed: [exec('t3 --version', 0, 't3 0.1.18')].map(([id, tool, outcome]) => [id, {...tool, arguments: {...tool.arguments, machine: 'rented-a'}}, outcome])};
    const ready = {...report, tasks: [old, done], sessions: [live]};
    send(ready);
    expect('ready', 'T3 Code is set up');
    const main = () => [...document.querySelectorAll('.sticky-cta > .primary')].find(visible);
    check(main().textContent === 'Connect T3 Code' && ['controls this server', 'not through Farseed', 'free T3 account'].every(word => q('#t3-ready').innerText.includes(word)),
      `connecting is the next step, with honest words: ${q('#t3-ready').innerText}`);
    health();
    tap(main());
    check(sent('task').at(-1).action === 'end-session' && !asked(), 'the finished session ends before the server is asked');
    send({...ready, sessions: []});
    check(asked()?.step === 'link' && asked().machine === 'rented-a', `then the link is asked for: ${JSON.stringify(asked())}`);
    say('waiting', {url, code: 'ABCD-1234', seconds: 600});
    const open = main();
    check(q('.connect-code').textContent === 'ABCD-1234' && open.href === url && open.target === '_blank' && open.rel === 'noopener noreferrer'
      && q('#t3-ready').innerText.includes('10 more minutes') && !q('#t3-ready').innerText.includes('is connected'), `the code and one link: ${q('#t3-ready').innerText}`);
    expect('ready', 'a link waits');
    await later('wait');
    answer({error: 'lost'});
    check(visible(q('.connect-code')), 'a lost connection leaves the link on screen');
    // Locked: the code is gone. Unlocked: the server still knows the link.
    send({state: 'locked', seed_backup_stage: 'inactive', lifecycle_state: 'running', lifecycle_generation: '1'});
    check(!document.documentElement.textContent.includes('ABCD-1234') && !JSON.stringify({...localStorage, ...sessionStorage}).includes('ABCD-1234'), 'a locked page holds no code');
    send({...ready, sessions: []});
    typedEntry('ai-chat', 'unlocked');
    tap('[data-machine-name="rented-a"]');
    health();
    check(asked().step === 'read', 'the server is asked how it stands');
    say('waiting', {url, code: 'ABCD-1234', seconds: 5});
    check(visible(q('.connect-code')), 'the link is back');
    await later('wait');
    await settled();
    check(!q('.connect-code') && card().innerText.includes('time of this link is over'), `no code after its time: ${card().innerText}`);
    say('off', {why: 'expired'});
    check(card().innerText.includes('not used in time'), `an expired link says so: ${card().innerText}`);
    tapText('Get a new link');
    check(asked().step === 'link', 'one press replaces it');
    say('waiting', {url: 'https://example.test/device?user_code=ABCD-1234', code: 'ABCD-1234', seconds: 600});
    check(!card().querySelector('a') && !q('.connect-code'), 'a link to another place is not shown');
    tapText('Get a new link');
    say('joining');
    check(!card().innerText.includes('is connected'), 'approved is not yet connected');
    // The account has the server, and T3 Code's own check fails for a while: no dead end, and no "connected".
    for (let look = 1; look <= 3; look += 1) {
      await later('wait');
      say('linked');
      check(card().innerText.includes('is linked to your account') && !card().innerText.includes('is connected')
        && main().href === 'https://app.t3.codes/', `linked, look ${look}: ${card().innerText}`);
    }
    expect('machine-detail', 'linked');
    // T3 Code restarts, and the page still finds out by itself.
    await later('read', 61000);
    say('stopped');
    await later('read', 61000);
    say('linked');
    // One lost answer ends the fast looks and leaves the card as it was.
    await later('wait');
    answer({error: 'lost'});
    check(card().innerText.includes('is linked to your account') && card().innerText.includes('did not answer the last check') && !card().innerText.includes('lost'), `linked, no answer: ${card().innerText}`);
    const quietly = sent('connect').length;
    ahead += 6000;
    health();
    await new Promise(done => setTimeout(done, 1500));
    check(sent('connect').length === quietly, 'no fast looks at a server that does not answer');
    await later('read', 61000);
    say('connected');
    check(card().innerText.includes('T3 Code is connected') && [...card().querySelectorAll('a')].some(node => visible(node) && node.href === 'https://app.t3.codes/'), `connected only now: ${card().innerText}`);
    expect('machine-detail', 'connected');
    // "Connected" is asked again: no answer changes nothing, another answer does.
    await later('read', 61000);
    answer({error: 'lost'});
    check(card().innerText.includes('T3 Code is connected') && !card().innerText.includes('lost') && card().innerText.includes('did not answer the last check'), `a lost answer: ${card().innerText}`);
    await later('read', 61000);
    say('off');
    check(!card().innerText.includes('is connected'), `ended elsewhere: ${card().innerText}`);
    tapText('Connect T3 Code');
    say('open');
    check(card().innerText.includes('T3CODE_HOST=127.0.0.1') && !q('.connect-code'), `a service open to the network gets no link: ${card().innerText}`);
    tapText('Connect T3 Code');
    say('connected');
    tapText('Disconnect T3 Code');
    check(asked().step === 'link', 'the first press only asks');
    tapText('Disconnect');
    check(asked().step === 'disconnect', 'the second one disconnects');
    say('off');
    // A press while the page asks again by itself is not lost.
    await later('read', 61000);
    tapText('Connect T3 Code');
    check(asked().step === 'read' && card().innerText.includes('Asking the server for a link'), `the press waits: ${card().innerText}`);
    say('off');
    check(asked().step === 'link', `then it is sent: ${JSON.stringify(asked())}`);
    say('off');
    // The worker's own check of the page's text for secrets is the one reader; it keeps nothing.
    const told = posted().find(item => !(item.request ?? item).page_aggregate && JSON.stringify(item).includes('ABCD'));
    check(!told, `the page sends the code nowhere: ${JSON.stringify(told)?.slice(0, 300)}`);
    const key = q('#hermes-key-server');
    const holding = {...target, application_inference_keys: [{application: 'Hermes'}]};
    send({...ready, sessions: [], poc_targets: [{...holding, hermes_key_given: true}]});
    check(key.innerText.includes('Hermes has an AI key'), `a key that Hermes uses: ${key.innerText}`);
    send({...ready, sessions: [], poc_targets: [{...holding, hermes_key_given: false}]});
    check(key.innerText.includes('25 USD a month') && key.innerText.includes('you approve it first'), `the key is offered with its limit: ${key.innerText}`);
    tap('#hermes-key-server [data-hermes-key]');
    const start = sent('credit_request').at(-1);
    check(start?.action === 'start' && start.machine === 'rented-a' && start.options['hermes-ai-key'] === true && start.endpoint && start.model, `the fixed key steps start: ${JSON.stringify(start)}`);
    const work = {...adding, id: 'key', start_session: 'key', creation_rank: 3, goal: start.goal};
    const session = {...live, identity: 'key', goal: {text: start.goal, template: start.template, options: start.options}};
    send({...ready, sessions: [session], tasks: [old, done, work]});
    expect('installing', 'Hermes gets its key');
    send({...ready, sessions: [session], tasks: [old, done, {...work, status: 'complete', verdict: old.verdict}]});
    expect('ready', 'Hermes has its key');
    check(q('#ready-title').textContent === 'Hermes can answer now' && sent('task').at(-1).action === 'end-session' && sent('task').at(-1).session === 'key', 'its work ends by itself');
  },

  // AI work that stopped for credit or for the key's own limit has its way on beside the reason, and
  // a setup an AI left open can be finished by the fixed steps.
  async stoppedForCredit({q, send, base, expect, check, posted, visible, session, expiry, tap, settled, answerPoints}) {
    const live = session('ai', 'rented-a', {credit_backed: true, goal: {source: 'operator_session_goal_card', text:
      'Install and configure these selected tools on this machine: Hermes, Codex.\nStep 1 (Pre-change restore point): Verified restore point 20261222T230000Z-a1b2c3d4 was saved on this server before this change; keep it untouched.'}});
    const stopped = pause_reason => ({id: 'ai-task', revision: 3, machine: 'rented-a', start_session: 'ai', status: 'paused', pause_reason, goal: live.goal.text,
      requests: 60, steps: 60, limits: {requests: 100, steps: 200}, completed: [], verification: [], cycle_timings: []});
    const report = {...base(), credit: {account: true, can_start: false, balance: 0, invoices: []}, poc_targets: [{machine: 'rented-a'}], sessions: [live],
      tasks: [stopped('Inference credit used up. Existing machine work can still be collected.')]};
    const group = name => [...document.querySelectorAll('[data-task] [role=group]')].find(node => visible(node) && node.getAttribute('aria-label') === name);
    const main = () => [...document.querySelectorAll('button.primary')].filter(visible).map(node => node.textContent).join();
    const resumed = () => posted().filter(item => (item?.request ?? item)?.task?.action === 'resume').length;
    // A bundle setup needs no more credit: finishing it is the main button, credit only a way beside it.
    send(report);
    expect('installing', 'a bundle setup stopped for credit');
    check(main() === 'Finish with the standard setup' && q('#installing-title').textContent === 'This setup is not finished'
      && q('section[aria-label="Finish the setup"]').innerText.includes('without AI credit') && !visible(q('#m4-restore-inference'))
      && visible(group('Or go on with the AI')), `finishing comes first: ${main()}`);
    check(q('#tau-step-task-status').textContent === 'rented-a: the setup is not finished', `for a screen reader: ${q('#tau-step-task-status').textContent}`);
    // Work that really needs an AI keeps its message and its credit.
    const bundle = live.goal.text;
    live.goal.text = 'Install PostgreSQL with a daily backup.';
    report.tasks = [stopped('Inference credit used up. Existing machine work can still be collected.')];
    send(report);
    check(group('Your AI credit is used up') && main() === 'Add AI credit', `Add AI credit is the main button: ${main()}`);
    tap(q('[data-task] button.primary'));
    expect('ai-credit', 'credit for the stopped task');
    const paid = {id: 'more', outcome: 'pending', amount_sat: 800, bolt11: 'lnbc8u1more', expires_at: expiry()};
    send({...report, credit: {...report.credit, invoices: [paid]}});
    expect('ai-credit', 'its invoice waits');
    check(resumed() === 0, 'nothing goes on before the payment');
    const funded = {...report, credit: {account: true, can_start: true, balance: 0.8, invoices: [{...paid, outcome: 'paid'}]}};
    send(funded); send(funded);
    expect('installing', 'paid: back to the task');
    check(resumed() === 1, `the task goes on once: ${resumed()}`);
    const limited = {...funded, tasks: [stopped('This session\u2019s AI key reached its 1 USD limit. Your AI credit is not used up. Press New key to go on.')]};
    send(limited);
    expect('installing', 'stopped at the key limit');
    check(group('This session\u2019s AI key reached its limit')?.innerText.includes('1 USD') && main() === 'New key', `the key's limit, with New key: ${main()}`);
    tap(q('[data-task] button.primary'));
    const request = posted().map(item => (item?.request ?? item)?.credit_request).filter(Boolean).at(-1);
    check(request?.action === 'new_key' && request.session === 'ai' && request.resume.id === 'ai-task', `New key goes on with the task: ${JSON.stringify(request)}`);
    live.goal.text = report.tasks[0].goal = bundle;
    limited.tasks[0].goal = bundle;
    send(limited);
    const finish = q('section[aria-label="Finish the setup"]');
    check(visible(finish) && main() === 'Finish with the standard setup', `the fixed steps are offered for the rest: ${main()}`);
    tap('#finish-standard');
    send({...limited, sessions: [{...live, session_state: 'ended'}]});
    answerPoints();
    expect('installing', 'the standard setup of the same tools');
    check(!visible(finish) && q('#m2-goal-text').textContent.includes('Fixed steps') && visible(q('[data-guided-consent]')), 'its restore point comes first');
    // A setup whose session ended earlier: every first screen after unlocking says how to finish it, still without credit.
    const over = {...report, sessions: []};
    for (const [first, balance] of [['ai-chat', null], ['home', 0]]) {
      send({...report, state: 'locked'});
      send({...over, credit: {...over.credit, balance}});
      await settled();
      expect(first, 'an unfinished setup after unlocking');
      const notice = q('#m15-work');
      check(visible(notice) && q('#m15-work-state').textContent === 'The setup of rented-a is not finished.' && notice.innerText.includes('without AI credit')
        && visible(q('#m15-work-open')) && q('#m15-work-open').textContent === 'Finish with the standard setup'
        && !/credit used up|cannot continue/i.test(document.body.innerText), `${first} says how to finish: ${notice.innerText}`);
    }
    tap('[data-machine-name="rented-a"]');
    expect('machine-detail', 'a server with an unfinished setup');
    check(main() === 'Finish with the standard setup' && q('#m2-continue').classList.contains('primary'), `its main button: ${main()}`);
    tap('#m2-continue');
    answerPoints();
    expect('installing', 'finished from the server page');
    check(q('#m2-goal-text').textContent.includes('Hermes, Codex') && visible(q('[data-guided-consent]')), 'the same tools, after a restore point');
  },

  // One press finishes a stopped setup: it starts by itself once nothing is left to decide. A missing
  // restore point is asked for first, and until it is saved nothing says that the setup runs.
  async finishSetup({q, send, base, expect, check, posted, visible, session, needed, tap, message, settled}) {
    const point = {name: '20261222T230000Z-a1b2c3d4', created_utc: '2026-12-22T23:00:00Z', tools: ['hermes', 'codex'], bytes: 4096, verified: true};
    const goal = `Install and configure these selected tools on this machine: Hermes, Codex.\nStep 1 (Pre-change restore point): Verified restore point ${point.name} was saved on this server before this change; keep it untouched.`;
    const live = session('ai', 'rented-a', {credit_backed: true, goal: {source: 'operator_session_goal_card', text: goal}});
    const task = {id: 'ai-task', revision: 3, machine: 'rented-a', start_session: 'ai', status: 'paused', pause_reason: 'Inference credit used up. Existing machine work can still be collected.',
      goal, requests: 60, steps: 60, limits: {requests: 100, steps: 200}, completed: [], verification: [], cycle_timings: []};
    const report = {...base(), journal_position: 5, credit: {account: true, can_start: false, balance: 0, invoices: []}, poc_targets: [{machine: 'rented-a'}], sessions: [live], tasks: [task]};
    const over = {...report, sessions: [], tasks: [{...task, session_ended: true}]};
    const asks = name => posted().map(item => (item?.request ?? item)?.[name]).filter(Boolean);
    const starts = () => asks('credit_request').filter(item => item.action === 'start');
    const answered = new Set();
    const answer = (points, more = {}) => {
      for (const {machine, request, ask} of asks('restore_points')) {
        if (answered.has(request)) continue;
        answered.add(request);
        if (ask.kind === 'view') message({restore_points: {generation: '1', machine, request, view: {known: true, position: 5, points, more: 0, free_kib: null, leftover: 0, interrupted: null, rollback: null, unsettled: null, relist: false, ...more}}});
      }
    };
    const quiet = label => {
      const found = /.*(paused|credit (is )?used up|cannot continue).*/i.exec(q('#m2-work').innerText + q('#tau-step-task-status').textContent);
      check(!found, `${label}: a line of the earlier session: ${found?.[0]}`);
    };
    // From an open session: it ends, the point is looked up, and the setup starts once.
    send(report);
    tap('#finish-standard');
    check(asks('task').at(-1)?.action === 'end-session' && q('#installing-title').textContent === 'Finishing the setup', 'the press ends the earlier session and says so');
    send(over);
    expect('installing', 'the earlier session ended');
    check(starts().length === 0 && q('section[aria-label="Finish the setup"]').innerText.includes('restore point'), 'the restore point is looked up first');
    quiet('looking up');
    answer([point]);
    check(starts().length === 1 && starts()[0].machine === 'rented-a' && starts()[0].goal.includes(point.name), `one press starts it: ${JSON.stringify(starts())}`);
    check(![...document.querySelectorAll('[data-m2-start]')].some(visible), 'no second press is asked for');
    quiet('starting');
    const setup = {done: 0, total: 9, step: 'This server: prepare the system packages', failed: false, detail: null, help: null, unsupported: []};
    const started = {...live, identity: 'std', no_ai: true, goal: {text: starts()[0].goal, template: 'standard-bundle@1', options: {hermes: true, codex: true}}};
    const running = {...over, sessions: [started], tasks: [{...task, id: 'std-task', creation_rank: 9, start_session: 'std', status: 'running', pause_reason: undefined, goal: starts()[0].goal, requests: 0, standard_setup: setup}, ...over.tasks]};
    send(running);
    expect('installing', 'the standard setup runs');
    check(q('#installing-title').textContent === 'Setting up your server' && starts().length === 1, 'it runs, started once');
    quiet('running');
    // Its requirements are a decision of their own: the page asks and does not say that the setup runs.
    send({...running, setup: needed.setup, sessions: [{...started, pending_requirements: needed.pending('rented-a')}]});
    check(q('#installing-title').textContent === 'Your approval is needed' && visible(q('[data-requirements-card]')), `the approval: ${q('#installing-title').textContent}`);
    // Coming back to it from the first screen opens it and ends nothing. A server that answers well still says that it waits.
    const ends = () => asks('task').filter(item => item.action === 'end-session').length, before = ends();
    const asking = {...running, setup: needed.setup, credit: {...report.credit, balance: null}, sessions: [{...started, pending_requirements: needed.pending('rented-a')}]};
    send({...asking, state: 'locked'});
    send({...over, credit: asking.credit});
    await settled();
    answer([point]);
    message({server_health: {request: asks('server_health').at(-1).request, generation: '1', machine: 'rented-a', health: {checked_utc: Math.floor(Date.now() / 1000), state: 'read',
      load1: 0, cores: 2, mem_total: 2048, mem_available: 1024, disk_total: 1000, disk_available: 500, uptime_secs: 7200, units: [], failed_units: []}}});
    send(asking);
    const pill = q('[data-chat-server="rented-a"] .pill').textContent;
    check(visible(q('#m15-work-open')) && pill === 'Needs your decision', `the first screen names the decision: ${pill}`);
    tap('#m15-work-open');
    check(ends() === before && visible(q('[data-requirements-card]')), 'an approval that waits is only opened');
    // A setup that was rolled back is not offered again as one to finish.
    // That holds after other work, too.
    const old = {...over.tasks[0], creation_rank: '0001'};
    for (const answered of [false, true]) {
      const after = {...over, tasks: answered ? [{...old, id: 'other', creation_rank: '0002', start_session: 'other', goal: 'Show the free disk space.'}, old] : [old]};
      send({...report, state: 'locked'});
      send(after);
      await settled();
      check(visible(q('#m15-work')), 'offered before the rollback is known');
      answer([point], {answered, reverted_before: '0002', rollback_at: 5, rollback: {name: point.name, safety: point.name, verdict: {kind: 'verified'}, checks: [], npm: []}});
      check(!visible(q('#m15-work')), `after a rollback that worked, ${answered}: ${q('#m15-work').innerText}`);
    }
    // Without the point, on a first screen: the press shows that decision, and saving goes on by itself.
    send({...report, state: 'locked'});
    send(over);
    await settled();
    tap('#m15-work-open');
    answer([]);
    expect('installing', 'finished from the first screen');
    check(starts().length === 1 && visible(q('[data-guided-consent]')) && q('#installing-title').textContent === 'Save a restore point first', `the missing decision: ${q('#installing-title').textContent}`);
    quiet('asking for the restore point');
    // A refused start leaves the ordinary Start button, with the reason.
    send({...report, state: 'locked'});
    send(over);
    await settled();
    tap('#m15-work-open');
    answer([point]);
    check(starts().length === 2, 'started again after a lock');
    send({...over, error: 'The session could not be started.', page_error_step: 'task'});
    check([...document.querySelectorAll('[data-m2-start]')].some(visible) && starts().length === 2, 'a refused start waits for a press');
    // A stopped standard setup goes on in its own session.
    const failed = {...running, tasks: [{...running.tasks[0], status: 'paused', pause_reason: 'x', standard_setup: {...setup, failed: true}}, ...over.tasks]};
    send(failed);
    tap('#m4-back');
    expect('machine-detail', 'the server of a stopped setup with its session open');
    const primary = [...document.querySelectorAll('button.primary')].filter(visible).map(node => node.textContent).join();
    check(primary === 'Finish with the standard setup' && visible(q('#m2-open-work')), `finishing is its main button, the open work stays reachable: ${primary}`);
    const rollback = q('#rollback-card');
    check(visible(rollback) && !rollback.innerText.includes('Action recommended') && rollback.innerText.includes('Roll back to')
      && getComputedStyle(rollback).borderTopColor === getComputedStyle(q('#m11-health')).borderTopColor && q('#m2-active-work').innerText.includes('without AI credit'), `rolling back is offered, not recommended: ${rollback.innerText.slice(0, 200)}`);
    const back = () => q('#rollback-card [data-guided-rollback]');
    send({...failed, sessions: []});
    check(back() && !back().disabled, 'the card can roll back once the session ended');
    send({...failed, sessions: [], journal_position: 6});
    check(back().disabled, 'an older list starts no rollback');
    send(failed);
    tap('#m2-continue');
    check(asks('task').at(-1)?.action === 'resume' && asks('task').at(-1).session === 'std', `the failed step runs again: ${JSON.stringify(asks('task').at(-1))}`);
  },

  // Restoring a session's own inference key, and a restore left stale when the session ends.
  creditRestore({q, send, base, expect, check, tap, session, visible}) {
    const live = session('live', 'paired-a');
    const task = {id: 'running', machine: 'paired-a', start_session: 'live', status: 'running', goal: live.goal.text, requests: 1, steps: 1,
      limits: {requests: 100, steps: 200}, completed: [], verification: [], cycle_timings: []};
    const report = {...base(), credit: {account: true, can_start: true}, poc_targets: [{machine: 'paired-a'}], sessions: [live], tasks: [task]};
    send(report);
    expect('installing', 'an open session reopens setup');
    tap('#m4-restore-inference');
    expect('ai-credit', 'restore own key');
    check(q('#tau-step-credit-fold').open && q('#tau-credit').hidden && q('#m4-credit-continue').textContent === 'Back to setup'
      && visible(q('#m4-credit-continue')), 'BYO restore keeps the fold open, hides credit and offers Back to setup');
    check(q('#ai-credit-title').textContent === 'Re-enter your AI key' && !visible(q('#tau-credit-status')),
      `an own-key restore is titled for the key and says nothing about credit: ${q('#ai-credit-title').textContent}`);
    tap('#m4-credit-continue');
    expect('installing', 'Back to setup');
    tap('#m4-restore-inference');
    expect('ai-credit', 'restore again');
    send({...report, sessions: [{...live, session_state: 'ended'}], tasks: [{...task, status: 'complete', verdict: 'Handed over with findings'}]});
    // The restore is cleared: funded credit moves on to setup instead of asking for the old key.
    expect('installing', 'an ended session clears a stale restore');
    tap('#m4-back');
    expect('machine-detail', 'back to the server');
    tap('#m2-task-logs summary');
    tap('#m4-top-up');
    expect('ai-credit', 'credit after the stale restore');
    check(!q('#tau-credit').hidden && !(visible(q('#m4-credit-continue')) && q('#m4-credit-continue').textContent === 'Back to setup'),
      'credit opens normally once the restore is cleared');
    check(q('#ai-credit-title').textContent === 'Add AI credit' && visible(q('#tau-credit-status')), 'the credit screen has its own title back');
  },

  // Pairing an existing machine: one command that carries this phone's key, a code that fills the
  // form, a connection test before anything is saved, and the server's page as the third step.
  pair({q, send, base, expect, check, tap, posted, backToHome, visible, message, tapText}) {
    const report = base();
    send(report);
    expect('home', 'a new vault');
    tap('#m2-existing');
    expect('pair-connect', 'pair');
    check(q('#m4-step').textContent === 'Step 1 of 3', `a truthful step counter: ${q('#m4-step').textContent}`);
    const type = (selector, value) => {
      q(selector).value = value;
      q(selector).dispatchEvent(new Event('input', {bubbles: true}));
    };
    const command = () => q('#m2-pair-command').textContent;
    check(command() === 'Preparing this phone’s key…' && q('#m2-copy-pair-command').disabled, `no command is offered before this phone’s key: ${command()} ${q('#m2-copy-pair-command').disabled}`);
    const asked = posted().map(item => item?.request?.pairing_keys ?? item?.pairing_keys).filter(Boolean).at(-1);
    check(Boolean(asked?.request), 'the connect screen asks for the pairing keys');
    const blob = 'AAAAC3NzaC1lZDI1NTE5AAAAI' + 'B'.repeat(43);
    const tagged = `ssh-ed25519 ${blob} # farseed:device-abcdef:SHA256:${'C'.repeat(43)}`;
    message({pairing_keys: {request: asked.request, generation: '1', keys: {key_index: 3, authorized_keys: `ssh-ed25519 ${blob}`, tagged, relay_pubkey: 'ab'.repeat(32)}}});
    check(/curl -q -fsSL https:\/\/raw\.githubusercontent\.com\/douglaz\/farseed\/[0-9a-f]{40}\/scripts\/pair-machine\.sh -o farseed-pair\.sh && echo '[0-9a-f]{64}  farseed-pair\.sh' \| sha256sum -c - && sh farseed-pair\.sh --authorize '/.test(command())
      && command().endsWith(`--authorize '${tagged}')`) && !visible(q('#m7-pair-relay')), `direct SSH: a pinned, checked script that authorizes this phone: ${command()}`);
    check(q('#m13-script-sum').textContent === command().match(/echo '([0-9a-f]{64})/)[1], 'the page shows the checksum the command checks');
    check(q('#m13-relay-entry').textContent.includes(`pubkey = "${'ab'.repeat(32)}"`), 'the relay entry names this phone’s relay key');
    tap('[name=pair-reach][value=nat]');
    expect('pair-connect', 'behind NAT');
    check(visible(q('[data-behind-nat] code')), 'the connector reminder shows behind NAT');
    for (const [address, name, advice] of [['', 'home-lab:22', 'relay address'], ['wss://relay.example.org/;id/', 'home-lab:22', 'relay address'],
      ['wss://relay.example.org/', 'a/b;id', 'server name'], ['wss://relay.example.org/', 'home-lab:0', 'server name']]) {
      type('#m7-pair-relay', address);
      type('#m7-pair-target', name);
      tap('#m2-copy-pair-command');
      check(q('#m2-pair-copy-status').textContent.includes(advice) && command().endsWith(' --relay wss://relay.example.org/ --target home-lab:22)'),
        `unusable ${advice} is explained and never put in the command`);
    }
    type('#m7-pair-relay', 'wss://relay.example.net:8443/farseed/');
    type('#m7-pair-target', 'Den-Lab');
    check(command().endsWith(`--authorize '${tagged}' --relay wss://relay.example.net:8443/farseed/ --target den-lab:22)`), 'the command names the relay and the server');
    expect('pair-connect', 'behind NAT, filled in');
    tap('[name=pair-reach][value=direct]');
    const relay = q('#tau-poc-relay');
    check(visible(relay), 'the connect screen keeps a relay field');
    relay.value = 'wss://default.example/';
    const enter = code => type('#tau-poc-pairing-code', code);
    const encode = (version, fields) => `farseed-pair-v${version}:` + btoa(JSON.stringify(fields)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
    const code = fields => encode(1, fields);
    const machine = {host: 'home-lab', port: 22, user: 'farseed', pin: 'SHA256:' + 'A'.repeat(43)};
    enter(code({...machine, relay: 'wss://relay.example.org/'}));
    check(relay.value === 'wss://relay.example.org/' && q('#tau-poc-host').value === 'home-lab', 'a relay code fills the relay');
    const summary = [...document.querySelectorAll('#m7-pair-summary dd')].map(node => visible(node) && node.textContent);
    check(JSON.stringify(summary) === JSON.stringify(['home-lab:22', 'farseed', machine.pin, 'wss://relay.example.org/']), `pairing summary: ${summary}`);
    expect('pair-connect', 'pairing summary');
    enter(code(machine));
    check(relay.value === 'wss://default.example/', 'a code without a relay restores the earlier relay');
    check(!visible(q('#m7-pair-summary')) && visible(q('#m2-pair-command')), 'the summary closes with its code');
    enter('farseed-pair-v1:broken');
    check(q('#m2-pair-status').textContent.includes('Check the pairing code'), 'a malformed code is explained');
    expect('pair-connect', 'malformed code');
    // A v2 code reports the key and sudo: access fills itself, a name is suggested, and the screen moves on.
    enter(encode(2, {...machine, host: 'home-lab.example.org', authorized: true, sudo: false}));
    check(q('#tau-poc-elevation').value === 'none' && q('#tau-poc-machine').value === 'home-lab', 'a v2 code fills access and the name');
    expect('pair-confirm', 'a v2 code with the key authorized moves on');
    check(q('#m4-step').textContent === 'Step 2 of 3', 'step 2 of 3');
    check(q('#tau-poc-approve-access').closest('label').textContent.includes('with the rights that login has'), 'the approval names the login’s own rights');
    q('#tau-poc-approve-access').checked = true;
    tap('#m4-back');
    expect('pair-connect', 'back to the code');
    // The relay entry on screen is the one Copy relay entry copies: the pasted code's server, not the placeholder.
    check(q('#m13-relay-entry').textContent.includes('"home-lab.example.org:22"') && !q('#m13-relay-entry').textContent.includes('host:22'),
      `the shown relay entry names the pasted server: ${q('#m13-relay-entry').textContent}`);
    check(q('#m13-pair-facts').textContent.includes('needs a password'), `sudo needing a password is said plainly: ${q('#m13-pair-facts').textContent}`);
    // The name of a server still being ordered is not suggested, by a code or for an empty field.
    send({...report, procurement: {phase: 'ordering', machine: 'server'}});
    for (const how of ['a code', 'an empty name']) {
      q('#tau-poc-machine').value = '';
      if (how === 'a code') enter(encode(2, {...machine, host: '192.0.2.7', authorized: true, sudo: false}));
      else tap('#m4-pair-next');
      expect('pair-confirm', how);
      check(q('#tau-poc-machine').value === 'server-2', `${how} beside an open order: ${q('#tau-poc-machine').value}`);
      tap('#m4-back');
    }
    send(report);
    // A v1 code still pairs; its access is chosen by hand.
    enter(code({...machine, relay: 'wss://default.example/'}));
    q('#tau-poc-machine').value = '';
    q('#tau-poc-approve-access').checked = true;
    q('#tau-poc-elevation').value = 'sudo -n';
    tap('#m4-pair-next');
    expect('pair-confirm', 'confirm the machine');
    check(q('#tau-poc-machine').value === 'home-lab', 'an empty name gets a suggestion');
    q('#tau-poc-machine').value = 'paired-a';
    check(q('#m4-pair-rights').parentElement.offsetWidth > q('#tau-poc-approve-access').closest('label').offsetWidth * 0.7, 'the approval is one text, not columns');
    check(!q('#tau-poc-approve-access').checked && q('#tau-poc-approve-access').closest('label').textContent.includes('as administrator'), 'administrator access is approved anew');
    // ARC-36a: pairing asks no class question; the conservative default is stated.
    check(!q('#tau-poc-target-form [name=poc-audience], #tau-poc-class') && !q('#tau-poc-target-form').textContent.includes('Will strangers use this server?'),
      'pairing asks no class question');
    check(visible(q('#tau-poc-class-default')) && q('#tau-poc-class-default').textContent.includes('possibly serving people you do not know'),
      'the conservative default is stated before the server is saved');
    tap('#tau-poc-approve-existing');
    tap('#tau-poc-approve-access');
    const saves = () => posted().filter(item => item?.poc_enroll || item?.request?.poc_enroll).length;
    tap('#tau-poc-target-form button[type=submit]');
    const tested = () => posted().map(item => item?.request?.pair_trial ?? item?.pair_trial).filter(Boolean).at(-1);
    check(tested()?.target?.machine === 'paired-a' && tested().target.pin === machine.pin && saves() === 0, 'Connect server tests the connection and saves nothing yet');
    check(q('#m13-connect').disabled && q('#m13-connect').textContent === 'Connecting…', 'a busy Connect server');
    // A failed test stays here with its cause and one next step, and no raw reason.
    message({pair_trial: {request: tested().request, generation: '1', refused: {cause: 'relay', reason: 'pass', close_code: 1008}}});
    expect('pair-confirm', 'the relay does not know this phone');
    const box = q('#m13-diagnosis');
    check(visible(box) && box.dataset.cause === 'relay-key' && q('#m13-diagnosis-title').textContent === 'Your relay does not know this phone yet.'
      && box.querySelector('[data-next-command]').textContent.includes(`pubkey = "${'ab'.repeat(32)}"`) && box.querySelector('[data-next-command]').textContent.includes('home-lab:22'),
      `the failure names its cause and the relay entry: ${box.innerText}`);
    check(!/pass\b|1008|refused/.test(q('#m13-diagnosis-title').textContent + q('#m13-diagnosis-cause').textContent), 'no raw reason on screen');
    check(saves() === 0, 'nothing is saved after a failed test');
    check(q('#m13-connect').textContent === 'Try again', 'the test can be run again');
    // Details the worker refuses before connecting are named as such, with a way back to them.
    tap('#m13-connect');
    message({pair_trial: {request: tested().request, generation: '1', error: 'invalid target host; use a DNS name or IPv4 address'}});
    check(box.dataset.cause === 'details-invalid' && !q('#tau-poc-machine').validationMessage && !box.innerText.includes('invalid target'),
      `invalid details are not a dropped connection: ${box.innerText}`);
    expect('pair-confirm', 'invalid details');
    // Try again in the diagnosis asks the form first: a cleared approval is never signed in with.
    const trials = () => posted().filter(item => item?.request?.pair_trial ?? item?.pair_trial).length;
    tap('#m13-connect');
    message({pair_trial: {request: tested().request, generation: '1', refused: {cause: 'stalled'}}});
    check(box.dataset.cause === 'stalled' && box.querySelector('[data-next-action=retry]'), `a stalled test offers Try again: ${box.innerText}`);
    const before = trials();
    tap('#tau-poc-approve-access');
    box.querySelector('[data-next-action=retry]').click();
    check(trials() === before, `Try again with the sign-in approval cleared sends nothing: ${trials() - before}`);
    tap('#tau-poc-approve-access');
    tap('#m13-connect');
    const passed = {pair_trial: {generation: '1', key_index: 4, health: {checked_utc: Math.floor(Date.now() / 1000), state: 'read', load1: 12, cores: 2,
      mem_total: 2048, mem_available: 1024, disk_total: 100, disk_available: 60, uptime_secs: 3600, units: [], failed_units: []}}};
    const discarded = tested().request;
    tap('#m4-back');
    message({pair_trial: {...passed.pair_trial, request: discarded}});
    check(saves() === 0, 'a result that arrives after leaving confirmation cannot save');
    tap('#m4-pair-next');
    tap('#m13-connect');
    check(tested().request !== discarded, 'a new test may start after going back');
    message({pair_trial: {...passed.pair_trial, request: tested().request}});
    const enrollment = posted().map(item => item?.poc_enroll ?? item?.request?.poc_enroll).filter(Boolean).at(-1);
    check(enrollment?.target?.machine === 'paired-a' && enrollment.key_index === 4, `a passed test saves the server with the tested key: ${JSON.stringify(enrollment)}`);
    check(!Object.hasOwn(enrollment, 'class_answer'), `the enrollment names no class answer: ${JSON.stringify(enrollment)}`);
    send({...report, poc_targets: [{...machine, machine: 'paired-a', relay: 'wss://default.example/'}]});
    expect('machine-detail', 'the server page after pairing');
    check(q('#m4-step').textContent === 'Step 3 of 3', 'step 3 of 3 on the server page');
    check(visible(q('#m11-health')) && q('#m11-health-meters [data-health="ok"]') && q('#m11-health-meters [data-health-age]').textContent.startsWith('Checked just now'),
      'the live health card shows the test’s reading');
    check(q('#m2-continue').textContent === 'Install the Standard AI Bundle' && q('#m2-continue').closest('.sticky-cta'), 'Install is the primary action');
    check(visible(q('[data-maintenance="repair"]')) && !visible(q('[data-maintenance="bundle"]')), 'Fix a problem is the secondary action');
    check(!posted().some(item => (item?.request ?? item)?.credit_request || (item?.request ?? item)?.conversation), 'no invoice and no model request on the way');
    tap('#m2-continue');
    expect('installing', 'the standard setup asks for no AI');
    tap('#m4-back');
    expect('home', 'back from the standard setup');
    tap('[data-machine-name="paired-a"]');
    tap('[data-maintenance="repair"]');
    expect('ai-gate', 'the AI gate appears only when work needs it');
    tap('#m4-back');
    expect('machine-detail', 'back to the server page');
    backToHome('pairing');
    check(q('[data-server-reach]').textContent === 'home-lab · Via relay default.example', 'the relay explicitly supplied at pairing is remembered');
  },

  // A pasted check result is explained by the same table, with its next step.
  check({q, send, base, expect, check, tap, visible}) {
    send(base());
    expect('home', 'a new vault');
    tap('#m2-existing');
    expect('pair-connect', 'pair');
    tap('#m13-check summary');
    const paste = diag => {
      q('#m13-diag-code').value = 'farseed-diag-v1:' + btoa(JSON.stringify({v: 1, sshd: 'running', port: 22, host_key: true, keys: 'ok', sudo: true, tls: 'ok',
        clock: 0, connector: null, disk_used: 20, disk_free_mib: 4000, init: 'systemd', os: 'debian', os_like: '', ...diag}))
        .replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
      q('#m13-diag-code').dispatchEvent(new Event('input', {bubbles: true}));
      return q('#m13-diag-result').dataset.cause;
    };
    for (const [diag, cause] of [[{sshd: 'stopped'}, 'server-offline'], [{tls: 'cert'}, 'relay-certificate'], [{tls: 'unreachable'}, 'relay-unreachable'],
      [{clock: 300}, 'clock'], [{keys: 'mode'}, 'key-refused'], [{sudo: false}, 'sudo-password'], [{disk_used: 95}, 'disk-full'],
      [{os: 'alpine'}, 'unsupported-system'], [{init: 'other'}, 'unsupported-system'], [{os: 'pop', os_like: 'ubuntu debian'}, 'none']]) {
      check(paste(diag) === cause, `${JSON.stringify(diag)} reads as ${cause}`);
      expect('pair-connect', `check result ${cause}`);
    }
    check(paste({os_like: {toString: false}}) === 'invalid', 'a malformed diagnostic field is refused');
    q('#tau-poc-user').value = 'invalid login';
    check(paste({sudo: false}) === 'sudo-password' && q('#m13-diag-next pre').textContent.includes("'LOGIN ALL"),
      'an invalid manual login is omitted from the command');
    paste({disk_used: 95});
    check(visible(q('#m13-diag-next pre')) && q('#m13-diag-title').textContent === 'Your server’s disk is almost full.', 'the cause comes with its command');
    q('#m13-diag-code').value = 'farseed-diag-v1:nope';
    q('#m13-diag-code').dispatchEvent(new Event('input', {bubbles: true}));
    check(q('#m13-diag-result').dataset.cause === 'invalid', 'a wrong line is explained');
  },

  // A saved server's health card names its problem from the failure table, with one next step.
  healthAdvice({q, send, base, expect, check, tap, visible, posted, message, pin}) {
    const reading = extra => ({checked_utc: Math.floor(Date.now() / 1000), state: 'read', load1: 10, cores: 2, mem_total: 2048, mem_available: 1024,
      disk_total: 1000, disk_available: 500, uptime_secs: 7200, units: [{unit: 'hermes', active: true, enabled: true}], failed_units: [], ...extra});
    // Answers the page's newest health read (not a log) with `health`.
    const answer = (health, label) => {
      const asked = posted().map(item => item?.request?.server_health ?? item?.server_health).filter(item => item && !item.unit).at(-1);
      check(Boolean(asked), `${label}: a health read was asked for`);
      message({server_health: {request: asked.request, generation: '1', machine: 'machine-a', health}});
      expect('machine-detail', label);
      return q('#m13-health-advice');
    };
    const report = {...base(), poc_targets: [{machine: 'machine-a', host: 'a.lan', port: 22, user: 'farseed', pin: pin('A')}]};
    send(report);
    expect('home', 'a vault with a server and no AI opens on Home');
    tap('[data-machine-name="machine-a"]');
    expect('machine-detail', 'machine-a');
    let advice = answer(reading({units: [{unit: 'hermes', active: false, enabled: true}]}), 'a stopped service');
    check(visible(advice) && advice.dataset.cause === 'service-failed' && q('#m13-health-title').textContent === 'A service stopped after it was installed.',
      `a stopped service is explained: ${advice.dataset.cause}`);
    check(q('[data-maintenance="repair"]').textContent === 'Diagnose & fix problem', 'Diagnose & fix is offered beside the log');
    tap('#m13-health-next [data-next-action="view-log"]');
    check(visible(q('#m11-log')) && q('#m11-log-title').textContent === 'Hermes log', 'View log opens the stopped service’s log');
    const logRead = posted().map(item => item?.request?.server_health ?? item?.server_health).filter(item => item?.unit === 'hermes').at(-1);
    check(logRead?.machine === 'machine-a', 'the log of the stopped service is read');
    message({server_health: {request: logRead.request, generation: '1', machine: 'machine-a', log: {lines: ['Stopped hermes.service.'], truncated: false}}});
    tap('#m11-log-close');
    const again = (health, label) => {
      tap('#m11-check-now');
      return answer(health, label);
    };
    advice = again(reading({disk_available: 40}), 'a full disk');
    check(advice.dataset.cause === 'disk-full' && visible(q('#m13-health-next pre[data-next-command="disk-full"]')), 'a full disk offers its disk check');
    advice = again({checked_utc: Math.floor(Date.now() / 1000), state: 'unreachable', reason: 'host_key'}, 'a changed host key');
    check(advice.dataset.cause === 'host-key' && q('#m13-health-title').textContent === 'This is not the server you paired.', 'a changed host key is explained');
    const repair = q('#m13-health-next [data-next-action="repair"]');
    send(report);
    check(q('#m13-health-next [data-next-action="repair"]') === repair, 'a new report keeps the repair button in place for a tap');
    tap(repair);
    check(q('#m12-access').open && visible(q('#m12-repair-code')), 'Pair again opens Re-pair this server');
    advice = again(reading(), 'a healthy server');
    check(!visible(advice), 'a healthy server shows no problem');
  },

  // ARC-36a: a defaulted class may not hold a key that spends. Saying the work needs one explains
  // that and asks the bundled question before the first Start; an operator's answer is not asked again.
  classConflict({typedEntry, q, send, base, expect, check, tap, visible, posted, pin, bundleTask, session}) {
    const conflict = 'This work needs a key.';
    const refusal = 'This server cannot hold that key.';
    const row = extra => ({machine: 'rented-a', host: '192.0.2.10', port: 22, user: 'arch', pin: pin('A'),
      ai_key_needs_class_answer: false, ai_key_refusal: null, ai_key_class_conflict: null, ...extra});
    const report = (extra, rest = {}) => ({...base(), credit: {account: true, can_start: true},
      poc_targets: [row(extra)], ...rest});
    const box = () => q('[data-class-conflict="rented-a"]');
    const start = () => q('[data-m2-start]');
    const chosen = () => q('[data-needs-ai-key="rented-a"]');
    const choose = on => { if (chosen().checked !== on) chosen().click(); };
    const answered = () => posted().map(item => item?.setup_answer ?? item?.request?.setup_answer).filter(Boolean);
    const defaulted = {ai_key_needs_class_answer: true, ai_key_class_conflict: conflict};
    send(report(defaulted));
    typedEntry('ai-chat', 'a rented server under the default class');
    tap('[data-machine-name="rented-a"]');
    tap('[data-maintenance="repair"]', 'first work');
    expect('installing', 'the server is ready for its first work');
    check(visible(chosen()) && !chosen().checked && !visible(box()) && !start().disabled, 'work the class allows starts without a question');
    choose(true);
    const buttons = () => [...box().querySelectorAll('[data-answer]')];
    check(visible(box()) && box().textContent.startsWith(conflict) && box().textContent.includes('Will this server serve parties you have never met'),
      `the conflict is explained before the question: ${box().textContent}`);
    check(JSON.stringify(buttons().map(button => button.textContent)) === '["No","Yes","Not sure"]' &&
      buttons().every(button => !button.disabled && !button.hasAttribute('aria-pressed') && document.activeElement !== button), 'three answers, none chosen');
    check(start().disabled, 'an unanswered question holds Start');
    choose(false);
    check(!visible(box()) && !start().disabled, 'other work starts without the question');
    choose(true);
    check(visible(box()) && start().disabled, 'choosing it again asks again');
    check(answered().length === 0, 'showing the question answers nothing');
    tap(buttons()[0]);
    check(JSON.stringify(answered()) === '[{"machine":"rented-a","answer":"no"}]', `only the press answers: ${JSON.stringify(answered())}`);
    send(report({}));
    check(!visible(box()) && !visible(chosen()) && !start().disabled, 'an answered No lets the same work start');
    // An explicit restrictive answer: explained, with no question and no Start for that work.
    send(report({ai_key_refusal: refusal}));
    choose(true);
    check(visible(box()) && box().textContent === refusal && !box().querySelector('button') && start().disabled, 'an answered server is not asked again');
    choose(false);
    check(!visible(box()) && !start().disabled, 'its other work still starts');
    // The key's own card, once the server is in use.
    const task = {...bundleTask('rented-a', 'key'), status: 'waiting', verdict: null, revision: 3, verification: [], completed: [],
      ai_key_limit_usd: 5, ai_key_reset_period: 'monthly', proposal: {call_id: 'key-1', tool: {name: 'request_ai_key',
        arguments: {machine: 'rented-a', application: 'Hermes Agent', purpose: 'its own agent'}}}};
    const live = {sessions: [session('session-key', 'rented-a')], tasks: [task]};
    const card = () => q('[data-ai-key-request]');
    const create = () => card().querySelector('[data-ai-key-decision="create"]');
    send(report({ai_key_needs_class_answer: true}, live));
    check(visible(card()) && card().querySelectorAll('[data-machine-class-answer]').length === 3 && create().disabled &&
      card().textContent.includes('Will this server serve parties you have never met'), 'a defaulted server is asked on the key card, and Create key waits');
    card().querySelector('[data-machine-class-answer="only-me"]').click();
    check(!create().disabled, 'No offers Create key');
    send(report({ai_key_refusal: refusal}, live));
    check(visible(card()) && card().textContent.includes(refusal) && !card().querySelector('[data-machine-class-answer]') && !create() &&
      card().querySelector('[data-ai-key-decision="decline"]'), 'an explicit answer is not asked again on the key card');
    send(report({}, live));
    check(!card().querySelector('[data-machine-class-answer]') && !create().disabled, 'a server answered No needs no question');
  },

  // A server whose last reading found the disk 90% full holds Start with the disk text and its check.
  fullDiskStart({typedEntry, q, send, base, expect, check, tap, visible, posted, message, pin}) {
    const reading = available => ({checked_utc: Math.floor(Date.now() / 1000), state: 'read', load1: 10, cores: 2, mem_total: 2048, mem_available: 1024,
      disk_total: 1000, disk_available: available, uptime_secs: 7200, units: [], failed_units: []});
    const answer = health => {
      const asked = posted().map(item => item?.request?.server_health ?? item?.server_health).filter(item => item && !item.unit).at(-1);
      check(Boolean(asked), 'a health read was asked for');
      message({server_health: {request: asked.request, generation: '1', machine: 'disk-a', health}});
    };
    send({...base(), credit: {account: true, can_start: true}, poc_targets: [{machine: 'disk-a', host: 'disk.lan', port: 22, user: 'farseed', pin: pin('D')}]});
    typedEntry('ai-chat', 'a server with a full disk');
    tap('[data-machine-name="disk-a"]');
    expect('machine-detail', 'disk-a');
    answer(reading(0));
    tap('[data-maintenance="repair"]', 'repair');
    expect('installing', 'repair on a full disk');
    const note = q('[data-start-block]');
    check(visible(note) && /disk on disk-a is 100% full/.test(note.textContent) && /Free some space/.test(note.textContent), `a full disk is named before Start: ${note?.textContent}`);
    check(q('[data-m2-start]').disabled && visible(q('[data-start-block-copy]')), 'Start is held and the disk check is offered');
    tap('#m4-back');
    expect('machine-detail', 'back from the held start');
    tap('#m11-check-now');
    answer(reading(500));
    tap('[data-maintenance="repair"]', 'repair again');
    expect('installing', 'repair with room on the disk');
    check(!q('[data-start-block]') && !q('[data-m2-start]').disabled, 'a reading with room lets work start');
    tap('#m4-back');
  },

  // A connection that failed explains itself with next steps and Resume, never the raw reason.
  connection({q, send, base, expect, check, session, visible}) {
    const live = session('live', 'home');
    const report = {...base(), credit: {can_start: true}, sessions: [live],
      poc_targets: [{machine: 'home', host: 'home-lab', port: 22, user: 'farseed', pin: 'SHA256:' + 'A'.repeat(43), relay: 'wss://relay.example.org/farseed/'}]};
    const failed = detail => `transport or authentication failed; check connection configuration: ${detail}`;
    const refused = reason => `relay refused the connection: ${reason}`;
    for (const [reason, pill, advice, link, relay = report.poc_targets[0].relay] of [
      [failed('relay websocket: The connection was closed. The command has not been sent; Resume will try connecting again.'),
        'Relay unreachable', 'certificate warning', true],
      [failed('relay verdict: the relay closed the connection'), 'Relay unreachable', 'relay is not running', true],
      [failed('relay websocket: closed'), 'Relay unreachable', 'this phone is offline', false, 'javascript:alert(1)'],
      [failed('relay websocket: closed'), 'Relay unreachable', 'this phone is offline', false, 'wss://relay.example.org\n/'],
      [refused('destination'), 'Server offline', 'destinations = ["home-lab:22"]'],
      [`collection record read failed: unreachable: ${refused('destination')} for pending call 3 job abc; pending identity retained`,
        'Server offline', 'will not be run twice'],
      [refused('dial'), 'SSH not answering', 'sudo systemctl start ssh'],
      [refused('pass'), 'Relay access needed', 'does not know this phone'],
      [refused('auth'), 'Relay access needed', 'timedatectl set-ntp'],
      [refused('pace'), 'Relay busy', 'Wait ten seconds'],
      [failed('authentication refused: Failure'), 'Sign-in refused', 'pairing command again'],
      [failed('ssh: Disconnected'), 'Connection lost', 'Nothing is run twice'],
      ['host-key mismatch; verify the trusted host pin before Resume', 'Check fingerprint', 'another machine'],
    ]) {
      send({...report, poc_targets: [{...report.poc_targets[0], relay}],
        tasks: [{id: 'task', machine: 'home', start_session: 'live', status: 'paused', pause_reason: reason, goal: live.goal.text,
        requests: 1, steps: 1, limits: {requests: 100, steps: 200}, completed: [], verification: [], cycle_timings: []}]});
      expect('installing', pill);
      const help = q('#m7-connection-help'), shown = document.body.innerText;
      check(visible(help) && help.innerText.toLowerCase().includes(advice.toLowerCase()) && q('#m2-progress .pill').textContent === pill, `${reason}: ${help.innerText}`);
      check(!/transport or auth|refused the connection|websocket|host-key mismatch/.test(shown), `raw reason shown for ${reason}`);
      const anchor = help.querySelector('a');
      check(Boolean(anchor) === Boolean(link) && (!link || (anchor.href === 'https://relay.example.org/farseed/healthz' &&
        anchor.rel === 'noopener noreferrer' && anchor.target === '_blank')),
        `${pill}: relay check link`);
      check([...document.querySelectorAll('button.primary')].some(button => visible(button) && button.textContent === 'Resume'), `${pill}: Resume is offered`);
    }
    send({...report, tasks: []});
    check(!visible(q('#m7-connection-help')), 'the advice closes with its task');
  },

  // A command's output as it is read: the exit status, long output folded to twelve lines, a
  // copy of the whole text, error output on its own and a note when only the first part is held.
  async commandOutput({q, send, base, check, bundleTask, exec, message, settled}) {
    const long = Array.from({length: 20}, (_, line) => `line ${line + 1}`).join('\n') + '\n';
    const [id, tool, outcome] = exec('journalctl -u hermes', 3, long);
    const task = {...bundleTask('machine-a'), completed: [
      [id, tool, {content: {...outcome.content, stderr: 'unit failed\n', stdout_truncated: true}}], exec('hermes --version', 0, 'Hermes 1.2.0\n')]};
    send({...base(), credit: {account: true, can_start: true}, tasks: [task],
      poc_targets: [{machine: 'machine-a', host: 'home-lab', port: 22, user: 'farseed', pin: 'SHA256:' + 'A'.repeat(43)}]});
    q(`[data-commands="${task.id}"]`).click();
    await settled();
    const views = [...document.querySelectorAll('[data-command-output-view]')];
    check(views.length === 2, `each command with output has its view: ${views.length}`);
    const [failed, fine] = views;
    const pills = views.map(view => [view.querySelector('summary .pill').textContent, view.querySelector('summary .pill').dataset.tone]);
    check(JSON.stringify(pills) === JSON.stringify([['Exit 3', 'err'], ['Exit 0', 'ok']]), `exit status pills: ${JSON.stringify(pills)}`);
    const out = failed.querySelector('[data-output-stream="stdout"]'), error = failed.querySelector('[data-output-stream="stderr"]');
    const pre = out.querySelector('pre'), more = out.querySelector('[data-output-more]');
    check(pre.textContent === long && 'folded' in pre.dataset && more.textContent === 'Show all 20 lines', 'twenty lines are folded, and all of them are kept');
    more.click();
    check(!('folded' in pre.dataset) && more.textContent === 'Show the first 12 lines', 'the fold opens');
    more.click();
    check('folded' in pre.dataset, 'the fold closes again');
    check(out.querySelector('[data-output-truncated]').textContent === 'Showing the first 1,024 characters of this output.', 'a cut stream says so');
    check(error.querySelector('pre').textContent === 'unit failed\n' && !error.querySelector('[data-output-truncated]') && !error.querySelector('[data-output-more]'),
      'error output is separate, whole and short');
    check(!fine.querySelector('[data-output-stream="stderr"]') && !('folded' in fine.querySelector('pre').dataset), 'a short result has no fold and no empty error block');
    Object.defineProperty(navigator, 'clipboard', {configurable: true, value: {writeText: async text => { window.copiedOutput = text; }}});
    out.querySelector('[data-output-copy]').click();
    await settled();
    check(window.copiedOutput === long && out.querySelector('[data-output-copy]').textContent === 'Copied', 'Copy takes the whole output, folded or not');
    // A result that arrives by itself keeps both streams and gains its exit status.
    message({command_result: {call: 7, job: 'job-7', exit_status: 0, stdout: 'ok\n', stderr: ''}});
    const card = q('[data-command-result="7"]');
    check(card.querySelector('.pill').textContent === 'Exit 0' && card.querySelectorAll('pre[data-command-output]').length === 2 &&
      card.querySelectorAll('[data-output-copy]').length === 1, 'a single result shows its exit status and both streams');
  },

  // Day-2 on a machine with the bundle: proven tools, repair and health plans, and back again.
  day2({typedEntry, q, send, base, expect, check, tap, bundleTask, backToHome}) {
    const report = {...base(), credit: {account: true, can_start: true}, tasks: [bundleTask('machine-a')],
      poc_targets: [{machine: 'machine-a', host: 'home-lab', port: 22, user: 'farseed', pin: 'SHA256:' + 'A'.repeat(43)}]};
    send(report);
    typedEntry('ai-chat', 'a server and AI credit');
    tap('[data-machine-name="machine-a"]');
    expect('machine-detail', 'machine with the bundle');
    const tools = Object.fromEntries([...document.querySelectorAll('#m2-machine-tools li')].map(li => [li.dataset.tool, li.dataset.verified]));
    check(JSON.stringify(tools) === JSON.stringify({hermes: 'service', openclaw: 'service', 'claude-code': 'cli', codex: 'cli', antigravity: '', t3code: ''}),
      `tools follow their proof: ${JSON.stringify(tools)}`);
    for (const [action, prefix] of [['repair', 'Diagnose broken services'], ['health', 'Check this machine’s health']]) {
      tap(`[data-maintenance="${action}"]`, action);
      // Repair can change verified tools, so a restore point is offered first; health only reads.
      if (action === 'repair') {
        check(q('#m11-approve').open && q('#m11-approve-title').textContent === 'Save a restore point first', 'repair offers a restore point first');
        tap('#m11-approve-skip');
      }
      expect('installing', `${action} plan`);
      const goal = q('#m2-goal-text').textContent;
      check(goal.startsWith(prefix) && goal.includes('hermes.service'), `${action} goal carries the recipes`);
      // Repair compares only the tools verified on this server; health checks any it finds.
      check(goal.includes('agy --version') === (action === 'health'), `${action} goal names antigravity only where it should`);
      tap('#m4-back');
      expect('machine-detail', `back from ${action}`);
    }
    backToHome('day-2');
  },

  // Fix a problem on a server without the bundle plans from what that server runs.
  repairPlain({typedEntry, q, send, base, expect, check, tap, backToHome}) {
    send({...base(), credit: {account: true, can_start: true},
      poc_targets: [{machine: 'plain-a', host: 'plain.lan', port: 22, user: 'farseed', pin: 'SHA256:' + 'C'.repeat(43)}]});
    typedEntry('ai-chat', 'a plain server');
    tap('[data-machine-name="plain-a"]');
    expect('machine-detail', 'plain server');
    tap('[data-maintenance="repair"]', 'repair');
    expect('installing', 'plain repair plan');
    const goal = q('#m2-goal-text').textContent;
    check(goal.startsWith('Diagnose broken services or configuration'), 'the repair goal keeps its opening');
    check(!/hermes|openclaw|claude|codex|antigravity|agy|nodesource|npm|\.local\/bin|AI Bundle/i.test(goal),
      `a plain server's repair goal names no bundle tool or host: ${goal}`);
    check(goal.includes('systemctl --failed') && goal.includes('df -h'), 'the repair goal starts from what the server runs');
    tap('#m4-back');
    expect('machine-detail', 'back from the plain repair');
    backToHome('plain repair');
  },

  // Reopening: an interrupted lifecycle, then the open session's setup screen.
  reopen({q, send, base, expect, check, session}) {
    const live = session('reopened', 'machine-a');
    const task = {id: 'reopened-task', machine: 'machine-a', start_session: 'reopened', status: 'paused', pause_reason: 'interrupted',
      goal: live.goal.text, requests: 1, steps: 1, limits: {requests: 100, steps: 200}, completed: [], verification: [], cycle_timings: []};
    const report = {...base(), credit: {account: true, can_start: true}, poc_targets: [{machine: 'machine-a'}], sessions: [live], tasks: [task]};
    send({...report, lifecycle_state: 'suspended'});
    check(['installing', 'home'].includes(document.body.dataset.screen), 'a suspended lifecycle waits');
    send(report);
    expect('installing', 'reopened into the open session');
    check(q('#m2-plan-approvals').textContent === 'machine-a', 'the reopened session names its machine');
  },

  // Work that only waits for its approval has not failed: no pause, warning or roll-back comes before it.
  awaitingApproval({send, base, needed, expect, check, session, visible}) {
    const live = {...session('live-a', 'rented-a'), pending_requirements: needed.pending('rented-a')};
    const task = {id: 'work-a', machine: 'rented-a', start_session: 'live-a', status: 'paused',
      pause_reason: 'proposal approval pending; review the open requirements card and approve explicitly or reject before Resume',
      goal: live.goal.text, requests: 1, steps: 1, limits: {requests: 100, steps: 200}, completed: [], verification: [], cycle_timings: []};
    const report = {...base(), credit: {account: true, can_start: true}, poc_targets: [{machine: 'rented-a'}], setup: needed.setup, sessions: [live], tasks: [task]};
    send(report);
    expect('installing', 'approval pending');
    const card = document.querySelector('[data-requirements-card].focused-approval');
    const text = document.body.innerText.replace(card?.innerText, ''), failure = /.*(?:paused|action recommended|roll back).*/i;
    check(!failure.test(text), `no failure while the approval waits: ${text.match(failure)?.[0]}`);
    check(visible(card) && text.includes('Needs your decision') && !visible(document.querySelector('#m4-machine')), 'the approval is shown with no order above it, and the step names it');
    send({...report, sessions: [{...live, pending_requirements: undefined}], tasks: [{...task, pause_reason: 'interrupted'}]});
    expect('installing', 'really paused');
    check(failure.test(document.body.innerText), 'a real pause is still named');
  },

  // The rows of the command list, each on one line; tests/command-summary.mjs holds the rule for their text.
  async commandRows({q, send, base, expect, check, session, visible, settled}) {
    const commands = [
      ['cd /opt/app && systemctl restart hermes.service', 'systemctl restart hermes.service'],
      ['curl --proxy-user name:hunter2 https://files.example/hunter2/a', 'curl …'],
      ['cat 0<<EOF\nhunter2\nEOF', 'cat …'],
      ['sudo apt-get install -y curl ca-certificates git nodejs npm && sudo systemctl enable --now openclaw.service', 'sudo apt-get install … curl ca-certificates git nodejs npm && sudo systemctl enable …'],
    ];
    const live = session('live-a', 'machine-a');
    send({...base(), credit: {account: true, can_start: true}, poc_targets: [{machine: 'machine-a'}], sessions: [live], tasks: [{id: 'work-a', machine: 'machine-a', start_session: 'live-a',
      status: 'running', goal: live.goal.text, requests: 1, steps: 1, limits: {requests: 100, steps: 200}, verification: [], cycle_timings: [],
      completed: commands.map(([command], index) => [`call-${index}`, {name: 'exec', arguments: {machine: 'machine-a', command}}, {content: {exit_status: 0, stdout: '', stderr: '', job: `job-${index}`}}])}]});
    expect('installing', 'work with commands');
    q('[data-commands="work-a"]').click();
    await settled();
    const rows = [...document.querySelectorAll('.command-row')];
    const texts = rows.map(row => row.textContent);
    for (const [command, shown] of commands) check(texts.some(text => text === `Ran: ${shown} (finished)`), `${command} shows as ${shown}: ${texts.join(' | ')}`);
    check(!texts.join().includes('hunter2'), 'no secret is shown');
    for (const row of rows) for (let node = row.parentElement; node; node = node.parentElement) if (node.tagName === 'DETAILS') node.open = true;
    const row = rows.find(visible);
    check(row && rows.every(item => !visible(item) || item.getBoundingClientRect().height < 30), 'each command stays on one line');
    expect('installing', 'commands open');
  },

  // Reopening a purchase whose terms changed returns to its review, not to payment.
  reopenPurchase({send, base, expect, backToHome}) {
    send({...base(), procurement: {phase: 'terms_changed', machine: 'rented-a'}});
    expect('rent-confirm', 'reopened purchase with changed terms');
    backToHome('changed terms');
  },

  // Two machines: each detail page shows its own work and tools, and Start names the selected one.
  multiMachine({q, send, base, expect, check, tap, bundleTask, posted, message, visible}) {
    const report = {...base(), credit: {account: true, can_start: true}, tasks: [bundleTask('machine-a')],
      poc_targets: [{machine: 'machine-a', host: 'a.lan', port: 22, user: 'farseed', pin: 'SHA256:' + 'A'.repeat(43)},
        {machine: 'machine-b', host: 'b.lan', port: 22, user: 'farseed', pin: 'SHA256:' + 'B'.repeat(43)}]};
    send(report);
    // The first screen stays the chat; a line per server says its state and opens it.
    expect('ai-chat', 'two machines after unlocking');
    const lines = [...document.querySelectorAll('[data-chat-server]')].map(button => visible(button) && [button.dataset.chatServer, button.querySelector('.pill').textContent]);
    check(lines.length === 2 && lines.every(line => line?.[1]) && ['machine-a', 'machine-b'].every(name => lines.some(line => line[0] === name)), `a line per server: ${JSON.stringify(lines)}`);
    check(posted().some(item => (item?.request ?? item)?.server_health?.machine === 'machine-a'), 'their state is read');
    tap('[data-chat-server="machine-b"]');
    expect('machine-detail', 'the server behind the line');
    check(q('#m2-machine-name').textContent === 'machine-b', 'the pressed server opens');
    tap('#m4-back');
    expect('home', 'two machines');
    const rows = [...document.querySelectorAll('[data-machine-name]')].map(button => button.textContent);
    check(rows.some(text => text.includes('a.lan · Direct SSH4 AI tools verified')) && rows.some(text => text.includes('b.lan · Direct SSHNo AI tools verified yet')),
      `server list counts proven tools: ${rows.join(' | ')}`);
    tap('[data-machine-name="machine-a"]');
    expect('machine-detail', 'machine-a');
    check(q('#m2-machine-name').textContent === 'machine-a' && q('#m2-machine-tools [data-tool="hermes"]').dataset.verified === 'service', 'machine-a tools');
    tap('#m4-back');
    tap('[data-machine-name="machine-b"]');
    expect('machine-detail', 'machine-b');
    check(q('#m2-machine-name').textContent === 'machine-b' && q('#m2-machine-tools [data-tool="hermes"]').dataset.verified === '', 'machine-b tools');
    check(q('#m2-continue').textContent === 'Install the Standard AI Bundle', 'machine-b resumes at its install');
    tap('#m2-continue');
    expect('installing', 'machine-b setup');
    check(q('#m2-plan-approvals').textContent === 'machine-b', 'setup names machine-b');
    // The standard setup starts without any credit left.
    send({...report, credit: {account: true, can_start: false, balance: 0}});
    // A new server's install saves its restore point, with consent to its scope, before Start appears.
    tap('[data-guided-consent]');
    tap('#guided-save');
    const asks = kind => posted().map(item => (item?.request ?? item)?.restore_points).filter(item => item?.ask?.kind === kind);
    const point = '20261222T230000Z-a1b2c3d4';
    message({restore_points: {generation: report.lifecycle_generation, request: asks('preview').at(-1).request,
      approval: ['Saves a restore point on this server.'], step: {kind: 'snapshot', name: point, tools: []}}});
    tap('#m11-approve-yes');
    message({restore_points: {generation: report.lifecycle_generation, request: asks('run').at(-1).request, settled: 'done',
      outcome: {kind: 'saved', verified: true, name: point, bytes: 4096, files: 3}}});
    check(q('[data-work-machine="machine-b"] [data-standard-start]').textContent.includes('needs no AI credit'), 'Start says that no credit is needed');
    tap('[data-work-machine="machine-b"] [data-m2-start]');
    const last = posted().at(-1);
    const started = last?.request?.credit_request;
    check(started?.action === 'start' && started.machine === 'machine-b' && started.goal.startsWith('Install and configure these selected tools')
      && started.template === 'standard-bundle@1' && Object.keys(started.options).join() === 'hermes,t3code'
      && started.goal.includes(`Verified restore point ${point}`), `Start names machine-b with the standard setup: ${JSON.stringify(last)}`);
    tap('#m4-back');
    tap('[data-machine-name="machine-a"]');
    expect('machine-detail', 'back to machine-a');
    check(q('#m2-machine-name').textContent === 'machine-a', 'switching back shows machine-a');
  },

  // Several servers on the home screen: each card's health, route, tools and open work, and each
  // server's own choices and folds while the page moves between them.
  async fleet({typedEntry, q, send, base, expect, check, tap, bundleTask, session, backToHome, relock, settled, answerPoints, delivered, pin}) {
    const health = 'Check this machine’s health using only read-only commands.';
    const live = session('live-c', 'machine-c', {goal: {text: health}});
    const paused = {id: 'check-c', machine: 'machine-c', start_session: 'live-c', status: 'paused', pause_reason: 'interrupted', goal: health,
      requests: 1, steps: 1, limits: {requests: 100, steps: 200}, completed: [], verification: [], cycle_timings: []};
    const report = {...base(), credit: {account: true, can_start: true}, sessions: [live],
      tasks: [bundleTask('machine-a'), bundleTask('machine-b'), paused],
      poc_targets: [{machine: 'machine-a', host: 'home-lab', port: 22, user: 'farseed', pin: pin('A'), relay: 'wss://relay.example.org/farseed/'},
        {machine: 'machine-b', host: 'b.lan', port: 22, user: 'farseed', pin: pin('B'), latest_work: {status: 'complete', verdict: delivered}},
        {machine: 'machine-c', host: 'c.lan', port: 22, user: 'farseed', pin: pin('C')},
        {machine: 'machine-d', host: 'd.lan', port: 22, user: 'farseed', pin: pin('D')}]};
    localStorage.setItem('farseed-servers', JSON.stringify({vault: 'A'.repeat(22),
      known: {'machine-a': {route: 'relay'}}}));
    send(report);
    expect('installing', 'the open session reopens');
    backToHome('open session');
    const cards = () => Object.fromEntries([...document.querySelectorAll('#m2-home-machines [data-machine-name]')].map(card =>
      [card.dataset.machineName, [card.querySelector('.pill').textContent, ...[...card.querySelectorAll(':scope > span')].map(line => line.textContent)]]));
    const proven = '4 AI tools verified · Hermes is the default assistant';
    // The server that most needs a look comes first; equal states keep their saved order.
    const fleet = JSON.stringify({
      'machine-c': ['Paused', 'c.lan · Direct SSH', 'No AI tools verified yet', 'Work session paused · Check Health'],
      'machine-d': ['Setup pending', 'd.lan · Direct SSH', 'No AI tools verified yet'],
      'machine-a': ['Healthy', 'home-lab · Via relay relay.example.org', proven],
      'machine-b': ['Healthy', 'b.lan · Direct SSH', proven],
    });
    // Until the vault says what it knows of their restore points, neither server is called healthy.
    check(JSON.stringify(cards()) === fleet.replaceAll('"Healthy"', '"Checking…"'), `fleet cards before the vault's view: ${JSON.stringify(cards())}`);
    answerPoints();
    check(JSON.stringify(cards()) === fleet, `fleet cards: ${JSON.stringify(cards())}`);

    // Newer work elsewhere leaves only a heading of machine-b's install in the report.
    const heading = {id: 'install-machine-b', machine: 'machine-b', summary: true, status: 'complete', verdict: delivered,
      start_session: 'session-install-machine-b', goal: 'Install and configure these selected tools on this machine: Hermes.'};
    const later = {...report, tasks: [bundleTask('machine-a'), heading, paused]};
    send(later);
    expect('home', 'machine-b’s install is now a heading');
    check(JSON.stringify(cards()) === fleet, `the cards keep what was verified: ${JSON.stringify(cards())}`);
    const pills = () => JSON.stringify([...document.querySelectorAll('#m2-machine-tools li')].map(li => li.dataset.verified));

    tap('[data-machine-name="machine-a"]');
    expect('machine-detail', 'machine-a');
    check(q('#m2-machine-summary').textContent === 'home-lab · farseed · Via relay relay.example.org', 'machine-a names its relay');
    tap('#m8-backups summary');
    tap('#m2-task-logs summary');
    tap('[data-maintenance="bundle"]');
    q('[name="bundle-tool"][value="codex"]').click();
    q('#m2-custom-goal').value = 'Use the staging profile.';
    tap('#m2-customize button[value="apply"]');
    await settled();
    tap('#m11-approve-skip');
    expect('installing', 'machine-a manage plan');
    const goal = q('#m2-goal-text').textContent;
    check(goal.includes('Use the staging profile.') && !goal.includes('Codex'), 'the plan carries machine-a’s own choices');
    tap('#m4-back');
    expect('machine-detail', 'back on machine-a');
    tap('#m4-back');
    tap('[data-machine-name="machine-b"]');
    expect('machine-detail', 'machine-b');
    check(pills() === JSON.stringify(['service', 'service', 'cli', 'cli', '', '']), `machine-b keeps its verified tools: ${pills()}`);
    check(!q('#m8-backups').open && !q('#m2-task-logs').open, 'folds opened on machine-a stay closed on machine-b');
    tap('[data-maintenance="bundle"]');
    check([...document.querySelectorAll('[name="bundle-tool"]')].every(box => box.checked) && q('#m2-custom-goal').value === '',
      'machine-b starts from the standard bundle, without machine-a’s text');
    q('#m2-customize').close('');
    expect('machine-detail', 'machine-b unchanged');
    tap('#m4-back');
    tap('[data-machine-name="machine-a"]');
    expect('machine-detail', 'machine-a again');
    check(q('#m8-backups').open && q('#m2-task-logs').open, 'machine-a keeps its open folds');
    tap('[data-maintenance="bundle"]');
    check(!q('[name="bundle-tool"][value="codex"]').checked && q('#m2-custom-goal').value === 'Use the staging profile.', 'machine-a keeps its choices');
    q('#m2-customize').close('');
    tap('#m4-back');
    expect('home', 'home again');

    // A lock forgets the choices but not what this phone saw verified.
    tap('#tau-lock');
    relock();
    expect('vault-unlock', 'locked');
    send({...later, sessions: [], tasks: [heading]});
    typedEntry('ai-chat', 'unlocked with only a heading left');
    check(cards()['machine-a'][2] === proven && cards()['machine-b'][2] === proven, `verified tools outlive the lock: ${JSON.stringify(cards())}`);
    tap('[data-machine-name="machine-a"]');
    check(!q('#m8-backups').open && pills() === JSON.stringify(['service', 'service', 'cli', 'cli', '', '']), 'machine-a after the lock');
    relock();
    send({...later, vault: 'B'.repeat(22), sessions: [], tasks: [heading]});
    typedEntry('ai-chat', 'different vault with the same machine names');
    check(cards()['machine-a'][1] === 'home-lab · SSH route unrecorded' &&
      cards()['machine-b'][2] === 'No AI tools verified yet', 'route and evidence are scoped to the original vault');
    for (const method of ['getItem', 'setItem', 'removeItem']) {
      Storage.prototype[method] = () => { throw new DOMException('Storage refused', 'SecurityError'); };
    }
    relock();
    send({...later, sessions: [], tasks: [bundleTask('machine-a')]});
    typedEntry('ai-chat', 'storage refused');
    check(cards()['machine-a'][2] === proven, 'live task evidence works with storage refused');
  },

  // Settings backups on the machine page: out of the quick actions, with their own plans.
  backups({typedEntry, q, send, base, expect, check, tap, bundleTask, session, exec, visible, delivered, pin}) {
    const report = {...base(), credit: {account: true, can_start: true}, tasks: [bundleTask('machine-a')],
      poc_targets: [{machine: 'machine-a', host: 'a.lan', port: 22, user: 'farseed', pin: pin('A')}]};
    send(report);
    typedEntry('ai-chat', 'a server and AI credit');
    tap('[data-machine-name="machine-a"]');
    expect('machine-detail', 'machine with the bundle');
    const quick = [...q('#m2-dashboard .step .quick-actions').querySelectorAll('button')].filter(visible).map(button => button.textContent);
    check(JSON.stringify(quick) === JSON.stringify(['Fix a problem', 'Check health with AI', 'Manage tools']), `quick actions: ${quick}`);
    check(!visible(q('[data-maintenance="backup"]')), 'backups stay folded until asked for');
    tap('#m8-backups summary');
    expect('machine-detail', 'backups open');
    check(q('#m8-backup-latest').textContent === 'No backup taken from this phone yet.', 'no backup yet');
    for (const [action, title, words] of [['backup', 'Back up settings', ['Back up the settings', '~/.farseed/backups/YYYYMMDDTHHMMSSZ', '~/.claude.json', 'umask 077']],
      ['restore', 'Restore settings', ['Restore the settings', 'Ask me to approve', 'followed by -before-restore', 'restart hermes.service']]]) {
      tap(`[data-maintenance="${action}"]`);
      expect('installing', `${action} plan`);
      const goal = q('#m2-goal-text').textContent;
      check(q('#installing-title').textContent === title && words.every(word => goal.includes(word)) && goal.startsWith(words[0]), `${action} goal: ${goal.slice(0, 80)}`);
      tap('#m4-back');
      expect('machine-detail', `back from ${action}`);
    }
    const goal = goalText('backup', [], '');
    const listing = (...names) => exec(listBackups, 0, ['Backups:', ...names, 'End backups.', ''].join('\n'));
    const saved = {...bundleTask('machine-a', 'backup-a'), goal, completed: [
      listing('20261217T014000Z'), listing('20261218T014000Z', '20261231T030000Z-before-restore', '20261301T000000Z', '20261217T014000Z')]};
    send({...report, tasks: [saved, bundleTask('machine-a')]});
    expect('machine-detail', 'backup taken');
    check(q('#m8-backup-latest').textContent === 'Last backup: 2026-12-18 01:40 UTC.', q('#m8-backup-latest').textContent);
    send({...report, tasks: [{id: 'backup-a', machine: 'machine-a', summary: true, status: 'complete', verdict: delivered, goal}]});
    check(q('#m8-backup-latest').textContent === 'Last backup: 2026-12-18 01:40 UTC.', 'the backup stays known once its task is only a heading');
    // A session reopened after a reload has no draft: its saved goal still names the action.
    const live = session('live', 'machine-a', {goal: {text: goal}});
    send({...report, sessions: [live], tasks: [{id: 'running', machine: 'machine-a', start_session: 'live', status: 'running', goal,
      requests: 1, steps: 1, limits: {requests: 100, steps: 200}, completed: [], verification: [], cycle_timings: []}]});
    tap('#m2-continue');
    expect('installing', 'open backup session');
    check(q('#installing-title').textContent === 'Back up settings', 'the reopened session names its action');
    tap('#m4-back');
    tap('#m4-back');
    expect('home', 'home with open work');
    check(q('[data-machine-name="machine-a"] [data-server-work]').textContent === 'Work session open · Back Up Settings', 'the card names the open work');
    const restore = goalText('restore', [], '');
    const undo = '20261218T015000Z-before-restore';
    const result = {...bundleTask('machine-a', 'restore-a', 'live'), goal: restore};
    tap('[data-machine-name="machine-a"]');
    expect('installing', 'return to the open work');
    send({...report, sessions: [{...live, goal: {text: restore}}], tasks: [{...result, completed: [listing(undo), listing(undo)]}]});
    expect('ready', 'restore health passed with only an old undo copy');
    check(q('#m4-verdict').textContent.includes('did not confirm a new before-restore copy'), 'old copy cannot confirm the restore');
    send({...report, sessions: [{...live, goal: {text: restore}}], tasks: [{...result, completed: [listing(), listing(undo)]}]});
    check(q('#ready-title').textContent === 'machine-a settings are restored', 'a verified new undo copy confirms restore');
  },

  // Removing a server from the list: reminders first, nothing sent anywhere, and a way back.
  offboard({typedEntry, q, send, base, expect, check, tap, bundleTask, session, message, posted, visible, relock, answerPoints, pin}) {
    const report = {...base(), credit: {account: true, can_start: true}, tasks: [bundleTask('machine-a')],
      procurement: {phase: 'handed_off', machine: 'machine-b'},
      poc_targets: [{machine: 'machine-a', host: 'home-lab', port: 22, user: 'farseed', pin: pin('A'), relay: 'wss://relay.example.org/farseed/',
        application_inference_keys: [{application: 'Hermes Agent'}]},
      {machine: 'machine-b', host: '192.0.2.10', port: 22, user: 'arch', pin: pin('B')}]};
    localStorage.setItem('farseed-servers', JSON.stringify({vault: 'A'.repeat(22),
      known: {'machine-a': {route: 'relay'}}}));
    send(report);
    typedEntry('ai-chat', 'servers and AI credit');
    tap('[data-machine-name="machine-a"]');
    tap('#m2-task-logs summary');
    tap('#m8-remove');
    expect('remove-server', 'removal reminders');
    const steps = q('#m8-remove-steps').innerText;
    check(q('#remove-server-title').textContent === 'Remove machine-a?' && steps.includes('stop farseed-relay agent') && steps.includes('[[agent]] entry')
      && steps.includes('home-lab:22 from this browser’s [[client]] destinations') && steps.includes('~/.ssh/authorized_keys for farseed'), steps);
    const keys = () => q('#m8-remove-keys').textContent;
    check(keys().startsWith('No AI key left over from an ended session is known.') && keys().includes('Removing the server here revokes nothing.')
      && !visible(q('#m8-review-keys')), keys());
    message({credit_leftover: {count: 1, line: 'leftover-line'}});
    expect('remove-server', 'a leftover AI key');
    check(keys().startsWith('An AI key left over from ended sessions is still active. Revoke stops it from being used.'), keys());
    tap('#m8-review-keys');
    expect('ai-credit', 'AI keys');
    const revoke = q('[data-credit-leftover] button');
    check(visible(revoke) && revoke.textContent === 'Revoke' && !revoke.disabled && revoke.getBoundingClientRect().height >= 44, 'Revoke is offered at touch size');
    check(q('#m4-credit-note').textContent.includes('Revoke'), 'the screen says where Revoke is');
    const sent = posted().length;
    tap(revoke);
    check(posted().length === sent + 1 && posted().at(-1).request.credit_request.action === 'revoke_leftover'
      && posted().at(-1).request.credit_request.line === 'leftover-line', 'only the press revokes, and it names the key');
    message({credit_leftover: null});
    expect('ai-credit', 'revoked');
    check(!q('[data-credit-leftover]'), 'the line clears once revoked');
    tap('#m4-back');
    expect('remove-server', 'back to the reminders');
    check(keys().startsWith('No AI key left over'), keys());

    // Open work blocks the removal: it would run unseen.
    const live = session('live', 'machine-a');
    send({...report, sessions: [live]});
    expect('remove-server', 'open work');
    check(q('#m8-remove-confirm').disabled && q('#m8-remove-blocked').textContent.includes('End the open work session first'), 'open work blocks removal');
    send(report);
    const before = posted().length;
    tap('#m8-remove-confirm');
    expect('home', 'removed');
    check(posted().slice(before).every(({request}) => request?.page_aggregate),
      'removing a server sends only the local display check');
    check(!q('[data-machine-name="machine-a"]') && visible(q('[data-machine-name="machine-b"]')) && q('#m8-home-notice').textContent.includes('machine-a was removed'),
      'machine-a left the list');
    tap('#m4-vault-options summary');
    expect('home', 'vault settings');
    check(visible(q('[data-restore-server="machine-a"]')), 'Vault settings offers the restore');

    tap('[data-machine-name="machine-b"]');
    tap('#m2-task-logs summary');
    tap('#m8-remove');
    expect('remove-server', 'rented server');
    check(q('#m8-remove-steps').innerText.includes('cancels nothing with the provider') && !q('#m8-remove-steps').innerText.includes('farseed-relay agent'),
      'a rented server keeps its own reminders');
    tap('#m8-remove-confirm');
    expect('home', 'no servers listed');
    check(visible(q('#m4-empty-hero')) && visible(q('#m2-new')) && visible(q('#m2-existing')) && !visible(q('#m2-home-machines-card')),
      'an empty list offers both paths again');
    check(JSON.parse(localStorage.getItem('farseed-servers')).removed.join() === 'machine-a,machine-b', 'the removed names are kept on this phone');

    tap('#tau-lock');
    relock();
    send(report);
    typedEntry('ai-chat', 'unlocked');
    check(!q('[data-machine-name]') && document.querySelectorAll('[data-restore-server]').length === 2, 'removed servers stay removed after a lock');
    tap('[data-restore-server="machine-a"]');
    expect('home', 'restored');
    check(q('[data-machine-name="machine-a"] .pill').textContent === 'Checking…', 'machine-a waits for the vault’s view after the lock');
    answerPoints();
    const card = q('[data-machine-name="machine-a"]');
    check(card?.querySelector('.pill').textContent === 'Healthy' && card.textContent.includes('4 AI tools verified')
      && q('#m8-home-notice').textContent === 'machine-a is back in your list.', 'machine-a is back as it was');
    // Open work on a removed server brings it back into view.
    send({...report, sessions: [session('live-b', 'machine-b')]});
    check(document.body.dataset.screen === 'installing' && q('#m2-plan-approvals').textContent === 'machine-b', 'open work on a removed server is shown');
  },

  // A server removed from the list keeps a removal an earlier version saved for it: Devices lists
  // it, Show devices reads it with no Revoke there, and the vault's next report clears it.
  hiddenDevices({q, send, base, expect, check, tap, message, posted, visible, pin}) {
    const report = {...base(), revocations: {'machine-b': ['old-phone']}, poc_targets: [
      {machine: 'machine-a', host: '192.0.2.1', port: 22, user: 'farseed', pin: pin('A')},
      {machine: 'machine-b', host: '192.0.2.2', port: 22, user: 'farseed', pin: pin('B')}]};
    localStorage.setItem('farseed-servers', JSON.stringify({vault: 'A'.repeat(22), removed: ['machine-b']}));
    send(report);
    expect('home', 'one server removed from the list');
    check(!q('[data-machine-name="machine-b"]'), 'machine-b is not listed on Home');
    tap('#m4-vault-options summary');
    expect('home', 'vault settings');
    const server = name => q(`[data-device-server="${name}"]`);
    check(visible(server('machine-b')) && server('machine-b').textContent.includes('Removed from your list')
      && server('machine-b').textContent.includes('old-phone: a removal an earlier version saved for later')
      && server('machine-b').textContent.includes('put this server back in your list'), 'Devices lists the removed server with its saved removal');
    // Each read is answered as the worker answers: a health read of a listed server first, which
    // releases a key read held behind it, then each server's key list, read just now.
    const answer = (settled, unsettled) => {
      for (const asked of posted().map(item => (item?.request ?? item)?.server_health).filter(item => item && !item.unit)) {
        message({server_health: {request: asked.request, generation: '1', machine: asked.machine, health: {checked_utc: Math.floor(Date.now() / 1000),
          state: 'read', load1: 0, cores: 2, mem_total: 2048, mem_available: 1024, disk_total: 1000, disk_available: 500, uptime_secs: 7200, units: [], failed_units: []}}});
      }
      const asks = posted().map(item => (item?.request ?? item)?.devices).filter(item => item?.ask?.kind === 'keys');
      for (const {ask, request} of asks) {
        message({devices: {kind: 'keys', request, generation: '1', settled, keys: {machine: ask.machine, untagged: 1, untagged_sha256: 'e'.repeat(64),
          tagged: [{label: 'phone-b', fingerprint: pin('C'), matches: true, this_device: false, last_signin: null}],
          this_label: 'device-abcdef', this_fingerprint: pin('D'), unsettled: ask.machine === 'machine-b' ? unsettled : null}}});
      }
      posted().splice(0);
      return asks.map(({ask}) => ask.machine).sort().join();
    };
    tap('#m12-devices-check');
    check(answer(false, 'This read found no line under old-phone, but the vault could not record that, so it is still listed. Show devices again to clear it.')
      === 'machine-a,machine-b', 'Show devices reads the removed server too');
    expect('home', 'keys read, the removal not recorded');
    check(server('machine-b').textContent.includes('the vault could not record that') && server('machine-b').textContent.includes('old-phone: a removal'),
      'a removal the vault could not record stays listed, with the reason');
    check(server('machine-b').querySelector('[data-device-label="phone-b"]') && !server('machine-b').querySelector('[data-revoke]')
      && server('machine-a').querySelector('[data-revoke="phone-b"]'), 'the removed server is read only');
    tap('#m12-devices-check');
    check(answer(true, null) === 'machine-a,machine-b', 'Show devices reads both again');
    send({...report, revocations: undefined});
    expect('home', 'the removal settled');
    check(!server('machine-b') && visible(server('machine-a')), 'once settled, the removed server leaves Devices');
  },

  // A line whose tag names another key has no Revoke. A key change whose answer the vault's lock
  // swallowed is said at its server after the unlock, until that server's key list is read.
  lostKeyEdit({q, send, base, expect, check, tap, message, posted, pin, relock}) {
    const report = {...base(), poc_targets: ['machine-a', 'machine-b'].map((machine, i) => ({machine, host: `192.0.2.${i + 1}`, port: 22, user: 'farseed', pin: pin('A')}))};
    send(report);
    tap('#m4-vault-options summary');
    const lost = name => q(`[data-device-server="${name}"]`).textContent.includes('It may have been made');
    const asked = kind => posted().map(item => (item?.request ?? item)?.devices).filter(item => item?.ask?.kind === kind);
    const list = unread => {
      tap('#m12-devices-check');
      for (const {server_health: read} of posted().map(item => item?.request ?? item).filter(item => item?.server_health && !item.server_health.unit))
        message({server_health: {request: read.request, generation: '1', machine: read.machine, health: {checked_utc: Math.floor(Date.now() / 1000),
          state: 'read', load1: 0, cores: 2, mem_total: 2048, mem_available: 1024, disk_total: 1000, disk_available: 500, uptime_secs: 7200, units: [], failed_units: []}}});
      for (const {ask: {machine}, request} of asked('keys'))
        message({devices: {kind: 'keys', request, generation: '1', settled: false, ...(machine === unread ? {error: 'The server did not answer.'} : {keys: {machine, untagged: 0, untagged_sha256: 'e'.repeat(64),
          tagged: [{label: 'phone-b', fingerprint: pin('C'), key: pin('C'), matches: true, this_device: false, last_signin: null},
            {label: 'phone-b', fingerprint: pin('C'), key: pin('E'), matches: false, this_device: false, last_signin: null}],
          this_label: 'device-abcdef', this_fingerprint: pin('D'), unsettled: null}})}});
      posted().splice(0);
    };
    list();
    const rows = [...document.querySelectorAll('[data-device-server="machine-b"] [data-device-label="phone-b"]')];
    check(rows.length === 2 && rows[0].querySelector('[data-revoke]') && !rows[1].querySelector('[data-revoke]')
      && rows[1].textContent.includes(`the line holds ${pin('E')}. Farseed leaves it`), 'a line with a wrong tag names its key and has no Revoke');
    check(!lost('machine-a') && !lost('machine-b'), 'nothing was lost yet');
    tap('[data-device-server="machine-b"] [data-revoke="phone-b"]');
    check(asked('revoke').map(({ask}) => ask.fingerprints.join()).join() === pin('C'), 'Revoke names only the key on the line whose tag matches');
    posted().splice(0);
    tap('#tau-lock');
    relock();
    check(!document.body.innerText.includes('It may have been made'), 'nothing is said while the vault is locked');
    send(report);
    expect('home', 'unlocked');
    check(!lost('machine-a') && lost('machine-b'), 'after the unlock the server says that the change may have been made');
    list('machine-b');
    check(lost('machine-b'), 'another server’s list does not settle it');
    list();
    check(!lost('machine-b'), 'its own list does');
    const add = () => {
      if (!q('#m12-add-device').open) tap('#m12-add-device summary');
      q('#m12-add-code').value = 'farseed-request';
      tap('#m12-add-check');
      message({devices: {kind: 'inspect', request: asked('inspect').at(-1).request, generation: '1', settled: false,
        inspect: {label: 'phone-c', servers: [{machine: 'machine-a', fingerprint: pin('F')}]}}});
      tap('#m12-add-approve');
      return asked('authorize').at(-1).request;
    };
    add();
    posted().splice(0);
    tap('#tau-lock');
    relock();
    localStorage.setItem('farseed-servers', JSON.stringify({vault: 'A'.repeat(22), removed: ['machine-b']}));
    send({state: 'unlocked', lifecycle_state: 'reconciling', seed_backup_stage: 'inactive', error: 'Reconciliation required.'});
    send(report);
    check(lost('machine-a') && lost('machine-b'), 'a server outside the review, or removed from the list, may have the new key too');
    list('machine-a');
    check(lost('machine-a') && !lost('machine-b') && q('[data-device-server="machine-b"] [data-device-label]') && !q('[data-device-server="machine-b"] [data-revoke]'),
      'the removed server’s keys are shown without Revoke');
    message({devices: {kind: 'authorize', request: add(), generation: '1', settled: false, servers: [{machine: 'machine-a', added: true, keys: {machine: 'machine-a',
      untagged: 0, untagged_sha256: 'e'.repeat(64), tagged: [], this_label: 'device-abcdef', this_fingerprint: pin('D')}}]}});
    check(!lost('machine-a'), 'the list that a later edit read settles it too');
  },

  // The storage warning, the recovery phrase shown again, App Lock and unlock, with no dead end.
  async recovery({typedEntry, q, send, base, expect, check, tap, bundleTask, message, posted, visible, relock, settled, answerPoints, pin}) {
    const report = {...base(), credit: {account: true, can_start: true}, tasks: [bundleTask('machine-a')], seed_backup_completion: 'skipped',
      poc_targets: [{machine: 'machine-a', host: 'a.lan', port: 22, user: 'farseed', pin: pin('A')}]};
    send(report);
    await settled();
    typedEntry('ai-chat', 'home');
    const note = q('#tau-persist');
    check(visible(note) && note.dataset.state === 'refused' && !note.closest('details') && note.textContent.includes('Bookmark this page') && !note.textContent.includes('Chrome'),
      'a refused storage request is in view on the home screen');
    window.storageGranted = true;
    tap('[data-persist-check]');
    await settled();
    expect('home', 'storage granted');
    check(note.dataset.state === 'granted' && !visible(note) && note.closest('#m4-vault-options'), 'a granted request moves into Vault settings');
    tap('#m4-vault-options summary');
    expect('home', 'vault settings');
    check(visible(note) && visible(q('#tau-redisplay')) && q('#tau-redisplay').textContent === 'Show recovery phrase again', 'Vault settings offers the phrase again');

    const words = 'abandon ability able about above absent absorb abstract absurd abuse access accident';
    tap('#tau-redisplay');
    expect('vault-unlock', 'locking to show the phrase');
    relock();
    expect('vault-unlock', 'locked to show the phrase');
    check(q('#tau-store-explanation').textContent.includes('Enter the local passphrase again to show the seed backup'), 'the lock says why');
    q('#tau-passphrase').value = 'correct horse battery';
    tap('#tau-unlock');
    check(posted().at(-1).request.seed_backup_redisplay instanceof Uint8Array, 'unlocking asks for the phrase');
    send({...report, seed_backup_stage: 'showing_words'});
    message({seed_backup_display: words});
    expect('vault-seed', 'the phrase again');
    const shown = [...document.querySelectorAll('#tau-seed-backup-words li')].filter(visible).map(item => item.textContent);
    check(shown.join(' ') === words, `twelve words: ${shown.length}`);
    tap('#tau-seed-backup-answer');
    check(!q('#tau-seed-backup-words'), 'the words are cleared once written down');
    send({...report, seed_backup_stage: 'answering'});
    expect('vault-seed', 're-entry');
    check(q('#tau-seed-backup-state').textContent.includes('You asked to see the words again') && visible(q('#tau-seed-backup-skip')), 're-entry or skip');
    q('#tau-seed-backup-input').value = words;
    tap('#tau-seed-backup-check');
    check(posted().at(-1).request.seed_backup_reentry instanceof Uint8Array && q('#tau-seed-backup-input').value === '', 'the check sends the words and clears them');
    send({...report, seed_backup_completion: 'full_reentry'});
    typedEntry('ai-chat', 'home after the phrase');
    check(q('[data-machine-name="machine-a"] .pill').textContent === 'Checking…', 'machine-a waits for the vault’s view');
    answerPoints();
    check(q('[data-machine-name="machine-a"] .pill').textContent === 'Healthy', 'the servers are as they were');

    tap('#tau-lock');
    expect('vault-unlock', 'App Lock');
    relock();
    expect('vault-unlock', 'locked');
    check(visible(q('#tau-unlock')) && !visible(q('#tau-poc')), 'a locked vault shows only its unlock');
    send(report);
    typedEntry('ai-chat', 'unlocked');
    check(q('[data-machine-name="machine-a"] [data-server-tools]').textContent.startsWith('4 AI tools verified'), 'unlock returns to the same servers');
  },

  // A wrong passphrase: Show and Hide, the inline message, a fresh worker and no reload; a press
  // made before that worker is ready is kept for it. A real refusal keeps its Reload page.
  wrongPassphrase({q, send, base, expect, check, tap, message, posted, visible}) {
    const locked = {state: 'locked', seed_backup_stage: 'inactive', lifecycle_state: 'running', lifecycle_generation: '1'};
    const unlocks = () => posted().filter(sent => sent.request?.unlock instanceof Uint8Array);
    send(locked);
    expect('vault-unlock', 'locked');
    const field = q('#tau-passphrase'), reveal = q('[data-reveal="tau-passphrase"]');
    field.value = 'not the passphrase';
    tap(reveal);
    check(field.type === 'text' && reveal.textContent === 'Hide' && reveal.getAttribute('aria-pressed') === 'true' &&
      reveal.getAttribute('aria-label') === 'Hide passphrase' && field.autocomplete === 'current-password' && field.value === 'not the passphrase',
      'Show draws the passphrase and keeps the field a password field for the browser');
    expect('vault-unlock', 'passphrase shown');
    tap(reveal);
    check(field.type === 'password' && reveal.textContent === 'Show' && reveal.getAttribute('aria-pressed') === 'false', 'Hide covers it again');
    tap(reveal);
    const before = workers.length;
    tap('#tau-unlock');
    check(field.type === 'password' && field.value === '' && unlocks().length === 1, 'sending covers and clears the passphrase');
    message({store: {store_state: 'refused', store_reason: 'wrong passphrase, or the store was modified'}});
    expect('vault-unlock', 'wrong passphrase');
    check(workers.length === before + 1, 'a fresh worker replaced the refused one');
    check(visible(field) && visible(q('#tau-unlock')) && !q('#tau-unlock').disabled && !q('#tau-store').inert && q('#tau-loading').hidden &&
      document.activeElement === field, 'the passphrase field and Unlock stay in use');
    check(q('#tau-step-store-error').textContent === 'The vault did not open. The passphrase may be wrong, or the saved vault was changed. Try again.', 'the refused passphrase is explained inline');
    check(!visible(q('#m10-reload')) && !posted().some(sent => sent.request?.erase_vault), 'nothing asks for a reload and nothing is erased');
    field.value = 'the right passphrase';
    tap('#tau-unlock');
    check(unlocks().length === 1, 'a press before the fresh worker is ready is held');
    message({harness_ready: 'flows'});
    message({store: {store_state: 'in-use'}});
    check(unlocks().length === 1 && document.body.dataset.screen === 'vault-unlock', 'the old worker’s lock is waited for');
    send(locked);
    check(unlocks().length === 2 && new TextDecoder().decode(unlocks().at(-1).request.unlock) === 'the right passphrase',
      'the held press reaches the fresh worker');
    send(base());
    expect('home', 'the right passphrase opens the vault without a reload');
    send(locked);
    expect('vault-unlock', 'locked again');
    check(q('#tau-step-store-error').textContent === '', 'the earlier message is gone');
    const count = workers.length;
    message({store: {store_state: 'refused', store_reason: 'envelope is not JSON'}});
    expect('vault-unlock', 'a store this browser refuses');
    check(workers.length === count && visible(q('#m10-reload')) && q('#tau-store-explanation').textContent.includes('envelope is not JSON') &&
      !visible(field), 'a real refusal stays refused, with Reload page');
    check(q('#m10-forgot summary').textContent === 'Start over without this vault', 'a refused vault can still be started over');
  },

  // Forgot passphrase: collapsed, two presses of the operator's own, and back to creating a vault.
  forgot({q, send, expect, check, tap, message, posted, visible}) {
    const locked = {state: 'locked', seed_backup_stage: 'inactive', lifecycle_state: 'running', lifecycle_generation: '1'};
    const erases = () => posted().filter(sent => sent.request?.erase_vault === true).length;
    send(locked);
    expect('vault-unlock', 'locked');
    const fold = q('#m10-forgot');
    check(visible(fold) && !fold.open && !visible(q('#m10-start-over')) && fold.querySelector('summary').textContent === 'Forgot passphrase?', 'the way out is collapsed');
    tap('#m10-forgot summary');
    expect('vault-unlock', 'forgot opened');
    check(fold.innerText.includes('cannot be reset') && fold.innerText.includes('12 recovery words') && !visible(q('#m10-erase')), 'what starting over costs is said first');
    tap('#m10-start-over');
    expect('vault-unlock', 'start over asked');
    check(erases() === 0 && visible(q('#m10-erase')) && q('#m10-erase').textContent === 'Erase local vault', 'the first press only asks');
    tap('#m10-erase-cancel');
    check(erases() === 0 && !visible(q('#m10-erase')) && visible(q('#m10-start-over')), 'Keep the vault withdraws the question');
    tap('#m10-start-over');
    tap('#m10-erase');
    check(erases() === 1 && q('#m10-erase').disabled, 'the second press asks the worker to erase, once');
    message({vault_erased: false});
    expect('vault-unlock', 'erase failed');
    check(q('#m10-erase-status').textContent.includes('could not be erased') && !q('#m10-erase').disabled, 'a failed erase says so and keeps the vault');
    tap('#m10-erase');
    const before = workers.length;
    message({vault_erased: true});
    check(workers.length === before + 1, 'the erased vault’s worker is replaced');
    message({harness_ready: 'flows'});
    send({state: 'none', seed_backup_stage: 'inactive', lifecycle_state: 'running', lifecycle_generation: '1'});
    expect('vault-create', 'starting over returns to creating a vault');
    check(visible(q('#m10-mode-restore')) && visible(q('#tau-create')) && !visible(fold), 'a new vault or a restore is offered');
    const beforeRefusal = erases();
    send({state: 'refused', store_reason: 'records without an envelope'});
    expect('vault-unlock', 'interrupted restore');
    check(q('#tau-store-explanation').textContent.includes('Start over without this vault') && !fold.open && erases() === beforeRefusal,
      'an interrupted restore explains how to retry, with no erase request');
  },

  // Restore form constraints and mobile keyboard behavior. The drill exercises Rust refusals.
  restoreForm({q, send, base, expect, check, tap, posted, visible, pin}) {
    const none = {state: 'none', seed_backup_stage: 'inactive', lifecycle_state: 'running', lifecycle_generation: '1'};
    const restores = () => posted().filter(sent => sent.request?.restore);
    send(none);
    tap('#welcome-start');
    expect('vault-create', 'no vault');
    check(visible(q('#m10-words-warning')) && q('#m10-words-warning').textContent.includes('Stay on this screen until you have copied them. Leaving it hides them.'),
      'the warning comes before the words');
    tap('#m10-mode-restore');
    expect('vault-create', 'restore mode');
    check(q('#vault-title').textContent === 'Restore your vault' && visible(q('#m10-restore-submit')) && !visible(q('#tau-create')) &&
      !visible(q('#m10-words-warning')), 'restoring is its own mode');
    const lost = q('#m10-restore-lost').textContent;
    check(['AI credit', 'provider account', 'task history', 'cannot add new ones'].every(words => lost.includes(words)), 'what does not come back is said');
    const words = q('#m10-restore-words'), list = q('#m10-restore-list'), passphrase = q('#tau-passphrase'), confirm = q('#tau-confirm');
    for (const field of [words, list]) {
      check(field.getAttribute('autocapitalize') === 'none' && field.getAttribute('autocorrect') === 'off' && field.getAttribute('spellcheck') === 'false',
        `${field.id} is left alone by the keyboard`);
    }
    words.value = '  Legal WINNER thank\tyear  wave sausage worth useful legal winner thank yellow \n';
    list.value = ' farseed-servers-v1:AAAA\n BBBB ';
    passphrase.value = 'a new passphrase for this phone';
    passphrase.dispatchEvent(new Event('input', {bubbles: true}));
    confirm.value = 'another passphrase';
    tap('#m10-restore-submit');
    expect('vault-create', 'passphrases differ');
    check(restores().length === 0 && q('#tau-step-store-error').textContent === 'The two passphrases differ.' && visible(words) && list.value !== '',
      'differing passphrases send nothing and keep the form');
    confirm.value = passphrase.value;
    tap('#m10-restore-submit');
    const sent = restores().at(-1).request.restore;
    check(new TextDecoder().decode(sent.words) === 'legal winner thank year wave sausage worth useful legal winner thank yellow' &&
      sent.list === 'farseed-servers-v1:AAAABBBB' && new TextDecoder().decode(sent.passphrase) === 'a new passphrase for this phone',
      'case and spacing are folded before the words are sent');
    send({...base(), restored: true, seed_backup_completion: 'full_reentry',
      poc_targets: [{machine: 'home-lab', host: '192.0.2.1', port: 22, user: 'farseed', pin: pin('A'), restored: true}]});
    expect('home', 'restored');
    check(words.value === '' && list.value === '' && passphrase.value === '' && confirm.value === '', 'the form is cleared once the vault is open');
    check(!visible(q('#m2-new')), 'the original add-server adapter is hidden after restore');
    tap('[data-machine-name="home-lab"]');
    expect('machine-detail', 'restored server');
    check(visible(q('[data-maintenance="health"]')) && !visible(q('#m2-continue')), 'a restored server starts with a check, not a setup');
  },

  // The backup re-entry: folded case and spacing, and a mistyped word that keeps what was typed.
  reentry({q, send, base, expect, check, tap, posted}) {
    const answering = {...base(), seed_backup_stage: 'answering', seed_backup_owed: true};
    send({...base(), seed_backup_stage: 'showing_words', seed_backup_owed: true});
    expect('vault-seed', 'the words');
    check(q('#tau-seed-backup-state').textContent.includes('Stay on this screen until you have copied them. Leaving it hides them.'), 'the words screen says to stay');
    const slot = q('#tau-seed-backup-words-slot');
    check(!slot.closest('[aria-live]') && !slot.closest('[role="status"]') && !slot.closest('[role="alert"]'), 'the words are in no live region');
    send(answering);
    expect('vault-seed', 're-entry');
    const field = q('#tau-seed-backup-input');
    field.value = '  Legal WINNER thxnk\tyear  wave sausage worth useful legal winner thank yellow \n';
    tap('#tau-seed-backup-check');
    const typed = 'legal winner thxnk year wave sausage worth useful legal winner thank yellow';
    check(new TextDecoder().decode(posted().at(-1).request.seed_backup_reentry) === typed, 'case and spacing are folded before the check');
    // A failed check goes back to the words, as the store does, and the typed words wait.
    send({...base(), seed_backup_stage: 'showing_words', seed_backup_owed: true, store_error: 'The word at position 3 is not on the English word list.'});
    expect('vault-seed', 'a mistyped word');
    check(field.value === '' && q('#tau-seed-backup-state').textContent.includes('position 3'), 'the words screen names the mistyped word');
    send(answering);
    check(field.value === typed && field.value.slice(field.selectionStart, field.selectionEnd) === 'thxnk' &&
      q('#tau-seed-backup-state').textContent.includes('position 3'), 'the typed words come back and the mistyped one is named and selected');
    send(answering);
    field.value = `${typed} edited`;
    send(answering);
    check(field.value === `${typed} edited`, 'a later report leaves an edit alone');
    send({...base(), seed_backup_completion: 'full_reentry'});
    expect('home', 'backup recorded');
    check(field.value === '', 'the words leave the field once recorded');
  },

  // A load that fails or stalls offers Retry, which starts another worker without a reload.
  loadRetry({q, send, base, expect, check, tap, message, visible}) {
    send(base());
    expect('home', 'home');
    const text = () => q('#tau-loading-text').textContent, retry = q('#m10-load-retry');
    const watches = [], timeout = window.setTimeout;
    window.setTimeout = (run, delay, ...rest) => delay === 30000 ? watches.push(run) : timeout(run, delay, ...rest);
    try {
      let count = workers.length;
      workers.at(-1).onerror({message: 'the app did not load'});
      expect('vault-unlock', 'the worker failed');
      check(visible(retry) && text() === 'The app could not load. Check your connection, then retry.', 'a failed start offers Retry');
      tap(retry);
      check(workers.length === count + 1 && !visible(retry) && text() === 'Loading the app…' && watches.length === 1, 'Retry starts another worker and a 30-second watch');
      watches.at(-1)();
      expect('vault-unlock', 'the load stalled');
      check(visible(retry) && text() === 'This is taking long. Check your connection.', 'a stalled load says so and offers Retry');
      count = workers.length;
      tap(retry);
      check(workers.length === count + 1 && !visible(retry), 'Retry replaces the stalled worker');
      message({app_loading: {loaded: 1000000, total: 4000000}});
      check(watches.length === 3 && !visible(retry) && text().startsWith('Loading the app: 1.0 of 4.0 MB'), 'progress restarts the watch');
      message({app_loading: {loaded: 2000000, total: null}});
      check(watches.length === 4 && !visible(retry) && text() === 'Loading the app…', 'compressed progress restarts the watch without estimating a total');
      message({harness_ready: 'flows'});
      send({state: 'locked', seed_backup_stage: 'inactive', lifecycle_state: 'running', lifecycle_generation: '1'});
      expect('vault-unlock', 'loaded');
      check(q('#tau-loading').hidden && visible(q('#tau-unlock')), 'the retried load reaches the vault');
      // The worker that replaces a refused one draws no loading line: it is watched all the same.
      q('#tau-passphrase').value = 'not the passphrase';
      tap('#tau-unlock');
      message({store: {store_state: 'refused', store_reason: 'wrong passphrase, or the store was modified'}});
      check(watches.length === 5 && q('#tau-loading').hidden, 'the quiet replacement is watched');
      message({app_loading: {loaded: 2000000, total: null}});
      check(watches.length === 6, 'progress also resets the quiet replacement watch');
      q('#tau-passphrase').value = 'held';
      tap('#tau-unlock');
      watches.at(-1)();
      expect('vault-unlock', 'the fresh worker never answered');
      check(visible(retry) && text() === 'The app could not load. Check your connection, then retry.', 'a replacement that never reports ends with Retry, not a wait');
    } finally { window.setTimeout = timeout; }
  },

  // A host with no settings file is not configured: nothing offers a retry that cannot work.
  async defaultsAbsent({q, send, base, expect, check, tap, tapText, visible, settled}) {
    send(base());
    expect('home', 'a new vault');
    tap('#m2-new');
    expect('rent-server', 'offers unavailable');
    globalThis.fetch = async () => ({ok: false, status: 404});
    tapText('Try again');
    await settled();
    expect('rent-server', 'not configured');
    check(!visible(q('#m10-offers-retry')) && !visible(q('#m10-defaults-retry')) &&
      q('#tau-defaults-status').textContent.startsWith('poc-defaults.json: File missing.'), 'a missing settings file names the file and offers no retry');
    const note = q('#m10-provider-missing');
    check(visible(note) && note.textContent.includes('no server provider set up') &&
      note.textContent.includes('connect a server you already have'), 'the rent screen explains how to continue without a provider');
  },

  // Server offers that cannot load say so on the rent screen, and Try again works once the
  // connection returns: the settings reach a new worker, which starts locked.
  async defaultsRetry({q, send, base, expect, check, tap, tapText, message, posted, visible, relock, settled}) {
    send(base());
    expect('home', 'a new vault');
    tap('#m2-new');
    expect('rent-server', 'offers unavailable');
    const slot = q('#m10-offers-retry');
    check(visible(slot) && slot.textContent.startsWith('Could not load server offers.') && !visible(q('#tau-provider-catalogue')), 'the rent screen says the offers did not load');
    tapText('Try again');
    await settled();
    expect('rent-server', 'still unavailable');
    check(visible(slot), 'a retry that fails keeps the line and its button');
    const defaults = {provider_origin: 'https://provider.example', relay_url: 'wss://relay.example/', chat_endpoint: 'https://chat.example/v1/chat/completions',
      model: 'fixture-a', topup_sat: 500};
    const bytes = new TextEncoder().encode(JSON.stringify(defaults));
    let options;
    globalThis.fetch = async (url, given) => {
      options = given;
      let sent = false;
      return {ok: true, url: location.href, body: {getReader: () => ({read: async () => sent ? {done: true} : (sent = true, {done: false, value: bytes})})}};
    };
    tapText('Try again');
    await settled();
    check(options.signal instanceof AbortSignal && document.body.dataset.vaultState === 'locking', 'the settings load and the vault locks for a new worker');
    relock();
    await settled();
    message({deployment_ready: true});
    expect('vault-unlock', 'locked with the settings loaded');
    check(q('#tau-step-store-error').textContent === 'The site settings loaded. Unlock to continue.' &&
      q('#tau-defaults-status').textContent.startsWith('Deployment defaults loaded.'), 'the lock is explained');
    check(posted().some(sent => sent.initialize && sent.deployment?.origin === 'https://provider.example'), 'the new worker is given the settings');
    send({...base(), lifecycle_generation: '2'});
    expect('home', 'unlocked with the settings loaded');
    tap('#m2-new');
    expect('rent-server', 'offers requested');
    check(!visible(slot) && posted().some(sent => sent.request?.provider_request?.action === 'catalogue'), 'the offers are asked for again');
  },

  // Only the systems the bundle recipes cover can be chosen for a rented server.
  imageFilter({q, send, base, expect, check, tap, visible}) {
    const image = (id, distribution, extra = {}) => ({id, distribution, flavour: 'server', version: '1', release_date: '2026-10-01T00:00:00Z',
      cpu_arch: 'x86_64', default_username: 'admin', encrypted: false, popularity: 0.5, ...extra});
    const offer = {id: 1, name: 'Small', region: {id: 1, name: 'Dublin'}, cpu: 1, memory: 1073741824, disk_size: 10737418240, cpu_arch: 'x86_64',
      cost_plan: {amount: 500, currency: 'EUR', time: 2592000}};
    send({...base(), provider_catalogue: {offers: {templates: [offer]}, images: [image(1, 'debian'), image(2, 'ubuntu'), image(3, 'archlinux'),
      image(4, 'nixos'), image(5, 'fedora'), image(6, 'debian', {encrypted: true}), image(7, 'ubuntu', {default_username: 'Not A Login'})]}});
    expect('home', 'a new vault');
    tap('#m2-new');
    expect('rent-server', 'offers and images');
    check(q('#tau-provider-image').value === '', 'no system is chosen for the person where the proven one is missing');
    const options = Object.fromEntries([...q('#tau-provider-image').options].filter(option => option.value).map(option => [option.value, option]));
    check([1, 2, 3].every(id => !options[id].disabled && !options[id].text.includes('unsupported')), 'debian, ubuntu and archlinux can be chosen');
    check([4, 5].every(id => options[id].disabled && options[id].text.endsWith('— unsupported (no automatic tool install for this system)')),
      'nixos and other systems are marked and cannot be chosen');
    check([6, 7].every(id => options[id].disabled && options[id].text.includes('requires a supported unencrypted image')), 'an encrypted image or one with no usable login is refused');
    // The system on which a whole rented setup was completed is chosen first, but never over a choice or a saved order.
    const systems = (images, more) => { send({...base(), ...more, provider_catalogue: {offers: {templates: [offer]}, images}}); return q('#tau-provider-image'); };
    const proven = image(8, 'ubuntu', {version: '26.04'}), debian = image(1, 'debian');
    const chosen = systems([debian, proven]);
    check(chosen.value === '8' && chosen.selectedOptions[0].text === 'Ubuntu server 26.04', `the proven system is preselected: ${chosen.selectedOptions[0].text}`);
    chosen.value = '1';
    check(systems([debian, proven]).value === '1', 'a choice stays');
    chosen.value = '';
    check(systems([proven, {...proven, id: 9}]).value === '', 'of two alike none is chosen');
    const saved = {procurement: {origin: 'https://provider.example', selection: {offer, image: debian, charge: {amount: 500, currency: 'EUR', interval_amount: 1, interval_type: 'month'}}}};
    chosen.value = '';
    check(systems([debian, proven], saved).value === '1', 'a saved order keeps its system');
    chosen.value = '';
    check(systems([proven], saved).value === '', 'a saved system that is gone is not replaced');
    check(visible(q('#m10-rent-preview')) && q('#m10-rent-preview').textContent.startsWith('Preview:'), 'renting is labelled a preview');
  },

  customSizes({q, send, base, expect, check, tap, posted, visible}) {
    const GiB = 1024 ** 3;
    const ssd = {min_disk: 10 * GiB, max_disk: 487346307072, disk_type: 'ssd', disk_interface: 'pcie'};
    const live = {id: 7, name: 'Custom', region: {name: 'Dublin'}, min_cpu: 1, max_cpu: 9,
      min_memory: GiB, max_memory: 4739467297, disks: [ssd], interval_amount: 1,
      interval_type: 'month', network: {min: 1000, max: 1000, default: 1000}};
    const fixed = {id: 7, name: 'Fixed', cpu: 2, memory: 4 * GiB, disk_size: 20 * GiB,
      cost_plan: {amount: 500, currency: 'EUR', time: 2592000}};
    const narrow = {...live, id: 8, region: {name: 'London'}, min_cpu: 3, max_cpu: 3, min_memory: 4 * GiB,
      max_memory: 4 * GiB, disks: [{...ssd, max_disk: 10 * GiB}, {...ssd, min_disk: 21 * GiB, max_disk: 21 * GiB}],
      transfer: {min: 200, max: 600, default: 400}};
    const tooSmall = {...live, id: 9, region: {name: 'Paris'}, max_memory: 3 * GiB};
    const catalogue = (templates, custom_template) => send({...base(), provider_configuration: {recorded: true},
      provider_catalogue: {offers: {templates, custom_template},
        images: [{id: 3, distribution: 'archlinux', default_username: 'arch', encrypted: false}]}});
    const cards = () => [...q('#m4-offer-cards').querySelectorAll('button')];
    const requests = () => posted().map(message => message.request?.provider_request).filter(request => request?.action === 'select');
    const submit = () => tap('#tau-provider-selection-form button[type=submit]');
    catalogue([], [live]);
    expect('home', 'a new vault');
    tap('#m2-new');
    expect('rent-server', 'custom catalogue');
    check(cards().length === 3 && cards().every(card => card.textContent.includes('Price in the next step')), 'three ready sizes defer pricing');
    check(cards().every(card => card.textContent.includes('· 4 GB RAM ·')), 'an odd memory limit is rounded down to whole GB');
    tap(cards()[0]);
    check(!q('#m2-resources').open && cards()[0].getAttribute('aria-pressed') === 'true', 'the selected card is pressed and advanced sizing starts closed');
    q('#tau-provider-image').value = '3';
    submit();
    const choice = requests().at(-1)?.choice;
    const small = {pricing_id: 7, cpu: 2, memory: 4 * GiB, disk: 20 * GiB, disk_type: 'ssd', disk_interface: 'pcie',
      ip4_count: 1, ip6_count: 1, network_mbps: 1000};
    check(choice?.offer_id === 7 && choice.image_id === 3 && Object.keys(choice.resources ?? {}).length === 9 &&
      Object.entries(small).every(([key, value]) => choice.resources[key] === value), 'the card sends complete resources without transfer');
    catalogue([], [{...live, max_cpu: 1}]);
    check(cards().length === 3 && cards()[0].textContent.includes('1 CPU · 4 GB RAM · 20 GB disk') && !q('#tau-provider-no-sizes').textContent, 'an offer with one CPU is for sale');
    tap(cards()[0]);
    submit();
    check(requests().at(-1)?.choice?.resources?.cpu === 1, 'the one-CPU card sends one CPU');
    catalogue([], [narrow]);
    submit();
    check(q('#tau-provider-size-missing').textContent, 'a size is asked for while there are some');
    catalogue([], []);
    check(!cards().length && visible(q('#tau-provider-no-sizes')) && !q('#tau-provider-size-missing').textContent &&
      q('#tau-provider-no-sizes').textContent.includes('no sizes for sale right now. Press “Load server offers”'), 'an empty catalogue is explained');
    const loads = () => posted().filter(message => message.request?.provider_request?.action === 'catalogue').length;
    const loaded = loads();
    check(q('#tau-provider-catalogue').textContent === 'Load server offers', 'the named button is there');
    tap('#tau-provider-catalogue');
    check(loads() === loaded + 1, 'the button asks the provider again');
    catalogue([fixed], [live, narrow, tooSmall]);
    expect('rent-server', 'mixed catalogue');
    check(cards().length === 5 && cards()[0].textContent.includes('Fixed') &&
      cards().filter(card => card.textContent.includes('London')).length === 1, 'fixed cards stay and duplicate London sizes collapse');
    check(q('#tau-provider-no-sizes').children.length === 1 && q('#tau-provider-no-sizes').textContent.includes('Paris') &&
      cards().every(card => !card.textContent.includes('Paris')), 'an undersized offer has one explanation and no card');
    tap(cards().at(-1));
    submit();
    const london = requests().at(-1)?.choice.resources;
    check(london?.pricing_id === 8 && london.cpu === 3 && london.disk === 21 * GiB && london.transfer_gb === 400, 'the second disk and advertised transfer are selected');
    tap(q('#m2-resources summary'));
    const json = q('#tau-provider-resources');
    const edit = resources => { json.value = JSON.stringify(resources); json.dispatchEvent(new Event('input', {bubbles: true})); };
    edit({...london, transfer_gb: 601});
    const before = requests().length;
    submit();
    check(requests().length === before && q('#tau-provider-size-error').textContent.includes('200 to 600'), 'a refused size explains the range before any request');
    edit({...london, transfer_gb: 550});
    tap(q('#m2-resources summary'));
    check(visible(q('#tau-provider-size-override')) && !q('#m2-resources').open, 'the override stays visible with the details closed');
    submit();
    check(requests().at(-1)?.choice.resources.transfer_gb === 550, 'advanced sizing overrides the card');
    tap(cards()[1]);
    submit();
    check(!visible(q('#tau-provider-size-override')) && requests().at(-1)?.choice.resources.pricing_id === 7, 'picking another size drops the typed one');
  },

  // Stop and Close ask twice; a paid purchase whose server never answered can be handed to the
  // provider and archived.
  async purchaseExits({q, send, base, expect, check, tap, posted, visible}) {
    const requests = () => posted().map(sent => sent.request?.provider_request).filter(Boolean);
    const report = base();
    const twice = (selector, question, request, label) => {
      const button = q(selector), text = button.textContent, before = requests().length;
      tap(button);
      check(requests().length === before && button.textContent === question && button.dataset.armed === '', `${label}: the first press only asks`);
      expect('rent-pay', `${label} asked`);
      tap(button);
      check(requests().length === before + 1 && JSON.stringify(requests().at(-1)) === JSON.stringify(request) && button.textContent === text &&
        button.dataset.armed === undefined, `${label}: the second press acts`);
    };
    send({...report, procurement: {phase: 'ordering', machine: 'rented-a', stop: {stage: 'before_machine', message: 'No machine has appeared for this order.'}}});
    expect('rent-pay', 'a purchase that can be stopped');
    twice('#tau-provider-stop', 'Tap again to stop this purchase', {action: 'stop', stage: 'before_machine'}, 'Stop this purchase');
    send({...report, procurement: {phase: 'initial_invoice', machine: 'rented-a', vm_id: 7}});
    expect('rent-pay', 'a purchase that can be closed');
    twice('#tau-provider-close', 'Tap again to close this purchase', {action: 'close'}, 'Close purchase');
    tap('#tau-provider-close');
    send({...report, procurement: {phase: 'payment_readiness', machine: 'rented-a', vm_id: 7, target: {machine: 'rented-a'}}});
    check(!visible(q('#tau-provider-close')) && q('#tau-provider-close').dataset.armed === undefined, 'a question is withdrawn when its button goes');
    const paid = {phase: 'payment_readiness', machine: 'rented-a', vm_id: 7, origin: 'https://provider.example', paid_at: 1790000000, duplicate_orders: [9, 10],
      payment: {id: 8, vm_id: 7, is_paid: true, expires: new Date(Date.now() + 600000).toISOString(), amount: 100000, tax: 0, processing_fee: 0, currency: 'BTC'},
      approved_selection: {offer: {name: 'Small', region: {name: 'Dublin'}}, image: {distribution: 'debian', flavour: 'server', version: '13'}}};
    send({...report, procurement: paid, readiness: {kind: 'checking', checked_at: null, inactive: null, expired: false}});
    expect('rent-pay', 'paid, waiting for the server');
    check(!visible(q('#m10-purchase-exit')), 'a server still awaited offers no archive');
    send({...report, procurement: paid, readiness: {kind: 'checking', checked_at: null, inactive: null, expired: true},
      provider_configuration: {recorded: true, account: 'ab'.repeat(32)}});
    expect('rent-pay', 'first contact timed out');
    check(visible(q('#m10-purchase-exit')) && q('#tau-provider-progress').textContent.includes('First contact is stopped'), 'a stranded paid purchase has a way out');
    // Use the clipboard contract without depending on Chrome's permission or focus state.
    let copied;
    Object.defineProperty(navigator, 'clipboard', {configurable: true, value: {
      writeText: async text => { copied = text; },
    }});
    tap('#m10-purchase-copy');
    await Promise.resolve();
    const details = q('#m10-purchase-details').value;
    check(visible(q('#m10-purchase-details')) && ['https://provider.example', 'Machine at the provider: 7', 'Spare machines at the provider: 9, 10', 'Payment: 8', 'ab'.repeat(32), 'Small, Dublin, debian server 13',
      new Date(paid.paid_at * 1000).toISOString()].every(words => details.includes(words)), `the details name the purchase: ${details}`);
    check(copied === details && q('#m10-purchase-copy-status').textContent === 'Details copied.', 'the purchase details are copied');
    expect('rent-pay', 'details shown');
    twice('#m10-purchase-archive', 'Tap again to archive this purchase', {action: 'stop', stage: 'first_contact'}, 'Archive this purchase');
    send({...report, procurement: {closed: 'Stopped: machine 7 never answered its first contact, so this purchase is archived on this phone.'}});
    expect('rent-server', 'archived');
    check(q('#m10-purchase-closed').textContent.startsWith('Stopped: machine 7 never answered') && !visible(q('#m10-purchase-exit')), 'the archived purchase is named and another can start');
  },

  // End session sits beside the line that asks for it.
  endSession({q, send, base, expect, check, tap, bundleTask, session, posted, visible, pin}) {
    const live = session('live-a', 'machine-a');
    const report = {...base(), credit: {account: true, can_start: true}, sessions: [live], tasks: [bundleTask('machine-a', 'install-a', 'live-a')],
      poc_targets: [{machine: 'machine-a', host: 'a.lan', port: 22, user: 'farseed', pin: pin('A')}]};
    send(report);
    expect('ready', 'finished work, session open');
    const finished = [...document.querySelectorAll('[data-task] p')].map(node => node.textContent).find(text => text.startsWith('Finished?'));
    check(finished?.endsWith('A rented server runs until its paid period ends; nothing is cancelled with the provider.') && !finished.includes('billing'),
      `the work card says what Remove says about a rented server: ${finished}`);
    tap('#m4-open-server');
    expect('machine-detail', 'server with an open session');
    const line = q('#m2-active-work'), end = q('#m10-end-session button');
    check(line.textContent === 'End the open session before starting a different goal.' && line.nextElementSibling === q('#m10-end-session') &&
      visible(end) && end.textContent === 'End session', 'End session is beside the line that asks for it');
    tap(end);
    check(JSON.stringify(posted().at(-1).request.task) === JSON.stringify({action: 'end-session', session: 'live-a'}) && end.disabled, 'it ends that session, once');
    send({...report, sessions: [{...live, session_state: 'ended'}]});
    expect('machine-detail', 'session ended');
    check(!q('#m10-end-session button') && line.textContent === '' && visible(q('[data-maintenance="health"]')), 'the line and its button go with the session');
  },

  // The server list: asked for until exported, shown with its servers, and asked for again when a
  // server was added since.
  exportList({typedEntry, q, send, base, expect, check, tap, bundleTask, message, posted, visible, relock, pin}) {
    const server = name => ({machine: name, host: `${name}.lan`, port: 22, user: 'farseed', pin: pin('A')});
    const report = {...base(), credit: {account: true, can_start: true}, tasks: [bundleTask('alpha')], poc_targets: [server('alpha')]};
    send(report);
    typedEntry('ai-chat', 'a server and no export yet');
    const prompt = q('#m10-export-prompt');
    check(visible(prompt) && prompt.textContent.includes('Export your server list') && !prompt.closest('details'), 'Home asks for a first export');
    tap('#m10-export-open');
    check(q('#m4-vault-options').open && posted().at(-1).request.server_list === true, 'the export is asked of the worker');
    const code = 'farseed-servers-v1:' + 'Ab0_-'.repeat(160);
    message({server_list: {code, servers: [{machine: 'alpha', host: 'alpha.lan', port: 22, user: 'farseed', state: 'active'},
      {machine: 'old', host: 'old.lan', port: 22, user: 'farseed', state: 'retired'}]}});
    expect('home', 'exported');
    const summary = q('#m10-export-summary').innerText;
    check(q('#m10-export-code').value === code && q('#m10-export-code').readOnly && summary.includes('alpha · farseed@alpha.lan:22') &&
      summary.includes('old · farseed@old.lan:22 · no longer used') && q('#m10-export-status').textContent.startsWith('1 server in this list.'),
      'the code and the servers it lists are shown');
    check(!visible(prompt), 'an up-to-date export is not asked for again');
    send({...report, poc_targets: [server('alpha'), server('beta')]});
    expect('home', 'a server added since the export');
    check(visible(prompt) && prompt.textContent.includes('does not include beta'), 'a server added since the export is named');
    tap('#m10-export-button');
    message({server_list: {refused: 'The server list is unavailable right now. Try again.'}});
    expect('home', 'export refused');
    check(q('#m10-export-code').value === '' && q('#m10-export-status').textContent === 'The server list is unavailable right now. Try again.', 'a refused export shows no stale code');
    message({server_list: {code, servers: [{machine: 'alpha', host: 'alpha.lan', port: 22, user: 'farseed', state: 'active'}]}});
    tap('#tau-lock');
    relock();
    check(q('#m10-export-code').value === '' && !visible(q('#m10-export-result')), 'locking clears the shown list');
  },

  // Worker messages that are not errors leave no failure text; a harness error still shows.
  workerEvents({q, send, base, message, expect, check}) {
    send(base());
    expect('home', 'a new vault');
    for (const data of [{app_loading: {loaded: 1, total: 2}}, {unlock_timings: {}}, {poc_configure_status: 'waiting'},
      {credit_leftover: null}, {fixture_progress: 3}, {surprise: true}, {}]) {
      message(data);
      expect('home', `non-error worker event ${JSON.stringify(data)}`);
    }
    message({harness_error: 'boom'});
    const shown = document.body.innerText;
    check(shown.includes('Farseed could not start in this browser. Press Retry.') && !shown.includes('boom') && !shown.includes('Harness failed'),
      'a harness error is shown in plain words, without its raw reason');
    check(q('#m10-load-retry').checkVisibility(), 'the Retry it names is there');
  },

  // The current assembled page must pass before it is visible.
  pageAggregate({q, send, base, message, posted, expect, check, tap, relock}) {
    const asked = () => posted().map(sent => sent.request?.page_aggregate).filter(Boolean);
    send(base());
    expect('home', 'a new vault');
    const first = asked().at(-1);
    check(first && /^[0-9a-f-]{36}$/.test(first.request) && first.text.length > 0,
      'an unlocked page sends its assembled text for a whole-page check');
    const split = document.createElement('p');
    split.innerHTML = '<span>held-</span><span title="value">split</span>';
    document.getElementById('tau-poc').append(split);
    send(base());
    check(asked().length === 1, 'one check is in flight at a time');
    message({page_aggregate: {request: 'not-the-request', clean: false}});
    const visible = () => document.getElementById('tau-poc').checkVisibility({visibilityProperty: true});
    check(!visible(), 'unchecked content is hidden before a worker reply');
    message({page_aggregate: {request: first.request, clean: true}});
    check(!visible(), 'a clean answer for the earlier snapshot cannot reveal newer content');
    const second = asked().at(-1);
    check(asked().length === 2 && second.text.includes('held-valuesplit'),
      'the change made meanwhile is checked next, joined across parts and attributes');
    message({page_aggregate: {request: second.request, clean: false}});
    check(!visible() && q('#m14-withheld').checkVisibility(), 'a hit keeps the page hidden and says why');
    split.remove();
    send(base());
    const third = asked().at(-1);
    check(asked().length === 3 && !third.text.includes('held-split'), 'a changed page is checked again');
    message({page_aggregate: {request: third.request, clean: true}});
    check(!document.body.dataset.withheld && !q('#m14-withheld').checkVisibility() &&
      document.getElementById('tau-poc').checkVisibility(), 'a clean page shows again');
    expect('home', 'the page is back where it was');
    send({...base(), holdings_stamp: 2});
    const fourth = asked().at(-1);
    check(asked().length === 4 && fourth.request !== third.request, 'the same page is checked again under new holdings');
    message({page_aggregate: {request: fourth.request}});
    check(!visible() && !q('#m14-withheld').checkVisibility(), 'a stale stamp waits for a new report without marking a hit');
    send({...base(), holdings_stamp: 3});
    const saving = asked().at(-1);
    check(asked().length === 5 && saving.holdings === 3, 'the new stamp starts a fresh check');
    // A step saved a secret and sent no report: the answer names the new stamp, and the page asks once more.
    message({page_aggregate: {request: saving.request, holdings: 4}});
    const beforeLock = asked().at(-1);
    check(asked().length === 6 && beforeLock.holdings === 4 && !visible(), 'the stamp of an answer starts a fresh check too, and shows nothing yet');
    tap('#tau-lock');
    relock();
    expect('vault-unlock', 'locked with the check unanswered');
    send({...base(), lifecycle_generation: '2'});
    expect('home', 'unlocked in the next worker');
    const fifth = asked().at(-1);
    check(asked().length === 7 && fifth.request !== beforeLock.request, 'the next worker gets its own check');
    message({page_aggregate: {request: beforeLock.request, clean: false}});
    check(document.body.dataset.withheld === 'pending' && !visible(), 'the retired worker\'s answer changes nothing');
    message({page_aggregate: {request: fifth.request, clean: false}});
    check(document.body.dataset.withheld === 'aggregate', 'the next worker\'s hit hides the page');
    document.getElementById('tau-poc').append(document.createElement('hr'));
    document.getElementById('tau-poc').lastChild.title = 'changed';
    send({...base(), lifecycle_generation: '2'});
    check(asked().length === 8, 'a changed page is checked in this generation');
    send({...base(), lifecycle_generation: '3'});
    check(asked().length === 9, 'a check the worker dropped with its generation is sent again');
  },
};

// What this cannot show: a headless browser has no keyboard, so the test sets the smaller height itself.
// That a phone's browser really shrinks the page for its keyboard, and that a touch then reaches the
// button, was seen only on an emulated phone; Safari on iPhone does not know the setting.
// Real touches while a text field has the keyboard open. The browser then gives the page the height above
// the keyboard; without `interactive-widget` it covers the buttons, and the first press hits the keyboard.
const touches = {
  createTouch: [kit => { kit.send({state: 'none', seed_backup_stage: 'inactive', lifecycle_state: 'running', lifecycle_generation: '1'}); kit.tap('#welcome-start'); },
    ['#tau-passphrase', '#tau-confirm'], '#tau-create', "postedToWorker.filter(item => 'create' in (item.request ?? item)).length"],
  unlockTouch: [kit => kit.send({state: 'locked', seed_backup_stage: 'inactive', lifecycle_state: 'running', lifecycle_generation: '1'}),
    ['#tau-passphrase'], '#tau-unlock', "postedToWorker.filter(item => 'unlock' in (item.request ?? item)).length"],
  wordsTouch: [kit => kit.send({...kit.base(), seed_backup_stage: 'answering', seed_backup_owed: true}),
    ['#tau-seed-backup-input'], '#tau-seed-backup-check', "postedToWorker.filter(item => 'seed_backup_reentry' in (item.request ?? item)).length"],
  approvalTouch: [kit => kit.openReview(), ['#tau-provider-machine'], '#tau-provider-approve-charge', "Number(document.querySelector('#tau-provider-approve-charge').checked)"],
  orderTouch: [kit => { kit.openReview(); for (const box of ['charge', 'access']) kit.q('#tau-provider-approve-' + box).checked = true; },
    ['#tau-provider-machine'], '#tau-provider-order', "postedToWorker.filter(item => (item.request ?? item).provider_request?.action === 'approve').length", 2],
};
// A finger that goes up, or down, while the whole-page check hides the page. The check's answer is held back.
async function touchWhileChecked(browser, page) {
  const call = (method, params) => browser.call(method, params, page.sessionId);
  await call('Emulation.setTouchEmulationEnabled', {enabled: true});
  const hide = "holdCheck = true; document.querySelector('#tau-poc').title = crypto.randomUUID();";
  const hidden = async () => assert.equal(await page.evaluate("new Promise(done => setTimeout(() => done(document.body.dataset.withheld), 0))"), 'pending', 'the page is hidden');
  const press = async (label, times, {before = '', between = '', after = '', lift, wait = 0, found}) => {
    const at = await page.evaluate(`(() => { for (const old of document.querySelectorAll('[data-press]')) old.remove(); const b = document.createElement('button');
      b.id = 'press-me'; b.dataset.press = ''; b.type = 'button'; b.textContent = 'Press me'; window.presses = 0; b.addEventListener('click', () => presses++);
      const p = document.createElement('p'); p.id = 'price'; p.dataset.press = ''; p.textContent = '100 sats'; document.querySelector('#tau-poc').prepend(b, p); b.scrollIntoView({block: 'center'});
      const r = b.getBoundingClientRect(); return {x: r.x + r.width / 2, y: r.y + r.height / 2}; })()`);
    await page.evaluate("new Promise(done => setTimeout(done, 50))");
    assert.notEqual(await page.evaluate('document.body.dataset.withheld'), 'pending', `${label}: the page shows first`);
    if (before) { await page.evaluate(before); await hidden(); }
    await call('Input.dispatchTouchEvent', {type: 'touchStart', touchPoints: [at]});
    if (between) { await page.evaluate(between); await hidden(); }
    if (lift) await call('Input.dispatchTouchEvent', {type: 'touchMove', touchPoints: [{x: at.x, y: at.y + lift}]});
    await call('Input.dispatchTouchEvent', {type: 'touchEnd', touchPoints: []});
    if (after) { await page.evaluate("new Promise(done => setTimeout(done, 30))"); await page.evaluate(after); }
    await page.evaluate(`new Promise(done => setTimeout(done, ${100 + wait}))`);
    const early = before || between ? await page.evaluate('presses') : 0;
    if (found) {
      // The check finds a held value; the page shows again once a later one is clean.
      await page.evaluate("answerChecks(false)");
      assert.equal(await page.evaluate('document.body.dataset.withheld'), 'aggregate', `${label}: the page stays hidden`);
      await page.evaluate("new Promise(done => { document.querySelector('#tau-poc').title = ''; setTimeout(done, 30); })");
    }
    await page.evaluate('answerChecks()');
    await page.evaluate("new Promise(done => setTimeout(done, 50))");
    assert.deepEqual([early, await page.evaluate('presses')], [0, times], label);
  };
  await press('a press on a page that shows', 1, {});
  await press('a press that ends on the hidden page', 1, {between: hide});
  await press('a press on the hidden page', 0, {before: hide});
  await press('the button says something else now', 0, {between: `document.querySelector('#press-me').textContent = 'Pay'; ${hide}`});
  await press('the page stayed hidden too long', 0, {between: hide, wait: 1000});
  await press('the finger ends elsewhere', 0, {between: hide, lift: 6 + 80});
  await press('a dialog opened under the finger', 0, {between: `const d = document.createElement('dialog'); d.dataset.press = ''; d.textContent = 'Stop?'; document.querySelector('#tau-poc').append(d); d.showModal(); ${hide}`});
  await press('the amount beside it changed after the finger went up', 0, {between: hide, after: "document.querySelector('#price').textContent = '900 sats'"});
  await press('the button was hidden meanwhile', 0, {between: hide, after: "document.querySelector('#press-me').style.display = 'none'"});
  await press('the button was off when the finger went up', 0, {between: `document.querySelector('#press-me').disabled = true; ${hide}`, after: "document.querySelector('#press-me').disabled = false"});
  await press('the check found a held value', 0, {between: hide, found: true});
  await press('the button was replaced', 0, {between: hide, after: "const b = document.querySelector('#press-me'); b.replaceWith(b.cloneNode(true))"});
}
async function touchWithKeyboard(browser, page, [, fields, button, count, presses = 1], width, height) {
  const call = (method, params) => browser.call(method, params, page.sessionId);
  const touch = async selector => {
    const at = await page.evaluate(`(() => { const r = document.querySelector('${selector}').getBoundingClientRect(); return {x: r.x + r.width / 2, y: r.y + r.height / 2, height: innerHeight}; })()`);
    assert.ok(at.y > 0 && at.y < at.height, `${selector} is out of view with the keyboard open`);
    await call('Input.dispatchTouchEvent', {type: 'touchStart', touchPoints: [{x: at.x, y: at.y}]});
    await call('Input.dispatchTouchEvent', {type: 'touchEnd', touchPoints: []});
  };
  await call('Emulation.setTouchEmulationEnabled', {enabled: true});
  await page.evaluate("if (!document.querySelector('meta[name=viewport]').content.includes('interactive-widget=resizes-content')) throw Error('the keyboard covers the buttons')");
  for (const field of fields) {
    await page.evaluate(`document.querySelector('${field}').scrollIntoView({block: 'center'})`);
    await touch(field);
    await call('Input.insertText', {text: 'rented-a'});
  }
  await call('Emulation.setDeviceMetricsOverride', {width, height, deviceScaleFactor: 1, mobile: true});
  await page.evaluate(`document.querySelector('${button}').scrollIntoView({block: 'center'})`);
  for (let press = 0; press < presses; press++) await touch(button);
  assert.equal(await page.evaluate(count), 1, `${button}: one press counts once`);
}

// ---------------------------------------------------------------------------------------------
// The runner.
// ---------------------------------------------------------------------------------------------

const viewport = /^--viewport=(\d+)x(\d+)$/.exec(process.argv[2] ?? '');
// By default the dark theme runs at 390x844 and the light theme at 360x644, a small phone's
// viewport; --viewport runs both themes at the size given.
const sizes = viewport ? {dark: [Number(viewport[1]), Number(viewport[2])], light: [Number(viewport[1]), Number(viewport[2])]}
  : {dark: [390, 844], light: [360, 644]};
for (const [name, [setup]] of Object.entries(touches)) scenarios[name] = setup;
scenarios.checkTouch = kit => { kit.send(kit.base()); kit.expect('home', 'a new vault'); };
Object.assign(scenarios, rentalScenarios);
const chosen = process.argv.slice(viewport ? 3 : 2);
for (const name of chosen) assert.ok(scenarios[name], `unknown scenario ${name}; known: ${Object.keys(scenarios).join(', ')}`);
const names = chosen.length ? chosen : Object.keys(scenarios);
// The settings file these pages load, and a clock that holds back what the page puts off for seconds.
const rentalPage = name => `const settingsFile = ${JSON.stringify(JSON.stringify(name in settingsOf ? settingsOf[name] : rentalSettings)) ?? 'undefined'};
globalThis.fetch = async () => settingsFile === undefined ? {ok: false}
  : Object.defineProperty(new Response(settingsFile), 'url', {value: location.href});
window.putOff = [];
const startTimer = setTimeout, stopTimer = clearTimeout;
globalThis.setTimeout = (run, ms, ...rest) => {
  if (!(ms >= 3000 && ms < 18000)) return startTimer(run, ms, ...rest);
  putOff.push({id: -putOff.length - 1 - (window.putOffBefore = (window.putOffBefore ?? 0) + 1) * 1000, run, ms});
  return putOff.at(-1).id;
};
globalThis.clearTimeout = id => { if (id < 0) putOff.splice(0, putOff.length, ...putOff.filter(item => item.id !== id)); else stopTimer(id); };`;
// With FLOW_SHOTS=directory, a picture at each named step.
const shots = process.env.FLOW_SHOTS;
async function takeShots(page, prefix, running) {
  let done = false;
  running.finally(() => { done = true; }).catch(() => {});
  while (!done) {
    const name = await page.evaluate('window.shotWanted || null');
    if (!name) { await new Promise(resolve => setTimeout(resolve, 30)); continue; }
    const height = await page.evaluate('document.documentElement.scrollHeight');
    const {data} = await browser.call('Page.captureScreenshot', {format: 'png', captureBeyondViewport: true,
      clip: {x: 0, y: 0, width: Number(prefix.split('-')[1]), height, scale: 1}}, page.sessionId);
    await writeFile(join(shots, `${name}-${prefix}.png`), Buffer.from(data, 'base64'));
    await page.evaluate('window.shotWanted = null');
  }
}
let directory, browser, signal, browserClosed;
const closeBrowser = () => {
  if (browser) browserClosed ??= browser.close();
  return browserClosed;
};
const signals = ['SIGINT', 'SIGTERM'];
const interrupted = received => {
  signal ??= received;
  void closeBrowser();
};
for (const name of signals) process.on(name, interrupted);
const failures = [];
try {
  directory = await mkdtemp(join(tmpdir(), 'm5-flows-'));
  if (!signal) browser = await launchBrowser(directory);
  if (signal) throw Error('offline flow interrupted');
  const sources = await pageSources();
  const url = await writePage(directory, sources);
  for (const theme of ['dark', 'light']) {
    for (const name of names) {
      const script = `window.pageIssues = [];
window.postedToWorker = [];
window.heldChecks = [];
window.answerChecks = (clean = true) => { window.holdCheck = false; for (const answer of heldChecks.splice(0)) answer(clean); };
addEventListener('securitypolicyviolation', event => pageIssues.push('CSP violation: ' + event.violatedDirective));
addEventListener('error', event => pageIssues.push('page error: ' + event.message));
addEventListener('unhandledrejection', event => pageIssues.push('unhandled rejection: ' + (event.reason?.stack ?? event.reason).split('\\n').slice(0, 4).join(' ')));
try { ${theme === 'light' ? "localStorage.setItem('farseed-theme', 'light')" : "localStorage.removeItem('farseed-theme')"}; localStorage.removeItem('farseed-servers'); } catch {}
window.workers = [];
globalThis.Worker = class { constructor() { workers.push(this); this.heard = []; } postMessage(message) {
  postedToWorker.push(message);
  if (${name !== 'pageAggregate'} && message.request?.page_aggregate) {
    const answer = (clean = true) => this.onmessage({data: {page_aggregate: {request: message.request.page_aggregate.request, clean}}});
    if (window.holdCheck) heldChecks.push(answer); else answer();
  }
} terminate() {} addEventListener(type, heard) { this.heard.push(heard); } };
// Chrome's answer to the page's storage request, which a scenario can change.
window.storageGranted = false;
Object.defineProperty(navigator, 'storage', {configurable: true, value: {persisted: async () => storageGranted, persist: async () => storageGranted}});
${rentalScenarios[name] ? rentalPage(name) : 'globalThis.fetch = async () => ({ok: false});'}
addEventListener('DOMContentLoaded', () => {
${sources.ui}
${sources.boot}
${assertMobileLayout.toString()}
${screenProblems.toString()}
const kit = (${flowKit.toString()})();
${rentalScenarios[name] ? `Object.assign(kit, (${rentalKit.toString()})(kit));` : ''}
kit.shot = async name => { window.shotWanted = ${Boolean(shots)} && name; while (window.shotWanted) await kit.settled(); };
const scenario = ${scenarios[name].toString().replace(/^(async )?(\w+)\(/, '$1function (')};
globalThis.runFlow = async () => { await scenario(kit); return {steps: kit.log.length, theme: document.documentElement.dataset.theme ?? 'dark'}; };
});`;
      const [width, height] = sizes[theme];
      const page = await browser.open({url, script, width, height});
      try {
        const running = page.afterLoad('runFlow()');
        if (shots) await takeShots(page, `${theme}-${width}`, running);
        const result = await running;
        if (touches[name]) await touchWithKeyboard(browser, page, touches[name], width, Math.round(height / 2));
        if (name === 'checkTouch') await touchWhileChecked(browser, page);
        if (result?.error) failures.push(`${theme} ${name}: ${result.error.split('\n').slice(0, 2).join(' ')}`);
        else if (page.issues.length) failures.push(`${theme} ${name}: ${page.issues.join('; ')}`);
        else {
          assert.equal(result.theme, theme === 'light' ? 'light' : 'dark');
          console.log(`PASS ${theme} ${name} (${result.steps} guarded transitions)`);
        }
      } finally {
        await page.close();
      }
    }
  }
} catch (error) {
  if (!signal) throw error;
} finally {
  try { await closeBrowser(); } finally {
    if (directory) await rm(directory, {recursive: true, force: true, maxRetries: 5});
    for (const name of signals) process.off(name, interrupted);
  }
}
if (signal) process.exit(signal === 'SIGINT' ? 130 : 143);
assert.deepEqual(failures, [], failures.join('\n'));
console.log(`check-m5-flows: ${names.length} scenarios passed, dark at ${sizes.dark.join('x')}, light at ${sizes.light.join('x')}`);
