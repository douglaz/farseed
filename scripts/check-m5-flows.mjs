// The page's flows as a state machine, at 390x844 in the dark and the light theme. Each scenario
// opens a fresh page (the real HTML, CSS, boot.js and UI modules, with a stand-in worker) and
// drives it with synthetic worker reports and taps. Every transition is guarded: no console,
// uncaught or CSP error, no "Harness failed:", no horizontal overflow, text and controls at 4.5:1
// contrast or better, one sticky primary action at most, and a forward action or a way back.
// Usage: node scripts/check-m5-flows.mjs [scenario...] (web shell; offline, about a minute).
import assert from 'node:assert/strict';
import {mkdtemp, rm} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {launchBrowser, pageSources, writePage} from './offline-page.mjs';
import {assertMobileLayout, screenProblems} from './serve-browser.mjs';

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
    check(document.documentElement.scrollWidth <= 390, `${label}: horizontal overflow on ${current}`);
    const sticky = [...document.querySelectorAll('.sticky-cta button.primary, .sticky-cta a.primary')].filter(visible);
    check(sticky.length <= 1, `${label}: ${sticky.length} sticky primary actions on ${current}`);
    check(window.pageIssues.length === 0, `${label}: ${window.pageIssues.join('; ')}`);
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
  const pin = letter => 'SHA256:' + letter.repeat(43);
  const posted = () => window.postedToWorker;
  const base = () => ({state: 'unlocked', seed_backup_stage: 'inactive', lifecycle_state: 'running', lifecycle_generation: '1',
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
  const payControls = root => root.querySelectorAll('.invoice-qr, a[href^="lightning:"], [aria-label="Copy invoice"], [data-invoice-expires]').length
    + [...root.querySelectorAll('button')].filter(button => button.textContent === 'Copy').length;

  // The stand-in worker reports a loaded harness, as the real one does before any store.
  message({harness_ready: 'flows'});
  return {q, visible, screen, check, fail, guard, expect, tap, tapText, send, message, posted, base, bundleTask, session, exec,
    backToHome, payControls, delivered, expiry, log, relock, settled, pin};
}

// Each scenario receives the kit; it runs in the page after the boot code.
const scenarios = {
  // Vault creation, the seed backup ceremony and the empty home screen; CNF-82's help and warnings.
  vault({q, send, base, expect, check, tap, visible}) {
    send({state: 'none', seed_backup_stage: 'inactive', lifecycle_state: 'running', lifecycle_generation: '1'});
    expect('vault-create', 'no vault');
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
    expect('ai-credit', 'a handed-off purchase continues to AI credit');
    backToHome('credit');
    tap('[data-machine-name="rented-a"]');
    expect('machine-detail', 'purchased machine');
    tap('#m2-continue');
    expect('ai-credit', 'purchased machine resumes at AI credit');
  },

  // AI credit: a pending invoice's QR, then payment advances to setup by itself.
  creditPending({q, send, base, expect, check, tap, expiry, visible}) {
    const report = {...base(), procurement: {phase: 'handed_off', machine: 'rented-a'}, poc_targets: [{machine: 'rented-a'}]};
    send(report);
    tap('[data-machine-name="rented-a"]');
    tap('#m2-continue');
    expect('ai-credit', 'credit needed');
    const pending = {id: 'pending', outcome: 'pending', amount_sat: 1000, bolt11: 'lnbc10u1fixtureinvoice', expires_at: expiry()};
    send({...report, credit: {account: true, can_start: false, invoices: [pending]}});
    expect('ai-credit', 'credit invoice pending');
    check(visible(q('#tau-credit-invoices .invoice-qr')) || visible(q('#tau-credit-invoices a[href^="lightning:"]')), 'pending invoice shows its QR or wallet link');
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
    tap('[data-machine-name="rented-a"]');
    tap('#m2-continue');
    expect('ai-credit', 'seven invoices');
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
  creditTopUp({q, send, base, expect, check, tap, expiry, bundleTask, visible}) {
    const paid = {id: 'paid-unread', outcome: 'paid', amount_sat: 800, bolt11: 'lnbc8u1fixture', expires_at: expiry()};
    const report = {...base(), procurement: {phase: 'handed_off', machine: 'rented-a'}, poc_targets: [{machine: 'rented-a'}]};
    send({...report, credit: {account: true, can_start: false, balance: null, invoices: [paid]}});
    tap('[data-machine-name="rented-a"]');
    tap('#m2-continue');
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
    tap('#m4-top-up');
    expect('ai-credit', 'top-up');
    send({...funded, credit: {...funded.credit, invoices: [paid, {...paid, id: 'top-up'}], balance: 1.6}});
    expect('ai-credit', 'top-up paid');
    const done = q('#m4-credit-continue');
    check(done.textContent === 'Done — back to server' && done.classList.contains('primary') && done.closest('.sticky-cta'), 'Done is the primary action');
    const more = q('#tau-credit-invoice');
    check(more.textContent === 'Add more credit' && !more.classList.contains('primary') && !more.closest('.sticky-cta'), 'Add more credit is secondary');
    tap(done);
    expect('machine-detail', 'back to the server');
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
  },

  // Pairing an existing machine: the pairing code fills the form, including a self-hosted relay.
  pair({q, send, base, expect, check, tap, posted, backToHome, visible}) {
    const report = base();
    send(report);
    tap('#m2-existing');
    expect('pair-connect', 'pair');
    const type = (selector, value) => {
      q(selector).value = value;
      q(selector).dispatchEvent(new Event('input', {bubbles: true}));
    };
    const command = () => q('#m2-pair-command').textContent;
    check(command().endsWith('sh farseed-pair-machine.sh') && !visible(q('#m7-pair-relay')), 'direct SSH needs no relay details');
    tap('[name=pair-reach][value=nat]');
    expect('pair-connect', 'behind NAT');
    check(visible(q('[data-behind-nat] code')), 'the connector reminder shows behind NAT');
    for (const [address, name, advice] of [['', 'home-lab:22', 'relay address'], ['wss://relay.example.org/;id/', 'home-lab:22', 'relay address'],
      ['wss://relay.example.org/', 'a/b;id', 'server name'], ['wss://relay.example.org/', 'home-lab:0', 'server name']]) {
      type('#m7-pair-relay', address);
      type('#m7-pair-target', name);
      tap('#m2-copy-pair-command');
      check(q('#m2-pair-copy-status').textContent.includes(advice) && command().endsWith(' --relay wss://relay.example.org/ --target home-lab:22'),
        `unusable ${advice} is explained and never put in the command`);
    }
    type('#m7-pair-relay', 'wss://relay.example.net:8443/farseed/');
    type('#m7-pair-target', 'Den-Lab');
    check(command().endsWith(' --relay wss://relay.example.net:8443/farseed/ --target den-lab:22'), 'the command names the relay and the server');
    expect('pair-connect', 'behind NAT, filled in');
    const relay = q('#tau-poc-relay');
    relay.value = 'wss://default.example/';
    const enter = code => type('#tau-poc-pairing-code', code);
    const code = fields => 'farseed-pair-v1:' + btoa(JSON.stringify(fields)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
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
    enter(code({...machine, relay: 'wss://default.example/'}));
    q('#tau-poc-machine').value = 'paired-a';
    q('#tau-poc-elevation').value = 'sudo -n';
    tap('#m4-pair-next');
    expect('pair-confirm', 'confirm the machine');
    tap('[name=poc-audience][value=no]');
    tap('#tau-poc-approve-existing');
    tap('#tau-poc-approve-access');
    tap('#tau-poc-target-form button[type=submit]');
    check(posted().some(request => request?.request?.poc_enroll?.target?.machine === 'paired-a' || request?.poc_enroll?.target?.machine === 'paired-a'),
      'saving posts the enrollment');
    send({...report, poc_targets: [{...machine, machine: 'paired-a', relay: 'wss://default.example/'}]});
    expect('pair-goal', 'machine saved');
    tap('#m4-pair-goal-next');
    expect('ai-credit', 'goal chosen without credit');
    tap('#m4-back');
    expect('pair-goal', 'back to the goal');
    backToHome('pairing');
    check(q('[data-server-reach]').textContent === 'home-lab · Via relay default.example', 'the relay explicitly supplied at pairing is remembered');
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
      [failed('relay verdict: the relay closed the connection'), 'Relay unreachable', 'farseed-relay serve', true],
      [failed('relay websocket: closed'), 'Relay unreachable', 'check this phone', false, 'javascript:alert(1)'],
      [failed('relay websocket: closed'), 'Relay unreachable', 'check this phone', false, 'wss://relay.example.org\n/'],
      [refused('destination'), 'Server offline', 'farseed-relay agent with --target home-lab:22'],
      [`collection record read failed: unreachable: ${refused('destination')} for pending call 3 job abc; pending identity retained`,
        'Server offline', 'will not be run twice'],
      [refused('dial'), 'SSH not answering', '127.0.0.1:22'],
      [refused('pass'), 'Relay access needed', 'Relay AUTH public key'],
      [refused('auth'), 'Relay access needed', 'date and time'],
      [refused('pace'), 'Relay busy', 'Wait ten seconds'],
      [failed('authentication refused: Failure'), 'Sign-in refused', 'authorized_keys'],
      [failed('ssh: Disconnected'), 'Connection lost', 'farseed-relay agent is running'],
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

  // Day-2 on a machine with the bundle: proven tools, repair and health plans, and back again.
  day2({q, send, base, expect, check, tap, bundleTask, backToHome}) {
    const report = {...base(), credit: {account: true, can_start: true}, tasks: [bundleTask('machine-a')],
      poc_targets: [{machine: 'machine-a', host: 'home-lab', port: 22, user: 'farseed', pin: 'SHA256:' + 'A'.repeat(43)}]};
    send(report);
    tap('[data-machine-name="machine-a"]');
    expect('machine-detail', 'machine with the bundle');
    const tools = Object.fromEntries([...document.querySelectorAll('#m2-machine-tools li')].map(li => [li.dataset.tool, li.dataset.verified]));
    check(JSON.stringify(tools) === JSON.stringify({hermes: 'service', openclaw: 'service', 'claude-code': 'cli', codex: 'cli', antigravity: ''}),
      `tools follow their proof: ${JSON.stringify(tools)}`);
    for (const [action, prefix] of [['repair', 'Diagnose broken services'], ['health', 'Check this machine’s health']]) {
      tap(`[data-maintenance="${action}"]`, action);
      expect('installing', `${action} plan`);
      const goal = q('#m2-goal-text').textContent;
      check(goal.startsWith(prefix) && goal.includes('hermes.service') && goal.includes('agy --version'), `${action} goal carries the recipes`);
      tap('#m4-back');
      expect('machine-detail', `back from ${action}`);
    }
    backToHome('day-2');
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

  // Reopening a purchase whose terms changed returns to its review, not to payment.
  reopenPurchase({send, base, expect, backToHome}) {
    send({...base(), procurement: {phase: 'terms_changed', machine: 'rented-a'}});
    expect('rent-confirm', 'reopened purchase with changed terms');
    backToHome('changed terms');
  },

  // Two machines: each detail page shows its own work and tools, and Start names the selected one.
  multiMachine({q, send, base, expect, check, tap, bundleTask, posted}) {
    const report = {...base(), credit: {account: true, can_start: true}, tasks: [bundleTask('machine-a')],
      poc_targets: [{machine: 'machine-a', host: 'a.lan', port: 22, user: 'farseed', pin: 'SHA256:' + 'A'.repeat(43)},
        {machine: 'machine-b', host: 'b.lan', port: 22, user: 'farseed', pin: 'SHA256:' + 'B'.repeat(43)}]};
    send(report);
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
    tap('#m2-continue');
    expect('pair-goal', 'machine-b resumes at its goal');
    tap('#m4-pair-goal-next');
    expect('installing', 'machine-b setup');
    check(q('#m2-plan-approvals').textContent === 'machine-b', 'setup names machine-b');
    tap('[data-work-machine="machine-b"] [data-m2-start]');
    const last = posted().at(-1);
    const started = last?.request?.credit_request;
    check(started?.action === 'start' && started.machine === 'machine-b' && started.goal.startsWith('Install and configure these selected tools')
      && started.goal.includes('Recipes (official sources):'), `Start names machine-b with the recipe goal: ${JSON.stringify(last).slice(0, 200)}`);
    tap('#m4-back');
    tap('[data-machine-name="machine-a"]');
    expect('machine-detail', 'back to machine-a');
    check(q('#m2-machine-name').textContent === 'machine-a', 'switching back shows machine-a');
  },

  // Several servers on the home screen: each card's health, route, tools and open work, and each
  // server's own choices and folds while the page moves between them.
  async fleet({q, send, base, expect, check, tap, bundleTask, session, backToHome, relock, settled, delivered, pin}) {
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
    const fleet = JSON.stringify({
      'machine-a': ['Healthy', 'home-lab · Via relay relay.example.org', proven],
      'machine-b': ['Healthy', 'b.lan · Direct SSH', proven],
      'machine-c': ['Paused', 'c.lan · Direct SSH', 'No AI tools verified yet', 'Work session paused · Check Health'],
      'machine-d': ['Setup pending', 'd.lan · Direct SSH', 'No AI tools verified yet'],
    });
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
    expect('installing', 'machine-a manage plan');
    const goal = q('#m2-goal-text').textContent;
    check(goal.includes('Use the staging profile.') && !goal.includes('Codex'), 'the plan carries machine-a’s own choices');
    tap('#m4-back');
    expect('machine-detail', 'back on machine-a');
    tap('#m4-back');
    tap('[data-machine-name="machine-b"]');
    expect('machine-detail', 'machine-b');
    check(pills() === JSON.stringify(['service', 'service', 'cli', 'cli', '']), `machine-b keeps its verified tools: ${pills()}`);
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
    expect('home', 'unlocked with only a heading left');
    check(cards()['machine-a'][2] === proven && cards()['machine-b'][2] === proven, `verified tools outlive the lock: ${JSON.stringify(cards())}`);
    tap('[data-machine-name="machine-a"]');
    check(!q('#m8-backups').open && pills() === JSON.stringify(['service', 'service', 'cli', 'cli', '']), 'machine-a after the lock');
    relock();
    send({...later, vault: 'B'.repeat(22), sessions: [], tasks: [heading]});
    expect('home', 'different vault with the same machine names');
    check(cards()['machine-a'][1] === 'home-lab · SSH route unrecorded' &&
      cards()['machine-b'][2] === 'No AI tools verified yet', 'route and evidence are scoped to the original vault');
    for (const method of ['getItem', 'setItem', 'removeItem']) {
      Storage.prototype[method] = () => { throw new DOMException('Storage refused', 'SecurityError'); };
    }
    relock();
    send({...later, sessions: [], tasks: [bundleTask('machine-a')]});
    expect('home', 'storage refused');
    check(cards()['machine-a'][2] === proven, 'live task evidence works with storage refused');
  },

  // Settings backups on the machine page: out of the quick actions, with their own plans.
  backups({q, send, base, expect, check, tap, bundleTask, session, exec, visible, delivered, pin}) {
    const report = {...base(), credit: {account: true, can_start: true}, tasks: [bundleTask('machine-a')],
      poc_targets: [{machine: 'machine-a', host: 'a.lan', port: 22, user: 'farseed', pin: pin('A')}]};
    send(report);
    tap('[data-machine-name="machine-a"]');
    expect('machine-detail', 'machine with the bundle');
    const quick = [...q('#m2-dashboard .step .quick-actions').querySelectorAll('button')].filter(visible).map(button => button.textContent);
    check(JSON.stringify(quick) === JSON.stringify(['Fix a problem', 'Check health', 'Manage tools']), `quick actions: ${quick}`);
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
  offboard({q, send, base, expect, check, tap, bundleTask, session, message, posted, visible, relock, pin}) {
    const report = {...base(), credit: {account: true, can_start: true}, tasks: [bundleTask('machine-a')],
      procurement: {phase: 'handed_off', machine: 'machine-b'},
      poc_targets: [{machine: 'machine-a', host: 'home-lab', port: 22, user: 'farseed', pin: pin('A'), relay: 'wss://relay.example.org/farseed/',
        application_inference_keys: [{application: 'Hermes Agent'}]},
      {machine: 'machine-b', host: '192.0.2.10', port: 22, user: 'arch', pin: pin('B')}]};
    localStorage.setItem('farseed-servers', JSON.stringify({vault: 'A'.repeat(22),
      known: {'machine-a': {route: 'relay'}}}));
    send(report);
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
    check(posted().length === before, 'removing a server sends nothing to the vault, the server or a provider');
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
    expect('home', 'unlocked');
    check(!q('[data-machine-name]') && document.querySelectorAll('[data-restore-server]').length === 2, 'removed servers stay removed after a lock');
    tap('[data-restore-server="machine-a"]');
    expect('home', 'restored');
    const card = q('[data-machine-name="machine-a"]');
    check(card?.querySelector('.pill').textContent === 'Healthy' && card.textContent.includes('4 AI tools verified')
      && q('#m8-home-notice').textContent === 'machine-a is back in your list.', 'machine-a is back as it was');
    // Open work on a removed server brings it back into view.
    send({...report, sessions: [session('live-b', 'machine-b')]});
    check(document.body.dataset.screen === 'installing' && q('#m2-plan-approvals').textContent === 'machine-b', 'open work on a removed server is shown');
  },

  // The storage warning, the recovery phrase shown again, App Lock and unlock, with no dead end.
  async recovery({q, send, base, expect, check, tap, bundleTask, message, posted, visible, relock, settled, pin}) {
    const report = {...base(), credit: {account: true, can_start: true}, tasks: [bundleTask('machine-a')], seed_backup_completion: 'skipped',
      poc_targets: [{machine: 'machine-a', host: 'a.lan', port: 22, user: 'farseed', pin: pin('A')}]};
    send(report);
    await settled();
    expect('home', 'home');
    const note = q('#tau-persist');
    check(visible(note) && note.dataset.state === 'refused' && !note.closest('details') && note.textContent.includes('Bookmark this page in Chrome'),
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
    expect('home', 'home after the phrase');
    check(q('[data-machine-name="machine-a"] .pill').textContent === 'Healthy', 'the servers are as they were');

    tap('#tau-lock');
    expect('vault-unlock', 'App Lock');
    relock();
    expect('vault-unlock', 'locked');
    check(visible(q('#tau-unlock')) && !visible(q('#tau-poc')), 'a locked vault shows only its unlock');
    send(report);
    expect('home', 'unlocked');
    check(q('[data-machine-name="machine-a"] [data-server-tools]').textContent.startsWith('4 AI tools verified'), 'unlock returns to the same servers');
  },

  // Worker messages that are not errors leave no failure text; a harness error still shows.
  workerEvents({q, send, base, message, expect, check}) {
    send(base());
    for (const data of [{app_loading: {loaded: 1, total: 2}}, {unlock_timings: {}}, {poc_configure_status: 'waiting'},
      {credit_leftover: null}, {fixture_progress: 3}, {surprise: true}, {}]) {
      message(data);
      expect('home', `non-error worker event ${JSON.stringify(data)}`);
    }
    message({harness_error: 'boom'});
    check(document.body.innerText.includes('Harness failed: boom'), 'a harness error is still shown');
  },
};

// ---------------------------------------------------------------------------------------------
// The runner.
// ---------------------------------------------------------------------------------------------

const chosen = process.argv.slice(2);
for (const name of chosen) assert.ok(scenarios[name], `unknown scenario ${name}; known: ${Object.keys(scenarios).join(', ')}`);
const names = chosen.length ? chosen : Object.keys(scenarios);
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
addEventListener('securitypolicyviolation', event => pageIssues.push('CSP violation: ' + event.violatedDirective));
addEventListener('error', event => pageIssues.push('page error: ' + event.message));
addEventListener('unhandledrejection', event => pageIssues.push('unhandled rejection: ' + event.reason));
try { ${theme === 'light' ? "localStorage.setItem('farseed-theme', 'light')" : "localStorage.removeItem('farseed-theme')"}; localStorage.removeItem('farseed-servers'); } catch {}
window.workers = [];
globalThis.Worker = class { constructor() { workers.push(this); this.heard = []; } postMessage(message) { postedToWorker.push(message); } terminate() {} addEventListener(type, heard) { this.heard.push(heard); } };
// Chrome's answer to the page's storage request, which a scenario can change.
window.storageGranted = false;
Object.defineProperty(navigator, 'storage', {configurable: true, value: {persisted: async () => storageGranted, persist: async () => storageGranted}});
globalThis.fetch = async () => ({ok: false});
addEventListener('DOMContentLoaded', () => {
${sources.ui}
${sources.boot}
${assertMobileLayout.toString()}
${screenProblems.toString()}
const kit = (${flowKit.toString()})();
const scenario = ${scenarios[name].toString().replace(/^(async )?(\w+)\(/, '$1function (')};
globalThis.runFlow = async () => { await scenario(kit); return {steps: kit.log.length, theme: document.documentElement.dataset.theme ?? 'dark'}; };
});`;
      const page = await browser.open({url, script, width: 390});
      try {
        const result = await page.afterLoad('runFlow()');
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
console.log(`check-m5-flows: ${names.length} scenarios passed in both themes`);
