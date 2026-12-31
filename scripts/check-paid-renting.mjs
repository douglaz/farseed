// Drive the same controls as the order review. A reply belongs to a single
// generation, request and origin. Wallet and handover actions remain separate.
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {diagnose} from '../www/ui/diagnostics.js';
import {exportReminder, passStamp} from '../www/ui/workspace.js';

// A cutover to a replacement pass makes the last server list stale, also after a reload.
{
  const before = passStamp({provider_configuration: {paid_relay: 'wss://relay.example/', paid_relay_index: 1}});
  const after = passStamp({provider_configuration: {paid_relay: 'wss://relay.example/', paid_relay_index: 2}});
  assert.notEqual(before, after, 'a same-relay renewal changes the pass the list carries');
  assert.equal(passStamp({provider_configuration: {paid_relay: null}}), null);
  const names = ['srv-1'];
  const exported = new Set(names);
  assert.equal(exportReminder({exported, exportedPass: before, names, pass: before}), '');
  assert.match(exportReminder({exported, exportedPass: before, names, pass: after}), /relay pass changed.*Export it again/);
  assert.match(exportReminder({exported, exportedPass: before, names: [...names, 'srv-2'], pass: after}), /does not include srv-2.*earlier relay pass/);
  // An export saved before the pass was kept is adopted, not reported.
  assert.equal(exportReminder({exported, exportedPass: undefined, names, pass: after}), '');
  assert.match(exportReminder({exported: null, exportedPass: undefined, names, pass: after}), /^Export your server list/);
}

const blocked = diagnose({refused: {refused: 'relay', reason: 'address', close_code: 1008}});
assert.equal(blocked.id, 'relay-address');
assert.match(blocked.cause, /does not say whether the server answers/);

const html = readFileSync(new URL('../www/index.html', import.meta.url), 'utf8');
assert.ok(html.includes('This build does not include the project relay address. Choose your own relay below.'), 'missing locator message');
const source = readFileSync(new URL('../www/boot.js', import.meta.url), 'utf8');
const elements = new Map();
const messages = [];
const $ = name => {
  assert.ok(html.includes('id="tau-' + name + '"'), name);
  if (!elements.has(name)) elements.set(name, {
    value: '', elements: [], dataset: {}, classList: {toggle() {}},
    append() {}, after() {}, replaceChildren() {}, querySelector: () => ({}),
    addEventListener(event, fn) { this[event] = fn; },
    removeAttribute(attr) { delete this[attr]; },
  });
  return elements.get(name);
};
const documentEvents = {};
const offerReads = [], timers = [];
const context = {providerRequest: action => offerReads.push(action), providerDisplayedSelection: null,
  providerSelectionDirty: false, providerReviewToken: 'shown', quoteRequest: undefined,
  document: {addEventListener(event, fn) { documentEvents[event] = fn; }, createElement: () => ({append() {}, addEventListener(e, fn) { this[e] = fn; }, remove() {}})}, $, el: () => ({}),
  worker: {postMessage: data => messages.push(data.relay_pass)}, setTimeout: (...timer) => timers.push(timer), clearTimeout() {}, ORDER_LIMIT_MS: 60000, renderedReport: undefined, URL};
// "Buy relay pass" for a server under review: its offer is read again, and still stands.
const pressBuy = page => {
  Object.assign(page, {providerDisplayedSelection: {offer: {id: 7}, image: {id: 3}}, providerSelectionDirty: false});
  $('pass-buy').click();
  vm.runInContext('if (passOffer) { passOffer.read = true; passOfferAnswered(passOffer.request); }', page);
};
function passControls(code) {
  const declaration = code.match(/^const publisherRelay = .+;$/m)?.[0];
  assert.ok(declaration, 'expected the compiled publisher relay declaration');
  return declaration + '\n' + code.slice(code.indexOf('let passSequence ='), code.indexOf('const renderProvider ='));
}
// A typed address takes the form the relay signs. One that is no plain relay address stays as typed.
for (const [mode, typed, shown] of [
  ['direct', '\u00a0WSS://Relay.Example ', 'wss://relay.example/'], ['direct', 'wss://relay.example:443/', 'wss://relay.example/'],
  ['direct', 'wss://relay.example:08443', 'wss://relay.example:8443/'],
  ...['wss://relay.example/path/', 'wss://user@relay.example/', 'wss://relay.example/?', 'wss://relay.example/#',
    'wss://relay.example/invoices/..', 'wss://@relay.example/', 'wss:\\\\relay.example', 'https://relay.example/', 'relay.example'].map(text => ['direct', text, text]),
  ['manual', 'wss://Relay.Example/path/', 'wss://Relay.Example/path/'],
]) {
  const asked = [];
  const page = {...context, worker: {postMessage: data => asked.push(data.relay_pass.request.url)}};
  vm.runInNewContext(passControls(source), page);
  $('pass-mode').value = mode;
  $('provider-relay').value = typed;
  // A report can start a check while the text is still being typed.
  page.showPass();
  $('provider-relay').change();
  assert.equal($('provider-relay').value, shown, typed);
  assert.equal(asked.at(-1), mode === 'direct' ? shown : undefined, typed);
}
vm.runInNewContext(passControls(source), context);
const url = 'wss://relay.example/';
$('provider-relay').value = url;
$('pass-mode').value = 'publisher';
context.showPass();
assert.equal(messages.length, 0);
assert.equal($('pass-missing').hidden, false);
assert.equal(context.hasRelayCoverage(url), false);
$('pass-mode').value = 'direct';
$('pass-mode').change();
const quote = messages.at(-1);
assert.equal(quote.request.op, 'status');
const terms = {operator: 'Example operator', price_sat: 100, length_secs: 86400, max_destinations: 4};
context.receivePass(quote.id, {status: 'none', terms});
assert.match($('pass-text').textContent, /100 sats.*1 day.*4 hosts/);
assert.match($('pass-text').textContent, /Example operator/);
assert.equal(messages.length, 1);
// No pass without a server: not before one is chosen, nor when its offer is gone or changed.
$('pass-buy').click();
assert.match($('pass-text').textContent, /choose a server first/);
assert.equal(offerReads.length, 0);
context.providerDisplayedSelection = {offer: {id: 7}, image: {id: 3}};
const readOffer = (outcome, text) => {
  $('pass-buy').click();
  $('pass-buy').click();
  const {request, ...read} = offerReads.at(-1);
  assert.deepEqual(JSON.parse(JSON.stringify(read)), {action: 'select', choice: {offer_id: 7, image_id: 3, resources: null}});
  assert.equal(request, context.quoteRequest);
  assert.equal($('pass-buy').disabled, true);
  context.passOfferAnswered(request - 1);
  assert.match($('pass-text').textContent, /still for sale…/, 'an earlier answer settles nothing');
  outcome();
  context.passOfferAnswered(request);
  assert.match($('pass-text').textContent, text);
  assert.equal(messages.length, 1, 'no pass is bought');
};
// A relay's new price, read meanwhile, is not the one that was pressed.
const relayOffers = offered => { $('pass-retry').click(); context.receivePass(messages.pop().id, {status: 'none', terms: offered}); };
const wasRead = () => vm.runInContext('passOffer.read = true', context);
readOffer(() => {}, /^The provider did not answer.*No relay pass was bought.*100 sats/);
assert.equal($('pass-buy').disabled, false);
// After a minute the read ends and buys nothing: not when its report is here already, nor on the answer that comes later.
readOffer(() => { wasRead(); const [run, ms, request] = timers.at(-1); assert.equal(ms, 60000); run(request); assert.equal($('pass-buy').disabled, false); },
  /^The provider did not answer.*No relay pass was bought/);
readOffer(() => { wasRead(); context.providerReviewToken = 'another price'; }, /^An offer changed.*No relay pass was bought.*100 sats/);
readOffer(() => { wasRead(); relayOffers({...terms, price_sat: 200}); }, /^An offer changed.*No relay pass was bought.*200 sats/);
relayOffers(terms);
readOffer(() => { context.providerDisplayedSelection = null; }, /did not confirm.*choose a server first/);
assert.equal(offerReads.length, 5, 'a second press asks nothing more');
pressBuy(context);
$('pass-buy').click();
assert.equal(messages.length, 2);
assert.deepEqual(messages[1].request.terms, terms);
assert.equal(messages[1].request.op, 'buy');
const pending = {status: 'pending', invoice: 'lnbc1fixture', terms};
context.receivePass(quote.id, pending);
assert.ok(!$('pass-wallet').href);
context.receivePass(messages[1].id, pending);
assert.equal($('pass-wallet').href, 'lightning:lnbc1fixture');
$('pass-mode').value = 'manual';
assert.equal(context.hasRelayCoverage(url), false);
assert.equal(context.hasRelayCoverage('wss://different.example/'), true);
$('pass-mode').value = 'direct';
context.clearPass();
assert.ok(!$('pass-wallet').href);
const purchase = {machine: 'new-server', relay: url, target: {profile: 'paid-v2', relay: url}};
context.recordHandover(purchase);
assert.equal(messages.length, 2);
purchase.phase = 'handed_off';
context.recordHandover(purchase);
assert.equal(messages.length, 3);
assert.equal(messages[2].request.machine, purchase.machine);
assert.equal(messages[2].request.op, 'record');
assert.ok(!('host' in messages[2].request));
context.receivePass(messages[2].id, {status: 'recorded'});
context.recordHandover(purchase);
assert.equal(messages.length, 4);
assert.equal(messages[3].request.op, 'status');

// A durable allocation changes the set of secrets the page must be checked
// against. Even a lost invoice response needs a publication with the new stamp.
const worker = readFileSync(new URL('../www/worker.js', import.meta.url), 'utf8');
const branch = worker.slice(worker.indexOf('  if (data.relay_pass) {'), worker.indexOf('  if (data.conversation) {'));
const events = [];
const run = vm.runInNewContext('(async data => {' + branch + '})', {
  URL, AbortSignal, retirementRequested: false, pageVisible: true,
  publication_generation: () => 7n, lockWait: new AbortController(),
  relay_pass_request: async () => { events.push('reserve'); return JSON.stringify({body: 'signed', terms}); },
  open: async () => 'updated',
  reportStore: async (report, generation) => events.push(report + generation),
  fetch: async () => { events.push('network'); throw Error(); },
  postMessage: data => events.push(data.relay_pass.value.status),
});
await run({relay_pass: messages[1]});
assert.deepEqual(events, ['reserve', 'updated7', 'network', 'unavailable']);

// The wallet link uses the same terms the holder approved.
const outcomes = [];
const runReply = vm.runInNewContext('(async data => {' + branch + '})', {
  URL, AbortSignal, TextDecoder, retirementRequested: false, pageVisible: true,
  publication_generation: () => 7n, lockWait: new AbortController(),
  relay_pass_request: async () => JSON.stringify({body: 'signed', terms}), open: async () => ({}), reportStore: async () => {},
  fetch: async () => ({status: 402, body: {getReader: () => ({read: async () => ({done: true})})}}),
  relay_pass_reply: () => JSON.stringify({...pending, terms: {...terms, operator: 'Different operator'}}),
  postMessage: data => outcomes.push(data.relay_pass.value.status),
});
await runReply({relay_pass: messages[1]});
await runReply({relay_pass: {id: quote.id, request: {url, op: 'status'}}});
assert.deepEqual(outcomes, ['unavailable', 'unavailable']);

// The worker binds each reply to its operation. A replacement pass's replies, with the signed
// request they answer, go through the vault's own validation, which journals what they prove
// before the page sees them. Only the holder's approve and cancel are local.
assert.ok(!worker.includes('confirm_record'), 'the page cannot acknowledge a registration itself');
const seenOps = [];
const renewalEvents = [];
const runOpBound = vm.runInNewContext('(async data => {' + branch + '})', {
  URL, AbortSignal, TextDecoder, retirementRequested: false, pageVisible: true,
  publication_generation: () => 9n, lockWait: new AbortController(),
  relay_pass_request: async raw => {
    const req = JSON.parse(raw);
    renewalEvents.push(req.op + (req.renewal ? ':renewal' : ''));
    const local = {approve: 'approved', cancel_renewal: 'cancelled', discard_renewal: 'discarded'}[req.op];
    if (req.renewal && local) return JSON.stringify({local});
    return JSON.stringify({body: 'signed', terms});
  },
  open: async () => 'store',
  reportStore: async () => renewalEvents.push('published'),
  fetch: async () => ({status: 200, body: {getReader: () => ({read: async () => ({done: true})})}}),
  relay_pass_reply: (op, status) => {
    seenOps.push([op, status]);
    if (op === 'status') throw Error('recorded rejected on status');
    return JSON.stringify({status: 'recorded'});
  },
  relay_pass_settle: async (op, body, status) => {
    seenOps.push(['settle:' + op, status, body]);
    return JSON.stringify({status: op === 'activate' ? 'activated' : 'recorded'});
  },
  postMessage: data => renewalEvents.push('reply:' + data.relay_pass.value.status),
});
await runOpBound({relay_pass: {id: 101, request: {url, op: 'status'}}});
await runOpBound({relay_pass: {id: 102, request: {url, op: 'record', machine: 'srv-1', renewal: true}}});
await runOpBound({relay_pass: {id: 103, request: {url, op: 'activate', renewal: true}}});
await runOpBound({relay_pass: {id: 104, request: {url, op: 'cancel_renewal', renewal: true}}});
await runOpBound({relay_pass: {id: 105, request: {url, op: 'approve', machines: ['srv-2'], renewal: true}}});
await runOpBound({relay_pass: {id: 106, request: {url, op: 'discard_renewal', renewal: true}}});
assert.deepEqual(seenOps, [['status', 200], ['settle:record', 200, 'signed'], ['settle:activate', 200, 'signed']]);
assert.deepEqual(renewalEvents, [
  'status', 'reply:unavailable',
  'record:renewal', 'published', 'reply:recorded',
  'activate:renewal', 'published', 'reply:activated',
  'cancel_renewal:renewal', 'published', 'reply:cancelled',
  'approve:renewal', 'published', 'reply:approved',
  'discard_renewal:renewal', 'published', 'reply:discarded',
]);

// Execute the controls and approval handler from a prepared bundle.
if (process.argv.length > 2) {
  const [boot, expectedUrl, expectedOperator] = process.argv.slice(2);
  const scenario = process.argv[5];
  const built = readFileSync(boot, 'utf8');
  const approvals = [];
  const requests = [];
  let timer;
  elements.clear();
  // This is the HTML default for a fresh page.
  assert.match(html, /<select id="tau-pass-mode">\s*<option value="publisher">/);
  const noop = () => {};
  const page = vm.createContext({...context, structuredClone, Option: function () {},
    setTimeout: callback => { timer = callback; }, clearTimeout: () => { timer = undefined; },
    providerSelectionDirty: false, providerConfigured: true, providerCompletedMachine: null,
    providerReviewToken: null, providerMachineTyped: false, providerCatalogue: null, defaultsFailed: false, defaultsMissing: false,
    providerStopStage: null,
    providerCloseState: null, providerDisplayedBilling: null, refreshProviderInvoice: null,
    snapshotWorker: noop, updateProviderResources: noop, updateProviderClose: noop,
    renderPurchaseHistory: noop, purchaseStatus: noop, payReadiness: p => Boolean(p?.payment?.is_paid && !p?.target), rawDetails: noop, providerInvoiceDeadline: p => Math.floor(Date.parse(p?.payment?.expires) / 1000) * 1000, invoiceDeadline: p => p?.recovered_invoice_deadline_ms ?? (p?.payment?.expires ? Math.floor(Date.parse(p.payment.expires) / 1000) * 1000 : Infinity), invoiceExpired: d => d <= Date.now(), invoiceControls: noop, lightningMillisats: () => 0, boundInvoiceTotal: q => q?.amount ?? 0, readableDuration: () => '', readinessWait: () => 'Checking server…', localTime: () => '12:00',
    readableCpus: noop, readableSize: noop, shortMoney: noop, systemName: noop, readableInterval: noop,
    paragraph: () => ({append() {}}), detailFold: () => ({dataset: {}, append() {}}), disarmArchive: noop, readableMoney: () => '',
    renderedReport: {}, providerDisplayedSelection: {},
    providerDisplayedScope: {origin: 'https://provider.example/', vendor: 'lnvps'},
    workspace: {approvePurchase() {}}, providerRequest: action => (action.action === 'select' ? offerReads : approvals).push(action),
    worker: {postMessage: data => requests.push(data.relay_pass)}});
  const approval = built.slice(built.indexOf("$('provider-approval-form').addEventListener"),
    built.indexOf("$('provider-email-form').addEventListener"));
  const render = built.slice(built.indexOf('const renderProvider ='), built.indexOf("$('provider-key-form').addEventListener"));
  // The worker start, failure and Retry paths, with the page around them stubbed.
  const restart = built.slice(built.indexOf('\nconst start = '), built.indexOf("el('m10-reload').addEventListener"))
    .replace('import.meta.url', "'https://page.example/'");
  const workers = [];
  Object.assign(page, {URL, firstStart: false, stallTimer: undefined, unlockPageMarks: null, heldReleasing: new Set(),
    goalOutcomes: new Map(), defaultsReady: {then() {}}, crypto: {randomUUID: () => 'incarnation'},
    loadRetry: {addEventListener(event, fn) { this[event] = fn; }}, deploymentUsesRelayKey: false, deploymentRelay: undefined,
    Worker: function () {
      workers.push(this);
      this.terminate = noop;
      this.postMessage = data => requests.push(data.request?.relay_pass);
    },
    clearDetails: noop, resetPageAggregate: noop, dropRecovery: noop, setLoadingText: noop, show: noop, render: noop,
    watchStall: noop, clearWords: noop});
  page.workspace.workerChanged = noop;
  vm.runInContext(passControls(built) + render + '\nthis.renderProvider = renderProvider;\n' + approval
    + restart + '\nthis.start = start;\n', page);
  // Each submit here is a new order: the worker has answered the one before.
  const submit = () => {
    vm.runInContext('ordering = undefined', page);
    $('provider-approval-form').submit({preventDefault() {}});
  };
  const active = {status: 'active', remaining: 1, expires: Date.now() / 1000 + 60};
  // TRU-A2: the project route names its operator and the limits of a compiled address.
  const projectDisclosed = when => {
    assert.equal($('pass-mode').value, 'publisher', when + ' keeps the project route');
    assert.equal($('provider-relay-field').hidden, true, when);
    const notice = $('pass-operator').textContent;
    assert.ok(notice.startsWith(expectedOperator + ' at ' + expectedUrl), when + ': ' + notice);
    assert.match(notice, /This build includes this address\. It provides no signed continuity or withdrawal\./, when);
    assert.match(notice, /older builds lose access to the project relay until replaced/, when);
    // That notice is in a fold, so the text in plain sight names the operator too.
    assert.ok($('relay-what').textContent.includes('a relay run by ' + expectedOperator + ' passes the connection on.'), when);
    assert.match($('relay-what').textContent, /Best effort, no uptime guarantee\.$/, when);
  };
  const orderHeld = (held, when) => {
    assert.equal($('pass-hold').hidden, !held, when);
    assert.equal($('provider-order').disabled, held, when);
  };
  // The worker publishes the vault's report before it replies; the controls do the same.
  const publish = changes => Object.assign(page.renderedReport.provider_configuration, changes);
  const approveRenewal = () => {
    $('pass-renewal-approve').checked = true;
    $('pass-renewal-approve').change();
  };
  const staged = (servers, extra = {}) => ({pending_paid_relay: expectedUrl, pending_paid_relay_index: 2,
    pending_paid_relay_route: 'publisher', pending_paid_relay_approved: servers, pending_paid_relay_recorded: [],
    pending_paid_relay_cancellable: true, ...extra});
  $('pass-mode').value = 'publisher';
  if (scenario) {
    assert.ok(expectedUrl);
    const report = page.renderedReport = {state: 'unlocked'};
    if (scenario === 'saved-direct') {
      report.provider_configuration = {paid_relay: expectedUrl};
      page.renderProvider(report, true);
      assert.equal($('pass-mode').value, 'direct');
      assert.equal($('provider-relay-field').hidden, false);
      assert.equal(requests[0].request.url, expectedUrl);
      page.receivePass(requests[0].id, {status: 'none', terms});
      assert.equal($('pass-buy').hidden, false);
      $('pass-mode').value = 'publisher';
      $('pass-mode').change();
      page.renderProvider(report, true);
      assert.equal($('pass-mode').value, 'publisher');
    } else if (scenario === 'manual-renewal') {
      report.procurement = {phase: 'terms_changed', origin: 'https://provider.example/', machine: 'saved',
        relay: url, class_answer: 'no', selection: {offer: {}, image: {}, charge: {}}};
      page.renderProvider(report, true);
      assert.equal($('pass-mode').value, 'manual');
      assert.equal($('pass-mode').disabled, true);
      assert.equal($('provider-relay-field').hidden, false);
      assert.equal($('provider-relay').value, url);
      $('provider-relay').value = expectedUrl;
      submit();
      assert.equal(approvals[0].approval.relay, url);
      assert.equal(requests.length, 0);
    } else if (scenario === 'deployment-key') {
      report.provider_configuration = {relay_deployed: true};
      $('provider-relay').value = url;
      page.renderProvider(report, true);
      assert.equal($('pass-mode').value, 'manual');
      submit();
      assert.equal(approvals[0].approval.relay, url);
      assert.equal(requests.length, 0);
    } else if (scenario === 'saved-with-deployment-key') {
      report.provider_configuration = {paid_relay: expectedUrl, relay_deployed: true};
      page.renderProvider(report, true);
      assert.equal($('pass-mode').value, 'direct');
      assert.equal($('pass-mode').disabled, false);
      report.procurement = {phase: 'terms_changed', origin: 'https://provider.example/', machine: 'saved',
        relay: expectedUrl, class_answer: 'no', selection: {offer: {}, image: {}, charge: {}}};
      page.renderProvider(report, true);
      assert.equal($('pass-mode').value, 'direct');
      assert.equal(requests.at(-1).request.url, expectedUrl);
      page.receivePass(requests.at(-1).id, {status: 'active', remaining: 1, expires: Date.now() / 1000 + 60});
      submit();
      assert.equal(approvals[0].approval.relay, expectedUrl);
    } else if (scenario === 'handover-capacity' || scenario === 'handover-retry') {
      page.showPass();
      const active = {status: 'active', remaining: 1, expires: Date.now() / 1000 + 60};
      const initialStatus = requests.at(-1);
      page.receivePass(initialStatus.id, active);
      assert.equal(page.hasRelayCoverage(expectedUrl), true);
      const saved = report.procurement = {...purchase, relay: expectedUrl};
      page.recordHandover(saved);
      let record = requests.at(-1);
      assert.equal(record.request.op, 'record');
      submit();
      assert.equal(approvals.length, 0, 'no order while the last slot is being registered');
      assert.equal(page.hasRelayCoverage(expectedUrl), false, 'registration invalidates the previous status');
      assert.equal(requests.at(-1), record, 'wait for registration before refreshing capacity');
      if (scenario === 'handover-retry') {
        for (const status of ['unavailable', 'refused']) {
          page.receivePass(record.id, {status});
          const retry = timer;
          $('pass-retry').click();
          const latest = requests.at(-1);
          page.receivePass((latest.request.op === 'status' ? latest : initialStatus).id, active);
          submit();
          assert.equal(approvals.length, 0, 'a free slot cannot authorize an order while registration is queued');
          orderHeld(true, 'a read-only status answer keeps the order held while registration is queued');
          assert.equal(requests.findLast(r => r.request.op === 'record'), record, 'no second registration before the retry');
          retry();
          assert.notEqual(requests.at(-1).id, record.id);
          record = requests.at(-1);
          assert.equal(record.request.op, 'record');
        }
      }
      page.receivePass(record.id, {status: 'recorded'});
      const status = requests.at(-1);
      assert.equal(status.request.op, 'status');
      assert.equal(status.request.url, expectedUrl);
      submit();
      assert.equal(approvals.length, 0, 'no order until fresh capacity arrives');
      page.receivePass(status.id, {...active, remaining: scenario === 'handover-retry' ? 1 : 0});
      submit();
      if (scenario === 'handover-retry') {
        assert.equal(approvals.length, 1, 'confirmation and fresh free capacity allow an order');
        assert.equal(approvals[0].approval.relay, expectedUrl);
      } else {
        assert.equal(approvals.length, 0, 'no order after consuming the last slot');
      }
      assert.equal($('pass-mode').value, 'publisher');
    } else if (scenario === 'project-renewal') {
      report.provider_configuration = {paid_relay: expectedUrl};
      page.renderProvider(report, true);
      assert.equal($('pass-mode').value, 'direct');
      $('pass-mode').value = 'publisher';
      $('pass-mode').change();
      report.procurement = {phase: 'terms_changed', origin: 'https://provider.example/', machine: 'saved',
        relay: expectedUrl, class_answer: 'no', selection: {offer: {}, image: {}, charge: {}}};
      page.renderProvider(report, true);
      projectDisclosed('terms reapproval');
      assert.equal($('pass-mode').disabled, true);
      const status = requests.at(-1);
      assert.equal(status.request.url, expectedUrl);
      page.receivePass(status.id, active);
      page.renderProvider(report, true);
      projectDisclosed('a later report');
      submit();
      assert.equal(approvals[0].approval.relay, expectedUrl);
    } else if (scenario === 'same-url-manual-renewal') {
      // A manual purchase on the compiled address, with no saved paid pass, reopens as manual.
      report.provider_configuration = {paid_relay: null};
      const renewal = {phase: 'terms_changed', origin: 'https://provider.example/', machine: 'saved',
        relay: expectedUrl, class_answer: 'no', selection: {offer: {}, image: {}, charge: {}}};
      report.procurement = renewal;
      page.renderProvider(report, true);
      assert.equal($('pass-mode').value, 'manual', 'the fresh project default is no choice');
      assert.equal($('pass-mode').disabled, true);
      assert.equal($('provider-relay').value, expectedUrl);
      submit();
      assert.equal(approvals[0].approval.relay, expectedUrl);
      assert.equal(requests.length, 0, 'a manual reapproval asks for no paid pass');
      // Choosing the project route does not claim a purchase that saved no paid pass.
      page.resetRelaySession();
      report.procurement = {};
      page.renderProvider(report, true);
      $('pass-mode').value = 'publisher';
      $('pass-mode').change();
      report.procurement = renewal;
      page.renderProvider(report, true);
      assert.equal($('pass-mode').value, 'manual', 'a project choice needs the saved pass');
      // A pass saved after the route was set, with no project choice in this unlock, reopens as direct.
      page.resetRelaySession();
      report.procurement = {};
      page.renderProvider(report, true);
      report.provider_configuration = {paid_relay: expectedUrl};
      report.procurement = renewal;
      page.renderProvider(report, true);
      assert.equal($('pass-mode').value, 'direct', 'a saved pass without a project choice reopens as direct');
    } else if (scenario === 'ordered-project-renewal') {
      // Ordering through the project route is a choice: its terms reapproval keeps the route.
      report.provider_configuration = {paid_relay: null};
      report.procurement = {origin: 'https://provider.example/', selection: {offer: {}, image: {}, charge: {}}};
      page.renderProvider(report, true);
      page.receivePass(requests.at(-1).id, active);
      submit();
      assert.equal(approvals[0].approval.relay, expectedUrl);
      report.provider_configuration = {paid_relay: expectedUrl};
      report.procurement = {phase: 'terms_changed', origin: 'https://provider.example/', machine: 'saved',
        relay: expectedUrl, class_answer: 'no', selection: {offer: {}, image: {}, charge: {}}};
      page.renderProvider(report, true);
      projectDisclosed('terms reapproval after a project order');
    } else if (scenario === 'retry-unlock') {
      report.provider_configuration = {paid_relay: expectedUrl};
      page.start();
      page.renderProvider(report, true);
      assert.equal($('pass-mode').value, 'direct');
      $('pass-mode').value = 'manual';
      $('pass-mode').change();
      $('provider-relay').value = url;
      page.renderProvider(report, true);
      assert.equal($('pass-mode').value, 'manual', 'the chosen route holds within the unlock');
      workers.at(-1).onerror({message: 'the worker stopped'});
      page.loadRetry.click();
      assert.equal(workers.length, 2);
      page.renderProvider(report, true);
      assert.equal($('pass-mode').value, 'direct', 'Retry and unlock restore the saved route');
      assert.equal($('provider-relay').value, expectedUrl);
      assert.equal(requests.at(-1).request.url, expectedUrl);
    } else if (scenario === 'capacity-timeout') {
      report.provider_selection_reviewed = true;
      report.procurement = {origin: 'https://provider.example/', selection: {offer: {}, image: {}, charge: {}}};
      page.renderProvider(report, true);
      page.receivePass(requests.at(-1).id, active);
      report.procurement = {...purchase, relay: expectedUrl, origin: 'https://provider.example/',
        selection: {offer: {}, image: {}, charge: {}}};
      page.renderProvider(report, true);
      page.receivePass(requests.findLast(r => r.request.op === 'record').id, {status: 'recorded'});
      assert.equal(requests.at(-1).request.op, 'status');
      timer();
      orderHeld(true, 'a capacity timeout keeps the hold');
      assert.equal($('pass-retry').hidden, false);
      submit();
      assert.equal(approvals.length, 0);
      for (const [reply, when] of [[{status: 'unavailable'}, 'an unavailable relay'], [{status: 'none', terms}, 'a different operator']]) {
        $('pass-retry').click();
        page.receivePass(requests.at(-1).id, reply);
        orderHeld(true, when + ' keeps the hold');
        assert.equal($('pass-retry').hidden, false, when);
      }
      $('pass-retry').click();
      page.receivePass(requests.at(-1).id, active);
      orderHeld(false, 'an answer from the relay releases the hold');
      submit();
      assert.equal(approvals[0].approval.relay, expectedUrl);
    } else if (scenario === 'project-handover' || scenario === 'handover-hold') {
      // project-handover: the purchase saves its pass after unlock. handover-hold: a report carries no saved pass.
      report.provider_configuration = scenario === 'project-handover' ? {paid_relay: null} : undefined;
      report.provider_selection_reviewed = true;
      report.procurement = {origin: 'https://provider.example/', selection: {offer: {}, image: {}, charge: {}}};
      page.renderProvider(report, true);
      assert.equal($('pass-mode').value, 'publisher');
      page.receivePass(requests.at(-1).id, active);
      if (scenario === 'project-handover') report.provider_configuration = {paid_relay: expectedUrl};
      report.procurement = {...purchase, relay: expectedUrl, origin: 'https://provider.example/',
        selection: {offer: {}, image: {}, charge: {}}};
      page.renderProvider(report, true);
      const record = requests.findLast(r => r.request.op === 'record');
      assert.equal(record.request.op, 'record');
      page.renderProvider(report, true);
      projectDisclosed('a report during registration');
      orderHeld(true, 'the order waits for registration');
      page.receivePass(record.id, {status: 'recorded'});
      const status = requests.at(-1);
      assert.equal(status.request.op, 'status');
      orderHeld(true, 'the order waits for fresh capacity');
      page.renderProvider(report, true);
      projectDisclosed('a report after registration');
      submit();
      assert.equal(approvals.length, 0);
      page.receivePass(status.id, active);
      orderHeld(false, 'fresh capacity releases the order');
      submit();
      assert.equal(approvals[0].approval.relay, expectedUrl);
    } else if (scenario === 'handover') {
      $('pass-mode').value = 'manual';
      $('provider-relay').value = expectedUrl;
      const saved = {...purchase, target: {...purchase.target, relay: expectedUrl}};
      page.recordHandover(saved);
      assert.equal($('pass-mode').value, 'manual');
      assert.equal($('provider-relay').value, expectedUrl);
      assert.equal(requests[0].request.url, url);
      page.receivePass(requests[0].id, {status: 'recorded'});
      assert.match($('pass-progress').textContent, /recorded this server/);
    } else if (scenario === 'recorded-on-status') {
      // R6 review-6 P2: "recorded" on a status request must be treated as unavailable,
      // keeping capacityHold active and "Check relay again" visible.
      report.provider_selection_reviewed = true;
      report.procurement = {origin: 'https://provider.example/', selection: {offer: {}, image: {}, charge: {}}};
      page.renderProvider(report, true);
      page.receivePass(requests.at(-1).id, active);
      report.procurement = {...purchase, relay: expectedUrl, origin: 'https://provider.example/',
        selection: {offer: {}, image: {}, charge: {}}};
      page.renderProvider(report, true);
      page.receivePass(requests.findLast(r => r.request.op === 'record').id, {status: 'recorded'});
      const statusReq = requests.at(-1);
      assert.equal(statusReq.request.op, 'status');
      orderHeld(true, 'hold stays active before fresh status');
      // Spoofed/misbound "recorded" reply on the status request must NOT clear capacityHold.
      page.receivePass(statusReq.id, {status: 'recorded'});
      orderHeld(true, 'recorded on status must keep capacityHold');
      assert.equal($('pass-retry').hidden, false, 'Check relay again stays visible after recorded on status');
      submit();
      assert.equal(approvals.length, 0, 'no approval after recorded on status');
      // Only a validated status reply clears the hold.
      $('pass-retry').click();
      const retryReq = requests.at(-1);
      assert.equal(retryReq.request.op, 'status');
      page.receivePass(retryReq.id, active);
      orderHeld(false, 'validated status reply releases capacityHold');
      submit();
      assert.equal(approvals.length, 1);
    } else if (scenario === 'pass-expiry-renewal') {
      const renewalTerms = {...terms, operator: expectedOperator, price_sat: 200};
      report.provider_configuration = {paid_relay: expectedUrl, paid_relay_route: 'publisher', paid_relay_servers: ['srv-1', 'srv-2']};
      page.renderProvider(report, true);
      const statusReq = requests.at(-1);
      assert.equal(statusReq.request.op, 'status');
      // Near-expiry (< 7 days) surfaces non-alarmist warning with exact expiry, affected servers, and Renew pass.
      const nearExpiry = Math.floor(Date.now() / 1000) + 3 * 86400;
      page.receivePass(statusReq.id, {status: 'active', remaining: 2, expires: nearExpiry});
      assert.equal($('pass-alert').hidden, false, 'near-expiry alert shown');
      assert.match($('pass-alert-text').textContent, /expires on .*3 days left/i);
      assert.match($('pass-alert-servers').textContent, /srv-1, srv-2/);
      assert.equal($('pass-renew').hidden, false);
      // Out-of-slots, expired, and revoked also surface Renew pass cleanly.
      $('pass-retry').click();
      page.receivePass(requests.at(-1).id, {status: 'active', remaining: 0, expires: nearExpiry});
      assert.equal($('pass-alert').hidden, false);
      assert.match($('pass-alert-text').textContent, /out of destination slots/i);
      $('pass-retry').click();
      page.receivePass(requests.at(-1).id, {status: 'expired', expires: Math.floor(Date.now() / 1000) - 3600});
      assert.match($('pass-alert-text').textContent, /expired on/i);
      // Also when only the clock says so, because the check at the expiry got no answer.
      for (const [left, kept] of [[-1, 'stays saved'], [60, 'remains active']]) {
        assert.equal(vm.runInContext(`(was => { savedPass = {status: 'active', expires: Date.now() / 1000 + ${left}}; const kept = savedPassKept(); savedPass = was; return kept; })(savedPass)`, page), kept);
      }
      assert.equal($('pass-renew').hidden, false);
      // Start in-place renewal: quote -> buy -> pending invoice -> settled active -> record srv-1 -> record srv-2 -> activate.
      $('pass-renew').click();
      const renewQuote = requests.at(-1);
      assert.equal(renewQuote.request.op, 'status');
      assert.equal(renewQuote.request.renewal, true);
      assert.equal(renewQuote.request.url, expectedUrl);
      page.receivePass(renewQuote.id, {status: 'none', terms: renewalTerms});
      assert.equal($('pass-renewal').hidden, false);
      assert.equal($('pass-renewal-buy').hidden, false);
      // TRU-A2: the operator, origin, topology and affected servers are shown and approved first.
      const disclosure = $('pass-renewal-disclosure').textContent;
      assert.equal($('pass-renewal-disclosure').hidden, false);
      assert.ok(disclosure.startsWith(expectedOperator + ' at ' + expectedUrl), disclosure);
      assert.match(disclosure, /sees which key reaches which servers and when/);
      assert.match(disclosure, /This build includes this address/);
      assert.match(disclosure, /registers srv-1, srv-2/);
      assert.equal($('pass-renewal-buy').disabled, true, 'no purchase before approval');
      const beforeApproval = requests.length;
      $('pass-renewal-buy').click();
      assert.equal(requests.length, beforeApproval, 'an unapproved replacement is never bought');
      approveRenewal();
      assert.equal($('pass-renewal-buy').disabled, false);
      $('pass-renewal-buy').click();
      const renewBuy = requests.at(-1);
      assert.equal(renewBuy.request.op, 'buy');
      assert.equal(renewBuy.request.renewal, true);
      assert.equal(renewBuy.request.route, 'publisher');
      assert.deepEqual(renewBuy.request.machines, ['srv-1', 'srv-2']);
      publish(staged(['srv-1', 'srv-2'], {pending_paid_relay_cancellable: false}));
      page.receivePass(renewBuy.id, {status: 'unavailable', reason: 'purchase-limit'});
      assert.match($('pass-renewal-text').textContent, /No payment was asked for.*current pass at .* stays saved/);
      assert.equal($('pass-renewal-retry').hidden, false);
      $('pass-renewal-retry').click();
      assert.equal(requests.at(-1).request.op, 'status');
      page.receivePass(requests.at(-1).id, {status: 'none', terms: renewalTerms});
      approveRenewal();
      $('pass-renewal-buy').click();
      assert.deepEqual(requests.at(-1).request, renewBuy.request);
      // A relay that holds the invoice but cannot check it is asked again, twice, and is never asked to sell again.
      // A lost answer in between neither ends that nor takes the warning away.
      for (const reply of [{status: 'unavailable', reason: 'payment-unavailable'}, {status: 'unavailable'}]) {
        page.receivePass(requests.at(-1).id, reply);
        assert.match($('pass-renewal-text').textContent, /Checking again.*do not pay again/);
        assert.equal($('pass-renewal-retry').hidden, true);
        timer();
        assert.deepEqual([requests.at(-1).request.op, requests.at(-1).request.renewal], ['status', true]);
      }
      page.receivePass(requests.at(-1).id, {status: 'unavailable'});
      assert.match($('pass-renewal-text').textContent, /If you already paid, do not pay again/);
      assert.equal($('pass-renewal-retry').hidden, false);
      // A press on Retry settles nothing either.
      $('pass-renewal-retry').click();
      page.receivePass(requests.at(-1).id, {status: 'unavailable'});
      assert.match($('pass-renewal-text').textContent, /do not pay again/);
      timer();
      page.receivePass(requests.at(-1).id, {status: 'pending', invoice: 'lnbc200n1renew', terms: renewalTerms});
      assert.equal($('pass-renewal-wallet').href, 'lightning:lnbc200n1renew');
      assert.equal($('pass-renewal-cancel').hidden, true, 'no cancel while the invoice may be paid');
      timer();
      const renewPoll = requests.at(-1);
      assert.equal(renewPoll.request.op, 'status');
      assert.equal(renewPoll.request.renewal, true);
      // Negative control: failed/unavailable poll keeps old pass intact and never activates.
      for (let tries = 0; tries < 3; tries += 1) {
        page.receivePass(requests.at(-1).id, {status: 'unavailable'});
        assert.match($('pass-renewal-text').textContent, /do not pay again/);
        assert.equal($('pass-renewal-retry').hidden, tries < 2);
        if (tries < 2) timer();
      }
      assert.equal(requests.some(r => r.request.op === 'activate'), false);
      $('pass-renewal-retry').click();
      page.receivePass(requests.at(-1).id, {status: 'active', remaining: 2, expires: Date.now() / 1000 + 30 * 86400});
      const rec1 = requests.at(-1);
      assert.equal(rec1.request.op, 'record');
      assert.equal(rec1.request.renewal, true);
      assert.equal(rec1.request.machine, 'srv-1');
      assert.equal(requests.some(r => r.request.op === 'activate'), false, 'never activates before all servers recorded');
      publish({pending_paid_relay_recorded: ['srv-1']});
      page.receivePass(rec1.id, {status: 'recorded'});
      const rec2 = requests.at(-1);
      assert.equal(rec2.request.op, 'record');
      assert.equal(rec2.request.machine, 'srv-2');
      publish({pending_paid_relay_recorded: ['srv-1', 'srv-2']});
      page.receivePass(rec2.id, {status: 'recorded'});
      const act = requests.at(-1);
      assert.equal(act.request.op, 'activate');
      assert.equal(act.request.renewal, true);
      publish({pending_paid_relay: null, paid_relay_index: 2});
      page.receivePass(act.id, {status: 'activated'});
      assert.match($('pass-alert-text').textContent, /Relay pass renewed.*Export your server list again/);
    } else if (scenario === 'renewal-cancel-guard') {
      // P0: an issued replacement invoice keeps the renewal until the relay reports it can no longer settle.
      const renewalTerms = {...terms, operator: expectedOperator};
      report.provider_configuration = {paid_relay: expectedUrl, paid_relay_servers: ['srv-1'], paid_relay_destinations: 1};
      page.renderProvider(report, true);
      page.receivePass(requests.at(-1).id, {status: 'expired', expires: Math.floor(Date.now() / 1000) - 60});
      $('pass-renew').click();
      page.receivePass(requests.at(-1).id, {status: 'none', terms: renewalTerms});
      assert.equal($('pass-renewal-cancel').hidden, false, 'cancel before buying');
      approveRenewal();
      $('pass-renewal-buy').click();
      const buy = requests.at(-1);
      assert.equal($('pass-renewal-cancel').hidden, true, 'no cancel while the purchase is in flight');
      publish(staged(['srv-1'], {pending_paid_relay_cancellable: false}));
      page.receivePass(buy.id, {status: 'pending', invoice: 'lnbc1renew', terms: renewalTerms});
      assert.equal($('pass-renewal-cancel').hidden, true, 'no cancel once the invoice is issued');
      const sent = requests.length;
      $('pass-renewal-cancel').click();
      assert.equal(requests.length, sent, 'a hidden cancel sends nothing');
      // An unavailable poll still offers no cancel.
      for (let tries = 0; tries < 3; tries += 1) {
        timer();
        page.receivePass(requests.at(-1).id, {status: 'unavailable'});
        assert.equal($('pass-renewal-cancel').hidden, true);
      }
      assert.match($('pass-renewal-text').textContent, /Cancel is available once the relay reports the replacement invoice expired unpaid/);
      $('pass-renewal-retry').click();
      // Past expiry on this device the relay still answers pending: a payment may be settling.
      for (let poll = 0; poll < 2; poll++) {
        const late = requests.at(-1);
        page.receivePass(late.id, {status: 'pending', terms: renewalTerms});
        assert.equal($('pass-renewal-cancel').hidden, true, 'the local clock never unlocks cancel');
        assert.ok(!$('pass-renewal-wallet').href, 'an invoice past its expiry is not offered');
        assert.match($('pass-renewal-text').textContent, /relay has not closed it.*may still be settling/);
        timer();
        assert.notEqual(requests.at(-1), late, 'the page keeps asking the relay');
        assert.equal(requests.at(-1).request.op, 'status');
      }
      // A state no relay reports is not evidence that nothing was paid.
      page.receivePass(requests.at(-1).id, {status: 'lapsed'});
      assert.doesNotMatch($('pass-renewal-text').textContent, /nothing was paid/);
      assert.equal($('pass-renewal-cancel').hidden, true);
      // The relay closed the invoice, or holds none: the vault unlocks cancel.
      $('pass-renewal-retry').click();
      publish({pending_paid_relay_cancellable: true});
      page.receivePass(requests.at(-1).id, {status: 'expired', expires: 0});
      assert.match($('pass-renewal-text').textContent, /expired unpaid/);
      assert.equal($('pass-renewal-cancel').hidden, false, 'cancel once the relay closed the invoice');
      $('pass-renewal-retry').click();
      page.receivePass(requests.at(-1).id, {status: 'none', terms: renewalTerms});
      assert.equal($('pass-renewal-cancel').hidden, false, 'cancel once the relay holds no invoice');
      $('pass-renewal-cancel').click();
      assert.equal(requests.at(-1).request.op, 'cancel_renewal');
    } else if (scenario === 'renewal-lost-record') {
      // A registration the relay accepted, with its reply lost, is replayed before declining for capacity.
      report.provider_configuration = {paid_relay: expectedUrl, paid_relay_servers: ['srv-1', 'srv-2'],
        paid_relay_destinations: 2, ...staged(['srv-1', 'srv-2'], {pending_paid_relay_recorded: ['srv-1']})};
      page.renderProvider(report, true);
      const resumed = requests.find(r => r.request.renewal && r.request.op === 'status');
      page.receivePass(resumed.id, {status: 'active', remaining: 0, expires: Date.now() / 1000 + 30 * 86400});
      const replay = requests.at(-1);
      assert.equal(replay.request.op, 'record', 'replay the outstanding registration at zero free slots');
      assert.equal(replay.request.machine, 'srv-2');
      publish({pending_paid_relay_recorded: ['srv-1', 'srv-2']});
      page.receivePass(replay.id, {status: 'recorded'});
      assert.equal(requests.at(-1).request.op, 'activate');
    } else if (scenario === 'renewal-repair-retry') {
      // A server re-paired after its registration refuses the cutover: Retry registers it again.
      report.provider_configuration = {paid_relay: expectedUrl, paid_relay_index: 1, paid_relay_servers: ['srv-1', 'srv-2'],
        ...staged(['srv-1', 'srv-2'], {pending_paid_relay_recorded: ['srv-1', 'srv-2'], pending_paid_relay_cancellable: false})};
      page.renderProvider(report, true);
      const replacement = {status: 'active', remaining: 1, expires: Date.now() / 1000 + 30 * 86400};
      page.receivePass(requests.find(r => r.request.renewal && r.request.op === 'status').id, replacement);
      const refused = requests.at(-1);
      assert.equal(refused.request.op, 'activate');
      // The vault drops the registration that no longer matches, and refuses the cutover.
      publish({pending_paid_relay_recorded: ['srv-1']});
      page.receivePass(refused.id, {status: 'unavailable'});
      $('pass-renewal-retry').click();
      const fresh = requests.at(-1);
      assert.equal(fresh.request.op, 'status', 'Retry refreshes the replacement before another cutover');
      assert.equal(fresh.request.renewal, true);
      page.receivePass(fresh.id, replacement);
      const again = requests.at(-1);
      assert.equal(again.request.op, 'record');
      assert.equal(again.request.machine, 'srv-2', 'only the re-paired server is registered again');
      publish({pending_paid_relay_recorded: ['srv-1', 'srv-2']});
      page.receivePass(again.id, {status: 'recorded'});
      const cutover = requests.at(-1);
      assert.equal(cutover.request.op, 'activate');
      publish({pending_paid_relay: null, paid_relay_index: 2});
      page.receivePass(cutover.id, {status: 'activated'});
      assert.match($('pass-alert-text').textContent, /Relay pass renewed/);
    } else if (scenario === 'renewal-full-replacement') {
      // Four of four slots are taken and a server was re-paired since: its new address never fits.
      const servers = ['srv-1', 'srv-2', 'srv-3', 'srv-4'];
      const renewalTerms = {...terms, operator: expectedOperator};
      const active = {paid_relay: expectedUrl, paid_relay_index: 1, paid_relay_route: 'publisher', paid_relay_servers: servers,
        paid_relay_destinations: 4};
      report.provider_configuration = {...active,
        ...staged(servers, {pending_paid_relay_recorded: servers.slice(0, 3), pending_paid_relay_cancellable: false})};
      page.renderProvider(report, true);
      page.receivePass(requests.find(r => !r.request.renewal && r.request.op === 'status').id,
        {status: 'active', remaining: 0, expires: Date.now() / 1000 + 86400});
      const full = {status: 'active', remaining: 0, expires: Date.now() / 1000 + 30 * 86400};
      page.receivePass(requests.find(r => r.request.renewal && r.request.op === 'status').id, full);
      for (const again of [false, true]) {
        if (again) {
          $('pass-renewal-retry').click();
          assert.equal(requests.at(-1).request.op, 'status');
          page.receivePass(requests.at(-1).id, full);
        }
        // The new address is tried once: the relay may already hold it, with its reply lost.
        const attempt = requests.at(-1);
        assert.equal(attempt.request.op, 'record');
        assert.equal(attempt.request.machine, 'srv-4');
        if (!again) assert.equal($('pass-renewal-discard').hidden, true, 'no discard before the relay refused');
        publish({pending_paid_relay_unfit: 'srv-4'});
        page.receivePass(attempt.id, {status: 'refused'});
        assert.equal(requests.at(-1), attempt, 'nothing is retried by itself');
        assert.match($('pass-renewal-text').textContent, /paid but full: it has no free destination slot for the current address of srv-4.*remains active/);
        assert.equal($('pass-renewal-cancel').hidden, true, 'a paid replacement is not cancelled');
        assert.equal($('pass-renewal-discard').hidden, false);
        assert.equal($('pass-renewal-retry').hidden, false);
      }
      assert.equal(requests.some(r => r.request.op === 'activate'), false);
      // Giving up a payment takes two presses.
      const before = requests.length;
      $('pass-renewal-discard').click();
      assert.equal(requests.length, before);
      assert.match($('pass-renewal-discard').textContent, /give up its payment/);
      $('pass-renewal-discard').click();
      const discard = requests.at(-1);
      assert.deepEqual({op: discard.request.op, renewal: discard.request.renewal}, {op: 'discard_renewal', renewal: true});
      report.provider_configuration = active;
      page.receivePass(discard.id, {status: 'discarded'});
      assert.equal($('pass-renewal').hidden, true);
      assert.equal(page.hasRelayCoverage(expectedUrl) || $('provider-relay').value === expectedUrl, true, 'the saved pass stays in use');
      // A fresh renewal starts at once.
      assert.equal($('pass-renew').hidden, false);
      $('pass-renew').click();
      page.receivePass(requests.at(-1).id, {status: 'none', terms: renewalTerms});
      assert.equal($('pass-renewal-discard').hidden, true);
      approveRenewal();
      $('pass-renewal-buy').click();
      assert.equal(requests.at(-1).request.op, 'buy');
      // While its invoice is open there is nothing to discard.
      publish(staged(servers, {pending_paid_relay_index: 3, pending_paid_relay_cancellable: false}));
      page.receivePass(requests.at(-1).id, {status: 'pending', invoice: 'lnbc1renew', terms: renewalTerms});
      assert.equal($('pass-renewal-discard').hidden, true);
    } else if (scenario === 'renewal-full-ended') {
      // Once the relay reports a full replacement ended, only Cancel is offered, even while the
      // vault's report still names the server that did not fit.
      report.provider_configuration = {paid_relay: expectedUrl, paid_relay_index: 1, paid_relay_servers: ['srv-1'],
        ...staged(['srv-1'], {pending_paid_relay_cancellable: false})};
      page.renderProvider(report, true);
      const full = {status: 'active', remaining: 0, expires: Date.now() / 1000 + 30 * 86400};
      let status = requests.find(r => r.request.renewal && r.request.op === 'status');
      for (const ended of ['expired', 'revoked']) {
        publish({pending_paid_relay_cancellable: false});
        page.receivePass(status.id, full);
        assert.equal(requests.at(-1).request.op, 'record');
        publish({pending_paid_relay_unfit: 'srv-1'});
        page.receivePass(requests.at(-1).id, {status: 'refused'});
        assert.equal($('pass-renewal-discard').hidden, false);
        assert.equal($('pass-renewal-cancel').hidden, true);
        $('pass-renewal-retry').click();
        publish({pending_paid_relay_cancellable: true});
        page.receivePass(requests.at(-1).id, {status: ended, expires: Math.floor(Date.now() / 1000) - 60});
        assert.equal($('pass-renewal-discard').hidden, true, 'no discard after ' + ended);
        assert.equal($('pass-renewal-cancel').hidden, false);
        const sent = requests.length;
        $('pass-renewal-discard').click();
        $('pass-renewal-discard').click();
        assert.equal(requests.length, sent);
        $('pass-renewal-retry').click();
        status = requests.at(-1);
      }
    } else if (scenario === 'renewal-background') {
      // A cutover that commits while the page is hidden is settled from the vault's report on return.
      report.provider_configuration = {paid_relay: expectedUrl, paid_relay_index: 1, paid_relay_servers: ['srv-1'],
        ...staged(['srv-1'], {pending_paid_relay_recorded: ['srv-1']})};
      page.renderProvider(report, true);
      page.receivePass(requests.find(r => r.request.renewal && r.request.op === 'status').id,
        {status: 'active', remaining: 3, expires: Date.now() / 1000 + 30 * 86400});
      const act = requests.at(-1);
      assert.equal(act.request.op, 'activate');
      // The page hides; the worker commits and holds back its reply.
      page.dropRelayRequests();
      page.recheckRelay(report);
      assert.equal($('pass-renewal-retry').hidden, false, 'the renewal is not stuck busy after return');
      assert.equal(requests.some(r => r.request.op === 'activate' && r.id !== act.id), false, 'no blind second cutover');
      report.provider_configuration = {paid_relay: expectedUrl, paid_relay_index: 2, paid_relay_servers: ['srv-1']};
      page.renderProvider(report, true);
      assert.match($('pass-alert-text').textContent, /Relay pass renewed/);
      assert.equal($('pass-renewal').hidden, true);
      page.receivePass(act.id, {status: 'activated'});
      assert.match($('pass-alert-text').textContent, /Relay pass renewed/);
      // A cancel whose reply times out is settled the same way.
      report.provider_configuration = {paid_relay: expectedUrl, paid_relay_index: 2, paid_relay_servers: ['srv-1'],
        ...staged(['srv-1'], {pending_paid_relay_index: 3})};
      page.renderProvider(report, true);
      page.receivePass(requests.at(-1).id, {status: 'unavailable'});
      $('pass-renewal-cancel').click();
      const cancel = requests.at(-1);
      assert.equal(cancel.request.op, 'cancel_renewal');
      report.provider_configuration = {paid_relay: expectedUrl, paid_relay_index: 2, paid_relay_servers: ['srv-1']};
      timer();
      assert.match($('pass-alert-text').textContent, /Renewal cancelled/);
    } else if (scenario === 'saved-pass-alert') {
      // The saved pass is checked on its own while the order review uses another route, and a
      // direct pass renews at its own relay, not the project relay.
      const direct = 'wss://direct.example/';
      report.provider_configuration = {paid_relay: direct, paid_relay_route: 'direct', paid_relay_servers: ['srv-1']};
      page.renderProvider(report, true);
      $('pass-mode').value = 'manual';
      $('pass-mode').change();
      page.renderProvider(report, true);
      const check = requests.at(-1);
      assert.equal(check.request.op, 'status');
      assert.equal(check.request.url, direct);
      page.receivePass(check.id, {status: 'active', remaining: 2, expires: Math.floor(Date.now() / 1000) + 2 * 86400});
      assert.equal($('pass-alert').hidden, false, 'the renewal alert shows whatever route the review uses');
      assert.match($('pass-alert-text').textContent, /expires on/);
      assert.doesNotMatch($('pass-alert-text').textContent, /new project relay/);
      $('pass-renew').click();
      assert.equal(requests.at(-1).request.url, direct, 'a direct pass renews at its own relay');
    } else if (scenario === 'stalled-handover-alert') {
      // An expired relay refuses the handover; a read-only status check still shows the renewal.
      report.provider_configuration = {paid_relay: expectedUrl, paid_relay_servers: ['srv-1']};
      report.provider_selection_reviewed = true;
      report.procurement = {...purchase, machine: 'srv-1', relay: expectedUrl, target: {profile: 'paid-v2', relay: expectedUrl},
        origin: 'https://provider.example/', selection: {offer: {}, image: {}, charge: {}}};
      page.renderProvider(report, true);
      const record = requests.find(r => r.request.op === 'record');
      const status = requests.at(-1);
      assert.equal(status.request.op, 'status', 'status is checked during the handover');
      page.receivePass(record.id, {status: 'unavailable'});
      page.receivePass(status.id, {status: 'expired', expires: Math.floor(Date.now() / 1000) - 60});
      assert.equal($('pass-alert').hidden, false);
      assert.match($('pass-alert-text').textContent, /expired/);
      assert.equal($('pass-renew').hidden, false);
      orderHeld(true, 'the order stays held until registration succeeds');
      // Handover retries, by hand or by timer, keep the known expiry on screen across renders.
      for (const retry of [() => $('pass-handover-retry').click(), () => timer()]) {
        const before = requests.length;
        retry();
        const again = requests.slice(before).find(r => r.request.op === 'record');
        assert.ok(again, 'the handover is retried');
        page.renderProvider(report, true);
        assert.equal($('pass-alert').hidden, false, 'a handover retry keeps the known expiry');
        assert.match($('pass-alert-text').textContent, /expired/);
        assert.equal($('pass-renew').hidden, false);
        const check = requests.at(-1);
        assert.equal(check.request.op, 'status', 'the saved pass is checked again');
        page.receivePass(check.id, {status: 'unavailable'});
        page.renderProvider(report, true);
        assert.equal($('pass-alert').hidden, false, 'an unanswered check keeps the known expiry');
        page.receivePass(again.id, {status: 'unavailable'});
      }
    } else if (scenario === 'rollover-handover') {
      // After a cutover the live handover uses the current target, and its durable registration counts.
      report.provider_configuration = {paid_relay: expectedUrl, paid_relay_servers: ['srv-1']};
      report.procurement = {...purchase, machine: 'srv-1', phase: 'handed_off', relay: expectedUrl, relay_recorded: true,
        purchased_relay: 'wss://old-project.example/', target: {profile: 'paid-v2', relay: expectedUrl},
        origin: 'https://provider.example/', selection: {offer: {}, image: {}, charge: {}}};
      page.renderProvider(report, true);
      assert.equal(requests.some(r => r.request.op === 'record'), false, 'no registration on an obsolete route');
      assert.match($('provider-delivery-summary').textContent, /Relay: Recorded/);
      assert.equal($('pass-handover-retry').hidden, true);
    } else if (scenario === 'renewal-blocked') {
      // A server enrolled by hand on the vault's relay key blocks renewal before any purchase.
      report.provider_configuration = {paid_relay: expectedUrl, paid_relay_servers: ['srv-1'], paid_relay_blocked: ['srv-manual']};
      page.renderProvider(report, true);
      page.receivePass(requests.at(-1).id, {status: 'active', remaining: 2, expires: Math.floor(Date.now() / 1000) + 86400});
      assert.match($('pass-alert-text').textContent, /disconnect srv-manual.*Remove or re-pair it before renewing/);
      assert.equal($('pass-renew').hidden, true);
    } else if (scenario === 'domain-rollover') {
      const oldRelay = 'wss://old-project.example/';
      const newTerms = {...terms, operator: expectedOperator, price_sat: 150};
      report.provider_configuration = {paid_relay: oldRelay, paid_relay_route: 'publisher', paid_relay_servers: ['srv-1'],
        paid_relay_destinations: 1};
      page.renderProvider(report, true);
      // Existing saved pass stays active as fallback until rollover finishes.
      assert.equal($('pass-mode').value, 'direct');
      assert.equal($('provider-relay').value, oldRelay);
      assert.equal($('pass-alert').hidden, false);
      assert.match($('pass-alert-text').textContent, new RegExp(expectedUrl.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
      assert.match($('pass-alert-text').textContent, /stays active/);
      assert.equal($('pass-renew').hidden, false);
      $('pass-renew').click();
      const q = requests.at(-1);
      assert.equal(q.request.url, expectedUrl);
      assert.equal(q.request.renewal, true);
      // Negative control 1: operator mismatch on new compiled locator refuses buy and keeps old pass.
      page.receivePass(q.id, {status: 'none', terms: {...terms, operator: 'Wrong Operator'}});
      assert.equal($('pass-renewal-buy').hidden, true);
      assert.equal($('pass-renewal-retry').hidden, false);
      assert.equal($('provider-relay').value, oldRelay);
      // Negative control 2: cancel before buying leaves old pass untouched without sending activate.
      $('pass-renewal-cancel').click();
      assert.equal($('pass-renewal').hidden, true);
      assert.equal($('provider-relay').value, oldRelay);
      // Negative control 3: a quote with too few destination slots is never bought.
      $('pass-renew').click();
      page.receivePass(requests.at(-1).id, {status: 'none', terms: {...newTerms, max_destinations: 0}});
      assert.equal($('pass-renewal-buy').hidden, true);
      assert.match($('pass-renewal-text').textContent, /not enough/);
      $('pass-renewal-cancel').click();
      // Negative control 4: an active replacement with 0 free slots replays the registration, and
      // a refusal never cuts over.
      $('pass-renew').click();
      page.receivePass(requests.at(-1).id, {status: 'none', terms: newTerms});
      approveRenewal();
      $('pass-renewal-buy').click();
      publish({...staged(['srv-1']), pending_paid_relay_route: 'publisher'});
      page.receivePass(requests.at(-1).id, {status: 'active', remaining: 0, expires: Date.now() / 1000 + 86400});
      const replay = requests.at(-1);
      assert.equal(replay.request.op, 'record');
      page.receivePass(replay.id, {status: 'unavailable'});
      assert.equal(requests.some(r => r.request.op === 'activate'), false, 'insufficient slots refuses cutover');
      assert.match($('pass-renewal-text').textContent, /too few destination slots/);
      // Cancel staged renewal calls cancel_renewal and preserves old pass.
      $('pass-renewal-cancel').click();
      const cancelReq = requests.at(-1);
      assert.equal(cancelReq.request.op, 'cancel_renewal');
      assert.equal(cancelReq.request.renewal, true);
      report.provider_configuration = {paid_relay: oldRelay, paid_relay_route: 'publisher', paid_relay_servers: ['srv-1'],
        paid_relay_destinations: 1};
      page.receivePass(cancelReq.id, {status: 'cancelled'});
      assert.equal($('provider-relay').value, oldRelay);
      // Successful domain rollover records srv-1 on new locator and switches to publisher route.
      $('pass-renew').click();
      page.receivePass(requests.at(-1).id, {status: 'none', terms: newTerms});
      approveRenewal();
      $('pass-renewal-buy').click();
      publish({...staged(['srv-1'], {pending_paid_relay_index: 3})});
      page.receivePass(requests.at(-1).id, {status: 'active', remaining: 3, expires: Date.now() / 1000 + 30 * 86400});
      const rec = requests.at(-1);
      assert.equal(rec.request.op, 'record');
      assert.equal(rec.request.url, expectedUrl);
      assert.equal(rec.request.machine, 'srv-1');
      publish({pending_paid_relay_recorded: ['srv-1']});
      page.receivePass(rec.id, {status: 'recorded'});
      const act = requests.at(-1);
      assert.equal(act.request.op, 'activate');
      page.receivePass(act.id, {status: 'activated'});
      assert.equal($('pass-mode').value, 'publisher');
    } else if (scenario === 'stalled-delivery-recovery') {
      // Preview labels remain intact.
      assert.ok(html.includes('id="m14-rent-preview"'), 'Preview badge intact');
      assert.ok(html.includes('id="m14-rent-preview-note"'), 'Preview note intact');
      assert.ok(html.includes('id="m10-rent-preview"'), 'Preview warning intact');
      // 1. Stalled email_verification: plain-English summary shows unpaid + not created + cancel option.
      report.procurement = {phase: 'email_verification', machine: 'srv-1', email_entered: true, can_cancel_unpaid: true,
        origin: 'https://provider.example/', selection: {offer: {}, image: {}, charge: {}}};
      page.renderProvider(report, true);
      assert.equal($('provider-delivery-summary').hidden, false);
      assert.match($('provider-delivery-summary').textContent, /Payment: Unpaid.*Not created yet.*Cancel unpaid order/);
      // The summary shows on terms reapproval, after payment and on the credit screen, with Retry handover.
      assert.match(html, /id="tau-provider-delivery-summary"[^>]*data-on="rent-confirm rent-pay ai-credit installing"/);
      assert.match(html, /id="tau-pass-handover-box" data-on="[^"]*ai-credit/);
      // 1b. The summary follows the invoice timer to expiry without a new report.
      page.ceremony = true;
      report.procurement = {phase: 'payment_readiness', machine: 'srv-1', vm_id: 7, can_cancel_unpaid: false,
        origin: 'https://provider.example/', selection: {offer: {}, image: {}, charge: {}},
        payment: {id: 'pay1', is_paid: false, amount: 1000, tax: 0, currency: 'BTC', expires: new Date(Date.now() + 1500).toISOString(), data: {lightning: 'lnbc1soon'}}};
      page.renderProvider(report, true);
      assert.match($('provider-delivery-summary').textContent, /invoice awaiting payment/);
      await new Promise(resolve => setTimeout(resolve, 1600));
      page.refreshProviderInvoice();
      assert.match($('provider-delivery-summary').textContent, /invoice expired/);
      // 2. Stalled unpaid expired invoice: explains unpaid expiry and Check now / Close purchase; no readiness check button.
      report.procurement = {phase: 'payment_readiness', machine: 'srv-1', vm_id: 7, can_cancel_unpaid: false,
        origin: 'https://provider.example/', selection: {offer: {}, image: {}, charge: {}},
        payment: {id: 'pay1', is_paid: false, amount: 1000, tax: 0, currency: 'BTC', expires: new Date(Date.now() - 60000).toISOString(), data: {lightning: 'lnbc1expired'}}};
      page.renderProvider(report, true);
      assert.match($('provider-delivery-summary').textContent, /Payment: Unpaid \(invoice expired\).*VM #7.*Close purchase/);
      assert.equal($('provider-check-readiness').hidden, true);
      // 3. Stalled paid readiness wait: shows Paid summary and Check server status button.
      report.procurement = {phase: 'payment_readiness', machine: 'srv-1', vm_id: 7, can_cancel_unpaid: false, paid_at: Math.floor(Date.now() / 1000) - 60,
        origin: 'https://provider.example/', selection: {offer: {}, image: {}, charge: {}},
        payment: {id: 'pay1', is_paid: true, amount: 1000, tax: 0, currency: 'BTC', expires: new Date(Date.now() + 600000).toISOString(), data: {lightning: 'lnbc1paid'}}};
      report.readiness = {kind: 'checking', expired: false};
      page.renderProvider(report, true);
      assert.match($('provider-delivery-summary').textContent, /Payment: Paid.*VM #7.*Check server status/);
      assert.equal($('provider-check-readiness').hidden, false);
      // 4. Stalled handed_off paid-v2 relay handover: manual Retry handover works while keeping approvalHeld true.
      report.provider_configuration = {paid_relay: expectedUrl, paid_relay_servers: ['srv-1']};
      report.provider_selection_reviewed = true;
      report.procurement = {...purchase, machine: 'srv-1', relay: expectedUrl,
        target: {profile: 'paid-v2', relay: expectedUrl}, origin: 'https://provider.example/',
        selection: {offer: {}, image: {}, charge: {}}};
      page.renderProvider(report, true);
      const firstRec = requests.findLast(r => r.request.op === 'record');
      assert.equal(firstRec.request.op, 'record');
      page.receivePass(firstRec.id, {status: 'unavailable'});
      assert.equal($('pass-handover-retry').hidden, false, 'Retry handover shown after failure');
      assert.match($('provider-delivery-summary').textContent, /Relay: Recording pending.*Retry handover/);
      orderHeld(true, 'failed handover still holds new orders');
      submit();
      assert.equal(approvals.length, 0, 'no duplicate approval during stalled handover');
      $('pass-handover-retry').click();
      const manualRetry = requests.at(-1);
      assert.equal(manualRetry.request.op, 'record');
      assert.notEqual(manualRetry.id, firstRec.id);
      page.receivePass(manualRetry.id, {status: 'recorded'});
      assert.equal($('pass-handover-retry').hidden, true);
      assert.match($('provider-delivery-summary').textContent, /Relay: Recorded/);
      // 5. Reload mid-renewal auto-resumes pending renewal without re-buying.
      page.resetRelaySession();
      report.provider_configuration = {
        paid_relay: 'wss://old-project.example/',
        paid_relay_servers: ['srv-1'],
        pending_paid_relay: expectedUrl,
        pending_paid_relay_recorded: [],
      };
      report.procurement = {};
      page.renderProvider(report, true);
      const resumed = requests.find(r => r.request.renewal === true && r.request.url === expectedUrl);
      assert.ok(resumed, 'pending renewal auto-resumes status check after reload');
      assert.equal(resumed.request.op, 'status');
    } else assert.fail('unknown control ' + scenario);
  } else {
    if (expectedUrl) $('provider-relay').value = url;
    page.showPass(false);
    assert.equal(requests.length, 0);
    page.showPass();
    submit();
    if (!expectedUrl) {
      assert.equal(requests.length, 0);
      assert.equal(approvals.length, 0);
      assert.equal($('pass-missing').hidden, false);
    } else {
      assert.equal(requests[0].request.url, expectedUrl);
      assert.equal(requests[0].request.op, 'status');
      assert.equal($('provider-relay').value, url);
      assert.equal($('provider-relay-field').hidden, true);
      assert.equal($('provider-relay').readOnly, true);
      assert.equal($('pass-missing').hidden, true);
      assert.ok($('pass-operator').textContent.includes(expectedOperator));
      assert.match($('pass-operator').textContent, /Best effort only/);
      assert.match($('pass-operator').textContent, /This build includes this address/);
      assert.match($('pass-operator').textContent, /no signed continuity or withdrawal/);
      assert.match($('pass-operator').textContent, /old domain stops serving it, older builds lose access .* until replaced/);
      assert.equal(approvals.length, 0);
      // One unanswered check asks again by itself; only the last one says the relay may be offline.
      // The order button waits for the whole check and comes back also when it fails.
      vm.runInContext("renderedReport = {...renderedReport, state: 'unlocked'}; orderBlocked = false; showApprovalHold();", page);
      const order = $('provider-order');
      for (const count of [2, 3]) {
        assert.deepEqual([order.disabled, order.textContent], [true, 'Checking the relay…']);
        timer();
        assert.deepEqual([order.disabled, order.textContent], [true, 'Checking the relay…']);
        assert.match($('pass-text').textContent, /Checking again/);
        timer();
        assert.equal(requests.length, count);
      }
      timer();
      assert.match($('pass-text').textContent, /project relay gave no usable answer/);
      assert.deepEqual([order.disabled, order.textContent], [false, 'Order server']);
      assert.equal($('pass-buy').hidden, true);
      assert.equal($('pass-wallet').hidden, true);
      $('pass-buy').click();
      assert.ok(requests.every(item => item.request.op === 'status'), 'no purchase request while the project relay is unavailable');
      $('pass-mode').value = 'manual';
      $('pass-mode').change();
      assert.equal($('provider-relay').value, url);
      assert.equal($('provider-relay').readOnly, false);
      assert.equal(page.hasRelayCoverage(), true);
      assert.equal(requests.length, 3, 'a manual relay requires no project status check');
      $('pass-mode').value = 'publisher';
      $('pass-mode').change();
      for (const [reply, text] of [
        [{status: 'unavailable', reason: 'sales-off'}, /not selling passes/],
        [{status: 'unavailable', reason: 'sales-paused'}, /paused sales/],
        [{status: 'unavailable', reason: 'purchase-limit'}, /Wait a few minutes/],
        [{status: 'unavailable', reason: 'invoice-unconfirmed'}, /nothing to pay yet/],
        [{status: 'unavailable', reason: 'other'}, /did not confirm this step/],
        [{status: 'pending', terms: {...terms, operator: expectedOperator}}, /may still be settling/],
      ]) {
        page.receivePass(requests.at(-1).id, reply);
        assert.match($('pass-text').textContent, text);
        assert.equal($('pass-buy').hidden, true);
        assert.equal($('pass-wallet').hidden, true);
        $('pass-retry').click();
      }
      // A relay that cannot check a payment is asked again before the page says so.
      for (const [reason, text] of [['payment-unavailable', /Checking again/], ['payment-check-in-progress', /Checking whether the relay has your payment/]]) {
        page.receivePass(requests.at(-1).id, {status: 'unavailable', reason});
        assert.match($('pass-text').textContent, text);
        timer();
      }
      page.receivePass(requests.at(-1).id, {status: 'unavailable', reason: 'payment-unavailable'});
      assert.match($('pass-text').textContent, /If you already paid, do not pay again/);
      // Lost answers after that settle nothing.
      $('pass-retry').click();
      for (let tries = 0; tries < 3; tries += 1) {
        page.receivePass(requests.at(-1).id, {status: 'unavailable'});
        if (tries < 2) timer();
      }
      assert.match($('pass-text').textContent, /Do not pay again/);
      $('pass-retry').click();
      page.receivePass(requests.at(-1).id, {status: 'none', terms});
      assert.equal($('pass-buy').hidden, true);
      $('pass-retry').click();
      page.receivePass(requests.at(-1).id, {...pending, terms});
      assert.equal($('pass-wallet').hidden, true);
      assert.ok(!$('pass-wallet').href);
      $('pass-retry').click();
      page.receivePass(requests.at(-1).id, {status: 'none', terms: {...terms, operator: expectedOperator}});
      assert.equal($('pass-buy').hidden, false);
      const reads = offerReads.length;
      pressBuy(page);
      // The relay made the invoice, but could not look it up: the page asks for it instead of buying again.
      page.receivePass(requests.at(-1).id, {status: 'unavailable', reason: 'payment-unavailable'});
      assert.match($('pass-text').textContent, /Checking again/);
      timer();
      assert.equal(requests.at(-1).request.op, 'status');
      page.receivePass(requests.at(-1).id, {status: 'none', terms: {...terms, operator: expectedOperator}});
      pressBuy(page);
      assert.equal(requests.at(-1).request.url, expectedUrl);
      assert.equal(requests.at(-1).request.op, 'buy');
      page.receivePass(requests.at(-1).id, {...pending, terms: {...terms, operator: expectedOperator}});
      assert.equal($('pass-wallet').hidden, false);
      assert.equal($('pass-wallet').href, 'lightning:' + pending.invoice);
      timer();
      assert.equal(requests.at(-1).request.op, 'status');
      page.receivePass(requests.at(-1).id, {status: 'active', remaining: 3, expires: Date.now() / 1000 + 60});
      submit();
      assert.equal(offerReads.length, reads + 2, 'the server is read again before each purchase');
      assert.equal(approvals[0].approval.relay, expectedUrl);
      assert.equal(approvals[0].approval.vendor, 'lnvps');
      assert.equal(approvals[0].approval.origin, page.providerDisplayedScope.origin);
      $('pass-mode').value = 'manual';
      $('pass-mode').change();
      assert.equal($('provider-relay').readOnly, false);
      $('provider-relay').value = url;
      submit();
      assert.equal(approvals[1].approval.relay, url);
    }
  }
}

// The pass controls alone, on their own elements, for a given build and vault report.
function passFixture(code, renderedReport) {
  const localEls = new Map();
  const sent = [];
  const local$ = name => {
    if (!localEls.has(name)) localEls.set(name, {
      value: '', elements: [], dataset: {}, classList: {toggle() {}},
      append() {}, after() {}, replaceChildren() {}, querySelector: () => ({}),
      addEventListener(event, fn) { this[event] = fn; },
      removeAttribute(attr) { delete this[attr]; },
    });
    return localEls.get(name);
  };
  const ctx = {
    document: {addEventListener() {}, createElement: () => ({append() {}, addEventListener() {}, remove() {}})},
    $: local$, el: () => ({}),
    worker: {postMessage: data => sent.push(data.relay_pass)},
    setTimeout() {}, clearTimeout() {}, renderedReport,
  };
  vm.runInNewContext(passControls(code), ctx);
  return {ctx, sent, local$};
}

// A pass from a build that recorded no route stays at its own relay, also when a build compiles
// that relay in: its renewal is direct, and a later build with a new project relay leaves it there.
{
  const compiled = locator => {
    const code = source.replace('const publisherRelay = null;', 'const publisherRelay = ' + JSON.stringify(locator) + ';');
    assert.notEqual(code, source);
    return code;
  };
  const legacy = {paid_relay: url, paid_relay_servers: ['srv-1'], paid_relay_destinations: 1};
  // The operator is the relay's own, as for any direct pass, whatever name the build gives it.
  const routes = [terms.operator, 'Project operator'].map(operator => {
    const {ctx, sent, local$} = passFixture(compiled({url, operator}), {provider_configuration: legacy});
    ctx.startPassRenewal();
    assert.equal(sent.at(-1).request.url, url);
    ctx.receivePass(sent.at(-1).id, {status: 'none', terms});
    const disclosure = local$('pass-renewal-disclosure').textContent;
    local$('pass-renewal-approve').checked = true;
    local$('pass-renewal-buy').click();
    const buy = sent.at(-1).request;
    assert.equal(buy.op, 'buy');
    assert.equal(buy.route, 'direct', 'unknown provenance is never recorded as the project route');
    assert.ok(disclosure.startsWith(terms.operator + ' at ' + url), disclosure);
    assert.doesNotMatch(disclosure, /This build includes this address/);
    return buy.route;
  });
  // The cutover records the route the renewal was bought with; a later build moves the project relay.
  for (const configuration of [legacy, {...legacy, paid_relay_route: routes[0]}]) {
    const later = passFixture(compiled({url: 'wss://new-project.example/', operator: 'Project operator'}),
      {provider_configuration: configuration});
    later.ctx.renderPassAlert();
    assert.equal(later.local$('pass-alert').hidden, true, 'no rollover is offered');
    later.ctx.startPassRenewal();
    assert.equal(later.sent.at(-1).request.url, url, 'renewal stays at the same relay');
  }
}

// An order through another relay leaves the paid handover of the earlier server open. It is asked for
// again by itself and by the button, and an order at the paid relay waits for it.
{
  const manual = 'wss://manual.example/';
  const first = {phase: 'handed_off', machine: 'srv-1', relay: url, target: {profile: 'paid-v2', relay: url}};
  const report = {state: 'unlocked', procurement: first};
  const {ctx, sent, local$} = passFixture(source, report);
  const records = () => sent.filter(r => r.request.op === 'record');
  local$('pass-mode').value = 'manual';
  local$('provider-relay').value = manual;
  ctx.recordHandover(first);
  ctx.receivePass(sent.at(-1).id, {status: 'unavailable'});
  ctx.recordHandover(first);
  assert.equal(records().length, 1, 'a new report does not cut the wait after a refusal short');
  const earlier = ['srv-1', 'srv-0'].map(machine => ({machine, relay: url}));
  report.procurement = {phase: 'approved', machine: 'srv-2', relay: manual, earlier_handovers: earlier};
  local$('pass-handover-retry').click();
  assert.equal(records().at(-1).request.machine, 'srv-0', 'one that failed does not hold back the others');
  assert.equal(ctx.approvalHeld(), false, 'an order at another relay does not wait');
  ctx.receivePass(records().at(-1).id, {status: 'recorded'});
  assert.equal(records().length, 3, 'the next one follows by itself');
  assert.deepEqual({...records().at(-1).request}, {url, op: 'record', machine: 'srv-1'});
  local$('pass-mode').value = 'direct';
  local$('provider-relay').value = url;
  assert.equal(ctx.approvalHeld(), true, 'an order at the paid relay waits');
  ctx.receivePass(records().at(-1).id, {status: 'recorded'});
  ctx.recordHandover(report.procurement);
  assert.equal(records().length, 3, 'a confirmed registration is not sent again');
  assert.ok(sent.every(r => ['record', 'status'].includes(r.request.op)), 'nothing is bought');
}

// Rule-removal negative controls: removing any key guard must make its control fail.
{
  const checkRecordedHold = code => {
    const {ctx, sent, local$} = passFixture(code, {});
    local$('pass-mode').value = 'direct';
    local$('provider-relay').value = url;
    ctx.recordHandover({phase: 'handed_off', machine: 'm1', relay: url, target: {profile: 'paid-v2', relay: url}});
    ctx.receivePass(sent.at(-1).id, {status: 'recorded'});
    const st = sent.at(-1);
    assert.equal(st.request.op, 'status');
    ctx.receivePass(st.id, {status: 'recorded'});
    assert.equal(ctx.approvalHeld(), true);
    assert.equal(local$('pass-retry').hidden, false);
  };
  // Control passes on unmodified boot.js.
  checkRecordedHold(source);
  // Removing the operation-bound status check makes the control fail.
  const brokenOp = source.replace(
    "const allowedForOp = passState.op === 'buy'",
    "const allowedForOp = ['recorded', 'none', 'pending', 'active', 'expired', 'revoked', 'unavailable']; const _unusedOp = passState.op === 'buy'",
  );
  assert.notEqual(brokenOp, source);
  assert.throws(() => checkRecordedHold(brokenOp), 'rule-removal: allowing recorded on status must fail');

  // Removing the renewal destination-slot guard must make the insufficient-slots control fail.
  const checkSlotGuard = code => {
    const {ctx, sent, local$} = passFixture(code,
      {provider_configuration: {paid_relay: url, paid_relay_servers: ['srv-1', 'srv-2'], paid_relay_destinations: 2}});
    ctx.startPassRenewal('wss://new.example/');
    ctx.receivePass(sent.at(-1).id, {status: 'none', terms: {...terms, max_destinations: 1}});
    local$('pass-renewal-approve').checked = true;
    local$('pass-renewal-buy').click();
    assert.equal(sent.some(r => r.request.op === 'buy'), false);
  };
  checkSlotGuard(source);
  const brokenSlots = source.replace(
    "if (status === 'none' && terms.max_destinations < needed)",
    "if (false && status === 'none' && terms.max_destinations < needed)",
  );
  assert.notEqual(brokenSlots, source);
  assert.throws(() => checkSlotGuard(brokenSlots), 'rule-removal: dropping slot guard must fail');
}
console.log('Paid renting controls passed');

// The page's text is checked against the secrets that the page knows of by their stamp. A step that saves
// a secret moves the stamp: the page gets one report with the new one, or it would stay hidden.
const aggregate = worker.slice(worker.indexOf('  if (data.page_aggregate) {'), worker.indexOf('  if (data.delivery_details) {'));
const stamps = async (asks, {now = 2, during = '', state = 'unlocked'} = {}) => {
  const events = [];
  const context = vm.createContext({events, now, retirementRequested: false, pageVisible: true, generation: 1n, staleHoldings: undefined, lastReport: {state},
    exactMembers: () => true, publication_generation: () => vm.runInContext('generation', context),
    check_page_aggregate: async (text, holdings) => { vm.runInContext(during, context); return Number(holdings) === context.now ? text === 'clean' : undefined; },
    postMessage: data => events.push(data.page_aggregate.clean), open: async () => 'store', reportStore: async report => events.push(report)});
  const ask = vm.runInContext(`(async data => {${aggregate}})`, context);
  for (const [holdings, text = 'clean'] of asks) await ask({page_aggregate: {request: 'r'.repeat(36), text, holdings}});
  return events;
};
assert.deepEqual(await stamps([[1], [2]]), [undefined, 'store', true], 'an old stamp brings one report, and the current one shows the page');
assert.deepEqual(await stamps([[1], [1], [1]]), [undefined, 'store', undefined, undefined], 'the same old stamp brings no second report');
assert.deepEqual(await stamps([[1], [2, 'held']]), [undefined, 'store', false], 'the new stamp does not release a held value');
assert.deepEqual(await stamps([[2, 'held']]), [false], 'a found value brings no report');
for (const during of ['pageVisible = false;', 'generation = 2n;']) assert.deepEqual(await stamps([[1]], {during}), [undefined], during);
assert.deepEqual(await stamps([[1]], {during: 'retirementRequested = true;'}), [], 'a retired worker says nothing');
assert.deepEqual(await stamps([[1]], {state: 'locked'}), [undefined], 'a locked vault is not reported');
console.log('page text: one report for each old stamp of the saved secrets');
