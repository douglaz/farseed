// Drive the same controls as the order review. A reply belongs to a single
// generation, request and origin. Wallet and handover actions remain separate.
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {diagnose} from '../www/ui/diagnostics.js';

const blocked = diagnose({refused: {refused: 'relay', reason: 'address', close_code: 1008}});
assert.equal(blocked.id, 'relay-address');
assert.match(blocked.cause, /Reachability is unknown/);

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
const context = {document: {addEventListener() {}, createElement: () => ({append() {}})}, $, el: () => ({}),
  worker: {postMessage: data => messages.push(data.relay_pass)}, setTimeout() {}, clearTimeout() {}, renderedReport: undefined};
function passControls(code) {
  const declaration = code.match(/^const publisherRelay = .+;$/m)?.[0];
  assert.ok(declaration, 'expected the compiled publisher relay declaration');
  return declaration + '\n' + code.slice(code.indexOf('let passSequence ='), code.indexOf('const renderProvider ='));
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
$('pass-buy').click();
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
    providerReviewToken: null, providerMachineTyped: false, providerCatalogue: null, defaultsFailed: false,
    providerStopStage: null,
    providerCloseState: null, providerDisplayedBilling: null, refreshProviderInvoice: null,
    snapshotWorker: noop, updateProviderResources: noop, updateProviderClose: noop,
    renderPurchaseHistory: noop, purchaseStatus: noop, payReadiness: noop, rawDetails: noop,
    readableCpus: noop, readableSize: noop, shortMoney: noop, readableInterval: noop,
    paragraph: noop, detailFold: () => ({dataset: {}}),
    renderedReport: {}, providerDisplayedSelection: {}, providerDisplayedOrigin: 'https://provider.example/',
    workspace: {approvePurchase() {}}, providerRequest: action => approvals.push(action),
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
  const submit = () => $('provider-approval-form').submit({preventDefault() {}});
  const active = {status: 'active', remaining: 1, expires: Date.now() / 1000 + 60};
  // TRU-A2: the project route names its operator and the limits of a compiled address.
  const projectDisclosed = when => {
    assert.equal($('pass-mode').value, 'publisher', when + ' keeps the project route');
    assert.equal($('provider-relay-field').hidden, true, when);
    const notice = $('pass-operator').textContent;
    assert.ok(notice.startsWith(expectedOperator + ' at ' + expectedUrl), when + ': ' + notice);
    assert.match(notice, /This build includes this address\. It provides no signed continuity or withdrawal\./, when);
    assert.match(notice, /older builds lose access to the project relay until replaced/, when);
  };
  const orderHeld = (held, when) => {
    assert.equal($('pass-hold').hidden, !held, when);
    assert.equal($('provider-order').disabled, held, when);
  };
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
          assert.equal(requests.at(-1), record, 'hold capacity requests until registration is confirmed');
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
      page.receivePass(requests.at(-1).id, {status: 'recorded'});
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
      const record = requests.at(-1);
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
      page.receivePass(requests[0].id, {status: 'none', terms});
      assert.equal($('pass-buy').hidden, true);
      $('pass-retry').click();
      page.receivePass(requests.at(-1).id, {...pending, terms});
      assert.equal($('pass-wallet').hidden, true);
      assert.ok(!$('pass-wallet').href);
      $('pass-retry').click();
      page.receivePass(requests.at(-1).id, {status: 'none', terms: {...terms, operator: expectedOperator}});
      assert.equal($('pass-buy').hidden, false);
      $('pass-buy').click();
      assert.equal(requests.at(-1).request.url, expectedUrl);
      assert.equal(requests.at(-1).request.op, 'buy');
      page.receivePass(requests.at(-1).id, {...pending, terms: {...terms, operator: expectedOperator}});
      assert.equal($('pass-wallet').hidden, false);
      assert.equal($('pass-wallet').href, 'lightning:' + pending.invoice);
      timer();
      assert.equal(requests.at(-1).request.op, 'status');
      page.receivePass(requests.at(-1).id, {status: 'active', remaining: 3, expires: Date.now() / 1000 + 60});
      $('provider-approval-form').submit({preventDefault() {}});
      assert.equal(approvals[0].approval.relay, expectedUrl);
      $('pass-mode').value = 'manual';
      $('pass-mode').change();
      assert.equal($('provider-relay').readOnly, false);
      $('provider-relay').value = url;
      $('provider-approval-form').submit({preventDefault() {}});
      assert.equal(approvals[1].approval.relay, url);
    }
  }
}
console.log('Paid renting controls passed');
