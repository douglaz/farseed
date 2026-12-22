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
const source = readFileSync(new URL('../www/boot.js', import.meta.url), 'utf8');
const elements = new Map();
const messages = [];
const $ = name => {
  assert.ok(html.includes('id="tau-' + name + '"'), name);
  if (!elements.has(name)) elements.set(name, {
    addEventListener(event, fn) { this[event] = fn; },
    removeAttribute(attr) { delete this[attr]; },
  });
  return elements.get(name);
};
const context = {document: {addEventListener() {}}, $, el: () => ({}),
  worker: {postMessage: data => messages.push(data.relay_pass)}, setTimeout() {}, clearTimeout() {}};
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
const purchase = {machine: 'new-server', target: {profile: 'paid-v2', relay: url}};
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
assert.equal(messages.length, 3);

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
  const built = readFileSync(boot, 'utf8');
  const approvals = [];
  const requests = [];
  elements.clear();
  // This is the HTML default for a fresh page.
  assert.match(html, /<select id="tau-pass-mode">\s*<option value="publisher">/);
  $('pass-mode').value = 'publisher';
  $('provider-relay').value = '';
  const page = vm.createContext({...context, providerSelectionDirty: false,
    renderedReport: {}, providerDisplayedSelection: {}, providerDisplayedOrigin: 'https://provider.example/',
    workspace: {approvePurchase() {}}, providerRequest: action => approvals.push(action),
    worker: {postMessage: data => requests.push(data.relay_pass)}});
  const approval = built.slice(built.indexOf("$('provider-approval-form').addEventListener"),
    built.indexOf("$('provider-email-form').addEventListener"));
  vm.runInContext(passControls(built) + approval, page);
  page.showPass(false);
  assert.equal(requests.length, 0);
  page.showPass();
  $('provider-approval-form').submit({preventDefault() {}});
  if (!expectedUrl) {
    assert.equal(requests.length, 0);
    assert.equal(approvals.length, 0);
    assert.equal($('pass-missing').hidden, false);
  } else {
    assert.equal(requests[0].request.url, expectedUrl);
    assert.equal(requests[0].request.op, 'status');
    assert.equal($('provider-relay').value, '');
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
    page.receivePass(requests.at(-1).id, {status: 'none', terms: {...terms, operator: expectedOperator}});
    assert.equal($('pass-buy').hidden, false);
    $('pass-buy').click();
    assert.equal(requests.at(-1).request.url, expectedUrl);
    assert.equal(requests.at(-1).request.op, 'buy');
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
console.log('Paid renting controls passed');
