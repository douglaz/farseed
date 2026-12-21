// Drive the same controls as the order review. A reply belongs to a single
// generation, request and origin. Wallet and handover actions remain separate.
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import vm from 'node:vm';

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
vm.runInNewContext(source.slice(source.indexOf('let passSequence ='), source.indexOf('const renderProvider =')), context);
const url = 'wss://relay.example/';
$('provider-relay').value = url;
$('pass-mode').value = 'publisher';
context.showPass();
assert.equal(messages.length, 0);
$('pass-mode').value = 'direct';
$('pass-mode').change();
const quote = messages.at(-1);
assert.equal(quote.request.op, 'status');
const terms = {price_sat: 100, length_secs: 86400, max_destinations: 4};
context.receivePass(quote.id, {status: 'none', terms});
assert.match($('pass-text').textContent, /100 sats.*1 days.*4 hosts/);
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
console.log('Paid renting controls passed');
