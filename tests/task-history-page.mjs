import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {awaitsDecision} from '../www/ui/recipes.js';
import vm from 'node:vm';

const source = file => readFileSync(new URL('../www/' + file, import.meta.url), 'utf8');
const between = (text, first, last) => {
  const start = text.indexOf(first);
  const end = text.indexOf(last, start + first.length);
  assert.ok(start >= 0 && end > start);
  return text.slice(start, end);
};

// Use the production renderer and receiver with in-memory elements and a controlled worker.
class Element {
  constructor(tag) {
    this.tag = tag;
    this.children = [];
    this.dataset = {};
    this.text = '';
    this.isConnected = true;
  }
  set textContent(text) { this.text = text; }
  get textContent() { return this.text + this.children.map(child => child.textContent).join(''); }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; }
  addEventListener(name, listener) { this[name] = listener; }
  closest() { return null; }
  focus() { document.activeElement = this; }
  querySelectorAll(selector) {
    if (selector.startsWith('[aria-label')) return [];
    if (selector === 'summary') return this.children.filter(child => child.tag === selector);
    const [, key, value] = /^\[data-([\w-]+)(?:="([^"]*)")?\]$/.exec(selector);
    const name = key.replace(/-([a-z])/g, (_, letter) => letter.toUpperCase());
    return this.children.flatMap(child => [
      ...(name in child.dataset && (value === undefined || child.dataset[name] === value) ? [child] : []),
      ...child.querySelectorAll(selector),
    ]);
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] ?? null; }
}
const root = new Element();
const setupRoot = new Element();
const document = {createElement: tag => new Element(tag), visibilityState: 'visible', activeElement: null, body: {dataset: {}}};
const sent = [];
const deliveryLinks = [];
const worker = {generation: '1', postMessage: data => sent.push(structuredClone(data.task_details))};
let sequence = 0;
const dom = vm.createContext({
  document, worker, setupRoot, crypto: {randomUUID: () => String(++sequence).padStart(36, '0')},
  $: id => id === 'tasks' ? root : null,
  awaitsDecision,
  renderDeliveredUrls: (_parent, links) => deliveryLinks.push(...links),
});
const boot = source('boot.js');
vm.runInContext([
  between(boot, 'const snapshotWorker =', 'const readinessWait ='),
  between(boot, 'const taskDetails =', 'const updateCreatePassphrase ='),
  between(boot, 'const render =', '  const focused =') + `
    for (const fold of setupRoot.children) {
      rawFoldChoices.set(fold.dataset.foldKey, fold.open);
      fold.isConnected = false;
    }
    setupRoot.replaceChildren();
    for (const row of store.setup ?? []) {
      renderEndedSessions(setupRoot, row.entry.machine, earlierSessionCount(row), store);
    }
    renderTasks(store);
  };`,
  between(boot, 'const paragraph =', '// These summaries affect the page'),
  between(boot, 'const renderEndedSessions =', '// Reuse unpressed decision controls'),
  between(boot, 'const shortLine =', '// One line that tells commands apart'),
  between(boot, 'const awaitingAiKey =', '\nconst taskStatus ='),
  between(boot, 'const taskStatus =', 'const routineTask ='),
  between(boot, 'const receiveTaskDetails =', 'const receiveDeliveryDetails ='),
  between(boot, 'const taskDeliveredUrls =', 'const renderDeliveredUrls ='),
  between(boot, 'const deliveryTaskChecksPassed =', 'const bolt11AmountTenths ='),
  between(boot, 'function* visibleTasks(', '// These names follow'),
  between(boot, 'const renderTasks =', 'const deliveryTaskChecksPassed ='),
  'const machineFileLists = new Map(), fileDownloads = new Map(), renewalDrafts = new Map();',
  'const taskCardChoices = new Map(), taskProgressCounts = new Map(), taskLimitDrafts = new Map();',
  'const rawFoldChoices = new Map(); let suspended = false;',
].join('\n'), dom);

const task = (rank, fields = {}) => ({
  id: rank.toString(16).padStart(48, '0'), creation_rank: '0000 0000 0000 ' + rank.toString(16).padStart(4, '0'), revision: 1,
  summary: true, machine: 'fixture-' + rank, goal: 'Setup ' + rank, status: 'complete',
  ...fields,
});
const report = {
  state: 'unlocked', seed_backup_stage: 'inactive', lifecycle_state: 'running', lifecycle_generation: '1',
  tasks: [task(44), task(45), task(46)], earlier_task_count: 44, holdings_stamp: 1,
};
const render = value => vm.runInContext('render(' + JSON.stringify(value) + ')', dom);
const receive = (request, fields, generation = worker.generation) => {
  dom.reply = {holdings_stamp: report.holdings_stamp, ...request, ...fields, generation};
  vm.runInContext('receiveTaskDetails(reply, worker)', dom);
};
const pageRows = (first, count) => Array.from({length: count}, (_, index) => task(first - index));
const ranksInPage = (first, count) => pageRows(first, count).map(row => parseInt(row.id, 16));
const pageReply = (request, rows, count = 44) => receive(request, {count, tasks: rows});
const cards = () => root.querySelectorAll('[data-task]');
const ranks = () => cards().map(card => parseInt(card.dataset.task, 16));
const button = name => root.querySelector('[data-task-history="' + name + '"]');
const choose = name => {
  const control = button(name);
  assert.ok(control && !control.disabled, name);
  control.click();
  return sent.at(-1);
};
const cardControl = rank => root.querySelector('[data-open-task="' + task(rank).id + '"]');

render({...report, earlier_task_count: 0});
assert.equal(button('toggle'), null);
render(report);
assert.deepEqual(ranks(), [44, 45, 46]);
assert.equal(root.querySelector('[data-task-history-count]').dataset.taskHistoryCount, '44');
assert.equal(sent.length, 0, 'folded history issues no read');
const first = choose('toggle');
assert.equal(first.page, 0);
assert.ok(button('newer').disabled);
assert.match(root.textContent, /Loading earlier tasks/);
const older = task(43, {ai_key_renewal: true});
pageReply(first, [older, ...pageRows(42, 19)]);
assert.deepEqual(ranks().slice(3), ranksInPage(43, 20));

cardControl(43).click();
let detail = sent.at(-1);
assert.equal(detail.id, older.id);
receive(detail, {task: {...older, summary: false, verdict: 'Original result'}});
assert.match(root.textContent, /Original result/);
// twr-uyd: a body kept under older holdings is not drawn, and is read again under the current ones.
report.holdings_stamp = 2;
render(report);
assert.doesNotMatch(root.textContent, /Original result/);
assert.match(root.textContent, /Opening task/);
const reread = sent.findLast(request => request.id === older.id);
assert.notEqual(reread.request, detail.request);
receive(reread, {task: {...older, summary: false, verdict: 'Stale result'}, holdings_stamp: 1});
assert.doesNotMatch(root.textContent, /Stale result/);
const currentDetail = sent.findLast(request => request.id === older.id);
assert.notEqual(currentDetail.request, reread.request, 'a delayed old reply is requested again');
receive(currentDetail, {task: {...older, summary: false, verdict: 'Original result'}, holdings_stamp: 2});
assert.match(root.textContent, /Original result/);
render(report);
const middle = choose('older');
assert.equal(middle.page, 1);
pageReply(middle, pageRows(23, 20));
assert.deepEqual(ranks().slice(3), [43, ...ranksInPage(23, 20)]);
const last = choose('older');
assert.equal(last.page, 2);
pageReply(last, pageRows(3, 4));
assert.deepEqual(ranks().slice(3), [43, 3, 2, 1, 0]);
assert.ok(button('older').disabled);
assert.match(root.textContent, /page 3 of 3/);
choose('toggle');
assert.deepEqual(ranks(), [44, 45, 46, 43], 'opened card stays when paging and folding');

const beforeShift = choose('toggle');
const shifted = {...report, tasks: [task(45), task(46), task(47)], earlier_task_count: 45};
render(shifted);
let [refreshedDetail, refreshedPage] = sent.slice(-2);
assert.equal(refreshedDetail.id, older.id);
assert.equal(refreshedPage.page, 0);
assert.doesNotMatch(root.textContent, /Original result/, 'no stale opened facts during a re-read');
pageReply(beforeShift, [older, ...pageRows(42, 19)]);
receive(detail, {task: {...older, summary: false, verdict: 'Stale result'}});
assert.doesNotMatch(root.textContent, /Stale result/);
assert.deepEqual(ranks(), [45, 46, 47, 43]);
pageReply(refreshedPage, pageRows(44, 20), 45);
receive(refreshedDetail, {task: {...older, summary: false, revision: 2, verdict: 'Updated result'}});
assert.match(root.textContent, /Updated result/);
assert.deepEqual(ranks().slice(3), ranksInPage(44, 20));
cardControl(43).click();

choose('toggle');
const staleOnLock = choose('toggle');
render({state: 'locked'});
render(shifted);
assert.equal(button('toggle').textContent, 'Show earlier tasks');
const reopened = choose('toggle');
pageReply(staleOnLock, pageRows(44, 20), 45);
assert.match(root.textContent, /Loading earlier tasks/, 'stale reply cannot replace the new request after Unlock');
assert.deepEqual(ranks(), [45, 46, 47]);
pageReply(reopened, pageRows(44, 20), 45);
assert.deepEqual(ranks().slice(3), ranksInPage(44, 20));
choose('toggle');

render(report);
assert.equal(button('toggle').textContent, 'Show earlier tasks');
const staleOnGeneration = choose('toggle');
worker.generation = '2';
render({...report, lifecycle_generation: '2'});
const current = choose('toggle');
pageReply(staleOnGeneration, pageRows(43, 20));
receive(current, {count: 44, tasks: pageRows(43, 20)}, '1');
assert.deepEqual(ranks(), [44, 45, 46]);
render({...report, lifecycle_generation: '2', lifecycle_state: 'suspended'});
pageReply(current, pageRows(43, 20));
assert.deepEqual(ranks(), [44, 45, 46]);
assert.ok(button('toggle').disabled);

const recent = task(46, {ai_key_renewal: true});
const reportWithRenewal = {...report, lifecycle_generation: '2', tasks: [task(44), task(45), recent]};
render(reportWithRenewal);
cardControl(46).click();
const recentDetail = sent.at(-1);
receive(recentDetail, {task: {...recent, summary: false, verdict: 'Recent result'}});
assert.match(root.textContent, /Recent result/);
const sentAfterOpen = sent.length;
render(reportWithRenewal);
assert.equal(sent.length, sentAfterOpen, 'same recent revision keeps the opened detail');
render({...reportWithRenewal, tasks: [task(44), task(45), {...recent, revision: 2}]});
const newRevision = sent.at(-1);
assert.notEqual(newRevision.request, recentDetail.request);
assert.equal(newRevision.id, recent.id);
assert.doesNotMatch(root.textContent, /Recent result/);
receive(newRevision, {task: {...recent, summary: false, revision: 2, verdict: 'New recent result'}});
assert.match(root.textContent, /New recent result/);

const beforeEnd = choose('toggle');
worker.generation = '3';
render({...report, lifecycle_generation: '3', lifecycle_state: 'ended'});
const endedPage = choose('toggle');
pageReply(beforeEnd, pageRows(43, 20));
assert.deepEqual(ranks(), [44, 45, 46]);
pageReply(endedPage, pageRows(43, 20));
assert.deepEqual(ranks().slice(3), ranksInPage(43, 20));
assert.ok(cardControl(43).disabled);

const deliveredUrl = {url: 'https://fixture.example'};
dom.deliveryStore = {tasks: [task(43, {verdict: 'Verified', delivered_urls: [deliveredUrl]})]};
const linksFor = entry => {
  dom.deliveryEntry = entry;
  deliveryLinks.length = 0;
  vm.runInContext('renderDeliveryTaskUrls(null, "fixture-43", deliveryStore, deliveryEntry)', dom);
  return [...deliveryLinks];
};
assert.deepEqual(linksFor({task_urls_eligible: true}), [deliveredUrl]);
assert.deepEqual(linksFor({}), [], 'a delivery without explicit eligibility shows no links');
assert.deepEqual(linksFor({'<redacted>': true}), [], 'a withheld field cannot enable links');

const checkedText = (earlierCount, hints = {}) => {
  dom.deliverySection = new Element();
  dom.deliveryStore = {
    tasks: [task(44), task(45), task(46)], earlier_task_count: earlierCount,
    poc_targets: [{machine: 'fixture-43'}], delivery: [{machine: 'fixture-43', ...hints}],
  };
  vm.runInContext('renderDelivery(deliverySection, "fixture-43", deliveryStore)', dom);
  return dom.deliverySection.querySelector('[data-delivery-checked]').textContent;
};
assert.match(checkedText(44, {earlier_task_summary: true}), /This machine's earlier tasks/);
assert.match(checkedText(44), /Check the task list for earlier setup results/);
assert.match(checkedText(undefined), /Check the task list for earlier setup results/);
assert.match(checkedText(0), /has no record of its own final checks/);

// Exercise the real worker dispatch with requests for each existing response shape.
const workerSource = source('worker.js');
const calls = [];
const dispatch = vm.createContext({
  retirementRequested: false, pageVisible: true,
  publication_generation: () => 2n, publish_task_details: (...args) => calls.push(args),
});
vm.runInContext(
  between(workerSource, 'const exactMembers =', 'const startFields =') +
  'const handle = async data => {\n' +
  between(workerSource, '  if (data.task_details)', '  if (data.delivery_details)') + '};',
  dispatch,
);
const handle = task_details => {
  dispatch.message = {task_details};
  return vm.runInContext('handle(message)', dispatch);
};
await handle(recentDetail);
await handle(first);
await handle({...first, machine: 'fixture'});
await handle({...first, history: 'purchases'});
await handle({...first, history: 'unknown'});
await handle({...first, machine: 'fixture', history: 'purchases'});
await handle({...first, id: recent.id});
await handle({...first, page: -1});
await handle({...first, page: 0x100000000});
dispatch.pageVisible = false;
await handle(first);
dispatch.pageVisible = true;
dispatch.retirementRequested = true;
await handle(first);
assert.deepEqual(calls, [
  [2n, recent.id, undefined, undefined, undefined, recentDetail.request],
  [2n, undefined, 0, undefined, undefined, first.request],
  [2n, undefined, 0, 'fixture', undefined, first.request],
  [2n, undefined, 0, undefined, 'purchases', first.request],
]);

const machine = 'fixture';
const sessionReport = {...report, tasks: [], earlier_task_count: 0,
  setup: [{entry: {machine}, earlier_session_count: 21}]};
const fold = () => setupRoot.querySelector('[data-ended-sessions="fixture"]');
const select = page => fold().querySelector(`[data-session-history-page="${page}"]`).click();
const historyRow = rank => ({identity: 'session-' + rank, bound_set: [machine],
  session_state: 'ended', goal: {text: 'Earlier goal ' + rank}});
render(sessionReport);
const beforeOpen = sent.length;
assert.match(fold().textContent, /21 earlier sessions ended/);
assert.equal(fold().open, false);
assert.equal(sent.length, beforeOpen);
fold().open = true;
fold().toggle();
const historyFirst = sent.at(-1);
assert.equal(historyFirst.page, 0);
assert.equal(historyFirst.machine, machine);
receive(historyFirst, {count: 21, sessions: Array.from({length: 20}, (_, rank) => historyRow(rank))});
assert.match(fold().textContent, /Earlier goal 19/);
select(1);
const historyLater = sent.at(-1);
assert.doesNotMatch(fold().textContent, /Earlier goal 19/);
receive(historyLater, {count: 21, sessions: [historyRow(20)]});
assert.match(fold().textContent, /Earlier goal 20/);
render({...sessionReport, sessions: [{identity: 'session-21', bound_set: [machine], session_state: 'running'}]});
const refreshed = sent.at(-1);
assert.notEqual(refreshed.request, historyLater.request);
receive(historyLater, {count: 21, sessions: [historyRow(20)]});
assert.doesNotMatch(fold().textContent, /Earlier goal 20/);
receive(refreshed, {count: 21, sessions: [historyRow(20)]});
assert.match(fold().textContent, /Earlier goal 20/);
select(0);
const closing = fold();
const whileClosing = sent.at(-1);
closing.open = false;
receive(whileClosing, {count: 21, sessions: Array.from({length: 20}, (_, rank) => historyRow(rank))});
closing.toggle();
assert.equal(fold().open, false);
assert.doesNotMatch(fold().textContent, /Earlier goal 0/);
fold().open = true;
fold().toggle();
const reopenedHistory = sent.at(-1);
assert.notEqual(reopenedHistory.request, whileClosing.request, 'reopening after a late reply requests fresh rows');
receive(reopenedHistory, {count: 21, sessions: Array.from({length: 20}, (_, rank) => historyRow(rank))});
assert.match(fold().textContent, /Earlier goal 0/);
select(1);
const beforeLock = sent.at(-1);
render({state: 'locked'});
receive(beforeLock, {count: 21, sessions: Array.from({length: 20}, (_, rank) => historyRow(rank))});
assert.equal(fold(), null);
console.log('task history page: disclosure, order, paging, open-card refresh and lifecycle fencing passed');
