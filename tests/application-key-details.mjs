import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {test} from 'node:test';
import {createContext, runInContext} from 'node:vm';

const boot = await readFile(new URL('../www/boot.js', import.meta.url), 'utf8');
const worker = await readFile(new URL('../www/worker.js', import.meta.url), 'utf8');
const between = (source, first, last) => {
  const start = source.indexOf(first);
  const end = source.indexOf(last, start + first.length);
  assert.ok(start >= 0 && end > start, first);
  return source.slice(start, end);
};

const id = 'a'.repeat(48);
const machine = 'fixture';
const request = '00000000-0000-4000-8000-000000000001';
const historical = {path: '/fixture/retired', name: 'retired-fixture-key'};
const current = {path: '/fixture/current', name: 'current-fixture-key'};
const tool = {name: 'request_ai_key', arguments: {application: 'Hermes Agent'}};
const keyOutcome = key => ({content: {status: 'created', path: key.path}});
const report = {
  state: 'unlocked', lifecycle_state: 'running', seed_backup_stage: 'inactive',
  poc_targets: [{machine, application_inference_keys: [current]}],
};

test('command details read a retired key only on demand and ignore stale custody and request tokens', () => {
  const metadata = [];
  const requests = [];
  const choices = {commands: true};
  const document = {visibilityState: 'visible'};
  const context = createContext({
    document, suspended: false, taskDetailsStore: report,
    taskCardChoices: new Map([[id, choices]]),
    lifecycle: 'running',
    crypto: {randomUUID: () => request.slice(0, -1) + (requests.length + 1)},
    snapshotWorker: () => ({postMessage: data => requests.push(structuredClone(data))}),
    paragraph: () => ({textContent: ''}), shortLine: value => value, aiKeyTerms: () => 'fixture terms',
    rawDetails: (_, value) => { metadata.push(value.application_inference_key); return {dataset: {}}; },
    render: () => {},
  });
  const page = runInContext(
    between(boot, 'const taskDetails =', 'const taskHistoryPageSize') +
    between(boot, 'const taskDetailsAvailable =', 'const readTaskHistory') +
    between(boot, 'const deliveryDetails =', 'const purchaseHistoryPageSize') +
    between(boot, 'const unknownByPage =', 'const renderPendingAssumption =') +
    between(boot, 'const receiveTaskKeyDetails =', 'const receiveDeliveryDetails =') +
    '\n({renderTaskCommands, receiveTaskKeyDetails, advanceCommandHistoryCustody})',
    context,
  );
  const task = {id, machine, revision: 3, completed: [['historical', tool, keyOutcome(historical)]]};
  const render = store => {
    metadata.length = 0;
    page.renderTaskCommands({}, task, store);
    return metadata.slice();
  };
  task.completed = [['current', tool, keyOutcome(current)]];
  assert.deepEqual(render(report), [current]);
  assert.equal(requests.length, 0);
  task.completed.push(['historical', tool, keyOutcome(historical)]);
  assert.deepEqual(render(report), [current, undefined]);
  assert.deepEqual(requests, [{task_details: {id, history: 'key-metadata', request}}]);

  const worker = {generation: '7'};
  const data = {id, machine, revision: task.revision, generation: '7', request,
    history: 'key-metadata', custody_revision: 5, keys: [historical]};
  assert.equal(page.receiveTaskKeyDetails(data, worker), true);
  assert.deepEqual(render(report), [current, historical]);
  assert.equal(requests.length, 1);

  page.advanceCommandHistoryCustody(6);
  assert.deepEqual(render(report), [current, undefined]);
  assert.equal(page.receiveTaskKeyDetails(data, worker), false);
  const replacement = requests[1].task_details.request;
  page.receiveTaskKeyDetails({...data, request: replacement}, worker);
  assert.deepEqual(render(report), [current, undefined]);

  page.advanceCommandHistoryCustody(7);
  assert.deepEqual(render(report), [current, undefined]);
  const hidden = requests[2].task_details.request;
  document.visibilityState = 'hidden';
  page.receiveTaskKeyDetails({...data, request: hidden, custody_revision: 7}, worker);
  assert.deepEqual(render(report), [current, undefined]);
  assert.equal(requests.length, 3);
  document.visibilityState = 'visible';
  assert.deepEqual(render(report), [current, undefined]);
  const opened = requests[3].task_details.request;
  choices.commands = false;
  page.receiveTaskKeyDetails({...data, request: opened, custody_revision: 7}, worker);
  choices.commands = true;
  assert.deepEqual(render(report), [current, undefined]);
  assert.equal(requests.length, 5);
});

test('the worker accepts only the task-scoped selector while the current page is visible', async () => {
  const calls = [];
  const context = createContext({
    publication_generation: () => 7n,
    publish_task_details: (...args) => calls.push(args),
    pageVisible: true, retirementRequested: false,
  });
  const read = runInContext(
    between(worker, 'const exactMembers =', 'const validPocConfiguration =') +
    '\n(async data => {\n' + between(worker, '  if (data.task_details)', '  if (data.delivery_details)') + '\n})',
    context,
  );
  const send = task_details => read({task_details});
  const valid = {id, history: 'key-metadata', request};
  await send(valid);
  await send({id, request});
  await send({...valid, page: 0});
  await send({...valid, machine});
  await send({...valid, id: 'bad'});
  await send({...valid, history: 'wrong'});
  context.pageVisible = false;
  await send(valid);
  context.pageVisible = true;
  context.retirementRequested = true;
  await send(valid);
  assert.deepEqual(calls, [
    [7n, id, undefined, undefined, 'key-metadata', request],
    [7n, id, undefined, undefined, undefined, request],
  ]);
});

test('a compact target still offers renewed Hermes and a New key for the bound credit session', () => {
  const element = () => ({
    children: [], dataset: {}, textContent: '',
    append(child) { this.children.push(child); },
    replaceChildren() { this.children.length = 0; },
    addEventListener(_, listener) { this.click = listener; },
  });
  const targets = element();
  const requests = [];
  const renewalDrafts = new Map();
  const store = {
    ...report,
    sessions: [{identity: 'credit-session', session_state: 'running', bound_set: [machine], credit_backed: true}],
    credit: {account: true, selected: true},
    poc_targets: [{
      ...report.poc_targets[0], host: 'fixture.invalid', port: 22, user: 'fixture',
      elevation: 'none', ai_key_renewal_available: true,
      hermes_ai_key: {cap: 5, reset_period: 'monthly', expires: null},
    }],
  };
  const context = createContext({
    store, enabled: true, worker: {postMessage: data => requests.push(structuredClone(data))},
    $: () => targets, document: {createElement: element},
    paragraph: (row, text) => row.append({textContent: text}),
    rawDetails: () => {}, aiKeyTerms: (cap, period) => cap + ' ' + period,
    creditTemplateDrafts: new Map(), renewalDrafts, renderTasks: () => {},
    detailFold: row => row, crypto: {getRandomValues: buffer => buffer.fill(7)},
  });
  runInContext(between(boot, "  const targets = $('poc-targets');", '  updateInferenceFacts();'), context);
  const [row] = targets.children;
  assert.ok(row.children.some(e => e.textContent.startsWith("Hermes's AI key: 5 monthly.")));
  const renew = row.children.find(e => e.textContent === 'Renew AI key');
  const newKey = row.children.find(e => e.textContent === 'New key');
  assert.equal(renew.disabled, false);
  assert.equal(newKey.disabled, false);
  renew.click();
  assert.equal(renewalDrafts.get(machine).identity, 'credit-session');
  newKey.click();
  assert.deepEqual(requests, [{credit_request: {action: 'new_key', session: 'credit-session'}}]);
});
