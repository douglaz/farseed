import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {test} from 'node:test';
import {createContext, runInContext} from 'node:vm';

const worker = await readFile(new URL('../www/worker.js', import.meta.url), 'utf8');
const handler = worker.slice(worker.indexOf('  if (data.delivery_details)'),
  worker.indexOf('  if (data.machine_file_list)'));
const exactMembers = worker.slice(worker.indexOf('const exactMembers ='),
  worker.indexOf('const validPocConfiguration ='));
const request = '00000000-0000-4000-8000-000000000001';

test('the delivery worker dispatches only exact current command-page selectors', async () => {
  const published = [];
  const context = createContext({
    publication_generation: () => 12n,
    publish_delivery_details: (...args) => published.push(args),
    pageVisible: true,
    retirementRequested: false,
  });
  const read = runInContext(exactMembers + '\n(async data => {\n' + handler + '\n})', context);
  const command = {machine: 'fixture', request, kind: 'commands'};
  const send = delivery_details => read({delivery_details});

  await send({...command, kind: 'entry'});
  await send({...command, offset: 0});
  await send({...command, offset: 3, revision: 12});
  for (const malformed of [
    command,
    {...command, request: 'invalid', offset: 0},
    {...command, offset: 3},
    {...command, offset: 3, revision: 0},
    {...command, offset: 3, revision: 0x100000000},
    {...command, offset: 0x100000000, revision: 12},
    {...command, offset: -1, revision: 12},
    {...command, offset: 1.5, revision: 12},
    {...command, offset: 0, revision: 12},
    {...command, offset: 3, revision: 12, extra: true},
    {...command, kind: 'entry', offset: 0},
  ]) await send(malformed);
  context.pageVisible = false;
  await send({...command, offset: 0});
  context.pageVisible = true;
  context.retirementRequested = true;
  await send({...command, offset: 0});

  assert.deepEqual(published, [
    [12n, 'fixture', request, false, undefined, undefined],
    [12n, 'fixture', request, true, 0, undefined],
    [12n, 'fixture', request, true, 3, 12],
  ]);
});
