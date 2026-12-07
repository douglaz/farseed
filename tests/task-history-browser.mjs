export const taskHistoryFixtureKey = '0000000000000043';

export async function taskHistoryProof({evaluate, invoke, wait, click, message, configure, check}) {
  const control = name => `[data-task-history="${name}"]`;
  const cardId = rank => 'a'.repeat(44) + rank.toString(16).padStart(4, '0');
  const card = rank => `[data-task="${cardId(rank)}"]`;
  const count = expression => `document.querySelectorAll(${JSON.stringify(expression)}).length`;
  const visible = expression => `document.querySelector(${JSON.stringify(expression)})`;
  const text = expression => `${visible(expression)}?.textContent`;
  const holdFirstPage = label => invoke(label => {
    const worker = fixtureWorkers.at(-1);
    const receiver = worker.onmessage;
    const state = {worker, receiver};
    window[label] = state;
    worker.onmessage = event => {
      if (event.data.task_details?.page === 0) state.event = event;
      else receiver.call(worker, event);
    };
  }, label);

  check(!await evaluate(visible(control('toggle'))), 'empty history has no disclosure');
  await message({fixture: {task_history: 'create'}});
  await wait(`${visible('[data-task-history-count]')}?.dataset.taskHistoryCount === '44'`);
  check(await evaluate(`${count('[data-task]')} === 5`), 'routine report keeps two full cards and three summaries');
  check(!await evaluate(visible(card(43))), 'archived summaries stay folded before disclosure');

  await click(control('toggle'));
  await wait(visible(card(43)));
  const first = await evaluate('fixtureEvents.findLast(event => event.task_details?.page === 0).task_details');
  check(first.tasks.map(task => task.id).join() === Array.from({length: 20}, (_, i) => cardId(43 - i)).join(),
    'worker sends the first twenty archived summaries in creation order');
  check(first.tasks[0].goal === '<redacted>' && !JSON.stringify(first).includes(taskHistoryFixtureKey) &&
    !await evaluate(`${text(card(43))}.includes(${JSON.stringify(taskHistoryFixtureKey)})`),
    'the page still loads with a held numeric key, which is withheld from the reply and rendered card');
  await click(`${card(43)} [data-open-task]`);
  await wait(`${text(card(43))}?.includes('Original archive verdict')`);

  await click(control('older'));
  await wait(visible(card(23)));
  check(await evaluate(`${visible(card(4))} && !${visible(card(3))}`), 'middle page presents exactly its archive window');
  check(await evaluate(`${text(card(43))}.includes('Original archive verdict')`), 'opened card stays across pages');
  await click(control('older'));
  await wait(visible(card(0)));
  check(await evaluate(`${visible(control('older'))}.disabled && ${count('[data-task]')} === 10`), 'last page shows four older summaries and disables Older');

  await message({fixture: {task_history: 'update'}});
  await wait(`${text(card(43))}?.includes('Updated archive verdict')`);
  check(!await evaluate(`${text(card(43))}.includes('Original archive verdict')`), 'an opened card refreshes from the worker after a revision change');
  await click(control('toggle'));
  check(await evaluate(`${visible(card(43))} && !${visible(card(0))}`), 'folding keeps the open card and hides the page');

  await holdFirstPage('retiredArchive');
  await click(control('toggle'));
  await wait('Boolean(retiredArchive.event)');
  await click('#tau-lock');
  await wait("document.querySelector('#tau-store')?.dataset.state === 'locked'");
  await invoke(() => {
    document.querySelector('#tau-passphrase').value = 'durable fixture passphrase';
    document.querySelector('#tau-unlock').click();
  });
  await wait("document.querySelector('#tau-store')?.dataset.state === 'unlocked' && fixtureReports.at(-1)?.tasks?.length === 1");
  await configure(taskHistoryFixtureKey);
  await wait("document.querySelector('#tau-poc-key-status').textContent === 'Key set.'");
  await message({fixture: {task_history: 'create'}});
  await wait(`${visible('[data-task-history-count]')}?.dataset.taskHistoryCount === '44'`);
  await holdFirstPage('currentArchive');
  await click(control('toggle'));
  await wait('Boolean(currentArchive.event)');
  await invoke(() => retiredArchive.receiver.call(retiredArchive.worker, retiredArchive.event));
  check(await evaluate(`!${visible(card(43))} && ${text('[data-task-history-count]')}.includes('page 1 of 3')`),
    'the held reply from before Lock cannot replace the new request after Unlock');
  await invoke(() => currentArchive.receiver.call(currentArchive.worker, currentArchive.event));
  await wait(visible(card(43)));
}
