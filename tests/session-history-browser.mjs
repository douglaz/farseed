export async function sessionHistoryProof({evaluate, invoke, wait, click, message, configure, check}) {
  const fold = '[data-ended-sessions="machine-a"]';
  const history = `document.querySelector(${JSON.stringify(fold)})`;
  const reply = page => `fixtureEvents.findLast(e=>e.task_details?.machine==='machine-a'&&e.task_details.page===${page})?.task_details`;
  const held = 'held-value-in-session-history-4827';
  check(!await evaluate(history), 'empty session history has no disclosure');
  await configure(held);
  await wait("fixtureReports.at(-1)?.poc_configuration?.key_set");
  await message({fixture: {session_history: 'create'}});
  await wait(`${history}?.textContent.includes('23 earlier sessions ended')`);
  check(await evaluate(`!${history}.open && !${history}.querySelector('pre') &&
    !fixtureEvents.some(e=>e.task_details?.machine==='machine-a')`), 'closed disclosure requests no ended rows');
  check(await evaluate(`fixtureReports.at(-1).sessions.length===0 &&
    fixtureReports.at(-1).goal_count===23 && !('goals' in fixtureReports.at(-1))`),
    'routine publication contains the count and omits history');

  await click(fold + ' > summary');
  await wait(`${history}?.querySelectorAll('pre').length===20`);
  const first = await evaluate(reply(0));
  check(first.sessions[0].identity === 'history-fixture-00' &&
    first.sessions[19].identity === 'history-fixture-19' &&
    first.sessions[0].goal.text === '<redacted>' &&
    !JSON.stringify(first).includes(held) && !await evaluate(`${history}.textContent.includes(${JSON.stringify(held)})`),
    'first protected page preserves admission order and withholds a held goal');

  await click(fold + ' [data-session-history-page="1"]');
  await wait(`${history}?.querySelectorAll('pre').length===3`);
  const later = await evaluate(reply(1));
  check(later.sessions.map(s => s.identity).join() === 'history-fixture-20,history-fixture-21,history-fixture-22',
    'later page contains exactly the remaining ended sessions');

  await invoke(() => {
    const worker = fixtureWorkers.at(-1);
    const receiver = worker.onmessage;
    window.historyReply = {worker, receiver};
    worker.onmessage = event => {
      if (event.data.task_details?.machine === 'machine-a') historyReply.event = event;
      else receiver.call(worker, event);
    };
  });
  await message({fixture: {session_history: 'start'}});
  await wait(`document.querySelector('[data-goal-card="history-fixture-23"]')?.textContent.includes('Current session fixture goal')`);
  await wait('Boolean(historyReply.event)');
  check(await evaluate(`${history}.textContent.includes('Loading earlier sessions') &&
    !${history}.querySelector('pre') && fixtureReports.at(-1).sessions.length===1 &&
    fixtureReports.at(-1).sessions[0].identity==='history-fixture-23'`),
    'a new live session renders immediately and refreshes the open history page');
  await invoke(() => historyReply.receiver.call(historyReply.worker, historyReply.event));
  await wait(`${history}?.querySelectorAll('pre').length===3`);

  const publishProgress = async () => {
    const reports = await evaluate('fixtureReports.length');
    await message({fixture: {session_history: 'progress'}});
    return await wait(`fixtureReports[${reports}]`);
  };
  const visibleSetup = ({requirements_count, earlier_session_count, ...row}) => row;
  const verifyProgress = (progress, oldCount, total) => {
    const machineB = progress.setup.find(row => row.entry.machine === 'machine-b');
    check(!progress.store_error && progress.sessions.length === 1 &&
      progress.sessions[0].identity === 'history-fixture-23' && progress.goal_count === total &&
      progress.exposure_count === total && progress.mode_acceptance_count === 0 &&
      !('goals' in progress) && !('mode_acceptances' in progress) && !('exposure_ledger' in progress) &&
      progress.setup.length === 2 && progress.setup.every(row => !('requirements' in row)) &&
      machineB.earlier_session_count === oldCount && machineB.requirements_count === oldCount,
      `empty-input progress stays compact with ${oldCount} earlier approvals on the other machine`);
  };
  await message({fixture: {session_history: 'prepare-progress'}});
  await wait('fixtureReports.at(-1)?.goal_count===25');
  const beforeGrowth = await publishProgress();
  verifyProgress(beforeGrowth, 1, 25);
  await message({fixture: {session_history: 'grow-progress'}});
  await wait('fixtureReports.at(-1)?.goal_count===48');
  const afterGrowth = await publishProgress();
  verifyProgress(afterGrowth, 24, 48);
  check(JSON.stringify(beforeGrowth.setup.map(visibleSetup)) === JSON.stringify(afterGrowth.setup.map(visibleSetup)) &&
    JSON.stringify(beforeGrowth.sessions) === JSON.stringify(afterGrowth.sessions),
    'history growth leaves progress setup facts and the fixed live session unchanged');

  await click(fold + ' [data-session-history-page="0"]');
  await wait('historyReply.event.data.task_details.page===0');
  await invoke(() => { historyReply.stale = historyReply.event; });
  await message({lifecycle: 'freeze'});
  await wait("fixtureReports.at(-1)?.lifecycle_state==='reconciling'");
  await invoke(() => historyReply.receiver.call(historyReply.worker, historyReply.stale));
  check(!await evaluate(history), 'a reply from before suspension cannot render');
  await message({lifecycle: 'resume'});
  await wait("fixtureReports.at(-1)?.lifecycle_state==='running'");
  if (!await evaluate(`${history}?.open`)) await click(fold + ' > summary');
  await wait('historyReply.event !== historyReply.stale');
  check(await evaluate('historyReply.stale.data.task_details.generation !== historyReply.event.data.task_details.generation'),
    'the resumed request has a new generation');
  await invoke(() => historyReply.receiver.call(historyReply.worker, historyReply.stale));
  check(!await evaluate(`${history}?.querySelector('pre')`), 'old generation stays out after resume');
  await invoke(() => historyReply.receiver.call(historyReply.worker, historyReply.event));
  await wait(`${history}?.querySelectorAll('pre').length===20`);

  await invoke(() => { historyReply.worker.onmessage = historyReply.receiver; });
  await message({fixture: {session_history: 'arm-retirement'}});
  await wait('fixtureEvents.some(event=>event.fixture_session_history_armed === true)');
  const armed = await publishProgress();
  check(armed.sessions[0].inference_limits.state === 'running', 'the current report shows the bounded session as live');
  await click(fold + ' [data-session-history-page="1"]');
  await wait(`${history}?.querySelectorAll('pre').length===3`);
  await message({fixture: {session_history: 'retire'}});
  await wait('fixtureEvents.some(event=>event.fixture_session_history_retired)');
  await wait(`${history}?.textContent.includes('24 earlier sessions ended') && ${history}.querySelectorAll('pre').length===4`);
  const retired = await evaluate(reply(1));
  check(retired.count === 24 && retired.sessions.at(-1).identity === 'history-fixture-23' &&
    !await evaluate("document.querySelector('[data-goal-card=history-fixture-23]')"),
    'clock retirement refreshes open history without an unrelated action');

  const reports = await evaluate('fixtureReports.length');
  await message({fixture: {append_credit_probe: '686973746f7279'}});
  await wait('fixtureEvents.some(event=>event.fixture_credit_probe?.refused===false)');
  await click(fold + ' > summary');
  await wait(`!${history}?.open && !${history}?.querySelector('pre')`);
  await click(fold + ' > summary');
  await wait(`${history}?.querySelectorAll('pre').length===20`);
  check(await evaluate(`fixtureReports.length===${reports}`),
    'reopening history remains available after a journal append with no report');

  await click('#tau-lock');
  await wait("document.querySelector('#tau-store')?.dataset.state==='locked'");
  await invoke(() => historyReply.receiver.call(historyReply.worker, historyReply.event));
  check(!await evaluate(history), 'a retired worker reply stays out while locked');
}
