export async function commandHistoryProof({evaluate, invoke, wait, click, message, configure, check}) {
  const selector = '[data-command-history="machine-a"]';
  const panel = `document.querySelector(${JSON.stringify(selector)})`;
  const toggle = `${selector} [data-delivery-details="commands"]`;
  const button = action => `${selector} [data-command-history-action="${action}"]`;
  const includes = text => `${panel}?.textContent.includes(${JSON.stringify(text)})`;
  const held = 'old-command-history-value-734559';
  const nextHeld = 'second-command-history-value-187517';
  const commandHex = rank => Buffer.from(`fixture command ${rank}`).toString('hex');
  const focus = async expression => {
    await wait('!document.body.dataset.withheld');
    return evaluate(`document.activeElement===document.querySelector(${JSON.stringify(expression)})`);
  };
  // A page that is still being checked is hidden, and a hidden button takes no focus. Focus and press are one step.
  const pressFocused = selector => wait(`(()=>{const node=document.querySelector(${JSON.stringify(selector)});
    if(document.body.dataset.withheld||!node||node.disabled)return false;
    node.focus();if(document.activeElement!==node)return false;node.click();return true;})()`);

  const openDelivery = async () => {
    if (!await evaluate(panel)) {
      await click('[data-delivery-card="machine-a"] [data-delivery-details="entry"]');
      await wait(panel);
    }
  };
  await click('#m2-home-machines [data-machine-name="machine-a"]');
  await click('#m2-task-logs > summary');
  await openDelivery();
  await wait(`${panel}?.checkVisibility()`);
  await wait(includes('Show commands (0)'));
  await click(toggle);
  await wait(includes('No commands recorded at the last read.'));
  await click(toggle);
  await message({fixture: {command_history: 'seed', publish_history: true}});
  await wait(`fixtureReports.at(-1).delivery.find(row=>row.machine==='machine-a').reports_revision===7`);
  check(await evaluate("!('reports' in fixtureReports.at(-1).delivery.find(row=>row.machine==='machine-a'))"),
    'routine delivery report has no command records');
  const holdReplies = () => invoke(() => {
    const worker = fixtureWorkers.at(-1);
    if (window.commandReplies?.worker === worker) return;
    const receive = worker.onmessage;
    window.commandReplies = {worker, receive, events: [], paused: true};
    worker.onmessage = event => {
      if (commandReplies.paused && event.data.delivery_details?.kind === 'commands') {
        commandReplies.events.push(event);
      } else receive.call(worker, event);
    };
  });
  const release = index => invoke(index => {
    const {worker, receive, events} = commandReplies;
    receive.call(worker, events[index]);
  }, index);

  await holdReplies();
  await click(toggle);
  await wait('commandReplies.events.length===1');
  await click(toggle);
  await release(0);
  check(await evaluate(includes('Show commands')), 'a closed disclosure cannot render its held reply');
  await click(toggle);
  await wait('commandReplies.events.length===2');
  check(await evaluate('commandReplies.events[0].data.delivery_details.request!==commandReplies.events[1].data.delivery_details.request'),
    'reopening issues a fresh request after the closed reply');
  await release(1);
  await invoke(() => { commandReplies.paused = false; });
  await wait(includes('Commands 1–3 of 7'));
  check(await evaluate(`(()=>{const r=commandReplies.events[1].data;const page=r.delivery_details;return page.page_size===3 &&
    page.byte_limit===81920 && page.value.length===page.page_size &&
    new TextEncoder().encode(JSON.stringify(r)).length <= page.byte_limit &&
    ${includes('Command: command …')} && ${includes('Hex and record details')} &&
    page.value[0].command===${JSON.stringify(commandHex(7))} && ${includes(commandHex(7))};})()`),
    'the producer supplies the call and byte limits and the page renders the newest commands');

  await pressFocused(button('next'));
  await wait(includes('This command record is too large to show.'));
  check(await focus(button('next')), 'Next keeps focus when it remains available');
  await click(button('next'));
  await wait(includes('Commands 5–7 of 7'));
  check(await focus(toggle), 'focus moves to the disclosure when there is no next page');
  await pressFocused(button('previous'));
  await wait(includes('Commands 4–4 of 7'));
  check(await focus(button('previous')), 'Previous keeps focus when it remains available');
  await click(button('previous'));
  await wait(includes('Commands 1–3 of 7'));
  check(await focus(toggle), 'focus moves to the disclosure at the newest page');

  const lastPage = async count => {
    await click(button('next'));
    await wait(includes(`Commands 4–4 of ${count}`));
    await click(button('next'));
    await wait(includes(`Commands 5–7 of ${count}`));
  };
  await lastPage(7);
  await message({fixture: {command_history: 'late'}});
  await wait("fixtureEvents.some(event=>event.fixture_command_history==='late')");
  check(await evaluate(includes('at the last read')), 'the open page describes the evidence as of its read');
  await click(button('refresh'));
  await wait(includes('Commands 1–3 of 7'));
  check(await evaluate("fixtureReports.at(-1).delivery.find(row=>row.machine==='machine-a').reports_revision===7"),
    'a revision change discovered by a read resets to newest even without a routine report');
  await lastPage(7);
  check(await evaluate(`${includes('Exit status: 7')} && ${includes('Output: late evidence')} && ${includes(held)}`),
    'the older page shows late terminal and output evidence');
  const firstChange = await evaluate("fixtureEvents.filter(event=>event.poc_configure_status==='applied').length");
  await configure(held);
  await wait(`fixtureEvents.filter(event=>event.poc_configure_status==='applied').length>${firstChange}`);
  check(!await evaluate(includes(held)) && await evaluate(includes('Show commands')),
    'registering a key removes the older history that displayed the value');
  await click(toggle);
  await wait(includes('Commands 1–3 of 7'));
  await lastPage(7);
  const older = await evaluate("fixtureEvents.findLast(event=>event.delivery_details?.offset===4).delivery_details");
  const oldText = JSON.stringify(older);
  check(!oldText.includes(held) && !oldText.includes(Buffer.from(held).toString('hex')) &&
    !await evaluate(includes(held)), 'held command and output bytes stay out of the page reply and DOM');

  await invoke(() => { commandReplies.paused = true; });
  await click(button('refresh'));
  await wait('commandReplies.events.length===3');
  check(await evaluate(`JSON.stringify(commandReplies.events[2].data).includes(${JSON.stringify(nextHeld)})`),
    'the pending reply carries the next key before its custody begins');
  const applied = await evaluate("fixtureEvents.filter(event=>event.poc_configure_status==='applied').length");
  await configure(nextHeld);
  await wait(`fixtureEvents.filter(event=>event.poc_configure_status==='applied').length>${applied}`);
  await release(2);
  check(!await evaluate(includes(nextHeld)) && await evaluate(includes('Show commands')),
    'a reply protected under earlier custody cannot reopen the disclosure');
  await invoke(() => { commandReplies.paused = false; });
  await click(toggle);
  await wait(includes('Commands 1–3 of 7'));

  await message({fixture: {inspect: true}});
  const inspection = await wait('fixtureEvents.findLast(event=>event.fixture_inspect)?.fixture_inspect');
  check(inspection.calls?.length === 7 && Array.isArray(inspection.jobs) && !('command_history_custody' in inspection),
    'direct inspection keeps full evidence without the page custody field');
  const start = await evaluate('fixtureEvents.length');
  const reports = await evaluate('fixtureReports.length');
  await configure('command_history_custody');
  const status = await wait(`fixtureEvents.slice(${start}).find(event=>['applied','rejected'].includes(event.poc_configure_status))?.poc_configure_status`);
  check(status === 'applied', 'a key matching the optional custody field leaves reports available');
  const report = await wait(`fixtureReports.slice(${reports}).find(report=>report.poc_configuration?.key_set)`);
  check(report.store_state === 'unlocked' && report.lifecycle_state === 'running' && !report.store_error &&
    !('command_history_custody' in report), 'the routine report omits the colliding field');
  await click(toggle);
  await wait(includes('Commands 1–3 of 7'));

  await invoke(() => { commandReplies.paused = true; });
  await click(button('refresh'));
  await wait('commandReplies.events.length===4');
  const priorRevision = await evaluate("fixtureReports.at(-1).delivery.find(entry=>entry.machine==='machine-a').reports_revision");
  await message({fixture: {command_history: 'append', publish_history: true}});
  const busy = await wait(`fixtureReports.findLast(report=>report.delivery?.find(entry=>entry.machine==='machine-a')?.reports_revision>${priorRevision})`);
  check(!('command_history_custody' in busy) && await evaluate(includes('Loading commands…')),
    'a busy report without the custody marker keeps command history open');
  await wait('commandReplies.events.length===5');
  await release(3);
  check(await evaluate(includes('Loading commands…')), 'the busy report fences a reply prepared before it');
  await release(4);
  await invoke(() => { commandReplies.paused = false; });
  await wait(includes('Commands 1–3 of 8'));
  check(await evaluate(includes(commandHex(8))), 'the refreshed history shows the new command');

  await invoke(() => { commandReplies.paused = true; });
  await click(button('refresh'));
  await wait('commandReplies.events.length===6');
  await invoke(() => { window.staleCommandReply = commandReplies.events.at(-1); });
  await message({lifecycle: 'freeze'});
  await wait("fixtureReports.at(-1)?.lifecycle_state==='reconciling'");
  check(!await evaluate(includes(commandHex(8))), 'suspension clears the command history');
  await message({lifecycle: 'resume'});
  await wait("fixtureReports.at(-1)?.lifecycle_state==='running'");
  await holdReplies();
  await openDelivery();
  await wait(includes('Show commands'));
  await click(toggle);
  await wait('commandReplies.events.at(-1)!==staleCommandReply && commandReplies.events.at(-1)?.data.delivery_details');
  await invoke(() => {
    const {worker, receive, events} = commandReplies;
    const request = events.at(-1).data.delivery_details.request;
    const delivery_details = {...staleCommandReply.data.delivery_details, request};
    if (delivery_details.generation === events.at(-1).data.delivery_details.generation)
      throw Error('fixture did not advance the publication generation');
    receive.call(worker, new MessageEvent('message', {data: {delivery_details}}));
  });
  check(await evaluate(includes('Loading commands…')), 'a prior generation cannot replace a pending reply');

  await click('#tau-lock');
  await wait("document.querySelector('#tau-store')?.dataset.state==='locked'");
  await invoke(() => commandReplies.receive.call(commandReplies.worker, commandReplies.events.at(-1)));
  check(!await evaluate(panel), 'lock clears history and fences a pending reply');
}
