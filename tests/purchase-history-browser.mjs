export async function purchaseHistoryProof({evaluate, invoke, wait, click, message, configure, check}) {
  const fold = '[data-purchase-history]';
  const details = `document.querySelector(${JSON.stringify(fold)})`;
  const reply = page => `fixtureEvents.findLast(e=>e.task_details?.history==='purchases'&&e.task_details.page===${page})?.task_details`;
  const held = 'held-purchase-origin-4827';
  check(!await evaluate(details), 'empty earlier purchase history has no disclosure');
  await configure(held);
  await wait("fixtureReports.at(-1)?.poc_configuration?.key_set");

  const startOffered = `[...document.querySelectorAll('#tau-poc-targets button')].some(b=>b.textContent==='Start session machine-a'&&!b.disabled)`;
  check(await evaluate(startOffered), 'the saved machine still offers Start directly');
  await invoke(() => {
    const name = document.querySelector('#tau-provider-machine');
    name.value = 'name-from-previous-purchase';
    name.dispatchEvent(new Event('input'));
  });
  await message({fixture: {purchase_history: 21}});
  await wait(`${details}?.textContent.includes('Earlier purchases (21)')`);
  check(await evaluate(`!${details}.open && !${details}.textContent.includes('Purchase completed') &&
    fixtureReports.at(-1).procurement.completed_count===21 && !('completed' in fixtureReports.at(-1).procurement) &&
    !fixtureEvents.some(e=>e.task_details?.history==='purchases') && ${startOffered}`),
    'compact report preserves current Start and requests no rows while history is closed');
  check(await evaluate("document.querySelector('#tau-provider-machine').value==='server-1'"),
    'a changed latest purchase resets the name to the next default without loading history');
  check(await evaluate(`['approve', 'pay'].every(step=>document.querySelector(
    '[data-progress-step="' + step + '"]')?.dataset.progressState==='done')`),
    'the archived purchase still marks approval and payment complete with history closed');

  await invoke(() => {
    const store = structuredClone(fixtureReports.at(-1));
    store.procurement.selection = {
      charge: {amount: 100, currency: 'BTC', interval_amount: 1, interval_type: 'month'},
      offer: {name: 'Reviewed offer', cpu: 1, memory: 1024, disk_size: 1024},
      image: {distribution: 'archlinux', flavour: 'base', version: '1'},
    };
    store.provider_selection_reviewed = true;
    fixtureWorkers.at(-1).dispatchEvent(new MessageEvent('message', {data: {store}}));
  });
  const approval = `document.querySelector('#tau-provider-approval-form button[type="submit"]')`;
  check(await evaluate(`!${approval}.disabled`), 'the reviewed quote offers approval');
  await invoke(() => {
    const offer = document.querySelector('#tau-provider-offer');
    offer.add(new Option('Different offer', 'fixed:2'));
    offer.value = 'fixed:2';
    offer.dispatchEvent(new Event('input', {bubbles: true}));
  });
  check(await evaluate(`${approval}.disabled`), 'editing the offer requires a new review');
  const quoteStillDirty = `${approval}.disabled && document.querySelector('#tau-provider-offer').value==='fixed:2'`;
  await click(fold + ' > summary');
  await wait(`${details}?.textContent.includes('archive-19: Purchase completed')`);
  check(await evaluate(quoteStillDirty), 'opening history and receiving its reply leave the edited quote unapproved');
  const first = await evaluate(reply(0));
  check(first.purchases.length === 20 && first.purchases[0].machine === 'machine-a' &&
    first.purchases[0].origin === 'https://<redacted>.invalid' &&
    !JSON.stringify(first).includes(held) && !await evaluate(`${details}.textContent.includes(${JSON.stringify(held)})`),
    'first page contains 20 protected details in purchase order');

  await click(fold + ' [data-purchase-history-page="1"]');
  await wait(`${details}?.textContent.includes('archive-20: Purchase completed')`);
  const later = await evaluate(reply(1));
  check(later.purchases.length === 1 && later.purchases[0].machine === 'archive-20',
    'later page contains the remaining purchase');
  check(await evaluate(quoteStillDirty), 'paging the history leaves the edited quote unapproved');

  await invoke(() => {
    const worker = fixtureWorkers.at(-1);
    const receive = worker.onmessage;
    window.purchaseReply = {worker, receive};
    worker.onmessage = event => {
      if (event.data.task_details?.history === 'purchases') purchaseReply.event = event;
      else receive.call(worker, event);
    };
  });
  await message({fixture: {purchase_history: 22, renew: true}});
  await wait('purchaseReply.event?.data.task_details.count===22');
  check(await evaluate(`${details}.textContent.includes('Loading earlier purchases') &&
    !${details}.textContent.includes('archive-20')`), 'an append clears rendered rows until the refreshed reply');
  check(await evaluate(`[...document.querySelectorAll('#tau-poc-targets button')]
    .some(button=>button.textContent==='Renew AI key'&&!button.disabled)`),
    'the live target offers renewal while earlier purchases are loading');
  await invoke(() => purchaseReply.receive.call(purchaseReply.worker, purchaseReply.event));
  await wait(`${details}?.textContent.includes('archive-21: Purchase completed')`);

  await click(fold + ' [data-purchase-history-page="0"]');
  await wait('purchaseReply.event?.data.task_details.page===0');
  await invoke(() => { purchaseReply.stale = purchaseReply.event; });
  await message({lifecycle: 'freeze'});
  await wait("fixtureReports.at(-1)?.lifecycle_state==='reconciling'");
  await message({lifecycle: 'resume'});
  await wait("fixtureReports.at(-1)?.lifecycle_state==='running'");
  if (!await evaluate(`${details}?.open`)) await click(fold + ' > summary');
  await wait('purchaseReply.event!==purchaseReply.stale && purchaseReply.event.data.task_details.page===0');
  check(await evaluate('purchaseReply.stale.data.task_details.generation!==purchaseReply.event.data.task_details.generation'),
    'the resumed request uses a new generation');
  await invoke(() => {
    const {worker, receive, stale, event} = purchaseReply;
    receive.call(worker, stale);
    // Keep the current request token to exercise the generation check independently.
    const task_details = {...stale.data.task_details, request: event.data.task_details.request};
    receive.call(worker, new MessageEvent('message', {data: {task_details}}));
  });
  check(await evaluate(`${details}.open && ${details}.textContent.includes('Loading earlier purchases') &&
    !${details}.textContent.includes('Purchase completed')`), 'a previous-generation page cannot replace a pending current page');
  await invoke(() => purchaseReply.receive.call(purchaseReply.worker, purchaseReply.event));
  await wait(`${details}?.textContent.includes('machine-a: Purchase completed')`);

  await click('#tau-lock');
  await wait("document.querySelector('#tau-store')?.dataset.state==='locked'");
  await invoke(() => purchaseReply.receive.call(purchaseReply.worker, purchaseReply.event));
  check(!await evaluate(details), 'Lock rejects the retired worker reply');
}
