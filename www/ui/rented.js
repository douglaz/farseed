// A server that is paid from a prepaid balance: until when it is paid, more time, and its deletion.
// The worker decides whether anything is sent, and never sends an open request twice.
const MORE_SECONDS = 30 * 86400;
const RENTED_PACE = {moving: 5000, open: 15000, paying: 15000, working: 5000};
// The engine asks no provider while a command runs on a server (`PROVIDER_ENTRY_PENDING`, src/poc/inference/response.rs).
const WORKING = 'Provider account entry refused: command response pending; retry after it completes.';
const NOT_SENT = 'Farseed was working on a server, so nothing was sent. You can try again.';

export function createRented({ask, background, readStatus, recoveryField, unkept, drawKeep, el, button: pressed, copyButton, paint, slots, workspace, showInvoice, kind: kindOf, trouble, drawTrouble: drawScene, quiet, said, waiting,
  settings, vault, relay, sats, bytes, clock}) {
  // What the provider said last about each server, and when it was read.
  const seen = new Map();
  // One opening of one screen of one server. `job`: the screen beside its page, more time or the deletion.
  // With it: the price as it is shown, the last answer about its payment, and what to say there.
  let here = {};
  // The server whose open command held more time back, on a press.
  let held;
  // The server that a payment for more time was shown for, until the provider took the request for that time.
  let begun;
  let timer;
  let turn;

  function enter(machine, job, more) {
    pause();
    return here = {machine, job, ...more};
  }
  const still = at => at === here && workspace.selectedMachine() === at.machine && workspace.view() === (at.job ? 'rented-server' : 'machine-detail');
  // What a button or a timer does belongs to the opening it was made in. Once that is left, it does nothing.
  const bound = act => {
    const at = here;
    return extra => {
      if (!still(at)) return undefined;
      pause();
      return act(at, extra);
    };
  };
  // One question of such a flow. Once its screen is left it is not sent any more, and an answer that comes
  // later moves nothing here: what it may have changed is read again, for its own server.
  async function step(at, action, values) {
    const answer = await ask(action, values, () => still(at));
    if (answer.dropped || still(at)) return answer;
    if (!['read', 'extension_price'].includes(action)) await read(at);
    return {dropped: true};
  }

  const kind = answer => kindOf(answer, '');
  const button = (parent, text, act, more) => pressed(parent, text, bound(at => { at.note = ''; return act(at); }), more);
  const got = (at = here) => seen.get(at.machine);
  // A server that a restore brought back: its list names it at the provider, and this vault has no order for it.
  const rental = name => vault().report.poc_targets?.find(server => server.machine === name && server.rental?.origin === settings().origin)?.rental;
  const vendorId = name => rental(name)?.vendor_id ?? vault().status.machines?.find(server => server.machine === name)?.vendor_id ?? seen.get(name)?.machine?.id;
  const holds = name => vault().report.sessions?.some(session => session.session_state !== 'ended' && session.bound_set?.includes(name));
  // The status is read after each step, and may name a server that the vault's last report does not know yet.
  // It names a server that the provider deleted as gone.
  const orders = () => (vault().report.setup ?? []).filter(row => row.entry?.vendor === 'provisiond').map(({entry}) => entry);
  const isGone = name => vault().status.gone?.includes(name);
  const bought = name => Boolean(rental(name) || isGone(name) || [...vault().status.machines ?? [], ...orders()].some(server => server.machine === name));
  // The weaker modes that stand on a server. Both approvals name them again.
  const modes = view => (view?.standing_modes ?? []).map(({mode}) => mode);
  const stillTrue = () => (got()?.standing_modes ?? []).map(({label}) => `Still true for this server: ${label.toLowerCase()}.`);
  // More time that is approved and not sent. A mode that stands since then asks for a new approval.
  const approved = view => view.extension?.phase === 'extension_approved' && String(view.extension.approval?.modes ?? '') === String(modes(view));
  const graceEnd = view => Date.parse(view?.machine?.grace?.ends_at);
  const until = view => Date.parse(view?.machine?.runway_until);
  const day = text => Number.isFinite(Date.parse(text)) ? clock(Date.parse(text)) : 'not known';

  // ---- What is under way at the provider, one word for each screen.
  function state(view) {
    if (!view) return undefined;
    if (['gone', 'working'].includes(view.phase)) return view.phase;
    const {deletion, extension} = view;
    if (view.phase === 'deletion_accepted') return 'deleting';
    if (['deletion_unknown', 'deletion_not_found', 'deletion_failed', 'delete_refused'].includes(deletion?.phase)) return deletion.phase;
    if (extension?.waiting_for_commands && held === here.machine) return 'command';
    if (['extension_open', 'extension_reviving', 'extension_revival_failed'].includes(extension?.phase)) return extension.phase;
    if (['creating', 'running', 'stopped', 'failed'].includes(view.phase)) return view.machine.grace ? 'grace' : view.phase;
    return 'silent';
  }
  // A server that the provider shows, with no deletion or extension that waits for the person.
  const plain = view => ['creating', 'running', 'stopped', 'failed', 'grace'].includes(state(view));
  // What is moving is read again by itself, and a server that is kept for a short time once at its end.
  const pace = view => ['deleting', 'extension_reviving', 'creating'].includes(state(view)) ? RENTED_PACE.moving : state(view) === 'working' ? RENTED_PACE.working
    : state(view) === 'deletion_unknown' ? RENTED_PACE.open : graceEnd(view) > Date.now() ? Math.min(graceEnd(view) - Date.now() + 1000, 0x7fffffff) : undefined;

  // The order of a server that ended as failed while the provider named that server, from the vault's own record.
  // A deletion that the provider refused or could not do leaves that server where it was.
  const failedOrder = name => ['gone', 'deleting', 'deletion_unknown', 'deletion_not_found'].includes(state(seen.get(name))) ? undefined
    : vault().status.machines?.find(server => server.machine === name && server.failed_order);

  // One line for a server that cannot be worked on now. Its page then shows nothing but the rental.
  const label = name => failedOrder(name) ? ['Order failed', 'warn'] : ({gone: ['Deleted', ''], deleting: ['Being deleted', ''], deletion_unknown: ['Deletion not confirmed', 'warn'], deletion_not_found: ['Deletion not confirmed', 'warn'],
    grace: ['Paid time is over', 'warn'], extension_reviving: ['Switching on', 'rec'], extension_revival_failed: ['Switched off', 'warn'], stopped: ['Switched off', 'warn']})[isGone(name) ? 'gone' : state(seen.get(name))];

  function pause() {
    clearTimeout(turn);
    clearTimeout(timer);
    timer = undefined;
  }
  function again(wait, act) {
    pause();
    const go = bound(act);
    if (wait !== undefined) timer = setTimeout(() => { timer = undefined; background(go); }, Math.max(wait, quiet()));
  }
  // A step by itself, not before the time that the provider asked us to wait for. Hidden, the page asks nothing.
  const soon = act => {
    if (document.hidden) return;
    if (quiet()) again(0, act);
    else background(bound(act));
  };

  // What the provider says about one server is kept under its name, also when its screen was left meanwhile.
  async function read({machine}) {
    const view = await ask('machine_status', {machine});
    if (view.dropped) return;
    // What was read stays on the screen while the provider wants fewer questions, and while a command runs.
    const works = view.error === WORKING, wait = (works || view.phase === 'rate_limited') && !['silent', 'working', undefined].includes(state(seen.get(machine)));
    if (!wait) seen.set(machine, view.error ? {phase: works ? 'working' : 'silent'} : view);
    // While the server stays, nothing is ordered in its place.
    const ends = view.machine?.state === 'cancellation_scheduled';
    if (ends && here.next && machine === here.machine) here.note = 'Nothing new is ordered. You can order another server now.';
    if (machine === here.machine && !here.job && (ends || !['deleting', 'deletion_unknown', 'gone', 'silent', 'working'].includes(state(seen.get(machine))))) here.next = undefined;
    if (machine === here.machine) here.renew = works ? 'working' : wait && here.renew;
    if (view.phase === 'gone') {
      await readStatus();
      // The same server again was approved with the deletion, for as long as this screen stays open.
      const {next} = here;
      if (next && !here.job && machine === here.machine && still(here)) {
        here.next = undefined;
        return next.order();
      }
    }
    if (machine === here.machine) again(works ? RENTED_PACE.working : wait ? 0 : pace(got()), read);
    return wait ? undefined : seen.get(machine);
  }
  // Each server once after the vault opens, so that Home can say that a paid time is over.
  async function readAll() {
    const {status, report} = vault();
    const servers = [...status.machines ?? [], ...(status.account ? [...(report.poc_targets ?? []).filter(server => rental(server.machine))] : [])];
    for (const machine of new Set(servers.map(server => server.machine))) {
      if (quiet()) return;
      if (seen.has(machine)) continue;
      const view = await ask('machine_status', {machine});
      if (view.dropped) return;
      if (!view.error) seen.set(machine, view);
    }
  }

  // A command held the price question back. Only the server is read by itself; the price is asked on a press.
  function askLater(at) {
    at.price = {changed: 'Farseed can ask for the price now'};
    at.renew = 'working';
    again(RENTED_PACE.working, read);
  }

  // ---- More time.
  async function open(job, more) {
    const at = enter(here.machine, job, more);
    workspace.showRented(at.machine, 'rented-server');
    if (job === 'time') {
      await askPrice(at);
      // A session ended meanwhile, and took its modes with it.
      return still(at) && at.renew === true ? read(at) : undefined;
    }
    // Both approvals name the modes that stand, and those change with the sessions of the server.
    await read(at);
  }
  // What the time costs now, from the provider itself: one question for each press, and never one by itself.
  async function askPrice(at) {
    at.price = undefined;
    const restored = rental(at.machine), view = await read(at);
    if (at.renew) return void (at.price = {changed: 'Farseed can ask for the price now'});
    if (quiet()) { at.price = {answer: {phase: 'rate_limited', retry_at_ms: Date.now() + quiet()}}; return; }
    const balance = await step(at, 'read', {request: {read: 'balance'}});
    if (balance.dropped) return;
    if (balance.error === WORKING) return askLater(at);
    // Nobody pays into a balance that is closed or opened elsewhere.
    if (['closed', 'credential_rejected', 'rate_limited'].includes(balance.phase)) { at.price = {answer: balance}; return; }
    // After a restore the approval names the paid time: without a read that answered there is none.
    if (restored && !view?.machine_read_at_ms) return view?.phase === 'unknown' ? back() : void (at.price = {answer: {phase: 'no_network'}});
    const answer = await step(at, 'extension_price', {machine: at.machine, additional_seconds: MORE_SECONDS});
    if (answer.dropped) return;
    if (answer.error === WORKING) return askLater(at);
    const waits = answer.phase === 'extension_waiting_for_command';
    if (waits) held = at.machine;
    if (answer.error || waits) return back(answer, () => 'Farseed could not ask for the price. Nothing was approved.');
    // The question allows no cost, so no provider may accept it. What it did is read again.
    if (answer.phase === 'extension_price_accepted') await read(at);
    at.price = Number.isSafeInteger(answer.price_sats) ? {total: answer.price_sats + settings().headroom, balance: balance.available_sats,
      ...(restored && {until: view.machine.runway_until, read: view.machine_read_at_ms})} : {answer};
  }
  // `approval`: as it stood on the screen when it was pressed.
  async function approve(at, approval) {
    const answer = await step(at, 'approve_extension', {approval});
    if (answer.dropped) return;
    if (answer.error === WORKING) return back(answer, () => NOT_SENT);
    held = answer.phase === 'extension_waiting_for_command' ? at.machine : undefined;
    // The last payment that arrived belongs to something earlier, so the first request for this one needs no press.
    const first = !at.paid && begun !== at.machine && [undefined, 'extension_accepted'].includes(got(at)?.extension?.phase);
    if (answer.phase === 'extension_approved') return pay(at, {}, first);
    await back(answer, view => (!view || state(view) === 'silent' ? 'We do not know yet if more time was approved.'
      : plain(view) && !approved(view) ? 'Nothing was approved. Look at the server again before you press once more.' : ''));
  }
  // One step of the payment. The worker sends the request for more time once, when the balance covers it.
  async function pay(at, extra = {}, first = false) {
    at.going = true;
    const answer = await step(at, 'advance_extension', {machine: at.machine, ...extra});
    if (answer.dropped) return;
    // Nothing was sent. An invoice stays on the screen meanwhile.
    if (answer.error === WORKING) {
      at.renew = !at.paid && 'working';
      return again(RENTED_PACE.working, () => pay(at, extra, first));
    }
    at.renew = false;
    if (first && answer.phase === 'extension_needs_funding') return pay(at, {another_deposit: true});
    if (answer.phase === 'rate_limited' && at.paid && kind(at.paid) === 'paying') return again(RENTED_PACE.paying, pay);
    if (answer.phase === 'extension_waiting_for_command') held = at.machine;
    if (answer.error || answer.phase?.startsWith('extension_') && !['extension_needs_funding', 'extension_needs_fresh_read'].includes(answer.phase) || answer.phase === 'lost') {
      return back(answer, view => (view?.extension?.phase === 'extension_approved' && !approved(view) ? 'Your approval no longer matches this server. Approve again.' : ''));
    }
    at.paid = answer;
    if (kind(answer) === 'paying') begun = at.machine;
    again(kind(answer) === 'paying' ? RENTED_PACE.paying : undefined, pay);
  }
  // Back on the server's page with what the provider says now. `words`: what an error means, before that
  // read and after it. Only the read shows whether anything was sent.
  async function back(answer = {}, words = () => '') {
    if (answer.phase === 'extension_refused') return refused(answer);
    if (['extension_accepted', 'extension_reviving'].includes(answer.phase)) begun = undefined;
    const at = enter(here.machine, undefined, {next: here.next, note: answer.error ? words() : answer.phase === 'extension_accepted' ? 'The provider confirmed the added time.' : ''});
    workspace.showRented(at.machine, 'machine-detail');
    const view = await read(at);
    if (answer.error) at.note = words(view);
  }
  function refused({answer: {refused}, retry_at_ms, approval}) {
    const {cap_too_low, insufficient_balance} = refused.reason;
    if (cap_too_low || insufficient_balance) {
      // The price is asked again only on a press: this refusal may have come while nobody looked.
      return void enter(here.machine, 'time', {price: {changed: cap_too_low ? 'The price changed' : 'Your balance was not enough'}});
    }
    enter(here.machine, 'time', {paid: {refused, retry_at_ms, limit: approval?.max_commitment_sats}});
  }
  async function settle(at, key, continuation) {
    const done = await step(at, 'dispose_extension', {machine: at.machine, key, continuation});
    if (!done.dropped) await read(at);
  }

  // ---- Commands that were sent to the server and have no result. More time and the deletion wait for them (STA-24).
  const openCommands = () => (got()?.extension?.waiting_for_commands ?? []).map(({call}) => call);
  // The person goes on without those results, for exactly the commands that stood beside the tick.
  async function goOn(at, calls) {
    const done = await step(at, 'settle_commands', {machine: at.machine, calls});
    if (done.dropped) return;
    if (!done.error) held = undefined;
    // An error may hide that the choice was saved. Only a new read shows it.
    const view = await read(at);
    const open = openCommands(), one = calls.length === 1;
    at.note = done.error === WORKING ? NOT_SENT
      : !done.error ? `Farseed goes on without ${one ? 'that result' : 'those results'}. Nothing was deleted, and no time was added.`
      : !view || ['silent', 'working'].includes(state(view)) ? 'We do not know yet if your choice was saved.'
      : calls.every(call => open.includes(call)) ? 'Nothing was changed. Look at the open commands again.'
      : `${one ? 'That command is' : 'Those commands are'} not open any more. Nothing was deleted, and no time was added.`;
  }

  // ---- Deletion. `approval`: as it stood beside the tick.
  async function remove(at, approval) {
    if (at.next && !await at.next.holds()) return still(at) ? at.next.again() : undefined;
    if (!still(at)) return;
    const answer = await step(at, 'delete', {approval});
    if (answer.dropped) return;
    if (answer.error === WORKING) return back(answer, () => NOT_SENT);
    await back(answer, view => (plain(view) && !view.deletion ? 'Nothing was deleted. Look at the server again before you press once more.'
      : !view || plain(view) || state(view) === 'silent' ? 'We do not know yet if your deletion arrived.' : ''));
  }
  async function removeAgain(at, {phase, key}) {
    if (phase === 'deletion_not_found') {
      const done = await step(at, 'dispose_delete', {machine: at.machine, key});
      if (done.dropped) return;
      if (done.error) return read(at);
    }
    await open('delete');
  }

  // ---- Drawing.
  const ended = {customer: 'You deleted it.', runway_over: 'Its paid time was over, and the provider deleted it with its disk.',
    traffic_limit: 'It sent more than its monthly limit, so the provider deleted it.', rate_outage: 'The provider had no bitcoin price for too long and deleted it.'};
  const money = view => Number.isSafeInteger(view.balance?.available_sats) ? `${sats(view.balance.available_sats)} sats` : 'not known now';
  function facts(box, rows) {
    const list = el(box, 'dl');
    for (const [term, value] of rows) { el(list, 'dt', term); el(list, 'dd', value); }
  }
  const busy = ['Farseed is working on this server', 'Your balance and more time come back here when it is done.'];
  // Nothing can be pressed on these screens before the next read.
  function drawWait(parent) {
    if (here.renew !== 'working') return el(parent, 'p', 'Asking the provider…', 'step').setAttribute('role', 'status');
    const box = el(parent, 'section', '', 'step');
    el(box, 'h2', busy[0]);
    el(box, 'p', busy[1]);
  }
  // A button that works after a tick.
  function ticked(box, id, words, text, act, more) {
    const label = el(box, 'label'), agreed = el(label, 'input');
    agreed.type = 'checkbox';
    agreed.id = id;
    label.append(words);
    const go = button(box, text, act, {...more, off: true});
    agreed.addEventListener('change', () => {
      go.dataset.off = agreed.checked ? '' : 'yes';
      go.disabled = !agreed.checked;
    });
  }
  function drawOpenCommands(box) {
    const calls = openCommands(), one = calls.length === 1;
    el(box, 'h2', one ? 'A command on this server has no result' : `${calls.length} commands on this server have no result`);
    el(box, 'p', `${one ? 'It' : 'They'} may have run, and may still run late. Farseed will not know. Until you go on without ${one ? 'its result' : 'their results'}, ${rental(here.machine) ? '' : 'the server cannot be deleted and '}no time can be added.`);
    el(box, 'p', `Open: ${calls.map(call => `command ${call}`).join(', ')}`, 'hint');
    const before = (got().extension.standing_calls ?? []).filter(({call}) => !calls.includes(call));
    if (before.length) el(box, 'p', `This choice replaces an earlier one about ${before.map(({call, kind}) => kind === 'destroy' ? 'your deletion request' : `command ${call}`).join(' and ')}.`);
    // The tick belongs to these commands: a redrawn screen keeps it only for the same ones.
    ticked(box, `m16-open-${calls.join('-')}`, one ? 'I go on without knowing if it ran.' : 'I go on without knowing if they ran.', one ? 'Go on without its result' : 'Go on without their results', at => goOn(at, calls));
    el(box, 'p', 'This deletes nothing and adds no time.', 'hint');
  }
  function pill(box, text, tone) {
    el(el(box, 'p'), 'span', text, 'pill').dataset.tone = tone;
  }
  // Farseed reaches the server only while its relay pass lasts. Said when the pass ends before `time`.
  function drawPass(box, time = Infinity) {
    const pass = relay.lasts(here.machine);
    if (!pass || !pass.over && pass.at >= time) return;
    el(box, 'p', pass.over ? 'Your relay pass is not active any more. Farseed cannot reach this server until you renew it.'
      : `Your relay pass lasts until ${clock(pass.at)}. Farseed reaches this server through it.`);
    if (pass.renew) button(box, 'Renew pass', relay.renew);
  }
  // It stays until the provider deleted the server or the person takes it off the list.
  function drawFailedOrder(parent, {vendor_id}) {
    const scene = trouble({phase: 'failed', operation: {machine_id: vendor_id}, balance: got()?.balance}, bound(read));
    drawTrouble(parent, {...scene, more: [...scene.more, ['Remove from list', bound(({machine}) => workspace.removeFromList(machine))]]}, false);
  }
  // The server at the provider: its state, or the one thing that waits for the person.
  function drawState(parent, view) {
    const word = state(view), {machine: server = {}, extension, deletion} = view, failed = failedOrder(here.machine);
    if (here.note) el(parent, 'p', here.note).setAttribute('role', 'status');
    if (here.next) el(parent, 'p', 'When this server is deleted, Farseed orders the same one again. Stay on this screen until then. If you leave it, the server is still deleted, but nothing new is ordered. The money stays in your balance.').setAttribute('role', 'status');
    const box = el(parent, 'section', '', word === 'grace' ? 'step needs-care' : 'step');
    const scene = (title, ...lines) => { el(box, 'h2', title); for (const line of lines) el(box, 'p', line); };
    const giveUp = () => {
      if (rental(here.machine)) return;
      const fold = el(parent, 'details');
      el(fold, 'summary', 'Give up this server');
      button(fold, 'Delete server', () => open('delete'), {name: 'danger'});
    };
    switch (word) {
      case 'gone':
        scene('This server is gone', ended[server.end_reason] ?? 'The provider ended it. It gave no reason we know.', `Your balance: ${money(view)}.`);
        if (!vault().report.restored) button(box, 'Choose a new server', () => workspace.browseRentals(), {name: 'primary'});
        return;
      case 'working':
        scene(...busy);
        return;
      case 'deleting':
        if (server.state === 'cancellation_scheduled') {
          scene('The server ends later', `The date the provider set for its end: ${day(server.ends_at)}. Until it has ended, it is still paid from your balance. Farseed does not connect to it any more.`);
        } else scene('The server is being deleted', 'Farseed does not connect to it any more. What you paid for and did not use goes back into your balance.');
        return;
      case 'deletion_unknown':
        scene('We do not know yet if your deletion arrived', 'Farseed is asking the provider. It will not delete twice by itself, and it does not connect to the server meanwhile.');
        button(box, 'Check again', read);
        return;
      case 'deletion_not_found':
        scene('The provider shows no deletion from you', `Farseed looked through all your requests there at ${clock(deletion.observed_at_ms)}. The server may still run and cost money.`,
          'You can delete it again. If the first request still turns up, it deletes the same server.');
        button(box, 'Delete it again', at => removeAgain(at, deletion));
        button(box, 'Keep checking', read);
        return;
      case 'deletion_failed': case 'delete_refused':
        scene('The provider did not delete the server', 'It may still run and cost money.');
        button(box, 'Delete it again', at => removeAgain(at, deletion));
        copyButton(box, 'Copy details for the provider', details);
        return;
      case 'command':
        if (holds(here.machine)) {
          scene('A command on this server has no result yet', 'Wait for its result, or end the session first. Then come back here.');
          button(box, 'Open work session', at => workspace.showRented(at.machine, 'installing'));
        } else drawOpenCommands(box);
        button(box, 'Look again', read);
        return;
      case 'extension_open': {
        const {before, observed} = extension;
        scene('We do not know yet if the time was added', 'The provider’s answer was lost. Compare the two dates, then say how it ended.');
        facts(box, [['Paid until, before', `${day(before.runway_until)}, read ${clock(before.observed_at_ms)}`],
          ['Paid until, now', observed ? `${day(observed.runway_until)}, read ${clock(observed.observed_at_ms)}` : 'not known now']]);
        el(box, 'p', 'The date also moves a little with the bitcoin price.', 'hint');
        button(box, 'Count it as done', at => settle(at, extension.extension_key, 'as_if_done'));
        button(box, 'Count it as not done', at => settle(at, extension.extension_key, 'as_if_not_done'));
        button(box, 'Look again', read);
        el(box, 'p', 'If you count it as not done and add time again, the time may be added, and paid, twice.');
        return;
      }
      case 'extension_reviving':
        scene('Switching your server on', 'The time is added. It counts from the moment the server runs.');
        return;
      case 'extension_revival_failed':
        scene('The server could not be switched on', `Nothing was charged. It is still kept until ${day(server.grace?.ends_at)}.`);
        button(box, 'Try again', () => open('time'));
        giveUp();
        return;
      case 'silent': {
        if (view.phase === 'unknown') {
          // It shows the server, in a state that has no words here.
          if (view.machine?.id) scene('The provider reports something we do not know', `Look again in a few minutes. If this stays, write to the provider: ${settings().contact}.`);
          else scene('The provider does not show this server now', `${rental(here.machine)
            ? 'The balance that is open here does not show this server. Another balance may have paid for it, or the server is gone.' : 'It may be gone.'} If this stays, write to the provider: ${settings().contact}.`);
          button(box, 'Look again', read);
          copyButton(box, 'Copy details for the provider', details);
          return;
        }
        const why = trouble(view.machine ?? view, bound(read)) ?? trouble({phase: 'no_network'}, bound(read));
        box.remove();
        drawTrouble(parent, why, false);
        return;
      }
    }
    if (view.account_suspended) el(box, 'p', `The provider has blocked your balance. Farseed cannot change this. Write to the provider: ${settings().contact}.`);
    const end = graceEnd(view), late = end <= Date.now();
    if (word === 'grace' && !failed) {
      pill(box, 'Switched off', 'warn');
      el(box, 'h2', late ? 'Its time is over' : end ? `Kept until ${clock(end)}` : 'Kept for a short time');
      if (late) el(box, 'p', 'The provider deletes the server and its disk now.');
      else {
        el(box, 'p', 'The paid time is over. Add time before then, and the same server comes back with everything on it. After that, the server and its disk are deleted.');
        el(box, 'p', 'If your payment arrives too late, it stays in your balance, but this server and its disk are gone.');
      }
    } else {
      pill(box, {running: 'Running', creating: 'Starting', stopped: 'Switched off', grace: 'Switched off', failed: 'Fault at the provider'}[word], word === 'running' ? 'ok' : 'warn');
      const {traffic} = server;
      facts(box, [['Paid until about', day(server.runway_until)], ['Balance', money(view)],
        ...(Number.isSafeInteger(traffic?.used_bytes) ? [['Sent this month', `${bytes(traffic.used_bytes)}${traffic.limit_bytes ? ` of ${bytes(traffic.limit_bytes)}` : ''}${traffic.observed_at ? `, read ${day(traffic.observed_at)}` : ''}`]] : [])]);
      el(box, 'p', 'The date moves a little with the bitcoin price.', 'hint');
      if (!failed) drawPass(box);
    }
    // Farseed never connects to the server of a failed order, so it sells no time for it.
    if (failed) return void (word !== 'creating' && giveUp());
    if (approved(view) && !late) {
      el(box, 'p', 'You approved more time. It is not added yet.');
      button(box, 'Go on with adding time', ({machine}) => { const at = enter(machine, 'time'); workspace.showRented(machine, 'rented-server'); return pay(at); }, {name: 'primary'});
    } else if (word === 'grace' && !late && end) button(box, 'Add time and switch it on', () => open('time'), {name: 'primary'});
    else if (['running', 'stopped'].includes(word)) button(box, 'Add time', () => open('time'));
    if (word !== 'creating') giveUp();
  }
  const drawTrouble = (parent, scene, bar) => drawScene(parent, scene, bar, details);
  const details = () => [`Provider: ${settings().name}`, `Server: ${here.machine}`, `Server at the provider: ${vendorId(here.machine) ?? 'unavailable'}`,
    `Request: ${got()?.deletion?.operation?.id ?? got()?.extension?.extension_key ?? failedOrder(here.machine)?.failed_order ?? 'unavailable'}`, `Time: ${new Date().toISOString()}`].join('\n');

  function drawTime(parent) {
    const {machine, price, paid, note} = here;
    // What one press approves: this server, this time and the maximum beside the button.
    const approval = max_commitment_sats => ({machine, vendor_id: vendorId(machine), additional_seconds: MORE_SECONDS, max_commitment_sats, acknowledge_extension: true, modes: modes(got())});
    if (note) el(parent, 'p', note).setAttribute('role', 'status');
    if (graceEnd(got()) <= Date.now()) {
      const box = el(parent, 'section', '', 'step');
      el(box, 'h2', 'It is too late to add time');
      el(box, 'p', 'The provider deletes the server and its disk now. If you still have an invoice for it, do not pay it.');
      button(box, 'Look at the server', () => back());
      return;
    }
    const invoice = paid && kind(paid) === 'paying' && paid.deposit.lightning.invoice;
    if (invoice) {
      const box = el(parent, 'section', '', 'step'), {deposit} = paid;
      el(box, 'p', `${sats(deposit.requested_sats)} sats`, 'pay-amount');
      el(box, 'p', `Into your balance at ${settings().name}`, 'pay-meta');
      showInvoice(box, invoice, Date.parse(deposit.expires_at) / 1000, deposit.requested_sats);
      el(parent, 'p', 'When the payment arrives, Farseed adds the time by itself. You can close this page. Open this server again to go on.');
      el(parent, 'p', 'Money in the balance is never paid out. It pays for servers here.', 'hint');
      return;
    }
    if (paid?.phase === 'extension_needs_funding') {
      const box = el(parent, 'section', '', 'step');
      el(box, 'h2', 'A part is still missing');
      el(box, 'p', `Your balance does not cover the added time yet: ${sats(paid.deposit_sats)} sats more are needed.`);
      button(el(parent, 'div', '', 'sticky-cta'), 'Pay the rest', at => pay(at, {another_deposit: true}), {name: 'primary'});
      return;
    }
    const reason = paid?.refused?.reason;
    if (reason && ['silent', 'rejected'].includes(kind(paid))) {
      return drawTrouble(parent, {title: 'The provider does not add time to this server now', text: ['Nothing was charged. If this stays, write to the provider.'], main: ['Look at the server', bound(() => back())]}, true);
    }
    // A refusal ends its approval. After one that only asks to wait, one press approves the same again. For a
    // server that a restore brought back, the press shows its ID, its paid time and the warning anew.
    // A refused payment request stays refused until the person asks for a new one.
    const limited = paid?.limit && approval(paid.limit);
    const next = bound(limited ? at => (reason.rate_limited && !rental(machine) ? approve(at, limited) : open('time'))
      : reason || paid?.retry_at_ms && !paid.phase ? at => pay(at, {another_deposit: true}) : pay);
    if (paid?.phase === 'extension_needs_fresh_read') {
      return drawTrouble(parent, {title: 'The server could not be read', text: ['Farseed reads the server before it asks for a payment. No new payment was asked for.'], main: ['Try again', next]}, true);
    }
    const scene = paid && (trouble(paid, next) ?? (kind(paid) === 'paying' ? undefined : trouble({phase: 'no_network'}, next)));
    if (scene && reason?.rate_limited && paid.limit) {
      scene.text.push(...(rental(machine) ? ['Nothing was added yet. “Try again” shows the price again before you approve.']
        : [`Nothing was added yet. “Try again” approves 30 more days for at most ${sats(paid.limit)} sats.`, ...stillTrue()]));
    }
    if (scene) return drawTrouble(parent, scene, true);
    if (paid || !price) { el(parent, 'p', 'Asking the provider…', 'step').setAttribute('role', 'status'); return; }
    if (!price.total) return drawPriceless(parent, price);
    const box = el(parent, 'section', '', 'step'), covered = price.balance >= price.total, asked = approval(price.total);
    facts(box, [['Price', `At most ${sats(price.total)} sats. ${!Number.isSafeInteger(price.balance) ? 'Your balance is not known now.' : `Your balance has ${sats(price.balance)} sats${covered ? ', so there is nothing to pay now' : '. You pay only what is missing'}.`}`],
      ...(rental(machine) ? [['Paid until about', `${day(price.until)}, read ${clock(price.read)}`], [`The server’s ID at ${settings().name}`, asked.vendor_id]] : [])]);
    el(box, 'p', covered ? 'Farseed adds the time when you approve.' : 'When the payment arrives, Farseed adds the time by itself.');
    el(box, 'p', 'What is left over stays in your balance. The balance is never paid out.');
    if (graceEnd(got())) el(box, 'p', 'The time counts from the moment the server runs.');
    drawPass(box, Math.max(until(got()), Date.now()) + MORE_SECONDS * 1000);
    if (rental(machine)) el(box, 'p', 'Another device may have added time already. Then this time is paid in addition.');
    for (const line of stillTrue()) el(box, 'p', line);
    if (unkept()) return drawKeep(parent);
    button(el(parent, 'div', '', 'sticky-cta'), covered ? 'Approve' : 'Approve and pay', at => approve(at, asked), {name: 'primary'});
  }

  // No price, so there is nothing to approve: why, and one more question on a press.
  function drawPriceless(parent, {changed, answer = {}}) {
    const {machine: server} = got() ?? {}, until = `The server is paid until about ${day(server?.runway_until)}.`;
    const scene = (title, ...text) => ({title, text, main: ['Look again', bound(() => open('time'))]});
    if (changed) return drawTrouble(parent, scene(changed, 'Nothing was added yet. Look at the price again.', until), true);
    if (answer.phase === 'extension_price_accepted') {
      return drawTrouble(parent, {...scene('The provider’s answer was wrong', 'Farseed only asked for the price, but the provider took it as an order for more time.', until,
        `Check your balance, and write to the provider: ${settings().contact}.`), main: ['Look at the server', bound(() => back())]}, true);
    }
    if (kind(answer) === 'paused') return drawTrouble(parent, scene('The provider has no price for this server now', 'Look again later.', until), true);
    if (answer.refused && kind(answer) !== 'blocked') {
      return drawTrouble(parent, {...scene('The provider does not add time to this server now', 'Nothing was charged. If this stays, write to the provider.', until), main: ['Look at the server', bound(() => back())]}, true);
    }
    const ask = bound(() => open('time'));
    drawTrouble(parent, trouble(answer, ask) ?? trouble({phase: 'no_network'}, ask), true);
  }

  const savedHere = name => Boolean(vault().report.poc_targets?.some(server => server.machine === name));
  function drawDelete(parent) {
    const {machine, note, next} = here;
    const approval = {machine, vendor_id: vendorId(machine), acknowledge_destruction: true, abandon_unfinished: !savedHere(machine), modes: modes(got())};
    if (note) el(parent, 'p', note).setAttribute('role', 'status');
    const view = got() ?? {}, address = view.machine?.public_ips?.[0] ?? vault().report.poc_targets?.find(server => server.machine === machine)?.host;
    const box = el(parent, 'section', '', 'step');
    if (holds(machine)) {
      el(box, 'h2', 'A work session is open on this server');
      el(box, 'p', 'End the session first. Then come back here.');
      button(box, 'Open the server', () => back());
      return;
    }
    if (openCommands().length) return drawOpenCommands(box);
    el(box, 'p', next ? 'This server is deleted. Farseed never connected to it and set nothing up on it.' : 'The server and everything on it are deleted. Nobody can bring them back.');
    el(box, 'p', 'What you paid for and did not use goes back into your balance. It is not paid out.');
    if (next) {
      el(box, 'p', `Then Farseed orders the same server again: at most ${sats(next.total)} sats for 30 days${next.cost} The server is paid from your balance. You pay only what is missing. It gets a new name and a new address.`);
      if (next.place) el(box, 'p', 'The new server takes another place of your relay pass.');
      el(box, 'p', 'Stay on the next screen until the new order is sent. The new server has a time limit for its first connection too: keep Farseed open and unlocked until it is connected.');
    } else el(box, 'p', 'Some servers end only on a later date that the provider sets. Farseed then shows the date, and the server is paid from your balance until then.');
    if (approval.vendor_id) el(box, 'p', `The server’s ID at ${settings().name}: ${approval.vendor_id}`);
    // A restored vault does not see a session that another device still runs.
    if (vault().report.restored) el(box, 'p', 'If another phone is still working on this server, that work is lost too.');
    for (const line of stillTrue()) el(box, 'p', line);
    const words = `Delete ${machine}${address ? ` at ${address}` : ''}`;
    // A tick counts for the price beside it.
    ticked(box, next ? `m16-replace-${next.total}` : 'm16-delete', next ? `${words}, and order the same server again for at most ${sats(next.total)} sats. Farseed gets the same access to the new one.` : `${words} with everything on it.`, next ? 'Delete and order again' : 'Delete server', at => remove(at, approval), {name: 'danger'});
  }

  function draw() {
    const {ready} = vault(), view = workspace.view();
    const name = ready && ['machine-detail', 'rented-server'].includes(view) ? workspace.selectedMachine() : undefined;
    if (name !== here.machine || view === 'machine-detail' && here.job) {
      const entered = name !== here.machine;
      enter(name);
      // What was read before is shown until the provider answers again.
      if (seen.has(name)) entered ? soon(read) : again(pace(got()), read);
    }
    // A session that ends takes its modes with it. Nothing is approved here before the next read.
    const works = name !== undefined && holds(name);
    if (here.job && here.works && !works && !here.going) {
      here.renew = true;
      soon(read);
    }
    here.works = works;
    const mine = name !== undefined && bought(name);
    document.body.dataset.rented = mine && label(name) ? 'only' : '';
    slots.server.hidden = !mine || view !== 'machine-detail';
    const shut = mine && rental(name) && !vault().status.account;
    slots.job.hidden = !mine || view !== 'rented-server' || !here.job;
    for (const slot of [slots.server, slots.job]) if (slot.hidden) paint(slot, [], () => {});
    if (shut && !slots.server.hidden && vault().status.phase) paint(slots.server, ['shut', said()], () => {
      const box = el(slots.server, 'section', '', 'step');
      el(box, 'h2', `Rented at ${settings().name}`);
      el(box, 'p', 'To see until when it is paid, and to add time, open your balance with its recovery code. This ends the access of the old phone to it.');
      recoveryField(box, 'm16-old');
    });
    else if (!shut && !slots.server.hidden) {
      // A wait or a paid time that ends changes what the buttons do, with no new word from the provider.
      const failed = failedOrder(name);
      paint(slots.server, [here.machine, failed, got(), here.note, Boolean(here.next), said(), graceEnd(got()) <= Date.now(), waiting(got()?.machine ?? got()), held === here.machine && holds(name), relay.lasts(name)], () => {
        if (failed) drawFailedOrder(slots.server, failed);
        if (got()) drawState(slots.server, got());
        else el(slots.server, 'p', 'Asking the provider…', 'step').setAttribute('role', 'status');
      });
      if (!got() && vault().status.phase && timer === undefined) soon(read);
    }
    const title = document.getElementById('rented-server-title'), {machine, job, price, paid} = here;
    clearTimeout(turn);
    if (!slots.job.hidden) {
      const left = graceEnd(got()) - Date.now();
      if (left > 0) turn = setTimeout(draw, Math.min(left + 200, 0x7fffffff));
      const text = job === 'delete' ? `${here.next ? 'Replace' : 'Delete'} ${machine}?` : paid && kind(paid) === 'paying' ? 'Pay for 30 more days' : 'Add 30 days';
      if (title.textContent !== text) title.textContent = text;
      paint(slots.job, [machine, job, price, paid, here.note, here.next?.total, here.renew, said(), got()?.standing_modes, String(openCommands()), holds(machine), vendorId(machine), savedHere(machine), left <= 0, paid && kind(paid), waiting(paid ?? price?.answer), unkept(), relay.lasts(machine)], () => {
        if (here.renew) drawWait(slots.job);
        else (job === 'delete' ? drawDelete : drawTime)(slots.job);
      });
    }
  }

  return {
    draw, pause,
    // The page is back in front, or the vault has just opened. Only a payment that was begun here goes on.
    wake() {
      if (!still(here)) background(readAll);
      else {
        // A price that was asked for before the page was hidden is asked for again only on a press.
        if (here.job === 'time' && !here.price && !here.paid && !here.going) here.price = {answer: {phase: 'no_network'}};
        soon(here.going ? at => pay(at) : read);
      }
    },
    // The balance was opened with its recovery code: everything is read anew, and more time needs a new approval.
    reopened() {
      seen.clear();
      return !still(here) ? readAll() : here.job === 'time' ? open('time') : read(here);
    },
    forget() { seen.clear(); held = begun = undefined; enter(); },
    // A server that did not prove itself is given up from its order.
    // `next`: the same server, ordered when this one is gone. `note`: why there is none.
    giveUp(name, more) {
      enter(name);
      return open('delete', more);
    },
    label,
  };
}
