// Renting from a provider that keeps a prepaid balance: the person pays into the balance, and the
// server is paid from it. The page's settings must name that provider completely; without them
// nothing here is drawn and nothing is sent.

const RENTAL_SECONDS = 30 * 24 * 3600;
// Room above the expected price for a bitcoin price that moves before the order. The settings can
// name another number; how much is right is still an open question.
const HEADROOM_SATS = 1000;
const LOGIN_USER = 'root';
// How long the relay's word that the pass has a free place counts as fresh.
const RELAY_FRESH_MS = 60000;
const ANSWER_LIMIT_MS = 120000;
// How long a list of offers counts as fresh when its screen is entered again.
const LIST_FRESH_MS = 60000;
// How long to wait before asking again. An answer that is not here waits for a press.
const PACE = {paying: 15000, ordered: 5000, contact: 3000, unknown: 15000};

import {createRented} from './rented.js';

export const providerFields = ['provisiond_name', 'provisiond_terms', 'provisiond_contact', 'provisiond_account', 'provisiond_headroom_sats'];

// The provider the settings name, or null when a field is missing or unusable.
export function providerSettings(value) {
  const line = (text, most) => typeof text === 'string' && text.trim() === text && text.length > 0 && text.length <= most && !/[\x00-\x1f\x7f-\x9f]/.test(text);
  const headroom = value.provisiond_headroom_sats ?? HEADROOM_SATS;
  try {
    const terms = new URL(value.provisiond_terms), origin = new URL(value.provisiond_origin);
    if (terms.protocol !== 'https:' || terms.username || terms.password || origin.protocol !== 'https:') return null;
    if (!line(value.provisiond_terms, 2048) || !line(value.provisiond_name, 60) || !line(value.provisiond_contact, 200)) return null;
    if (typeof value.provisiond_account !== 'string' || !/^[A-Za-z0-9._-]{1,64}$/.test(value.provisiond_account)) return null;
    if (!Number.isSafeInteger(headroom) || headroom < 0 || headroom > 1000000) return null;
    return {origin: origin.origin, name: value.provisiond_name, terms: terms.href, contact: value.provisiond_contact,
      account: value.provisiond_account, headroom};
  } catch { return null; }
}

const places = {nbg1: 'Nuremberg, Germany', fsn1: 'Falkenstein, Germany', hel1: 'Helsinki, Finland', ash: 'Ashburn, USA', hil: 'Hillsboro, USA', sin: 'Singapore'};
const regionName = region => places[region] ?? region;
const system = image => {
  const [, name, version] = image.match(/^([a-z]+)-(\d[\d.]*)$/) ?? [];
  return name ? `${name[0].toUpperCase()}${name.slice(1)} ${version}` : image;
};
const sats = amount => amount.toLocaleString('en-US');
const size = ({name, size}, memory = 'RAM') => [
  size?.cpus && `${size.cpus} CPU${size.cpus === 1 ? '' : 's'}`,
  size?.memory_gb && `${size.memory_gb} GB ${memory}`,
  size?.disk_gb && `${size.disk_gb} GB disk`,
].filter(Boolean).join(' · ') || name;
const bytes = amount => amount >= 1e12 ? `${Number((amount / 1e12).toFixed(1))} TB` : `${Number((amount / 1e9).toFixed(1))} GB`;
const clock = at => {
  const when = new Date(at), today = when.toDateString() === new Date().toDateString();
  return when.toLocaleString([], today ? {hour: '2-digit', minute: '2-digit'} : {dateStyle: 'medium', timeStyle: 'short'});
};
const wrongClock = at => `This phone says ${clock(Date.now())}. At the provider it is ${clock(Date.parse(at))}, in the time zone of this phone. The first connection to a server has a time limit, so Farseed orders nothing with a wrong clock. Set the date, time and time zone to automatic in the phone’s settings.`;
const cardKey = (offer, region) => JSON.stringify([offer.id, region]);
// What an offer says apart from its price, as the worker compares it (`offer_change`, src/store/provisiond/journey.rs).
const termsOf = ({setup_fee_sats, first_unit_sats, recurring_price: {amount_sats, ...price}, ...offer}) => JSON.stringify({...offer, price, size: offer.size ?? undefined},
  (_, part) => part && typeof part === 'object' && !Array.isArray(part) ? Object.fromEntries(Object.entries(part).sort(([a], [b]) => a < b ? -1 : 1)) : part);

export function createProvider({post, workspace, relay, showInvoice, weakPassphrase}) {
  const id = name => document.getElementById(name);
  let settings;
  let report = {};
  let ready = false;
  // Requests of an earlier unlock or a hidden page are dropped: nothing they say is used.
  let epoch = 0;
  let stale = true;
  let status = {};
  let cards = [];
  let missing;
  let clockWrong;
  let listed = false;
  let listedAt = 0;
  // The balance is read once at each visit to the list: which visit, still to do, and the visit it was read for.
  let visit = 0;
  let due = false;
  let counted = 0;
  // Why the list is empty: sold out, without prices, or nothing that fits.
  let empty;
  let chosen;
  // A new account that the vault does not hold yet, and its recovery code while it is on the screen.
  let pending;
  let code;
  let unsaved = false;
  let step;
  let order;
  let answer;
  let balance;
  let activating = false;
  // The first payment that was named before its invoice.
  let promised;
  let mine = false;
  let left = false;
  let busy = false;
  let landed = false;
  // What the relay confirmed, each for one pass: a free place, and one server's address.
  let free = {at: 0};
  // No question before this time by itself: the provider asked us to wait.
  let quiet = 0;
  let registered = {};
  // The step a failed press repeats, when the order itself has nothing to ask yet.
  let retry;
  let note = '';
  let timer;
  let wake;
  let loop = Promise.resolve();
  let nameTyped = false;
  // A vault that was restored on this page asks once for the balance it had. Nothing of that is stored.
  let absent = false;
  let asksOld = false;
  const slots = {};
  const painted = new Map();
  const open = new Map();
  let queue = Promise.resolve();

  // The worker takes one of these requests at a time.
  // `wanted`: whether the screen that asks is still open when the turn comes.
  function ask(action, values = {}, wanted = () => true) {
    const mark = epoch;
    const turn = queue.then(() => mark !== epoch || document.hidden || !wanted() ? {dropped: true} : new Promise(resolve => {
      const request = crypto.randomUUID();
      const limit = setTimeout(() => receive({request, error: 'timeout'}), ANSWER_LIMIT_MS);
      open.set(request, value => { clearTimeout(limit); resolve(value); });
      post({provisiond: {origin: settings.origin, ask: {action, ...values}, request}});
    }));
    queue = turn.then(() => {});
    return turn;
  }
  function receive({request, ...value}) {
    const settle = open.get(request);
    open.delete(request);
    // A wait without a time gets one here, once.
    for (const part of [value.machine, value.balance, value]) {
      if (!part || typeof part !== 'object' || !waits(part)) continue;
      part.retry_at_ms = retryAt(part);
      if (refusalOf(part) === 'rate_limited' || part.phase === 'rate_limited') quiet = Math.max(quiet, part.retry_at_ms);
    }
    settle?.(value);
  }
  function drop() {
    epoch++;
    stale = true;
    pause();
    rented.pause();
    relay.drop();
    for (const request of [...open.keys()]) receive({request, dropped: true});
  }

  const el = (parent, tag, text = '', name = '') => {
    const node = document.createElement(tag);
    if (text) node.textContent = text;
    if (name) node.className = name;
    parent.append(node);
    return node;
  };
  const button = (parent, text, act, {name = '', off = false} = {}) => {
    const node = el(parent, 'button', text, name);
    node.type = 'button';
    node.dataset.off = off ? 'yes' : '';
    node.addEventListener('click', () => press(act));
    return node;
  };
  // One press at a time, after the question that is already under way. The focus stays on the pressed
  // button, or goes to the heading of what took its place.
  async function press(act) {
    if (busy || !ready) return;
    const mark = epoch, from = document.activeElement, part = from?.closest('[data-rental-part]');
    busy = true;
    note = '';
    pause();
    try {
      draw();
      await loop;
      if (mark === epoch) await act();
    } finally {
      busy = false;
      draw();
      if (part && !part.hidden && document.activeElement === document.body) {
        if (from.isConnected) from.focus({preventScroll: true});
        else focusHeading(part);
      }
      if (timer === undefined && (!answer || paceOf(answer))) again(PACE.ordered);
    }
  }
  function focusHeading(part) {
    const heading = part.querySelector('h2') ?? [...document.querySelectorAll('main h1')].find(node => node.getClientRects().length);
    if (!heading) return;
    heading.tabIndex = -1;
    heading.focus({preventScroll: true});
    // Not behind the bar at the top.
    if (heading.getBoundingClientRect().top < 70) heading.scrollIntoView({block: 'center'});
  }

  const phaseOpen = ['approved', 'funding', 'unknown', 'order_not_found', 'refused', 'not_on_sale', 'terms_changed', 'operation', 'first_contact'];
  const phaseSent = ['unknown', 'order_not_found', 'operation', 'first_contact'];
  const saved = machine => report.poc_targets?.some(server => server.machine === machine);
  // The vault names no servers while it checks its saved work, and also when it has none.
  const resting = () => ['suspended', 'reconciling', 'ended'].includes(report.lifecycle_state);
  const waitingServer = () => resting() ? undefined
    // An earlier order that failed is not the one on the screen.
    : status.machines?.find(server => !saved(server.machine) && (!server.failed_order || server.failed_order === answer?.operation?.id))?.machine;
  const name = () => status.approval?.machine ?? answer?.endpoint?.machine ?? waitingServer();
  // An order that was approved and has no saved server yet. `left`: the person is choosing again.
  const running = () => Boolean(settings && ready) && (activating || (phaseOpen.includes(status.phase)
    && Boolean(status.phase === 'first_contact' ? waitingServer() : status.approval || status.phase !== 'funding')));
  const isOpen = () => running() && !left;
  const sent = () => running() && phaseSent.includes(status.phase);
  const otherOpen = () => Boolean(report.procurement?.phase && report.procurement.phase !== 'handed_off');

  async function readStatus() {
    const got = await ask('status');
    if (got.dropped) return false;
    if (got.error) {
      // The vault is busy with something else for a moment.
      timer = setTimeout(refresh, 3000);
      return false;
    }
    status = got;
    pending = unsaved ? undefined : got.enrollment_id;
    return true;
  }
  async function refresh() {
    if (!await readStatus()) return;
    // An open order is what a person comes back for, as with the other provider.
    if (!landed && isOpen() && !otherOpen() && ['home', 'ai-chat'].includes(workspace.view())) show();
    landed = true;
    draw();
    again(0);
    rented.wake();
  }
  function show() {
    mine = true;
    workspace.showRental(name());
  }
  // A read that nobody pressed for: it waits for the one under way and takes no button away.
  function background(act) {
    if (!busy) loop = loop.then(() => act()).then(draw).catch(() => {});
  }
  function pause() {
    clearTimeout(timer);
    timer = undefined;
  }
  function again(wait) {
    pause();
    if (isOpen() && !step) timer = setTimeout(() => {
      timer = undefined;
      // One loop: a step that is under way ends first, and may have learned of a wait.
      if (!busy) loop = loop.then(() => (quiet > Date.now() ? again(0) : go())).catch(() => {});
    }, Math.min(Math.max(wait, quiet - Date.now()), 0x7fffffff));
  }

  // One step of the order. It pays nothing and never orders twice: the worker decides both.
  async function go(extra = {}) {
    pause();
    if (!isOpen()) return;
    retry = undefined;
    const got = activating ? await ask('activate', extra) : await advance(extra);
    if (got.dropped || !await readStatus()) return;
    // The invoice stays on the screen while the provider wants fewer questions: the next one waits until then.
    if (got.phase === 'rate_limited' && answer && kind(answer) === 'paying' && !(status.last_invoice?.credited_sats > 0)) {
      again(PACE.paying);
      return;
    }
    answer = got;
    if (activating && Number.isSafeInteger(got.available_sats)) {
      activating = false;
      answer = undefined;
      await choose();
      return;
    }
    const sort = kind(got);
    if (['sold_out', 'not_on_sale', 'terms', 'failed', 'failed_named', 'rejected', 'out_of_time', 'clock_wrong', 'late', 'order_changed'].includes(sort)) {
      balance = await ask('read', {request: {read: 'balance'}});
      if (sort === 'terms') await load();
    }
    // The smallest first payment is named beside its invoice, also after a reload.
    if (sort === 'paying' && !balance) {
      const read = await ask('read', {request: {read: 'balance'}});
      if (read.dropped) return;
      balance = read;
      // Nobody pays into a balance that is closed or opened elsewhere.
      if (['closed', 'credential_rejected'].includes(read.phase)) {
        answer = read;
        draw();
        return;
      }
    }
    if (got.phase === 'pinned' && saved(got.target.machine)) {
      answer = undefined;
      const seen = mine && workspace.view() === 'rent-pay';
      mine = false;
      workspace.handOverRental(got.target.machine, seen);
      return;
    }
    draw();
    if (paceOf(got)) again(paceOf(got));
  }
  // The registration of a paid server is tried again by itself while the relay does not answer.
  const paceOf = got => PACE[kind(got)] ?? (got.phase === 'relay_refused' && got.endpoint && got.pass.status === 'unavailable' ? 10000 : undefined);
  async function advance(extra) {
    const machine = name(), mark = epoch, dropped = {dropped: true};
    const send = relay => ask('advance', {...(machine && {machine}), ...extra, ...(relay && {relay})});
    let got = await send(registered.machine === machine && registered.pass ? {registered: registered.pass}
      : Date.now() - free.at < RELAY_FRESH_MS ? {checked: free.pass} : undefined);
    if (got.phase === 'relay_check') {
      const pass = await relay.check(status.approval.relay);
      if (mark !== epoch) return dropped;
      if (pass.status !== 'active' || !(pass.remaining > 0)) return {phase: 'relay_refused', pass};
      free = {pass: got.pass, at: Date.now()};
      got = await send({checked: got.pass});
    }
    if (got.phase === 'relay_registration') {
      const {pass, endpoint} = got;
      const told = await relay.record(endpoint.relay, endpoint.machine);
      const why = told.status === 'refused' ? {...await relay.check(endpoint.relay), refused: true} : told;
      if (mark !== epoch) return dropped;
      if (told.status !== 'recorded') return {phase: 'relay_refused', endpoint, pass: why};
      registered = {machine: endpoint.machine, pass};
      // This server took the place that was free.
      free = {at: 0};
      got = await send({registered: pass});
    }
    return got;
  }

  // What an answer means for the page: one word for each screen.
  const reasonOf = got => typeof got.refused === 'object' ? got.refused?.reason : got.refused;
  const refusalOf = got => {
    const reason = reasonOf(got);
    return reason && (typeof reason === 'string' ? reason : Object.keys(reason)[0]);
  };
  const waitsFor = ['rate_limited', 'ceiling_exceeded', 'open_deposit_limit'];
  const waits = got => got.phase === 'rate_limited' || waitsFor.includes(refusalOf(got));
  function kind(got, phase = status.phase) {
    const refusal = refusalOf(got);
    if (refusal === 'sold_out') return 'sold_out';
    if (['suspended', 'account_unavailable'].includes(refusal)) return 'blocked';
    if (refusal === 'halted') return 'paused';
    if (waitsFor.includes(refusal)) return refusal;
    if (['cap_too_low', 'insufficient_balance'].includes(refusal)) return 'terms';
    if (['offer_unavailable', 'ordering_unsupported'].includes(refusal)) return 'not_on_sale';
    if (refusal === 'invalid_request') return 'rejected';
    if (refusal || got.error) return 'silent';
    if (got.accepted) return 'ordered';
    if (got.phase === 'funding') {
      const {deposit} = got;
      if (deposit.credited_sats > 0) return 'paying';
      if (deposit.gate === 'solvency') return 'paused';
      if (got.above_approval) return 'invoice_large';
      if (deposit.expired || Date.parse(deposit.expires_at) <= Date.now()) return 'invoice_expired';
      return deposit.lightning.invoice ? 'paying' : 'invoice_missing';
    }
    if (got.phase === 'failed' && got.operation?.machine_id) return 'failed_named';
    if (got.phase === 'failed') return got.operation?.failure === 'sold_out' ? 'sold_out' : got.operation?.failure === 'tenant_suspended' ? 'blocked' : got.operation?.failure === 'not_ready_in_time' ? 'late' : 'failed';
    if (got.phase === 'first_contact') {
      return ['host-introduction-expired', 'host-certificate-refused'].includes(got.status?.refused) ? 'identity' : 'contact';
    }
    if (got.phase === 'unknown' || (got.unknown && phase === 'unknown')) return 'unknown';
    // After its wait a refused order is still an order, and no payment request.
    if (got.unknown || got.retry_at_ms && !got.phase) return got.retry_at_ms > Date.now() || got.retry_at_ms && phase === 'refused' ? 'rate_limited' : 'invoice_missing';
    return {no_network: 'silent', operation: 'ordered', machine: 'ordered', terms_changed: 'terms', activation_minimum_changed: 'terms',
      relay_changed: 'relay_changed', order_disposed: 'relay_changed', not_activated: 'minimum'}[got.phase] ?? got.phase ?? 'silent';
  }
  const retryAt = got => got.retry_at_ms ?? got.machine?.retry_at_ms ?? (got.refused?.observed_at_ms ?? Date.now()) + (Object.values(reasonOf(got) ?? {})[0]?.retry_after_ms ?? 60000);

  // The sizes that can be bought now, cheapest first.
  async function load() {
    const got = await ask('read', {request: {read: 'offers', provider: settings.account}, ...(pending && {enrollment_id: pending})});
    if (got.dropped) return;
    const found = [];
    for (const offer of got.offers ?? []) {
      if (offer.sold_out || !offer.image || offer.min_runway_seconds > RENTAL_SECONDS) continue;
      const price = await ask('quote', {offer, runway_seconds: RENTAL_SECONDS, headroom_sats: settings.headroom});
      if (price.dropped) return;
      if (Number.isSafeInteger(price.maximum_sats)) for (const region of offer.regions) found.push({key: cardKey(offer, region), offer, region, total: price.maximum_sats});
    }
    cards = found.sort((a, b) => a.total - b.total);
    missing = got.offers ? undefined : got;
    clockWrong = got.clock_wrong;
    const open = got.offers?.filter(offer => !offer.sold_out);
    empty = !open?.length && got.offers?.length ? 'sold_out' : open?.some(offer => offer.image && offer.min_runway_seconds <= RENTAL_SECONDS) ? 'unpriced' : 'none';
    listed = true;
    listedAt = Date.now();
    if (chosen && !cards.some(card => card.key === chosen)) {
      // Without an answer or a price it is not known whether the size is still there.
      if (got.offers && !open.some(offer => offer.regions.some(region => cardKey(offer, region) === chosen))) note = 'This size is not for sale right now.';
      chosen = undefined;
    }
    // An answer about the account changes what the vault knows of it.
    if (missing) await readStatus();
  }
  const canList = () => Boolean(settings && ready && (pending || (status.account && !status.closed)));
  // Back to the sizes, with the order left as it is until another one is approved.
  async function choose() {
    left = true;
    answer = undefined;
    step = undefined;
    mine = false;
    listed = false;
    workspace.browseRentals();
  }
  async function reapprove({offer, region} = status.approval ?? order?.card ?? {}) {
    await load();
    const card = offer && cards.find(card => card.key === cardKey(offer, region));
    if (!card) {
      note = 'This size is not for sale right now.';
      return choose();
    }
    review(card);
  }
  function review(card) {
    chosen = card.key;
    order = {card, machine: freeName()};
    nameTyped = false;
    answer = undefined;
    step = undefined;
    left = true;
    mine = true;
    workspace.reviewRental();
    readBalance();
  }
  // The same server again, in the place of one that never proved itself. Nothing is deleted before its price is known.
  async function replace(changed) {
    const {bought} = status, {machine, offer, region} = bought, from = workspace.view(), same = bought.relay === relay.url();
    const find = () => cards.find(card => card.key === cardKey(offer, region) && termsOf(card.offer) === termsOf(offer));
    await load();
    if (workspace.view() !== from) return;
    if (clockWrong) return rented.giveUp(machine, {note: `Nothing is deleted yet. ${wrongClock(clockWrong)} Then look at this server again.`});
    const card = find();
    if (!card) return rented.giveUp(machine, {note: 'Nothing is deleted yet. The same server is not for sale right now. Look again later, or delete this one and choose another. It is paid from your balance until you delete it.'});
    return rented.giveUp(machine, {note: changed, next: {
      total: card.total, cost: same ? relay.cost() : '. It uses the same relay as before.', place: same && relay.paid(),
      // Asked on the press, before anything is deleted.
      async holds() { await load(); return !clockWrong && find()?.total <= card.total; },
      again: () => replace('The price changed. Nothing is deleted yet.'),
      order() {
        chosen = card.key;
        order = {card, relay: bought.relay, machine: freeName(), again: true};
        nameTyped = false;
        answer = step = undefined;
        left = mine = true;
        return place();
      },
    }});
  }
  async function readBalance() {
    if (!status.account || status.closed || quiet > Date.now()) return;
    const at = visit;
    const got = await ask('read', {request: {read: 'balance'}});
    if (got.dropped) return;
    balance = got;
    counted = at;
    if (order && got.activation_minimum_sats > order.card.total) order.minimum = got.activation_minimum_sats;
    draw();
  }
  function freeName() {
    const used = new Set([...(report.setup ?? []).map(row => row.entry?.machine), ...(report.poc_targets ?? []).map(server => server.machine),
      ...(report.tasks ?? []).map(task => task.machine), ...(report.sessions ?? []).flatMap(session => session.bound_set ?? []),
      report.procurement?.machine, ...(status.machines ?? []).map(server => server.machine), ...(order?.refused ?? [])]);
    let number = 1;
    while (used.has(`server-${number}`)) number++;
    return `server-${number}`;
  }

  // The press on the review. A new balance shows its recovery code first; nothing is approved before that is saved.
  async function approve() {
    order = {...order, relay: relay.url()};
    if (!pending && status.recovery_confirmed) return place();
    await showCode();
  }
  async function showCode() {
    if (pending) {
      const from = workspace.view();
      const got = await ask('show_recovery', {enrollment_id: pending});
      if (got.dropped) return;
      // The code is given out once. After "Back" it is not shown any more.
      if (!got.recovery || workspace.view() !== from) return forget();
      code = got.recovery;
    }
    step = 'code';
    mine = true;
    workspace.showRental(order?.machine);
  }
  // The code was on the screen once and is gone: the account cannot be used without it.
  function forget() {
    code = pending = step = undefined;
    unsaved = true;
    mine = false;
    if (workspace.view() === 'rent-pay') workspace.browseRentals();
  }
  async function codeSaved() {
    const got = await ask('confirm_recovery_saved', pending ? {enrollment_id: pending} : {});
    if (got.dropped) return;
    if (!got.confirmed) {
      if (pending) return forget();
      note = 'The provider did not answer. Nothing was approved. Press again.';
      return;
    }
    // The code leaves the page before anything else is asked.
    code = pending = step = undefined;
    draw();
    if (!await readStatus()) { step = 'code'; return; }
    if (!order) return activate();
    await place();
  }
  function activate() {
    activating = true;
    left = false;
    answer = undefined;
    show();
    return go();
  }
  async function place() {
    const {card, machine} = order;
    free = {at: 0};
    // During a wait the provider is not asked: the person sees it and presses again after it.
    balance = quiet > Date.now() ? {phase: 'rate_limited', retry_at_ms: quiet} : await ask('read', {request: {read: 'balance'}});
    if (balance.dropped) return;
    if (balance.phase === 'rate_limited') {
      answer = balance;
      retry = place;
      return workspace.showRental(machine);
    }
    // A first payment above the approved total is approved with its number in sight.
    if (balance.activation_minimum_sats > card.total && order.minimum !== balance.activation_minimum_sats) {
      order.minimum = balance.activation_minimum_sats;
      note = 'The provider asks for a larger first payment. Check the price again.';
      return workspace.reviewRental();
    }
    // The hours that the replaced server ran come out of the margin for price changes: nobody pays a few sats for them.
    const known = money(), most = order.again && known < card.total && known >= card.total - settings.headroom / 2 ? known : card.total;
    const got = await ask('approve', {plan: {offer: card.offer, machine, relay: order.relay, user: LOGIN_USER, region: card.region,
      runway_seconds: RENTAL_SECONDS, max_commitment_sats: most, acknowledge_purchase: true, approve_maintained_access: true}});
    if (got.dropped) return;
    if (got.phase === 'name_already_used') {
      order.refused = [...(order.refused ?? []), machine];
      order.machine = freeName();
      if (!nameTyped && order.refused.length < 20) return place();
      nameTyped = false;
      note = `The name ${machine} was used before. Farseed suggests ${order.machine}.`;
      return workspace.reviewRental();
    }
    if (got.phase === 'approved') {
      if (!await readStatus()) return;
      answer = undefined;
      left = false;
      registered = {};
      mine = true;
      workspace.approveRental(machine);
      return go();
    }
    if (['terms_changed', 'not_on_sale'].includes(got.phase)) {
      const before = order.card;
      order.again = false;
      await load();
      const now = cards.find(card => card.key === before.key);
      if (!now) {
        note = 'This size is not for sale right now. Nothing was bought.';
        return choose();
      }
      order = {...order, card: now};
      note = 'The offer changed. Check it again.';
      return workspace.reviewRental();
    }
    answer = got;
    retry = place;
    workspace.showRental(machine);
  }

  async function enrol(field, problem) {
    const invitation = field.value.trim();
    if (!invitation) { note = {[problem]: 'Enter your invitation code.'}; return; }
    const got = await ask('enrol', {invitation, ...(status.closed && {replace_closed: true})});
    if (got.dropped) return;
    if (!got.enrollment_id) {
      note = {[problem]: got.phase === 'invitation_refused'
        ? 'This code is not valid or was already used. Check it, or ask the person who gave it to you for a new one.'
        : `The provider did not answer. Try again: your code still works. ${stays()}`};
      return;
    }
    field.value = '';
    unsaved = false;
    pending = got.enrollment_id;
    missing = undefined;
    listed = false;
    order = undefined;
    id('tau-step-machine-fold').open = false;
    if (workspace.view() !== 'rent-server') workspace.browseRentals();
  }
  const rentedView = () => ['machine-detail', 'rented-server'].includes(workspace.view());
  const reopening = ['recovery_unanswered', 'recovery_replaced'];
  async function openBalance(field, problem) {
    const recovery = field.value.trim(), beside = rentedView(), from = workspace.view();
    if (!recovery) { note = {[problem]: 'Enter the recovery code of your balance.'}; return; }
    const got = await ask('restore', {recovery});
    if (got.dropped) return;
    if (!got.restored) {
      note = {[problem]: got.phase === 'recovery_rejected'
        ? `This code does not open a balance at ${settings.name}. Check it for missing characters.`
        : got.phase === 'recovery_other_balance' ? `This code belongs to another balance. Enter the code of your balance at ${settings.name}.`
        : got.phase === 'recovery_unanswered' ? `The provider’s answer was lost. Enter the same code again. ${stays()}`
        : got.phase === 'recovery_replaced' ? 'Enter the same code once more. It then opens your balance.'
        : `The provider did not answer. Try again. ${stays()}`};
      if (reopening.includes(got.phase)) {
        if (from === 'rent-server') missing = got;
        else if (!beside && from !== 'home') answer = got;
      }
      return;
    }
    field.value = '';
    pending = undefined;
    unsaved = false;
    answer = missing = undefined;
    listed = false;
    if (!await readStatus()) return;
    // An answer for a screen that was left moves nothing.
    if (beside || from !== 'home' && rentedView()) await rented.reopened();
    else if ([from, workspace.view()].includes('home')) {
      asksOld = false;
      balance = await ask('read', {request: {read: 'balance'}});
      // A server that was opened meanwhile is read again where it is.
      if (rentedView()) await rented.reopened();
    } else if (workspace.view() !== from) again(0);
    else if (isOpen()) { show(); again(0); } else await choose();
  }
  const ordered = () => answer?.phase === 'failed' && status.without_server || name();
  const details = () => [`Provider: ${settings.name}`, `Server: ${ordered() ?? 'unavailable'}`,
    `Server at the provider: ${status.machines?.find(server => server.machine === ordered())?.vendor_id ?? answer?.operation?.machine_id ?? 'unavailable'}`,
    `Order: ${answer?.operation?.id ?? answer?.accepted?.id ?? 'unavailable'}`, `Payment request: ${status.last_invoice?.id ?? 'unavailable'}`,
    `Time: ${new Date().toISOString()}`].join('\n');

  // ---- Screens. Each is described first and drawn only when its words change, so that a field keeps its text and focus.
  function paint(slot, words, build) {
    const key = JSON.stringify(words);
    if (painted.get(slot) === key) return;
    const focused = slot.contains(document.activeElement);
    const typed = new Map([...slot.querySelectorAll('input')].map(field => [field.id, field.type === 'checkbox' ? field.checked : field.value]));
    painted.set(slot, key);
    slot.replaceChildren();
    build();
    for (const field of slot.querySelectorAll('input')) {
      if (typed.has(field.id)) field[field.type === 'checkbox' ? 'checked' : 'value'] = typed.get(field.id);
      if (field.checked) field.dispatchEvent(new Event('change'));
    }
    if (focused && !busy) focusHeading(slot);
  }
  // The smallest payment that opens the balance, while nothing was paid into it.
  const firstPayment = () => Number.isSafeInteger(balance?.activation_minimum_sats) ? balance.activation_minimum_sats : undefined;
  const money = () => Number.isSafeInteger(balance?.available_sats) ? balance.available_sats : undefined;
  const kept = (known = money()) => known ? `Your ${sats(known)} sats are in your balance.` : known === 0 ? 'Your balance has no free sats now.' : 'What you paid is in your balance.';

  // A refused address looks like silence here: the browser shows the page no such answer.
  const stays = () => `If this stays, the provider may not accept your connection. Write to the provider: ${settings.contact}.`;

  // The first connection has a time limit that starts when the order is sent (src/bundle/timing.toml).
  const tooLate = () => Boolean(status.contact_until_ms) && status.contact_until_ms <= Date.now();
  const until = () => {
    const at = status.contact_until_ms;
    return !at ? [] : [!tooLate() ? `Open it again and unlock your vault before ${clock(at)}. After that Farseed cannot connect to this server any more.`
      : `The time for the first connection ended at ${clock(at)}. Farseed cannot connect to this server any more. Delete it and order again.`];
  };

  function invitation(parent, prefix) {
    const label = el(parent, 'label', prefix === 'm16-fold' ? 'Invitation code for another provider ' : 'Invitation code ');
    const field = el(label, 'input');
    field.id = `${prefix}-code`;
    field.autocomplete = 'off';
    field.spellcheck = false;
    field.setAttribute('autocapitalize', 'none');
    button(parent, 'Use code', () => enrol(field, prefix));
    problem(parent, prefix);
  }
  function recoveryField(parent, prefix) {
    const label = el(parent, 'label', 'Recovery code of the balance ');
    const field = el(label, 'input');
    field.id = `${prefix}-code`;
    field.type = 'password';
    field.autocomplete = 'off';
    button(parent, prefix === 'm16-closed' ? 'Open balance with its code' : 'Open balance', () => openBalance(field, prefix));
    problem(parent, prefix);
  }
  // The button after which a balance can be paid into. A weak passphrase needs a tick first.
  function keepButton(parent, foot, text, act) {
    const weak = weakPassphrase();
    let agreed;
    if (weak) {
      const box = el(parent, 'section', '', 'step needs-care');
      el(box, 'p', 'Your vault has no passphrase, or a short one. Anyone who can open this browser, or copy its data, can spend this balance and delete the servers bought with it.');
      const label = el(box, 'label');
      agreed = el(label, 'input');
      agreed.type = 'checkbox';
      agreed.id = 'm16-weak';
      label.append('I understand. Go on with this passphrase.');
    }
    const next = button(foot(), text, act, {name: 'primary', off: weak});
    agreed?.addEventListener('change', () => {
      next.dataset.off = agreed.checked ? '' : 'yes';
      next.disabled = busy || !agreed.checked;
    });
  }
  // A balance that was opened with its recovery code after a restore: the person keeps that code.
  const unkept = () => Boolean(report.restored && status.account && !status.closed && !status.recovery_confirmed);
  function drawKeep(parent) {
    const box = el(parent, 'section', '', 'step');
    el(box, 'h2', `Your balance at ${settings.name} is open here`);
    el(box, 'p', `The old access to this balance has ended.${money() === undefined ? '' : ` It has ${sats(money())} sats.`}`);
    el(box, 'p', 'Keep its recovery code. If you lose both this code and the data in this browser, the balance is lost and nobody can open it again.');
    keepButton(box, () => box, 'I have it. Go on', async () => {
      const got = await ask('confirm_recovery_saved');
      if (got.dropped) return;
      if (!got.confirmed) note = 'Nothing was saved. Press again.';
      await readStatus();
    });
    if (typeof note === 'string' && note) el(box, 'p', note).setAttribute('role', 'alert');
  }
  // The question for the balance of the vault that was restored.
  function drawOld(parent) {
    const box = el(parent, 'section', '', 'step');
    el(box, 'h2', `Did you have a balance at ${settings.name}?`);
    el(box, 'p', 'Your 12 words do not open it. Its own recovery code does. Your servers work without it, and with it you can add time to them.');
    el(box, 'p', 'Opening it here ends the access of the old phone to this balance.');
    recoveryField(box, 'm16-old');
    if (!asksOld) return;
    button(box, 'Not now', () => { asksOld = false; });
    el(box, 'p', 'You can do this later in “Vault settings”.', 'hint');
  }
  function problem(parent, prefix) {
    const line = el(parent, 'p', note?.[prefix] ?? '', 'step-error');
    line.setAttribute('role', 'alert');
  }

  // What stopped, in one sentence, and the one next step.
  const trouble = (got, act) => scenes(got, act ?? go, !act);
  function scenes(got, go, own) {
    const again = act => () => ((own && (act ?? retry ?? (workspace.view() === 'rent-server' ? load : undefined))) || go)();
    const other = ['Choose another server', choose];
    const {approval} = status;
    // With the time over, a running server that waits for the relay can only be deleted.
    switch (got.phase === 'relay_refused' && got.endpoint && tooLate() ? 'identity' : kind(got, own ? status.phase : '')) {
      case 'sold_out': return {title: 'This size has just sold out', text: [`Nothing was bought. ${kept()}`], main: other,
        more: got.phase === 'failed' ? [['Try this size again', reapprove]] : [['Try this size again', () => go({retry_sold_out: true})]]};
      case 'not_on_sale': return {title: approval?.offer.dedicated ? 'This server is not for sale any more' : 'This size is not for sale right now', text: [`Nothing was bought. ${kept()}`], main: other,
        more: [['Look again', status.phase === 'refused' ? reapprove : () => go()]]};
      case 'terms': {
        const card = approval && cards.find(card => card.key === cardKey(approval.offer, approval.region));
        if (!card) return {title: 'The offer changed', text: [`Nothing is ordered yet. ${kept()}`], main: other};
        const [was, is] = [approval.offer, card.offer].map(offer => `${size(offer)} · ${system(offer.image)}`);
        return {title: was === is ? 'The price changed while you were paying' : 'The offer changed',
          text: [...(was === is ? [] : [`It was: ${was}`, `It is now: ${is}`]),
            `It was at most ${sats(approval.max_commitment_sats)} sats and is now at most ${sats(card.total)} sats for 30 days. Nothing is ordered yet. ${kept()}`],
          main: [was === is ? 'Approve the new price' : 'Look at the new offer', () => review(card)], more: [other]};
      }
      case 'invoice_expired': return {title: 'This invoice has expired', text: ['If you already paid it, wait and do not pay again: a late payment still goes into your balance.'],
        main: ['Get a new invoice', () => go({another_deposit: true})], more: [['Check again', () => go()]]};
      case 'invoice_missing': return {title: 'No answer from the provider', text: ['You have no invoice yet, so there is nothing to pay.', stays()],
        main: ['Ask for an invoice again', () => go({another_deposit: true})]};
      case 'invoice_large': return {title: 'You need a smaller invoice now', text: [`The open invoice is for ${sats(got.deposit.requested_sats)} sats, but less is needed now. If you already paid it, wait: it goes into your balance.`],
        main: ['Get a smaller invoice', () => go({another_deposit: true})], more: [['Check again', () => go()]]};
      case 'unknown': return {title: 'We do not know yet if your order arrived', text: ['Farseed is asking the provider. It will not order a second time by itself. Your payment is in your balance or in this server.',
        ...(status.contact_until_ms > Date.now() ? [`If you close this page: ${until()[0].replace(/^O/, 'o')}`] : [])],
        hint: `Last asked at ${clock(Date.now())}`, more: [['Look at other servers', choose]]};
      case 'order_not_found': return {title: 'The provider shows no order from you', text: [
        `Farseed looked through all your orders and servers there at ${clock(got.observed_at_ms)}. You can order again. Farseed looks once more before it orders, and takes the first order if it is there.`,
        'The first order may still turn up later. Then you have two servers, both paid from your balance. No more than your balance can be spent.'],
        more: [['Order again', async () => {
          const done = await ask('dispose_order', {order_key: got.order_key});
          if (done.dropped) return;
          if (done.error) return go();
          if (await readStatus()) await reapprove(approval ?? undefined);
        }], ['Keep checking', () => go()]]};
      case 'failed_named': {
        // The page of a server brings its own reading, also when that gave no number.
        const known = 'balance' in got ? got.balance?.available_sats : money();
        return {title: 'The order failed, but there may be a server', text: [
          `The provider names a server for this order: ${got.operation.machine_id}. It may be billing. ${known === undefined ? 'What you paid went into your balance. If the server runs, it uses that up.' : kept(known)} Write to the provider before you order again: ${settings.contact}.`],
        more: [other], copy: true};
      }
      case 'rejected': return {title: 'The provider refused this request', text: [`Nothing was bought. ${kept()} The same request will be refused again. If other servers do not work either, write to the provider: ${settings.contact}.`],
        main: other, copy: true};
      case 'out_of_time': return {title: 'This order ran out of time', text: [`A server ordered now would not be ready in time for the first connection. Nothing was bought. ${kept()}`],
        main: ['Check the order again', reapprove], more: [other]};
      case 'clock_wrong': return {title: 'The clock of this phone is wrong', text: [`No server was bought. ${kept()}`, `${wrongClock(got.provider_now)} Then try again.`],
        main: ['Try again', again()], more: [other]};
      case 'late': return {title: 'The server was not ready in time', text: [`The provider ended this order. Nothing was bought. ${kept()}`], main: ['Choose a server', choose]};
      case 'failed': return {title: 'The provider could not create the server', text: [`Nothing was bought. ${kept()}`], main: ['Choose a server', choose]};
      case 'paused': return {title: 'The provider is not selling right now', text: ['Your balance stays as it is. Farseed looks again when you open this page.'],
        main: ['Look again', again(status.phase === 'refused' ? reapprove : undefined)]};
      case 'rate_limited': case 'ceiling_exceeded': case 'open_deposit_limit': {
        const at = retryAt(got), text = {rate_limited: 'The provider asks us to wait', ceiling_exceeded: 'You have reached the provider’s spending limit for now',
          open_deposit_limit: 'You have too many open invoices'}[kind(got)];
        const early = at > Date.now();
        // A refused payment request stays refused until the person asks for a new one.
        const newInvoice = kind(got) === 'open_deposit_limit' || own && !retry && got.phase !== 'rate_limited' && (activating || status.phase === 'funding');
        clearTimeout(wake);
        if (early) wake = setTimeout(draw, Math.min(at - Date.now() + 200, 0x7fffffff));
        return {title: text, text: [early ? `You can try again from ${clock(at)}.` : 'You can try again now.'], main: ['Try again', again(newInvoice ? () => go({another_deposit: true}) : undefined)], off: early};
      }
      case 'blocked': return {title: 'The provider has blocked your balance', text: [`Farseed cannot change this. Write to the provider: ${settings.contact}.`], copy: true};
      case 'credential_rejected': return {title: 'This browser can no longer open your balance',
        text: ['It was opened somewhere else with its recovery code. If that was not you, open it here again: this shuts the other one out.'], recovery: 'm16-reopen'};
      case 'recovery_unanswered': return {title: 'Your balance is not open yet', text: ['The provider’s answer to your recovery code was lost. Enter the same code again. That is safe.'], recovery: 'm16-reopen'};
      case 'recovery_replaced': return {title: 'Enter your recovery code once more', text: ['The provider closed the old access to your balance, and the new one did not arrive here. The same code opens it.'], recovery: 'm16-reopen'};
      case 'closed': return {title: 'Your balance was closed', text: ['The provider closes a balance that is not paid in time. Enter your invitation code to open a new one. It gets a new recovery code, and the old one is of no use any more.',
        ...(got.invoice_issued === false ? [] : ['An invoice may still be open. Do not pay it any more.'])], invitation: 'm16-again',
        after: 'Did you pay into it? Then do not open a new one. Use its recovery code.', recovery: 'm16-closed'};
      case 'identity': {
        const scene = {title: 'Farseed did not connect to this server', copy: true}, contact = `write to the provider: ${settings.contact}.`;
        // Mostly the person came back too late. Only a refused certificate says something about the server.
        const why = got.status?.refused === 'host-certificate-refused' ? [`This server could not prove that it is the one you ordered, so Farseed did not connect to it. If this stays, ${contact}`]
          : ['The time for the first connection is over, so Farseed cannot connect to this server any more. Nothing was set up on it.', `If it happens again although you came back in time, ${contact}`];
        // A dedicated server ends on a later date, so the same one is not ordered in its place.
        if (status.bought?.machine !== name() || status.bought.offer.dedicated) return {...scene, main: ['Delete this server', () => rented.giveUp(name())],
          text: [why[0], 'It is paid from your balance until it is deleted. Delete it and order again.', ...why.slice(1)]};
        return {...scene, main: ['Replace this server', () => replace()], more: [['Only delete it', () => rented.giveUp(name())]],
          text: [why[0], 'It is paid from your balance until it is deleted. Farseed can delete it and order the same one again from your balance.', ...why.slice(1)]};
      }
      case 'pinned': return {title: 'Your server is not saved yet', text: ['The connection worked, but this browser has not saved the server. Try again. If this stays, write to the provider.'],
        main: ['Try again', () => go()], copy: true};
      case 'gone': return {title: 'This server is gone', text: ['The provider deleted it.'], main: ['Choose a new server', choose]};
      case 'order_changed': return {title: 'Check your order again', text: [`Farseed was updated after you approved this order. Nothing is ordered yet. ${kept()}`], main: ['Check the order', reapprove]};
      case 'relay_changed': return {title: 'Check your order again', text: ['Your relay pass changed after you approved this order. Nothing is ordered yet.'], main: ['Check the order', reapprove]};
      case 'relay_replacement_open': return {title: 'Your relay pass is moving', text: ['You started to replace your relay pass. Finish or cancel that first. Nothing is ordered meanwhile.'],
        main: ['Open the relay pass', () => workspace.go('home')], more: [['Try again', () => go()]]};
      case 'relay_refused': {
        const {pass} = got, full = pass.status === 'active' && !(pass.remaining > 0);
        const ended = ['expired', 'revoked', 'none', 'pending'].includes(pass.status);
        // Nothing else is asked while the pass is full or over, and the way on changes with the limit.
        clearTimeout(wake);
        if (got.endpoint && status.contact_until_ms > Date.now()) wake = setTimeout(draw, Math.min(status.contact_until_ms - Date.now() + 200, 0x7fffffff));
        const why = full ? 'Your relay pass has no free place for this server.' : ended ? 'Your relay pass is not active any more.'
          : pass.refused ? 'The relay does not reach this server’s address.' : 'The relay did not answer.';
        return {title: 'The relay does not let us through yet', text: [`${why} ${got.endpoint ? 'Your server is running and paid; only the connection waits.' : 'Nothing is ordered yet.'}`,
          ...(got.endpoint && status.contact_until_ms ? [`This must work before ${clock(status.contact_until_ms)}. After that Farseed cannot connect to this server any more.`] : [])],
          main: full || ended ? ['Renew the relay pass', () => workspace.go('home')] : ['Try again', () => go()], more: full || ended ? [['Try again', () => go()]] : []};
      }
      case 'silent': return {title: 'The provider does not answer', text: ['Farseed cannot read your balance or your order right now.', stays()], main: ['Try again', again()]};
      // The steps of an order that goes on have a screen of their own.
      case 'paying': case 'ordered': case 'contact': return undefined;
      default: return {title: 'Farseed does not know this answer', text: [`The provider answered something that this page cannot show. Try again, or write to the provider: ${settings.contact}.`],
        main: ['Try again', again()], copy: true};
    }
  }
  function drawTrouble(parent, scene, bar, about = details) {
    const box = el(parent, 'section', '', 'step');
    el(box, 'h2', scene.title);
    for (const line of scene.text) el(box, 'p', line);
    if (scene.hint) el(box, 'p', scene.hint, 'hint');
    if (scene.invitation) invitation(box, scene.invitation);
    const second = scene.after ? el(parent, 'section', '', 'step') : box;
    if (scene.after) el(second, 'p', scene.after);
    if (scene.recovery) recoveryField(second, scene.recovery);
    for (const [text, act] of scene.more ?? []) button(box, text, act);
    if (scene.copy) copyButton(box, 'Copy details for the provider', about);
    if (scene.main) button(bar ? el(parent, 'div', '', 'sticky-cta') : box, ...scene.main, {name: bar ? 'primary' : '', off: scene.off});
  }
  function copyButton(parent, text, value) {
    const node = el(parent, 'button', text);
    node.type = 'button';
    const said = el(parent, 'span', '', 'sr-only');
    said.setAttribute('role', 'status');
    node.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(value()); node.textContent = said.textContent = 'Copied'; }
      catch { node.textContent = said.textContent = 'Copy unavailable'; }
    });
  }

  // The sizes, or what stands in their place.
  function drawShop() {
    const settled = !sent();
    const scene = !settled ? undefined : unsaved && !status.account ? {title: 'Your balance was not opened',
      text: ['The page was closed before you saved its code. Nothing was paid, and your invitation code still works. Enter it again.'], invitation: 'm16-unsaved'}
      : status.closed && !pending ? trouble({phase: 'closed', invoice_issued: status.invoice_issued})
      : missing?.phase !== 'not_activated' ? missing && trouble(missing)
      : Number.isSafeInteger(missing.activation_minimum_sats) ? undefined : trouble({phase: 'no_network'});
    const minimum = settled && !scene && missing?.phase === 'not_activated' ? missing.activation_minimum_sats : undefined;
    const shown = settled && !scene && canList() ? cards : [];
    const picked = shown.find(card => card.key === chosen);
    // The other provider's offers stay choosable beside these.
    const others = !otherOpen() && [...id('tau-provider-offer').options].some(option => option.value && !option.disabled);
    document.body.dataset.rental = otherOpen() ? 'only' : picked ? 'chosen' : shown.length ? 'beside' : '';
    const bar = shown.length > 0 && Boolean(picked || !others);
    const text = typeof note === 'string' ? note : '';
    paint(slots.shop, [scene, minimum, note, chosen, bar, settled, listed, empty, others, canList(), Boolean(status.account), shown], () => {
      if (text) el(slots.shop, 'p', text).setAttribute('role', 'status');
      if (!settled) {
        const box = el(slots.shop, 'section', '', 'step');
        el(box, 'h2', `Your order at ${settings.name} is still open`);
        el(box, 'p', 'It is not known yet how it ended, and it may be billing.');
        button(box, 'Show the order', () => { left = false; show(); return go(); });
        return;
      }
      if (scene) return drawTrouble(slots.shop, scene, false);
      if (minimum !== undefined) {
        const box = el(slots.shop, 'section', '', 'step');
        el(box, 'h2', 'Open your balance first');
        el(box, 'p', `${settings.name} shows its servers and prices only after a first payment. It stays in your balance and counts towards your server. It is never paid out.`);
        el(box, 'p', `${sats(minimum)} sats`, 'pay-amount');
        el(box, 'p', 'First payment · you pay the rest when you order', 'pay-meta');
        button(box, `Go to the payment of ${sats(minimum)} sats`, () => { order = undefined; promised = minimum; return !pending && status.recovery_confirmed ? activate() : showCode(); });
        return;
      }
      if (!canList()) return;
      if (status.account) el(slots.shop, 'p').dataset.rentalBalance = '';
      if (!listed) el(slots.shop, 'p', `Loading the servers of ${settings.name}…`, 'hint').setAttribute('role', 'status');
      else if (!shown.length) {
        const box = el(slots.shop, 'section', '', 'step');
        el(box, 'h2', empty === 'unpriced' ? 'The prices could not be read' : others ? `${settings.name} has no server for sale right now` : 'No server is for sale right now');
        el(box, 'p', {sold_out: 'All sizes are sold out. This often changes within hours.', unpriced: 'There are servers for sale. Try again in a moment.'}[empty] ?? 'This can change. Look again later.');
        button(box, 'Look again', load);
      }
      const list = shown.length ? el(slots.shop, 'div', '', 'stack') : undefined;
      list?.setAttribute('role', 'group');
      list?.setAttribute('aria-label', `Servers of ${settings.name}`);
      for (const card of shown) {
        const node = el(list, 'button', '', 'action-card');
        node.type = 'button';
        node.dataset.rentalCard = card.key;
        node.setAttribute('aria-pressed', String(card.key === chosen));
        el(node, 'strong', regionName(card.region));
        el(node, 'span', `${size(card.offer)} · ${system(card.offer.image)}${card.offer.dedicated ? ' · dedicated' : ''}`);
        el(node, 'span', `${sats(card.total)} sats for 30 days`);
        node.addEventListener('click', () => pick(card.key));
      }
      if (shown.length) button(slots.shop, 'Look again', load);
      if (bar) button(el(slots.shop, 'div', '', 'sticky-cta'), 'Continue', () => picked ? review(picked) : void (note = 'Choose a server size first.'), {name: 'primary'});
    });
    // It comes late, so it fills a line that is there already: nothing moves under the finger, and the focus stays.
    const line = slots.shop.querySelector('[data-rental-balance]');
    if (line) line.textContent = counted === visit && money() ? `Balance at ${settings.name}: ${sats(money())} sats` : '\u00a0';
  }
  function pick(key) {
    chosen = key;
    note = '';
    // One choice at a time over both lists.
    const select = id('tau-provider-offer');
    if (key && select.value) {
      select.value = '';
      select.dispatchEvent(new Event('input', {bubbles: true}));
    }
    draw();
    if (key) slots.shop.querySelector('[aria-pressed="true"]')?.focus({preventScroll: true});
  }

  // The address of a relay of one's own is typed in the first provider's form, which is not shown here.
  const relayNote = document.createElement('p');
  relayNote.textContent = 'Your relay must let this phone in. After the order, Farseed shows the entry to add to the relay’s configuration.';
  let relayHome;
  let relayOff;
  function relayField(here) {
    const own = id('tau-provider-relay-field'), access = id('tau-relay-access'), field = id('tau-provider-relay');
    if (here) {
      relayOff ??= field.disabled;
      field.disabled = false;
      relayNote.hidden = id('tau-pass-mode').value !== 'manual';
      if (own.parentElement === access) return;
      relayHome = own.parentElement;
      access.append(relayNote, own);
    } else if (relayHome) {
      relayNote.remove();
      relayHome.append(own);
      relayHome = undefined;
      field.disabled = relayOff;
      relayOff = undefined;
    }
  }

  function drawReview() {
    const {card, minimum} = order;
    const {offer} = card;
    const paid = relay.paid();
    const known = money();
    const first = firstPayment();
    const otherLine = otherOpen() ? `Your order for ${report.procurement.machine ?? 'a server'} at the other provider is still open. It may be billing.` : '';
    const text = typeof note === 'string' ? note : '';
    paint(slots.review, [card, minimum, first, known, paid, relay.cost(), otherLine, text], () => {
      if (text) el(slots.review, 'p', text).setAttribute('role', 'status');
      if (otherLine) el(slots.review, 'p', otherLine, 'step');
      const box = el(slots.review, 'section', '', 'step'), list = el(box, 'dl');
      for (const [term, value] of [
        ['Server', `${regionName(card.region)} · ${system(offer.image)}`],
        ['Specs', `${size(offer, 'memory')}${offer.size?.cpus && offer.size.cpus_shared ? ' (shared CPUs)' : ''}${offer.dedicated ? ' (a dedicated server, all yours)' : ''}`],
        ['Price', `At most ${sats(card.total)} sats for 30 days of server${relay.cost()}`],
      ]) { el(list, 'dt', term); el(list, 'dd', value); }
      if (offer.dedicated) el(box, 'p', 'This is one real machine. It usually takes 20 to 45 minutes until it is ready, sometimes longer.');
      if (offer.dedicated) el(box, 'p', 'Farseed must make its first connection within 2 hours after it sends the order. It sends the order as soon as your balance is enough. Come back well before that, unlock your vault and keep the page open until the connection is made. If there is no connection by then, Farseed can never use this server: you can only delete it, and the time until then is paid.');
      if (minimum) el(box, 'p', `You pay ${sats(minimum)} sats, the smallest first payment. The rest stays in your balance.`);
      else if (first) el(box, 'p', `The smallest payment that opens your balance is ${sats(first)} sats. This order needs at least that.`);
      else if (known >= card.total) el(box, 'p', `Your balance has ${sats(known)} sats, so there is nothing to pay now.`);
      else if (known) el(box, 'p', `Your balance has ${sats(known)} sats. You pay only what is missing.`);
      const rule = el(box, 'p', `You pay into your balance at ${settings.name}, and the server is paid from it. `);
      el(rule, 'b', 'The balance is never paid out.');
      rule.append(' What is left over stays there for more time or another server.');
      const {traffic_bound: bound} = offer;
      if (bound?.limit_bytes) el(box, 'p', `If the server sends more than ${bytes(bound.limit_bytes)} in one calendar month, the provider deletes it with everything on it.`);
      else if (bound?.throttled_no_overage_gb) el(box, 'p', `After ${sats(bound.throttled_no_overage_gb)} GB in a month the provider slows the server’s connection down. It costs nothing extra.`);
      else if (bound === 'unknown') el(box, 'p', 'This offer has a traffic limit that Farseed cannot read. Look it up in the provider’s terms first.');
      if (paid) el(box, 'p', 'Ordering registers this server’s address with the relay. It takes one of the places of your relay pass.');
    });
    paint(slots.approval, [card.key, card.total, offer], () => {
      const form = el(slots.approval, 'form');
      const label = el(el(form, 'p'), 'label', 'Machine name ');
      const field = el(label, 'input');
      field.id = 'm16-machine';
      field.required = true;
      field.maxLength = 64;
      field.pattern = '[A-Za-z0-9][A-Za-z0-9_\\-]*';
      field.title = 'Letters, digits, - and _. It starts with a letter or a digit.';
      field.autocomplete = 'off';
      field.spellcheck = false;
      field.setAttribute('autocapitalize', 'none');
      field.addEventListener('input', () => { nameTyped = true; order.machine = field.value; });
      el(form, 'small', 'Letters, digits, - and _', 'hint');
      for (const [name, words] of [
        ['m16-approve-charge', `I approve buying this server for at most ${sats(card.total)} sats: its size, place, system and time as shown above.`],
        // The words of the other order's approval: both allow the same access.
        ['m16-approve-access', id('tau-provider-approve-access').parentElement.textContent],
      ]) {
        const label = el(el(form, 'p'), 'label'), box = el(label, 'input');
        box.type = 'checkbox';
        box.id = name;
        box.required = true;
        label.append(words);
      }
      const fold = el(form, 'details');
      el(fold, 'summary', 'Read terms & limits');
      const source = el(fold, 'p', `Provider: ${settings.name} · `);
      const link = el(source, 'a', 'Its terms');
      link.href = settings.terms;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      for (const line of [
        'The provider charges for the time the server exists, at the bitcoin price of that moment. So the paid time can end somewhat earlier or later than 30 days. Switching the server off does not save money.',
        'When the paid time is over, the provider switches the server off and keeps it for a short time. Then it deletes the server and its disk.',
        'If the provider has no bitcoin price for a long time, it deletes the server, even with time left. Its terms say how long.',
      ]) el(fold, 'p', line);
      const submit = el(el(form, 'div', '', 'sticky-cta'), 'button', '', 'primary');
      submit.id = 'm16-order-button';
      submit.type = 'submit';
      // Without its relay pass the button leads there first, also with nothing ticked.
      submit.addEventListener('click', event => { if (relay.goBuy()) event.preventDefault(); });
      form.addEventListener('submit', event => {
        event.preventDefault();
        if (!submit.disabled) press(approve);
      });
    });
    const field = id('m16-machine');
    if (document.activeElement !== field || !nameTyped) field.value = order.machine;
    relay.show();
  }
  // The order button says what the order waits for: the relay pass comes first, as in the other order.
  function holdChanged() {
    const submit = id('m16-order-button');
    if (!submit || !order || !mine) return;
    const {held, wait, first} = relay.hold();
    submit.disabled = busy || held || Boolean(wait);
    submit.textContent = busy ? 'Saving your approval…' : wait || (first ? 'Buy the relay pass first' : money() >= order.card.total ? 'Order server' : 'Approve and pay');
  }

  function drawOrder() {
    const parent = slots.order;
    let title = payTitle;
    if (step === 'code') {
      title = pending ? 'Save this code before you pay' : 'Keep the code of your balance';
      const weak = weakPassphrase();
      paint(parent, ['code', Boolean(code), weak, note], () => {
        if (note) el(parent, 'p', note).setAttribute('role', 'alert');
        el(parent, 'p', pending ? 'It opens your balance on another phone, or here if this browser loses its data.' : 'You opened this balance with its recovery code. Keep that code: it opens the balance on another phone, or here if this browser loses its data.');
        if (pending) {
          const box = el(parent, 'section', '', 'step');
          const shown = el(box, 'p', code, 'recovery-code');
          shown.id = 'm16-recovery';
          copyButton(box, 'Copy', () => code ?? '');
          el(el(parent, 'p'), 'b', 'It is shown only this once. Farseed does not keep it, and your 12 words do not replace it.');
        }
        el(parent, 'p', 'If you lose both this code and the data in this browser, the balance is lost and nobody can open it again.');
        if (pending) el(parent, 'p', 'If you leave this page before saving, enter your invitation code again. It works until your first payment.', 'hint');
        keepButton(parent, () => el(parent, 'div', '', 'sticky-cta'), pending ? 'I saved it. Go to payment' : 'I have it. Go on', codeSaved);
      });
      return title;
    }
    const sort = answer ? kind(answer) : 'waiting';
    const invoice = sort === 'paying' && answer.deposit.lightning.invoice;
    if (invoice) {
      const {deposit} = answer, first = firstPayment();
      clearTimeout(wake);
      wake = setTimeout(draw, Math.min(Math.max(Date.parse(deposit.expires_at) - Date.now(), 0) + 200, 0x7fffffff));
      paint(parent, ['pay', deposit.id, invoice, first, promised], () => {
        const box = el(parent, 'section', '', 'step');
        el(box, 'p', `${sats(deposit.requested_sats)} sats`, 'pay-amount');
        el(box, 'p', `Into your balance at ${settings.name}`, 'pay-meta');
        if (activating && promised < deposit.requested_sats) el(box, 'p', `The provider now asks for more than the ${sats(promised)} sats shown before.`);
        else if (first && first <= deposit.requested_sats) el(box, 'p', `The smallest first payment here is ${sats(first)} sats.`);
        showInvoice(box, invoice, Date.parse(deposit.expires_at) / 1000, deposit.requested_sats);
        if (!activating) button(el(box, 'div'), 'Change order', choose);
        el(parent, 'p', activating ? 'When the payment arrives, Farseed shows you the servers and their prices.'
          : 'When the payment arrives, Farseed orders your server by itself. Come back here after you pay and unlock your vault: the first connection to the server has a time limit.');
        if (deposit.requested_sats > status.approval?.max_commitment_sats) el(parent, 'p', 'What your server does not need stays in your balance.');
        el(parent, 'p', 'Money in the balance is never paid out. It pays for servers here.', 'hint');
      });
      return title;
    }
    const scene = answer && trouble(answer);
    if (scene) {
      paint(parent, [scene, note], () => drawTrouble(parent, scene, true));
      if (activating || ['invoice_expired', 'invoice_missing', 'invoice_large', 'minimum'].includes(sort)) return payTitle;
      return ['identity', 'pinned'].includes(sort) || ['operation', 'first_contact'].includes(status.phase) ? name() ?? 'Your server' : 'Your order';
    }
    title = 'Your server is on its way';
    const all = [...(status.last_invoice?.credited_sats > 0 ? ['Payment arrived'] : []), 'Server ordered', 'Server is starting', 'Secure connection', 'Your tools'];
    const now = sort === 'ordered' || (sort === 'waiting' && status.phase === 'operation') ? 'Server is starting'
      : sort === 'contact' || sort === 'pinned' || (sort === 'waiting' && status.phase === 'first_contact') ? 'Secure connection' : 'Server ordered';
    const late = sort === 'contact' && Boolean(answer.status);
    const asking = sort === 'waiting' && !['operation', 'first_contact', 'unknown'].includes(status.phase);
    if (asking) title = payTitle;
    const dedicated = status.approval?.offer.dedicated, contact = now === 'Secure connection', limit = until();
    paint(parent, ['steps', all, now, late, asking, dedicated, limit], () => {
      if (asking) { el(parent, 'p', 'Asking the provider…', 'step').setAttribute('role', 'status'); return; }
      const list = el(el(parent, 'section', '', 'step'), 'ul', '', 'progress-list');
      for (const text of all) {
        const row = el(list, 'li'), at = all.indexOf(text), current = all.indexOf(now);
        el(row, 'span', text);
        if (at > current) continue;
        const pill = el(row, 'span', at < current ? 'Done' : 'Now', 'pill');
        pill.dataset.tone = at < current ? 'ok' : 'rec';
      }
      if (late) el(parent, 'p', 'The server does not answer yet. Farseed keeps trying.', 'hint');
      if (dedicated) el(parent, 'p', 'A dedicated server usually takes 20 to 45 minutes, sometimes longer.');
      el(parent, 'p', contact ? 'Keep this page open until the connection is made.'
        : !tooLate() ? ['You can close this page.', ...limit].join(' ')
        // Whether an order without an answer made a server is not known yet.
        : status.phase === 'operation' ? `The time for the first connection ended at ${clock(status.contact_until_ms)}. The provider is still preparing this server, but Farseed cannot connect to it any more. When it arrives, you can delete it here.`
        : 'You can close this page.');
    });
    return title;
  }

  // The page of a server that is paid from the balance.
  const rented = createRented({ask, background, readStatus, recoveryField, unkept, drawKeep, el, button, copyButton, paint, slots, workspace, showInvoice, kind, trouble, drawTrouble,
    quiet: () => Math.max(0, quiet - Date.now()), said: () => note, waiting: got => Boolean(got) && retryAt(got) > Date.now(),
    settings: () => settings, vault: () => ({ready, report, status}), relay, sats, bytes, clock});

  const payTitle = 'Pay for your server';
  // The server lists show these words too. An answer of the provider comes without a new report of the vault.
  let labels = '[null]';
  function drawLabels() {
    const now = JSON.stringify([status.without_server, ...(status.machines ?? []).map(server => server.machine), ...status.gone ?? []].map(name => [name, rented.label(name)]));
    if (!ready || labels === now) return;
    labels = now;
    workspace.render();
  }
  function draw() {
    if (!settings) return;
    const view = workspace.view();
    // Leaving the page with the code on it ends its one showing.
    if (step === 'code' && view !== 'rent-pay') {
      if (pending) forget();
      else step = undefined;
    }
    const screen = !ready ? '' : view === 'rent-server' ? 'shop' : view === 'rent-confirm' && mine && order ? 'review'
      : view === 'rent-pay' && mine && (step || answer || isOpen() || busy) ? 'order' : '';
    // A choice made in the other list ends the one made here.
    if (screen === 'shop' && chosen && id('tau-provider-offer').value) chosen = undefined;
    for (const slot of ['shop', 'review', 'approval', 'order']) {
      const on = screen === slot || (slot === 'approval' && screen === 'review');
      if (slot === 'shop' && on && slots.shop.hidden) {
        due = true;
        visit++;
        if (Date.now() - listedAt > LIST_FRESH_MS && quiet < Date.now()) listed = false;
      }
      slots[slot].hidden = !on;
      if (!on && painted.has(slots[slot])) { painted.delete(slots[slot]); slots[slot].replaceChildren(); }
    }
    let title = payTitle;
    if (screen === 'shop') {
      drawShop();
      if (canList() && !listed && !sent() && !busy && !stale && !document.hidden) {
        due = false;
        visit++;
        if (quiet > Date.now()) {
          missing = {phase: 'rate_limited', retry_at_ms: quiet};
          listed = true;
          return draw();
        }
        // The sizes do not wait for the balance.
        press(async () => { await load(); readBalance(); });
      } else if (due && listed && !sent() && !stale && !document.hidden) {
        due = false;
        readBalance();
      }
    } else {
      document.body.dataset.rental = screen;
      if (screen === 'review') drawReview();
      if (screen === 'order') title = drawOrder();
    }
    relayField(screen === 'review');
    // A relay of one's own lets the phone in only after its operator added the entry with this server's address.
    const waits = screen === 'order' && kind(answer ?? {}) === 'contact' && answer.status && answer.endpoint.profile !== 'paid-v2';
    slots.entry.hidden = !waits;
    workspace.relayAccess(waits ? `${answer.endpoint.host}:${answer.endpoint.port}` : undefined, slots.entry);
    if (id('rent-pay-title').textContent !== title) id('rent-pay-title').textContent = title;
    rented.draw();
    const only = (key, on, words, build) => {
      slots[key].hidden = !on;
      if (on) paint(slots[key], words, () => build(slots[key]));
      else if (painted.delete(slots[key])) slots[key].replaceChildren();
    };
    const without = ready && Boolean(status.phase) && !(pending || unsaved || status.account);
    // The one trace for a person without a code: a field in the fold that is there today.
    only('fold', without && view === 'rent-server', [note?.['m16-fold'], note?.['m16-old']], slot => {
      invitation(slot, 'm16-fold');
      const had = el(slot, 'details');
      had.open = Boolean(note?.['m16-old']);
      el(had, 'summary', `Open a balance you already have at ${settings.name}`);
      recoveryField(had, 'm16-old');
    });
    only('look', ready && view === 'rent-pay' && !mine && otherOpen() && Boolean(pending || status.account), [],
      slot => button(slot, `Look at the servers of ${settings.name}`, choose));
    // A restored vault rents nothing, so its field for the old balance is on Home: first as a question, then in the settings.
    const old = ready && view === 'home' && Boolean(report.restored);
    only('restored', old && (unkept() || asksOld && without), [unkept(), unkept() && money(), weakPassphrase(), note], unkept() ? drawKeep : drawOld);
    only('reopen', old && without && !asksOld, [note], drawOld);
    // The other provider's review names an order here that may cost money.
    slots.other.hidden = !(ready && view === 'rent-confirm' && !mine && running());
    if (!slots.other.hidden) slots.other.textContent = `Your order for ${name() ?? 'a server'} at ${settings.name} is still open. It may be billing.`;
    // Last, when every part is drawn: what cannot be pressed now.
    for (const node of document.querySelectorAll('[data-rental-part] button')) if ('off' in node.dataset) node.disabled = busy || node.dataset.off === 'yes';
    holdChanged();
    drawLabels();
  }

  return {
    // The settings name a provider: its places on the page are made now, and not before.
    configure(value) {
      if (settings || !value) return;
      settings = value;
      const add = (key, side, target, tag = 'div') => {
        slots[key] = document.createElement(tag);
        slots[key].id = `m16-${key}`;
        slots[key].hidden = true;
        slots[key].dataset.rentalPart = key;
        (typeof target === 'string' ? id(target) : target)[side](slots[key]);
      };
      add('shop', 'before', 'tau-provider-selection-form');
      add('other', 'before', 'tau-provider-selection-view', 'p');
      slots.other.className = 'step';
      add('review', 'before', 'tau-relay-access');
      add('approval', 'after', 'tau-relay-access');
      add('order', 'prepend', 'm4-purchase-controls');
      slots.order.setAttribute('aria-live', 'polite');
      add('entry', 'after', 'm4-purchase-controls');
      add('look', 'after', 'm4-purchase-controls');
      add('restored', 'after', 'm10-restored-note');
      add('reopen', 'append', 'm4-vault-options');
      add('server', 'after', 'm2-machine-summary');
      add('job', 'after', 'rented-server-title');
      add('fold', 'after', id('tau-step-machine-fold').querySelector('summary'));
      // A choice in the other provider's list ends the one made here.
      id('tau-provider-offer').addEventListener('input', () => { if (ready) draw(); });
      // The review names what the chosen relay costs and takes.
      for (const name of ['tau-pass-mode', 'tau-provider-relay']) id(name).addEventListener('change', () => { if (ready) draw(); });
      if (ready) {
        stale = false;
        refresh();
      }
    },
    sync(store, ceremony) {
      report = store;
      if (store.state === 'none') absent = true;
      else if (store.state === 'unlocked') {
        if (absent) asksOld = Boolean(store.restored);
        absent = false;
      }
      const now = store.state === 'unlocked' && !ceremony && !resting();
      if (store.state !== 'unlocked' && ready) {
        drop();
        // A lock forgets everything here but the fact that a new balance was not saved.
        unsaved ||= Boolean(pending);
        status = {};
        cards = [];
        pending = code = step = order = answer = balance = missing = chosen = retry = undefined;
        listed = activating = mine = left = busy = landed = false;
        free = {at: 0};
        registered = {};
        note = '';
        // The relay entry belongs to the connect page. It goes back before its place here is emptied.
        workspace.relayAccess();
        for (const slot of Object.values(slots)) { slot.hidden = true; slot.replaceChildren(); }
        painted.clear();
        rented.forget();
      }
      ready = now || (ready && store.state === 'unlocked');
      if (settings && now && stale && !document.hidden) {
        stale = false;
        refresh();
      }
    },
    draw,
    drop,
    receive,
    holdChanged,
    label: name => rented.label(name),
    // The name of an order that ended with nothing bought.
    withoutServer: name => status.without_server === name,
    // Whether the renting screens show this provider's order now, the server of an open one, and whether
    // renting leads back to it: not after a choice to look for another server.
    active: () => mine,
    open: () => (running() ? name() ?? '' : undefined),
    waits: isOpen,
    use(value) {
      mine = value;
      if (!value) return;
      left = false;
      again(0);
    },
    reviewing: () => mine && Boolean(order) && workspace.view() === 'rent-confirm',
    // Before a relay pass is sold for this order: is the size still for sale as it is shown?
    async stillForSale() {
      const {card} = order, reviewed = order;
      await load();
      // The person may have chosen another server meanwhile.
      if (order !== reviewed) return false;
      const now = cards.find(item => item.key === card.key);
      if (now) order = {...order, card: now};
      draw();
      return Boolean(now) && JSON.stringify([now.offer.size, now.offer.image]) === JSON.stringify([card.offer.size, card.offer.image]) && now.total <= card.total;
    },
  };
}
