// Scenarios of check-m5-flows for the provider with a prepaid balance. The stand-in worker answers as
// the real one does (`Action` in src/poc/provisioning/browser/provisiond.rs); no provider is asked.
export const rentalSettings = {provider_origin: 'https://machines.example', relay_url: 'wss://relay.example/',
  chat_endpoint: 'https://ai.example/v1/chat/completions', model: 'example-model', topup_sat: 1000,
  provisiond_origin: 'https://balance.example', provisiond_name: 'Example Cloud', provisiond_terms: 'https://balance.example/terms',
  provisiond_contact: 'help@balance.example', provisiond_account: 'lab'};
const without = field => Object.fromEntries(Object.entries(rentalSettings).filter(([name]) => name !== field));

// Serialized into the page, beside the flow kit.
export function rentalKit({q, check, message, posted, settled, base, send, screen, visible}) {
  const offer = (id, cpus, memory_gb, disk_gb, more = {}) => ({id, name: id, regions: ['nbg1'], provider_account: 'lab', image: 'ubuntu-26.04', architecture: 'x86_64',
    currency: 'EUR', recurring_price: {amount_sats: cpus * 5000, period: 'month'}, setup_fee_sats: 0, first_unit_sats: 10, billing_unit_seconds: 3600, min_runway_seconds: 3600,
    traffic_bound: {limit_bytes: 20e12}, sold_out: false, size: {cpus, cpus_shared: true, memory_gb, disk_gb}, ...more});
  const invoice = (more = {}) => ({phase: 'funding', approved_deposit_sats: 11000, deposit: {id: 'd1', requested_sats: 11000, credited_sats: 0, expired: false, gate: null,
    expires_at: new Date(Date.now() + 1800000).toISOString(), lightning: {invoice: `lnbc${(more.requested_sats ?? 11000) * 10}n1synthetic`, cancelled: false}, ...more}});
  const endpoint = {machine: 'server-1', relay: 'wss://relay.example/', profile: 'paid-v2', host: '192.0.2.10', port: 22, user: 'root', pin: ''};
  const world = {
    offers: [offer('large', 4, 8, 80), offer('small', 2, 4, 40)],
    balance: {available_sats: 0, balance_sats: 0, committed_sats: 0},
    status: {phase: 'no_account', approval: null, machines: [], account: false, closed: false, invoice_issued: false, recovery_confirmed: false, last_invoice: null, open_lost_order: null},
    pass: {status: 'active', remaining: 3, expires: Math.floor(Date.now() / 1000) + 90 * 86400},
    record: {status: 'recorded'},
    advance: invoice(),
  };
  const answers = {
    // As the engine does, it leaves out what only an order has while there is none.
    status: () => {
      const {approval, open_lost_order, machines, ...rest} = world.status, order = Boolean(approval || machines.length || !['no_account', 'enrolled', 'funding', 'closed'].includes(rest.phase));
      return {...rest, ...(rest.phase !== 'no_account' && {machines}), ...(order && {approval, open_lost_order})};
    },
    enrol: () => { world.status = {...world.status, enrollment_id: 'e1'}; return {enrollment_id: 'e1'}; },
    show_recovery: () => ({enrollment_id: 'e1', recovery: 'pvd_r_' + 'f'.repeat(64)}),
    confirm_recovery_saved: () => { world.status = {...world.status, enrollment_id: undefined, phase: 'enrolled', account: true, recovery_confirmed: true}; return {confirmed: true}; },
    read: ({request}) => (request.read === 'offers' ? world.missing ?? {offers: world.offers} : world.balance),
    quote: ({offer, headroom_sats}) => ({expected_sats: offer.recurring_price.amount_sats, maximum_sats: offer.recurring_price.amount_sats + headroom_sats}),
    approve: ({plan}) => { world.status = {...world.status, phase: 'approved', approval: {...plan, deposit_sats: plan.max_commitment_sats}}; return {phase: 'approved', deposit_sats: plan.max_commitment_sats}; },
    dispose_order: () => { world.status = {...world.status, phase: 'order_disposed', approval: null}; return {phase: 'order_disposed', outcome: 'unknown'}; },
    advance: ask => (typeof world.advance === 'function' ? world.advance(ask) : world.advance),
    activate: () => world.advance,
  };
  // A saved server of this provider, as the worker reads it.
  const day = 86400000, iso = at => new Date(at).toISOString();
  const running = (more = {}, server = {}) => ({phase: server.state ?? 'running', machine: {id: 'v1', state: 'running', public_ips: ['192.0.2.10'], region: 'nbg1', committed_sats: 700,
    runway_until: iso(Date.now() + 20 * day), grace: null, end_reason: null, traffic: {limit_bytes: 20e12, used_bytes: 1.5e12, observed_at: iso(Date.now())}, ...server},
  machine_read_at_ms: Date.now(), balance: {available_sats: 4000}, deletion: null, extension: null, account_suspended: null, provider_halted: null,
  offer: offer('small', 2, 4, 40), standing_modes: [], ...more});
  Object.assign(answers, {
    machine_status: () => (typeof world.machine === 'function' ? world.machine() : world.machine ?? running()),
    extension_price: () => world.price ?? {phase: 'extension_price', price_sats: 10000},
    approve_extension: ({approval}) => ({phase: 'extension_approved', extension_key: 'x1', approval}),
    advance_extension: ask => (typeof world.more === 'function' ? world.more(ask) : world.more ?? invoice({id: 'd2', requested_sats: 7000})),
    dispose_extension: () => { world.machine = running(); return {phase: 'extension_disposed'}; },
    delete: () => { world.machine = running({phase: 'deletion_accepted', deletion: {phase: 'deletion_accepted'}}); return {phase: 'deletion_accepted'}; },
    dispose_delete: () => ({phase: 'deletion_disposed', outcome: 'unknown'}),
  });
  const asks = action => posted().map(item => item.request?.provisiond?.ask).filter(ask => ask && (!action || ask.action === action));
  let read = 0;
  // Answers everything the page asks, until it is quiet.
  const serve = async () => {
    for (let quiet = 0; quiet < 3; quiet++) {
      while (read < posted().length) {
        const {request} = posted()[read++];
        if (request?.provisiond) {
          check(request.provisiond.origin === 'https://balance.example', 'the settings’ provider is asked');
          const {ask} = request.provisiond, reply = (world.answers?.[ask.action] ?? answers[ask.action])(ask);
          if (reply) message({provisiond: {request: request.provisiond.request, ...structuredClone(reply)}});
          quiet = 0;
        } else if (request?.relay_pass) {
          message({relay_pass: {id: request.relay_pass.id, generation: '1', value: request.relay_pass.request.op === 'record' ? world.record : world.pass}});
          quiet = 0;
        }
      }
      await settled();
    }
    // Every control of this provider has a name of its own for a screen reader and is reached by keyboard.
    for (const node of document.querySelectorAll('[data-rental-part] :is(button, a, input, select)')) {
      if (visible(node)) check((node.labels?.[0] ?? node).textContent.trim() && node.tabIndex === 0, `a nameless control: ${node.outerHTML}`);
    }
  };
  let last;
  const bought = new Set();
  // As the vault does, the report has a row for each server that was approved, also once it is gone, and names no list of saved servers when there is none.
  const report = (more = {}) => {
    for (const order of [world.status.approval, ...world.status.machines]) if (order) bought.add(order.machine);
    last = {...base(), provider_configuration: {recorded: true, paid_relay: 'wss://relay.example/', paid_relay_index: 0},
      setup: [...bought].map(machine => ({...setup[0], entry: {...setup[0].entry, machine}})), ...more};
    if (!last.poc_targets?.length) delete last.poc_targets;
    return last;
  };
  // The settings have arrived, and the vault opens.
  const open = async (more = {}) => {
    await settled();
    message({deployment_ready: true});
    send(report(more));
    await serve();
  };
  // Runs what the page put off, at its time: its next question about an order.
  const later = async () => {
    const due = window.putOff.splice(0), clock = Date.now, ahead = Math.max(0, ...due.map(({ms}) => ms));
    Date.now = () => clock() + ahead;
    for (const {run} of due) run();
    await serve();
  };
  const account = (more = {}) => { world.status = {...world.status, phase: 'enrolled', account: true, recovery_confirmed: true, ...more}; };
  const seen = () => q('main').innerText;
  const says = (text, label) => check(seen().includes(text), `${label ?? screen()}: “${text}” is missing in: ${seen().replace(/\n+/g, ' | ')}`);
  const cards = () => [...document.querySelectorAll('[data-rental-card]')].filter(visible);
  const press = async text => {
    const button = [...document.querySelectorAll('button')].find(node => visible(node) && node.textContent === text);
    check(button && !button.disabled, `no button “${text}” in: ${seen()}`);
    button.focus();
    button.click();
    await serve();
  };
  const tick = () => { for (const name of ['charge', 'access']) q('#m16-approve-' + name).checked = true; };
  // From the sizes to the payment, for a saved balance.
  const orderSmall = async () => {
    q('#m2-new').click();
    await serve();
    cards()[0].click();
    await press('Continue');
    tick();
    await press('Approve and pay');
  };
  // The page comes back from another app: it reads the saved order again and asks about it.
  const comeBack = async (advance, status = {}) => {
    world.status = {...world.status, ...status};
    world.advance = advance;
    hide(true);
    hide(false);
    send(report());
    await serve();
  };
  const hide = hidden => {
    Object.defineProperty(document, 'hidden', {configurable: true, value: hidden});
    Object.defineProperty(document, 'visibilityState', {configurable: true, value: hidden ? 'hidden' : 'visible'});
    document.dispatchEvent(new Event('visibilitychange'));
  };
  const setup = [{entry: {machine: 'server-1', vendor: 'provisiond', product: 'small', region: 'nbg1', cost: {amount: 10000, unit: 'sat', period: {billing: {count: 1, interval: 'month'}}}},
    family: 'f', index: 0, class: 'multi-tenant', class_provenance: 'harness_default'}];
  const owned = more => {
    world.balance = {available_sats: 4000};
    account({phase: 'first_contact', machines: [{machine: 'server-1', vendor_id: 'v1'}], last_invoice: {id: 'd1', requested_sats: 11000, credited_sats: 11000}});
    return {setup, poc_targets: [{...endpoint, pin: 'SHA256:' + 'A'.repeat(43),
      latest_work: {verdict: 'Delivered (user-tested).'}}], ...more};
  };
  // Opens the server's page anew: the provider is read again.
  const openServer = async view => {
    world.machine = view;
    hide(true);
    hide(false);
    send(last);
    await serve();
    if (document.body.dataset.screen !== 'machine-detail') workspace.showServer('server-1');
    await serve();
    // With an open session the server opens on its work.
    if (document.body.dataset.screen === 'installing') { q('#m4-back').click(); await serve(); }
  };
  const unpinned = {standing_modes: [{mode: 'no_artifact_pin', label: 'An installation with no artifact pin'}]};
  // Two rented servers, and answers that are held back until the person has gone on.
  const twoServers = async () => {
    const {setup: [row], poc_targets: [target]} = owned(), names = ['server-1', 'server-2'], reads = {};
    account({phase: 'first_contact', machines: names.map((machine, at) => ({machine, vendor_id: `v${at + 1}`}))});
    const machine_status = ({machine}) => (reads[machine] ?? running)({}, {id: `v${machine.at(-1)}`});
    const all = () => report({setup: names.map(machine => ({...row, entry: {...row.entry, machine}})), poc_targets: names.map(machine => ({...target, machine}))});
    world.answers = {machine_status};
    await open(all());
    const click = async text => {
      [...document.querySelectorAll('[data-rental-part] button')].filter(node => visible(node) && node.textContent === text).at(-1).click();
      await serve();
    };
    return {all, reads, click,
      hold: action => { world.answers = {machine_status, [action]: () => undefined}; },
      release: async (action, reply) => {
        const {request} = posted().map(item => item.request?.provisiond).filter(item => item?.ask.action === action).at(-1);
        world.answers = {machine_status};
        message({provisiond: {request, ...reply}});
        await serve();
      },
      show: async (name, from = 'home') => { if (from) workspace.go(from); await serve(); workspace.showServer(name); await serve(); },
      deletion: async () => {
        for (const fold of document.querySelectorAll('#m16-server details')) fold.open = true;
        await press('Delete server');
        q('#m16-delete').click();
      }};
  };
  return {running, owned, unpinned, twoServers, openServer, iso, day, offer, invoice, endpoint, world, asks, serve, report, open, later, account, seen, says, cards, press, tick, orderSmall, hide, comeBack};
}

// Without a complete set of settings the page is as it was: nothing drawn, nothing asked.
async function rentalUnset({q, open, tap, expect, check, serve, asks, order, message, send}) {
  await open();
  tap('#m2-new');
  await serve();
  expect('rent-server', 'renting without the second provider');
  send(order().review);
  await serve();
  q('#tau-step-machine-fold').open = true;
  check(!document.querySelector('[data-rental-part]') && document.body.dataset.rental === undefined, 'nothing of it is on the page');
  check(!/Example Cloud|invitation/i.test(document.body.textContent), 'no word of it is on the page');
  message({provisiond: {request: 'x', offers: []}});
  check(asks().length === 0, 'nothing is asked');
}

export const rentalScenarios = {
  rentalNoSettings: rentalUnset,
  rentalOriginOnly: rentalUnset,
  rentalIncomplete: rentalUnset,
  rentalUnusable: rentalUnset,

  // Sizes sell out and come back within minutes: the list is read again on a press, and when it is old and entered again.
  async rentalStock({q, tap, open, account, expect, check, serve, asks, says, cards, press, world, seen}) {
    account();
    await open();
    tap('#m2-new');
    await serve();
    const both = world.offers, reads = () => asks('read').filter(ask => ask.request.read === 'offers').length, clock = Date.now;
    const names = () => cards().map(card => JSON.parse(card.dataset.rentalCard)[0]).join(), chosen = () => q('[data-rental-card][aria-pressed="true"]')?.dataset.rentalCard;
    try {
      check(names() === 'small,large' && reads() === 1, 'the sizes, read once');
      tap(cards()[1]);
      await serve();
      world.offers = [{...both[0], image: 'debian-13'}];
      await press('Look again');
      check(names() === 'large' && chosen()?.includes('large'), 'the other size is gone, the choice stays');
      check(seen().includes('Debian') && !seen().includes('Ubuntu'), 'the new system is named');
      world.offers = [both[1]];
      await press('Look again');
      check(names() === 'small' && !chosen(), 'the choice has sold out');
      says('This size is not for sale right now.');
      // No answer, or no price, does not say that a size has sold out.
      const silent = async (words, button, change) => {
        tap(cards()[0]);
        await serve();
        Object.assign(world, change);
        await press('Look again');
        says(words);
        check(!seen().includes('This size is not for sale'), 'nothing is said about the size');
        Object.assign(world, {missing: undefined, answers: undefined});
        await press(button);
        check(names() === 'small,large', 'the list is back');
      };
      world.offers = both;
      await press('Look again');
      check(names() === 'small,large' && !seen().includes('This size is not for sale'), 'the size is back');
      await silent('The provider does not answer', 'Try again', {missing: {phase: 'no_network'}});
      await silent('The prices could not be read', 'Look again', {answers: {quote: () => ({error: 'timeout'})}});
      // The list is entered again: soon after, and when it is old.
      const again = async () => {
        tap('#m4-back');
        await serve();
        expect('home', 'the list is left');
        const before = reads();
        tap('#m2-new');
        await serve();
        return reads() - before;
      };
      check(await again() === 0, 'a fresh list is not read again');
      Date.now = () => clock() + 61000;
      check(await again() === 1 && names() === 'small,large', 'an old list is read again');
      tap(cards()[0]);
      await serve();
      Date.now = () => clock() + 122000;
      world.offers = [both[0]];
      check(await again() === 1 && !chosen(), 'the choice sold out meanwhile');
      says('This size is not for sale right now.');
      // What the review shows comes from the newest answer.
      tap(cards()[0]);
      await serve();
      world.offers = [{...both[0], traffic_bound: {limit_bytes: 1e12}}];
      await press('Look again');
      await press('Continue');
      says('If the server sends more than 1 TB');
    } finally { Date.now = clock; }
  },

  // The way of a first rental: code, size, review, recovery code, payment, order, relay, first contact, setup.
  async rentalFirst({q, open, tap, expect, check, serve, asks, says, cards, press, later, world, tick, invoice, endpoint, report, send, message, posted, visible, shot, seen, settled}) {
    await open();
    expect('home', 'a new vault');
    check(asks().every(ask => ask.action === 'status'), 'no question to the provider before a code');
    tap('#m2-new');
    await serve();
    check(cards().length === 0 && !q('#tau-step-machine-fold').open, 'without a code there is one closed trace');
    q('#tau-step-machine-fold').open = true;
    world.answers = {enrol: () => ({phase: 'invitation_refused'})};
    q('#m16-fold-code').value = 'wrong';
    await press('Use code');
    says('This code is not valid or was already used.');
    check(q('#m16-fold-code').value === 'wrong', 'the typed code stays for a correction');
    expect('rent-server', 'a refused code');
    await shot('B1');
    world.answers = undefined;
    q('#m16-fold-code').value = 'invitation-1';
    await press('Use code');
    expect('rent-server', 'the sizes');
    check(cards().map(card => card.innerText.replace(/\n+/g, ' | ')).join(' / ')
      === 'Nuremberg, Germany | 2 CPUs · 4 GB RAM · 40 GB disk · Ubuntu 26.04 | 11,000 sats for 30 days / Nuremberg, Germany | 4 CPUs · 8 GB RAM · 80 GB disk · Ubuntu 26.04 | 21,000 sats for 30 days', `the cheapest first: ${cards().map(card => card.innerText).join(' / ')}`);
    check(cards().every(card => card.getAttribute('aria-pressed') === 'false'), 'nothing is chosen in advance');
    await press('Continue');
    says('Choose a server size first.');
    tap(cards()[0]);
    check(document.activeElement === cards()[0] && cards()[0].getAttribute('aria-pressed') === 'true', 'the chosen card keeps the focus');
    expect('rent-server', 'a size is chosen');
    await shot('A1');
    await press('Continue');
    expect('rent-confirm', 'the review');
    for (const text of ['At most 11,000 sats for 30 days of server. Your relay pass is paid', 'The balance is never paid out.', 'more than 20 TB in one calendar month',
      'registers this server’s address with the relay. It takes one of the places of your relay pass.']) says(text);
    check(q('#m16-approve-access').parentElement.textContent === q('#tau-provider-approve-access').parentElement.textContent, 'the approval of access has the same words');
    check(!visible(q('#tau-provider-order')) && q('#m16-machine').value === 'server-1', 'one order button and a free name');
    await shot('A2');
    q('#m16-order-button').click();
    check(asks('show_recovery').length === 0, 'an unticked approval goes nowhere');
    tick();
    await press('Approve and pay');
    expect('rent-pay', 'the recovery code');
    check(asks('approve').length === 0, 'nothing is approved before the code is saved');
    check(q('#m16-recovery').textContent === 'pvd_r_' + 'f'.repeat(64) && !document.body.outerHTML.includes('data-recovery'), 'the code is on the screen');
    const next = [...document.querySelectorAll('#m16-order button')].at(-1);
    check(next.disabled && visible(q('#m16-weak')), 'a weak passphrase is agreed to first');
    await shot('A3');
    tap('#m16-weak');
    check(!next.disabled, 'then the way is open');
    await press('I saved it. Go to payment');
    expect('rent-pay', 'the payment');
    check(!document.body.textContent.includes('pvd_r_'), 'the code is gone');
    const {plan} = asks('approve')[0];
    check(JSON.stringify([plan.offer.id, plan.machine, plan.relay, plan.user, plan.region, plan.runway_seconds, plan.max_commitment_sats, plan.acknowledge_purchase, plan.approve_maintained_access])
      === JSON.stringify(['small', 'server-1', 'wss://relay.example/', 'root', 'nbg1', 2592000, 11000, true, true]), `the approved order: ${JSON.stringify(plan)}`);
    says('11,000 sats');
    says('Into your balance at Example Cloud');
    check(visible(q('#m16-order a[href^="lightning:"]')), 'the wallet link');
    await shot('A4');
    // The wait for the payment asks every 15 seconds, and a provider that names a time is left alone until then.
    const waits = () => window.putOff.map(({ms}) => Math.ceil(ms / 1000)).join();
    check(waits() === '15', `the next question: ${waits()}`);
    world.advance = () => ({phase: 'rate_limited', retry_after_ms: 17000, retry_at_ms: Date.now() + 17000});
    await later();
    check(waits() === '17' && visible(q('#m16-order a[href^="lightning:"]')), `the invoice stays, and the next question waits: ${waits()}`);
    // Paid. The order waits for the relay, once before it is sent and once before the first contact.
    const sent = [];
    world.advance = ({relay}) => {
      sent.push(relay);
      if (!relay?.checked) return {phase: 'relay_check', pass: 'pass-1'};
      world.status = {...world.status, phase: 'operation', last_invoice: {id: 'd1', requested_sats: 11000, credited_sats: 11000}};
      return {accepted: {id: 'o1', status: 'queued'}};
    };
    await later();
    check(JSON.stringify(sent) === JSON.stringify([null, {checked: 'pass-1'}].map(item => item ?? undefined)), `the relay is asked before the order: ${JSON.stringify(sent)}`);
    expect('rent-pay', 'the server is made');
    says('Your server is on its way');
    check(!/Choose a new or existing machine/.test(seen()), 'the line under the title belongs to another step');
    says('Payment arrived');
    await shot('A5');
    world.advance = ({relay}) => {
      world.status = {...world.status, phase: 'first_contact', approval: null, machines: [{machine: 'server-1', vendor_id: 'v1'}]};
      if (relay?.registered !== 'pass-1') return {phase: 'relay_registration', pass: 'pass-1', endpoint};
      return {phase: 'first_contact', endpoint};
    };
    await later();
    const records = posted().map(item => item.request?.relay_pass?.request).filter(item => item?.op === 'record');
    check(records.length === 1 && records[0].machine === 'server-1' && records[0].url === 'wss://relay.example/', 'the address is registered once');
    check([...document.querySelectorAll('#m16-order li')].find(row => row.innerText.includes('Now')).innerText.includes('Secure connection'), 'the first contact is under way');
    // Saved: the report comes first, then the answer.
    const target = {...endpoint, pin: 'SHA256:' + 'A'.repeat(43)};
    world.advance = () => { send(report({poc_targets: [target]})); return {phase: 'pinned', target}; };
    await later();
    expect('installing', 'the standard setup of the rented server');
    check(workspace.selectedMachine() === 'server-1' && workspace.standardFor('server-1'), 'it is set up with the chosen tools');
    const before = asks('advance').length;
    await later();
    check(asks('advance').length === before, 'a finished order asks nothing more');
    void seen; void settled; void message; void invoice;
  },

  // The balance and its codes: unsaved, activated by a payment first, closed, taken over, empty catalogue.
  async rentalBalance({q, open, tap, expect, check, serve, asks, says, cards, press, later, world, account, invoice, hide, send, report, relock, visible, shot, seen}) {
    await open();
    tap('#m2-new');
    await serve();
    q('#tau-step-machine-fold').open = true;
    q('#m16-fold-code').value = 'invitation-1';
    await press('Use code');
    tap(cards()[0]);
    await press('Continue');
    for (const name of ['charge', 'access']) q('#m16-approve-' + name).checked = true;
    await press('Approve and pay');
    // Going to a password app and back keeps the code; leaving the screen gives it up.
    const code = q('#m16-recovery').textContent;
    hide(true);
    hide(false);
    send(report());
    await serve();
    check(q('#m16-recovery')?.textContent === code, 'a hidden page keeps the code');
    tap('#m4-back');
    await serve();
    check(!document.body.textContent.includes(code) && asks('approve').length === 0, 'leaving gives up the code, and nothing was approved');
    tap('#m2-new');
    await serve();
    expect('rent-server', 'an account that was not saved');
    says('Your balance was not opened');
    await shot('B3');
    q('#m16-unsaved-code').value = 'invitation-1';
    await press('Use code');
    check(cards().length === 2, 'the same invitation works again');
    // Lock forgets the unsaved account too.
    relock();
    world.status = {...world.status, enrollment_id: undefined};
    send(report());
    await serve();
    tap('#m2-new');
    await serve();
    says('Your balance was not opened');

    // Prices only after a first payment.
    q('#m16-unsaved-code').value = 'invitation-1';
    world.missing = {phase: 'not_activated', activation_minimum_sats: 5000};
    await press('Use code');
    says('Open your balance first');
    expect('rent-server', 'prices after the first payment');
    await shot('B5');
    world.advance = invoice({requested_sats: 5000});
    await press('Go to the payment of 5,000 sats');
    tap('#m16-weak');
    await press('I saved it. Go to payment');
    says('5,000 sats');
    says('Farseed shows you the servers and their prices.');
    world.missing = undefined;
    world.advance = world.balance = {available_sats: 5000, balance_sats: 5000, committed_sats: 0};
    await later();
    expect('rent-server', 'paid: the sizes');
    check(cards().length === 2, 'the sizes are shown after the payment');
    tap(cards()[0]);
    await press('Continue');
    says('Your balance has 5,000 sats. You pay only what is missing.');
    tap('#m4-back');
    await serve();

    // Nothing for sale.
    world.offers = [];
    q('#m4-back').click();
    relock();
    account();
    send(report());
    await serve();
    tap('#m2-new');
    await serve();
    says('No server is for sale right now');
    expect('rent-server', 'nothing for sale');
    await shot('B2');

    // Another browser took the balance over; then the provider closed it.
    world.missing = {phase: 'credential_rejected'};
    await press('Look again');
    says('This browser can no longer open your balance');
    await shot('C12');
    world.answers = {restore: () => ({phase: 'recovery_rejected'})};
    q('#m16-reopen-code').value = 'pvd_r_wrong';
    await press('Open balance');
    says('This code does not open a balance at Example Cloud.');
    world.missing = undefined;
    account({closed: true, phase: 'closed', invoice_issued: null});
    send(report());
    world.answers = {restore: () => ({restored: true})};
    await press('Open balance');
    says('Your balance was closed');
    says('An invoice may still be open. Do not pay it any more.');
    check(visible(q('#m16-again-code')) && visible(q('#m16-closed-code')), 'a new invitation, or the code of a paid one');
    expect('rent-server', 'a closed balance');
    await shot('B6');
    void seen;
  },

  // A dedicated server says what it is and how long it takes, and each order says when it is too late to come back.
  async rentalDedicated({open, tap, account, serve, says, check, press, orderSmall, world, later, cards, seen, shot, hide, send, report, endpoint}) {
    account();
    world.offers = world.offers.map(offer => ({...offer, dedicated: true, size: {...offer.size, cpus_shared: false}}));
    await open();
    tap('#m2-new');
    await serve();
    check(cards().every(card => card.innerText.includes('· dedicated')), 'each card names the kind');
    tap(cards()[0]);
    await serve();
    await press('Continue');
    says('a dedicated server, all yours');
    says('20 to 45 minutes');
    says('within 2 hours after it sends the order');
    says('the time until then is paid');
    await shot('K1');
    tap('#m4-back');
    await serve();
    tap('#m4-back');
    await serve();
    await orderSmall();
    says('Come back here after you pay');
    const at = Date.now() + 7200000, today = new Date(at).toDateString() === new Date().toDateString();
    const time = new Date(at).toLocaleString([], today ? {hour: '2-digit', minute: '2-digit'} : {dateStyle: 'medium', timeStyle: 'short'});
    world.advance = () => { world.status = {...world.status, phase: 'operation', contact_until_ms: at}; return {accepted: {id: 'o1', status: 'queued'}}; };
    await later();
    says('Your server is on its way');
    says('usually takes 20 to 45 minutes');
    says('You can close this page. Open it again');
    check(seen().includes(time), 'the time is the one of this order');
    await shot('K2');
    const {approval} = world.status;
    const comes = async (answer, more) => {
      world.status = {...world.status, ...more};
      world.advance = answer;
      hide(true);
      hide(false);
      send(report());
      await serve();
    };
    await comes({phase: 'unknown', unknown: true}, {phase: 'unknown'});
    says('We do not know yet if your order arrived');
    check(seen().includes(time), 'an order without an answer has the same limit');
    await comes({phase: 'operation', operation: {id: 'o1', status: 'running'}}, {phase: 'operation', contact_until_ms: Date.now() - 1000});
    says('The time for the first connection ended');
    says('When it arrives, you can delete it here');
    check(!/You can close this page|order again/.test(seen()), 'nothing is offered that the page cannot do yet');
    await comes({phase: 'relay_refused', pass: {status: 'active', remaining: 0}, endpoint}, {phase: 'first_contact', approval: null, contact_until_ms: at, machines: [{machine: 'server-1', vendor_id: 'v1'}]});
    says('only the connection waits');
    check(seen().includes(time), 'the limit holds after the order too');
    await comes({phase: 'relay_refused', pass: {status: 'active', remaining: 0}, endpoint}, {contact_until_ms: Date.now() + 5000});
    says('only the connection waits');
    await later();
    says('Delete it and order again');
    await comes({phase: 'relay_refused', pass: {status: 'expired', remaining: 0}, endpoint}, {contact_until_ms: Date.now() - 1000});
    says('Delete this server');
    check(!seen().includes('Renew the relay pass'), 'no pass is sold for a server that cannot be reached any more');
    await comes({phase: 'operation', operation: {id: 'o1', status: 'running'}}, {phase: 'operation', machines: [], approval: {...approval, offer: {...approval.offer, dedicated: undefined}}, contact_until_ms: null});
    says('You can close this page.');
    check(!seen().includes('dedicated'), 'a virtual server is not called dedicated');
  },

  // An order without an answer, opened again after its time: before the first reply nothing says that a server exists.
  async rentalLate({q, open, account, serve, says, check, world, seen, expect, send, report}) {
    account();
    const shown = [];
    world.status = {...world.status, phase: 'unknown', contact_until_ms: Date.now() - 1000,
      approval: {machine: 'server-1', region: 'nbg1', relay: 'wss://relay.example/', max_commitment_sats: 11000, offer: world.offers[1]}};
    world.advance = () => { shown.push(seen()); return {phase: 'unknown', unknown: true}; };
    await open();
    await serve();
    expect('rent-pay', 'the open order');
    check(shown.length === 1 && shown[0].includes('You can close this page'), `the progress is shown before the reply: ${shown[0]}`);
    check(!shown[0].includes('order again'), 'no server is named to delete');
    says('We do not know yet if your order arrived');
    check(!seen().includes('order again'), 'nor after it');
    // The first provider does not answer while this order is on the screen: its words do not belong here. Other errors do.
    const silent = 'Provider request incomplete or browser access unavailable; unlock and Refresh the saved purchase. Uncertain operations are never resent.';
    for (const [error, shows, more] of [[silent, false], [silent, false, {procurement: {phase: 'handed_off', machine: 'server-0'}}], ['The change could not be saved.', true]]) {
      send(report({page_error_step: 'machine', error, ...more}));
      await serve();
      expect('rent-pay', 'the order stays');
      check(seen().includes(error) === shows, `“${error}” ${shows ? 'is missing' : 'is shown'}`);
    }
  },

  // Every answer that stops an order has one plain reason and one way on.
  async rentalTrouble({q, open, expect, check, serve, asks, says, press, world, account, invoice, endpoint, orderSmall, offer, shot, seen, visible, hide, send, report}) {
    account();
    await open();
    await orderSmall();
    expect('rent-pay', 'the payment');
    const {approval} = world.status;
    const at = Date.now();
    const again = async (name, answer, texts, status = {}, more) => {
      world.status = {...world.status, phase: 'approved', approval, machines: [], ...status};
      world.advance = answer;
      Object.assign(world, more);
      // The page comes back from another app: it reads the saved order again and asks about it.
      hide(true);
      hide(false);
      send(report());
      await serve();
      if (document.body.dataset.screen !== 'rent-pay') {
        workspace.go('home');
        document.querySelector('[data-machine-name="server-1"]').click();
        await serve();
      }
      expect('rent-pay', name);
      const heading = q('#rent-pay-title').textContent;
      check(heading === (/^(C3|C4)/.test(name) ? 'Pay for your server' : /^(C13|R2)/.test(name) ? 'server-1' : 'Your order'), `${name}: the heading “${heading}”`);
      for (const text of texts) says(text, name);
      check(document.querySelectorAll('#m16-order button, #m16-order a, #m16-order input').length > 0 || /by itself|goes on/.test(seen()), `${name}: a way on`);
      await shot(name);
    };
    await again('C1', {refused: {reason: 'sold_out', observed_at_ms: at}}, ['This size has just sold out', 'Nothing was bought.'], {phase: 'refused'}, {balance: {available_sats: 11000}});
    says('Your 11,000 sats are in your balance.');
    await again('C1b', {phase: 'out_of_time'}, ['This order ran out of time', 'Nothing was bought.'], {phase: 'refused', contact_until_ms: at + 60000}, {balance: {available_sats: 11000}});
    check(visible([...document.querySelectorAll('#m16-order button')].find(node => node.textContent === 'Check the order again')), 'a fresh approval is offered');
    await again('C1c', () => {
      world.status = {...world.status, phase: 'failed'};
      return {phase: 'failed', operation: {id: 'o1', failure: 'not_ready_in_time'}};
    }, ['The server was not ready in time', 'Nothing was bought.'], {phase: 'operation'});
    check(window.putOff.length === 0, 'a refusal is not repeated by itself');
    await again('C2', {phase: 'not_on_sale'}, ['This size is not for sale right now'], {phase: 'not_on_sale'});
    await again('C2b', {phase: 'not_on_sale'}, ['This server is not for sale any more', 'Nothing was bought.'], {phase: 'not_on_sale', approval: {machine: 'server-1', region: 'fsn1', max_commitment_sats: 11000, offer: {...world.offers[0], dedicated: true}}});
    await again('C3', invoice({expired: true, lightning: {invoice: null, cancelled: false}}), ['This invoice has expired', 'do not pay again'], {phase: 'funding'});
    await press('Get a new invoice');
    check(asks('advance').at(-1).another_deposit === true, 'a new invoice only on a press');
    await again('C4', {unknown: true}, ['No answer from the provider', 'nothing to pay'], {phase: 'funding'});
    await again('C4b', {...invoice(), above_approval: true}, ['You need a smaller invoice now'], {phase: 'funding'});
    await again('C5', {phase: 'unknown', unknown: true}, ['We do not know yet if your order arrived', 'will not order a second time'], {phase: 'unknown'});
    check(window.putOff.length === 1, 'an unknown order is read again by itself');
    await again('C6', {phase: 'order_not_found', order_key: 'k1', observed_at_ms: at}, ['The provider shows no order from you', 'Then you have two servers'], {phase: 'order_not_found'});
    await again('C7', {phase: 'terms_changed', offer: offer('small', 2, 4, 40)}, ['The price changed while you were paying', 'was at most 11,000 sats and is now at most 13,000 sats'], {phase: 'terms_changed'},
      {offers: [offer('small', 2, 4, 40, {recurring_price: {amount_sats: 12000, period: 'month'}})]});
    await press('Approve the new price');
    expect('rent-confirm', 'the new price is approved like the first');
    says('At most 13,000 sats for 30 days of server');
    check(!q('#m16-approve-charge').checked, 'with a new tick');
    await again('C8', () => {
      world.status = {...world.status, phase: 'failed'};
      return {phase: 'failed', operation: {id: 'o1', failure: 'other'}};
    }, ['The provider could not create the server'], {phase: 'operation'});
    await again('C9', {refused: {reason: {halted: 'solvency'}, observed_at_ms: at}}, ['The provider is not selling right now'], {phase: 'approved'});
    await again('C9b', invoice({gate: 'solvency'}), ['The provider is not selling right now'], {phase: 'funding'});
    check(!visible(q('#m16-order a[href^="lightning:"]')), 'no invoice while selling is paused');
    await again('C11', {refused: 'suspended'}, ['The provider has blocked your balance', 'help@balance.example', 'Copy details for the provider'], {phase: 'approved'});
    const contact = {phase: 'first_contact', approval: null, machines: [{machine: 'server-1', vendor_id: 'v1'}]};
    await again('C13', {phase: 'first_contact', endpoint, status: {refused: 'host-certificate-refused'}}, ['Farseed did not connect to this server'], contact);
    await again('C13b', {phase: 'pinned', target: {...endpoint, pin: 'x'}}, ['Your server is not saved yet'], contact);
    await again('C14', {phase: 'no_network'}, ['The provider does not answer'], {phase: 'approved'});
    await again('R1', {phase: 'relay_check', pass: 'pass-1'}, ['Your relay pass has no free place', 'Nothing is ordered yet.'], {phase: 'approved'}, {pass: {status: 'active', remaining: 0, expires: at}});
    await again('R2', {phase: 'relay_registration', pass: 'pass-1', endpoint}, ['The relay does not reach this server’s address.', 'running and paid'], contact, {record: {status: 'refused'}, pass: {status: 'active', remaining: 2, expires: at / 1000 + 86400}});
    await again('R3', {phase: 'relay_replacement_open'}, ['Your relay pass is moving'], {phase: 'approved'});
    await again('R4', {phase: 'relay_changed'}, ['Check your order again'], {phase: 'approved'});
    await again('R5', {phase: 'order_changed'}, ['Check your order again', 'Farseed was updated', 'Nothing is ordered yet.'], {phase: 'refused'});
    check(asks('approve').length === 1 && asks('dispose_order').length === 0, 'no screen approved or gave up an order by itself');
    // Ordering again after a lost order: the person says so, then approves anew.
    await again('C6', {phase: 'order_not_found', order_key: 'k1', observed_at_ms: at}, ['The provider shows no order from you'], {phase: 'order_not_found'});
    await press('Order again');
    check(asks('dispose_order').length === 1 && asks('dispose_order')[0].order_key === 'k1', 'the lost order is given up once');
    expect('rent-confirm', 'a new approval');
    await again('C10', {refused: {reason: {rate_limited: {retry_after_ms: 900000}}, observed_at_ms: at}}, ['The provider asks us to wait', 'You can try again from'], {phase: 'approved'});
    check([...document.querySelectorAll('#m16-order button')].at(-1).disabled && !/by itself/.test(q('#m16-order').innerText), 'the time is named and nothing goes on by itself');
  },

  // A place on the relay that was found free serves one order.
  async rentalNextOrder({open, world, account, invoice, endpoint, orderSmall, later, send, report, says}) {
    account();
    await open();
    await orderSmall();
    const contact = {phase: 'first_contact', approval: null, machines: [{machine: 'server-1', vendor_id: 'v1'}]};
    world.advance = ({relay}) => {
      if (relay?.registered) return {phase: 'pinned', target: {...endpoint, pin: 'SHA256:' + 'A'.repeat(43)}};
      if (!relay?.checked) return {phase: 'relay_check', pass: 'pass-1'};
      world.status = {...world.status, ...contact};
      send(report({poc_targets: [{...endpoint, pin: 'SHA256:' + 'A'.repeat(43)}]}));
      return {phase: 'relay_registration', pass: 'pass-1', endpoint};
    };
    await later();
    workspace.go('home');
    world.pass = {...world.pass, remaining: 0};
    world.advance = ({relay}) => (relay?.checked ? invoice() : {phase: 'relay_check', pass: 'pass-1'});
    await orderSmall();
    says('Your relay pass has no free place');
  },
  // The new server did not prove itself, and the vault has reported nothing since the order: it can be deleted all the same.
  async rentalFirstRefused({open, expect, press, says, world, account, endpoint, orderSmall, later, running}) {
    account();
    await open();
    await orderSmall();
    world.machine = running();
    world.advance = () => {
      world.status = {...world.status, phase: 'first_contact', approval: null, machines: [{machine: 'server-1', vendor_id: 'v1'}]};
      return {phase: 'first_contact', endpoint, status: {refused: 'host-certificate-refused'}};
    };
    await later();
    says('Farseed did not connect to this server');
    says('This server could not prove that it is the one you ordered');
    await press('Delete this server');
    expect('rented-server', 'its deletion');
    says('Delete server-1 at 192.0.2.10');
    document.querySelector('#m16-delete').click();
    await press('Delete server');
    world.machine = running({phase: 'gone'}, {state: 'deleted', end_reason: 'customer'});
    world.status = {...world.status, phase: 'gone', machines: [], gone: ['server-1']};
    await later();
    says('You deleted it.');
    says('Choose a new server');
  },
  // A wrong clock would end the time for the first connection too early or too late, so nothing is ordered.
  async rentalWrongClock({open, account, orderSmall, says, press, expect, check, asks, world}) {
    account();
    await open();
    world.answers = {approve: () => ({phase: 'clock_wrong', provider_now: new Date(Date.now() + 3 * 86400000).toISOString()})};
    await orderSmall();
    says('The clock of this phone is wrong');
    says('No server was bought.');
    says('Set the date, time and time zone to automatic');
    check(asks('advance').length === 0, 'nothing is paid for');
    world.answers = {};
    await press('Try again');
    expect('rent-pay', 'the payment, with the clock set right');
    says('11,000 sats');
  },
  // One press deletes such a server and orders the same one again. It holds while its screen is open, and no longer.
  async rentalReplace({q, open, expect, press, says, check, seen, asks, world, account, endpoint, orderSmall, later, running, serve, send, report, shot, hide}) {
    account();
    await open();
    await orderSmall();
    const {deposit_sats, ...bought} = world.status.approval, offers = world.offers;
    const gone = () => {
      world.machine = running({phase: 'gone'}, {state: 'deleted', end_reason: 'customer'});
      world.status = {...world.status, phase: 'gone', bought: null, machines: [], gone: ['server-1']};
    };
    const late = async more => {
      world.offers = offers;
      world.machine = running();
      world.status = {...world.status, phase: 'first_contact', approval: null, bought: {...bought, ...more}, machines: [{machine: 'server-1', vendor_id: 'v1'}], gone: []};
      world.advance = {phase: 'first_contact', endpoint, status: {refused: 'host-introduction-expired'}};
      workspace.go('home');
      hide(true);
      hide(false);
      send(report());
      await serve();
      q('[data-machine-name="server-1"]').click();
      await serve();
      says('Farseed did not connect to this server');
    };
    const agree = async () => {
      await press('Replace this server');
      expect('rented-server', 'its replacement');
      says('Replace server-1?');
      says('orders the same server again: at most 11,000 sats for 30 days');
      says('order the same server again for at most 11,000 sats. Farseed gets the same access to the new one.');
      says('Stay on the next screen until the new order is sent.');
      check(asks('delete').length === deleted, 'nothing is deleted before the tick');
      q('[id^=m16-replace]').click();
      await press('Delete and order again');
      deleted++;
      says('The server is being deleted');
      says('orders the same one again. Stay on this screen');
      check(asks('approve').length === orders, 'nothing is ordered before the server is gone');
    };
    let deleted = 0, orders = 1;
    // A dedicated server, and a size that is not for sale, can only be deleted.
    await late({offer: {...bought.offer, dedicated: true}});
    check(!seen().includes('Replace this server'), 'a dedicated server is only deleted');
    await late();
    says('The time for the first connection is over');
    check(!seen().includes('could not prove'), 'a late return says nothing against the server');
    await shot('X1');
    world.offers = offers.filter(offer => offer.id !== bought.offer.id);
    await press('Replace this server');
    says('Nothing is deleted yet. The same server is not for sale right now.');
    says('Delete server-1 at 192.0.2.10 with everything on it.');
    check(!seen().includes('order again'), 'no order is promised');
    // With a wrong clock the new server would not be ordered, so the old one stays. The clock may change on the screen too.
    const clock = {offers, clock_wrong: new Date(Date.now() + 3 * 86400000).toISOString()};
    await late();
    world.missing = clock;
    await press('Replace this server');
    says('Nothing is deleted yet. This phone says');
    check(!seen().includes('order again'), 'no order is promised');
    world.missing = undefined;
    await late();
    await press('Replace this server');
    world.missing = clock;
    q('[id^=m16-replace]').click();
    await press('Delete and order again');
    says('Nothing is deleted yet. This phone says');
    check(asks('delete').length === deleted, 'nothing is deleted with a wrong clock');
    world.missing = undefined;
    // Whoever leaves the screen orders nothing by that press.
    await late();
    await agree();
    workspace.go('home');
    await serve();
    gone();
    await later();
    q('[data-machine-name="server-1"]')?.click();
    await serve();
    check(asks('approve').length === orders, 'a screen that was left orders nothing');
    // It sells out, or costs more, while the screen stays open: nothing is deleted.
    await late();
    await press('Replace this server');
    await shot('X2');
    world.offers = offers.map(offer => ({...offer, recurring_price: {...offer.recurring_price, amount_sats: offer.recurring_price.amount_sats + 500}}));
    q('[id^=m16-replace]').click();
    await press('Delete and order again');
    says('The price changed. Nothing is deleted yet.');
    says('order the same server again for at most 11,500 sats');
    check(!q('[id^=m16-replace]').checked, 'the new price asks for a new tick');
    world.offers = offers.map(offer => ({...offer, size: {...offer.size, cpus_shared: !offer.size.cpus_shared}}));
    q('[id^=m16-replace]').click();
    await press('Delete and order again');
    says('Nothing is deleted yet. The same server is not for sale right now.');
    check(asks('delete').length === deleted, 'nothing is deleted');
    // The provider does not delete it: nothing is ordered, also when the server ends later.
    await late();
    await agree();
    world.machine = running({deletion: {phase: 'delete_refused'}});
    await later();
    says('The provider did not delete the server');
    check(!seen().includes('orders the same one again'), 'no order is promised');
    gone();
    await press('Delete it again');
    await later();
    check(asks('approve').length === orders, 'nothing is ordered for a server that was not deleted');
    // An end on a later date is no deletion to wait for.
    await late();
    await agree();
    world.machine = running({phase: 'deletion_accepted', deletion: {phase: 'deletion_accepted'}}, {state: 'cancellation_scheduled', ends_at: new Date(Date.now() + 86400000).toISOString()});
    await later();
    says('The server ends later');
    says('Nothing new is ordered.');
    check(!seen().includes('orders the same one again'), 'no order is promised for that day');
    gone();
    await later();
    check(asks('approve').length === orders, 'nothing is ordered after a later end');
    workspace.go('home');
    await late();
    await agree();
    await shot('X3');
    world.balance = {available_sats: 10925};
    gone();
    await later();
    check(asks('approve').length === ++orders, 'the same server is ordered once');
    const {plan} = asks('approve').at(-1);
    check(plan.machine === 'server-2' && plan.offer.id === bought.offer.id && plan.region === bought.region && plan.relay === bought.relay && plan.max_commitment_sats === 10925, `the same order: ${JSON.stringify(plan)}`);
    expect('rent-pay', 'the new order');
  },
  // A payment request that was refused stays refused until the person asks for a new one.
  async rentalPaymentRefused({open, check, asks, press, says, account, invoice, orderSmall, comeBack}) {
    account();
    await open();
    await orderSmall();
    await comeBack(ask => (ask.another_deposit ? invoice() : {refused: {reason: {rate_limited: {retry_after_ms: 1}}, observed_at_ms: Date.now() - 1000}}), {phase: 'funding'});
    says('You can try again now.');
    await press('Try again');
    check(asks('advance').at(-1).another_deposit === true, 'a new payment request');
    says('11,000 sats');
    // A refused order is not a payment request.
    await comeBack({refused: {reason: {rate_limited: {retry_after_ms: 1}}, observed_at_ms: Date.now() - 1000}}, {phase: 'refused'});
    await press('Try again');
    check(asks('advance').at(-1).another_deposit === undefined, 'the order itself is asked about again');
    // The same after a reload, when the worker names only the time.
    await comeBack({retry_at_ms: Date.now() - 1000}, {phase: 'refused'});
    says('You can try again now.');
    await press('Try again');
    check(asks('advance').at(-1).another_deposit === undefined, 'and no payment request');
  },
  // A wait for which the provider names no time ends too, and nothing is asked before.
  async rentalWait({q, open, check, asks, says, account, orderSmall, comeBack, settled}) {
    account();
    await open();
    await orderSmall();
    const at = Date.now(), clock = Date.now;
    await comeBack({phase: 'no_network'});
    await comeBack({phase: 'rate_limited', retry_after_ms: null, retry_at_ms: null}, {phase: 'operation'});
    const retry = () => [...document.querySelectorAll('#m16-order button')].at(-1);
    check(retry().disabled, 'a wait first');
    const asked = asks('advance').length;
    await comeBack({phase: 'operation', operation: {id: 'o1'}});
    check(asks('advance').length === asked, 'coming back asks nothing before the time');
    Date.now = () => at + 62000;
    q('#tau-provider-offer').dispatchEvent(new Event('input'));
    await settled();
    says('You can try again now.');
    check(!retry().disabled, 'the wait is over');
    Date.now = clock;
  },
  // A recovery code whose answer was lost, was used already, or opens another balance.
  async rentalRecovery({q, open, tap, check, serve, says, press, world, account, cards, asks}) {
    account();
    world.missing = {phase: 'recovery_unanswered'};
    await open();
    tap('#m2-new');
    await serve();
    says('Your balance is not open yet');
    q('#m16-reopen-code').value = 'pvd_r_code';
    world.answers = {restore: () => ({phase: 'recovery_other_balance'})};
    await press('Open balance');
    says('This code belongs to another balance.');
    q('#m16-reopen-code').value = 'pvd_r_code';
    world.answers = {restore: () => ({phase: 'no_network'})};
    await press('Open balance');
    says('Try again. If this stays, the provider may not accept your connection.');
    world.answers = {restore: () => ({phase: 'recovery_replaced'})};
    await press('Open balance');
    says('Enter your recovery code once more');
    check(q('#m16-reopen-code').value === 'pvd_r_code', 'the same code again');
    world.missing = undefined;
    world.answers = {restore: () => ({restored: true})};
    await press('Open balance');
    check(asks('restore').length === 4 && cards().length === 2, 'the balance is open');
  },
  // After a reload the lost order itself says which size it was for.
  async rentalOrderAgain({open, expect, press, says, world, account, offer, serve}) {
    account({phase: 'order_not_found', approval: {offer: offer('small', 2, 4, 40), region: 'nbg1', machine: 'server-1', relay: 'wss://relay.example/', max_commitment_sats: 11000}});
    world.advance = {phase: 'order_not_found', order_key: 'k1', observed_at_ms: Date.now()};
    await open();
    await serve();
    await press('Order again');
    expect('rent-confirm', 'the same size');
    says('At most 11,000 sats');
  },
  // A relay of one's own: its address is typed on this review, and the first provider's review has its field back.
  async rentalOwnRelay({q, open, tap, expect, check, serve, press, asks, account, cards, tick, visible, shot}) {
    account();
    await open();
    tap('#m2-new');
    await serve();
    tap(cards()[0]);
    await press('Continue');
    q('#tau-pass-mode').value = 'manual';
    q('#tau-pass-mode').dispatchEvent(new Event('change', {bubbles: true}));
    await serve();
    check(visible(q('#tau-provider-relay')) && !q('#tau-provider-relay').disabled && /After the order, Farseed shows the entry/.test(q('#tau-relay-access').innerText), 'the address and what it needs');
    expect('rent-confirm', 'a relay of one’s own');
    await shot('A2-relay');
    q('#tau-provider-relay').value = 'wss://mine.example/';
    q('#tau-provider-relay').dispatchEvent(new Event('change', {bubbles: true}));
    await serve();
    check(!/relay pass/.test(q('#m16-review').innerText), 'a relay of one’s own takes no pass');
    tick();
    await press('Approve and pay');
    check(asks('approve')[0].plan.relay === 'wss://mine.example/', 'the typed relay is approved');
    check(q('#tau-provider-approval-form').contains(q('#tau-provider-relay')) && !/After the order/.test(q('#tau-relay-access').textContent), 'the other review has its field again');
  },
  // A relay of one's own lets the phone in only with an entry in its configuration. Only a server that does not answer asks for it.
  async rentalRelayEntry({q, tap, check, message, posted, account, comeBack, open, orderSmall, endpoint, seen, visible, settled}) {
    account();
    await open();
    await orderSmall();
    const contact = {phase: 'first_contact', approval: null, machines: [{machine: 'server-1', vendor_id: 'v1'}]}, block = q('#m13-relay-access'), home = block.parentElement;
    const shown = async (own, status) => { await comeBack({phase: 'first_contact', endpoint: {...endpoint, ...(own && {profile: 'v1'})}, ...(status && {status})}, contact); return visible(block); };
    check(!await shown(false, {refused: 'failed'}) && !await shown(true), 'no entry for a relay pass, and none while the server answers');
    check(await shown(true, {refused: 'relay', reason: 'pass'}), `the entry for a relay of one’s own: ${seen()}`);
    message({pairing_keys: {request: posted().map(item => item?.request?.pairing_keys).filter(Boolean).at(-1).request, generation: '1', keys: {authorized_keys: 'x', tagged: 'x', relay_pubkey: 'ab'.repeat(32)}}});
    check(q('#m13-relay-entry').textContent.includes('ab'.repeat(32)) && q('#m13-relay-entry').textContent.includes('"192.0.2.10:22"') && visible(q('#m13-copy-relay-entry')), `this phone’s key and the server’s address: ${q('#m13-relay-entry').textContent}`);
    tap('#m4-back');
    check(block.parentElement === home && !block.open && !q('#m13-relay-entry').textContent.includes('192.0.2.10'), 'the connect screen has its block back');
    workspace.showRental('server-1');
    check(await shown(true, {refused: 'relay', reason: 'pass'}), 'the entry again');
    // The browser brings the page back from its cache, which locks the vault on every screen.
    window.dispatchEvent(new PageTransitionEvent('pageshow', {persisted: true}));
    await settled();
    check(posted().filter(item => item?.request?.retire_runtime).length === 1 && block.parentElement === home, 'the vault locks beside the entry, and the block is back');
  },
  // The balance still names the payment of the order. The first payment request for more time follows the approval by itself, once.
  async rentalMoreTime({open, check, asks, says, seen, press, world, owned, running, openServer, invoice, later}) {
    const more = () => asks('advance_extension').map(ask => Boolean(ask.another_deposit)).join();
    await open(owned());
    await openServer(running());
    world.more = ask => (ask.another_deposit ? invoice({id: 'd2', requested_sats: 7000}) : {phase: 'extension_needs_funding', deposit_sats: 7000});
    await press('Add time');
    await press('Approve and pay');
    check(!seen().includes('A part is still missing'), 'nothing was paid for this yet');
    says('7,000 sats');
    check(more() === 'false,true', `one approval, one request: ${more()}`);
    // A payment that arrived for this and is too small: the rest is a press.
    world.more = {phase: 'extension_needs_funding', deposit_sats: 2000};
    await later();
    says('A part is still missing');
    check(more() === 'false,true,false', 'the rest is not asked for by itself');
    await openServer(running());
    await press('Add time');
    await press('Approve and pay');
    says('A part is still missing');
    check(more().split('true').length === 2, `nor after a new approval: ${more()}`);
    // The provider took the request and switches the server on: the next approval begins anew.
    world.more = {phase: 'extension_reviving'};
    await press('Pay the rest');
    world.more = ask => (ask.another_deposit ? invoice({id: 'd3', requested_sats: 7000}) : {phase: 'extension_needs_funding', deposit_sats: 7000});
    await openServer(running());
    await press('Add time');
    await press('Approve and pay');
    check(!seen().includes('A part is still missing'), 'nothing was paid for this approval yet');
    says('7,000 sats');
  },
  // A session that ends takes its modes with it. Both approvals name what the provider's server has after that.
  async rentalSessionEnds({q, open, check, asks, says, seen, press, send, report, serve, world, owned, running, openServer, message, posted}) {
    const session = {sessions: [{identity: 's1', session_state: 'live', bound_set: ['server-1'], goal: null}]};
    const brief = {standing_modes: [{mode: 'no_brief', label: 'Acting on a goal with no brief'}]}, line = 'acting on a goal with no brief';
    const end = async () => { world.machine = running(); send(report(owned({sessions: []}))); };
    await open(owned(session));
    await openServer(running(brief));
    // It ends beside the price.
    await press('Add time');
    says(line);
    await end();
    check(!/Approve/.test(q('#m16-job').innerText), 'no approval before the server is read again');
    await serve();
    check(!seen().includes(line), 'the mode has ended');
    await press('Approve and pay');
    check(asks('approve_extension')[0].approval.modes.length === 0, 'more time names what stands');
    // It ends on the server's page, and before the deletion.
    send(report(owned(session)));
    await openServer(running(brief));
    await end();
    await serve();
    // It ends while the price is on its way, on the first press and on a repeated one.
    for (const text of ['Add time', 'Try again']) {
      send(report(owned(session)));
      await openServer(running(brief));
      if (text === 'Try again') {
        world.answers = {extension_price: () => ({phase: 'no_network'})};
        await press('Add time');
      }
      world.answers = {extension_price: () => undefined};
      await press(text);
      await end();
      await serve();
      world.answers = undefined;
      message({provisiond: {request: posted().map(item => item.request?.provisiond).filter(item => item?.ask.action === 'extension_price').at(-1).request, phase: 'extension_price', price_sats: 10000}});
      await serve();
      says('At most 11,000 sats.');
      check(!seen().includes(line), 'the price stands beside what holds now');
    }
    // It ends while the balance is on its way, and that answer ends the question.
    send(report(owned(session)));
    await openServer(running(brief));
    world.answers = {read: () => undefined};
    await press('Add time');
    await end();
    await serve();
    world.answers = undefined;
    message({provisiond: {request: posted().map(item => item.request?.provisiond).filter(item => item?.ask.action === 'read').at(-1).request, phase: 'closed'}});
    await serve();
    check(!/Asking the provider/.test(q('#m16-job').innerText), `the page stands still: ${seen()}`);
    await openServer(running());
    q('#m16-server summary').click();
    await press('Delete server');
    check(!seen().includes(line), 'the deletion shows no mode that ended');
    q('#m16-delete').click();
    await press('Delete server');
    check(asks('delete').length === 1 && asks('delete')[0].approval.modes.length === 0, 'the deletion names what stands');
  },
  // While a command runs on a server the engine asks no provider, and says so. A provider that does not answer is another thing.
  async rentalWorking({q, open, check, asks, says, seen, press, world, owned, running, openServer, invoice, later}) {
    const error = 'Provider account entry refused: command response pending; retry after it completes.', words = 'Farseed is working on this server';
    world.machine = {error};
    await open(owned());
    await openServer({error});
    says(words);
    says('Your balance and more time come back here when it is done.');
    check(!seen().includes('does not answer') && !/Add time|Delete server/.test(q('#m16-server').innerText), 'the provider is not blamed, and nothing can be pressed');
    world.machine = running();
    await later();
    says('4,000 sats');
    // What was read stays while a later command runs. The price is never asked for by itself (`CNF-120` (i)).
    world.answers = {machine_status: () => ({error}), extension_price: () => ({error})};
    await press('Add time');
    says(words);
    check(!/Approve/.test(q('#m16-job').innerText), 'no approval meanwhile');
    world.answers = undefined;
    await later();
    check(asks('extension_price').length === 0, 'no price question by a timer');
    await press('Look again');
    says('At most 11,000 sats.');
    // A command that began since then: nothing was sent, and the page says so.
    const sent = 'Farseed was working on a server, so nothing was sent.';
    world.answers = {approve_extension: () => ({error}), delete: () => ({error})};
    await press('Approve and pay');
    says(sent);
    q('#m16-server summary').click();
    await press('Delete server');
    q('#m16-delete').click();
    await press('Delete server');
    says(sent);
    world.answers = undefined;
    await press('Add time');
    // The payment that is shown stays.
    world.more = invoice({id: 'd2', requested_sats: 7000});
    await press('Approve and pay');
    world.more = {error};
    await later();
    says('7,000 sats');
    check(asks('approve_extension').length === 2 && window.putOff.length === 1, 'the approval is asked about again');
    await openServer({error: 'Provider response refused; saved identities remain unchanged.'});
    check(!seen().includes(words), 'another refusal is not called work');
  },
  // A stop says what is true: about the balance, the server and the request.
  async rentalStops({open, check, says, seen, account, orderSmall, comeBack, world}) {
    account();
    world.balance = {available_sats: 0};
    await open();
    await orderSmall();
    await comeBack({refused: {reason: 'sold_out', observed_at_ms: 1}}, {phase: 'refused'});
    check(!/in your balance/.test(seen()), 'an empty balance holds nothing');
    says('Your balance has no free sats now.');
    await comeBack(() => ({phase: 'failed', operation: {id: 'o1', failure: 'other', machine_id: 'v9'}}), {phase: 'operation'});
    says('The provider names a server for this order: v9.');
    check(!/Nothing was bought/.test(seen()), 'there may be a server');
    await comeBack({refused: {reason: 'invalid_request', observed_at_ms: 1}}, {phase: 'approved'});
    for (const text of ['The provider refused this request', 'Choose another server', 'Copy details for the provider']) says(text);
    await comeBack({phase: 'not_activated', activation_minimum_sats: 5000}, {phase: 'approved'});
    check(!/on its way/.test(seen()), 'a stop is no progress');
    says('Farseed does not know this answer');
  },
  // An order that failed while the provider names a server for it: the vault keeps it, and the page says so after every opening.
  async rentalFailedOrder({q, open, expect, check, asks, says, seen, press, tap, account, orderSmall, comeBack, relock, send, report, serve, owned, running, world, shot}) {
    account();
    await open();
    await orderSmall();
    const lost = {machine: 'server-1', vendor_id: 'v9', failed_order: 'o1'}, words = 'The order failed, but there may be a server';
    await comeBack(() => {
      world.status = {...world.status, phase: 'failed', approval: null, machines: [lost]};
      return {phase: 'failed', operation: {id: 'o1', failure: 'other', machine_id: 'v9'}};
    }, {phase: 'operation'});
    says(words);
    world.machine = running({}, {id: 'v9'});
    const reopen = async more => { relock(); send(report(more)); await serve(); };
    const orders = asks('advance').length, row = '[data-machine-name="server-1"]';
    await reopen();
    expect('home', 'nothing is under way');
    check(q(row).innerText.includes('Order failed'), `the list says it: ${q(row).innerText.replace(/\s+/g, ' ')}`);
    await shot('F1-home');
    tap(row);
    await serve();
    for (const text of [words, 'The provider names a server for this order: v9. It may be billing. Your 4,000 sats are in your balance.', 'Copy details for the provider', 'Running']) says(text);
    check(!/Add time|Setup pending|Installed AI tools/.test(seen()), 'no time is sold for it, and no work is offered');
    check(asks('advance').length === orders, 'the order is not asked about again');
    await shot('F1-server');
    // A deletion that was not carried out leaves the server where it was.
    for (const deletion of [{phase: 'delete_refused'}, {phase: 'deletion_failed', operation: {id: 'o2'}}]) {
      world.machine = running({deletion}, {id: 'v9'});
      await reopen();
      expect('home', 'nothing is under way');
      check(q(row).innerText.includes('Order failed'), `${deletion.phase}: ${q(row).innerText.replace(/\s+/g, ' ')}`);
      tap(row);
      await serve();
      for (const text of [words, 'Remove from list', 'The provider did not delete the server', 'Delete it again']) says(text);
      check(!/Setup pending|Installed AI tools/.test(seen()), `${deletion.phase}: no work is offered`);
    }
    // Without an answer the balance of an earlier reading is not named.
    world.balance = {available_sats: 4000};
    workspace.go('home');
    q('#m2-new').click();
    await serve();
    says('Balance at Example Cloud: 4,000 sats');
    world.machine = {phase: 'no_network'};
    workspace.go('home');
    tap(row);
    await serve();
    says('What you paid went into your balance. If the server runs, it uses that up.');
    check(!/sats are in your balance/.test(seen()), `an old balance: ${seen().replace(/\s+/g, ' ')}`);
    // A later server is saved: the failed order neither takes its place nor goes away.
    const {poc_targets: [target]} = owned(), saved = {poc_targets: [{...target, machine: 'server-2'}]};
    world.status = {...world.status, machines: [{machine: 'server-2', vendor_id: 'v2'}, lost]};
    world.machine = {phase: 'no_network'};
    await reopen(saved);
    expect('home', 'the later order is finished');
    check(asks('advance').length === orders && q(row).innerText.includes('Order failed'), 'it is still in the list');
    check(document.querySelector('[data-machine-name]').dataset.machineName === 'server-1', 'it comes before a server without a problem');
    tap(row);
    await serve();
    says('It may be billing. What you paid went into your balance. If the server runs, it uses that up.');
    await press('Remove from list');
    expect('home', 'it is put aside');
    await reopen(saved);
    check(!q(row) && q('[data-restore-server="server-1"]'), 'it stays off the list, and can be brought back');
    // Once the provider deleted the server there is nothing left to say.
    world.status = {...world.status, machines: [{machine: 'server-2', vendor_id: 'v2'}], gone: ['server-1']};
    q('[data-restore-server="server-1"]').click();
    await reopen(saved);
    check(q(row).innerText.includes('Deleted'), 'the server is gone');
  },
  // An order that ended with nothing bought leaves no server in the list, and its payment stays visible. A lost order keeps its row.
  async rentalFailedNoServer({q, open, expect, check, says, account, orderSmall, comeBack, relock, send, report, serve, tap, seen, press, cards, posted, message, world, shot}) {
    account();
    await open();
    await orderSmall();
    const reopen = async () => { relock(); send(report()); await serve(); }, row = '[data-machine-name="server-1"]';
    await comeBack({phase: 'unknown', unknown: true}, {phase: 'unknown'});
    workspace.go('home');
    await reopen();
    workspace.go('home');
    await serve();
    check(q(row), 'a lost order keeps its row');
    world.balance = {available_sats: 11000};
    await comeBack(() => {
      world.status = {...world.status, phase: 'failed', approval: null, without_server: 'server-1'};
      return {phase: 'failed', operation: {id: 'o1', failure: 'sold_out'}};
    }, {phase: 'operation'});
    await reopen();
    expect('home', 'nothing is under way');
    check(!q(row), `nothing was bought: ${seen().replace(/\s+/g, ' ')}`);
    await shot('F2-home');
    tap('#m2-new');
    await serve();
    says('Balance at Example Cloud: 11,000 sats');
    await shot('F2-sizes');
    // A later order fails too, beside an earlier one that may have left a server. The copied text is about the later one.
    world.balance = {available_sats: 4000};
    workspace.go('home');
    await orderSmall();
    await comeBack(() => {
      world.status = {...world.status, phase: 'failed', approval: null, without_server: 'server-2', machines: [{machine: 'server-1', vendor_id: 'v9', failed_order: 'o1'}]};
      return {phase: 'failed', operation: {id: 'o2', failure: 'tenant_suspended'}};
    }, {phase: 'operation'});
    let copied;
    Object.defineProperty(navigator, 'clipboard', {configurable: true, value: {writeText: async text => { copied = text; }}});
    await press('Copy details for the provider');
    check(/Server: server-2\nServer at the provider: unavailable\nOrder: o2\n/.test(copied), `the details: ${copied}`);
    // The sizes do not wait for the balance, and an earlier number is not shown as the one of now.
    await comeBack(() => {
      world.status = {...world.status, phase: 'failed'};
      return {phase: 'failed', operation: {id: 'o2', failure: 'other'}};
    }, {phase: 'operation'});
    says('Nothing was bought. Your 4,000 sats are in your balance.');
    world.answers = {read: ({request}) => (request.read === 'balance' ? undefined : {offers: world.offers})};
    await press('Choose a server');
    check(cards().length && !/Loading the servers|4,000 sats/.test(seen()), `the sizes, and no old balance: ${seen().replace(/\s+/g, ' ')}`);
    world.answers = {};
    // It comes while the person chooses: the choice keeps its place and the focus.
    cards().at(-1).click();
    const at = cards().at(-1).getBoundingClientRect().top;
    message({provisiond: {request: posted().map(item => item.request?.provisiond).filter(item => item?.ask.request?.read === 'balance').at(-1).request, available_sats: 300}});
    await serve();
    says('Balance at Example Cloud: 300 sats');
    check(document.activeElement === cards().at(-1) && cards().at(-1).getBoundingClientRect().top === at, 'nothing moves');
    // The next visit reads it again, also when the sizes are there already. The answer to an earlier visit is not taken for it.
    const visits = async () => { workspace.go('home'); await serve(); q('#m2-new').click(); await serve(); };
    world.answers = {read: () => undefined};
    await visits();
    await visits();
    message({provisiond: {request: posted().map(item => item.request?.provisiond).filter(item => item?.ask.request?.read === 'balance').at(-1).request, available_sats: 300}});
    await serve();
    check(cards().length && !/300 sats/.test(seen()), 'an answer to the visit before');
    world.answers = {};
    message({provisiond: {request: posted().map(item => item.request?.provisiond).filter(item => item?.ask.request?.read === 'balance').at(-1).request, available_sats: 200}});
    await serve();
    says('Balance at Example Cloud: 200 sats');
  },
  // ARC-30: the smallest first payment, on the review and beside the invoice.
  async rentalSmallestPayment({open, says, orderSmall, world, account, cards, press, tap, serve}) {
    account();
    world.balance = {available_sats: 0, activation_minimum_sats: 5000};
    // Without a number there is nothing to pay yet.
    world.missing = {phase: 'not_activated', activation_minimum_sats: null};
    await open();
    tap('#m2-new');
    await serve();
    says('The provider does not answer');
    says('the provider may not accept your connection. Write to the provider: help@balance.example');
    world.missing = undefined;
    await press('Try again');
    cards()[0].click();
    await press('Continue');
    says('The smallest payment that opens your balance is 5,000 sats.');
    tap('#m4-back');
    await serve();
    workspace.go('home');
    await orderSmall();
    says('The smallest first payment here is 5,000 sats.');
  },
  // What was asked in the chat stays the goal of the server that is rented for it.
  async rentalFromChat({open, expect, says, world, account, endpoint, later, send, report, serve, cards, press, tick}) {
    account();
    await open();
    workspace.startPath('rent', 'A PostgreSQL database with a daily backup.');
    await serve();
    cards()[0].click();
    await press('Continue');
    tick();
    await press('Approve and pay');
    const target = {...endpoint, pin: 'SHA256:' + 'A'.repeat(43)};
    world.status = {...world.status, phase: 'first_contact', approval: null, machines: [{machine: 'server-1', vendor_id: 'v1'}]};
    world.advance = {phase: 'pinned', target};
    send(report({poc_targets: [target]}));
    await later();
    expect('ai-credit', 'a request needs an AI, the standard tools do not');
  },
  // While the provider asks for a wait, an approval is not sent.
  async rentalApprovalWaits({open, check, asks, says, world, account, orderSmall}) {
    account();
    await open();
    world.balance = {phase: 'rate_limited', retry_at_ms: Date.now() + 60000};
    await orderSmall();
    says('The provider asks us to wait');
    check(asks('approve').length === 0, 'nothing is approved during the wait');
  },
  // A restored vault is asked once for its old balance. The old access is called ended only after the provider's word.
  async rentalRestored({q, open, send, report, serve, expect, check, asks, says, seen, press, world, message, settled, tap, visible, shot, running}) {
    const gone = state => ({state, seed_backup_stage: 'inactive', lifecycle_state: 'running', lifecycle_generation: '1'});
    const rental = {provider: 'provisiond', origin: 'https://balance.example', vendor_id: 'v1'};
    const restored = () => report({restored: true, poc_targets: [{machine: 'server-1', host: '192.0.2.10', port: 22, user: 'root', pin: 'SHA256:' + 'A'.repeat(43), restored: true, rental}]});
    const unlock = async () => { send(gone('none')); await settled(); send(restored()); await serve(); };
    message({deployment_ready: true});
    await unlock();
    expect('home', 'a vault that was just restored');
    says('Did you have a balance at Example Cloud?');
    await shot('E1');
    // “Not now” leaves the same field in the vault settings and on the server.
    await press('Not now');
    check(!visible(q('#m16-restored')), 'the question is not asked again');
    q('#m4-vault-options').open = true;
    says('Did you have a balance at Example Cloud?');
    tap('[data-machine-name="server-1"]');
    expect('machine-detail', 'the restored server');
    says('open your balance with its recovery code');
    check(visible(q('[data-maintenance="health"]')) && asks('machine_status').length === 0, 'the rest of the page stays, and nothing is asked');
    await shot('E1-server');
    // The next restore: a wrong code, a lost answer, and the balance.
    send(gone('locked'));
    await unlock();
    const answers = [{phase: 'recovery_rejected'}, {phase: 'recovery_unanswered'}, {restored: true}];
    world.answers = {restore: () => {
      const answer = answers.shift();
      if (answer.restored) world.status = {...world.status, phase: 'enrolled', account: true};
      return answer;
    }, confirm_recovery_saved: () => { world.status = {...world.status, recovery_confirmed: true}; return {confirmed: true}; }};
    world.balance = {available_sats: 4000};
    for (const text of ['This code does not open a balance at Example Cloud.', 'Enter the same code again.']) {
      q('#m16-old-code').value = 'pvd_r_' + 'e'.repeat(64);
      await press('Open balance');
      says(text);
      check(!/has ended/.test(seen()) && q('#m16-old-code').value, 'nothing is called ended, and the code stays');
    }
    await press('Open balance');
    says('The old access to this balance has ended. It has 4,000 sats.');
    check(![...document.querySelectorAll('input')].some(field => field.value.includes('pvd_r_')), 'the code is gone from the page');
    const keep = [...document.querySelectorAll('#m16-restored button')].at(-1);
    check(keep.textContent === 'I have it. Go on' && keep.disabled, 'a weak passphrase is agreed to first');
    await shot('E1-open');
    // More time on the restored server: what the provider says now, the warning, and the person keeps the code first.
    world.machine = running({offer: null, extension: null});
    tap('[data-machine-name="server-1"]');
    await serve();
    says('Paid until about');
    check(!/Give up this server/.test(seen()), 'no deletion after a restore');
    await press('Add time');
    for (const text of ['At most 11,000 sats.', 'Paid until about', 'The server’s ID at Example Cloud', 'Another device may have added time already.', 'Keep its recovery code.']) says(text);
    check(![...document.querySelectorAll('#m16-job button')].some(button => button.textContent.startsWith('Approve')), 'no payment before the code is kept');
    tap('#m16-weak');
    await press('I have it. Go on');
    await shot('E1-time');
    world.more = {phase: 'extension_accepted'};
    await press('Approve and pay');
    check(JSON.stringify(asks('approve_extension').map(({approval}) => [approval.vendor_id, approval.max_commitment_sats])) === '[["v1",11000]]', 'one approval for the listed id');
    says('The provider confirmed the added time.');
    check(asks('delete').length === 0, 'and nothing is deleted');
  },
  // More time after a restore: every approval stands beside what a read of this moment said about the server.
  async rentalRestoredTime({open, check, asks, says, seen, press, hide, send, report, serve, world, account, running, openServer}) {
    const more = {restored: true, poc_targets: [{machine: 'server-1', host: '192.0.2.10', port: 22, user: 'root', pin: 'SHA256:' + 'A'.repeat(43), restored: true,
      rental: {provider: 'provisiond', origin: 'https://balance.example', vendor_id: 'v1'}}]};
    const unread = phase => running({phase, machine: {phase}, machine_read_at_ms: null});
    const whole = () => { for (const text of ['Paid until about', 'The server’s ID at Example Cloud', 'Another device may have added time already.']) says(text); };
    const approvals = () => asks('approve_extension').length;
    account();
    await open(more);
    await openServer(running());
    world.machine = unread('no_network');
    await press('Add time');
    says('The provider does not answer');
    check(!/Approve/.test(document.querySelector('#m16-job').innerText), 'no approval without a read');
    world.machine = running();
    await press('Try again');
    whole();
    // A later read without an answer changes nothing of what is approved.
    world.machine = unread('no_network');
    hide(true);
    hide(false);
    send(report(more));
    await serve();
    whole();
    check(!/Invalid Date|not known/.test(seen()), 'the paid time of the read that belongs to this price');
    // After a wait the whole screen comes again before anything is approved.
    world.machine = running();
    world.more = {phase: 'extension_refused', approval: {max_commitment_sats: 11000}, retry_at_ms: Date.now() - 1, answer: {refused: {reason: {rate_limited: {retry_after_ms: 1}}, observed_at_ms: Date.now() - 1}}};
    await press('Approve and pay');
    says('The provider asks us to wait');
    check(!/approves/.test(seen()), 'the press is not called an approval');
    await press('Try again');
    check(approvals() === 1, 'the press approves nothing');
    whole();
    world.more = {phase: 'extension_accepted'};
    await press('Approve and pay');
    check(approvals() === 2, 'one approval from the whole screen');
    await openServer(running());
    world.answers = {extension_price: () => ({error: 'refused'})};
    await press('Add time');
    says('Farseed could not ask for the price. Nothing was approved.');
    // A vault that was restored cannot delete the server, with or without an open command.
    world.answers = {extension_price: () => ({phase: 'extension_waiting_for_command', waiting_for_commands: [{call: 57, kind: 'exec'}]})};
    await openServer(running({extension: world.answers.extension_price()}));
    await press('Add time');
    says('Until you go on without its result, no time can be added.');
    await openServer(unread('unknown'));
    says('Another balance may have paid for it, or the server is gone.');
    // A state without words here is no missing server.
    await openServer(running({phase: 'unknown'}, {state: 'unknown'}));
    says('The provider reports something we do not know');
    check(!seen().includes('Another balance'), 'this balance does show it');
  },
  // The old balance opens after the person has left Home: they stay where they are.
  async rentalLateBalance({q, open, check, expect, asks, press, serve, posted, message, world}) {
    await open({restored: true});
    q('#m4-vault-options').open = true;
    q('#m16-old-code').value = 'pvd_r_' + 'e'.repeat(64);
    world.answers = {restore: () => undefined};
    await press('Open balance');
    workspace.go('ai-chat');
    world.status = {...world.status, phase: 'enrolled', account: true};
    const {request} = posted().map(item => item.request?.provisiond).filter(item => item?.ask.action === 'restore').at(-1);
    message({provisiond: {request, restored: true}});
    await serve();
    expect('ai-gate', 'the balance opens');
    check(asks('read').length === 1, 'and is read for Home');
  },
  // The server that was opened before a late balance is read again, on its own page.
  async rentalLateServer({q, open, expect, says, press, hide, send, report, serve, posted, message, world, running, account}) {
    world.machine = {error: 'refused'};
    const more = {restored: true, poc_targets: [{machine: 'server-1', host: '192.0.2.10', port: 22, user: 'root', pin: 'SHA256:' + 'A'.repeat(43), restored: true,
      rental: {provider: 'provisiond', origin: 'https://balance.example', vendor_id: 'v1'}}]};
    await open(more);
    // Without an open balance the server cannot be read, for example after a look into another app.
    workspace.showServer('server-1');
    await serve();
    hide(true);
    hide(false);
    send(report(more));
    await serve();
    workspace.go('home');
    await serve();
    q('#m4-vault-options').open = true;
    q('#m16-old-code').value = 'pvd_r_' + 'e'.repeat(64);
    world.answers = {restore: () => undefined};
    await press('Open balance');
    workspace.showServer('server-1');
    await serve();
    account();
    world.machine = running();
    const {request} = posted().map(item => item.request?.provisiond).filter(item => item?.ask.action === 'restore').at(-1);
    message({provisiond: {request, restored: true}});
    await serve();
    expect('machine-detail', 'the server stays open');
    says('Paid until about');
  },
  // An invoice of a balance that cannot be reached is not offered.
  async rentalClosedInvoice({q, open, check, says, world, account, serve, offer, visible}) {
    account({phase: 'funding', approval: {offer: offer('small', 2, 4, 40), region: 'nbg1', machine: 'server-1', relay: 'wss://relay.example/', max_commitment_sats: 11000}});
    world.balance = {phase: 'closed', invoice_issued: true};
    await open();
    await serve();
    says('Do not pay it any more.');
    check(!visible(q('#m16-order a[href^="lightning:"]')), 'no invoice to pay');
  },

  // The page of a rented server: until when it is paid, a paid time that is over, more time, and its end.
  async rentalServer({q, open, tap, expect, check, asks, says, press, later, world, running, owned, openServer, iso, day, invoice, visible, shot, seen}) {
    await open(owned());
    expect('home', 'a vault with a rented server');
    check(asks('machine_status').length === 1, 'each server is read once');
    document.querySelector('[data-machine-name="server-1"]').click();
    await openServer(running());
    expect('machine-detail', 'the server');
    for (const text of ['Running', '4,000 sats', '1.5 TB of 20 TB', 'The date moves a little with the bitcoin price.']) says(text);
    check(visible(q('#m11-health')) || visible(q('#m2-machine-live')), 'the rest of the page stays');
    await shot('D1');
    // More time: the price first, then one approval, one invoice, and the provider's word.
    await press('Add time');
    expect('rented-server', 'the price');
    says('Add 30 days');
    says('At most 11,000 sats. Your balance has 4,000 sats. You pay only what is missing.');
    await shot('D2');
    await press('Approve and pay');
    const [{approval}] = asks('approve_extension');
    check(JSON.stringify(approval) === JSON.stringify({machine: 'server-1', vendor_id: 'v1', additional_seconds: 2592000, max_commitment_sats: 11000, acknowledge_extension: true, modes: []}), 'the approval');
    says('7,000 sats');
    check(window.putOff.map(({ms}) => ms).join() === '15000', 'the payment is asked about every 15 seconds');
    await shot('D2-pay');
    world.more = {phase: 'extension_accepted'};
    world.machine = running({extension: {phase: 'extension_accepted'}}, {runway_until: iso(Date.now() + 50 * day)});
    await later();
    expect('machine-detail', 'the time is added');
    says('The provider confirmed the added time.');
    // A balance that covers it, and a price that rose meanwhile.
    world.balance = {available_sats: 50000};
    await press('Add time');
    says('so there is nothing to pay now');
    world.more = {phase: 'extension_refused', retry_at_ms: null, answer: {refused: {reason: {cap_too_low: {required_sats: 12500}}, observed_at_ms: Date.now()}}};
    await press('Approve');
    says('The price changed');
    says('Nothing was added yet.');
    const questions = asks('extension_price').length;
    world.price = {phase: 'extension_price', price_sats: 11500};
    await press('Look again');
    check(asks('extension_price').length === questions + 1, 'one question for a press');
    says('At most 12,500 sats');
    // A refusal that asks to wait ends the approval. One press approves the same again, with what stands on the server.
    world.more = {phase: 'extension_refused', approval: {max_commitment_sats: 12500}, retry_at_ms: Date.now() + 900000, answer: {refused: {reason: {rate_limited: {retry_after_ms: 900000}}, observed_at_ms: Date.now()}}};
    await press('Approve');
    for (const text of ['The provider asks us to wait', 'You can try again from', 'for at most 12,500 sats']) says(text);
    check([...document.querySelectorAll('#m16-job button')].at(-1).disabled, 'not before that time');
    await shot('D2-wait');
    // More time that was approved and not sent goes on, unless a mode stands since then.
    const waiting = {phase: 'extension_approved', approval: {max_commitment_sats: 12500}};
    tap('#m4-back');
    await openServer(running({extension: waiting}));
    says('You approved more time. It is not added yet.');
    const unpinned = {standing_modes: [{mode: 'no_artifact_pin', label: 'An installation with no artifact pin'}]};
    await openServer(running({extension: waiting, ...unpinned}));
    check(!seen().includes('You approved more time.'), 'the old approval does not name the mode');
    world.price = undefined;
    world.more = {phase: 'extension_refused', approval: {max_commitment_sats: 11000}, retry_at_ms: Date.now() - 1, answer: {refused: {reason: {rate_limited: {retry_after_ms: 1}}, observed_at_ms: Date.now() - 1}}};
    await press('Add time');
    says('an installation with no artifact pin');
    await press('Approve');
    says('an installation with no artifact pin');
    const approvals = asks('approve_extension').length;
    world.more = {phase: 'extension_accepted'};
    await press('Try again');
    const renewed = asks('approve_extension');
    check(renewed.length === approvals + 1 && renewed.at(-1).approval.max_commitment_sats === 11000 && renewed.at(-1).approval.modes.join() === 'no_artifact_pin', 'one press is one new approval');
    // A payment request that was refused is asked for anew only on a press.
    world.machine = running();
    world.balance = {available_sats: 4000};
    world.more = ask => (ask.another_deposit ? invoice({id: 'd3', requested_sats: 7000}) : {refused: {reason: {rate_limited: {retry_after_ms: 1}}, observed_at_ms: Date.now() - 1000}});
    await openServer(running());
    await press('Add time');
    await press('Approve and pay');
    await press('Try again');
    says('7,000 sats');
    tap('#m4-back');
    // An invoice that has run out, or never arrived, is asked for anew on a press.
    for (const [more, text] of [[{expired: true, lightning: {invoice: null, cancelled: false}}, 'Get a new invoice'], [undefined, 'Ask for an invoice again']]) {
      world.more = ask => (ask.another_deposit ? invoice({id: 'd4', requested_sats: 7000}) : more ? invoice(more) : {unknown: true});
      await openServer(running());
      await press('Add time');
      await press('Approve and pay');
      await press(text);
      check(asks('advance_extension').at(-1).another_deposit === true, `“${text}” asks for one`);
      says('7,000 sats');
      tap('#m4-back');
    }
    // Nobody pays into a balance that was opened elsewhere since the page was read.
    world.balance = {phase: 'credential_rejected'};
    await openServer(running());
    await press('Add time');
    says('This browser can no longer open your balance');
    tap('#m4-back');
    world.balance = {available_sats: 4000};
    // While the provider wants fewer questions, what was read stays, and nothing is asked before its time.
    await openServer({phase: 'rate_limited', machine: {phase: 'rate_limited', retry_at_ms: Date.now() + 17000}, balance: {available_sats: 4000}});
    says('Paid until about');
    const reads = asks('machine_status').length;
    await openServer(running());
    check(asks('machine_status').length === reads && window.putOff.length === 1, 'the next read waits');
    const real = Date.now;
    Date.now = () => real() + 17100;
    await later();
    check(asks('machine_status').length === reads + 1, 'then it is read once');
    world.balance = {available_sats: 50000};
    // The lost answer: two dates, and the person's word.
    const before = {runway_until: iso(Date.now() + 20 * day), observed_at_ms: Date.now() - 60000};
    const open1 = {phase: 'extension_open', extension_key: 'x1', before, observed: {runway_until: iso(Date.now() + 50 * day), observed_at_ms: Date.now()}};
    await openServer(running({extension: open1}));
    if (document.body.dataset.screen !== 'machine-detail') { tap('#m4-back'); await openServer(running({extension: open1})); }
    for (const text of ['We do not know yet if the time was added', 'Paid until, before', 'Paid until, now', 'may be added, and paid, twice']) says(text);
    await shot('D2-lost');
    await press('Count it as not done');
    check(asks('dispose_extension')[0].continuation === 'as_if_not_done' && asks('dispose_extension')[0].key === 'x1', 'the word is kept');
    says('Running');
    // A command without a result holds more time back. Only a press says so.
    await openServer(running({extension: {phase: 'extension_waiting_for_command', waiting_for_commands: [{call: 1, kind: 'exec'}]}}));
    says('Paid until about');
    await press('Add time');
    world.answers = {approve_extension: () => ({phase: 'extension_waiting_for_command', waiting_for_commands: [{call: 1, kind: 'exec'}]})};
    await press('Approve');
    says('A command on this server has no result');
    await shot('D2-command');
    world.answers = undefined;
    // The paid time is over.
    const ends_at = iso(Date.now() + 3600000);
    await openServer(running({}, {state: 'stopped', grace: {ends_at}, committed_sats: 0}));
    for (const text of ['Switched off', 'Kept until', 'it stays in your balance, but this server and its disk are gone']) says(text);
    check(!visible(q('#m11-health')) && !visible(q('#m2-machine-live')), 'nothing to do on a server that is off');
    await shot('D3');
    world.more = {phase: 'extension_reviving'};
    await press('Add time and switch it on');
    says('The time counts from the moment the server runs.');
    world.machine = running({extension: {phase: 'extension_reviving'}}, {state: 'stopped'});
    await press('Approve');
    says('Switching your server on');
    await shot('D4');
    world.machine = running({extension: {phase: 'extension_revival_failed'}}, {state: 'stopped', grace: {ends_at}, committed_sats: 0});
    await later();
    says('The server could not be switched on');
    says('Nothing was charged.');
    check(!visible(q('#m2-machine-live')) && !visible(q('#m11-health')), 'and still nothing to do on it');
    await shot('D4b');
    await openServer(running({}, {state: 'stopped', grace: {ends_at: iso(Date.now() - 1000)}}));
    says('Its time is over');
    check(!seen().includes('Add time'), 'no more time after the end');
    // It is gone, for each reason.
    for (const [reason, text] of [['runway_over', 'Its paid time was over'], ['traffic_limit', 'more than its monthly limit'], ['rate_outage', 'no bitcoin price for too long'], ['other', 'It gave no reason we know.'], ['customer', 'You deleted it.']]) {
      await openServer(running({phase: 'gone'}, {state: 'deleted', end_reason: reason}));
      says(text, reason);
    }
    await shot('D6');
    tap('#m4-back');
    says('Deleted');
    void invoice;
  },

  // A press belongs to the server and the screen it was made on, also when the person has gone on meanwhile.
  async rentalPressOther({q, expect, check, asks, press, hide, send, serve, running, unpinned, twoServers}) {
    const {all, reads, hold, release, click, show, deletion} = await twoServers();
    await show('server-1');
    await deletion();
    // A read is under way when the deletion is pressed, and the other server is opened before it ends.
    hold('machine_status');
    hide(true);
    hide(false);
    send(all());
    await serve();
    await click('Delete server');
    await show('server-2');
    await release('machine_status', running());
    check(asks('delete').length === 0, `another server was deleted: ${JSON.stringify(asks('delete'))}`);
    expect('machine-detail', 'the other server stays open');
    // What was drawn beside the tick is what is approved, also when the server says something new meanwhile.
    await deletion();
    check(q('#m16-job').innerText.includes('v2'), 'the ID beside the tick');
    reads['server-2'] = (more, server) => running({...more, ...unpinned}, server);
    await press('Delete server');
    const {approval} = asks('delete').at(-1);
    check(approval.machine === 'server-2' && approval.vendor_id === 'v2' && approval.modes.length === 0, 'the approval beside the tick');
  },
  // Two servers that both gave no answer look alike: the button is the one of the server on the screen.
  async rentalTwoSilent({check, asks, press, twoServers}) {
    const {show, reads} = await twoServers();
    for (const name of ['server-1', 'server-2']) reads[name] = () => ({error: 'timeout'});
    for (const name of ['server-1', 'server-2', 'server-1']) await show(name, null);
    const before = asks('machine_status').length;
    await press('Try again');
    check(asks('machine_status').length === before + 1 && asks('machine_status').at(-1).machine === 'server-1', 'the press reads this server');
  },
  // An answer that comes late goes on with nothing, and is kept for its own server.
  async rentalLateAnswers({expect, check, asks, press, world, twoServers}) {
    const {hold, release, click, show, deletion} = await twoServers();
    await show('server-1');
    await press('Add time');
    hold('approve_extension');
    await click('Approve and pay');
    await show('server-2');
    const before = asks('machine_status').length;
    await release('approve_extension', {phase: 'extension_approved'});
    check(asks('advance_extension').length === 0, 'no payment for a screen that was left');
    check(asks('machine_status').slice(before).some(ask => ask.machine === 'server-1'), 'the first server is read again');
    expect('machine-detail', 'the person stays where they are');
    await show('server-1');
    const priced = asks('extension_price').length;
    hold('read');
    await click('Add time');
    workspace.go('home');
    await release('read', world.balance);
    check(asks('extension_price').length === priced, 'no price for a screen that was left');
    await show('server-1');
    await deletion();
    hold('delete');
    await click('Delete server');
    workspace.go('home');
    await release('delete', {phase: 'deletion_accepted'});
    expect('home', 'a deletion does not call the person back');
  },
  // The pass can end before the paid time. Said for a server that is reached with it, and for no other.
  async rentalPassEnd({q, open, expect, check, says, seen, press, send, report, world, owned, running, openServer, visible, shot}) {
    const pass = (status, days) => { world.pass = {status, remaining: 3, expires: Math.floor(Date.now() / 1000) + days * 86400}; };
    const silent = where => check(!/relay pass/i.test(seen()), `${where}: a word about the pass in: ${seen()}`);
    const renews = () => [...document.querySelectorAll('[data-rental-part] button')].some(node => visible(node) && node.textContent === 'Renew pass');
    await open(owned());
    await openServer(running());
    says('Your relay pass lasts until');
    check(!renews(), 'no renewal before the page offers one');
    says('192.0.2.10 · root · Via relay relay.example');
    await press('Add time');
    silent('a pass that outlasts the added time');
    // The server is paid for 20 days, and for 50 with the added time.
    pass('active', 40);
    await openServer(running());
    await press('Add time');
    says('Your relay pass lasts until');
    check(!renews(), 'no renewal yet');
    await shot('D2-pass');
    // The time of the warning begins while the page is open.
    pass('active', 7);
    world.pass.expires += 8;
    await openServer(running());
    check(!renews(), 'no renewal before the last week');
    const clock = Date.now;
    Date.now = () => clock() + 10000;
    for (const {run} of window.putOff.splice(0)) run();
    check(renews(), 'the renewal is offered from then on, before the relay answers again');
    pass('active', 3);
    await openServer(running());
    says('Your relay pass lasts until');
    await shot('D1-pass');
    await press('Renew pass');
    expect('home', 'the renewal');
    check(visible(q('#tau-pass-renew')) && document.activeElement === q('#tau-pass-renew'), 'the way leads to the button');
    pass('expired', -1);
    await openServer(running());
    says('Your relay pass is not active any more. Farseed cannot reach this server until you renew it.');
    check(renews(), 'an ended pass is renewed');
    await press('Add time');
    says('Your relay pass is not active any more.');
    // The person's own relay needs no pass, also while another server has one.
    const {poc_targets: [target]} = owned();
    send(report(owned({poc_targets: [{...target, relay: 'wss://own.example/'}]})));
    await openServer(running());
    says('Paid until about');
    silent('the server behind one’s own relay');
    await press('Add time');
    says('At most 11,000 sats');
    silent('more time behind one’s own relay');
  },
  // A paid time that is over stands on Home, first in the list, whatever this phone last read on the server itself.
  async rentalHomeLabel({check, serve, settled, message, send, posted, iso, running, twoServers}) {
    const {reads, show} = await twoServers();
    // The page asks one server at a time.
    const heard = new Set(), next = () => posted().map(item => item.request?.server_health).find(item => item && !heard.has(item.request));
    for (let ask = next(); ask; ask = next()) {
      heard.add(ask.request);
      message({server_health: {request: ask.request, generation: '1', machine: ask.machine, health: {checked_utc: Math.floor(Date.now() / 1000), state: 'read', load1: 12, cores: 2,
        mem_total: 4096, mem_available: 2048, disk_total: 40960, disk_available: ask.machine === 'server-1' ? 1024 : 20480, uptime_secs: 3600, units: [], failed_units: []}}});
      await settled();
    }
    check(heard.size === 2, `both servers were read: ${heard.size}`);
    reads['server-2'] = () => running({}, {id: 'v2', state: 'stopped', grace: {ends_at: iso(Date.now() + 3600000)}, committed_sats: 0});
    await show('server-2');
    workspace.go('home');
    await serve();
    const rows = [...document.querySelectorAll('#m2-home-machines [data-machine-name]')], over = rows.find(row => row.dataset.machineName === 'server-2');
    check(over.querySelector('.pill').textContent === 'Paid time is over' && !over.querySelector('.health-meter'), `the health hides the rental: ${over.innerText}`);
    check(rows[0] === over, `the most urgent is not first: ${rows[0].innerText}`);
    // While the vault checks its saved work it names no servers. That does not make a saved one an open order.
    for (const lifecycle_state of ['suspended', 'reconciling', 'ended']) {
      send({state: 'unlocked', lifecycle_state, seed_backup_stage: 'inactive'});
      await settled();
      check(!/Purchase in progress/.test(document.querySelector('#m2-home-machines').textContent), `${lifecycle_state}: a saved server is called an open order`);
    }
  },
  // The details for the provider name the server of the page they stand on, not an order that is under way.
  async rentalDetails({open, says, check, press, world, account, running, owned, openServer, offer}) {
    const vault = owned();
    account({phase: 'operation', approval: {offer: offer('small', 2, 4, 40), region: 'nbg1', machine: 'server-9', relay: 'wss://relay.example/', max_commitment_sats: 11000}});
    world.advance = {phase: 'operation', operation: {id: 'o9', status: 'running'}};
    await open(vault);
    await openServer(running());
    await press('Add time');
    // The balance does not cover the time and the server could not be read: no payment is asked for.
    world.more = {phase: 'extension_needs_fresh_read', deposit_sats: 7000};
    await press('Approve and pay');
    says('The server could not be read');
    says('No new payment was asked for.');
    world.more = {refused: {reason: 'suspended', observed_at_ms: Date.now()}};
    await press('Try again');
    says('The provider has blocked your balance');
    let copied;
    Object.defineProperty(navigator, 'clipboard', {configurable: true, value: {writeText: async text => { copied = text; }}});
    await press('Copy details for the provider');
    check(/Server: server-1\n/.test(copied) && !/server-9|o9/.test(copied), `the details: ${copied}`);
  },
  // Hidden during the first read of a server, the page asks nothing until it is back.
  async rentalHidden({open, check, asks, says, settled, serve, hide, send, report, world, owned}) {
    world.answers = {machine_status: () => undefined};
    await open(owned());
    workspace.showServer('server-1');
    await serve();
    hide(true);
    await settled();
    const before = asks('machine_status').length;
    await settled();
    check(asks('machine_status').length === before, 'a hidden page asks nothing');
    world.answers = undefined;
    hide(false);
    send(report(owned()));
    await serve();
    says('Paid until about');
  },
  // The balance is opened again on the server's page, and on the price of more time.
  async rentalReopened({q, open, check, asks, says, press, world, running, owned, openServer}) {
    await open(owned());
    await openServer({phase: 'credential_rejected', machine: {phase: 'credential_rejected'}});
    const reopen = async () => {
      says('This browser can no longer open your balance');
      world.balance = {available_sats: 4000};
      world.machine = running();
      world.answers = {restore: () => ({restored: true})};
      q('#m16-reopen-code').value = 'pvd_r_code';
      await press('Open balance');
      world.answers = undefined;
    };
    await reopen();
    says('Paid until about');
    world.balance = {phase: 'credential_rejected'};
    await press('Add time');
    await reopen();
    says('At most 11,000 sats.');
    check(asks('advance_extension').length === 0 && asks('approve_extension').length === 0, 'no payment without an approval');
  },
  // A wait and a paid time end by the clock alone.
  async rentalClock({q, open, check, says, press, later, world, running, owned, openServer, iso, invoice}) {
    const last = slot => [...document.querySelectorAll(`${slot} button`)].at(-1);
    world.machine = {phase: 'rate_limited', machine: {phase: 'rate_limited', retry_at_ms: Date.now() + 10000}};
    await open(owned());
    await openServer(world.machine);
    check(last('#m16-server').textContent === 'Try again' && last('#m16-server').disabled, 'the server’s page waits');
    await later();
    check(!last('#m16-server').disabled, 'and stops waiting');
    await openServer(running());
    await press('Add time');
    world.more = {phase: 'extension_refused', approval: {max_commitment_sats: 11000}, retry_at_ms: Date.now() + 10000, answer: {refused: {reason: {ceiling_exceeded: {retry_after_ms: 10000}}, observed_at_ms: Date.now()}}};
    await press('Approve and pay');
    check(last('#m16-job').textContent === 'Try again' && last('#m16-job').disabled, 'not before its time');
    await later();
    says('You can try again now.');
    check(!last('#m16-job').disabled, 'after its time');
    world.more = invoice({id: 'd2', requested_sats: 7000});
    q('#m4-back').click();
    await openServer(running({}, {state: 'stopped', grace: {ends_at: iso(Date.now() + 10000)}, committed_sats: 0}));
    await press('Add time and switch it on');
    says('At most 11,000 sats.');
    await later();
    says('It is too late to add time');
  },
  // The price of more time: one question for a press, whatever the list of sizes says, and no approval without its answer.
  async rentalPrice({open, check, asks, says, seen, press, hide, send, serve, report, world, running, owned, openServer, shot}) {
    world.offers = [];
    await open(owned());
    await openServer(running({offer: null}));
    const asked = () => asks('extension_price').length;
    const none = () => check(!/Approve/.test(document.querySelector('#m16-job').innerText) && asks('approve_extension').length === 0, 'nothing to approve');
    await press('Add time');
    says('At most 11,000 sats.');
    check(asked() === 1 && JSON.stringify(asks('extension_price')[0]) === JSON.stringify({action: 'extension_price', machine: 'server-1', additional_seconds: 2592000}), 'the question');
    document.querySelector('#m4-back').click();
    for (const [price, text, name] of [[{refused: {reason: {halted: 'rate_unavailable'}, observed_at_ms: 0}}, 'The provider has no price for this server now', 'D2-noprice'],
      [{phase: 'no_network'}, 'The provider does not answer'], [{refused: {reason: 'extension_unsupported', observed_at_ms: 0}}, 'The provider does not add time to this server now'],
      [{phase: 'extension_price_accepted'}, 'the provider took it as an order', 'D2-wrong']]) {
      world.price = price;
      await openServer(running());
      const before = asked();
      await press('Add time');
      says(text);
      none();
      check(asked() === before + 1, 'one question for a press');
      if (name) await shot(name);
      document.querySelector('#m4-back').click();
    }
    // Hidden before the answer: the page does not ask by itself.
    world.price = undefined;
    await openServer(running());
    world.answers = {extension_price: () => undefined};
    await press('Add time');
    const before = asked();
    world.answers = undefined;
    hide(true);
    hide(false);
    send(report(owned()));
    await serve();
    check(asked() === before, 'no question without a press');
    none();
    await press('Try again');
    says('At most 11,000 sats.');
    check(!seen().includes('does not answer') && asked() === before + 1, 'one more question');
    // A payment that goes on after the page was hidden is no silent provider.
    await openServer(running({extension: {phase: 'extension_approved', approval: {modes: []}}}));
    world.more = () => undefined;
    await press('Go on with adding time');
    hide(true);
    hide(false);
    for (let drawn = 0; drawn < 2; drawn++) {
      send(report(owned()));
      await serve();
    }
    check(!seen().includes('does not answer'), 'the payment goes on');
  },
  // After an error the page says what the worker shows, and no more.
  async rentalErrors({q, open, check, says, seen, press, world, running, owned, openServer, iso, unpinned}) {
    await open(owned());
    await openServer(running());
    await press('Add time');
    world.more = {error: 'refused'};
    world.machine = running({extension: {phase: 'extension_approved', approval: {modes: []}}, ...unpinned});
    await press('Approve and pay');
    says('Your approval no longer matches this server. Approve again.');
    check(!seen().includes('does not answer'), 'the provider is not blamed');
    const grace = running({}, {state: 'stopped', grace: {ends_at: iso(Date.now() + 3600000)}, committed_sats: 0});
    for (const [action, view, text] of [['delete', grace, 'Nothing was deleted.'], ['delete', {error: 'timeout'}, 'We do not know yet if your deletion arrived.'],
      ['delete', running({deletion: {phase: 'delete_approved'}}), 'We do not know yet if your deletion arrived.'],
      ['approve_extension', running(), 'Nothing was approved.'], ['approve_extension', {error: 'timeout'}, 'We do not know yet if more time was approved.']]) {
      await openServer(running());
      if (action === 'delete') {
        for (const fold of document.querySelectorAll('#m16-server details')) fold.open = true;
        await press('Delete server');
        q('#m16-delete').click();
      } else await press('Add time');
      world.answers = {[action]: () => ({error: 'timeout'})};
      world.machine = view;
      await press(action === 'delete' ? 'Delete server' : 'Approve and pay');
      world.answers = undefined;
      says(text);
    }
  },

  // The setup of a server that the provider deleted is not called unfinished on the first screens.
  async rentalDeletedSetup({q, open, check, asks, says, world, owned, running, openServer, serve, visible, send, report, settled}) {
    const goal = 'Install and configure these selected tools on this machine: Hermes, Codex.\nStep 1 (Pre-change restore point): Verified restore point 20261222T230000Z-a1b2c3d4 was saved on this server before this change; keep it untouched.';
    const vault = owned({sessions: [], tasks: [{id: 't1', revision: 3, machine: 'server-1', start_session: 's1', status: 'paused', pause_reason: 'Stopped.', goal, requests: 0, steps: 1,
      limits: {requests: 100, steps: 200}, completed: [], verification: [], cycle_timings: []}]}), unfinished = () => report(vault);
    await open(vault);
    await openServer(running());
    const home = async () => { workspace.go('home'); await serve(); };
    await home();
    check(visible(q('#m15-work')) && q('#m15-work-state').textContent === 'The setup of server-1 is not finished.', 'a server that runs');
    await openServer(running({phase: 'gone'}, {state: 'deleted', end_reason: 'customer'}));
    says('You deleted it.');
    // The same after the vault was opened anew: its record names it, and nobody is asked.
    let reads;
    for (const again of [false, true]) {
      if (again) {
        world.status = {...world.status, phase: 'enrolled', machines: [], gone: ['server-1']};
        reads = asks('machine_status').length;
        send({state: 'locked', seed_backup_stage: 'inactive'});
        await settled();
        send(unfinished());
        await serve();
      }
      await home();
      check(!visible(q('#m15-work')), `a server that is gone: ${q('#m15-work').innerText}`);
      check(q('[data-machine-name="server-1"] .pill').textContent === 'Deleted', `Home says so: ${q('[data-machine-name="server-1"]').innerText}`);
    }
    check(asks('machine_status').length === reads, 'a server that is gone costs a question');
  },
  // A server of the person's own is no rental, and an order without a server yet is no question about one.
  async rentalNotRented({open, check, asks, seen, world, account, endpoint, openServer, orderSmall, send, report, serve, settled}) {
    account();
    world.answers = {machine_status: () => ({error: 'refused'})};
    await open({setup: [], poc_targets: [{...endpoint, pin: 'SHA256:' + 'A'.repeat(43)}]});
    for (let turn = 0; turn < 2; turn++) await openServer();
    check(!/does not answer|Give up this server/.test(seen()) && !document.body.dataset.rented, `a rental on a server of one's own: ${seen()}`);
    const reads = asks('machine_status').length;
    workspace.go('home');
    await orderSmall();
    send({state: 'locked', seed_backup_stage: 'inactive'});
    await settled();
    send(report());
    await serve();
    check(world.status.approval && !world.status.machines.length && asks('machine_status').length === reads, 'an order without a server is read as one');
  },
  // STA-24: a command without a result holds more time and the deletion back, until the person goes on without it.
  async rentalOpenCommand({q, open, check, asks, says, seen, press, send, report, serve, world, owned, running, openServer, visible, shot}) {
    const waits = (...calls) => ({extension: {phase: 'extension_waiting_for_command', waiting_for_commands: calls.map(call => ({call, kind: 'exec'}))}});
    const start = async () => { q('#m16-server details').open = true; await press('Delete server'); }, button = text => [...document.querySelectorAll('#m16-job button, #m16-server button')].find(node => visible(node) && node.textContent === text);
    const live = {sessions: [{identity: 's1', session_state: 'live', bound_set: ['server-1'], goal: null}]};
    await open(owned(live));
    await openServer(running(waits(57)));
    world.answers = {extension_price: () => waits(57).extension};
    await press('Add time');
    says('Wait for its result, or end the session first.');
    check(!q('[id^=m16-open]'), 'nothing is settled beside an open session');
    send(report(owned({sessions: []})));
    await serve();
    says('A command on this server has no result');
    says('It may have run, and may still run late. Farseed will not know.');
    check(!/failed|did not run/.test(q('#m16-server').innerText), 'no word about how it ended');
    const settled = () => { world.machine = running(); return {phase: 'commands_settled', outcome: 'unknown'}; };
    world.answers = {settle_commands: settled};
    q('[id^=m16-open]').click();
    await press('Go on without its result');
    check(button('Add time'), 'more time can be asked for again');
    // The deletion shows it too. What is open now differs from what was shown: nothing happens, and the tick is gone.
    await openServer(running(waits(57)));
    await start();
    says('command 57');
    check(!q('#m16-delete') && button('Go on without its result').disabled, 'no deletion yet, and a tick first');
    await shot('D5-command');
    q('[id^=m16-open]').click();
    world.machine = running(waits(57, 61));
    world.answers = {settle_commands: () => ({error: 'refused'})};
    await press('Go on without its result');
    says('Nothing was changed. Look at the open commands again.');
    says('command 57, command 61');
    check(!q('[id^=m16-open]').checked && button('Go on without their results').disabled, 'the tick is cleared');
    q('[id^=m16-open]').click();
    world.answers = {settle_commands: settled};
    await press('Go on without their results');
    says('Farseed goes on without those results.');
    check(JSON.stringify(asks('settle_commands').map(({calls}) => calls)) === '[[57],[57],[57,61]]', 'exactly the commands that were shown');
    says('Nothing was deleted, and no time was added.');
    check(asks('delete').length === 0 && button('Delete server').disabled && !q('#m16-delete').checked, 'the deletion has its own tick');
    check(!seen().includes('has no result'), 'nothing is open any more');
    // One more command is lost later: the new choice takes the place of the one that stands, and says so.
    const later = waits(61);
    later.extension.standing_calls = [{call: 57, kind: 'exec'}, {call: 58, kind: 'destroy'}];
    for (const [machine, text] of [[running(), 'That command is not open any more.'], [{error: 'lost'}, 'We do not know yet if your choice was saved.'],
      [{phase: 'rate_limited', retry_at_ms: Date.now() + 60000}, 'We do not know yet if your choice was saved.']]) {
      await openServer(running(later));
      await start();
      says('This choice replaces an earlier one about command 57 and your deletion request.');
      // The answer is lost. Only what the next read shows is said.
      world.answers = {settle_commands: () => { world.machine = machine; return {error: 'lost'}; }};
      q('[id^=m16-open]').click();
      await press('Go on without its result');
      says(text);
      check(!seen().includes('Nothing was changed'), 'the choice may be saved');
    }
  },
  // Deleting: one approval, a lost answer, a request that never arrived, and a server that never proved itself.
  async rentalDelete({q, open, tap, expect, check, seen, asks, says, press, later, world, running, owned, openServer, serve, report, send, endpoint, visible, shot}) {
    await open(owned({sessions: [{identity: 's1', session_state: 'live', bound_set: ['server-1'], goal: null}]}));
    document.querySelector('[data-machine-name="server-1"]').click();
    await openServer(running({standing_modes: [{mode: 'no_artifact_pin', label: 'An installation with no artifact pin'}]}));
    const start = async () => { for (const fold of document.querySelectorAll('#m16-server details')) fold.open = true; await press('Delete server'); };
    await start();
    says('End the session first.');
    check(!q('#m16-delete'), 'no deletion while a session is open');
    check(asks('delete').length === 0, 'nothing is sent');
    send(report(owned({sessions: [], restored: true})));
    await serve();
    says('Delete server-1 at 192.0.2.10 with everything on it.');
    says('The server’s ID at Example Cloud: v1');
    says('an installation with no artifact pin');
    says('If another phone is still working on this server, that work is lost too.');
    const act = [...document.querySelectorAll('#m16-job button')].at(-1);
    check(act.disabled, 'a tick first');
    await shot('D5');
    tap('#m16-delete');
    await press('Delete server');
    check(JSON.stringify(asks('delete')[0].approval) === JSON.stringify({machine: 'server-1', vendor_id: 'v1', acknowledge_destruction: true, abandon_unfinished: false, modes: ['no_artifact_pin']}), `the approval: ${JSON.stringify(asks('delete')[0].approval)}`);
    says('The server is being deleted');
    await shot('D5-sent');
    check(!seen().includes('The server ends later'), 'no later end is named');
    world.machine = running({phase: 'deletion_accepted', deletion: {phase: 'deletion_accepted'}}, {state: 'cancellation_scheduled', ends_at: new Date(Date.now() + 5 * 86400000).toISOString()});
    await later();
    says('The server ends later');
    says('Until it has ended, it is still paid from your balance');
    world.machine.machine.ends_at = new Date(Date.now() - 1000).toISOString();
    await later();
    says('The server ends later');
    world.machine = running({phase: 'gone'}, {state: 'deleted', end_reason: 'customer'});
    await later();
    says('You deleted it.');
    await openServer(running({deletion: {phase: 'deletion_unknown'}}));
    says('We do not know yet if your deletion arrived');
    check(window.putOff.length === 1, 'it is asked again by itself');
    await shot('D5-unknown');
    world.machine = running({deletion: {phase: 'deletion_not_found', key: 'k2', observed_at_ms: Date.now()}});
    await later();
    says('The provider shows no deletion from you');
    await shot('D5-lost');
    await press('Delete it again');
    check(asks('dispose_delete')[0].key === 'k2' && asks('delete').length === 1, 'the lost one is settled, and nothing is sent without a new approval');
    expect('rented-server', 'a new approval');
    tap('#m4-back');
    await openServer(running({deletion: {phase: 'deletion_failed', operation: {id: 'o2'}}}));
    says('The provider did not delete the server');
    // A server that did not prove itself is given up from its order.
    world.status = {...world.status, phase: 'first_contact', approval: null};
    world.advance = {phase: 'first_contact', endpoint, status: {refused: 'host-certificate-refused'}};
    world.machine = running();
    send(report(owned({poc_targets: []})));
    workspace.go('home');
    await serve();
    document.querySelector('[data-machine-name="server-1"]').click();
    await serve();
    await press('Delete this server');
    says('Delete server-1 at 192.0.2.10');
    tap('#m16-delete');
    world.status = {...world.status, phase: 'deleting'};
    await press('Delete server');
    check(asks('delete').at(-1).approval.abandon_unfinished === true, 'as an unfinished server');
    says('The server is being deleted');
    check(visible(q('#m16-server')), 'on the page of the server');
  },

  // Both providers on one page: one choice, and each review names the other's open order.
  async rentalBeside({q, open, tap, expect, check, serve, asks, says, cards, press, world, account, order, report, send, hide, visible, shot, posted}) {
    account();
    const {report: listed, review} = order(), first = {provider_catalogue: listed.provider_catalogue};
    await open(first);
    tap('#m2-new');
    await serve();
    check(cards().length === 2 && visible(q('#m4-offer-cards button')), 'both lists are shown');
    expect('rent-server', 'two providers');
    await shot('A1-both');
    tap(cards()[0]);
    check(!visible(q('#tau-provider-size-choice')), 'the other form rests');
    expect('rent-server', 'a size of the second provider');
    tap(q('#m4-offer-cards button'));
    check(cards().every(card => card.getAttribute('aria-pressed') === 'false') && visible(q('#tau-provider-size-choice')), 'one choice at a time');
    q('#tau-provider-image').value = '3';
    // The relay pass is sold only while this server is for sale as shown.
    tap(cards()[0]);
    world.pass = {status: 'none', terms: {operator: 'Example relay', price_sat: 100, length_secs: 86400, max_destinations: 4}};
    q('#tau-pass-retry').hidden = false;
    q('#tau-provider-relay').dispatchEvent(new Event('input', {bubbles: true}));
    await press('Continue');
    says('plus 100 sats for 1 day of relay access. You pay them separately.');
    await press('Buy the relay pass first');
    check(document.activeElement === q('#tau-pass-text') && asks('approve').length === 0, 'the order leads to the pass');
    await shot('A2-pass');
    const buys = () => posted().filter(item => item.request?.relay_pass?.request.op === 'buy').length;
    world.offers = [];
    await press('Buy relay pass');
    check(buys() === 0, 'no pass for a server that is gone');
    says('No relay pass was bought.');
    await shot('A2-gone');
    tap('#m4-back');
    await serve();
    // An order at the second provider whose end is unknown: its sizes rest, the other provider's do not.
    world.offers = [structuredClone(asks('quote')[0].offer)];
    world.pass = {status: 'active', remaining: 3, expires: Math.floor(Date.now() / 1000) + 90 * 86400};
    account({phase: 'unknown', approval: {machine: 'server-1', offer: world.offers[0], region: 'nbg1', relay: 'wss://relay.example/', max_commitment_sats: 11000}});
    world.advance = {phase: 'unknown', unknown: true, order_key: 'k1'};
    hide(true);
    hide(false);
    send(report(first));
    await serve();
    workspace.go('home');
    expect('home', 'an open order');
    check(q('[data-machine-name="server-1"]').innerText.includes('Purchase in progress'), 'the order is named on Home');
    tap('[data-machine-name="server-1"]');
    await serve();
    says('We do not know yet if your order arrived');
    await press('Look at other servers');
    says('Your order at Example Cloud is still open');
    check(cards().length === 0 && visible(q('#m4-offer-cards button')), 'only the other provider sells now');
    expect('rent-server', 'an unknown order beside the other sizes');
    await shot('C5-shop');
    tap(q('#m4-offer-cards button'));
    q('#tau-provider-image').value = '3';
    tap('#tau-provider-selection-form button[type=submit]');
    const reviewed = {...report(first), provider_selection_reviewed: posted().map(item => item.request?.provider_request).filter(item => item?.action === 'select').at(-1).request,
      procurement: review.procurement};
    send(reviewed);
    await serve();
    expect('rent-confirm', 'the review of the other provider');
    says('Your order for server-1 at Example Cloud is still open. It may be billing.');
    check(visible(q('#tau-provider-order')) && !visible(q('#m16-review')), 'it is the other order');
    await shot('A2-other');
    // The other way round.
    account();
    hide(true);
    hide(false);
    const invoice = {...report(first), procurement: {phase: 'payment_readiness', machine: 'rented-a', vm_id: 7, payment: {id: 8, vm_id: 7, is_paid: false,
      expires: new Date(Date.now() + 900000).toISOString(), amount: 100000, tax: 0, processing_fee: 0, currency: 'BTC', data: {lightning: 'lnbc1000synthetic'}}}};
    send(invoice);
    await serve();
    expect('rent-pay', 'the payment of the other order');
    await press('Look at the servers of Example Cloud');
    check(cards().length === 1 && !visible(q('#m4-offer-cards')), 'only the second provider sells now');
    tap(cards()[0]);
    await press('Continue');
    says('Your order for rented-a at the other provider is still open. It may be billing.');
    expect('rent-confirm', 'the review names the other open order');
  },
};

// The settings each scenario's page loads.
export const settingsOf = {
  rentalNoSettings: undefined, rentalOriginOnly: Object.fromEntries(Object.entries(rentalSettings).filter(([name]) => !name.startsWith('provisiond_') || name === 'provisiond_origin')),
  rentalIncomplete: without('provisiond_contact'), rentalUnusable: {...rentalSettings, provisiond_terms: 'http://balance.example/terms'},
};
