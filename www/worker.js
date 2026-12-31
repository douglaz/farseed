// The harness worker alone holds the seed and keys. Only the dedicated seed-backup display
// carries words to the page; re-entry and passphrase buffers are zero-filled by the module.
import init, { spec_commit, open, create, unlock, seed_backup_display, seed_backup_answer, seed_backup_reentry, seed_backup_skip, seed_backup_redisplay, setup_approve, setup_answer, bind, goal_request, accept_page_goal, TaskPublication, requirements_answer, delivery_request, retire_runtime, sweep_inference, lifecycle_transition, publication_generation, publish_report, verify_inference_clock, withdraw_reinstall } from './pkg/tau_web.js';
import { identify_execution, wake_tasks, task_presence, poc_configure, poc_key_is_set, poc_enroll, poc_bind, poc_public_keys, poc_accept, poc_download, poc_machine_files, poc_machine_download, poc_probe, poc_points, publish_task_details, publish_delivery_details, check_page_aggregate } from './pkg/tau_web.js';
import { credit_request, leftover_read } from './pkg/tau_web.js';
import { relay_pass_request, relay_pass_reply, relay_pass_settle, deployment_configure, provider_configure, provider_key_is_set, provider_visibility, provider_action_delay, provider_request as ask_provider, provider_recovery_check, provisiond_request } from './pkg/tau_web.js';
// The engine asks one server provider at a time and refuses a second question meanwhile. Each of the two
// waits for the other, so that a page that rents from both shows no error for it.
let provisiondTurn;
const provider_request = async request => {
  if (provisiondTurn) await provisiondTurn.catch(() => {});
  return ask_provider(request);
};
const askProvisiond = async (request, current) => {
  for (;;) {
    try { return await provisiond_request(provisiondOrigin, request); }
    catch (error) {
      if (error !== 'Provisioning is already working; wait for its report.' || !current()) throw error;
      await new Promise(resolve => setTimeout(resolve, 300));
      if (!current()) throw error;
    }
  }
};
import { publish_unlock_worker_timings } from './pkg/tau_web.js';
import { erase_closed_vault, restore, server_list } from './pkg/tau_web.js';
import { poc_held, poc_devices, poc_pairing_keys, poc_trial } from './pkg/tau_web.js';
import { conversation_turn } from './pkg/tau_web.js';
import { poc_connect } from './pkg/tau_web.js';

const unlockNow = performance.now.bind(performance);
// Marks belong to one unlock request and are passed explicitly, so a request that interleaves
// during the awaited unlock never adds its own JSON work to them.
const unlockJson = (marks, operation, value) => {
  if (!marks) return operation(value);
  const started = unlockNow();
  try { return operation(value); }
  finally { marks.worker_json_ms += unlockNow() - started; }
};

const clearInput = request => {
  if (request?.provider_request && Object.hasOwn(request.provider_request, 'email')) delete request.provider_request.email;
  if (request?.provisiond?.ask && typeof request.provisiond.ask === 'object') {
    delete request.provisiond.ask.invitation;
    delete request.provisiond.ask.recovery;
  }
  for (const field of ['create','unlock','seed_backup_redisplay','seed_backup_reentry']) {
    if (request?.[field] instanceof Uint8Array) request[field].fill(0);
  }
  for (const field of ['words', 'passphrase']) {
    if (request?.restore?.[field] instanceof Uint8Array) request.restore[field].fill(0);
  }
  for (const field of ['poc_configure','provider_configure','deployment']) {
    if (request?.[field]?.key instanceof Uint8Array) request[field].key.fill(0);
  }
};
// A fresh page worker gets one execution identity before it can receive authority.
let incarnation;
let deployment;
let provisiondOrigin;
let initialPresence;
let retirementRequested = false;
const lockWait = new AbortController();
// Fetch and compile while the page prepares its deployment initialization. Watch a
// second stream so Chromium's wasm code cache keeps the original response metadata.
const reportDownload = async (body, total) => {
  const reader = body.getReader();
  let loaded = 0, lastUpdate = -Infinity;
  for (;;) {
    const {done, value} = await reader.read();
    if (!done) loaded += value.byteLength;
    const now = performance.now();
    if (done || now - lastUpdate >= 500) {
      postMessage({app_loading: {loaded, total, complete: done}});
      lastUpdate = now;
    }
    if (done) return;
  }
};
const wasmReady = (async () => {
  const wasmUrl = new URL('./pkg/tau_web_bg.wasm', import.meta.url);
  const response = await fetch(wasmUrl);
  if (!response.ok) throw Error('The app download failed.');
  const length = Number(response.headers.get('Content-Length'));
  // For compressed responses the header counts encoded bytes and the stream counts decoded bytes.
  const total = !response.headers.has('Content-Encoding') && Number.isSafeInteger(length) && length > 0 ? length : null;
  const progress = response.body && reportDownload(response.clone().body, total);
  await Promise.all([init({module_or_path: response}), progress]);
})().then(() => ({error: null}), error => {
  // Settle even if defaults have not arrived yet; no unhandled rejection window.
  postMessage({app_load_failed: true});
  return {error};
});
await new Promise(resolve => {
  onmessage = ({data}) => {
    if (incarnation && data?.incarnation === incarnation && data.request?.task_presence) {
      initialPresence = data.request.task_presence;
      return;
    }
    if (!incarnation && data && Object.keys(data).every(k => ['initialize','deployment','presence'].includes(k)) && typeof data.initialize === 'string') {
      incarnation = data.initialize;
      deployment = data.deployment;
      initialPresence = data.presence;
      resolve();
    } else {
      // Retirement can arrive while the page is still reading deployment defaults.
      if (!incarnation && typeof data?.incarnation === 'string' && typeof data.generation === 'string' &&
          data.request && Object.keys(data.request).length === 1 && data.request.retire_runtime === true) {
        incarnation = data.incarnation;
        retirementRequested = true;
        resolve();
      }
      if (incarnation && data?.incarnation === incarnation && typeof data.generation === 'string' &&
          data.request && Object.keys(data.request).length === 1 && data.request.retire_runtime === true) {
        retirementRequested = true;
        lockWait.abort();
      }
      clearInput(data?.request ?? data);
    }
  };
});
try {
  const result = await wasmReady;
  if (result.error) throw result.error;
  identify_execution(incarnation);
  task_presence(initialPresence?.visible === true, initialPresence?.online === true);
  try {
    const accepted = await deployment_configure(typeof deployment?.origin === 'string' ? deployment.origin : undefined,
      deployment?.key instanceof Uint8Array ? deployment.key : new Uint8Array(),
      typeof deployment?.public_fields === 'string' ? deployment.public_fields : '{}');
    if (accepted) {
      const origin = JSON.parse(deployment?.public_fields ?? '{}').provisiond_origin;
      if (typeof origin === 'string' && origin.startsWith('https://')) provisiondOrigin = new URL(origin).origin;
    }
    postMessage({deployment_ready: accepted});
  } finally {
    if (deployment?.key instanceof Uint8Array) deployment.key.fill(0);
    deployment = undefined;
  }
  postMessage({ harness_ready: spec_commit() });
} catch (error) {
  postMessage({ harness_error: String(error) });
  throw error;
}

// STA-1 and STA-7: one writer. The lock is exclusive and store-wide, taken before the store is
// read and held for this worker's whole life; while another worker holds it, this one queues.
const held = (options) =>
  new Promise((acquired, refused) =>
    navigator.locks.request('tau-web-store', options, (lock) => {
      acquired(lock !== null);
      return lock && new Promise(() => {});
    }).catch(refused));
try {
  if (!retirementRequested && !(await held({ ifAvailable: true }))) {
    postMessage({ store: { store_state: 'in-use' } });
    await held({ signal: lockWait.signal });
  }
} catch (error) {
  if (!retirementRequested || error.name !== 'AbortError') throw error;
}
if (retirementRequested) {
  await retire_runtime();
  postMessage({ runtime_retired: true });
  // The page terminates this incarnation. It never opens the store or grants authority.
  await new Promise(() => {});
}
let paymentTimer = null;
let pageVisible = true;
let lastReport = null;
// The last old stamp of the saved secrets that the page asked with and that brought it a report.
let staleHoldings;
// The newest session list from either a store report or a task publication (End publishes only through the latter),
// so a fresh key submitted after End is compared with the sessions the page shows, not with a stale store report.
let latestSessions = null;
const paymentsEligible = () => !retirementRequested && pageVisible && lastReport?.state === 'unlocked' && !['suspended','reconciling','ended'].includes(lastReport?.lifecycle_state);
const pendingCredit = () => {
  const invoice = lastReport?.credit?.invoices?.at(-1);
  return paymentsEligible() && invoice && !['paid','expired_unpaid','abandoned'].includes(invoice.outcome) && Date.now()/1000 <= invoice.expires_at + 60 ? invoice.id : null;
};
const unpaidMachine = () => {
  const machine = lastReport?.procurement?.payment;
  return paymentsEligible() && machine && !machine.is_paid && !lastReport.procurement?.target && provider_key_is_set() ? machine.id : null;
};
const pendingMachine = () => unpaidMachine() && Date.now() <= Date.parse(lastReport.procurement.payment.expires) + 60000 ? unpaidMachine() : null;
const schedulePayments = () => {
  if (paymentTimer || !paymentsEligible()) return;
  const creditPending = pendingCredit();
  const machinePending = pendingMachine();
  if (!creditPending && !machinePending) return;
  paymentTimer = setTimeout(async () => {
    paymentTimer = null;
    if (!paymentsEligible()) return;
    const generation = publication_generation();
    if (creditPending && pendingCredit() === creditPending) await reportStore(await credit_request(JSON.stringify({action:'poll'})), generation, '', 'credit', true);
    if (machinePending && pendingMachine() === machinePending) await reportStore(await provider_request(JSON.stringify({action:'payment_check'})), generation, '', 'machine', true);
    schedulePayments();
  }, 5000);
};
let readinessTimer = null;
let readinessBusy = false;
let readinessIdentity = null;
let readinessReturn = null;
let readinessReads = 0;
let readinessLifecycle = 0;
const readyPurchase = () => {
  const p = lastReport?.procurement;
  return paymentsEligible() && provider_key_is_set() && p?.payment?.is_paid === true &&
    p.paid_at != null && !p.target && p.phase !== 'terms_changed' ? p : null;
};
const readinessExpired = p => Date.now()/1000 >= p.paid_at + p.readiness_wait_seconds;
const armReadiness = (p, delay) => {
  const identity = JSON.stringify(p.identity);
  readinessTimer = setTimeout(async () => {
    readinessTimer = null;
    if (!readyPurchase() || JSON.stringify(readyPurchase().identity) !== identity) { scheduleReadiness(); return; }
    if (readinessExpired(readyPurchase())) { await reportStore(await open(), publication_generation(), '', 'machine', true); return; }
    await readinessRead();
  }, Math.min(delay, Math.max(0, (p.paid_at + p.readiness_wait_seconds)*1000 - Date.now())));
};
const readinessRead = async (immediate = false) => {
  const p = readyPurchase();
  if (!p || readinessExpired(p)) return;
  const identity = JSON.stringify(p.identity);
  if (readinessBusy) { if (immediate) readinessReturn = identity; return; }
  const floor = provider_action_delay();
  if (floor > 0) { stopReadiness(); armReadiness(p, floor); return; }
  readinessBusy = true;
  readinessReads++;
  const generation = publication_generation();
  try {
    const report = await provider_request(JSON.stringify({action:'readiness_check'}));
    if (readyPurchase() && JSON.stringify(readyPurchase().identity) === identity) readinessIdentity = identity;
    await reportStore(report, generation, '', 'machine', true);
  } finally {
    readinessBusy = false;
    const queued = readinessReturn; readinessReturn = null;
    const current = readyPurchase();
    if (queued && current && JSON.stringify(current.identity) === queued && !readinessExpired(current)) {
      stopReadiness(); armReadiness(current, provider_action_delay());
    } else scheduleReadiness();
  }
};
const scheduleReadiness = () => {
  const p = readyPurchase();
  if (!p || readinessExpired(p)) { clearTimeout(readinessTimer); readinessTimer = null; return; }
  if (readinessTimer || readinessBusy) return;
  armReadiness(p, JSON.stringify(p.identity) === readinessIdentity ? p.readiness_poll_seconds * 1000 : 1000);
};
const stopReadiness = () => { clearTimeout(readinessTimer); readinessTimer = null; };
let emailTimer = null;
let emailBusy = false;
const emailPurchase = () => paymentsEligible() && provider_key_is_set() &&
  lastReport?.procurement?.phase === 'email_verification' && lastReport.procurement.email_entered
  ? lastReport.procurement : null;
const stopEmail = () => { clearTimeout(emailTimer); emailTimer = null; };
const scheduleEmail = () => {
  const purchase = emailPurchase();
  if (!purchase) { stopEmail(); return; }
  if (emailTimer || emailBusy) return;
  const identity = JSON.stringify(purchase.identity);
  emailTimer = setTimeout(async () => {
    emailTimer = null;
    if (!emailPurchase() || JSON.stringify(emailPurchase().identity) !== identity) { scheduleEmail(); return; }
    emailBusy = true;
    const generation = publication_generation();
    try {
      await reportStore(await provider_request(JSON.stringify({action:'email_check'})), generation, '', 'machine', true);
    } finally {
      emailBusy = false;
      scheduleEmail();
    }
  }, 20000);
};
const refreshPayments = async (wake = {reads:readinessReads, lifecycle:readinessLifecycle,
  generation:publication_generation(), identity:JSON.stringify(lastReport?.procurement?.identity)}) => {
  if (retirementRequested || !pageVisible || lastReport?.state !== 'unlocked') return;
  const {generation, identity, lifecycle, reads} = wake;
  const current = () => generation === publication_generation() && lifecycle === readinessLifecycle &&
    paymentsEligible() && JSON.stringify(lastReport.procurement?.identity) === identity;
  if (!current()) return;
  const machine = unpaidMachine();
  if (lastReport.credit?.account) await reportStore(await credit_request(JSON.stringify({action:'refresh'})),generation, '', 'credit');
  if (!current()) return;
  if (machine && unpaidMachine() === machine) await reportStore(await provider_request(JSON.stringify({action:'payment_check'})),generation, '', 'machine');
  if (!current()) return;
  // A readiness read begun during this wake already satisfies it, even if credit was slow.
  // A read that predates the wake still needs the existing return-after-flight path.
  if (readinessReads !== reads) { scheduleReadiness(); return; }
  stopReadiness();
  await readinessRead(true);
};
// Once per unlock, the page starts "Check the order again" itself where that press only reads.
const recoverPurchase = async ({generation}) => {
  const current = () => generation === publication_generation() && paymentsEligible();
  if (!current()) return;
  const floor = provider_action_delay();
  if (floor > 0) await new Promise(resolve => setTimeout(resolve, floor));
  if (!current()) return;
  const report = await provider_recovery_check(generation);
  if (generation !== publication_generation()) return;
  if (report) await reportStore(report, generation, '', 'machine');
  else if (current()) {
    schedulePayments();
    scheduleReadiness();
    scheduleEmail();
  }
};
const presentationReport = (report, step, marks = null) => {
  const value = unlockJson(marks, JSON.parse, report);
  if (value.error) value.page_error_step = step;
  return unlockJson(marks, JSON.stringify, value);
};
// Publish a completed read even if its empty result clears an earlier incomplete warning.
const leftoverLine = async () => { const line = await leftover_read(); if (line) postMessage({credit_leftover: JSON.parse(line)}); };
// This random public ID scopes phone-only preferences. The writer lock is already held.
async function publishFleetVault() {
  try {
    const root = await navigator.storage.getDirectory();
    const dir = await root.getDirectoryHandle('tau-web-store');
    const envelope = await (await dir.getFileHandle('envelope.json')).getFile();
    if (envelope.size > 1024) return;
    const {id} = JSON.parse(await envelope.text());
    if (!retirementRequested && /^[A-Za-z0-9_-]{22}$/.test(id)) postMessage({fleet_vault: id});
  } catch { /* The vault works without persistent fleet preferences. */ }
}
const reportStore = (report, generation = publication_generation(), session = '', step = 'store', paymentTimerReport = false, marks = null) => {
  report = presentationReport(report, step, marks);
  const value = unlockJson(marks, JSON.parse, report);
  lastReport = value;
  if (Array.isArray(value.sessions)) latestSessions = value.sessions;
  discardStalePocConfiguration(value);
  schedulePayments();
  scheduleReadiness();
  scheduleEmail();
  value.poc_configuration = { key_set: poc_key_is_set() };
  value.provider_configuration = { key_set: provider_key_is_set() };
  if (paymentTimerReport) value.payment_timer = true;
  return publish_report(generation, session, unlockJson(marks, JSON.stringify, value));
};
const exactMembers = (value, names) => value && typeof value === 'object' &&
  !Array.isArray(value) && Object.keys(value).length === names.length &&
  names.every(name => Object.hasOwn(value, name));
const startFields = value => typeof value.goal === 'string' && (value.document_source === null || typeof value.document_source === 'string');
const startMembers = (value, required) => startFields(value) &&
  required.every(name => Object.hasOwn(value, name)) &&
  Object.keys(value).every(name => [...required, 'template', 'options', 'inputs'].includes(name));
const validPocConfiguration = config => exactMembers(config, ['endpoint', 'model', 'key', 'sessions']) &&
  typeof config.endpoint === 'string' && typeof config.model === 'string' &&
  config.key instanceof Uint8Array && Array.isArray(config.sessions) && config.sessions.every(session => typeof session === 'string');

// Custody outlives a temporary recovery refusal. Attempts are serialized and only
// refusals retry; a successful configure is never applied a second time.
let pendingPocConfiguration = null;
let pocConfigurationWork = Promise.resolve();
let pocConfigurationTimer = null;
let pocConfigurationEpoch = 0;
let pocConfigurationLifecycle = 0;
let pocConfigurationRevalidating = false;
const recoveryConfigurationRefusals = new Set([
  'inference configuration refused: command response pending; retry after it completes',
  'inference configuration refused: recorded task result awaits recovery; Resume collection in the original session before configuring; then retry configuration',
]);
const clearPendingPocConfiguration = () => {
  clearTimeout(pocConfigurationTimer); pocConfigurationTimer = null;
  clearInput({poc_configure: pendingPocConfiguration?.config});
  pendingPocConfiguration = null;
};
const pocSessions = sessions => (sessions ?? []).filter(session => session.session_state !== 'ended').map(session => session.identity).sort();
const discardStalePocConfiguration = (report = lastReport) => {
  const pending = pendingPocConfiguration;
  if (!pending) return;
  const sessions = report === lastReport && latestSessions ? latestSessions : report?.sessions;
  if (retirementRequested || pending.generation !== publication_generation().toString() ||
      report?.state !== 'unlocked' || report.lifecycle_state === 'ended' ||
      (Array.isArray(sessions) && JSON.stringify(pending.config.sessions) !== JSON.stringify(pocSessions(sessions)))) {
    clearPendingPocConfiguration();
    if (!retirementRequested) postMessage({poc_configure_status: 'rejected'});
  }
};
const configurePoc = (config, generation, retry = null) => {
  const epoch = pocConfigurationEpoch;
  const work = pocConfigurationWork.then(async () => {
    if (retirementRequested || epoch !== pocConfigurationEpoch) { clearInput({poc_configure: config}); return; }
    if (retry && pendingPocConfiguration !== retry) return;
    if (config) {
      if (!config.key.length) {
        if (pendingPocConfiguration) {
          postMessage({poc_configure_status: 'waiting'});
          return;
        }
        postMessage({poc_configure_status: 'cancelled'});
        const current = JSON.parse(await open());
        current.error = 'inference key missing';
        await reportStore(JSON.stringify(current), publication_generation(), '', 'credit');
        return;
      }
      clearPendingPocConfiguration();
      pendingPocConfiguration = {config, generation, refusal: null, retryStep: 0};
    }
    discardStalePocConfiguration();
    const pending = pendingPocConfiguration;
    if (!pending) return;
    clearTimeout(pocConfigurationTimer); pocConfigurationTimer = null;
    if (!paymentsEligible() || pocConfigurationRevalidating || !Array.isArray(lastReport?.sessions)) {
      postMessage({poc_configure_status: 'waiting'});
      return;
    }
    // The wasm entry point zeroes its argument even on refusal. Keep custody of
    // the original until acceptance; the temporary copy never leaves this worker.
    const key = pending.config.key.slice();
    let report;
    try { report = await poc_configure(pending.config.endpoint, pending.config.model, key, JSON.stringify(pending.config.sessions)); }
    finally { key.fill(0); }
    if (retirementRequested || epoch !== pocConfigurationEpoch || pendingPocConfiguration !== pending) return;
    const result = JSON.parse(report);
    if (!result.error) {
      clearPendingPocConfiguration();
      postMessage({poc_configure_status: 'applied'});
      wake_tasks();
    } else if (recoveryConfigurationRefusals.has(result.error)) {
      const repeatedRefusal = pending.refusal === result.error;
      pending.refusal = result.error;
      if (!repeatedRefusal) postMessage({poc_configure_status: 'waiting'});
      const delay = [100, 250, 500, 1000][pending.retryStep];
      pending.retryStep = Math.min(pending.retryStep + 1, 3);
      if (paymentsEligible() && !pocConfigurationRevalidating) {
        pocConfigurationTimer = setTimeout(() => {
          pocConfigurationTimer = null;
          void configurePoc(null, pending.generation, pending);
        }, delay);
      }
      if (repeatedRefusal) return;
    } else {
      clearPendingPocConfiguration();
      postMessage({poc_configure_status: 'rejected'});
    }
    await reportStore(report, publication_generation(), '', 'credit');
  });
  // Unexpected failures end custody and require a fresh submission.
  pocConfigurationWork = work.catch(() => {
    if (pendingPocConfiguration) {
      clearPendingPocConfiguration();
      if (!retirementRequested) postMessage({poc_configure_status: 'rejected'});
    }
  });
  return pocConfigurationWork;
};

const startGoal = async (report, inputs, machine) => {
  let current = JSON.parse(report);
  if (current.error) return report;
  const session = current.sessions?.find(s => s.session_state !== 'ended' && s.bound_set?.length === 1 && s.bound_set[0] === machine);
  if (!session || current.tasks?.some(task => task.start_session === session.identity)) return report;
  if (!session.goal) {
    report = await goal_request(JSON.stringify({session: session.identity, text: inputs.goal, document_source: inputs.document_source || null, template: inputs.template, options: inputs.options, inputs: inputs.inputs}));
    current = JSON.parse(report);
    if (current.error) return report;
  }
  const accepted = JSON.parse(await accept_page_goal(session.identity));
  if (!accepted.error) accepted.page_start_session = session.identity;
  return JSON.stringify(accepted);
};

const publishTask = async (request, generation, session, step, automatic = false) => {
  const publication = new TaskPublication();
  try {
    let report = automatic ? await publication.continue_task(request.id, session) : await publication.request(JSON.stringify(request));
    const published = JSON.parse(report);
    if (Array.isArray(published.sessions)) latestSessions = published.sessions;
    discardStalePocConfiguration(published);
    report = presentationReport(report, step);
    await publication.publish(generation, session, report);
  } finally { publication.free(); }
};

onmessage = async ({ data: envelope }) => {
  if (!envelope || envelope.incarnation !== incarnation || typeof envelope.generation !== 'string') { clearInput(envelope?.request ?? envelope); return; }
  const data = envelope.request;
  const emptyPocSubmission = exactMembers(data, ['poc_configure']) && validPocConfiguration(data.poc_configure) && !data.poc_configure.key.length;
  if (emptyPocSubmission && pendingPocConfiguration) {
    // An empty retry acknowledges existing custody without consulting wasm or
    // changing the original submission, its timer, or its session binding.
    postMessage({poc_configure_status: 'waiting'});
    clearInput(data);
    return;
  }
  // Stale keys reach configurePoc only to be wiped with a plain rejection. Keep
  // the lifecycle and presence exceptions required by recovery.
  if (envelope.generation !== publication_generation().toString() && !data?.poc_configure && data?.retire_runtime !== true && typeof data?.lifecycle !== 'string' && !data?.task_presence) { clearInput(data); return; }
  let unlockMarks = null;
  let unlockMarksDone = false;
  // Whether a "read" of the saved purchase reached the page as a report of the open vault.
  let purchaseRead = false;
  try {
  if (!data || typeof data !== 'object' || Object.keys(data).length !== 1) {
    clearInput(data);
    return;
  }
  const wake = {reads:readinessReads, lifecycle:readinessLifecycle};
  if (data.retire_runtime === true) {
    retirementRequested = true;
    clearPendingPocConfiguration();
    clearTimeout(paymentTimer); paymentTimer = null;
    stopReadiness(); stopEmail(); provider_visibility(false);
    await retire_runtime();
    postMessage({ runtime_retired: true });
    return;
  }
  if (typeof data.lifecycle === 'string') {
    const configurationLifecycle = ++pocConfigurationLifecycle;
    pocConfigurationRevalidating = true;
    clearTimeout(pocConfigurationTimer); pocConfigurationTimer = null;
    if (data.lifecycle === 'hidden' || data.lifecycle === 'freeze') { readinessLifecycle++; pageVisible = false; clearTimeout(paymentTimer); paymentTimer = null; stopReadiness(); stopEmail(); provider_visibility(false); }
    if (data.lifecycle === 'visible' || data.lifecycle === 'resume') { pageVisible = true; provider_visibility(true); }
    const report = await lifecycle_transition(data.lifecycle);
    Object.assign(wake, {generation:publication_generation(), identity:JSON.stringify(JSON.parse(report).procurement?.identity)});
    await reportStore(report);
    if ((data.lifecycle === 'visible' || data.lifecycle === 'resume') && configurationLifecycle === pocConfigurationLifecycle) {
      pocConfigurationRevalidating = false;
      if (pendingPocConfiguration) void configurePoc(null, pendingPocConfiguration.generation, pendingPocConfiguration);
    }
    if ((data.lifecycle === 'visible' || data.lifecycle === 'resume') && lastReport?.state === 'unlocked' && !retirementRequested) void leftoverLine(); // revalidated now; presence came first
    if (data.lifecycle === 'visible' || data.lifecycle === 'resume') await refreshPayments(wake);
    return;
  }
  if (data.task_presence && exactMembers(data.task_presence, ['visible', 'online']) &&
      typeof data.task_presence.visible === 'boolean' && typeof data.task_presence.online === 'boolean') {
    task_presence(data.task_presence.visible, data.task_presence.online);
    if (data.task_presence.visible && data.task_presence.online && lastReport?.state === 'unlocked') void leftoverLine();
    return;
  }
  if (data.erase_vault === true) {
    const erased = !retirementRequested && await erase_closed_vault();
    // After erasing, a new worker opens the empty directory.
    postMessage({vault_erased: erased});
    return;
  }
  if (data.relay_pass) {
    const {id, request} = data.relay_pass;
    const generation = publication_generation();
    const current = () => !retirementRequested && pageVisible && generation === publication_generation();
    const reply = value => {
      if (current()) postMessage({relay_pass: {id, generation: generation.toString(), value}});
    };
    try {
      if (!current() || !Number.isSafeInteger(id)) return;
      const origin = new URL(request.url);
      if (origin.protocol !== 'wss:' || origin.origin + '/' !== request.url) throw Error();
      const prepared = JSON.parse(await relay_pass_request(JSON.stringify(request)));
      if (prepared.local) {
        if (current()) await reportStore(await open(), generation, '', 'machine');
        reply({status: prepared.local});
        return;
      }
      const {body, terms} = prepared;
      // Reserving a pass changes the holdings stamp even if the network fails.
      if (request.op === 'buy' && current()) await reportStore(await open(), generation, '', 'machine');
      if (!current()) return;
      const endpoint = 'https://' + origin.host + '/pass';
      const response = await fetch(endpoint, {method: body ? 'POST' : 'GET', body: body || undefined,
        credentials: 'omit', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer',
        signal: AbortSignal.any([lockWait.signal, AbortSignal.timeout(15000)])});
      const reader = response.body.getReader();
      const decoder = new TextDecoder('utf-8', {fatal: true});
      let text = '', size = 0;
      while (current()) {
        const {done, value} = await reader.read();
        if (done) {
          const replyText = text + decoder.decode();
          // A replacement pass's evidence is journaled by the vault from the reply it validates,
          // before the page can show or act on it.
          const result = JSON.parse(request.renewal
            ? await relay_pass_settle(request.op, body || '', response.status, replyText)
            : relay_pass_reply(request.op, response.status, replyText));
          if (result.invoice && (!terms || Object.keys(terms).some(k => terms[k] !== result.terms[k])))
            throw Error();
          if (request.renewal && body && current()) await reportStore(await open(), generation, '', 'machine');
          reply(result);
          return;
        }
        size += value.length;
        if (size > 16384) break;
        text += decoder.decode(value, {stream: true});
      }
      await reader.cancel();
    } catch { reply({status: 'unavailable'}); }
    return;
  }
  if (data.conversation) {
    // A conversation turn carries text and its in-memory transcript: never a key or a command.
    const request = data.conversation;
    if (!exactMembers(request, ['turn', 'request']) || typeof request.request !== 'string' ||
        !request.turn || typeof request.turn !== 'object') return;
    const generation = publication_generation();
    if (retirementRequested) return;
    let result;
    try { result = JSON.parse(await conversation_turn(JSON.stringify(request.turn))); }
    catch { result = {error: 'down', lost: 'down'}; }
    if (retirementRequested || generation !== publication_generation()) return;
    // A lost AI may have read a spent balance: the page sees it before the turn's result.
    if (result.lost) await reportStore(await open(), generation);
    if (!retirementRequested && generation === publication_generation()) {
      postMessage({conversation: {...result, request: request.request}});
    }
    return;
  }
  if (data.server_list === true) {
    const generation = publication_generation();
    let list;
    try { list = JSON.parse(await server_list()); }
    catch { list = {refused: 'The server list could not be read.'}; }
    if (!retirementRequested && pageVisible && generation === publication_generation()) postMessage({server_list: list});
    return;
  }
  if (data.task_details) {
    const request = data.task_details;
    if (typeof request.request !== 'string' || request.request.length !== 36) return;
    const taskId = typeof request.id === 'string' && /^[a-f0-9]{48}$/.test(request.id);
    const task = taskId && exactMembers(request, ['id', 'request']);
    const taskKeys = taskId && request.history === 'key-metadata' &&
      exactMembers(request, ['id', 'history', 'request']);
    const validPage = Number.isInteger(request.page) && request.page >= 0 && request.page <= 0xffffffff;
    const page = validPage && exactMembers(request, ['page', 'request']);
    const sessions = validPage && exactMembers(request, ['machine', 'page', 'request']) &&
      typeof request.machine === 'string';
    const purchases = validPage && exactMembers(request, ['history', 'page', 'request']) &&
      request.history === 'purchases';
    try {
      if (!retirementRequested && pageVisible && (task || taskKeys || page || sessions || purchases))
        await publish_task_details(publication_generation(), request.id, request.page, request.machine, request.history, request.request);
    } catch { /* Only the protected publisher may release a reply. */ }
    return;
  }
  if (data.page_aggregate) {
    // twr-xkh51: the page's assembled text; only whether it holds a held value goes back.
    const request = data.page_aggregate;
    if (!exactMembers(request, ['request', 'text', 'holdings']) || typeof request.text !== 'string' ||
        !Number.isSafeInteger(request.holdings) || request.holdings < 1 ||
        typeof request.request !== 'string' || request.request.length !== 36) return;
    const generation = publication_generation();
    let clean = false;
    try { clean = await check_page_aggregate(request.text, BigInt(request.holdings)); } catch { clean = false; }
    if (retirementRequested) return;
    postMessage({page_aggregate: {request: request.request, clean}});
    // No answer: a step saved a secret since the page's last report. One report names the new stamp;
    // without it the page would stay hidden.
    const stale = `${generation} ${request.holdings}`;
    if (clean === undefined && stale !== staleHoldings && pageVisible && lastReport?.state === 'unlocked' && generation === publication_generation()) {
      staleHoldings = stale;
      await reportStore(await open(), generation);
    }
    return;
  }
  if (data.delivery_details) {
    const request = data.delivery_details;
    const entry = request.kind === 'entry' && exactMembers(request, ['machine', 'request', 'kind']);
    const commands = request.kind === 'commands' && (
      request.offset === 0 && exactMembers(request, ['machine', 'request', 'kind', 'offset']) ||
      Number.isInteger(request.offset) && request.offset > 0 && request.offset <= 0xffffffff &&
        Number.isInteger(request.revision) && request.revision > 0 && request.revision <= 0xffffffff &&
        exactMembers(request, ['machine', 'request', 'kind', 'offset', 'revision'])
    );
    if ((!entry && !commands) || typeof request.machine !== 'string' ||
        typeof request.request !== 'string' || request.request.length !== 36) return;
    try {
      if (!retirementRequested && pageVisible)
        await publish_delivery_details(publication_generation(), request.machine, request.request,
          commands, request.offset, request.revision);
    } catch { /* Only the protected publisher may release a reply. */ }
    return;
  }
  if (data.machine_file_list) {
    const request = data.machine_file_list;
    if (!exactMembers(request, ['machine', 'request']) ||
        !Object.values(request).every(value => typeof value === 'string')) return;
    const generation = publication_generation();
    try {
      const listing = JSON.parse(await poc_machine_files(request.machine));
      if (retirementRequested || !pageVisible || generation !== publication_generation()) return;
      postMessage({machine_file_list: {...request, generation: generation.toString(), listing}});
    } catch (error) {
      const message = String(error) === 'Files can be fetched from this machine while its session is live.'
        ? 'Files can be fetched from this machine while its session is live.'
        : 'The files could not be listed. Check the machine connection and try again.';
      if (!retirementRequested && pageVisible && generation === publication_generation())
        postMessage({machine_file_list: {...request, generation: generation.toString(), error: message}});
    }
    return;
  }
  if (data.pairing_keys) {
    // The keys the next saved server will use: public keys only, and nothing is reserved.
    const request = data.pairing_keys;
    if (!exactMembers(request, ['request']) || typeof request.request !== 'string') return;
    const generation = publication_generation();
    if (retirementRequested) return;
    let result;
    try { result = {keys: JSON.parse(await poc_pairing_keys())}; } catch (error) { result = {error: String(error)}; }
    if (!retirementRequested && generation === publication_generation())
      postMessage({pairing_keys: {...request, generation: generation.toString(), ...result}});
    return;
  }
  if (data.pair_trial) {
    // A connection test of a server before it is saved: typed details and the pasted pin.
    const request = data.pair_trial;
    const target = request.target;
    if (!exactMembers(request, ['request', 'target']) || typeof request.request !== 'string' || !target ||
        !exactMembers(target, ['machine', 'relay', 'profile', 'host', 'port', 'user', 'elevation', 'pin']) ||
        !Number.isInteger(target.port) || !['machine', 'relay', 'profile', 'host', 'user', 'elevation', 'pin']
          .every(field => typeof target[field] === 'string')) return;
    const generation = publication_generation();
    if (retirementRequested || !pageVisible) return;
    let result;
    try { result = JSON.parse(await poc_trial(JSON.stringify(target))); } catch (error) { result = {error: String(error)}; }
    if (!retirementRequested && generation === publication_generation())
      postMessage({pair_trial: {request: request.request, generation: generation.toString(), ...result}});
    return;
  }
  if (data.server_health) {
    // A health read names a saved server and at most one bundle service: never a command.
    const request = data.server_health;
    if ((!exactMembers(request, ['machine', 'request']) && !exactMembers(request, ['machine', 'unit', 'request'])) ||
        !Object.values(request).every(value => typeof value === 'string')) return;
    const generation = publication_generation();
    if (retirementRequested || !pageVisible) return;
    try {
      const result = JSON.parse(await poc_probe(request.machine, request.unit));
      if (retirementRequested || generation !== publication_generation()) return;
      postMessage({server_health: {...request, generation: generation.toString(), ...result}});
    } catch (error) {
      if (!retirementRequested && generation === publication_generation())
        postMessage({server_health: {...request, generation: generation.toString(), error: String(error)}});
    }
    return;
  }
  if (data.devices) {
    // A device-key request is typed: a server, a label, a pairing code or an access code.
    const request = data.devices;
    if (!exactMembers(request, ['ask', 'request']) || !request.ask || typeof request.ask !== 'object' ||
        typeof request.request !== 'string') return;
    const generation = publication_generation();
    if (retirementRequested) return;
    const result = JSON.parse(await poc_devices(JSON.stringify(request.ask)));
    if (retirementRequested || generation !== publication_generation()) return;
    postMessage({devices: {...result.devices, kind: request.ask.kind, request: request.request, generation: generation.toString()}});
    // What changed the vault is reported to the page as a whole, as is a key list read that
    // settled a removal an earlier version saved.
    if (['repair', 'rotate', 'adopt', 'revoke', 'authorize'].includes(request.ask.kind) || result.devices?.settled === true) {
      await reportStore(await open(), generation);
    }
    return;
  }
  if (data.connect) {
    // T3 Code's connection on a saved server: a closed word, never a command. The answer may hold the
    // link's code, so it goes to the page that asked and into no report.
    const request = data.connect;
    if (!exactMembers(request, ['machine', 'request', 'step']) ||
        !Object.values(request).every(value => typeof value === 'string')) return;
    const generation = publication_generation();
    if (retirementRequested || !pageVisible) return;
    const result = JSON.parse(await poc_connect(request.machine, request.step));
    if (!retirementRequested && generation === publication_generation())
      postMessage({connect: {...result, request: request.request, generation: generation.toString()}});
    return;
  }
  if (data.provisiond) {
    const request = data.provisiond;
    if (!exactMembers(request, ['origin', 'ask', 'request']) || typeof request.origin !== 'string' ||
        typeof request.request !== 'string' || !request.ask || typeof request.ask !== 'object') return;
    const generation = publication_generation();
    try {
      if (retirementRequested || !pageVisible || request.origin !== provisiondOrigin) return;
      const current = () => !retirementRequested && pageVisible && generation === publication_generation();
      provisiondTurn = askProvisiond(JSON.stringify(request.ask), current);
      delete request.ask.invitation;
      delete request.ask.recovery;
      const answer = await provisiondTurn;
      if (current()) {
        const value = JSON.parse(answer);
        // The vault has just saved this server: the page learns of it before the answer.
        if (value.phase === 'pinned') await reportStore(await open(), generation, '', 'machine');
        postMessage({provisiond: {request: request.request, ...value}});
      }
    } catch (error) {
      if (!retirementRequested && generation === publication_generation())
        postMessage({provisiond: {request: request.request, error: typeof error === 'string' ? error : 'Provider request unavailable.'}});
    } finally {
      delete request.ask.invitation;
      delete request.ask.recovery;
    }
    return;
  }
  if (data.restore_points) {
    // A restore-point request names a saved server and a typed request: never a command.
    const request = data.restore_points;
    if (!exactMembers(request, ['machine', 'request', 'ask']) || typeof request.machine !== 'string' ||
        typeof request.request !== 'string' || !request.ask || typeof request.ask !== 'object') return;
    const generation = publication_generation();
    if (retirementRequested) return;
    const {machine, request: id} = request;
    try {
      const result = JSON.parse(await poc_points(machine, JSON.stringify(request.ask)));
      if (retirementRequested || generation !== publication_generation()) return;
      postMessage({restore_points: {...result, machine, request: id, generation: generation.toString()}});
    } catch (error) {
      if (!retirementRequested && generation === publication_generation())
        postMessage({restore_points: {machine, request: id, generation: generation.toString(), error: String(error)}});
    }
    return;
  }
  if (data.file_download || data.machine_file_download) {
    const machineFile = !!data.machine_file_download;
    const kind = machineFile ? 'machine_file_download' : 'file_download';
    const request = data[kind];
    if (!exactMembers(request, machineFile ? ['machine', 'name', 'request'] : ['id', 'offer', 'request']) ||
        !Object.values(request).every(value => typeof value === 'string')) return;
    const generation = publication_generation();
    let download;
    try {
      download = machineFile ? await poc_machine_download(request.machine, request.name) : await poc_download(request.id, request.offer);
      if (retirementRequested || !pageVisible || generation !== publication_generation()) return;
      postMessage({[kind]: {...request, generation: generation.toString(), ...download}}, [download.bytes.buffer]);
    } catch (error) {
      if (!retirementRequested && generation === publication_generation())
        postMessage({[kind]: {...request, generation: generation.toString(), error: String(error)}});
    } finally {
      if (download?.bytes.byteLength) download.bytes.fill(0);
      download = undefined;
    }
    return;
  }
  const generation = publication_generation();
  let report;
  // The task a New key press was made for goes on once the key is there.
  let resumeTask;
  const step = data.poc_configure || data.credit_request ? 'credit'
    : data.provider_configure || data.provider_request || data.poc_enroll || data.setup_approve || data.setup_answer ? 'machine'
    : data.poc_bind || data.poc_public_keys || data.poc_accept || data.bind || data.verify_clock || data.withdraw_reinstall || data.task || data.goal || data.requirements_answer || data.delivery || data.goal_accept || data.held ? 'task' : 'store';
  const session = data.task?.action === 'end-session' ? '' : data.goal?.session ?? data.goal_accept?.session ?? data.requirements_answer?.session ?? data.delivery?.session ?? data.task?.session ?? '';
  if (data.create instanceof Uint8Array) report = await create(data.create);
  else if (data.restore) {
    const request = data.restore;
    if (!exactMembers(request, ['words', 'list', 'passphrase']) || !(request.words instanceof Uint8Array) ||
        !(request.passphrase instanceof Uint8Array) || typeof request.list !== 'string') { clearInput(data); return; }
    report = await restore(request.words, request.list, request.passphrase);
  }
  else if (data.unlock instanceof Uint8Array || data.seed_backup_redisplay instanceof Uint8Array) {
    const marks = { unlock_call_ms: 0, worker_json_ms: 0 };
    unlockMarks = marks;
    const started = unlockNow();
    try {
      report = data.unlock instanceof Uint8Array ? await unlock(data.unlock) : await seed_backup_redisplay(data.seed_backup_redisplay);
    } finally { marks.unlock_call_ms += unlockNow() - started; }
  }
  else if (data.seed_backup_reentry instanceof Uint8Array) report = await seed_backup_reentry(data.seed_backup_reentry);
  else if (data.seed_backup_answer === true) report = await seed_backup_answer();
  else if (data.seed_backup_skip === true) report = await seed_backup_skip();
  else if (data.poc_configure && typeof data.poc_configure === 'object') {
    const config = data.poc_configure;
    try {
      if (validPocConfiguration(config)) {
        // Transfer ownership out of the request's finally cleanup.
        const retained = {endpoint: config.endpoint, model: config.model, key: config.key, sessions: [...config.sessions].sort()};
        delete config.key;
        await configurePoc(retained, envelope.generation);
        return;
      } else {
        const current = JSON.parse(await open());
        current.error = 'Invalid inference configuration.';
        report = JSON.stringify(current);
      }
    } finally {
      if (config.key instanceof Uint8Array) config.key.fill(0);
      delete config.key;
    }
  }
  else if (data.credit_request && typeof data.credit_request === 'object') {
    if (['configure', 'start', 'new_key'].includes(data.credit_request.action)) {
      // A newer explicit credit choice supersedes queued operator configuration.
      pocConfigurationEpoch++;
      clearPendingPocConfiguration();
      postMessage({poc_configure_status: 'cancelled'});
    }
    const {resume, ...request} = data.credit_request;
    const value = JSON.parse(await credit_request(JSON.stringify(request)));
    if (resume && !value.credit_error) resumeTask = resume;
    if (data.credit_request.action === 'start' && !value.credit_error) value.credit_started_machine = data.credit_request.machine;
    if (data.credit_request.action === 'check') value.credit_checked = true;
    report = JSON.stringify(value);
  }
  else if (data.provider_configure !== undefined) {
    const config = data.provider_configure;
    try {
      if (exactMembers(config, ['key', 'origin']) && config.key instanceof Uint8Array && typeof config.origin === 'string') report = await provider_configure(config.key, config.origin);
      else { const current = JSON.parse(await open()); current.error = 'Invalid provider account entry.'; report = JSON.stringify(current); }
    } finally {
      if (config?.key instanceof Uint8Array) config.key.fill(0);
      if (config && typeof config === 'object') delete config.key;
    }
  }
  else if (data.provider_request && typeof data.provider_request === 'object') {
    try {
      // "read" only reports the saved purchase again; the page waits for the answer to `request`.
      const {request, ...ask} = data.provider_request;
      const value = JSON.parse(ask.action === 'read' ? await open() : await provider_request(JSON.stringify(ask)));
      if (ask.action === 'select' && !value.error) value.provider_selection_reviewed = request ?? true;
      report = JSON.stringify(value);
    } finally { delete data.provider_request.email; }
  }
  else if (data.poc_enroll !== undefined) {
    // Pairing asks no class question (`ARC-36a`), so an enrollment names an answer only when it has one.
    const optional = ['class_answer', 'key_index'].filter(name => Object.hasOwn(data.poc_enroll ?? {}, name));
    if (exactMembers(data.poc_enroll, ['target', 'approve_existing', 'approve_maintained_access', ...optional]) &&
        (!optional.includes('key_index') || Number.isInteger(data.poc_enroll.key_index)) &&
        exactMembers(data.poc_enroll.target, ['machine', 'relay', 'profile', 'host', 'port', 'user', 'elevation', 'pin'])) {
      report = await poc_enroll(JSON.stringify(data.poc_enroll));
    } else {
      const current = JSON.parse(await open());
      current.error = 'Invalid existing-machine enrollment.';
      report = JSON.stringify(current);
    }
  }
  else if (typeof data.poc_bind?.machine === 'string' && (exactMembers(data.poc_bind,['machine']) || startMembers(data.poc_bind,['machine','goal','document_source']))) {
    if (['template', 'options', 'inputs'].some(name => Object.hasOwn(data.poc_bind, name))) report = await poc_bind(data.poc_bind.machine, JSON.stringify(data.poc_bind));
    else if (typeof data.poc_bind.goal === 'string' && !data.poc_bind.goal.trim()) { const current=JSON.parse(await open());current.error='Enter a goal before Start session.';report=JSON.stringify(current); }
    else report = await poc_bind(data.poc_bind.machine);
    if (typeof data.poc_bind.goal === 'string') report = await startGoal(report, data.poc_bind, data.poc_bind.machine);
  }
  else if (exactMembers(data.poc_public_keys, ['machine']) && typeof data.poc_public_keys.machine === 'string') report = await poc_public_keys(data.poc_public_keys.machine);
  else if (exactMembers(data.poc_accept, ['session']) && typeof data.poc_accept.session === 'string') report = await poc_accept(JSON.stringify(data.poc_accept));
  else if (data.setup_approve === true) report = await setup_approve();
  else if (data.setup_answer && typeof data.setup_answer === 'object') report = await setup_answer(JSON.stringify(data.setup_answer));
  else if (data.bind && typeof data.bind === 'object') {
    const {goal, document_source, ...binding} = data.bind;
    if (typeof goal === 'string' && !goal.trim()) { const current=JSON.parse(await open());current.error='Enter a goal before Start session.';report=JSON.stringify(current); }
    else report = await bind(JSON.stringify(exactMembers(data.bind,['machine','inference_approval','goal','document_source']) && startFields(data.bind) ? binding : data.bind));
    if (typeof goal === 'string') report = await startGoal(report, {goal, document_source}, binding.machine);
  }
  else if (typeof data.verify_clock === 'string') {
    const result = JSON.parse(await verify_inference_clock(data.verify_clock));
    const current = JSON.parse(await open());
    if (result.refused) current.error = result.refused;
    report = JSON.stringify(current);
  }
  else if (data.withdraw_reinstall && typeof data.withdraw_reinstall === 'object') {
    const { approval, reset, entry } = data.withdraw_reinstall;
    let error;
    try { await withdraw_reinstall(String(approval), reset, entry); } catch (e) { error = String(e); }
    const current = JSON.parse(await open());
    if (error) current.error = error;
    report = JSON.stringify(current);
  }
  else if (data.task && typeof data.task === 'object') {
    await publishTask(data.task, generation, session, step);
    return;
  }
  else if (data.goal && typeof data.goal === 'object') report = await goal_request(JSON.stringify(data.goal));
  else if (data.requirements_answer && typeof data.requirements_answer === 'object') report = await requirements_answer(JSON.stringify(data.requirements_answer));
  // A held tap names its typed step or card answer, never a command.
  else if (exactMembers(data.held, ['ask']) && data.held.ask && typeof data.held.ask === 'object') report = await poc_held(JSON.stringify(data.held.ask));
  else if (data.delivery && typeof data.delivery === 'object') report = await delivery_request(JSON.stringify(data.delivery));
  else if (data.goal_accept && typeof data.goal_accept === 'object') {
    report = await accept_page_goal(data.goal_accept.session);
    await reportStore(report, generation, session, step);
    if (!JSON.parse(report).error) {
      const publication = new TaskPublication();
      try {
        const outcome = JSON.parse(await publication.run_goal(data.goal_accept.session));
        const finalGeneration = publication_generation();
        const current = JSON.parse(await open());
        if (outcome.task && outcome.refused) current.error = outcome.refused;
        if (!outcome.task) current.goal_outcome = { session: data.goal_accept.session, outcome };
        await publication.publish(finalGeneration, data.goal_accept.session, presentationReport(JSON.stringify(current), step));
      } finally { publication.free(); }
    }
    return;
  }
  else return;
  if ((data.create || data.restore || data.unlock || data.seed_backup_redisplay) &&
      unlockJson(unlockMarks, JSON.parse, report).state === 'unlocked') await publishFleetVault();
  Object.assign(wake, {generation:publication_generation(), identity:unlockJson(unlockMarks, JSON.stringify, unlockJson(unlockMarks, JSON.parse, report).procurement?.identity)});
  await reportStore(report, generation, session, step, false, unlockMarks);
  const result = unlockJson(unlockMarks, JSON.parse, report);
  purchaseRead = result.state === 'unlocked' && !result.error;
  if (!result.error && !result.credit_error) {
    // An approval resumes its task, whether tapped now or held offline and released.
    const approved = data.requirements_answer?.decision === 'approve' ? data.requirements_answer : data.held ? result.held_approved : undefined;
    if (approved && generation === publication_generation()) {
      const task = result.tasks?.find(task => task.start_session === approved.session && task.machine === approved.machine && ['running','verifying','waiting'].includes(task.status));
      if (task) await publishTask({action:'resume',id:task.id,session:task.start_session}, generation, task.start_session, step, true);
    }
    if (resumeTask) await publishTask({action: 'resume', id: resumeTask.id, session: resumeTask.session}, publication_generation(), resumeTask.session, step);
    if (result.page_start_session) {
      const started = result.tasks?.find(task => task.start_session === result.page_start_session);
      const startSession = started?.start_session;
      if (startSession) {
        const publication = new TaskPublication();
        try {
          const outcome = JSON.parse(await publication.run_goal(startSession));
          const current = JSON.parse(await open());
          if (outcome.refused) current.error = outcome.refused;
          if (!outcome.task) current.goal_outcome = {session:startSession,outcome};
          await publication.publish(publication_generation(), startSession, presentationReport(JSON.stringify(current), step));
        } finally { publication.free(); }
      }
    }
    if (data.provider_configure) { stopReadiness(); await readinessRead(true); }
  }
  if (data.unlock instanceof Uint8Array || data.seed_backup_redisplay instanceof Uint8Array) {
    setTimeout(() => sweep_inference(), 0);
    if (data.unlock instanceof Uint8Array && unlockJson(unlockMarks, JSON.parse, report).state === 'unlocked' && !unlockJson(unlockMarks, JSON.parse, report).error) setTimeout(leftoverLine, 0);
    unlockMarksDone = unlockMarks !== null;
    wake_tasks();
    await refreshPayments(wake);
    if (data.unlock instanceof Uint8Array) await recoverPurchase(wake);
  }
  const display = JSON.parse(await seed_backup_display());
  if (display) postMessage(display);
  } finally {
    // Prerequisite changes wake interrupted work; task controls retain their explicit workflow.
    if (data && (data.unlock instanceof Uint8Array || (data.poc_configure && !emptyPocSubmission) || (data.credit_request && data.credit_request.action !== 'revoke_leftover') || data.lifecycle === 'resume' ||
        Object.keys(data).some(name => name.startsWith('seed_backup_')))) wake_tasks();
    if (data?.provider_request?.request && !retirementRequested) postMessage({provider_reply: data.provider_request.request, provider_read: purchaseRead});
    // Posted last and not awaited, so it orders after every original step of this request.
    if (unlockMarksDone) publish_unlock_worker_timings(unlockMarks.unlock_call_ms, unlockMarks.worker_json_ms).catch(() => {});
  }
};
task_presence(initialPresence?.visible === true, initialPresence?.online === true);
await reportStore(await open());
